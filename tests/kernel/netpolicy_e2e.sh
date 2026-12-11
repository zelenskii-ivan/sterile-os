#!/usr/bin/env bash
# STERILE OS — kernel-level end-to-end test of the workspace network policy.
#
# Builds a disposable topology with network namespaces (no VM needed):
#
#   [stguest 10.77.0.10] ──stbr0 (10.77.0.1)── HOST ──stupv── [stup: 203.0.113.2 "internet",
#                                                                    192.168.50.2 "home LAN"]
#
# The "guest" namespace sits on the workspace bridge exactly where a VM's tap
# device would be, so it takes the same kernel path as real guest traffic.
#
# Checks are made with netcat/python from the guest namespace — independently
# of sterile-core's own probe code — and then compared with sterile-core's probe.
#
# Requires root. Touches nothing it did not create. Usage:
#   sudo tests/kernel/netpolicy_e2e.sh path/to/sterile-core
set -uo pipefail

BIN=$(readlink -f "${1:?usage: $0 path/to/sterile-core}")
D=$(mktemp -d /tmp/sterile-e2e.XXXXXX)
OLD_FWD=$(cat /proc/sys/net/ipv4/ip_forward)
PIDS=()
PASS=0; FAIL=0

say()  { printf '\n== %s\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '  PASS  %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$*"; }

cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  ip netns del stguest 2>/dev/null; ip netns del stup 2>/dev/null
  ip link del stgv 2>/dev/null; ip link del stupv 2>/dev/null; ip link del stbr0 2>/dev/null
  nft delete table inet sterile 2>/dev/null; nft delete table inet e2e_other 2>/dev/null
  echo "$OLD_FWD" > /proc/sys/net/ipv4/ip_forward
  rm -rf "$D"
}
trap cleanup EXIT

tcp() { # ns ip port → 0 if connected
  ip netns exec "$1" nc -z -w 2 "$2" "$3" >/dev/null 2>&1
}
udp_reply() { # ns ip port → 0 if a reply arrived
  ip netns exec "$1" python3 -c '
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(b"ping",(sys.argv[1],int(sys.argv[2])))
try: s.recvfrom(64); sys.exit(0)
except Exception: sys.exit(1)' "$2" "$3"
}
expect_tcp() { # ns ip port allow|block label
  if tcp "$1" "$2" "$3"; then r=allow; else r=block; fi
  [ "$r" = "$4" ] && ok "$5 ($2:$3 → $r)" || bad "$5 ($2:$3 → $r, expected $4)"
}
expect_udp() {
  if udp_reply "$1" "$2" "$3"; then r=allow; else r=block; fi
  [ "$r" = "$4" ] && ok "$5 ($2:$3/udp → $r)" || bad "$5 ($2:$3/udp → $r, expected $4)"
}
set_policy() { # json
  python3 - "$D/config.db" "$1" <<'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1]); c.execute("UPDATE workspaces SET policy=? WHERE name='e2e'",(sys.argv[2],)); c.commit()
PY
  "$BIN" --data-dir "$D" netguard >/dev/null 2>&1 || bad "netguard apply failed"
}

if ip -br addr | grep -qE ' (203\.0\.113\.|192\.168\.50\.|10\.77\.)'; then
  echo "host already uses 203.0.113.0/24, 192.168.50.0/24 or 10.77.0.0/16 — test topology would be ambiguous"; exit 2
fi
if command -v iptables >/dev/null && iptables -S FORWARD 2>/dev/null | grep -q '^-P FORWARD DROP'; then
  echo "iptables FORWARD policy is DROP (typically Docker). It blocks all forwarded traffic, so"
  echo "allowlisted targets cannot be reached and leak tests cannot leak. Run on a host without"
  echo "it, or temporarily: iptables -P FORWARD ACCEPT"; exit 2
fi
say "Topology"
echo 1 > /proc/sys/net/ipv4/ip_forward
ip link add stbr0 address 52:54:00:77:00:01 type bridge stp_state 0 forward_delay 0 && ip addr add 10.77.0.1/24 dev stbr0 && ip link set stbr0 up
ip netns add stguest
ip link add stgv type veth peer name stgvp
ip link set stgvp netns stguest; ip link set stgv master stbr0; ip link set stgv up
ip -n stguest addr add 10.77.0.10/24 dev stgvp; ip -n stguest link set stgvp up; ip -n stguest link set lo up
ip -n stguest route add default via 10.77.0.1
ip netns add stup
ip link add stupv type veth peer name stupvp
ip link set stupvp netns stup
ip addr add 203.0.113.1/24 dev stupv; ip addr add 192.168.50.1/24 dev stupv; ip link set stupv up
ip -n stup addr add 203.0.113.2/24 dev stupvp; ip -n stup addr add 192.168.50.2/24 dev stupvp
ip -n stup link set stupvp up; ip -n stup link set lo up
ip -n stup route add default via 203.0.113.1

# "Internet" services: TCP 443 and 8443, UDP echo on 53.
ip netns exec stup python3 -c '
import socket,threading
def tcp(p):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",p)); s.listen(64)
    while True:
        c,_=s.accept(); c.close()
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("0.0.0.0",53))
    while True:
        d,a=s.recvfrom(1500); s.sendto(d,a)
for p in (443,8443): threading.Thread(target=tcp,args=(p,),daemon=True).start()
udp()' & PIDS+=($!)
# Host service visible on the workspace gateway address
python3 -c '
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("10.77.0.1",2222)); s.listen(8)
while True:
    c,_=s.accept(); c.close()' & PIDS+=($!)
sleep 1

say "Sanity: services reachable from the host"
nc -z -w 2 203.0.113.2 443 && ok "host → 203.0.113.2:443" || bad "host cannot reach upstream; topology broken"
nc -z -w 2 203.0.113.2 8443 && ok "host → 203.0.113.2:8443" || bad "host → 8443"

say "Store + deny-all baseline"
"$BIN" --data-dir "$D" netguard >/dev/null 2>&1 || bad "netguard (empty)"
python3 - "$D/config.db" <<'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1])
c.execute("INSERT INTO workspaces(name,idx,vcpus,memory_mib,disk_gib,created_at,policy) VALUES ('e2e',0,1,512,5,'now','{\"egress\":[]}')"); c.commit()
PY
set_policy '{"egress":[]}'
expect_tcp stguest 203.0.113.2 443  block "deny-all: internet TCP"
expect_udp stguest 203.0.113.2 53   block "deny-all: internet UDP"
expect_tcp stguest 10.77.0.1 2222 block "deny-all: workspace → host service"

say "Policy: allow 203.0.113.2/32 tcp/443 only"
set_policy '{"egress":[{"dest":"203.0.113.2/32","proto":"tcp","port_from":443,"port_to":443}]}'
expect_tcp stguest 203.0.113.2 443  allow "allowlisted target"
expect_tcp stguest 203.0.113.2 8443 block "same host, other port"
expect_udp stguest 203.0.113.2 53   block "same host, UDP"
expect_tcp stguest 192.168.50.2 443 block "home LAN"
expect_tcp stguest 10.77.0.1 2222 block "workspace → host service"

say "sterile-core verify (static + active probe), compared with the checks above"
OUT=$("$BIN" --data-dir "$D" verify --workspace e2e --deny-tcp 203.0.113.2:8443 --deny-dns 203.0.113.2:53 2>/dev/null); RC=$?
echo "$OUT" | python3 -c '
import sys,json
txt=sys.stdin.read(); dec=json.JSONDecoder(); i=0; objs=[]
while i<len(txt):
    txt2=txt[i:].lstrip()
    if not txt2: break
    o,n=dec.raw_decode(txt2); objs.append(o); i=len(txt)-len(txt2)+n
st,pr=objs[0],objs[1]
print("  static ok:",st["ok"],"items:",st["live_items"])
for c in pr["checks"]: print("   ",c["verdict"].upper().ljust(12),c["name"],"→",c["target"],"|",c["detail"])
v=[c["verdict"] for c in pr["checks"]]
sys.exit(0 if st["ok"] and "fail" not in v and "inconclusive" not in v else 3)'
[ $? -eq 0 ] && [ $RC -eq 0 ] && ok "sterile-core verify: all checks pass, none inconclusive" || bad "sterile-core verify (rc=$RC)"

say "Policy: allow 0.0.0.0/0 tcp/443 must not open the LAN or the host"
set_policy '{"egress":[{"dest":"0.0.0.0/0","proto":"tcp","port_from":443,"port_to":443}]}'
expect_tcp stguest 203.0.113.2 443    allow "internet :443"
expect_tcp stguest 192.168.50.2 443 block "home LAN :443"
expect_tcp stguest 203.0.113.2 8443   block "internet :8443"

say "Explicit LAN rule is honoured"
set_policy '{"egress":[{"dest":"192.168.50.2/32","proto":"tcp","port_from":443,"port_to":443}]}'
expect_tcp stguest 192.168.50.2 443 allow "explicit LAN target"
expect_tcp stguest 203.0.113.2 443    block "internet not allowed now"

say "Another table that ACCEPTs everything cannot override STERILE drops"
set_policy '{"egress":[]}'
nft -f - <<'EOF'
table inet e2e_other {
  chain f { type filter hook forward priority -100; policy accept; accept; }
  chain i { type filter hook input priority -100; policy accept; accept; }
}
EOF
expect_tcp stguest 203.0.113.2 443  block "internet with foreign accept-all table"
expect_tcp stguest 10.77.0.1 2222 block "host with foreign accept-all table"
nft delete table inet e2e_other

say "Tampering: a rule injected into inet sterile is detected by both layers"
nft insert rule inet sterile ws0 accept
expect_tcp stguest 203.0.113.2 8443 allow "tamper is real (guest now leaks)"
"$BIN" --data-dir "$D" verify >/dev/null 2>&1 && bad "static verify missed the injected rule" || ok "static verify detects injected rule"
TOUT=$("$BIN" --data-dir "$D" verify --workspace e2e --deny-tcp 203.0.113.2:8443 --deny-dns 203.0.113.2:53 2>&1)
if echo "$TOUT" | grep -q '"verdict": "fail"'; then ok "active probe reports the leak as FAIL"; else bad "active probe missed the leak"; echo "$TOUT" | tail -40; fi
"$BIN" --data-dir "$D" netguard >/dev/null 2>&1
expect_tcp stguest 203.0.113.2 8443 block "after restore"
"$BIN" --data-dir "$D" verify >/dev/null 2>&1 && ok "static verify OK after restore" || bad "restore"

say "Regression (review #4): guest cannot forge packets into the host's own UDP flows"
python3 - <<'PY' &
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("203.0.113.1",40000)); s.connect(("203.0.113.2",53))
s.send(b"q"); s.settimeout(6)
got=b""
try:
    while True:
        d=s.recv(100); got+=d
except Exception: pass
open("/tmp/sterile-e2e-spoof","wb").write(got)
PY
SPID=$!; sleep 1
ip netns exec stguest python3 - <<'PY'
import socket,struct
def csum(b):
    if len(b)%2: b+=b"\0"
    s=sum(struct.unpack("!%dH"%(len(b)//2),b)); s=(s>>16)+(s&0xffff); s+=s>>16; return ~s&0xffff
src,dst=socket.inet_aton("203.0.113.2"),socket.inet_aton("203.0.113.1")
data=b"FORGED-BY-GUEST"; udp=struct.pack("!HHHH",53,40000,8+len(data),0)+data
ip=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(udp),1,0,64,17,0,src,dst); ip=ip[:10]+struct.pack("!H",csum(ip))+ip[12:]
r=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)
for _ in range(5): r.sendto(ip+udp,("203.0.113.1",0))
PY
wait $SPID
grep -q FORGED /tmp/sterile-e2e-spoof 2>/dev/null && bad "forged packet reached host socket" || ok "forged reply into host flow dropped"
rm -f /tmp/sterile-e2e-spoof

say "Regression (review #1): dormant table is detected and repaired"
nft add table inet sterile '{ flags dormant; }'
expect_tcp stguest 203.0.113.2 8443 allow "dormant table really disables filtering"
"$BIN" --data-dir "$D" verify >/dev/null 2>&1 && bad "static verify missed dormant flag" || ok "static verify detects dormant flag"
"$BIN" --data-dir "$D" netguard >/dev/null 2>&1
expect_tcp stguest 203.0.113.2 8443 block "after netguard restore"

say "Regression (review #2, #3): STP-enabled bridge and canary detection"
ip link set stbr0 type bridge stp_state 1 forward_delay 200
nft insert rule inet sterile ws0 accept
TOUT=$("$BIN" --data-dir "$D" verify --workspace e2e --deny-tcp 203.0.113.2:8443 --deny-dns 203.0.113.2:53 2>&1)
echo "$TOUT" | python3 -c '
import sys,json
t=sys.stdin.read(); d=json.JSONDecoder(); objs=[]; i=0
while True:
    j=t.find("{",i)
    if j<0: break
    try: o,n=d.raw_decode(t[j:]); objs.append(o); i=j+n
    except Exception: i=j+1
pr=[o for o in objs if "checks" in o][0]
v={c["name"]:c["verdict"] for c in pr["checks"]}
print("   ", v)
for c in pr["checks"]: print("     ", c["name"], "|", c["detail"])
assert pr["ok"] is False
assert v["Позитивный контроль пути зонда"]=="pass", "control must pass once STP port forwards"
assert v["Workspace → other workspace"]=="fail", "canary must detect inter-workspace leak"
assert v["Non-allowlisted egress (TCP)"]=="fail"
' && ok "probe on STP bridge: control passes, leaks reported as FAIL (incl. other workspace)" || bad "probe on STP bridge"
ip link set stbr0 type bridge stp_state 0; ip link set stbr0 type bridge forward_delay 0
"$BIN" --data-dir "$D" netguard >/dev/null 2>&1

say "Regression (review #10): foreign netdev hook on a workspace bridge is reported"
nft add table netdev e2e_foreign
nft add chain netdev e2e_foreign in '{ type filter hook ingress device stbr0 priority 0; }'
FOUT=$("$BIN" --data-dir "$D" verify 2>/dev/null)
case "$FOUT" in *"foreign hook: netdev chain"*) ok "verify reports foreign netdev hook" ;; *) bad "foreign netdev hook not reported" ;; esac
nft delete table netdev e2e_foreign
"$BIN" --data-dir "$D" verify >/dev/null 2>&1 && ok "verify clean again" || bad "verify after removing foreign hook"

say "Audit chain"
"$BIN" --data-dir "$D" audit-verify >/dev/null 2>&1 && ok "audit hash chain intact" || bad "audit chain"

printf '\nRESULT: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
