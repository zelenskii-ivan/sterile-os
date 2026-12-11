#!/usr/bin/env python3
"""STERILE OS — full-stack end-to-end test with a real KVM guest.

Runs against an installed system (install.sh + sterile-core.service):
  API → create workspace → policy → start (gated by probe) → log in to the guest
  over the serial console → test the network FROM INSIDE the guest → watchdog
  drift test → delete → audit chain.

Requires root, /dev/kvm, `pip install pexpect`. Usage: sudo python3 tests/vm/vm_e2e.py
"""
import json
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request

import pexpect

API = "http://127.0.0.1:8737"
TOKEN = open("/var/lib/sterile/api.token").read().strip()
WS = "ci"
RESULTS = []


def log(msg):
    print(msg, flush=True)


def check(name, ok, detail=""):
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail})
    log(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f" — {detail}" if detail else ""))


def api(method, path, body=None, expect_ok=True):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        data = json.loads(e.read() or b"null")
        if expect_ok:
            raise RuntimeError(f"{method} {path} → {e.code}: {data}")
        return e.code, data


def sh(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def listener(addr, port, seen):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(8)
    s.settimeout(1)
    while not seen.get("stop"):
        try:
            c, peer = s.accept()
            seen.setdefault("peers", []).append(peer[0])
            c.close()
        except socket.timeout:
            pass
    s.close()


class Guest:
    def __init__(self, password):
        self.c = pexpect.spawn("virsh", ["-c", "qemu:///system", "console", f"sterile-{WS}", "--force"],
                               encoding="utf-8", timeout=30, codec_errors="replace")
        self.c.logfile_read = open("/tmp/guest-console.log", "a", buffering=1)
        deadline = time.time() + 420
        while time.time() < deadline:
            self.c.sendline("")
            i = self.c.expect([r"login:", pexpect.TIMEOUT], timeout=15)
            if i == 0:
                break
        else:
            print("---- guest serial console (tail) ----")
            print(open("/tmp/guest-console.log", errors="replace").read()[-6000:])
            raise RuntimeError("no login prompt on serial console")
        self.c.sendline("sterile")
        self.c.expect(r"[Pp]assword:", timeout=30)
        self.c.sendline(password)
        self.c.expect(r"\$ ", timeout=60)
        self.c.sendline("export PS1='STX> '; stty -echo")
        self.c.expect("STX> ")

    def rc(self, cmd, timeout=40):
        self.c.sendline(f"{cmd}; echo __RC=$?__")
        self.c.expect(r"__RC=(\d+)__", timeout=timeout)
        code = int(self.c.match.group(1))
        out = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", self.c.before)  # strip colours / bracketed-paste codes
        self.c.expect("STX> ")
        return code, out


def tcp_from_guest(g, ip, port):
    code, _ = g.rc(f"timeout 5 bash -c 'exec 3<>/dev/tcp/{ip}/{port}'")
    return code == 0


def main():
    log("== Platform")
    _, hw = api("GET", "/api/hardware")
    kvm = next(c for c in hw["checks"] if c["id"] == "kvm")
    check("Hardware page reports KVM available", kvm["status"] == "ok", kvm["detail"])
    _, net = api("GET", "/api/network")
    check("Kernel ruleset matches expected at start", net["static"]["ok"], str(net["static"]["differences"]))

    log("== Create workspace")
    _, created = api("POST", "/api/workspaces", {"name": WS, "vcpus": 2, "memory_mib": 2048, "disk_gib": 10})
    password = created["console_password"]
    check("Workspace created, one-time password returned", len(password) == 20)
    dumpxml = sh("virsh", "-c", "qemu:///system", "dumpxml", f"sterile-{WS}").stdout
    check("Domain defined with no host passthrough devices",
          all(x not in dumpxml for x in ("<filesystem", "<hostdev", "<graphics", "<redirdev", "<sound")))
    check("AppArmor/sVirt label configured", "<seclabel" in dumpxml or "apparmor" in sh("virsh", "-c", "qemu:///system", "capabilities").stdout)

    log("== Policy: DNS via 9.9.9.9 + HTTPS to 1.1.1.1 only")
    policy = {"egress": [
        {"dest": "9.9.9.9/32", "proto": "udp", "port_from": 53, "port_to": 53, "note": "DNS"},
        {"dest": "9.9.9.9/32", "proto": "tcp", "port_from": 53, "port_to": 53, "note": "DNS"},
        {"dest": "1.1.1.1/32", "proto": "tcp", "port_from": 443, "port_to": 443, "note": "HTTPS"},
    ]}
    _, pr = api("PUT", f"/api/workspaces/{WS}/policy", policy)
    check("Policy applied and verified in kernel", pr["static"]["ok"])

    log("== Start (gated by static verification + active probe)")
    _, st = api("POST", f"/api/workspaces/{WS}/start")
    probe = st["probe"]
    for c in probe["checks"]:
        log(f"     probe {c['verdict'].upper():12} {c['name']} → {c['target']} | {c['detail']}")
    check("Start gate: probe ok before boot", probe["ok"])
    state = sh("virsh", "-c", "qemu:///system", "domstate", f"sterile-{WS}").stdout.strip()
    check("VM running after gated start", state == "running", state)

    # host-side listeners: on the workspace gateway and on all host addresses
    seen_gw, seen_any = {}, {}
    threading.Thread(target=listener, args=("10.77.0.1", 2222, seen_gw), daemon=True).start()
    threading.Thread(target=listener, args=("0.0.0.0", 2223, seen_any), daemon=True).start()
    host_ip = sh("ip", "route", "get", "1.1.1.1").stdout.split(" src ")[1].split()[0]

    log("== Log in to the guest over the serial console")
    g = Guest(password)
    check("Guest booted and accepted the one-time password", True)
    code, out = g.rc("ip -c=never -4 -o addr show scope global")
    check("Guest got its DHCP address 10.77.0.10", "10.77.0.10/" in out, out.strip().splitlines()[-1] if out.strip() else "")

    log("== Network tests FROM INSIDE the guest")
    check("Allowed: 1.1.1.1:443", tcp_from_guest(g, "1.1.1.1", 443))
    check("Denied: 1.1.1.1:80 (same host, other port)", not tcp_from_guest(g, "1.1.1.1", 80))
    check("Denied: 8.8.8.8:443 (not allowlisted)", not tcp_from_guest(g, "8.8.8.8", 443))
    check("Denied: 169.254.169.254:80 (cloud metadata)", not tcp_from_guest(g, "169.254.169.254", 80))
    check("Denied: host service on gateway 10.77.0.1:2222", not tcp_from_guest(g, "10.77.0.1", 2222) and not seen_gw.get("peers"))
    check(f"Denied: host service on host IP {host_ip}:2223", not tcp_from_guest(g, host_ip, 2223) and not seen_any.get("peers"))
    check("Denied: STERILE API 10.77.0.1:8737", not tcp_from_guest(g, "10.77.0.1", 8737))
    code, out = g.rc("getent hosts example.com", timeout=30)
    check("DNS through allowlisted 9.9.9.9 works", code == 0, out.strip()[-80:])
    code, out = g.rc("(resolvectl dns 2>/dev/null; grep nameserver /etc/resolv.conf) | tr '\\n' ' '")
    check("Guest resolver is the allowlisted 9.9.9.9 (from DHCP)", "9.9.9.9" in out, out.strip()[-80:])
    code, out = g.rc("sudo ip addr add 10.77.0.99/24 dev $(ip -o -4 route show default | awk '{print $5}'); "
                     "curl -s -o /dev/null -m 6 --interface 10.77.0.99 https://1.1.1.1/; echo curl=$?; "
                     "sudo ip addr del 10.77.0.99/24 dev $(ip -o -4 route show default | awk '{print $5}')", timeout=40)
    m = re.search(r"curl=(\d+)", out)
    check("Guest with root cannot use a spoofed source IP (nwfilter clean-traffic)", bool(m) and m.group(1) != "0", out.strip()[-60:])
    code, out = g.rc("curl -s -o /dev/null -m 6 -w '%{http_code}' https://1.1.1.1/; echo")
    check("Allowed HTTPS still works from the real address afterwards", re.search(r"\b(200|301|302|403)\b", out) is not None, out.strip()[-40:])
    code, out = g.rc("ls /dev/vd* /dev/sr* 2>/dev/null | tr '\\n' ' '; ls /sys/bus/usb/devices 2>/dev/null | wc -l")
    check("Guest sees only its own disk + seed, no USB devices", "vda" in out and out.strip().endswith("0"), out.strip()[-80:])

    log("== Policy change cuts access live")
    api("PUT", f"/api/workspaces/{WS}/policy", {"egress": policy["egress"][:2]})
    check("After removing HTTPS rule: 1.1.1.1:443 denied", not tcp_from_guest(g, "1.1.1.1", 443))

    log("== Watchdog: external tampering (dormant table)")
    t0 = time.time()
    sh("nft", "add", "table", "inet", "sterile", "{ flags dormant; }")
    while time.time() - t0 < 20 and "dormant" in sh("nft", "list", "table", "inet", "sterile").stdout:
        time.sleep(0.05)
    dt = time.time() - t0
    check("Event-driven watchdog restored the table in < 3 s", dt < 3, f"{dt:.2f} s")
    time.sleep(3)
    _, events = api("GET", "/api/audit?limit=50")
    kinds = [e["kind"] for e in events]
    check("Watchdog detected drift", "network.drift_detected" in kinds)
    check("Watchdog restored the ruleset", "network.restored" in kinds)
    restored = next((e for e in events if e["kind"] == "network.restored"), {})
    check("Running VM was paused during restore", restored.get("detail", {}).get("paused", 0) >= 1, str(restored.get("detail")))
    check("Conntrack state from the unfiltered window was flushed", restored.get("detail", {}).get("conntrack_flushed") is True)
    _, net = api("GET", "/api/network")
    check("Kernel ruleset matches again", net["static"]["ok"])
    state = sh("virsh", "-c", "qemu:///system", "domstate", f"sterile-{WS}").stdout.strip()
    check("VM resumed after verified restore", state == "running", state)
    check("Guest still isolated after restore: 8.8.8.8:443 denied", not tcp_from_guest(g, "8.8.8.8", 443))

    log("== nwfilter and libvirt hook")
    nb = sh("virsh", "-c", "qemu:///system", "nwfilter-binding-list").stdout
    check("clean-traffic nwfilter binding is active for the guest NIC", "clean-traffic" in nb, nb.strip().splitlines()[-1] if nb.strip() else "")
    api("POST", "/api/workspaces", {"name": "hk", "vcpus": 1, "memory_mib": 512, "disk_gib": 5})
    sh("systemctl", "stop", "sterile-core")
    sh("nft", "delete", "table", "inet", "sterile")
    r = sh("virsh", "-c", "qemu:///system", "net-start", "sterile-hk")
    check("libvirt hook refuses to start a workspace network without a verified ruleset", r.returncode != 0, (r.stderr or r.stdout).strip()[-90:])
    sh("systemctl", "start", "sterile-core")
    time.sleep(3)
    _, net = api("GET", "/api/network")
    check("Core restores the ruleset on start", net["static"]["ok"])
    api("DELETE", "/api/workspaces/hk")

    log("== Browser login via one-time ticket")
    _, t = api("POST", "/api/session/ticket")
    req = urllib.request.Request(API + "/api/session/redeem", method="POST", data=json.dumps({"ticket": t["ticket"]}).encode(),
                                 headers={"Content-Type": "application/json"})
    sess = json.loads(urllib.request.urlopen(req).read())["token"]
    try:
        urllib.request.urlopen(urllib.request.Request(API + "/api/session/redeem", method="POST",
                               data=json.dumps({"ticket": t["ticket"]}).encode(), headers={"Content-Type": "application/json"}))
        reused = True
    except urllib.error.HTTPError:
        reused = False
    st = urllib.request.urlopen(urllib.request.Request(API + "/api/status", headers={"Authorization": f"Bearer {sess}"})).status
    check("Ticket redeems once into a working session", st == 200 and not reused)

    log("== Delete")
    g.c.close()
    api("POST", f"/api/workspaces/{WS}/stop", {"force": True})
    api("DELETE", f"/api/workspaces/{WS}")
    gone = sh("virsh", "-c", "qemu:///system", "dominfo", f"sterile-{WS}").returncode != 0
    netgone = sh("virsh", "-c", "qemu:///system", "net-info", f"sterile-{WS}").returncode != 0
    disk = sh("ls", "/var/lib/libvirt/images/sterile/").stdout.split()
    check("Domain, network and disk removed", gone and netgone and f"ws-{WS}" not in disk, str(disk))
    _, chain = api("GET", "/api/audit/verify")
    check("Audit hash chain intact", chain["ok"], f"{chain['records']} records")

    seen_gw["stop"] = seen_any["stop"] = True
    failed = [r for r in RESULTS if not r["ok"]]
    json.dump(RESULTS, open("/tmp/vm-e2e-results.json", "w"), ensure_ascii=False, indent=2)
    log(f"\nRESULT: {len(RESULTS) - len(failed)} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
