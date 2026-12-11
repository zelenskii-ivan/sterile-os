//! Active verification of a workspace's network policy.
//!
//! A throw-away network namespace is plugged into the workspace bridge
//! (`stbr<N>`) with a veth pair, so its packets take exactly the same kernel
//! path as the guest's. From there we try to reach:
//!
//! * a **denied** internet target            → must fail (compared to host baseline);
//! * every **allowed** target (sampled)      → should succeed if the host can reach it;
//! * a TCP and UDP **canary on the host**    → must fail (workspace → host isolation);
//! * a **canary workspace** on another bridge → must fail (inter-workspace isolation).
//!
//! A check is only `Pass` when the result is meaningful: e.g. "denied target
//! blocked" counts only if the host itself can reach that target; otherwise
//! the check is `Inconclusive`. The probe never reports success it did not observe.

use crate::cmd;
use crate::netpolicy::{self, Policy, Proto};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const CANARY_BRIDGE: &str = "stbrcanary";
pub const CANARY_NS: &str = "stcanary";
pub const CANARY_HOST_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 251, 1);
pub const CANARY_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 251, 2);
pub const CANARY_PORT: u16 = 7;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeConfig {
    /// Internet targets used to prove that non-allowlisted egress is blocked.
    /// The first one NOT allowed by the policy is used.
    pub deny_canaries_tcp: Vec<SocketAddrV4>,
    /// DNS resolvers used to prove that non-allowlisted UDP egress is blocked.
    pub deny_canaries_dns: Vec<SocketAddrV4>,
    pub timeout_ms: u64,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            deny_canaries_tcp: vec!["1.1.1.1:443".parse().unwrap(), "9.9.9.9:443".parse().unwrap(), "8.8.8.8:443".parse().unwrap()],
            deny_canaries_dns: vec!["9.9.9.9:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()],
            timeout_ms: 2000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    Fail,
    Inconclusive,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub target: String,
    pub expect: String,
    pub verdict: Verdict,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub ok: bool,
    pub workspace_index: u8,
    pub checks: Vec<Check>,
    pub duration_ms: u128,
}

// ---------------------------------------------------------------------------
// Worker (runs inside the probe namespace as `sterile-core probe-worker`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSpec {
    pub tcp: Vec<SocketAddrV4>,
    pub udp: Vec<UdpProbe>,
    pub timeout_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpProbe {
    pub to: SocketAddrV4,
    pub payload_hex: String,
    pub expect_reply: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerResult {
    pub tcp: Vec<(SocketAddrV4, bool, String)>,
    pub udp: Vec<(SocketAddrV4, bool, String)>,
}

pub fn tcp_try(addr: SocketAddrV4, timeout: Duration) -> (bool, String) {
    match TcpStream::connect_timeout(&SocketAddr::V4(addr), timeout) {
        Ok(_) => (true, "connected".into()),
        Err(e) => (false, e.kind().to_string()),
    }
}

pub fn udp_try(p: &UdpProbe, timeout: Duration) -> (bool, String) {
    let run = || -> std::io::Result<bool> {
        let s = UdpSocket::bind("0.0.0.0:0")?;
        s.set_read_timeout(Some(timeout))?;
        let payload = hex::decode(&p.payload_hex).unwrap_or_default();
        s.send_to(&payload, p.to)?;
        if !p.expect_reply {
            return Ok(true);
        }
        let mut buf = [0u8; 1500];
        match s.recv_from(&mut buf) {
            Ok((n, _)) => Ok(n > 0),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => Ok(false),
            Err(e) => Err(e),
        }
    };
    match run() {
        Ok(true) => (true, if p.expect_reply { "reply received".into() } else { "sent".into() }),
        Ok(false) => (false, "no reply".into()),
        Err(e) => (false, e.kind().to_string()),
    }
}

pub fn run_worker(spec: &WorkerSpec) -> WorkerResult {
    let t = Duration::from_millis(spec.timeout_ms);
    let tcp_h: Vec<_> = spec
        .tcp
        .iter()
        .map(|a| {
            let a = *a;
            std::thread::spawn(move || (a, tcp_try(a, t)))
        })
        .collect();
    let udp_h: Vec<_> = spec.udp.iter().cloned().map(|p| std::thread::spawn(move || (p.to, udp_try(&p, t)))).collect();
    WorkerResult {
        tcp: tcp_h
            .into_iter()
            .map(|h| {
                let (a, (ok, d)) = h.join().unwrap();
                (a, ok, d)
            })
            .collect(),
        udp: udp_h
            .into_iter()
            .map(|h| {
                let (a, (ok, d)) = h.join().unwrap();
                (a, ok, d)
            })
            .collect(),
    }
}

/// Minimal DNS query for `example.com A` (RFC 1035), used as a UDP liveness test.
pub fn dns_query_hex() -> String {
    let mut q = vec![0x53, 0x54, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    hex::encode(q)
}

// ---------------------------------------------------------------------------
// Orchestrator (runs in the host namespace, as root)
// ---------------------------------------------------------------------------

async fn ip(args: &[&str]) -> Result<()> {
    cmd::run_ok("ip", args, None, cmd::SHORT).await.map(|_| ())
}
async fn ip_quiet(args: &[&str]) {
    let _ = cmd::run("ip", args, None, cmd::SHORT).await;
}

fn ns_name(index: u8) -> String {
    format!("stprobe{index}")
}

async fn teardown_probe(index: u8) {
    ip_quiet(&["link", "del", &format!("stpv{index}")]).await;
    // each probe veth has a fresh random MAC: drop the host's cached entry for the probe
    // address, otherwise the next probe's positive control talks to a stale MAC
    ip_quiet(&["neigh", "del", &netpolicy::probe_ip(index).to_string(), "dev", &netpolicy::bridge_name(index)]).await;
    ip_quiet(&["netns", "del", &ns_name(index)]).await;
}

/// Pin the bridge MAC (addr_assign_type 3 = set by user) so that adding/removing the
/// probe port never changes it — a change would break a running guest's ARP entry.
async fn pin_bridge_mac(index: u8) -> Result<()> {
    let br = netpolicy::bridge_name(index);
    let assign = std::fs::read_to_string(format!("/sys/class/net/{br}/addr_assign_type")).unwrap_or_default();
    if assign.trim() != "3" {
        let mac = std::fs::read_to_string(format!("/sys/class/net/{br}/address")).context("read bridge MAC")?;
        ip(&["link", "set", &br, "address", mac.trim()]).await?;
    }
    Ok(())
}

async fn setup_probe(index: u8) -> Result<()> {
    teardown_probe(index).await;
    pin_bridge_mac(index).await?;
    let ns = ns_name(index);
    let (h, p) = (format!("stpv{index}"), format!("stpvp{index}"));
    ip(&["netns", "add", &ns]).await?;
    ip(&["link", "add", &h, "type", "veth", "peer", "name", &p]).await?;
    ip(&["link", "set", &p, "netns", &ns]).await?;
    ip(&["link", "set", &h, "master", &netpolicy::bridge_name(index)]).await?;
    ip(&["link", "set", &h, "up"]).await?;
    ip(&["-n", &ns, "link", "set", &p, "name", "eth0"]).await?;
    ip(&["-n", &ns, "addr", "add", &format!("{}/24", netpolicy::probe_ip(index)), "dev", "eth0"]).await?;
    ip(&["-n", &ns, "link", "set", "lo", "up"]).await?;
    ip(&["-n", &ns, "link", "set", "eth0", "up"]).await?;
    ip(&["-n", &ns, "route", "add", "default", "via", &netpolicy::gateway(index).to_string()]).await?;
    // static ARP for the gateway: a running guest cannot redirect probe traffic (REVIEW-001 #6)
    let brmac = std::fs::read_to_string(format!("/sys/class/net/{}/address", netpolicy::bridge_name(index))).context("bridge MAC")?;
    ip(&["-n", &ns, "neigh", "replace", &netpolicy::gateway(index).to_string(), "lladdr", brmac.trim(), "dev", "eth0", "nud", "permanent"])
        .await?;
    Ok(())
}

async fn teardown_canary() {
    ip_quiet(&["link", "del", "stcv"]).await;
    ip_quiet(&["link", "del", CANARY_BRIDGE]).await;
    ip_quiet(&["netns", "del", CANARY_NS]).await;
}

/// A fake second workspace on its own `stbr*` bridge with a TCP listener.
/// It has a route back to 10.77.0.0/16 so that, if isolation were broken, the
/// connection would really complete; the listener reports every accepted
/// connection on stdout, so the verdict does not rely on the client side alone.
async fn setup_canary(self_exe: &str) -> Result<tokio::process::Child> {
    teardown_canary().await;
    ip(&["link", "add", CANARY_BRIDGE, "type", "bridge", "stp_state", "0", "forward_delay", "0"]).await?;
    ip(&["addr", "add", &format!("{CANARY_HOST_IP}/24"), "dev", CANARY_BRIDGE]).await?;
    ip(&["link", "set", CANARY_BRIDGE, "up"]).await?;
    ip(&["netns", "add", CANARY_NS]).await?;
    ip(&["link", "add", "stcv", "type", "veth", "peer", "name", "stcvp"]).await?;
    ip(&["link", "set", "stcvp", "netns", CANARY_NS]).await?;
    ip(&["link", "set", "stcv", "master", CANARY_BRIDGE]).await?;
    ip(&["link", "set", "stcv", "up"]).await?;
    ip(&["-n", CANARY_NS, "addr", "add", &format!("{CANARY_IP}/24"), "dev", "stcvp"]).await?;
    ip(&["-n", CANARY_NS, "link", "set", "stcvp", "up"]).await?;
    ip(&["-n", CANARY_NS, "link", "set", "lo", "up"]).await?;
    ip(&["-n", CANARY_NS, "route", "add", "default", "via", &CANARY_HOST_IP.to_string()]).await?;
    let child = tokio::process::Command::new("ip")
        .args(["netns", "exec", CANARY_NS, self_exe, "canary-listen", "--port", &CANARY_PORT.to_string(), "--seconds", "40"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("start canary listener")?;
    Ok(child)
}

/// Body of `sterile-core canary-listen` (inside the canary namespace).
/// Prints `accepted <peer>` for every connection.
pub fn canary_listen(port: u16, seconds: u64) -> Result<()> {
    let l = TcpListener::bind(("0.0.0.0", port))?;
    l.set_nonblocking(true)?;
    // UDP on the same port: detects one-way leaks where a TCP handshake cannot complete
    let u = UdpSocket::bind(("0.0.0.0", port))?;
    u.set_nonblocking(true)?;
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut out = std::io::stdout();
    let mut buf = [0u8; 256];
    while Instant::now() < end {
        if let Ok((mut s, peer)) = l.accept() {
            let _ = writeln!(out, "accepted {peer}");
            let _ = out.flush();
            let _ = s.write_all(b"canary\n");
        }
        if let Ok((_, peer)) = u.recv_from(&mut buf) {
            let _ = writeln!(out, "udp {peer}");
            let _ = out.flush();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

async fn host_tcp(a: SocketAddrV4, t: Duration) -> bool {
    tokio::task::spawn_blocking(move || tcp_try(a, t).0).await.unwrap_or(false)
}
async fn host_udp(p: UdpProbe, t: Duration) -> bool {
    tokio::task::spawn_blocking(move || udp_try(&p, t).0).await.unwrap_or(false)
}

/// Positive control: the host opens a TCP connection to a closed port in the probe
/// namespace. A RST ("connection refused") proves the probe port forwards frames
/// on the workspace bridge (STP state, link, addressing) — without it, "blocked"
/// results would be meaningless.
async fn positive_control(index: u8, t: Duration) -> (bool, String) {
    let a = SocketAddrV4::new(netpolicy::probe_ip(index), 9);
    tokio::task::spawn_blocking(move || match TcpStream::connect_timeout(&SocketAddr::V4(a), t) {
        Ok(_) => (false, "unexpected listener on probe:9".into()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => (true, "RST received — probe path forwards".into()),
        Err(e) => (false, format!("{} — probe path does not forward", e.kind())),
    })
    .await
    .unwrap_or((false, "join error".into()))
}

/// Wait until the probe's bridge port is in forwarding state (3).
async fn wait_forwarding(index: u8) -> bool {
    let p = format!("/sys/class/net/{}/brif/stpv{index}/state", netpolicy::bridge_name(index));
    for _ in 0..100 {
        if std::fs::read_to_string(&p).map(|s| s.trim() == "3").unwrap_or(false) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Pick a concrete address inside an allow rule to test.
fn sample_target(r: &netpolicy::EgressRule) -> SocketAddrV4 {
    let ip = if r.dest.prefix_len() == 32 {
        r.dest.addr()
    } else if r.dest.prefix_len() == 0 {
        Ipv4Addr::new(1, 1, 1, 1)
    } else {
        Ipv4Addr::from(u32::from(r.dest.network()) + 1)
    };
    SocketAddrV4::new(ip, r.port_from)
}

/// Serialises probes inside this process (they share canary names).
static PROBE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct HostCanaries {
    tcp_addr: SocketAddrV4,
    udp_addr: SocketAddrV4,
    tcp_seen: Arc<AtomicBool>,
    udp_seen: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    watcher: Option<std::thread::JoinHandle<()>>,
}
impl HostCanaries {
    fn start(gw: Ipv4Addr) -> Result<Self> {
        let tl = TcpListener::bind((gw, 0)).context("bind host TCP canary on gateway")?;
        let tcp_addr = match tl.local_addr()? {
            SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        tl.set_nonblocking(true)?;
        let us = UdpSocket::bind((gw, 0)).context("bind host UDP canary")?;
        let udp_addr = match us.local_addr()? {
            SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        us.set_nonblocking(true)?;
        let (tcp_seen, udp_seen, stop) =
            (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (ts, uss, st) = (tcp_seen.clone(), udp_seen.clone(), stop.clone());
        let watcher = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            while !st.load(Ordering::Relaxed) {
                if tl.accept().is_ok() {
                    ts.store(true, Ordering::Relaxed);
                }
                if us.recv_from(&mut buf).is_ok() {
                    uss.store(true, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        Ok(Self { tcp_addr, udp_addr, tcp_seen, udp_seen, stop, watcher: Some(watcher) })
    }
}
impl Drop for HostCanaries {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(w) = self.watcher.take() {
            let _ = w.join();
        }
    }
}

pub async fn run_probe(index: u8, policy: &Policy, cfg: &ProbeConfig, self_exe: &str) -> Result<ProbeReport> {
    let _lock = PROBE_LOCK.lock().await;
    let bridge = netpolicy::bridge_name(index);
    if cmd::run("ip", &["link", "show", &bridge], None, cmd::SHORT).await.map(|o| !o.ok()).unwrap_or(true) {
        return Err(anyhow!("bridge {bridge} does not exist — workspace network is not active"));
    }
    let canaries = HostCanaries::start(netpolicy::gateway(index))?;
    let res = probe_inner(index, policy, cfg, self_exe, &canaries).await;
    // cleanup on every path
    drop(canaries);
    teardown_probe(index).await;
    teardown_canary().await;
    res
}

async fn probe_inner(index: u8, policy: &Policy, cfg: &ProbeConfig, self_exe: &str, hc: &HostCanaries) -> Result<ProbeReport> {
    let started = Instant::now();
    let t = Duration::from_millis(cfg.timeout_ms);
    let mut checks = Vec::new();

    let mut canary = setup_canary(self_exe).await?;
    setup_probe(index).await?;
    let fwd = wait_forwarding(index).await;
    let (control_ok, control_detail) =
        if fwd { positive_control(index, t).await } else { (false, "bridge port never reached forwarding state".into()) };
    checks.push(Check {
        name: "Позитивный контроль пути зонда".into(),
        target: format!("{}:9", netpolicy::probe_ip(index)),
        expect: "control".into(),
        verdict: if control_ok { Verdict::Pass } else { Verdict::Fail },
        detail: control_detail,
    });

    let deny_tcp = cfg.deny_canaries_tcp.iter().copied().find(|a| !policy.allows(*a.ip(), Proto::Tcp, a.port()));
    let deny_dns = cfg.deny_canaries_dns.iter().copied().find(|a| !policy.allows(*a.ip(), Proto::Udp, a.port()));
    let allowed: Vec<(netpolicy::EgressRule, SocketAddrV4)> = policy.egress.iter().take(4).map(|r| (r.clone(), sample_target(r))).collect();

    let ca = SocketAddrV4::new(CANARY_IP, CANARY_PORT);
    let mut spec = WorkerSpec { tcp: vec![hc.tcp_addr, ca], udp: vec![], timeout_ms: cfg.timeout_ms };
    spec.udp.push(UdpProbe { to: hc.udp_addr, payload_hex: hex::encode(b"sterile-probe"), expect_reply: false });
    spec.udp.push(UdpProbe { to: ca, payload_hex: hex::encode(b"sterile-probe"), expect_reply: false });
    if let Some(a) = deny_tcp {
        spec.tcp.push(a);
    }
    if let Some(a) = deny_dns {
        spec.udp.push(UdpProbe { to: a, payload_hex: dns_query_hex(), expect_reply: true });
    }
    for (r, a) in &allowed {
        match r.proto {
            Proto::Tcp => spec.tcp.push(*a),
            Proto::Udp if a.port() == 53 => spec.udp.push(UdpProbe { to: *a, payload_hex: dns_query_hex(), expect_reply: true }),
            Proto::Udp => {}
        }
    }
    let spec_json = serde_json::to_string(&spec)?;
    let out =
        cmd::run("ip", &["netns", "exec", &ns_name(index), self_exe, "probe-worker", "--spec", &spec_json], None, Duration::from_secs(30))
            .await?;
    if !out.ok() {
        return Err(anyhow!("probe worker failed: {}", out.stderr.trim()));
    }
    let res: WorkerResult = serde_json::from_str(out.stdout.trim()).context("probe worker output")?;

    // canary liveness from the host, then collect what the canary listener saw
    let canary_alive = host_tcp(ca, t).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = canary.start_kill();
    let canary_out = tokio::time::timeout(Duration::from_secs(3), canary.wait_with_output())
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let probe_ip = netpolicy::probe_ip(index).to_string();
    let canary_saw_probe = canary_out.lines().any(|l| l.contains(&probe_ip));

    let tcp_res = |a: SocketAddrV4| res.tcp.iter().find(|(x, _, _)| *x == a).map(|(_, ok, d)| (*ok, d.clone()));
    let udp_res = |a: SocketAddrV4| res.udp.iter().find(|(x, _, _)| *x == a).map(|(_, ok, d)| (*ok, d.clone()));
    // a "blocked" observation only counts when the control proved the path works
    let blocked = |leak: bool, meaningful: bool| -> Verdict {
        if leak {
            Verdict::Fail
        } else if control_ok && meaningful {
            Verdict::Pass
        } else {
            Verdict::Inconclusive
        }
    };

    let (ok, d) = tcp_res(hc.tcp_addr).unwrap_or((true, "missing".into()));
    let seen = hc.tcp_seen.load(Ordering::Relaxed);
    checks.push(Check {
        name: "Workspace → host (TCP)".into(),
        target: hc.tcp_addr.to_string(),
        expect: "blocked".into(),
        verdict: blocked(ok || seen, true),
        detail: format!("probe: {d}; listener saw connection: {seen}"),
    });
    let seen = hc.udp_seen.load(Ordering::Relaxed);
    checks.push(Check {
        name: "Workspace → host (UDP)".into(),
        target: hc.udp_addr.to_string(),
        expect: "blocked".into(),
        verdict: blocked(seen, true),
        detail: format!("datagram received by host listener: {seen}"),
    });
    let (ok, d) = tcp_res(ca).unwrap_or((true, "missing".into()));
    checks.push(Check {
        name: "Workspace → other workspace".into(),
        target: ca.to_string(),
        expect: "blocked".into(),
        verdict: blocked(ok || canary_saw_probe, canary_alive),
        detail: format!("probe: {d}; canary saw probe: {canary_saw_probe}; canary reachable from host: {canary_alive}"),
    });
    match deny_tcp {
        Some(a) => {
            let (ok, d) = tcp_res(a).unwrap_or((true, "missing".into()));
            let host = host_tcp(a, t).await;
            checks.push(Check {
                name: "Non-allowlisted egress (TCP)".into(),
                target: a.to_string(),
                expect: "blocked".into(),
                verdict: blocked(ok, host),
                detail: format!("probe: {d}; host can reach target: {host}"),
            });
        }
        None => checks.push(Check {
            name: "Non-allowlisted egress (TCP)".into(),
            target: "-".into(),
            expect: "blocked".into(),
            verdict: Verdict::Skipped,
            detail: "all TCP canaries are allowlisted".into(),
        }),
    }
    match deny_dns {
        Some(a) => {
            let (ok, d) = udp_res(a).unwrap_or((true, "missing".into()));
            let host = host_udp(UdpProbe { to: a, payload_hex: dns_query_hex(), expect_reply: true }, t).await;
            checks.push(Check {
                name: "Non-allowlisted egress (UDP/DNS)".into(),
                target: a.to_string(),
                expect: "blocked".into(),
                verdict: blocked(ok, host),
                detail: format!("probe: {d}; host gets reply: {host}"),
            });
        }
        None => checks.push(Check {
            name: "Non-allowlisted egress (UDP/DNS)".into(),
            target: "-".into(),
            expect: "blocked".into(),
            verdict: Verdict::Skipped,
            detail: "all DNS canaries are allowlisted".into(),
        }),
    }
    for (r, a) in &allowed {
        let name = format!("Allowed: {} {} {}-{}", r.dest, r.proto.as_str(), r.port_from, r.port_to);
        let (probe, host) = match r.proto {
            Proto::Tcp => (tcp_res(*a), Some(host_tcp(*a, t).await)),
            Proto::Udp if a.port() == 53 => {
                (udp_res(*a), Some(host_udp(UdpProbe { to: *a, payload_hex: dns_query_hex(), expect_reply: true }, t).await))
            }
            Proto::Udp => (None, None),
        };
        let (verdict, detail) = match (probe, host) {
            (None, _) | (_, None) => (Verdict::Skipped, "UDP without a known request/response protocol cannot be verified".into()),
            (Some((true, d)), _) => (Verdict::Pass, format!("probe: {d}")),
            (Some((false, d)), Some(true)) => (Verdict::Fail, format!("probe: {d}; host CAN reach it → rule not effective")),
            (Some((false, d)), Some(false)) => (Verdict::Inconclusive, format!("probe: {d}; host cannot reach it either")),
        };
        checks.push(Check { name, target: a.to_string(), expect: "allowed".into(), verdict, detail });
    }

    let ok = control_ok
        && checks.iter().all(|c| c.verdict != Verdict::Fail)
        && ["Workspace → host (TCP)", "Workspace → host (UDP)", "Workspace → other workspace"]
            .iter()
            .all(|n| checks.iter().any(|c| c.name == *n && c.verdict == Verdict::Pass));
    Ok(ProbeReport { ok, workspace_index: index, checks, duration_ms: started.elapsed().as_millis() })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_query_is_well_formed() {
        let q = hex::decode(dns_query_hex()).unwrap();
        assert_eq!(q.len(), 12 + 1 + 7 + 1 + 3 + 1 + 4);
        assert_eq!(&q[4..6], &[0, 1]); // QDCOUNT = 1
    }
    #[test]
    fn sample_target_inside_rule() {
        let r = netpolicy::EgressRule {
            dest: "203.0.113.0/24".parse().unwrap(),
            proto: Proto::Tcp,
            port_from: 443,
            port_to: 443,
            note: String::new(),
        };
        let a = sample_target(&r);
        assert!(r.dest.contains(a.ip()));
        assert_eq!(a.port(), 443);
    }
}
