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
    ip_quiet(&["netns", "del", &ns_name(index)]).await;
}

async fn setup_probe(index: u8) -> Result<()> {
    teardown_probe(index).await;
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
    Ok(())
}

async fn teardown_canary() {
    ip_quiet(&["link", "del", "stcv"]).await;
    ip_quiet(&["link", "del", CANARY_BRIDGE]).await;
    ip_quiet(&["netns", "del", CANARY_NS]).await;
}

/// A fake second workspace on its own `stbr*` bridge with a TCP listener.
async fn setup_canary(self_exe: &str) -> Result<tokio::process::Child> {
    teardown_canary().await;
    ip(&["link", "add", CANARY_BRIDGE, "type", "bridge"]).await?;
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
    let child = tokio::process::Command::new("ip")
        .args(["netns", "exec", CANARY_NS, self_exe, "canary-listen", "--port", &CANARY_PORT.to_string(), "--seconds", "30"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("start canary listener")?;
    Ok(child)
}

/// Body of `sterile-core canary-listen` (inside the canary namespace).
pub fn canary_listen(port: u16, seconds: u64) -> Result<()> {
    let l = TcpListener::bind(("0.0.0.0", port))?;
    l.set_nonblocking(true)?;
    let end = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < end {
        if let Ok((mut s, _)) = l.accept() {
            let _ = s.write_all(b"canary\n");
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

pub async fn run_probe(index: u8, policy: &Policy, cfg: &ProbeConfig, self_exe: &str) -> Result<ProbeReport> {
    let started = Instant::now();
    let bridge = netpolicy::bridge_name(index);
    let gw = netpolicy::gateway(index);
    let t = Duration::from_millis(cfg.timeout_ms);
    let mut checks = Vec::new();

    if cmd::run("ip", &["link", "show", &bridge], None, cmd::SHORT).await.map(|o| !o.ok()).unwrap_or(true) {
        return Err(anyhow!("bridge {bridge} does not exist — workspace network is not active"));
    }

    // Host-side canaries on the workspace gateway address.
    let host_tcp_l = TcpListener::bind((gw, 0)).context("bind host TCP canary on gateway")?;
    let host_tcp_addr = match host_tcp_l.local_addr()? {
        SocketAddr::V4(a) => a,
        _ => unreachable!(),
    };
    host_tcp_l.set_nonblocking(true)?;
    let host_udp_s = UdpSocket::bind((gw, 0)).context("bind host UDP canary")?;
    let host_udp_addr = match host_udp_s.local_addr()? {
        SocketAddr::V4(a) => a,
        _ => unreachable!(),
    };
    host_udp_s.set_nonblocking(true)?;
    let tcp_seen = Arc::new(AtomicBool::new(false));
    let udp_seen = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let watcher = {
        let (ts, us, st) = (tcp_seen.clone(), udp_seen.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            while !st.load(Ordering::Relaxed) {
                if host_tcp_l.accept().is_ok() {
                    ts.store(true, Ordering::Relaxed);
                }
                if host_udp_s.recv_from(&mut buf).is_ok() {
                    us.store(true, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
    };

    let mut canary = setup_canary(self_exe).await;
    setup_probe(index).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Plan targets
    let deny_tcp = cfg.deny_canaries_tcp.iter().copied().find(|a| !policy.allows(*a.ip(), Proto::Tcp, a.port()));
    let deny_dns = cfg.deny_canaries_dns.iter().copied().find(|a| !policy.allows(*a.ip(), Proto::Udp, a.port()));
    let allowed: Vec<(netpolicy::EgressRule, SocketAddrV4)> = policy.egress.iter().take(4).map(|r| (r.clone(), sample_target(r))).collect();

    let mut spec =
        WorkerSpec { tcp: vec![host_tcp_addr, SocketAddrV4::new(CANARY_IP, CANARY_PORT)], udp: vec![], timeout_ms: cfg.timeout_ms };
    spec.udp.push(UdpProbe { to: host_udp_addr, payload_hex: hex::encode(b"sterile-probe"), expect_reply: false });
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
            .await;

    // Host baselines (in parallel with nothing else running in the probe ns now)
    let canary_alive = host_tcp(SocketAddrV4::new(CANARY_IP, CANARY_PORT), t).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    stop.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    teardown_probe(index).await;
    if let Ok(c) = canary.as_mut() {
        let _ = c.kill().await;
    }
    teardown_canary().await;

    let out = out?;
    if !out.ok() {
        return Err(anyhow!("probe worker failed: {}", out.stderr.trim()));
    }
    let res: WorkerResult = serde_json::from_str(out.stdout.trim()).context("probe worker output")?;
    let tcp_res = |a: SocketAddrV4| res.tcp.iter().find(|(x, _, _)| *x == a).map(|(_, ok, d)| (*ok, d.clone()));
    let udp_res = |a: SocketAddrV4| res.udp.iter().find(|(x, _, _)| *x == a).map(|(_, ok, d)| (*ok, d.clone()));

    // 1. workspace → host (TCP)
    let (ok, d) = tcp_res(host_tcp_addr).unwrap_or((true, "missing".into()));
    let seen = tcp_seen.load(Ordering::Relaxed);
    checks.push(Check {
        name: "Workspace → host (TCP)".into(),
        target: host_tcp_addr.to_string(),
        expect: "blocked".into(),
        verdict: if ok || seen { Verdict::Fail } else { Verdict::Pass },
        detail: format!("probe: {d}; listener saw connection: {seen}"),
    });
    // 2. workspace → host (UDP)
    let seen = udp_seen.load(Ordering::Relaxed);
    checks.push(Check {
        name: "Workspace → host (UDP)".into(),
        target: host_udp_addr.to_string(),
        expect: "blocked".into(),
        verdict: if seen { Verdict::Fail } else { Verdict::Pass },
        detail: format!("datagram received by host listener: {seen}"),
    });
    // 3. inter-workspace
    let ca = SocketAddrV4::new(CANARY_IP, CANARY_PORT);
    let (ok, d) = tcp_res(ca).unwrap_or((true, "missing".into()));
    checks.push(Check {
        name: "Workspace → other workspace".into(),
        target: ca.to_string(),
        expect: "blocked".into(),
        verdict: match (ok, canary_alive) {
            (true, _) => Verdict::Fail,
            (false, true) => Verdict::Pass,
            (false, false) => Verdict::Inconclusive,
        },
        detail: format!("probe: {d}; canary reachable from host: {canary_alive}"),
    });
    // 4. denied internet TCP
    match deny_tcp {
        Some(a) => {
            let (ok, d) = tcp_res(a).unwrap_or((true, "missing".into()));
            let host = host_tcp(a, t).await;
            checks.push(Check {
                name: "Non-allowlisted egress (TCP)".into(),
                target: a.to_string(),
                expect: "blocked".into(),
                verdict: match (ok, host) {
                    (true, _) => Verdict::Fail,
                    (false, true) => Verdict::Pass,
                    (false, false) => Verdict::Inconclusive,
                },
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
    // 5. denied DNS / UDP
    match deny_dns {
        Some(a) => {
            let (ok, d) = udp_res(a).unwrap_or((true, "missing".into()));
            let host = host_udp(UdpProbe { to: a, payload_hex: dns_query_hex(), expect_reply: true }, t).await;
            checks.push(Check {
                name: "Non-allowlisted egress (UDP/DNS)".into(),
                target: a.to_string(),
                expect: "blocked".into(),
                verdict: match (ok, host) {
                    (true, _) => Verdict::Fail,
                    (false, true) => Verdict::Pass,
                    (false, false) => Verdict::Inconclusive,
                },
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
    // 6. allowed targets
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

    let ok = checks.iter().all(|c| c.verdict != Verdict::Fail)
        && checks.iter().filter(|c| c.expect == "blocked").any(|c| c.verdict == Verdict::Pass);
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
