//! STERILE Connector — network policy model and nftables rendering.
//!
//! Design (docs/adr/0001-network-policy.md):
//! * one nftables table `inet sterile`, owned exclusively by STERILE Core;
//! * every workspace gets a dedicated bridge `stbr<N>` and subnet 10.77.N.0/24;
//! * traffic *from* any `stbr*` interface is denied unless an explicit allow rule
//!   matches; the deny is a `drop` in a base chain, which is final in nftables no
//!   matter what other tables (libvirt, docker, firewalld) accept;
//! * egress is evaluated **statelessly** (each packet against the allowlist), so
//!   removing a rule cuts existing flows without needing conntrack flushes;
//! * the table persists in the kernel if Core crashes → fail-closed;
//!   `sterile-netguard.service` loads the empty (deny-all) table at boot before libvirtd;
//! * IPv6 from workspaces is dropped entirely in v0.1.

use anyhow::{bail, Result};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const TABLE: &str = "sterile";
pub const BRIDGE_PREFIX: &str = "stbr";
pub const MAX_WORKSPACES: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRule {
    pub dest: Ipv4Net,
    pub proto: Proto,
    pub port_from: u16,
    pub port_to: u16,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub egress: Vec<EgressRule>,
}

#[derive(Debug, Clone)]
pub struct WorkspaceNet {
    pub index: u8,
    pub policy: Policy,
}

pub fn bridge_name(index: u8) -> String {
    format!("{BRIDGE_PREFIX}{index}")
}
pub fn subnet(index: u8) -> Ipv4Net {
    Ipv4Net::new(Ipv4Addr::new(10, 77, index, 0), 24).unwrap()
}
pub fn gateway(index: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, index, 1)
}
pub fn guest_ip(index: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, index, 10)
}
pub fn probe_ip(index: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, index, 250)
}
pub fn sterile_range() -> Ipv4Net {
    "10.77.0.0/16".parse().unwrap()
}

/// Destinations that are never reachable through a generic rule.
/// A rule may still *explicitly* target a private LAN range (e.g. a local NAS);
/// such rules are rendered before the guard. Loopback, link-local (cloud metadata
/// 169.254.169.254), multicast, broadcast and the STERILE range itself are never allowed.
fn hard_forbidden() -> Vec<Ipv4Net> {
    ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "10.77.0.0/16"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect()
}
fn private_ranges() -> Vec<Ipv4Net> {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"].iter().map(|s| s.parse().unwrap()).collect()
}

fn overlaps(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

impl EgressRule {
    pub fn validate(&self) -> Result<()> {
        if self.port_from == 0 || self.port_to < self.port_from {
            bail!("invalid port range {}-{}", self.port_from, self.port_to);
        }
        if self.dest != self.dest.trunc() {
            bail!("destination {} has host bits set; use {}", self.dest, self.dest.trunc());
        }
        for f in hard_forbidden() {
            if f.contains(&self.dest.network()) && f.prefix_len() <= self.dest.prefix_len() {
                bail!("destination {} lies inside forbidden range {}", self.dest, f);
            }
        }
        if self.note.len() > 200 || self.note.chars().any(|c| c.is_control()) {
            bail!("note too long or contains control characters");
        }
        Ok(())
    }

    /// Explicit LAN rule: destination fully inside a private range.
    fn is_explicit_private(&self) -> bool {
        private_ranges().iter().any(|p| p.contains(&self.dest.network()) && p.prefix_len() <= self.dest.prefix_len())
    }

    fn render(&self) -> String {
        let ports =
            if self.port_from == self.port_to { self.port_from.to_string() } else { format!("{}-{}", self.port_from, self.port_to) };
        format!("ip daddr {} {} dport {} accept", self.dest, self.proto.as_str(), ports)
    }
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        if self.egress.len() > 256 {
            bail!("too many rules (max 256)");
        }
        for r in &self.egress {
            r.validate()?;
        }
        Ok(())
    }

    /// Does a TCP/UDP packet to `ip:port` match an allow rule (after guards)?
    /// Mirrors the rendered rule order exactly; used to choose probe targets
    /// and in unit tests.
    pub fn allows(&self, ip: Ipv4Addr, proto: Proto, port: u16) -> bool {
        let host = Ipv4Net::new(ip, 32).unwrap();
        if hard_forbidden().iter().any(|f| f.contains(&ip)) {
            return false;
        }
        let matches = |r: &EgressRule| r.proto == proto && r.dest.contains(&ip) && (r.port_from..=r.port_to).contains(&port);
        if self.egress.iter().filter(|r| r.is_explicit_private()).any(&matches) {
            return true;
        }
        if private_ranges().iter().any(|p| overlaps(p, &host)) {
            return false;
        }
        self.egress.iter().filter(|r| !r.is_explicit_private()).any(&matches)
    }
}

fn set_literal(nets: &[Ipv4Net]) -> String {
    let items: Vec<String> = nets.iter().map(|n| n.to_string()).collect();
    format!("{{ {} }}", items.join(", "))
}

/// Render the complete table definition (without the delete prologue).
pub fn render_table(table: &str, workspaces: &[WorkspaceNet]) -> String {
    let mut ws: Vec<&WorkspaceNet> = workspaces.iter().collect();
    ws.sort_by_key(|w| w.index);
    let mut s = String::new();
    let _ = writeln!(s, "table inet {table} {{");

    // --- forward hook ---------------------------------------------------
    s.push_str("  chain forward {\n    type filter hook forward priority -50; policy accept;\n");
    let _ = writeln!(s, "    iifname \"{BRIDGE_PREFIX}*\" jump ws_egress");
    let _ = writeln!(s, "    oifname \"{BRIDGE_PREFIX}*\" jump ws_ingress");
    s.push_str("  }\n");

    // traffic towards a workspace: only replies to flows the workspace opened
    s.push_str("  chain ws_ingress {\n    ct state established,related accept\n    counter drop\n  }\n");

    // dispatch per bridge; unknown stbr* bridge → drop
    s.push_str("  chain ws_egress {\n");
    for w in &ws {
        let _ = writeln!(s, "    iifname \"{}\" jump ws{}", bridge_name(w.index), w.index);
    }
    s.push_str("    counter drop\n  }\n");

    for w in &ws {
        let _ = writeln!(s, "  chain ws{} {{", w.index);
        let _ = writeln!(s, "    oifname \"{BRIDGE_PREFIX}*\" drop");
        s.push_str("    meta nfproto ipv6 drop\n");
        // anti-spoofing: only the workspace's own subnet may leave the bridge
        let _ = writeln!(s, "    ip saddr != {} drop", subnet(w.index));
        let _ = writeln!(s, "    ip daddr {} drop", set_literal(&hard_forbidden()));
        for r in w.policy.egress.iter().filter(|r| r.is_explicit_private()) {
            let _ = writeln!(s, "    {}", r.render());
        }
        let _ = writeln!(s, "    ip daddr {} drop", set_literal(&private_ranges()));
        for r in w.policy.egress.iter().filter(|r| !r.is_explicit_private()) {
            let _ = writeln!(s, "    {}", r.render());
        }
        s.push_str("    counter drop\n  }\n");
    }

    // --- input hook: workspace → host --------------------------------------
    s.push_str("  chain input {\n    type filter hook input priority -50; policy accept;\n");
    let _ = writeln!(s, "    iifname \"{BRIDGE_PREFIX}*\" jump ws_input");
    s.push_str("  }\n");
    s.push_str("  chain ws_input {\n");
    for w in &ws {
        let _ = writeln!(s, "    iifname \"{}\" jump ws{}_in", bridge_name(w.index), w.index);
    }
    // probe canary ("fake other workspace"): only replies to host-initiated flows, own subnet only
    let _ = writeln!(s, "    iifname \"{BRIDGE_PREFIX}canary\" ip saddr 10.77.251.0/24 ct state established accept");
    s.push_str("    counter drop\n  }\n");
    // Per-workspace host input: anti-spoofing BEFORE conntrack, so a guest cannot
    // forge packets into the host's own flows (conntrack tuples ignore interfaces).
    for w in &ws {
        let _ = writeln!(s, "  chain ws{}_in {{", w.index);
        s.push_str("    meta nfproto ipv6 drop\n");
        // DHCPDISCOVER/REQUEST before the guest has an address
        s.push_str("    ip saddr 0.0.0.0 ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept\n");
        let _ = writeln!(s, "    ip saddr != {} drop", subnet(w.index));
        let _ = writeln!(s, "    ip daddr {{ {}, 255.255.255.255 }} udp sport 68 udp dport 67 accept", gateway(w.index));
        s.push_str("    ct state established accept\n");
        s.push_str("    counter drop\n  }\n");
    }

    // --- NAT for allowed egress --------------------------------------------
    s.push_str("  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n");
    let _ = writeln!(s, "    ip saddr {} oifname != \"{BRIDGE_PREFIX}*\" masquerade", sterile_range());
    s.push_str("  }\n");

    s.push_str("}\n");
    s
}

/// Atomic replacement script for `nft -f -`: create-if-missing, delete, redefine —
/// executed by the kernel as one transaction.
pub fn render_apply_script(workspaces: &[WorkspaceNet]) -> String {
    format!("table inet {TABLE} {{}}\ndelete table inet {TABLE}\n{}", render_table(TABLE, workspaces))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(dest: &str, proto: Proto, p: u16) -> EgressRule {
        EgressRule { dest: dest.parse().unwrap(), proto, port_from: p, port_to: p, note: String::new() }
    }

    #[test]
    fn default_policy_denies_everything() {
        let p = Policy::default();
        assert!(!p.allows("1.1.1.1".parse().unwrap(), Proto::Tcp, 443));
        assert!(!p.allows("192.168.1.1".parse().unwrap(), Proto::Tcp, 80));
    }

    #[test]
    fn allow_rule_is_scoped_by_ip_proto_port() {
        let p = Policy { egress: vec![rule("203.0.113.0/24", Proto::Tcp, 443)] };
        assert!(p.allows("203.0.113.7".parse().unwrap(), Proto::Tcp, 443));
        assert!(!p.allows("203.0.113.7".parse().unwrap(), Proto::Udp, 443));
        assert!(!p.allows("203.0.113.7".parse().unwrap(), Proto::Tcp, 80));
        assert!(!p.allows("198.51.100.1".parse().unwrap(), Proto::Tcp, 443));
    }

    #[test]
    fn wildcard_internet_rule_does_not_open_lan_or_metadata() {
        let p = Policy { egress: vec![rule("0.0.0.0/0", Proto::Tcp, 443)] };
        assert!(p.allows("8.8.8.8".parse().unwrap(), Proto::Tcp, 443));
        assert!(!p.allows("192.168.0.1".parse().unwrap(), Proto::Tcp, 443));
        assert!(!p.allows("169.254.169.254".parse().unwrap(), Proto::Tcp, 443));
        assert!(!p.allows("10.77.3.10".parse().unwrap(), Proto::Tcp, 443));
    }

    #[test]
    fn explicit_lan_rule_is_honoured() {
        let p = Policy { egress: vec![rule("192.168.1.50/32", Proto::Tcp, 445)] };
        assert!(p.allows("192.168.1.50".parse().unwrap(), Proto::Tcp, 445));
        assert!(!p.allows("192.168.1.51".parse().unwrap(), Proto::Tcp, 445));
    }

    #[test]
    fn forbidden_destinations_are_rejected_at_validation() {
        for d in ["127.0.0.1/32", "169.254.169.254/32", "10.77.1.0/24", "224.0.0.1/32"] {
            assert!(rule(d, Proto::Tcp, 1).validate().is_err(), "{d} must be rejected");
        }
        assert!(rule("1.2.3.4/24", Proto::Tcp, 1).validate().is_err(), "host bits");
        let mut r = rule("1.2.3.0/24", Proto::Tcp, 10);
        r.port_to = 5;
        assert!(r.validate().is_err());
    }

    #[test]
    fn rendered_table_has_terminal_drops() {
        let t = render_table(TABLE, &[WorkspaceNet { index: 0, policy: Policy { egress: vec![rule("203.0.113.0/24", Proto::Tcp, 443)] } }]);
        assert!(t.contains("iifname \"stbr0\" jump ws0"));
        assert!(t.contains("ip daddr 203.0.113.0/24 tcp dport 443 accept"));
        // every workspace chain and dispatcher ends with a drop
        for chain in ["ws_egress", "ws0", "ws_ingress", "ws_input", "ws0_in"] {
            let start = t.find(&format!("chain {chain} {{")).unwrap();
            let body = &t[start..start + t[start..].find("  }").unwrap()];
            assert!(body.trim_end().ends_with("counter drop"), "{chain} must end with drop:\n{body}");
        }
    }

    #[test]
    fn empty_table_is_deny_all_baseline() {
        let t = render_table(TABLE, &[]);
        assert!(t.contains("chain ws_egress {\n    counter drop\n  }"));
    }
}
