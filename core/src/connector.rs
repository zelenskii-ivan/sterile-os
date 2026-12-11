//! STERILE Connector — applying the ruleset and statically verifying what the
//! kernel actually holds.
//!
//! Static verification does not trust our own renderer's text: the expected
//! ruleset is loaded into a scratch table (`sterile_expect`) so that the kernel
//! canonicalises it, then both tables are read back as JSON and compared item
//! by item (counters zeroed, handles stripped). Any extra, missing or modified
//! chain/rule in `inet sterile` is reported as a failure.
//!
//! The scratch table duplicates the same drops and accepts with the same hooks,
//! so its brief presence cannot widen access (an accept in one base chain never
//! overrides a drop in another).

use crate::cmd;
use crate::netpolicy::{self, WorkspaceNet, TABLE};
use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use serde_json::Value;

const SCRATCH: &str = "sterile_expect";

pub async fn apply(workspaces: &[WorkspaceNet]) -> Result<()> {
    let script = netpolicy::render_apply_script(workspaces);
    cmd::run_ok("nft", &["-f", "-"], Some(&script), cmd::SHORT).await.context("nftables transaction rejected")?;
    Ok(())
}

/// Remove conntrack entries of STERILE subnets (both directions). Returns false if
/// the `conntrack` tool is unavailable — reported in the audit, never silently.
pub async fn flush_conntrack() -> bool {
    if cmd::which("conntrack").is_none() {
        return false;
    }
    let a = cmd::run("conntrack", &["-D", "-s", "10.77.0.0/16"], None, cmd::SHORT).await.is_ok();
    let b = cmd::run("conntrack", &["-D", "-d", "10.77.0.0/16"], None, cmd::SHORT).await.is_ok();
    a && b
}

#[derive(Debug, Clone, Serialize)]
pub struct StaticReport {
    pub ok: bool,
    pub table_present: bool,
    pub expected_items: usize,
    pub live_items: usize,
    pub differences: Vec<String>,
    pub ip_forward: Option<bool>,
    pub drop_counters: Vec<(String, u64)>,
}

async fn list_json(table: &str) -> Result<Option<Value>> {
    let o = cmd::run("nft", &["-j", "list", "table", "inet", table], None, cmd::SHORT).await?;
    if !o.ok() {
        if o.stderr.contains("No such file") || o.stderr.contains("does not exist") {
            return Ok(None);
        }
        return Err(anyhow!("nft list failed: {}", o.stderr.trim()));
    }
    Ok(Some(serde_json::from_str(&o.stdout).context("nft JSON parse")?))
}

/// Strip handles, table names and counter values so two tables can be compared.
fn normalize(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let items = v.get("nftables").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    for it in items {
        let Some(obj) = it.as_object() else { continue };
        if obj.contains_key("metainfo") {
            continue;
        }
        if let Some(t) = obj.get("table") {
            // flags matter: `flags dormant` disables every base chain of the table
            out.push(format!("table flags={}", t.get("flags").map(|f| f.to_string()).unwrap_or_else(|| "-".into())));
        } else if let Some(c) = obj.get("chain") {
            out.push(format!(
                "chain {} type={} hook={} prio={} policy={}",
                c["name"].as_str().unwrap_or("?"),
                c.get("type").and_then(|x| x.as_str()).unwrap_or("-"),
                c.get("hook").and_then(|x| x.as_str()).unwrap_or("-"),
                c.get("prio").map(|x| x.to_string()).unwrap_or("-".into()),
                c.get("policy").and_then(|x| x.as_str()).unwrap_or("-"),
            ));
        } else if let Some(r) = obj.get("rule") {
            let mut expr = r.get("expr").cloned().unwrap_or(Value::Null);
            zero_counters(&mut expr);
            out.push(format!("rule {} {}", r["chain"].as_str().unwrap_or("?"), expr));
        } else {
            // default-deny: we create only a table, chains and rules; anything else
            // (sets, maps, quotas, ct objects, flowtables, …) is reported as tampering
            out.push(format!("unexpected-object {}", Value::Object(obj.clone())));
        }
    }
    out
}

fn zero_counters(v: &mut Value) {
    match v {
        Value::Object(m) => {
            if let Some(c) = m.get_mut("counter") {
                *c = Value::String("counter".into());
            }
            for (_, x) in m.iter_mut() {
                zero_counters(x);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(zero_counters),
        _ => {}
    }
}

fn drop_counters(v: &Value) -> Vec<(String, u64)> {
    let mut res = Vec::new();
    for it in v.get("nftables").and_then(|x| x.as_array()).into_iter().flatten() {
        if let Some(r) = it.get("rule") {
            let chain = r["chain"].as_str().unwrap_or("?").to_string();
            let exprs = r["expr"].as_array().cloned().unwrap_or_default();
            let is_drop = exprs.iter().any(|e| e.get("drop").is_some());
            if let Some(pk) = exprs.iter().find_map(|e| e.get("counter").and_then(|c| c.get("packets")).and_then(|p| p.as_u64())) {
                if is_drop {
                    res.push((chain, pk));
                }
            }
        }
    }
    res
}

pub async fn verify_static(workspaces: &[WorkspaceNet]) -> Result<StaticReport> {
    let live = list_json(TABLE).await?;
    // load expectation into scratch table (kernel canonicalisation)
    let script = format!("table inet {SCRATCH} {{}}\ndelete table inet {SCRATCH}\n{}", netpolicy::render_table(SCRATCH, workspaces));
    cmd::run_ok("nft", &["-f", "-"], Some(&script), cmd::SHORT).await?;
    let expected = list_json(SCRATCH).await;
    let _ = cmd::run("nft", &["delete", "table", "inet", SCRATCH], None, cmd::SHORT).await;
    let expected = expected?.ok_or_else(|| anyhow!("scratch table vanished"))?;

    let ip_forward = tokio::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").await.ok().map(|s| s.trim() == "1");

    let exp = normalize(&expected);
    let Some(live) = live else {
        return Ok(StaticReport {
            ok: false,
            table_present: false,
            expected_items: exp.len(),
            live_items: 0,
            differences: vec!["table inet sterile is missing from the kernel".into()],
            ip_forward,
            drop_counters: vec![],
        });
    };
    let got = normalize(&live);
    let mut differences = Vec::new();
    let n = exp.len().max(got.len());
    for i in 0..n {
        match (exp.get(i), got.get(i)) {
            (Some(a), Some(b)) if a == b => {}
            (Some(a), Some(b)) => differences.push(format!("#{i}: expected `{a}`, kernel has `{b}`")),
            (Some(a), None) => differences.push(format!("#{i}: missing `{a}`")),
            (None, Some(b)) => differences.push(format!("#{i}: unexpected `{b}`")),
            (None, None) => {}
        }
        if differences.len() >= 20 {
            differences.push("… (truncated)".into());
            break;
        }
    }
    Ok(StaticReport {
        ok: differences.is_empty(),
        table_present: true,
        expected_items: exp.len(),
        live_items: got.len(),
        differences,
        ip_forward,
        drop_counters: drop_counters(&live),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalize_ignores_handles_and_counter_values() {
        let a = json!({"nftables":[{"chain":{"family":"inet","table":"sterile","name":"ws0","handle":7}},
            {"rule":{"family":"inet","table":"sterile","chain":"ws0","handle":9,"expr":[{"counter":{"packets":5,"bytes":300}},{"drop":null}]}}]});
        let b = json!({"nftables":[{"chain":{"family":"inet","table":"sterile_expect","name":"ws0","handle":2}},
            {"rule":{"family":"inet","table":"sterile_expect","chain":"ws0","handle":3,"expr":[{"counter":{"packets":0,"bytes":0}},{"drop":null}]}}]});
        assert_eq!(normalize(&a), normalize(&b));
        assert_eq!(drop_counters(&a), vec![("ws0".to_string(), 5)]);
    }

    #[test]
    fn dormant_table_is_a_difference() {
        let a = json!({"nftables":[{"table":{"family":"inet","name":"sterile","handle":1}}]});
        let b = json!({"nftables":[{"table":{"family":"inet","name":"sterile","handle":1,"flags":["dormant"]}}]});
        assert_ne!(normalize(&a), normalize(&b));
    }

    #[test]
    fn named_objects_are_flagged() {
        let a = json!({"nftables":[{"set":{"name":"backdoor"}}]});
        assert!(normalize(&a)[0].starts_with("unexpected-object"));
    }
}
