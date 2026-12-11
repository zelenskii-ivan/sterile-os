//! STERILE Audit — append-only, hash-chained security event log.
//!
//! Every record stores `hash = SHA-256(prev_hash ‖ seq ‖ ts ‖ actor ‖ kind ‖ detail)`.
//! Any modification, deletion or reordering of past records breaks the chain and
//! is reported by `verify()`. Each event is also emitted to the system journal
//! (via stdout → journald), giving a second, independently stored copy.
//!
//! Threat boundary: workspaces have no access to the host filesystem, so they
//! cannot touch this log. Host root can rewrite both copies; protecting against
//! a malicious host root (remote anchoring / TPM-sealed checkpoints) is a later stage.

use anyhow::Result;
use rusqlite::{params, Connection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Mutex;

pub struct Audit {
    conn: Mutex<Connection>,
    /// `audit.head`: last (seq, hash) written outside the database. Truncating the
    /// tail of the table no longer verifies (REVIEW-001 #14).
    anchor: std::path::PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub seq: i64,
    pub ts: String,
    pub actor: String,
    pub kind: String,
    pub detail: serde_json::Value,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainStatus {
    pub ok: bool,
    pub records: i64,
    pub first_bad_seq: Option<i64>,
    pub head: String,
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn digest(prev: &str, seq: i64, ts: &str, actor: &str, kind: &str, detail: &str) -> String {
    let mut h = Sha256::new();
    for part in [prev, &seq.to_string(), ts, actor, kind, detail] {
        h.update((part.len() as u64).to_be_bytes()); // length-prefix: no ambiguity between fields
        h.update(part.as_bytes());
    }
    hex::encode(h.finalize())
}

pub fn now() -> String {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

impl Audit {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS events(
               seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL,
               detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
             CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
               BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
             CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
               BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;",
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(Self { conn: Mutex::new(conn), anchor: path.with_extension("head") })
    }

    pub fn record(&self, actor: &str, kind: &str, detail: serde_json::Value) -> Result<Event> {
        let mut conn = self.conn.lock().unwrap();
        // IMMEDIATE: CLI and daemon cannot race on seq
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (seq, prev): (i64, String) = tx
            .query_row("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap_or((0, GENESIS.to_string()));
        let seq = seq + 1;
        let ts = now();
        let d = detail.to_string();
        let hash = digest(&prev, seq, &ts, actor, kind, &d);
        tx.execute(
            "INSERT INTO events(seq, ts, actor, kind, detail, prev_hash, hash) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![seq, ts, actor, kind, d, prev, hash],
        )?;
        tx.commit()?;
        let tmp = self.anchor.with_extension("head.tmp");
        if std::fs::write(&tmp, format!("{seq} {hash}\n")).is_ok() {
            let _ = std::fs::rename(&tmp, &self.anchor);
        }
        tracing::info!(target: "sterile_audit", seq, actor, kind, detail = %d, hash = %hash, "audit");
        Ok(Event { seq, ts, actor: actor.into(), kind: kind.into(), detail, hash })
    }

    pub fn list(&self, limit: i64) -> Result<Vec<Event>> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare("SELECT seq, ts, actor, kind, detail, hash FROM events ORDER BY seq DESC LIMIT ?1")?;
        let rows = st.query_map([limit], |r| {
            let d: String = r.get(4)?;
            Ok(Event {
                seq: r.get(0)?,
                ts: r.get(1)?,
                actor: r.get(2)?,
                kind: r.get(3)?,
                detail: serde_json::from_str(&d).unwrap_or(serde_json::Value::String(d)),
                hash: r.get(5)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn verify(&self) -> Result<ChainStatus> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare("SELECT seq, ts, actor, kind, detail, prev_hash, hash FROM events ORDER BY seq ASC")?;
        let mut rows = st.query([])?;
        let mut prev = GENESIS.to_string();
        let mut expected_seq = 1;
        let mut n = 0;
        while let Some(r) = rows.next()? {
            let (seq, ts, actor, kind, detail, prev_hash, hash): (i64, String, String, String, String, String, String) =
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?);
            n += 1;
            if seq != expected_seq || prev_hash != prev || digest(&prev, seq, &ts, &actor, &kind, &detail) != hash {
                return Ok(ChainStatus { ok: false, records: n, first_bad_seq: Some(seq), head: prev });
            }
            prev = hash;
            expected_seq += 1;
        }
        // compare the chain head with the external anchor (detects tail truncation)
        if let Ok(a) = std::fs::read_to_string(&self.anchor) {
            let mut it = a.split_whitespace();
            if let (Some(s), Some(h)) = (it.next().and_then(|x| x.parse::<i64>().ok()), it.next()) {
                if s != n || h != prev {
                    return Ok(ChainStatus { ok: false, records: n, first_bad_seq: Some(n.min(s) + 1), head: prev });
                }
            }
        }
        Ok(ChainStatus { ok: true, records: n, first_bad_seq: None, head: prev })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("sterile-audit-{}.db", rand::random::<u64>()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn chain_detects_tampering() {
        let p = tmp();
        let a = Audit::open(&p).unwrap();
        for i in 0..5 {
            a.record("test", "event", serde_json::json!({"i": i})).unwrap();
        }
        assert!(a.verify().unwrap().ok);
        // UPDATE/DELETE are blocked by triggers
        {
            let c = a.conn.lock().unwrap();
            assert!(c.execute("UPDATE events SET detail='{}' WHERE seq=3", []).is_err());
            assert!(c.execute("DELETE FROM events WHERE seq=3", []).is_err());
            // simulate an attacker who drops the triggers
            c.execute_batch("DROP TRIGGER events_no_update; UPDATE events SET detail='{\"i\":99}' WHERE seq=3;").unwrap();
        }
        let s = a.verify().unwrap();
        assert!(!s.ok);
        assert_eq!(s.first_bad_seq, Some(3));
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("head"));
    }

    #[test]
    fn tail_truncation_is_detected_via_anchor() {
        let p = tmp();
        let a = Audit::open(&p).unwrap();
        for i in 0..5 {
            a.record("test", "event", serde_json::json!({"i": i})).unwrap();
        }
        assert!(a.verify().unwrap().ok);
        {
            let c = a.conn.lock().unwrap();
            c.execute_batch("DROP TRIGGER events_no_delete; DELETE FROM events WHERE seq >= 4;").unwrap();
        }
        let s = a.verify().unwrap();
        assert!(!s.ok, "truncated tail must not verify");
        assert_eq!(s.first_bad_seq, Some(4));
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("head"));
    }
}
