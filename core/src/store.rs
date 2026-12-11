//! Configuration store (SQLite). Holds workspace definitions and their network
//! policies. The live kernel ruleset is always re-derived from this store.

use crate::netpolicy::{Policy, WorkspaceNet, MAX_WORKSPACES};
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRec {
    pub name: String,
    pub index: u8,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub created_at: String,
    pub policy: Policy,
}

pub struct Store {
    conn: Mutex<Connection>,
}

pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 24
        && name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.ends_with('-');
    if !ok {
        bail!("workspace name must match ^[a-z][a-z0-9-]{{0,23}}$ and not end with '-'");
    }
    Ok(())
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS workspaces(
               name TEXT PRIMARY KEY, idx INTEGER NOT NULL UNIQUE, vcpus INTEGER NOT NULL,
               memory_mib INTEGER NOT NULL, disk_gib INTEGER NOT NULL, created_at TEXT NOT NULL,
               policy TEXT NOT NULL);",
        )?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn row(r: &rusqlite::Row) -> rusqlite::Result<WorkspaceRec> {
        let p: String = r.get(6)?;
        Ok(WorkspaceRec {
            name: r.get(0)?,
            index: r.get(1)?,
            vcpus: r.get(2)?,
            memory_mib: r.get(3)?,
            disk_gib: r.get(4)?,
            created_at: r.get(5)?,
            policy: serde_json::from_str(&p).unwrap_or_default(),
        })
    }

    pub fn list(&self) -> Result<Vec<WorkspaceRec>> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare("SELECT name, idx, vcpus, memory_mib, disk_gib, created_at, policy FROM workspaces ORDER BY idx")?;
        let v = st.query_map([], Self::row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub fn get(&self, name: &str) -> Result<Option<WorkspaceRec>> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row(
            "SELECT name, idx, vcpus, memory_mib, disk_gib, created_at, policy FROM workspaces WHERE name=?1",
            [name],
            Self::row,
        )
        .optional()?)
    }

    pub fn free_index(&self) -> Result<u8> {
        let used: Vec<u8> = self.list()?.iter().map(|w| w.index).collect();
        (0..MAX_WORKSPACES).find(|i| !used.contains(i)).ok_or_else(|| anyhow::anyhow!("no free workspace slots"))
    }

    pub fn insert(&self, w: &WorkspaceRec) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO workspaces(name, idx, vcpus, memory_mib, disk_gib, created_at, policy) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![w.name, w.index, w.vcpus, w.memory_mib, w.disk_gib, w.created_at, serde_json::to_string(&w.policy)?],
        )?;
        Ok(())
    }

    pub fn set_policy(&self, name: &str, p: &Policy) -> Result<()> {
        let c = self.conn.lock().unwrap();
        let n = c.execute("UPDATE workspaces SET policy=?1 WHERE name=?2", params![serde_json::to_string(p)?, name])?;
        if n == 0 {
            bail!("no such workspace");
        }
        Ok(())
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        let c = self.conn.lock().unwrap();
        c.execute("DELETE FROM workspaces WHERE name=?1", [name])?;
        Ok(())
    }

    pub fn nets(&self) -> Result<Vec<WorkspaceNet>> {
        Ok(self.list()?.into_iter().map(|w| WorkspaceNet { index: w.index, policy: w.policy }).collect())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn names() {
        for ok in ["dev", "a", "work-1", "ai-agent-sandbox"] {
            assert!(super::validate_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "1dev", "Dev", "a_b", "a/b", "dev-", "a b", "x'y", "abcdefghijklmnopqrstuvwxy"] {
            assert!(super::validate_name(bad).is_err(), "{bad}");
        }
    }
}
