//! Safe invocation of external system tools.
//!
//! Rules (see docs/ARCHITECTURE.md §Execution):
//! * never through a shell — arguments are passed as a vector;
//! * every call has a timeout;
//! * stdout/stderr are captured and returned, never interpolated into other commands.

use anyhow::{anyhow, Context, Result};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct Output {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.status == 0
    }
}

pub async fn run(program: &str, args: &[&str], stdin: Option<&str>, timeout: Duration) -> Result<Output> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .kill_on_drop(true);
    let mut child = cmd.spawn().with_context(|| format!("cannot start {program}"))?;
    if let Some(input) = stdin {
        let mut s = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
        s.write_all(input.as_bytes()).await?;
        drop(s);
    }
    let out =
        tokio::time::timeout(timeout, child.wait_with_output()).await.map_err(|_| anyhow!("{program} timed out after {:?}", timeout))??;
    Ok(Output {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Run and require exit code 0.
pub async fn run_ok(program: &str, args: &[&str], stdin: Option<&str>, timeout: Duration) -> Result<String> {
    let o = run(program, args, stdin, timeout).await?;
    if !o.ok() {
        return Err(anyhow!("{program} {:?} failed ({}): {}", args, o.status, o.stderr.trim()));
    }
    Ok(o.stdout)
}

/// Locate an executable in PATH (plus sbin dirs, which root services need).
pub fn which(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var("PATH").unwrap_or_default();
    let found =
        path.split(':').chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"]).map(|d| std::path::Path::new(d).join(name)).find(|p| p.is_file());
    found
}

pub const SHORT: Duration = Duration::from_secs(10);
pub const LONG: Duration = Duration::from_secs(120);
