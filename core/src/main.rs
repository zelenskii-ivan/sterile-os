//! sterile-core — STERILE OS control daemon and tools.

mod api;
mod audit;
mod cmd;
mod connector;
mod crypto;
mod hardware;
mod netpolicy;
mod probe;
mod sandbox;
mod store;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "sterile-core", version, about = "STERILE OS Core")]
struct Cli {
    #[arg(long, default_value = "/var/lib/sterile", global = true)]
    data_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the control daemon (API + Control Center UI).
    Serve {
        #[arg(long, default_value_t = 8737)]
        port: u16,
        #[arg(long, default_value = "/usr/share/sterile/ui")]
        ui_dir: PathBuf,
        #[arg(long, default_value = "/var/lib/libvirt/images/sterile/base.qcow2")]
        base_image: PathBuf,
        #[arg(long, default_value = "/var/lib/libvirt/images/sterile")]
        vm_dir: PathBuf,
        #[arg(long, default_value = "9.9.9.9")]
        dns_resolver: std::net::Ipv4Addr,
        /// Seconds between static ruleset verifications.
        #[arg(long, default_value_t = 10)]
        watchdog_secs: u64,
    },
    /// Load the stored ruleset into the kernel (boot, before libvirtd). Deny-all if store is empty.
    Netguard,
    /// Verify the kernel ruleset (and optionally probe one workspace). Exit code 0 only if everything passes.
    Verify {
        #[arg(long)]
        workspace: Option<String>,
        /// Override TCP targets used to prove denied egress (repeatable, ip:port).
        #[arg(long = "deny-tcp")]
        deny_tcp: Vec<std::net::SocketAddrV4>,
        /// Override DNS servers used to prove denied UDP egress (repeatable, ip:port).
        #[arg(long = "deny-dns")]
        deny_dns: Vec<std::net::SocketAddrV4>,
    },
    /// Print hardware diagnostics as JSON.
    Hardware,
    /// Print crypto capability report as JSON.
    Crypto,
    /// Verify the audit hash chain.
    AuditVerify,
    #[command(hide = true)]
    ProbeWorker {
        #[arg(long)]
        spec: String,
    },
    #[command(hide = true)]
    CanaryListen {
        #[arg(long)]
        port: u16,
        #[arg(long)]
        seconds: u64,
    },
}

fn ensure_dirs(data: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(data)?;
    std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o750))?;
    Ok(())
}

/// gid of a group from /etc/group (no libc dependency).
fn group_gid(name: &str) -> Option<u32> {
    std::fs::read_to_string("/etc/group").ok()?.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then(|| f.nth(1)?.parse().ok()).flatten()
    })
}

/// The data dir and the API token are readable by group `sterile` (Control Center users).
fn share_with_group(paths: &[&std::path::Path]) {
    if let Some(gid) = group_gid("sterile") {
        for p in paths {
            let _ = std::os::unix::fs::chown(p, None, Some(gid));
        }
    }
}

fn load_or_create_token(path: &std::path::Path) -> Result<String> {
    if let Ok(t) = std::fs::read_to_string(path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    let t = hex::encode(rand::random::<[u8; 32]>());
    std::fs::write(path, format!("{t}\n"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640))?;
    Ok(t)
}

unsafe extern "C" {
    fn umask(mask: u32) -> u32;
}

#[tokio::main]
async fn main() -> Result<()> {
    // Everything we create (databases, images, seeds) is private to root by default.
    // SAFETY: umask(2) only changes this process's file-creation mask.
    unsafe { umask(0o077) };
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::ProbeWorker { spec } => {
            let spec: probe::WorkerSpec = serde_json::from_str(&spec)?;
            println!("{}", serde_json::to_string(&probe::run_worker(&spec))?);
            return Ok(());
        }
        Cmd::CanaryListen { port, seconds } => return probe::canary_listen(port, seconds),
        Cmd::Hardware => {
            println!("{}", serde_json::to_string_pretty(&hardware::collect().await)?);
            return Ok(());
        }
        Cmd::Crypto => {
            println!("{}", serde_json::to_string_pretty(&crypto::collect().await)?);
            return Ok(());
        }
        _ => {}
    }

    if matches!(cli.cmd, Cmd::Netguard) {
        // Fail-closed even if the databases are corrupt/locked/unreadable:
        // the deny-all table goes in before anything else is attempted.
        connector::apply(&[]).await.context("netguard: deny-all baseline")?;
    }

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_target(true)
        .with_writer(std::io::stderr)
        .init();
    ensure_dirs(&cli.data_dir)?;
    let store = store::Store::open(&cli.data_dir.join("config.db"))?;
    let audit = audit::Audit::open(&cli.data_dir.join("audit.db"))?;

    match cli.cmd {
        Cmd::Netguard => {
            let nets = store.nets()?;
            connector::apply(&nets).await.context("netguard apply")?;
            let rep = connector::verify_static(&nets).await?;
            audit.record("netguard", "network.boot_apply", serde_json::json!({ "workspaces": nets.len(), "verified": rep.ok }))?;
            if !rep.ok {
                bail!("ruleset verification failed: {:?}", rep.differences);
            }
            println!("STERILE ruleset loaded and verified ({} workspaces)", nets.len());
        }
        Cmd::AuditVerify => {
            let s = audit.verify()?;
            println!("{}", serde_json::to_string_pretty(&s)?);
            if !s.ok {
                std::process::exit(2);
            }
        }
        Cmd::Verify { workspace, deny_tcp, deny_dns } => {
            let nets = store.nets()?;
            let st = connector::verify_static(&nets).await?;
            println!("{}", serde_json::to_string_pretty(&st)?);
            let mut ok = st.ok;
            if let Some(w) = workspace {
                let ws = store.get(&w)?.context("no such workspace")?;
                let exe = std::env::current_exe()?.to_string_lossy().to_string();
                let mut cfg = probe::ProbeConfig::default();
                if !deny_tcp.is_empty() {
                    cfg.deny_canaries_tcp = deny_tcp;
                }
                if !deny_dns.is_empty() {
                    cfg.deny_canaries_dns = deny_dns;
                }
                let rep = probe::run_probe(ws.index, &ws.policy, &cfg, &exe).await?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
                audit.record("cli", "network.probe", serde_json::json!({ "workspace": w, "ok": rep.ok }))?;
                ok &= rep.ok;
            }
            if !ok {
                std::process::exit(1);
            }
        }
        Cmd::Serve { port, ui_dir, base_image, vm_dir, dns_resolver, watchdog_secs } => {
            let token_path = cli.data_dir.join("api.token");
            let token = load_or_create_token(&token_path)?;
            share_with_group(&[&cli.data_dir, &token_path]);
            let app = Arc::new(api::App {
                store,
                audit,
                sandbox: sandbox::Sandbox { vm_dir, base_image, dns_resolver },
                probe_cfg: probe::ProbeConfig::default(),
                self_exe: std::env::current_exe()?.to_string_lossy().to_string(),
                token,
                port,
                op_lock: tokio::sync::Mutex::new(()),
                last_static: Default::default(),
                last_probe: Default::default(),
                auth: Default::default(),
            });
            app.audit.record("core", "core.start", serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }))?;
            let rep = app.enforce("core").await?;
            if !rep.ok {
                tracing::error!("initial ruleset verification failed: {:?}", rep.differences);
            }
            {
                // Event-driven watchdog (REVIEW-001 #5): `nft monitor` reports any change to
                // table inet sterile (incl. dormant flag, delete, flush) within milliseconds;
                // the periodic tick stays as a fallback if the monitor dies.
                let wake = Arc::new(tokio::sync::Notify::new());
                tokio::spawn(connector::monitor(wake.clone()));
                let app = app.clone();
                tokio::spawn(async move {
                    let mut iv = tokio::time::interval(std::time::Duration::from_secs(watchdog_secs.max(5)));
                    iv.tick().await;
                    loop {
                        tokio::select! {
                            _ = iv.tick() => {}
                            _ = wake.notified() => {
                                // debounce bursts of events from one transaction
                                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                            }
                        }
                        app.watchdog_tick().await;
                    }
                });
            }
            let ui = ui_dir.is_dir().then_some(ui_dir);
            let router = api::router(app.clone(), ui);
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
            tracing::info!("STERILE Core listening on http://127.0.0.1:{port}");
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
                    tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
                })
                .await?;
            // Deliberately do NOT remove the ruleset on exit: fail-closed.
            app.audit.record("core", "core.stop", serde_json::json!({}))?;
        }
        _ => unreachable!(),
    }
    Ok(())
}
