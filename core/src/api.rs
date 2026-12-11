//! HTTP API for STERILE Control Center (bound to loopback only).
//!
//! Protection of the local API:
//! * listens on 127.0.0.1 only;
//! * every /api request needs `Authorization: Bearer <token>` (token file is
//!   root:sterile 0640, compared in constant time);
//! * `Host` must be 127.0.0.1:<port> or localhost:<port> (DNS-rebinding defence);
//! * if `Origin` is present it must be the same local origin (CSRF defence);
//! * strict CSP, no framing.

use crate::audit::{self, Audit};
use crate::connector::{self, StaticReport};
use crate::netpolicy::Policy;
use crate::probe::{self, ProbeConfig, ProbeReport};
use crate::sandbox::Sandbox;
use crate::store::{self, Store, WorkspaceRec};
use crate::{crypto, hardware};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

pub struct App {
    pub store: Store,
    pub audit: Audit,
    pub sandbox: Sandbox,
    pub probe_cfg: ProbeConfig,
    pub self_exe: String,
    pub token: String,
    /// One-time tickets (launcher → browser) and the sessions they were exchanged for.
    pub auth: std::sync::Mutex<AuthState>,
    pub port: u16,
    pub op_lock: Mutex<()>,
    pub last_static: RwLock<Option<(String, StaticReport)>>,
    pub last_probe: RwLock<HashMap<String, (String, ProbeReport)>>,
}

pub type Shared = Arc<App>;

/// Browser login without putting the long-lived token into argv/URL/history
/// (REVIEW-001 #7): `sterile-control` trades the token for a single-use ticket
/// valid 60 s; the page redeems it for a session token valid 12 h.
#[derive(Default)]
pub struct AuthState {
    tickets: HashMap<String, std::time::Instant>,
    sessions: HashMap<String, std::time::Instant>,
}
const TICKET_TTL: std::time::Duration = std::time::Duration::from_secs(60);
const SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(12 * 3600);

fn ct_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

impl AuthState {
    fn purge(&mut self) {
        let now = std::time::Instant::now();
        self.tickets.retain(|_, t| now.duration_since(*t) < TICKET_TTL);
        self.sessions.retain(|_, t| now.duration_since(*t) < SESSION_TTL);
    }
    fn session_valid(&mut self, tok: &str) -> bool {
        self.purge();
        self.sessions.keys().any(|k| ct_eq(k, tok))
    }
}

pub struct ApiError(StatusCode, String);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}
impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}
fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}
fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "no such workspace".into())
}
type R<T> = Result<T, ApiError>;

// ---------------------------------------------------------------- middleware

async fn guard(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let allowed_hosts = [format!("127.0.0.1:{}", app.port), format!("localhost:{}", app.port)];
    let host_ok =
        req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).map(|h| allowed_hosts.iter().any(|a| a == h)).unwrap_or(false);
    if !host_ok {
        return ApiError(StatusCode::FORBIDDEN, "bad Host header".into()).into_response();
    }
    if let Some(o) = req.headers().get(header::ORIGIN).and_then(|h| h.to_str().ok()) {
        if !allowed_hosts.iter().any(|a| o == format!("http://{a}")) {
            return ApiError(StatusCode::FORBIDDEN, "cross-origin request rejected".into()).into_response();
        }
    }
    if req.uri().path().starts_with("/api/") {
        let supplied =
            req.headers().get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer ")).unwrap_or("");
        let public = req.uri().path() == "/api/session/redeem";
        let ok = public || ct_eq(supplied, &app.token) || app.auth.lock().unwrap().session_valid(supplied);
        if !ok {
            return ApiError(StatusCode::UNAUTHORIZED, "missing or invalid token".into()).into_response();
        }
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    resp
}

pub fn router(app: Shared, ui_dir: Option<std::path::PathBuf>) -> Router {
    let api = Router::new()
        .route("/api/status", get(status))
        .route("/api/hardware", get(hw))
        .route("/api/crypto", get(crypto_report))
        .route("/api/network", get(network))
        .route("/api/workspaces", get(list_ws).post(create_ws))
        .route("/api/workspaces/{name}", axum::routing::delete(delete_ws))
        .route("/api/workspaces/{name}/start", post(start_ws))
        .route("/api/workspaces/{name}/stop", post(stop_ws))
        .route("/api/workspaces/{name}/verify", post(verify_ws))
        .route("/api/workspaces/{name}/policy", get(get_policy).put(put_policy))
        .route("/api/audit", get(audit_list))
        .route("/api/audit/verify", get(audit_verify))
        .route("/api/session/ticket", post(issue_ticket))
        .route("/api/session/redeem", post(redeem_ticket));
    let mut r = api;
    if let Some(dir) = ui_dir {
        let index = dir.join("index.html");
        r = r.fallback_service(tower_http::services::ServeDir::new(dir).fallback(tower_http::services::ServeFile::new(index)));
    }
    r.layer(middleware::from_fn_with_state(app.clone(), guard)).with_state(app)
}

// ---------------------------------------------------------------- network core

impl App {
    /// Apply ruleset from the store and verify it against the kernel.
    pub async fn enforce(&self, actor: &str) -> anyhow::Result<StaticReport> {
        let nets = self.store.nets()?;
        connector::apply(&nets).await?;
        let rep = connector::verify_static(&nets).await?;
        let _ = self.audit.record(
            actor,
            "network.apply",
            json!({ "workspaces": nets.len(), "verified": rep.ok, "differences": rep.differences }),
        );
        *self.last_static.write().await = Some((audit::now(), rep.clone()));
        Ok(rep)
    }

    /// Periodic check; on drift, record it and restore the intended ruleset.
    pub async fn watchdog_tick(&self) {
        let _g = self.op_lock.lock().await;
        let nets = match self.store.nets() {
            Ok(n) => n,
            Err(e) => {
                tracing::error!("store: {e}");
                return;
            }
        };
        match connector::verify_static(&nets).await {
            Ok(rep) if rep.ok => {
                *self.last_static.write().await = Some((audit::now(), rep));
            }
            Ok(rep) => {
                let _ = self.audit.record("watchdog", "network.drift_detected", json!({ "differences": rep.differences }));
                // 1. freeze running workspaces so nothing more leaves during the window
                let ws = self.store.list().unwrap_or_default();
                let mut paused = Vec::new();
                for w in &ws {
                    if self.sandbox.state(w).await.domain == "running" && self.sandbox.suspend(w).await.is_ok() {
                        paused.push(w.clone());
                    }
                }
                // 2. restore, 3. drop conntrack state created while unfiltered
                let restored = matches!(self.enforce("watchdog").await, Ok(r) if r.ok);
                let flushed = connector::flush_conntrack().await;
                if restored {
                    for w in &paused {
                        let _ = self.sandbox.resume(w).await;
                    }
                    let _ =
                        self.audit.record("watchdog", "network.restored", json!({ "paused": paused.len(), "conntrack_flushed": flushed }));
                } else {
                    // fail-closed: workspaces stay suspended until the ruleset is verified again
                    let _ = self.audit.record(
                        "watchdog",
                        "network.restore_failed",
                        json!({ "kept_suspended": paused.iter().map(|w| &w.name).collect::<Vec<_>>() }),
                    );
                }
            }
            Err(e) => {
                let _ = self.audit.record("watchdog", "network.verify_error", json!({ "error": e.to_string() }));
            }
        }
    }

    pub async fn probe(&self, ws: &WorkspaceRec, actor: &str) -> anyhow::Result<ProbeReport> {
        let rep = probe::run_probe(ws.index, &ws.policy, &self.probe_cfg, &self.self_exe).await?;
        let summary: Vec<Value> = rep.checks.iter().map(|c| json!({ "check": c.name, "verdict": c.verdict })).collect();
        let _ = self.audit.record(actor, "network.probe", json!({ "workspace": ws.name, "ok": rep.ok, "checks": summary }));
        self.last_probe.write().await.insert(ws.name.clone(), (audit::now(), rep.clone()));
        Ok(rep)
    }
}

// ---------------------------------------------------------------- handlers

async fn status(State(app): State<Shared>) -> R<Json<Value>> {
    let ws = app.store.list()?;
    let mut running = 0;
    for w in &ws {
        if app.sandbox.state(w).await.domain == "running" {
            running += 1;
        }
    }
    let chain = app.audit.verify()?;
    let st = app.last_static.read().await.clone();
    let probes: HashMap<String, Value> =
        app.last_probe.read().await.iter().map(|(k, (ts, r))| (k.clone(), json!({ "at": ts, "ok": r.ok }))).collect();
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "workspaces": ws.len(),
        "running": running,
        "network_static": st.map(|(ts, r)| json!({ "at": ts, "ok": r.ok, "differences": r.differences.len() })),
        "probes": probes,
        "audit_chain": chain,
    })))
}

async fn hw() -> Json<hardware::HwReport> {
    Json(hardware::collect().await)
}
async fn crypto_report() -> Json<crypto::CryptoReport> {
    Json(crypto::collect().await)
}

async fn network(State(app): State<Shared>) -> R<Json<Value>> {
    let _g = app.op_lock.lock().await;
    let nets = app.store.nets()?;
    let rep = connector::verify_static(&nets).await?;
    *app.last_static.write().await = Some((audit::now(), rep.clone()));
    Ok(Json(json!({ "static": rep, "ruleset": crate::netpolicy::render_table(crate::netpolicy::TABLE, &nets) })))
}

async fn list_ws(State(app): State<Shared>) -> R<Json<Value>> {
    let probes = app.last_probe.read().await.clone();
    let mut out = Vec::new();
    for w in app.store.list()? {
        let st = app.sandbox.state(&w).await;
        out.push(json!({
            "name": w.name, "index": w.index, "vcpus": w.vcpus, "memory_mib": w.memory_mib, "disk_gib": w.disk_gib,
            "created_at": w.created_at, "bridge": crate::netpolicy::bridge_name(w.index),
            "subnet": crate::netpolicy::subnet(w.index).to_string(), "guest_ip": crate::netpolicy::guest_ip(w.index).to_string(),
            "state": st, "policy": w.policy,
            "last_probe": probes.get(&w.name).map(|(ts, r)| json!({ "at": ts, "report": r })),
            "console": format!("sudo virsh -c qemu:///system console {}", crate::sandbox::dom_name(&w.name)),
        }));
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
struct CreateReq {
    name: String,
    #[serde(default = "d_vcpus")]
    vcpus: u32,
    #[serde(default = "d_mem")]
    memory_mib: u32,
    #[serde(default = "d_disk")]
    disk_gib: u32,
}
fn d_vcpus() -> u32 {
    2
}
fn d_mem() -> u32 {
    2048
}
fn d_disk() -> u32 {
    20
}

async fn create_ws(State(app): State<Shared>, Json(req): Json<CreateReq>) -> R<Json<Value>> {
    store::validate_name(&req.name).map_err(|e| bad(e.to_string()))?;
    let host_cpus = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
    if req.vcpus == 0 || req.vcpus > host_cpus {
        return Err(bad(format!("vcpus must be 1..={host_cpus}")));
    }
    if !(512..=65536).contains(&req.memory_mib) {
        return Err(bad("memory_mib must be 512..=65536"));
    }
    if !(5..=500).contains(&req.disk_gib) {
        return Err(bad("disk_gib must be 5..=500"));
    }
    let _g = app.op_lock.lock().await;
    if app.store.get(&req.name)?.is_some() {
        return Err(bad("workspace already exists"));
    }
    let ws = WorkspaceRec {
        name: req.name.clone(),
        index: app.store.free_index()?,
        vcpus: req.vcpus,
        memory_mib: req.memory_mib,
        disk_gib: req.disk_gib,
        created_at: audit::now(),
        policy: Policy::default(),
    };
    app.store.insert(&ws)?;
    // deny-all dispatch for the new bridge exists before the bridge itself
    if let Err(e) = app.enforce("api").await {
        app.store.delete(&ws.name)?;
        let _ = app.enforce("api").await;
        return Err(e.into());
    }
    match app.sandbox.create(&ws).await {
        Ok(password) => {
            app.audit.record(
                "api",
                "workspace.created",
                json!({ "workspace": ws.name, "index": ws.index, "vcpus": ws.vcpus, "memory_mib": ws.memory_mib, "disk_gib": ws.disk_gib }),
            )?;
            Ok(Json(json!({ "workspace": ws, "console_user": "sterile", "console_password": password,
                "notice": "Пароль показывается один раз и нигде не сохраняется." })))
        }
        Err(e) => {
            app.store.delete(&ws.name)?;
            let _ = app.enforce("api").await;
            app.audit.record("api", "workspace.create_failed", json!({ "workspace": ws.name, "error": format!("{e:#}") }))?;
            Err(e.into())
        }
    }
}

async fn get_ws(app: &App, name: &str) -> R<WorkspaceRec> {
    app.store.get(name)?.ok_or_else(not_found)
}

/// Start is gated: the ruleset must be verified in the kernel AND the active probe
/// on the workspace bridge must show no failure before the VM is booted.
async fn start_ws(State(app): State<Shared>, Path(name): Path<String>) -> R<Json<Value>> {
    let _g = app.op_lock.lock().await;
    let ws = get_ws(&app, &name).await?;
    let st = app.enforce("api").await?;
    if !st.ok {
        app.audit.record(
            "api",
            "workspace.start_refused",
            json!({ "workspace": name, "reason": "static verification failed", "differences": st.differences }),
        )?;
        return Err(ApiError(StatusCode::CONFLICT, "network ruleset verification failed; start refused".into()));
    }
    if !st.blocking_warnings().is_empty() {
        let _ = app.audit.record(
            "api",
            "workspace.start_refused",
            json!({ "workspace": name, "reason": "foreign hooks", "hooks": st.blocking_warnings() }),
        );
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("foreign netdev hooks on workspace devices: {:?}; start refused", st.blocking_warnings()),
        ));
    }
    app.sandbox.start_network(&ws).await?;
    let probe = app.probe(&ws, "api").await?;
    // probe.ok requires: positive control passed, no FAIL, and the local isolation
    // checks (host TCP/UDP, other workspace) positively PASS — not merely "no failure".
    if !probe.ok {
        let _ = app.audit.record("api", "workspace.start_refused", json!({ "workspace": name, "reason": "probe not ok" }));
        return Err(ApiError(StatusCode::CONFLICT, "active network probe did not confirm isolation; start refused".into()));
    }
    app.sandbox.start_vm(&ws).await?;
    app.audit.record("api", "workspace.started", json!({ "workspace": name, "probe_ok": probe.ok }))?;
    Ok(Json(json!({ "started": true, "probe": probe })))
}

#[derive(Deserialize, Default)]
struct StopReq {
    #[serde(default)]
    force: bool,
}

async fn stop_ws(State(app): State<Shared>, Path(name): Path<String>, body: Option<Json<StopReq>>) -> R<Json<Value>> {
    let _g = app.op_lock.lock().await;
    let ws = get_ws(&app, &name).await?;
    let force = body.map(|b| b.0.force).unwrap_or(false);
    app.sandbox.stop(&ws, force).await?;
    app.audit.record("api", "workspace.stopped", json!({ "workspace": name, "force": force }))?;
    Ok(Json(json!({ "stopped": true })))
}

async fn delete_ws(State(app): State<Shared>, Path(name): Path<String>) -> R<Json<Value>> {
    let _g = app.op_lock.lock().await;
    let ws = get_ws(&app, &name).await?;
    app.sandbox.destroy(&ws).await?;
    app.store.delete(&name)?;
    app.last_probe.write().await.remove(&name);
    app.enforce("api").await?;
    app.audit.record("api", "workspace.deleted", json!({ "workspace": name }))?;
    Ok(Json(json!({ "deleted": true })))
}

async fn verify_ws(State(app): State<Shared>, Path(name): Path<String>) -> R<Json<Value>> {
    let _g = app.op_lock.lock().await;
    let ws = get_ws(&app, &name).await?;
    let nets = app.store.nets()?;
    let st = connector::verify_static(&nets).await?;
    *app.last_static.write().await = Some((audit::now(), st.clone()));
    let state = app.sandbox.state(&ws).await;
    let probe = if state.network_active { Some(app.probe(&ws, "api").await?) } else { None };
    Ok(Json(
        json!({ "static": st, "probe": probe, "probe_skipped_reason": if state.network_active { Value::Null } else { json!("сеть среды не активна — запустите среду") } }),
    ))
}

async fn get_policy(State(app): State<Shared>, Path(name): Path<String>) -> R<Json<Policy>> {
    Ok(Json(get_ws(&app, &name).await?.policy))
}

async fn put_policy(State(app): State<Shared>, Path(name): Path<String>, Json(p): Json<Policy>) -> R<Json<Value>> {
    p.validate().map_err(|e| bad(e.to_string()))?;
    let _g = app.op_lock.lock().await;
    let old = get_ws(&app, &name).await?;
    app.store.set_policy(&name, &p)?;
    let applied = match app.enforce("api").await {
        Ok(st) if st.ok => Ok(st),
        Ok(st) => Err(anyhow::anyhow!("verification failed after apply: {:?}", st.differences)),
        Err(e) => Err(e),
    };
    let st = match applied {
        Ok(st) => st,
        Err(e) => {
            // roll back store and kernel to the previous policy
            app.store.set_policy(&name, &old.policy)?;
            let _ = app.enforce("api").await;
            let _ = app.audit.record("api", "policy.change_failed", json!({ "workspace": name, "error": format!("{e:#}") }));
            return Err(e.into());
        }
    };
    let _ = app.audit.record("api", "policy.changed", json!({ "workspace": name, "old": old.policy, "new": p }));
    let ws = get_ws(&app, &name).await?;
    let probe = if app.sandbox.state(&ws).await.network_active { Some(app.probe(&ws, "api").await?) } else { None };
    Ok(Json(json!({ "static": st, "probe": probe })))
}

#[derive(Deserialize)]
struct Limit {
    limit: Option<i64>,
}

async fn audit_list(State(app): State<Shared>, Query(q): Query<Limit>) -> R<Json<Value>> {
    Ok(Json(json!(app.audit.list(q.limit.unwrap_or(200).clamp(1, 2000))?)))
}
async fn audit_verify(State(app): State<Shared>) -> R<Json<Value>> {
    Ok(Json(json!(app.audit.verify()?)))
}

// ---------------------------------------------------------------- browser login

async fn issue_ticket(State(app): State<Shared>, headers: axum::http::HeaderMap) -> R<Json<Value>> {
    // only the long-lived token (the launcher) may issue tickets, not a browser session
    let supplied = headers.get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer ")).unwrap_or("");
    if !ct_eq(supplied, &app.token) {
        return Err(ApiError(StatusCode::FORBIDDEN, "tickets require the installation token".into()));
    }
    let t = hex::encode(rand::random::<[u8; 24]>());
    let mut a = app.auth.lock().unwrap();
    a.purge();
    a.tickets.insert(t.clone(), std::time::Instant::now());
    Ok(Json(json!({ "ticket": t, "ttl_s": TICKET_TTL.as_secs() })))
}

#[derive(Deserialize)]
struct Redeem {
    ticket: String,
}

async fn redeem_ticket(State(app): State<Shared>, Json(r): Json<Redeem>) -> R<Json<Value>> {
    let session = {
        let mut a = app.auth.lock().unwrap();
        a.purge();
        let key = a.tickets.keys().find(|k| ct_eq(k, &r.ticket)).cloned();
        match key {
            Some(k) => {
                a.tickets.remove(&k); // single use
                let s = hex::encode(rand::random::<[u8; 32]>());
                a.sessions.insert(s.clone(), std::time::Instant::now());
                s
            }
            None => return Err(ApiError(StatusCode::UNAUTHORIZED, "ticket invalid, expired or already used".into())),
        }
    };
    let _ = app.audit.record("api", "session.opened", json!({ "ttl_h": SESSION_TTL.as_secs() / 3600 }));
    Ok(Json(json!({ "token": session })))
}
