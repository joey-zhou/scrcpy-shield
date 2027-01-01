pub mod actions;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, RwLock};

use crate::adb::ui_tree::PrunedUiTree;
use crate::cli::VERSION;
use crate::mcp::{handle_jsonrpc_request, JsonRpcRequest};
use crate::policy::approval::{
    now_epoch_ms, ApprovalDecision, ApprovalEvent, ApprovalGate, PendingApprovalView,
};
use crate::policy::audit::{AuditEntry, AuditLog};
use crate::policy::auth::BearerToken;
use crate::policy::device::DevicePolicyRegistry;
use crate::policy::vault::{ProtectedAppVault, VaultState};
use crate::scanner::PromptInjectionScanner;
use crate::scrcpy::protocol::encode_ws_vault_blank_frame;
use crate::scrcpy::session::{ScrcpySession, SessionStatus, StreamConfig, TouchVisualEvent};
use crate::server::actions::{SwipeParams, TapParams};

#[derive(RustEmbed)]
#[folder = "web/dist"]
struct HudAssets;

#[derive(Clone)]
pub struct AppState {
    pub bind_addr: SocketAddr,
    pub token: BearerToken,
    pub vault: ProtectedAppVault,
    pub approval_gate: ApprovalGate,
    pub device_policy: DevicePolicyRegistry,
    pub audit: AuditLog,
    pub scanner: Arc<dyn PromptInjectionScanner>,
    pub stream_config: StreamConfig,
    pub scrcpy_server_override: Option<String>,
    pub auto_download_server: bool,
    pub session: Arc<RwLock<Option<Arc<ScrcpySession>>>>,
    pub latest_ui_tree: Arc<RwLock<Option<PrunedUiTree>>>,
    pub ui_tree_events: broadcast::Sender<Option<PrunedUiTree>>,
    pub session_events: broadcast::Sender<String>,
    pub touch_events: broadcast::Sender<TouchVisualEvent>,
}

#[derive(Deserialize)]
struct WsAuthQuery {
    token: Option<String>,
}

#[derive(Serialize)]
struct ActiveDevicePolicyView {
    serial: String,
    label: Option<String>,
    allowed: bool,
    read_only: bool,
    vault_rules: usize,
    custom_patterns: usize,
    approval_timeout_secs: u64,
    has_override: bool,
}

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    bind: String,
    vault_rules: usize,
    allowed_serials: Vec<String>,
    configured_device_policies: usize,
    active_device_policy: Option<ActiveDevicePolicyView>,
    scanner_model_id: &'static str,
    scanner_active: bool,
    session: Option<SessionStatus>,
    pending_approvals: Vec<PendingApprovalView>,
    recent_audit: Vec<AuditEntry>,
}

#[derive(Deserialize)]
struct TapRequest {
    node_id: Option<u32>,
    x: Option<i32>,
    y: Option<i32>,
    label: Option<String>,
    duration_ms: Option<u32>,
    #[serde(default)]
    force_approval: bool,
}

#[derive(Deserialize)]
struct SwipeRequest {
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    duration_ms: Option<u32>,
}

#[derive(Deserialize)]
struct KeyRequest {
    keycode: i32,
}

#[derive(Deserialize)]
struct TextRequest {
    text: String,
}

#[derive(Deserialize)]
struct OpenUrlRequest {
    url: String,
}

#[derive(Deserialize)]
struct SwitchDeviceRequest {
    serial: String,
}

#[derive(Deserialize)]
struct ConnectWirelessRequest {
    address: String,
}

#[derive(Deserialize)]
struct ResolveApprovalRequest {
    decision: ApprovalDecision,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientWsCommand {
    ResolveApproval {
        id: String,
        decision: ApprovalDecision,
    },
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerWsEvent {
    Init {
        status: Box<StatusResponse>,
        ui_tree: Option<PrunedUiTree>,
    },
    SessionChanged {
        status: Box<StatusResponse>,
    },
    VaultChanged {
        vault: VaultState,
    },
    Approval {
        event: ApprovalEvent,
    },
    Audit {
        entry: AuditEntry,
    },
    UiTreeUpdated {
        ui_tree: Option<PrunedUiTree>,
    },
    Touch {
        event: TouchVisualEvent,
    },
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp_http))
        .route("/api/status", get(handle_status))
        .route("/api/audit/export", get(handle_export_audit))
        .route("/api/devices", get(handle_list_devices))
        .route("/api/devices/switch", post(handle_switch_device))
        .route("/api/devices/connect", post(handle_connect_wireless))
        .route("/api/ui-tree", get(handle_ui_tree))
        .route("/api/actions/tap", post(handle_tap))
        .route("/api/actions/swipe", post(handle_swipe))
        .route("/api/actions/key", post(handle_key))
        .route("/api/actions/text", post(handle_text))
        .route("/api/actions/open-url", post(handle_open_url))
        .route("/api/approvals/{id}", post(handle_resolve_approval))
        .route("/ws/video", get(handle_ws_video))
        .route("/ws/events", get(handle_ws_events))
        .route("/", get(serve_index))
        .route("/{*path}", get(serve_static))
        .with_state(state)
}

fn check_http_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if state.token.verify_authorization_header(raw) {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "valid `Authorization: Bearer <token>` header is required",
        ))
    }
}

fn check_ws_auth(state: &AppState, headers: &HeaderMap, query: &WsAuthQuery) -> bool {
    let header_ok = state.token.verify_authorization_header(
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
    );
    if header_ok {
        return true;
    }
    query
        .token
        .as_deref()
        .is_some_and(|t| state.token.verify(t.trim()))
}

fn json_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "code": code,
            "error": message.into(),
        })),
    )
        .into_response()
}

async fn build_status_response(state: &AppState) -> StatusResponse {
    let session_status = match state.active_session().await {
        Some(s) => Some(s.status().await),
        None => None,
    };
    let active_device_policy = session_status.as_ref().map(|s| {
        let binding = state.device_policy.binding_for(&s.serial);
        ActiveDevicePolicyView {
            serial: s.serial.clone(),
            label: binding.label,
            allowed: state.device_policy.is_allowed(&s.serial),
            read_only: binding.read_only,
            vault_rules: binding.vault.rule_count(),
            custom_patterns: binding.custom_patterns,
            approval_timeout_secs: binding.approval_timeout_secs,
            has_override: binding.has_override,
        }
    });
    StatusResponse {
        version: VERSION,
        bind: state.bind_addr.to_string(),
        vault_rules: active_device_policy
            .as_ref()
            .map_or_else(|| state.vault.rule_count(), |p| p.vault_rules),
        allowed_serials: state.device_policy.allowlist_vec(),
        configured_device_policies: state.device_policy.override_count(),
        active_device_policy,
        scanner_model_id: state.scanner.model_id(),
        scanner_active: state.scanner.is_active(),
        session: session_status,
        pending_approvals: state.approval_gate.list_pending().await,
        recent_audit: state.audit.recent().await,
    }
}

async fn handle_mcp_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match handle_jsonrpc_request(&state, req).await {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn handle_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    Json(build_status_response(&state).await).into_response()
}

async fn handle_export_audit(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    let entries = state.audit.recent().await;
    let body = serde_json::json!({
        "version": VERSION,
        "exported_at_ms": now_epoch_ms(),
        "count": entries.len(),
        "entries": entries,
    });
    let mut resp = Json(body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"scrcpy-shield-audit.json\""),
    );
    resp
}

async fn handle_list_devices(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    let active_serial = state.active_session().await.map(|s| s.serial().to_string());
    match state.action_list_devices().await {
        Ok(devices) => Json(serde_json::json!({
            "ok": true,
            "active_serial": active_serial,
            "allowed_serials": state.device_policy.allowlist_vec(),
            "devices": devices,
        }))
        .into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_switch_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SwitchDeviceRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state.action_switch_device("hud", &req.serial).await {
        Ok(status) => Json(serde_json::json!({
            "ok": true,
            "session": status,
        }))
        .into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_connect_wireless(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ConnectWirelessRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state.action_connect_wireless("hud", &req.address).await {
        Ok((message, devices)) => Json(serde_json::json!({
            "ok": true,
            "message": message,
            "devices": devices,
        }))
        .into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_ui_tree(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state.action_get_ui_tree("hud", None).await {
        Ok(pruned) => Json(serde_json::json!({
            "ok": true,
            "ui_tree": pruned,
        }))
        .into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_tap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TapRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state
        .action_tap(
            "hud",
            TapParams {
                device_serial: None,
                node_id: req.node_id,
                x: req.x,
                y: req.y,
                label: req.label,
                duration_ms: req.duration_ms,
                force_approval: req.force_approval,
            },
        )
        .await
    {
        Ok(out) => Json(serde_json::json!({
            "ok": true,
            "action": out.action,
            "kind": out.kind,
            "x": out.x,
            "y": out.y,
            "down_at_ms": out.down_at_ms,
            "up_at_ms": out.up_at_ms,
            "duration_ms": out.duration_ms,
            "approval_id": out.approval_id,
        }))
        .into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_swipe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SwipeRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state
        .action_swipe(
            "hud",
            SwipeParams {
                device_serial: None,
                x1: req.x1,
                y1: req.y1,
                x2: req.x2,
                y2: req.y2,
                duration_ms: req.duration_ms.unwrap_or(280),
            },
        )
        .await
    {
        Ok(out) => Json(serde_json::json!({
            "ok": true,
            "down_at_ms": out.down_at_ms,
            "up_at_ms": out.up_at_ms,
            "duration_ms": out.duration_ms,
        }))
        .into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<KeyRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state.action_press_key("hud", None, req.keycode).await {
        Ok(()) => Json(serde_json::json!({ "ok": true, "keycode": req.keycode })).into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_text(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TextRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state.action_type_text("hud", None, &req.text).await {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_open_url(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OpenUrlRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state.action_open_url("hud", None, &req.url).await {
        Ok(validated) => Json(serde_json::json!({ "ok": true, "url": validated })).into_response(),
        Err(err) => err.into_http_response(),
    }
}

async fn handle_resolve_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ResolveApprovalRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    match state.approval_gate.resolve(&id, req.decision).await {
        Ok(()) => Json(serde_json::json!({
            "ok": true,
            "id": id,
            "decision": req.decision,
        }))
        .into_response(),
        Err(err) => json_error(StatusCode::NOT_FOUND, "APPROVAL_NOT_FOUND", err),
    }
}

async fn handle_ws_video(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if !check_ws_auth(&state, &headers, &query) {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "valid Bearer token required for /ws/video",
        );
    }
    ws.on_upgrade(move |socket| serve_video_socket(socket, state))
}

async fn serve_video_socket(mut socket: WebSocket, state: AppState) {
    let Some(session) = state.active_session().await else {
        let _ = socket.close().await;
        return;
    };

    let snapshot = session.client_video_snapshot().await;
    if let Some(meta_frame) = snapshot.meta_frame {
        if socket
            .send(Message::Binary(meta_frame.into()))
            .await
            .is_err()
        {
            return;
        }
    }

    if snapshot.vault_blocked {
        if socket
            .send(Message::Binary(encode_ws_vault_blank_frame().into()))
            .await
            .is_err()
        {
            return;
        }
    } else {
        if let Some(cfg_frame) = snapshot.config_frame {
            if socket
                .send(Message::Binary(cfg_frame.into()))
                .await
                .is_err()
            {
                return;
            }
        }
        // Ask scrcpy-server for a fresh IDR keyframe so newly opened HUD tabs start rendering instantly.
        session.request_keyframe().await;
    }

    let mut rx = session.subscribe_video();
    let mut session_rx = state.session_events.subscribe();
    let (mut ws_tx, mut ws_rx) = socket.split();

    loop {
        tokio::select! {
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_tx.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            _ = session_rx.recv() => {
                // Close cleanly on device switch so the HUD reconnects and re-initializes WebCodecs.
                let _ = ws_tx.send(Message::Close(None)).await;
                break;
            }
            frame = rx.recv() => {
                match frame {
                    Ok(bytes) => {
                        if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Drop stale frames under backpressure to keep glass latency minimal.
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn handle_ws_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if !check_ws_auth(&state, &headers, &query) {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "valid Bearer token required for /ws/events",
        );
    }
    ws.on_upgrade(move |socket| serve_events_socket(socket, state))
}

async fn serve_events_socket(socket: WebSocket, state: AppState) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    let status = build_status_response(&state).await;
    let vault_blocked = status.session.as_ref().is_some_and(|s| s.vault.blocked);
    let ui_tree = if vault_blocked {
        None
    } else {
        state.latest_ui_tree.read().await.clone()
    };

    if send_event_json(
        &mut ws_tx,
        &ServerWsEvent::Init {
            status: Box::new(status),
            ui_tree,
        },
    )
    .await
    .is_err()
    {
        return;
    }

    let mut approval_rx = state.approval_gate.subscribe();
    let mut audit_rx = state.audit.subscribe();
    let mut ui_tree_rx = state.ui_tree_events.subscribe();
    let mut session_rx = state.session_events.subscribe();
    let mut touch_rx = state.touch_events.subscribe();
    let mut vault_rx = state.active_session().await.map(|s| s.subscribe_vault());

    loop {
        tokio::select! {
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(ClientWsCommand::ResolveApproval { id, decision }) = serde_json::from_str(&text) {
                            let _ = state.approval_gate.resolve(&id, decision).await;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if ws_tx.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            ev = approval_rx.recv() => {
                if let Ok(event) = ev {
                    if send_event_json(&mut ws_tx, &ServerWsEvent::Approval { event }).await.is_err() {
                        break;
                    }
                }
            }
            entry = audit_rx.recv() => {
                if let Ok(entry) = entry {
                    if send_event_json(&mut ws_tx, &ServerWsEvent::Audit { entry }).await.is_err() {
                        break;
                    }
                }
            }
            tree = ui_tree_rx.recv() => {
                if let Ok(ui_tree) = tree {
                    if send_event_json(&mut ws_tx, &ServerWsEvent::UiTreeUpdated { ui_tree }).await.is_err() {
                        break;
                    }
                }
            }
            touch = touch_rx.recv() => {
                if let Ok(event) = touch {
                    if send_event_json(&mut ws_tx, &ServerWsEvent::Touch { event }).await.is_err() {
                        break;
                    }
                }
            }
            switched = session_rx.recv() => {
                if switched.is_ok() {
                    vault_rx = state.active_session().await.map(|s| s.subscribe_vault());
                    let next_status = build_status_response(&state).await;
                    if send_event_json(
                        &mut ws_tx,
                        &ServerWsEvent::SessionChanged {
                            status: Box::new(next_status),
                        },
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
            }
            vault_ev = async {
                match vault_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(vault) = vault_ev {
                    if vault.blocked {
                        *state.latest_ui_tree.write().await = None;
                    }
                    if send_event_json(&mut ws_tx, &ServerWsEvent::VaultChanged { vault }).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
}

async fn send_event_json<S>(ws_tx: &mut S, event: &ServerWsEvent) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    let text = serde_json::to_string(event).map_err(|_| ())?;
    ws_tx.send(Message::Text(text.into())).await.map_err(|_| ())
}

async fn serve_index() -> Response {
    serve_asset("index.html")
}

async fn serve_static(Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.is_empty() {
        return serve_asset("index.html");
    }
    serve_asset(clean)
}

fn serve_asset(path: &str) -> Response {
    if let Some(file) = HudAssets::get(path) {
        let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
        let headers = resp.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mime_for_path(path)),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        return resp;
    }

    if path == "index.html" {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<!doctype html><html><body style='font-family:sans-serif;background:#0b1220;color:#e2e8f0;padding:2rem'>\
             <h2>scrcpy-shield HUD assets not built yet</h2>\
             <p>Run <code>npm --prefix web install &amp;&amp; npm --prefix web run build</code> then rebuild Rust binary.</p>\
             </body></html>",
        )
            .into_response();
    }

    StatusCode::NOT_FOUND.into_response()
}

fn mime_for_path(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use tokio::sync::{broadcast, RwLock};
    use tower::ServiceExt;

    use super::{build_router, AppState};
    use crate::policy::approval::ApprovalGate;
    use crate::policy::audit::AuditLog;
    use crate::policy::auth::BearerToken;
    use crate::policy::device::DevicePolicyRegistry;
    use crate::policy::vault::ProtectedAppVault;
    use crate::scanner::ScreenInjectionScanner;
    use crate::scrcpy::session::StreamConfig;

    fn test_state(allowed_serials: &[String]) -> (AppState, String) {
        let token = BearerToken::generate().expect("token");
        let raw = token.as_str().to_string();
        let (ui_tree_events, _) = broadcast::channel(8);
        let (session_events, _) = broadcast::channel(8);
        let (touch_events, _) = broadcast::channel(16);
        let vault = ProtectedAppVault::new(&[]);
        let approval_gate = ApprovalGate::new(Duration::from_secs(30));
        let stream_config = StreamConfig::default();
        let device_policy = DevicePolicyRegistry::new(
            allowed_serials,
            &std::collections::BTreeMap::new(),
            &[],
            vault.clone(),
            approval_gate.clone(),
            stream_config.clone(),
            0,
            30,
        )
        .expect("device policy");
        let state = AppState {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7788),
            token,
            vault,
            approval_gate,
            device_policy,
            audit: AuditLog::new(),
            scanner: Arc::new(ScreenInjectionScanner::default()),
            stream_config,
            scrcpy_server_override: None,
            auto_download_server: false,
            session: Arc::new(RwLock::new(None)),
            latest_ui_tree: Arc::new(RwLock::new(None)),
            ui_tree_events,
            session_events,
            touch_events,
        };
        (state, raw)
    }

    #[tokio::test]
    async fn api_and_http_mcp_enforce_bearer_token_and_uri_guard() {
        let (state, token) = test_state(&[]);
        let app = build_router(state);

        // Missing Bearer token -> 401 on REST and /mcp
        for uri in ["/api/status", "/api/devices", "/mcp"] {
            let method = if uri == "/mcp" {
                Method::POST
            } else {
                Method::GET
            };
            let body = if uri == "/mcp" {
                Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            } else {
                Body::empty()
            };
            let unauth = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(body)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        }

        // Valid Bearer token -> 200 on /api/status and /mcp
        let authed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);

        let mcp_ping = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_ping.status(), StatusCode::OK);

        // Dangerous URI scheme rejected with 403 before touching device
        let blocked_uri = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/actions/open-url")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"url":"tel:*#06#"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_uri.status(), StatusCode::FORBIDDEN);

        // Audit export requires Bearer auth and returns downloadable JSON.
        let export_unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/audit/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(export_unauth.status(), StatusCode::UNAUTHORIZED);

        let export_ok = app
            .oneshot(
                Request::builder()
                    .uri("/api/audit/export")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(export_ok.status(), StatusCode::OK);
        assert!(export_ok
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("scrcpy-shield-audit.json")));

        // Serial allowlist blocks unauthorized switch & wireless connect calls fail-closed.
        let (locked_state, locked_token) = test_state(&["LAB-ALLOWED-01".to_string()]);
        let locked_app = build_router(locked_state);
        for (uri, payload) in [
            ("/api/devices/switch", r#"{"serial":"PERSONAL-MAIN"}"#),
            ("/api/devices/connect", r#"{"address":"192.168.1.99:5555"}"#),
        ] {
            let resp = locked_app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(uri)
                        .header(header::AUTHORIZATION, format!("Bearer {locked_token}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "uri={uri}");
        }
    }
}
