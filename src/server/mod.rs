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

use crate::adb::ui_tree::{parse_and_prune_ui_tree, PrunedUiTree};
use crate::cli::VERSION;
use crate::policy::approval::{
    ActionTarget, ApprovalDecision, ApprovalEvent, ApprovalGate, ApprovalOutcome,
    PendingApprovalView, RiskVerdict,
};
use crate::policy::audit::{AuditEntry, AuditLog, AuditSeverity};
use crate::policy::auth::BearerToken;
use crate::policy::uri::validate_open_url;
use crate::policy::vault::{ProtectedAppVault, VaultState};
use crate::scanner::PromptInjectionScanner;
use crate::scrcpy::protocol::encode_ws_vault_blank_frame;
use crate::scrcpy::session::{ScrcpySession, SessionStatus};

#[derive(RustEmbed)]
#[folder = "web/dist"]
struct HudAssets;

#[derive(Clone)]
pub struct AppState {
    pub bind_addr: SocketAddr,
    pub token: BearerToken,
    pub vault: ProtectedAppVault,
    pub approval_gate: ApprovalGate,
    pub audit: AuditLog,
    pub scanner: Arc<dyn PromptInjectionScanner>,
    pub session: Option<Arc<ScrcpySession>>,
    pub latest_ui_tree: Arc<RwLock<Option<PrunedUiTree>>>,
    pub ui_tree_events: broadcast::Sender<Option<PrunedUiTree>>,
}

#[derive(Deserialize)]
struct WsAuthQuery {
    token: Option<String>,
}

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    bind: String,
    vault_rules: usize,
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
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/status", get(handle_status))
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
    let session_status = match &state.session {
        Some(s) => Some(s.status().await),
        None => None,
    };
    StatusResponse {
        version: VERSION,
        bind: state.bind_addr.to_string(),
        vault_rules: state.vault.rule_count(),
        scanner_model_id: state.scanner.model_id(),
        scanner_active: state.scanner.is_active(),
        session: session_status,
        pending_approvals: state.approval_gate.list_pending().await,
        recent_audit: state.audit.recent().await,
    }
}

async fn require_active_session(state: &AppState) -> Result<Arc<ScrcpySession>, Response> {
    state.session.clone().ok_or_else(|| {
        json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NO_DEVICE_SESSION",
            "no active Android scrcpy session connected",
        )
    })
}

async fn enforce_vault_clear(
    state: &AppState,
    session: &ScrcpySession,
    action: &str,
) -> Result<(), Response> {
    let vault_state = session.verify_vault_live(&state.vault).await;
    if vault_state.blocked {
        let pkg = vault_state
            .foreground_package
            .as_deref()
            .unwrap_or("<unknown>");
        let rule = vault_state
            .matched_rule
            .as_deref()
            .unwrap_or("fail-closed-unknown");
        state
            .audit
            .record(
                AuditSeverity::Block,
                "vault",
                format!("Blocked `{action}` while protected/unknown app '{pkg}' active ({rule})"),
            )
            .await;
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_APP_ACTIVE",
                "error": format!("action '{action}' blocked by Protected App Vault"),
                "vault": vault_state,
            })),
        )
            .into_response());
    }
    Ok(())
}

async fn handle_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    Json(build_status_response(&state).await).into_response()
}

async fn handle_ui_tree(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    let session = match require_active_session(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_vault_clear(&state, &session, "get_ui_tree").await {
        *state.latest_ui_tree.write().await = None;
        let _ = state.ui_tree_events.send(None);
        return resp;
    }

    let xml = match session.adb().dump_ui_hierarchy_xml(session.serial()).await {
        Ok(x) => x,
        Err(err) => {
            return json_error(StatusCode::BAD_GATEWAY, "UI_DUMP_FAILED", err);
        }
    };
    let (w, h) = session.video_dimensions().await;
    let pruned =
        match parse_and_prune_ui_tree(&xml, w, h, &state.approval_gate, state.scanner.as_ref()) {
            Ok(tree) => tree,
            Err(err) => {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "UI_PARSE_FAILED", err)
            }
        };

    *state.latest_ui_tree.write().await = Some(pruned.clone());
    let _ = state.ui_tree_events.send(Some(pruned.clone()));
    state
        .audit
        .record(
            AuditSeverity::Info,
            "ui_tree",
            format!(
                "Pruned UI tree: {}/{} nodes kept (-{}% noise)",
                pruned.kept_nodes, pruned.total_raw_nodes, pruned.reduction_percent
            ),
        )
        .await;

    Json(serde_json::json!({
        "ok": true,
        "ui_tree": pruned,
    }))
    .into_response()
}

async fn handle_tap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TapRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    let session = match require_active_session(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_vault_clear(&state, &session, "tap").await {
        return resp;
    }

    let (screen_width, screen_height) = session.video_dimensions().await;
    let target = if let Some(node_id) = req.node_id {
        let maybe_node = state
            .latest_ui_tree
            .read()
            .await
            .as_ref()
            .and_then(|t| t.nodes.iter().find(|n| n.id == node_id).cloned());
        let Some(node) = maybe_node else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "NODE_NOT_FOUND",
                format!("UI node [{node_id}] not found; call /api/ui-tree first"),
            );
        };
        ActionTarget {
            action: format!("tap_node[{node_id}]"),
            x: node.center_x,
            y: node.center_y,
            screen_width,
            screen_height,
            bounds: Some(node.bounds),
            label: Some(node.label),
            resource_id: node.resource_id,
            raw_coordinate_tap: false,
            force_approval: req.force_approval,
        }
    } else {
        let (Some(x), Some(y)) = (req.x, req.y) else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_TAP",
                "either `node_id` or both `x` and `y` must be provided",
            );
        };
        ActionTarget {
            action: "tap_xy".to_string(),
            x,
            y,
            screen_width,
            screen_height,
            bounds: None,
            label: req.label,
            resource_id: None,
            raw_coordinate_tap: true,
            force_approval: req.force_approval,
        }
    };

    let mut approval_used = None;
    if let RiskVerdict::RequireApproval { reason } = state.approval_gate.classify(&target) {
        state
            .audit
            .record(
                AuditSeverity::Warn,
                "approval",
                format!(
                    "Holding {} at ({},{}) for red-crosshair approval: {reason}",
                    target.action, target.x, target.y
                ),
            )
            .await;
        match state.approval_gate.request_approval(&target, reason).await {
            ApprovalOutcome::Allowed { id } => {
                approval_used = Some(id);
                // Re-check vault after waiting for human confirmation to eliminate TOCTOU race.
                if let Err(resp) = enforce_vault_clear(&state, &session, "tap_post_approval").await
                {
                    return resp;
                }
            }
            ApprovalOutcome::Denied { id, reason } => {
                state
                    .audit
                    .record(
                        AuditSeverity::Block,
                        "approval",
                        format!("Denied {} ({id}): {reason}", target.action),
                    )
                    .await;
                return json_error(StatusCode::FORBIDDEN, "APPROVAL_DENIED", reason);
            }
            ApprovalOutcome::TimedOut { id } => {
                state
                    .audit
                    .record(
                        AuditSeverity::Block,
                        "approval",
                        format!("Timed out {} ({id}) -> fail-closed DENY", target.action),
                    )
                    .await;
                return json_error(
                    StatusCode::FORBIDDEN,
                    "APPROVAL_TIMED_OUT",
                    "human approval timed out (fail-closed DENY)",
                );
            }
        }
    }

    if let Err(err) = session.inject_tap(target.x, target.y).await {
        return json_error(StatusCode::BAD_GATEWAY, "CONTROL_FAILED", err);
    }

    state
        .audit
        .record(
            AuditSeverity::Info,
            "control",
            format!(
                "Executed {} at ({},{}) {}",
                target.action,
                target.x,
                target.y,
                target.label.as_deref().unwrap_or("")
            ),
        )
        .await;

    Json(serde_json::json!({
        "ok": true,
        "action": target.action,
        "x": target.x,
        "y": target.y,
        "approval_id": approval_used,
    }))
    .into_response()
}

async fn handle_swipe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SwipeRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    let session = match require_active_session(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_vault_clear(&state, &session, "swipe").await {
        return resp;
    }

    let duration_ms = req.duration_ms.unwrap_or(280).clamp(40, 3000);
    if let Err(err) = session
        .inject_swipe(req.x1, req.y1, req.x2, req.y2, duration_ms)
        .await
    {
        return json_error(StatusCode::BAD_GATEWAY, "CONTROL_FAILED", err);
    }
    state
        .audit
        .record(
            AuditSeverity::Info,
            "control",
            format!(
                "Swipe ({},{}) -> ({},{}) in {duration_ms}ms",
                req.x1, req.y1, req.x2, req.y2
            ),
        )
        .await;

    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn handle_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<KeyRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    let session = match require_active_session(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_vault_clear(&state, &session, "press_key").await {
        return resp;
    }

    if let Err(err) = session.inject_keycode(req.keycode).await {
        return json_error(StatusCode::BAD_GATEWAY, "CONTROL_FAILED", err);
    }
    state
        .audit
        .record(
            AuditSeverity::Info,
            "control",
            format!("Injected Android keycode {}", req.keycode),
        )
        .await;
    Json(serde_json::json!({ "ok": true, "keycode": req.keycode })).into_response()
}

async fn handle_text(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TextRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    let session = match require_active_session(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_vault_clear(&state, &session, "type_text").await {
        return resp;
    }

    if let Err(err) = session.inject_text(&req.text).await {
        return json_error(StatusCode::BAD_REQUEST, "TEXT_REJECTED", err);
    }
    state
        .audit
        .record(
            AuditSeverity::Info,
            "control",
            format!("Injected {} bytes of text", req.text.len()),
        )
        .await;
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn handle_open_url(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OpenUrlRequest>,
) -> Response {
    if let Err(resp) = check_http_auth(&state, &headers) {
        return resp;
    }
    let validated = match validate_open_url(&req.url) {
        Ok(u) => u,
        Err(err) => {
            state
                .audit
                .record(
                    AuditSeverity::Block,
                    "uri_guard",
                    format!("Rejected open_url '{}': {err}", req.url),
                )
                .await;
            return json_error(StatusCode::FORBIDDEN, "URI_BLOCKED", err);
        }
    };

    let session = match require_active_session(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_vault_clear(&state, &session, "open_url").await {
        return resp;
    }

    if let Err(err) = session.adb().open_url(session.serial(), &validated).await {
        return json_error(StatusCode::BAD_GATEWAY, "OPEN_URL_FAILED", err);
    }
    state
        .audit
        .record(
            AuditSeverity::Info,
            "uri_guard",
            format!("Opened {validated}"),
        )
        .await;
    Json(serde_json::json!({ "ok": true, "url": validated })).into_response()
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
    let Some(session) = state.session.clone() else {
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
    let mut vault_rx = state.session.as_ref().map(|s| s.subscribe_vault());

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
    use crate::policy::vault::ProtectedAppVault;
    use crate::scanner::ReservedOnnxScanner;

    fn test_state() -> (AppState, String) {
        let token = BearerToken::generate().expect("token");
        let raw = token.as_str().to_string();
        let (ui_tree_events, _) = broadcast::channel(8);
        let state = AppState {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7788),
            token,
            vault: ProtectedAppVault::new(&[]),
            approval_gate: ApprovalGate::new(Duration::from_secs(30)),
            audit: AuditLog::new(),
            scanner: Arc::new(ReservedOnnxScanner),
            session: None,
            latest_ui_tree: Arc::new(RwLock::new(None)),
            ui_tree_events,
        };
        (state, raw)
    }

    #[tokio::test]
    async fn api_enforces_bearer_token_and_uri_guard() {
        let (state, token) = test_state();
        let app = build_router(state);

        // Missing Bearer token -> 401
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Valid Bearer token -> 200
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

        // Dangerous URI scheme rejected with 403 before touching device
        let blocked_uri = app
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
    }
}
