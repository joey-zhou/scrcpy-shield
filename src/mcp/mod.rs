use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::adb::screenshot::CropRegion;
use crate::cli::VERSION;
use crate::server::actions::{parse_android_key, ScreenshotCropParams, TapParams};
use crate::server::AppState;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Runs the stdio JSON-RPC 2.0 MCP loop. Each request executes on its own task so concurrent
/// `ping` or read calls stay responsive while a sensitive `tap_node`/`tap_xy` awaits human approval.
pub async fn run_stdio_server(state: AppState) -> Result<(), String> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let mut in_flight = JoinSet::new();

    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| format!("failed reading MCP stdin: {e}"))?
    {
        while in_flight.try_join_next().is_some() {}

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let resp = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {err}"));
                write_stdio_response(&stdout, &resp).await?;
                continue;
            }
        };

        let state_cloned = state.clone();
        let stdout_cloned = stdout.clone();
        in_flight.spawn(async move {
            if let Some(resp) = handle_jsonrpc_request(&state_cloned, req).await {
                let _ = write_stdio_response(&stdout_cloned, &resp).await;
            }
        });
    }

    // Drain in-flight introspection/fast responses before exiting on stdin EOF.
    let _ = timeout(Duration::from_secs(2), async {
        while in_flight.join_next().await.is_some() {}
    })
    .await;

    Ok(())
}

async fn write_stdio_response(
    stdout: &Arc<Mutex<tokio::io::Stdout>>,
    resp: &JsonRpcResponse,
) -> Result<(), String> {
    let serialized =
        serde_json::to_string(resp).map_err(|e| format!("JSON-RPC serialize error: {e}"))?;
    let mut out = stdout.lock().await;
    out.write_all(serialized.as_bytes())
        .await
        .map_err(|e| format!("failed writing MCP stdout: {e}"))?;
    out.write_all(b"\n")
        .await
        .map_err(|e| format!("failed writing MCP newline: {e}"))?;
    out.flush()
        .await
        .map_err(|e| format!("failed flushing MCP stdout: {e}"))
}

/// Dispatches a single MCP JSON-RPC 2.0 request. Returns `None` for notifications (no `id`).
pub async fn handle_jsonrpc_request(
    state: &AppState,
    req: JsonRpcRequest,
) -> Option<JsonRpcResponse> {
    if req.jsonrpc != "2.0" {
        return req
            .id
            .map(|id| JsonRpcResponse::err(id, -32600, "jsonrpc must be '2.0'"));
    }

    // Notifications omit `id` and expect no JSON-RPC reply.
    let id = req.id?;

    match req.method.as_str() {
        "initialize" => {
            let requested_version = req
                .params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(MCP_PROTOCOL_VERSION);
            Some(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": requested_version,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "scrcpy-shield",
                        "version": VERSION
                    },
                    "instructions": "Security-firewalled Android MCP gateway over scrcpy. Prefer `get_ui_tree` + `tap_node` over full screenshots to save ~85% vision tokens. Protected banking/payment/2FA/settings apps are automatically blanked and blocked (fail-closed); sensitive clicks pause for human red-crosshair approval (Space/Esc)."
                }),
            ))
        }
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => Some(JsonRpcResponse::ok(
            id,
            json!({ "tools": tool_definitions() }),
        )),
        "resources/list" => Some(JsonRpcResponse::ok(id, json!({ "resources": [] }))),
        "prompts/list" => Some(JsonRpcResponse::ok(id, json!({ "prompts": [] }))),
        "tools/call" => {
            let Some(name) = req.params.get("name").and_then(Value::as_str) else {
                return Some(JsonRpcResponse::err(
                    id,
                    -32602,
                    "missing required string param `name`",
                ));
            };
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = execute_tool(state, name, args).await;
            Some(JsonRpcResponse::ok(id, result))
        }
        other => Some(JsonRpcResponse::err(
            id,
            -32601,
            format!("method not found: {other}"),
        )),
    }
}

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "list_devices",
            "description": "List Android devices detected via ADB along with the active scrcpy-shield session status.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_ui_tree",
            "description": "Capture and prune the current Android accessibility tree into compact numbered interactive nodes `[1] Label (x,y,w,h)` (saving ~85% vision tokens) and overlay green boxes on the live browser HUD. Blocked fail-closed when a protected app is active.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "screenshot_crop",
            "description": "Capture an on-demand cropped PNG screenshot by `node_id` or video-space bounding box `(x, y, width, height)` (or downscaled full screen if omitted). Fail-closed: returns a black placeholder card when a protected app is active.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": { "type": "integer", "minimum": 1, "description": "Optional UI node ID from latest get_ui_tree" },
                    "x": { "type": "integer", "description": "Left coordinate in video space" },
                    "y": { "type": "integer", "description": "Top coordinate in video space" },
                    "width": { "type": "integer", "minimum": 1, "description": "Crop width in video space" },
                    "height": { "type": "integer", "minimum": 1, "description": "Crop height in video space" },
                    "padding": { "type": "integer", "minimum": 0, "default": 16, "description": "Optional padding in video pixels around crop region" },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 1280, "default": 640, "description": "Maximum output dimension in pixels" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "tap_node",
            "description": "Tap a numbered UI element from the latest `get_ui_tree` by `node_id`. High-risk targets (Pay/Send/Delete/Install/Grant or custom regex policies) suspend for live red-crosshair browser approval (Space Allow / Esc Deny / 30s timeout DENY).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": { "type": "integer", "minimum": 1, "description": "Sequential node ID from get_ui_tree" },
                    "force_approval": { "type": "boolean", "default": false, "description": "Force human red-crosshair approval even on safe labels" }
                },
                "required": ["node_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "tap_xy",
            "description": "Tap raw `(x, y)` coordinates in scrcpy video space. Always triggers the live red-crosshair approval gate before touching the device.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "x": { "type": "integer", "description": "X coordinate in video space" },
                    "y": { "type": "integer", "description": "Y coordinate in video space" },
                    "label": { "type": "string", "description": "Human-readable description displayed on the browser red-crosshair banner" }
                },
                "required": ["x", "y"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "swipe",
            "description": "Swipe smoothly from `(x1, y1)` to `(x2, y2)` in video coordinate space.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "x1": { "type": "integer" },
                    "y1": { "type": "integer" },
                    "x2": { "type": "integer" },
                    "y2": { "type": "integer" },
                    "duration_ms": { "type": "integer", "minimum": 40, "maximum": 3000, "default": 280 }
                },
                "required": ["x1", "y1", "x2", "y2"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "type_text",
            "description": "Inject UTF-8 text (up to 300 bytes) into the currently focused Android input field via scrcpy binary control channel.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string", "minLength": 1, "maxLength": 300 }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "press_key",
            "description": "Press an Android hardware/navigation key by name (`home`, `back`, `enter`, `delete`, `recents`, `volume_up`, `volume_down`, `power`) or numeric Android KeyEvent keycode.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": { "description": "Key name string or integer Android keycode" }
                },
                "required": ["key"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "open_url",
            "description": "Open a web URL on Android via VIEW intent. Strictly allows `http://` and `https://` only; blocks `tel:`, `sms:`, `file:`, `content:`, `intent:`, USSD, and shell metacharacters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "http:// or https:// URL" }
                },
                "required": ["url"],
                "additionalProperties": false
            }
        }),
    ]
}

async fn execute_tool(state: &AppState, name: &str, args: Value) -> Value {
    match name {
        "list_devices" => match state.action_list_devices().await {
            Ok(devices) => {
                let active_serial = state.session.as_ref().map(|s| s.serial().to_string());
                let payload = json!({
                    "active_serial": active_serial,
                    "devices": devices,
                });
                tool_text_ok(serde_json::to_string_pretty(&payload).unwrap_or_default())
            }
            Err(err) => tool_error(err.code, &err.message),
        },
        "get_ui_tree" => match state.action_get_ui_tree("mcp").await {
            Ok(tree) => {
                let (w, h) = match &state.session {
                    Some(s) => s.video_dimensions().await,
                    None => (0, 0),
                };
                let warning = if !tree.injection_scan.safe {
                    format!(
                        "[ON-SCREEN INJECTION BLOCKED: {} — poisoned node text redacted]\n",
                        tree.injection_scan
                            .flagged_reason
                            .as_deref()
                            .unwrap_or("prompt injection detected")
                    )
                } else {
                    String::new()
                };
                let summary = format!(
                    "{warning}UI Tree: {}/{} nodes kept (-{}% noise) | video {}x{} | scanner {} ({})\n\n{}",
                    tree.kept_nodes,
                    tree.total_raw_nodes,
                    tree.reduction_percent,
                    w,
                    h,
                    tree.injection_scan.model_id,
                    tree.injection_scan.engine,
                    if tree.compact_text.is_empty() {
                        "(no interactive or labeled nodes found)"
                    } else {
                        tree.compact_text.as_str()
                    }
                );
                tool_text_ok(summary)
            }
            Err(err) => tool_error(err.code, &err.message),
        },
        "screenshot_crop" => {
            let node_id = args
                .get("node_id")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let region = match (
                args.get("x").and_then(Value::as_i64),
                args.get("y").and_then(Value::as_i64),
                args.get("width").and_then(Value::as_i64),
                args.get("height").and_then(Value::as_i64),
            ) {
                (Some(x), Some(y), Some(w), Some(h)) => Some(CropRegion {
                    x: x as i32,
                    y: y as i32,
                    width: w as i32,
                    height: h as i32,
                }),
                (None, None, None, None) => None,
                _ => {
                    return tool_error(
                        "INVALID_PARAMS",
                        "provide either `node_id`, all four of `x/y/width/height`, or none for downscaled full screen",
                    );
                }
            };
            let padding = args
                .get("padding")
                .and_then(Value::as_u64)
                .map(|v| v.min(200) as u32)
                .unwrap_or(16);
            let max_dim = args
                .get("max_dim")
                .and_then(Value::as_u64)
                .map(|v| v.clamp(64, 1280) as u32)
                .unwrap_or(640);

            match state
                .action_screenshot_crop(
                    "mcp",
                    ScreenshotCropParams {
                        node_id,
                        region,
                        padding,
                        max_dim,
                    },
                )
                .await
            {
                Ok(img) => {
                    let caption = if img.vault_masked {
                        "PROTECTED_APP_ACTIVE: foreground app is protected or unknown; returning blank black placeholder card (zero pixels leaked).".to_string()
                    } else {
                        format!(
                            "Captured cropped PNG ({}x{}, {} bytes).",
                            img.width,
                            img.height,
                            img.png_bytes.len()
                        )
                    };
                    json!({
                        "isError": img.vault_masked,
                        "content": [
                            { "type": "text", "text": caption },
                            {
                                "type": "image",
                                "data": img.to_base64(),
                                "mimeType": "image/png"
                            }
                        ]
                    })
                }
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "tap_node" => {
            let Some(node_id) = args
                .get("node_id")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
            else {
                return tool_error("INVALID_PARAMS", "required positive integer `node_id`");
            };
            let force_approval = args
                .get("force_approval")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match state
                .action_tap(
                    "mcp",
                    TapParams {
                        node_id: Some(node_id),
                        x: None,
                        y: None,
                        label: None,
                        force_approval,
                    },
                )
                .await
            {
                Ok(out) => tool_text_ok(format!(
                    "Tapped {} at ({}, {}) {}{}",
                    out.action,
                    out.x,
                    out.y,
                    out.label.as_deref().unwrap_or(""),
                    out.approval_id
                        .as_deref()
                        .map(|id| format!(" [approved: {id}]"))
                        .unwrap_or_default()
                )),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "tap_xy" => {
            let (Some(x), Some(y)) = (
                args.get("x").and_then(Value::as_i64),
                args.get("y").and_then(Value::as_i64),
            ) else {
                return tool_error("INVALID_PARAMS", "required integer coordinates `x` and `y`");
            };
            let label = args.get("label").and_then(Value::as_str).map(String::from);
            match state
                .action_tap(
                    "mcp",
                    TapParams {
                        node_id: None,
                        x: Some(x as i32),
                        y: Some(y as i32),
                        label,
                        force_approval: false,
                    },
                )
                .await
            {
                Ok(out) => tool_text_ok(format!(
                    "Tapped ({}, {}){}",
                    out.x,
                    out.y,
                    out.approval_id
                        .as_deref()
                        .map(|id| format!(" [approved: {id}]"))
                        .unwrap_or_default()
                )),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "swipe" => {
            let (Some(x1), Some(y1), Some(x2), Some(y2)) = (
                args.get("x1").and_then(Value::as_i64),
                args.get("y1").and_then(Value::as_i64),
                args.get("x2").and_then(Value::as_i64),
                args.get("y2").and_then(Value::as_i64),
            ) else {
                return tool_error("INVALID_PARAMS", "required integers `x1`, `y1`, `x2`, `y2`");
            };
            let duration_ms = args
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(280) as u32;
            match state
                .action_swipe(
                    "mcp",
                    x1 as i32,
                    y1 as i32,
                    x2 as i32,
                    y2 as i32,
                    duration_ms,
                )
                .await
            {
                Ok(ms) => tool_text_ok(format!("Swiped ({x1},{y1}) -> ({x2},{y2}) in {ms}ms")),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "type_text" => {
            let Some(text) = args.get("text").and_then(Value::as_str) else {
                return tool_error("INVALID_PARAMS", "required string `text`");
            };
            match state.action_type_text("mcp", text).await {
                Ok(()) => tool_text_ok(format!("Typed {} bytes of text", text.len())),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "press_key" => {
            let Some(key_val) = args.get("key").or_else(|| args.get("keycode")) else {
                return tool_error("INVALID_PARAMS", "required `key` (name or integer keycode)");
            };
            let keycode = match parse_android_key(key_val) {
                Ok(code) => code,
                Err(msg) => return tool_error("INVALID_PARAMS", &msg),
            };
            match state.action_press_key("mcp", keycode).await {
                Ok(()) => tool_text_ok(format!("Pressed Android keycode {keycode}")),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "open_url" => {
            let Some(url) = args.get("url").and_then(Value::as_str) else {
                return tool_error("INVALID_PARAMS", "required string `url`");
            };
            match state.action_open_url("mcp", url).await {
                Ok(validated) => tool_text_ok(format!("Opened {validated}")),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        other => tool_error("UNKNOWN_TOOL", &format!("unknown MCP tool '{other}'")),
    }
}

fn tool_text_ok(text: String) -> Value {
    json!({
        "isError": false,
        "content": [
            { "type": "text", "text": text }
        ]
    })
}

fn tool_error(code: &str, message: &str) -> Value {
    json!({
        "isError": true,
        "content": [
            { "type": "text", "text": format!("[{code}] {message}") }
        ]
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use tokio::sync::{broadcast, RwLock};

    use super::{handle_jsonrpc_request, JsonRpcRequest};
    use crate::policy::approval::ApprovalGate;
    use crate::policy::audit::AuditLog;
    use crate::policy::auth::BearerToken;
    use crate::policy::vault::ProtectedAppVault;
    use crate::scanner::ScreenInjectionScanner;
    use crate::server::actions::parse_android_key;
    use crate::server::AppState;

    fn test_state() -> AppState {
        let (ui_tree_events, _) = broadcast::channel(8);
        AppState {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7788),
            token: BearerToken::generate().expect("token"),
            vault: ProtectedAppVault::new(&[]),
            approval_gate: ApprovalGate::new(Duration::from_secs(30)),
            audit: AuditLog::new(),
            scanner: Arc::new(ScreenInjectionScanner::default()),
            session: None,
            latest_ui_tree: Arc::new(RwLock::new(None)),
            ui_tree_events,
        }
    }

    #[tokio::test]
    async fn mcp_protocol_exposes_nine_tools_and_blocks_dangerous_uris() {
        let state = test_state();

        let init = handle_jsonrpc_request(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "initialize".to_string(),
                params: json!({ "protocolVersion": "2025-03-26" }),
            },
        )
        .await
        .expect("init response");
        assert!(init.error.is_none());
        assert_eq!(init.result.unwrap()["serverInfo"]["name"], "scrcpy-shield");

        // Notification without `id` returns None.
        let notif = handle_jsonrpc_request(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: None,
                method: "notifications/initialized".to_string(),
                params: json!({}),
            },
        )
        .await;
        assert!(notif.is_none());

        let listed = handle_jsonrpc_request(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(2)),
                method: "tools/list".to_string(),
                params: json!({}),
            },
        )
        .await
        .expect("tools list");
        let tools = listed.result.unwrap()["tools"]
            .as_array()
            .cloned()
            .expect("tools array");
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(
            names,
            vec![
                "list_devices",
                "get_ui_tree",
                "screenshot_crop",
                "tap_node",
                "tap_xy",
                "swipe",
                "type_text",
                "press_key",
                "open_url"
            ]
        );

        let blocked_call = handle_jsonrpc_request(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(3)),
                method: "tools/call".to_string(),
                params: json!({
                    "name": "open_url",
                    "arguments": { "url": "intent:#Intent;scheme=tel;end" }
                }),
            },
        )
        .await
        .expect("blocked uri call");
        let result = blocked_call.result.unwrap();
        assert_eq!(result["isError"], true);
        assert!(result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("URI_BLOCKED"));

        let resources = handle_jsonrpc_request(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(4)),
                method: "resources/list".to_string(),
                params: json!({}),
            },
        )
        .await
        .expect("resources list");
        assert_eq!(resources.result.unwrap()["resources"], json!([]));

        let prompts = handle_jsonrpc_request(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(5)),
                method: "prompts/list".to_string(),
                params: json!({}),
            },
        )
        .await
        .expect("prompts list");
        assert_eq!(prompts.result.unwrap()["prompts"], json!([]));

        assert_eq!(parse_android_key(&json!("back")).unwrap(), 4);
        assert_eq!(parse_android_key(&json!("home")).unwrap(), 3);
        assert_eq!(parse_android_key(&json!(66)).unwrap(), 66);
        assert!(parse_android_key(&json!("invalid_key")).is_err());
    }
}
