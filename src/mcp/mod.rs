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
use crate::server::actions::{
    parse_android_key, LaunchIsolatedAppParams, ScreenshotCropParams, SwipeParams, TapParams,
};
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
                    "instructions": "Security-firewalled Android MCP gateway over scrcpy. Prefer `get_ui_tree` + `tap_node` over full screenshots to save ~85% vision tokens. Protected banking/payment/2FA/settings apps are automatically blanked and blocked (fail-closed); sensitive clicks pause for human red-crosshair approval (Space/Esc). Optional `device_serial` pins actions to an allowlisted phone (fail-closed on mismatch or unauthorized serial), and `duration_ms` >= 400 triggers long-press with live HUD touch trajectory & ms ruler visualization."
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
            "description": "Discover all USB and wireless ADB Android devices currently visible to the host along with each device's serial, connection state (`device`, `offline`, `unauthorized`), model, and which serial is attached to the active scrcpy-shield session. Call this first when verifying connectivity or before switching devices with `select_device`.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "select_device",
            "description": "Switch the active scrcpy-shield video/control session to another online USB or wireless Android device, optionally connecting to a Wi-Fi ADB `host:port` endpoint first. Cleanly tears down the previous ADB tunnel, pushes scrcpy-server v5.2 (or legacy v3.1 fallback) to the new target, and notifies the live 60fps browser HUD.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target ADB device serial returned by `list_devices` (e.g. `R58M123456A` for USB or `192.168.1.50:5555` for wireless ADB)."
                    },
                    "wireless_address": {
                        "type": "string",
                        "minLength": 3,
                        "description": "Optional Wi-Fi ADB `host:port` endpoint to run `adb connect` against before switching (e.g. `192.168.1.50:5555`). If `serial` is omitted, `wireless_address` is also used as the target serial."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_ui_tree",
            "description": "Capture and prune the current Android accessibility hierarchy into compact sequential numbered nodes `[1] Label (x,y,w,h)` scaled to scrcpy video coordinates (reducing vision token usage by ~68%-85%), overlay green numbered boxes on the live 60fps HUD, and redact any detected on-screen prompt injections. Fails closed with `PROTECTED_APP_ACTIVE` when a protected banking/payment/2FA/settings app or unknown foreground window is active.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "screenshot_crop",
            "description": "Capture an on-demand cropped PNG screenshot by `node_id` (from the latest `get_ui_tree`) or explicit video-space bounding box `(x, y, width, height)`, or a downscaled full screen if no region is provided. Fails closed when a protected app is active by returning a dark red-bordered black placeholder PNG without reading device pixels.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional sequential UI node ID from the most recent `get_ui_tree` call to crop tightly around that widget."
                    },
                    "x": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Left edge X coordinate of the crop box in scrcpy video pixels (must be paired with `y`, `width`, and `height`)."
                    },
                    "y": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Top edge Y coordinate of the crop box in scrcpy video pixels (must be paired with `x`, `width`, and `height`)."
                    },
                    "width": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Width of the crop box in scrcpy video pixels."
                    },
                    "height": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Height of the crop box in scrcpy video pixels."
                    },
                    "padding": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 200,
                        "default": 16,
                        "description": "Extra margin in video pixels added around each side of the cropped region for visual context."
                    },
                    "max_dim": {
                        "type": "integer",
                        "minimum": 64,
                        "maximum": 1280,
                        "default": 640,
                        "description": "Maximum pixel dimension (longest side) of the returned PNG; larger crops are downscaled proportionally."
                    },
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "tap_node",
            "description": "Tap (or long-press with `duration_ms >= 400`) the center of a numbered UI element from the latest `get_ui_tree` call by `node_id` via the scrcpy binary touch channel. Enforces live Protected App Vault checks before and after approval; targets matching sensitive keywords (Pay/Send/Delete/Install/Grant) or custom `--approve-pattern` regexes suspend for interactive red-crosshair browser approval (`Space` Allow / `Esc` Deny / timeout DENY). Broadcasts live touch crosshair/duration telemetry to the HUD.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "1-based sequential node ID from the most recent `get_ui_tree` response."
                    },
                    "duration_ms": {
                        "type": "integer",
                        "minimum": 20,
                        "maximum": 5000,
                        "description": "Optional press hold duration in milliseconds (default ~35ms tap; >= 400ms performs a long press)."
                    },
                    "force_approval": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, always pause for human red-crosshair approval on the browser HUD even if the node label appears benign."
                    },
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "required": ["node_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "tap_xy",
            "description": "Tap (or long-press with `duration_ms >= 400`) explicit `(x, y)` coordinates in scrcpy video space when an element is not represented in `get_ui_tree` (e.g. canvas or game UI). Because untargeted coordinate taps bypass semantic label verification, every `tap_xy` call suspends for live red-crosshair browser approval (`Space` Allow / `Esc` Deny / timeout DENY) and is hard-blocked inside protected apps. Broadcasts live touch crosshair/duration telemetry to the HUD.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "x": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Horizontal tap coordinate in scrcpy video pixels (0 is left edge; see video dimensions returned by `get_ui_tree`)."
                    },
                    "y": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Vertical tap coordinate in scrcpy video pixels (0 is top edge; see video dimensions returned by `get_ui_tree`)."
                    },
                    "duration_ms": {
                        "type": "integer",
                        "minimum": 20,
                        "maximum": 5000,
                        "description": "Optional press hold duration in milliseconds (default ~35ms tap; >= 400ms performs a long press)."
                    },
                    "label": {
                        "type": "string",
                        "maxLength": 120,
                        "description": "Short human-readable explanation of what this tap intends to click, displayed on the browser HUD red-crosshair approval banner."
                    },
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "required": ["x", "y"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "swipe",
            "description": "Perform a smooth linear-interpolated touch swipe gesture from `(x1, y1)` to `(x2, y2)` in scrcpy video coordinate space (for scrolling lists, dismissing sheets, or paging carousels) while streaming the live swipe trajectory and duration ruler to the HUD. Blocked fail-closed whenever a protected app is in the foreground.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "x1": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Gesture start X coordinate in scrcpy video pixels (e.g. `360` for horizontal center of a 720px-wide stream)."
                    },
                    "y1": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Gesture start Y coordinate in scrcpy video pixels (e.g. `1000` near lower screen to scroll downward)."
                    },
                    "x2": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Gesture end X coordinate in scrcpy video pixels."
                    },
                    "y2": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Gesture end Y coordinate in scrcpy video pixels (e.g. `300` near upper screen to scroll downward)."
                    },
                    "duration_ms": {
                        "type": "integer",
                        "minimum": 40,
                        "maximum": 3000,
                        "default": 280,
                        "description": "Total swipe duration in milliseconds; shorter values produce faster flings and longer values produce controlled drags."
                    },
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "required": ["x1", "y1", "x2", "y2"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "type_text",
            "description": "Inject UTF-8 text into the currently focused Android input field over the scrcpy binary control channel (tap the target EditText node first so it holds keyboard focus). Blocked fail-closed when a protected app is active.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 300,
                        "description": "UTF-8 string to type into the focused Android text field (maximum 300 bytes per scrcpy protocol limit)."
                    },
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "press_key",
            "description": "Send a single Android hardware or navigation key press (DOWN + UP) via the scrcpy binary control channel. Supports common key names (`home`, `back`, `enter`, `delete`, `backspace`, `tab`, `space`, `escape`, `recents`, `search`, `menu`, `volume_up`, `volume_down`, `power`) or any raw Android `KeyEvent.KEYCODE_*` integer. Blocked fail-closed when a protected app is active.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": {
                        "description": "Friendly Android key name (`home`, `back`, `enter`, `delete`, `recents`, `volume_up`, `volume_down`, `power`) or numeric `KeyEvent.KEYCODE_*` integer (e.g. `4` for BACK, `3` for HOME, `66` for ENTER)."
                    },
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "required": ["key"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "open_url",
            "description": "Launch a web URL on the Android device via an `android.intent.action.VIEW` intent. Strictly enforces an `http://` and `https://` allowlist—hard-rejecting `tel:`, `sms:`, `file:`, `content:`, `intent:`, USSD codes, and shell metacharacters—and is blocked fail-closed inside protected apps.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "minLength": 8,
                        "maxLength": 2048,
                        "description": "Absolute `http://` or `https://` URL to open on the Android device (non-HTTP schemes and whitespace/shell characters are rejected)."
                    },
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "required": ["url"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "launch_isolated_app",
            "description": "Launch an Android app inside an isolated background virtual display (`scrcpy-server v5.2` `new_display` + `vd_destroy_content=true`) so the AI agent never steals focus from or peeks at the user's primary screen and personal notifications. Refuses protected banking/payment/2FA/settings packages fail-closed and scopes Vault/screenshot checks strictly to the virtual `display_id`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "package": {
                        "type": "string",
                        "minLength": 3,
                        "maxLength": 255,
                        "description": "Strict Android application package name to launch inside the isolated virtual display (e.g. `com.example.app`)."
                    },
                    "virtual_display": {
                        "type": "string",
                        "minLength": 7,
                        "maxLength": 20,
                        "description": "Optional `<WxH/DPI>` virtual display spec (e.g. `1080x1920/240`). Defaults to server `--virtual-display` or `1080x1920/240`."
                    },
                    "vd_desktop_mode": {
                        "type": "boolean",
                        "default": false,
                        "description": "Opt-in Android 17 virtual display desktop mode (`--vd-desktop-mode`, supported on scrcpy v5.2)."
                    },
                    "force_stop": {
                        "type": "boolean",
                        "default": false,
                        "description": "Force-stop the target app before starting it inside the virtual display."
                    },
                    "device_serial": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional ADB serial lock; fails closed if unauthorized or mismatched with the active session."
                    }
                },
                "required": ["package"],
                "additionalProperties": false
            }
        }),
    ]
}

async fn execute_tool(state: &AppState, name: &str, args: Value) -> Value {
    let device_serial = args
        .get("device_serial")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match name {
        "list_devices" => match state.action_list_devices().await {
            Ok(devices) => {
                let active_serial = state.active_session().await.map(|s| s.serial().to_string());
                let payload = json!({
                    "active_serial": active_serial,
                    "allowed_serials": state.device_policy.allowlist_vec(),
                    "devices": devices,
                });
                tool_text_ok(serde_json::to_string_pretty(&payload).unwrap_or_default())
            }
            Err(err) => tool_error(err.code, &err.message),
        },
        "select_device" => {
            let wireless = args
                .get("wireless_address")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut connect_note = String::new();
            if let Some(addr) = wireless {
                match state.action_connect_wireless("mcp", addr).await {
                    Ok((msg, _)) => {
                        connect_note = format!(" ({msg})");
                    }
                    Err(err) => return tool_error(err.code, &err.message),
                }
            }

            let target_serial = args
                .get("serial")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(wireless);
            let Some(serial) = target_serial else {
                return tool_error(
                    "INVALID_PARAMS",
                    "provide `serial` or `wireless_address` (e.g. `192.168.1.50:5555`)",
                );
            };

            match state.action_switch_device("mcp", serial).await {
                Ok(status) => tool_text_ok(format!(
                    "Switched active device to {} ({}x{} {}){connect_note}",
                    status.serial,
                    status.width,
                    status.height,
                    status.codec.as_deref().unwrap_or("h264")
                )),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "get_ui_tree" => match state.action_get_ui_tree("mcp", device_serial).await {
            Ok(tree) => {
                let (w, h) = match state.active_session().await {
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
                        device_serial: device_serial.map(String::from),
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
            let duration_ms = args
                .get("duration_ms")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let force_approval = args
                .get("force_approval")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match state
                .action_tap(
                    "mcp",
                    TapParams {
                        device_serial: device_serial.map(String::from),
                        node_id: Some(node_id),
                        x: None,
                        y: None,
                        label: None,
                        duration_ms,
                        force_approval,
                    },
                )
                .await
            {
                Ok(out) => tool_text_ok(format!(
                    "Executed {} at ({}, {}) ({}ms) {}{}",
                    out.action,
                    out.x,
                    out.y,
                    out.duration_ms,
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
            let duration_ms = args
                .get("duration_ms")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let label = args.get("label").and_then(Value::as_str).map(String::from);
            match state
                .action_tap(
                    "mcp",
                    TapParams {
                        device_serial: device_serial.map(String::from),
                        node_id: None,
                        x: Some(x as i32),
                        y: Some(y as i32),
                        label,
                        duration_ms,
                        force_approval: false,
                    },
                )
                .await
            {
                Ok(out) => tool_text_ok(format!(
                    "Executed {} at ({}, {}) ({}ms){}",
                    out.action,
                    out.x,
                    out.y,
                    out.duration_ms,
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
                    SwipeParams {
                        device_serial: device_serial.map(String::from),
                        x1: x1 as i32,
                        y1: y1 as i32,
                        x2: x2 as i32,
                        y2: y2 as i32,
                        duration_ms,
                    },
                )
                .await
            {
                Ok(out) => tool_text_ok(format!(
                    "Swiped ({x1},{y1}) -> ({x2},{y2}) in {}ms",
                    out.duration_ms
                )),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "type_text" => {
            let Some(text) = args.get("text").and_then(Value::as_str) else {
                return tool_error("INVALID_PARAMS", "required string `text`");
            };
            match state.action_type_text("mcp", device_serial, text).await {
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
            match state.action_press_key("mcp", device_serial, keycode).await {
                Ok(()) => tool_text_ok(format!("Pressed Android keycode {keycode}")),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "open_url" => {
            let Some(url) = args.get("url").and_then(Value::as_str) else {
                return tool_error("INVALID_PARAMS", "required string `url`");
            };
            match state.action_open_url("mcp", device_serial, url).await {
                Ok(validated) => tool_text_ok(format!("Opened {validated}")),
                Err(err) => tool_error(err.code, &err.message),
            }
        }
        "launch_isolated_app" => {
            let Some(package) = args.get("package").and_then(Value::as_str) else {
                return tool_error("INVALID_PARAMS", "required string `package`");
            };
            let virtual_display = args
                .get("virtual_display")
                .and_then(Value::as_str)
                .map(String::from);
            let vd_desktop_mode = args.get("vd_desktop_mode").and_then(Value::as_bool);
            let force_stop = args
                .get("force_stop")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match state
                .action_launch_isolated_app(
                    "mcp",
                    LaunchIsolatedAppParams {
                        device_serial: device_serial.map(String::from),
                        package: package.to_string(),
                        virtual_display,
                        vd_desktop_mode,
                        force_stop,
                    },
                )
                .await
            {
                Ok(status) => tool_text_ok(format!(
                    "Isolated app '{}' active on virtual display {} (id={}, server v{}, desktop_mode={})",
                    status.isolated_app.as_deref().unwrap_or(package),
                    status.virtual_display_spec.as_deref().unwrap_or("?"),
                    status
                        .display_id
                        .map_or_else(|| "pending".to_string(), |d| d.to_string()),
                    status.scrcpy_version,
                    status.vd_desktop_mode
                )),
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
    use crate::policy::device::DevicePolicyRegistry;
    use crate::policy::vault::ProtectedAppVault;
    use crate::scanner::ScreenInjectionScanner;
    use crate::scrcpy::session::StreamConfig;
    use crate::server::actions::parse_android_key;
    use crate::server::AppState;

    fn test_state(allowed_serials: &[String]) -> AppState {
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
        AppState {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7788),
            token: BearerToken::generate().expect("token"),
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
        }
    }

    #[tokio::test]
    async fn mcp_protocol_exposes_eleven_tools_and_enforces_guards() {
        let state = test_state(&[]);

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
                "select_device",
                "get_ui_tree",
                "screenshot_crop",
                "tap_node",
                "tap_xy",
                "swipe",
                "type_text",
                "press_key",
                "open_url",
                "launch_isolated_app"
            ]
        );

        let blocked_isolated = handle_jsonrpc_request(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(6)),
                method: "tools/call".to_string(),
                params: json!({
                    "name": "launch_isolated_app",
                    "arguments": { "package": "com.android.settings" }
                }),
            },
        )
        .await
        .expect("blocked isolated app");
        let iso_res = blocked_isolated.result.unwrap();
        assert_eq!(iso_res["isError"], true);
        assert!(iso_res["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("PROTECTED_APP_ACTIVE"));

        let bad_pkg = handle_jsonrpc_request(
            &state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(7)),
                method: "tools/call".to_string(),
                params: json!({
                    "name": "launch_isolated_app",
                    "arguments": { "package": "com.bad;rm -rf /" }
                }),
            },
        )
        .await
        .expect("invalid isolated pkg");
        assert!(bad_pkg.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("INVALID_PACKAGE"));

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

        // Serial allowlist blocks unauthorized targets before touching ADB or sessions.
        let locked = test_state(&["LAB-ALLOWED-01".to_string()]);
        for (tool, arguments) in [
            ("select_device", json!({ "serial": "PERSONAL-MAIN" })),
            ("get_ui_tree", json!({ "device_serial": "PERSONAL-MAIN" })),
            (
                "tap_xy",
                json!({ "x": 100, "y": 200, "device_serial": "PERSONAL-MAIN" }),
            ),
        ] {
            let blocked = handle_jsonrpc_request(
                &locked,
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(9)),
                    method: "tools/call".to_string(),
                    params: json!({ "name": tool, "arguments": arguments }),
                },
            )
            .await
            .expect("blocked serial response");
            let res = blocked.result.unwrap();
            assert_eq!(res["isError"], true, "tool={tool}");
            assert!(
                res["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("DEVICE_SERIAL_NOT_ALLOWED"),
                "tool={tool}"
            );
        }
    }
}
