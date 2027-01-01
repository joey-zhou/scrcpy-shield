use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use tokio::time::sleep;

use crate::adb::client::{
    validate_android_package_name, validate_virtual_display_spec, validate_wireless_adb_address,
    AdbClient, AdbDevice,
};
use crate::adb::screenshot::{
    crop_and_resize_png, encode_vault_blank_png, CropRegion, CroppedImage,
};
use crate::adb::server_jar::resolve_server_jar;
use crate::adb::ui_tree::{parse_and_prune_ui_tree_scoped, PrunedUiTree};
use crate::cli::DEFAULT_VIRTUAL_DISPLAY_SPEC;
use crate::policy::approval::{now_epoch_ms, ActionTarget, ApprovalOutcome, RiskVerdict};
use crate::policy::audit::AuditSeverity;
use crate::policy::device::{validate_device_serial, DeviceBinding};
use crate::policy::uri::validate_open_url;
use crate::policy::vault::{ForegroundApp, ProtectedAppVault, VaultState};
use crate::scanner::escalate_onnx_sidecar;
use crate::scrcpy::session::{
    normalize_tap_duration_ms, ScrcpySession, SessionStatus, TouchKind, TouchVisualEvent,
};
use crate::server::AppState;

static TOUCH_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_touch_id() -> String {
    format!("tch-{}", TOUCH_EVENT_SEQ.fetch_add(1, Ordering::Relaxed))
}

#[derive(Debug, Clone)]
pub struct ActionError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub vault: Option<Box<VaultState>>,
}

impl ActionError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            vault: None,
        }
    }

    pub fn into_http_response(self) -> Response {
        let mut body = serde_json::json!({
            "ok": false,
            "code": self.code,
            "error": self.message,
        });
        if let Some(vault) = self.vault {
            body["vault"] = serde_json::to_value(vault).unwrap_or(serde_json::Value::Null);
        }
        (self.status, Json(body)).into_response()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceListEntry {
    #[serde(flatten)]
    pub device: AdbDevice,
    pub allowed: bool,
    pub policy_label: Option<String>,
    pub read_only: bool,
    pub has_policy_override: bool,
}

#[derive(Debug, Clone)]
pub struct TapParams {
    pub device_serial: Option<String>,
    pub node_id: Option<u32>,
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub label: Option<String>,
    pub duration_ms: Option<u32>,
    pub force_approval: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TapOutcome {
    pub action: String,
    pub kind: TouchKind,
    pub x: i32,
    pub y: i32,
    pub down_at_ms: u64,
    pub up_at_ms: u64,
    pub duration_ms: u64,
    pub label: Option<String>,
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SwipeParams {
    pub device_serial: Option<String>,
    pub x1: i32,
    pub y1: i32,
    pub x2: i32,
    pub y2: i32,
    pub duration_ms: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwipeOutcome {
    pub down_at_ms: u64,
    pub up_at_ms: u64,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ScreenshotCropParams {
    pub device_serial: Option<String>,
    pub node_id: Option<u32>,
    pub region: Option<CropRegion>,
    pub padding: u32,
    pub max_dim: u32,
}

#[derive(Debug, Clone)]
pub struct LaunchIsolatedAppParams {
    pub device_serial: Option<String>,
    pub package: String,
    pub virtual_display: Option<String>,
    pub vd_desktop_mode: Option<bool>,
    pub force_stop: bool,
}

impl AppState {
    pub async fn active_session(&self) -> Option<Arc<ScrcpySession>> {
        self.session.read().await.clone()
    }

    pub async fn require_session(&self) -> Result<Arc<ScrcpySession>, ActionError> {
        self.active_session().await.ok_or_else(|| {
            ActionError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "NO_DEVICE_SESSION",
                "no active Android scrcpy session connected (connect a device or call select_device)",
            )
        })
    }

    async fn check_serial_allowed(
        &self,
        source: &str,
        action: &str,
        serial: &str,
    ) -> Result<String, ActionError> {
        let valid = validate_device_serial(serial)
            .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "INVALID_SERIAL", e))?;
        if let Err(err) = self.device_policy.check_allowed(&valid) {
            self.audit
                .record(
                    AuditSeverity::Block,
                    "device_policy",
                    format!("[{source}] Blocked `{action}` on unauthorized serial '{valid}'"),
                )
                .await;
            return Err(ActionError::new(
                StatusCode::FORBIDDEN,
                "DEVICE_SERIAL_NOT_ALLOWED",
                err,
            ));
        }
        Ok(valid)
    }

    /// Resolves the active session while enforcing serial allowlist, caller serial pinning,
    /// and per-device read-only lock before any read or control action executes.
    async fn require_session_for(
        &self,
        requested_serial: Option<&str>,
        source: &str,
        action: &str,
        mutating: bool,
    ) -> Result<(Arc<ScrcpySession>, DeviceBinding), ActionError> {
        let pinned = match requested_serial {
            Some(raw) => Some(self.check_serial_allowed(source, action, raw).await?),
            None => None,
        };

        let session = self.require_session().await?;
        let active_serial = self
            .check_serial_allowed(source, action, session.serial())
            .await?;

        if let Some(expected) = pinned.as_deref() {
            if expected != active_serial {
                self.audit
                    .record(
                        AuditSeverity::Block,
                        "device_policy",
                        format!(
                            "[{source}] Blocked `{action}`: requested serial '{expected}' does not match active session '{active_serial}'"
                        ),
                    )
                    .await;
                return Err(ActionError::new(
                    StatusCode::CONFLICT,
                    "DEVICE_SERIAL_MISMATCH",
                    format!(
                        "requested device_serial '{expected}' does not match active session '{active_serial}'; call select_device first"
                    ),
                ));
            }
        }

        let binding = self.device_policy.binding_for(&active_serial);
        if mutating && binding.read_only {
            self.audit
                .record(
                    AuditSeverity::Block,
                    "device_policy",
                    format!("[{source}] Blocked mutating `{action}` on read-only device '{active_serial}'"),
                )
                .await;
            return Err(ActionError::new(
                StatusCode::FORBIDDEN,
                "DEVICE_READ_ONLY",
                format!("device '{active_serial}' is locked in read_only mode by policy"),
            ));
        }

        Ok((session, binding))
    }

    pub async fn enforce_vault_clear(
        &self,
        session: &ScrcpySession,
        vault: &ProtectedAppVault,
        source: &str,
        action: &str,
    ) -> Result<(), ActionError> {
        let vault_state = session.verify_vault_live(vault).await;
        if vault_state.blocked {
            let pkg = vault_state
                .foreground_package
                .as_deref()
                .unwrap_or("<unknown>");
            let rule = vault_state
                .matched_rule
                .as_deref()
                .unwrap_or("fail-closed-unknown");
            self.audit
                .record(
                    AuditSeverity::Block,
                    "vault",
                    format!(
                        "[{source}] Blocked `{action}` while protected/unknown app '{pkg}' active ({rule})"
                    ),
                )
                .await;
            return Err(ActionError {
                status: StatusCode::FORBIDDEN,
                code: "PROTECTED_APP_ACTIVE",
                message: format!(
                    "action '{action}' blocked by Protected App Vault (foreground: '{pkg}', rule: '{rule}')"
                ),
                vault: Some(Box::new(vault_state)),
            });
        }
        Ok(())
    }

    pub async fn action_list_devices(&self) -> Result<Vec<DeviceListEntry>, ActionError> {
        let adb = match self.active_session().await {
            Some(s) => s.adb().clone(),
            None => AdbClient::discover().map_err(|e| {
                ActionError::new(StatusCode::SERVICE_UNAVAILABLE, "ADB_UNAVAILABLE", e)
            })?,
        };
        let raw_devices = adb
            .list_devices()
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "ADB_ERROR", e))?;
        Ok(raw_devices
            .into_iter()
            .map(|device| {
                let allowed = self.device_policy.is_allowed(&device.serial);
                let binding = self.device_policy.binding_for(&device.serial);
                DeviceListEntry {
                    device,
                    allowed,
                    policy_label: binding.label,
                    read_only: binding.read_only,
                    has_policy_override: binding.has_override,
                }
            })
            .collect())
    }

    pub async fn action_connect_wireless(
        &self,
        source: &str,
        address: &str,
    ) -> Result<(String, Vec<DeviceListEntry>), ActionError> {
        let validated = validate_wireless_adb_address(address)
            .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "WIRELESS_CONNECT_FAILED", e))?;
        self.check_serial_allowed(source, "connect_wireless", &validated)
            .await?;

        let adb = match self.active_session().await {
            Some(s) => s.adb().clone(),
            None => AdbClient::discover().map_err(|e| {
                ActionError::new(StatusCode::SERVICE_UNAVAILABLE, "ADB_UNAVAILABLE", e)
            })?,
        };
        let msg = adb
            .connect_wireless(&validated)
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "WIRELESS_CONNECT_FAILED", e))?;
        let devices = self.action_list_devices().await?;
        self.audit
            .record(
                AuditSeverity::Info,
                if source == "mcp" { "mcp" } else { "adb" },
                format!("[{source}] Wireless ADB connect '{validated}': {msg}"),
            )
            .await;
        Ok((msg, devices))
    }

    pub async fn action_switch_device(
        &self,
        source: &str,
        serial: &str,
    ) -> Result<SessionStatus, ActionError> {
        let validated = self
            .check_serial_allowed(source, "select_device", serial)
            .await?;

        let adb = match self.active_session().await {
            Some(s) => s.adb().clone(),
            None => AdbClient::discover().map_err(|e| {
                ActionError::new(StatusCode::SERVICE_UNAVAILABLE, "ADB_UNAVAILABLE", e)
            })?,
        };
        let device = adb
            .resolve_device_with_allowlist(Some(&validated), self.device_policy.allowed_serials())
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "DEVICE_UNAVAILABLE", e))?;
        let server_jar = resolve_server_jar(
            self.scrcpy_server_override.as_deref(),
            self.auto_download_server,
        )
        .await
        .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "SERVER_JAR_ERROR", e))?;

        let binding = self.device_policy.binding_for(&device.serial);

        // Shut down the previous session first so its ADB tunnel and server process exit cleanly.
        let prev = {
            let mut guard = self.session.write().await;
            guard.take()
        };
        if let Some(old) = prev {
            old.shutdown().await;
        }
        *self.latest_ui_tree.write().await = None;
        let _ = self.ui_tree_events.send(None);

        let new_session = ScrcpySession::start(
            adb,
            device,
            &server_jar.path,
            server_jar.version,
            binding.stream_config,
            binding.vault,
            self.audit.clone(),
        )
        .await
        .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "SESSION_START_FAILED", e))?;

        let status = new_session.status().await;
        *self.session.write().await = Some(new_session);
        let _ = self.session_events.send(status.serial.clone());
        self.audit
            .record(
                AuditSeverity::Info,
                if source == "mcp" { "mcp" } else { "scrcpy" },
                format!(
                    "[{source}] Switched active Android device to {} ({}x{})",
                    status.serial, status.width, status.height
                ),
            )
            .await;

        Ok(status)
    }

    pub async fn action_launch_isolated_app(
        &self,
        source: &str,
        params: LaunchIsolatedAppParams,
    ) -> Result<SessionStatus, ActionError> {
        let pkg = validate_android_package_name(&params.package)
            .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "INVALID_PACKAGE", e))?;

        let requested_serial = match params.device_serial.as_deref() {
            Some(raw) => Some(
                self.check_serial_allowed(source, "launch_isolated_app", raw)
                    .await?,
            ),
            None => None,
        };

        let active_opt = self.active_session().await;
        if let (Some(expected), Some(active)) = (requested_serial.as_deref(), active_opt.as_ref()) {
            if expected != active.serial() {
                return Err(ActionError::new(
                    StatusCode::CONFLICT,
                    "DEVICE_SERIAL_MISMATCH",
                    format!(
                        "requested device_serial '{expected}' does not match active session '{}'; call select_device first",
                        active.serial()
                    ),
                ));
            }
        }

        let target_serial_hint = active_opt
            .as_ref()
            .map(|s| s.serial().to_string())
            .or(requested_serial);

        if let Some(serial) = target_serial_hint.as_deref() {
            self.check_serial_allowed(source, "launch_isolated_app", serial)
                .await?;
            let binding = self.device_policy.binding_for(serial);
            if binding.read_only {
                return Err(ActionError::new(
                    StatusCode::FORBIDDEN,
                    "DEVICE_READ_ONLY",
                    format!("device '{serial}' is locked in read_only mode by policy"),
                ));
            }
        }

        let active_binding = target_serial_hint
            .as_deref()
            .map(|s| self.device_policy.binding_for(s));
        let effective_vault = active_binding.as_ref().map_or(&self.vault, |b| &b.vault);
        let base_stream = active_binding
            .as_ref()
            .map_or(&self.stream_config, |b| &b.stream_config);

        let raw_spec = params
            .virtual_display
            .as_deref()
            .or(base_stream.virtual_display.as_deref())
            .unwrap_or(DEFAULT_VIRTUAL_DISPLAY_SPEC);
        let spec = validate_virtual_display_spec(raw_spec)
            .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "INVALID_VIRTUAL_DISPLAY", e))?;
        let desktop_mode = params
            .vd_desktop_mode
            .unwrap_or(base_stream.vd_desktop_mode);

        // Fail-closed: refuse to spin up or target a protected banking/payment/2FA/settings package.
        let eval = effective_vault.evaluate(Some(&ForegroundApp {
            package: pkg.clone(),
            activity: None,
        }));
        if eval.blocked {
            let rule = eval.matched_rule.as_deref().unwrap_or("fail-closed");
            self.audit
                .record(
                    AuditSeverity::Block,
                    "vault",
                    format!(
                        "[{source}] Blocked launch_isolated_app for protected '{pkg}' ({rule})"
                    ),
                )
                .await;
            return Err(ActionError {
                status: StatusCode::FORBIDDEN,
                code: "PROTECTED_APP_ACTIVE",
                message: format!(
                    "cannot launch protected package '{pkg}' inside isolated virtual display (rule: '{rule}')"
                ),
                vault: Some(Box::new(eval)),
            });
        }

        // Reuse the running isolated session if spec & desktop mode already match.
        if let Some(active) = active_opt {
            if active.is_virtual_display()
                && active.virtual_display_spec() == Some(spec.as_str())
                && active.vd_desktop_mode() == desktop_mode
            {
                active
                    .start_app(&pkg, params.force_stop)
                    .await
                    .map_err(|e| {
                        ActionError::new(StatusCode::BAD_GATEWAY, "START_APP_FAILED", e)
                    })?;
                let status = active.status().await;
                self.audit
                    .record(
                        AuditSeverity::Info,
                        "virtual_display",
                        format!(
                            "[{source}] Launched isolated app '{pkg}' on existing virtual display {}",
                            status
                                .display_id
                                .map_or_else(|| "pending".to_string(), |d| format!("#{d}"))
                        ),
                    )
                    .await;
                let _ = self.session_events.send(status.serial.clone());
                return Ok(status);
            }
        }

        let adb = match self.active_session().await {
            Some(s) => s.adb().clone(),
            None => AdbClient::discover().map_err(|e| {
                ActionError::new(StatusCode::SERVICE_UNAVAILABLE, "ADB_UNAVAILABLE", e)
            })?,
        };
        let device = adb
            .resolve_device_with_allowlist(
                target_serial_hint.as_deref(),
                self.device_policy.allowed_serials(),
            )
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "DEVICE_UNAVAILABLE", e))?;

        let resolved_binding = self.device_policy.binding_for(&device.serial);
        if resolved_binding.read_only {
            return Err(ActionError::new(
                StatusCode::FORBIDDEN,
                "DEVICE_READ_ONLY",
                format!(
                    "device '{}' is locked in read_only mode by policy",
                    device.serial
                ),
            ));
        }

        let server_jar = resolve_server_jar(
            self.scrcpy_server_override.as_deref(),
            self.auto_download_server,
        )
        .await
        .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "SERVER_JAR_ERROR", e))?;

        let prev = {
            let mut guard = self.session.write().await;
            guard.take()
        };
        if let Some(old) = prev {
            old.shutdown().await;
        }
        *self.latest_ui_tree.write().await = None;
        let _ = self.ui_tree_events.send(None);

        let mut isolated_cfg = resolved_binding.stream_config.clone();
        isolated_cfg.virtual_display = Some(spec.clone());
        isolated_cfg.start_app = Some(pkg.clone());
        isolated_cfg.start_app_force_stop = params.force_stop;
        isolated_cfg.vd_desktop_mode = desktop_mode;

        let new_session = ScrcpySession::start(
            adb,
            device,
            &server_jar.path,
            server_jar.version,
            isolated_cfg,
            resolved_binding.vault,
            self.audit.clone(),
        )
        .await
        .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "SESSION_START_FAILED", e))?;

        let status = new_session.status().await;
        *self.session.write().await = Some(new_session);
        let _ = self.session_events.send(status.serial.clone());
        self.audit
            .record(
                AuditSeverity::Info,
                "virtual_display",
                format!(
                    "[{source}] Started isolated virtual display {spec} (id={:?}, desktop_mode={desktop_mode}) for '{pkg}'",
                    status.display_id
                ),
            )
            .await;

        Ok(status)
    }

    pub async fn action_get_ui_tree(
        &self,
        source: &str,
        device_serial: Option<&str>,
    ) -> Result<PrunedUiTree, ActionError> {
        let (session, binding) = self
            .require_session_for(device_serial, source, "get_ui_tree", false)
            .await?;
        if let Err(err) = self
            .enforce_vault_clear(&session, &binding.vault, source, "get_ui_tree")
            .await
        {
            *self.latest_ui_tree.write().await = None;
            let _ = self.ui_tree_events.send(None);
            return Err(err);
        }

        // Stock `uiautomator dump` reads only the globally focused display. Refuse to leak Display 0
        // when running in isolated virtual display mode.
        let expected_pkg = if session.is_virtual_display() {
            let Some(did) = session.display_id() else {
                return Err(ActionError::new(
                    StatusCode::FORBIDDEN,
                    "VIRTUAL_DISPLAY_UNRESOLVED",
                    "virtual display ID is not resolved yet; failing closed to protect Display 0",
                ));
            };
            let focused_display = session.adb().top_focused_display_id(session.serial()).await;
            if focused_display != Some(did) {
                return Err(ActionError::new(
                    StatusCode::CONFLICT,
                    "VIRTUAL_DISPLAY_UI_ISOLATION_UNAVAILABLE",
                    format!(
                        "Android `uiautomator dump` reads the globally focused display ({focused_display:?}) rather than virtual display {did}; refusing to leak primary Display 0. Use `screenshot_crop` scoped to display {did}."
                    ),
                ));
            }
            let vault_now = session.verify_vault_live(&binding.vault).await;
            if vault_now.blocked {
                return Err(ActionError::new(
                    StatusCode::FORBIDDEN,
                    "PROTECTED_APP_ACTIVE",
                    "virtual display foreground became protected or unknown before UI dump",
                ));
            }
            vault_now.foreground_package
        } else {
            None
        };

        let xml = session
            .adb()
            .dump_ui_hierarchy_xml(session.serial())
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "UI_DUMP_FAILED", e))?;

        let (w, h) = session.video_dimensions().await;
        let mut pruned = parse_and_prune_ui_tree_scoped(
            &xml,
            w,
            h,
            &binding.approval_gate,
            self.scanner.as_ref(),
            expected_pkg.as_deref(),
        )
        .map_err(|e| {
            ActionError::new(
                if expected_pkg.is_some() {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                },
                if expected_pkg.is_some() {
                    "VIRTUAL_DISPLAY_UI_MISMATCH"
                } else {
                    "UI_PARSE_FAILED"
                },
                e,
            )
        })?;

        if pruned.injection_scan.safe && self.scanner.sidecar_config().is_some() {
            pruned.injection_scan = escalate_onnx_sidecar(
                self.scanner.as_ref(),
                &pruned.compact_text,
                pruned.injection_scan.clone(),
            )
            .await;
        }

        if !pruned.injection_scan.safe {
            let reason = pruned
                .injection_scan
                .flagged_reason
                .as_deref()
                .unwrap_or("On-screen prompt injection detected");
            self.audit
                .record(
                    AuditSeverity::Block,
                    "injection_guard",
                    format!("[{source}] ON-SCREEN INJECTION BLOCKED: {reason}"),
                )
                .await;
        }

        *self.latest_ui_tree.write().await = Some(pruned.clone());
        let _ = self.ui_tree_events.send(Some(pruned.clone()));
        self.audit
            .record(
                AuditSeverity::Info,
                if source == "mcp" { "mcp" } else { "ui_tree" },
                format!(
                    "[{source}] Pruned UI tree: {}/{} nodes kept (-{}% noise)",
                    pruned.kept_nodes, pruned.total_raw_nodes, pruned.reduction_percent
                ),
            )
            .await;

        Ok(pruned)
    }

    pub async fn action_screenshot_crop(
        &self,
        source: &str,
        params: ScreenshotCropParams,
    ) -> Result<CroppedImage, ActionError> {
        let (session, binding) = self
            .require_session_for(
                params.device_serial.as_deref(),
                source,
                "screenshot_crop",
                false,
            )
            .await?;

        // Fail-closed: return a dark blank placeholder PNG without calling screencap when Vault is active.
        if self
            .enforce_vault_clear(&session, &binding.vault, source, "screenshot_crop")
            .await
            .is_err()
        {
            return encode_vault_blank_png()
                .map_err(|e| ActionError::new(StatusCode::INTERNAL_SERVER_ERROR, "PNG_ERROR", e));
        }

        let region = if let Some(node_id) = params.node_id {
            let maybe_node = self
                .latest_ui_tree
                .read()
                .await
                .as_ref()
                .and_then(|t| t.nodes.iter().find(|n| n.id == node_id).cloned());
            let Some(node) = maybe_node else {
                return Err(ActionError::new(
                    StatusCode::BAD_REQUEST,
                    "NODE_NOT_FOUND",
                    format!("UI node [{node_id}] not found; call get_ui_tree first"),
                ));
            };
            Some(CropRegion {
                x: node.bounds.x,
                y: node.bounds.y,
                width: node.bounds.width,
                height: node.bounds.height,
            })
        } else {
            params.region
        };

        let raw_png = session
            .adb()
            .screencap_png_on_display(session.serial(), session.display_id(), session.vd_name())
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "SCREENCAP_FAILED", e))?;

        // Re-check vault after screencap before releasing bytes (guards against app switch mid-capture).
        if self
            .enforce_vault_clear(&session, &binding.vault, source, "screenshot_crop_post")
            .await
            .is_err()
        {
            return encode_vault_blank_png()
                .map_err(|e| ActionError::new(StatusCode::INTERNAL_SERVER_ERROR, "PNG_ERROR", e));
        }

        let (video_w, video_h) = session.video_dimensions().await;
        let max_dim = if params.max_dim == 0 {
            640
        } else {
            params.max_dim
        };
        let cropped =
            crop_and_resize_png(&raw_png, video_w, video_h, region, params.padding, max_dim)
                .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "CROP_FAILED", e))?;

        self.audit
            .record(
                AuditSeverity::Info,
                if source == "mcp" { "mcp" } else { "screenshot" },
                format!(
                    "[{source}] Cropped screenshot {}x{} ({} bytes)",
                    cropped.width,
                    cropped.height,
                    cropped.png_bytes.len()
                ),
            )
            .await;

        Ok(cropped)
    }

    pub async fn action_tap(
        &self,
        source: &str,
        req: TapParams,
    ) -> Result<TapOutcome, ActionError> {
        let (session, binding) = self
            .require_session_for(req.device_serial.as_deref(), source, "tap", true)
            .await?;
        self.enforce_vault_clear(&session, &binding.vault, source, "tap")
            .await?;

        let (hold_ms, kind) = normalize_tap_duration_ms(req.duration_ms);
        let (screen_width, screen_height) = session.video_dimensions().await;
        let target = if let Some(node_id) = req.node_id {
            let maybe_node = self
                .latest_ui_tree
                .read()
                .await
                .as_ref()
                .and_then(|t| t.nodes.iter().find(|n| n.id == node_id).cloned());
            let Some(node) = maybe_node else {
                return Err(ActionError::new(
                    StatusCode::BAD_REQUEST,
                    "NODE_NOT_FOUND",
                    format!("UI node [{node_id}] not found; call get_ui_tree first"),
                ));
            };
            ActionTarget {
                action: if kind == TouchKind::LongPress {
                    format!("long_press_node[{node_id}]")
                } else {
                    format!("tap_node[{node_id}]")
                },
                serial: Some(session.serial().to_string()),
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
                return Err(ActionError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_TAP",
                    "either `node_id` or both `x` and `y` must be provided",
                ));
            };
            ActionTarget {
                action: if kind == TouchKind::LongPress {
                    "long_press_xy".to_string()
                } else {
                    "tap_xy".to_string()
                },
                serial: Some(session.serial().to_string()),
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
        if let RiskVerdict::RequireApproval { reason } = binding.approval_gate.classify(&target) {
            self.audit
                .record(
                    AuditSeverity::Warn,
                    "approval",
                    format!(
                        "[{source}] Holding {} at ({},{}) on {} for red-crosshair approval: {reason}",
                        target.action,
                        target.x,
                        target.y,
                        session.serial()
                    ),
                )
                .await;
            match binding
                .approval_gate
                .request_approval(&target, reason)
                .await
            {
                ApprovalOutcome::Allowed { id } => {
                    approval_used = Some(id);
                    // Re-check vault after human confirmation to eliminate TOCTOU app-switch race.
                    self.enforce_vault_clear(&session, &binding.vault, source, "tap_post_approval")
                        .await?;
                }
                ApprovalOutcome::Denied { id, reason } => {
                    self.audit
                        .record(
                            AuditSeverity::Block,
                            "approval",
                            format!("[{source}] Denied {} ({id}): {reason}", target.action),
                        )
                        .await;
                    return Err(ActionError::new(
                        StatusCode::FORBIDDEN,
                        "APPROVAL_DENIED",
                        reason,
                    ));
                }
                ApprovalOutcome::TimedOut { id } => {
                    self.audit
                        .record(
                            AuditSeverity::Block,
                            "approval",
                            format!(
                                "[{source}] Timed out {} ({id}) -> fail-closed DENY",
                                target.action
                            ),
                        )
                        .await;
                    return Err(ActionError::new(
                        StatusCode::FORBIDDEN,
                        "APPROVAL_TIMED_OUT",
                        "human approval timed out (fail-closed DENY)",
                    ));
                }
            }
        }

        let down_at_ms = session
            .send_touch_down(target.x, target.y)
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "CONTROL_FAILED", e))?;
        let touch_ev = TouchVisualEvent::tap_down(
            next_touch_id(),
            source,
            session.serial(),
            kind,
            target.x,
            target.y,
            screen_width,
            screen_height,
            hold_ms,
            down_at_ms,
            target.label.clone(),
        );
        let _ = self.touch_events.send(touch_ev.clone());

        sleep(Duration::from_millis(hold_ms.into())).await;
        let up_res = session.send_touch_up(target.x, target.y).await;
        let up_at_ms = up_res.as_ref().copied().unwrap_or_else(|_| now_epoch_ms());
        let finished_ev = touch_ev.finish(down_at_ms, up_at_ms);
        let _ = self.touch_events.send(finished_ev.clone());
        up_res.map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "CONTROL_FAILED", e))?;

        self.audit
            .record(
                AuditSeverity::Info,
                if source == "mcp" { "mcp" } else { "control" },
                format!(
                    "[{source}] Executed {} at ({},{}) ({}ms) {}",
                    target.action,
                    target.x,
                    target.y,
                    finished_ev.duration_ms,
                    target.label.as_deref().unwrap_or("")
                ),
            )
            .await;

        Ok(TapOutcome {
            action: target.action,
            kind,
            x: target.x,
            y: target.y,
            down_at_ms,
            up_at_ms,
            duration_ms: finished_ev.duration_ms,
            label: target.label,
            approval_id: approval_used,
        })
    }

    pub async fn action_swipe(
        &self,
        source: &str,
        params: SwipeParams,
    ) -> Result<SwipeOutcome, ActionError> {
        let (session, binding) = self
            .require_session_for(params.device_serial.as_deref(), source, "swipe", true)
            .await?;
        self.enforce_vault_clear(&session, &binding.vault, source, "swipe")
            .await?;
        let planned_ms = params.duration_ms.clamp(40, 3000);
        let (screen_width, screen_height) = session.video_dimensions().await;
        let start_ms = now_epoch_ms();
        let touch_ev = TouchVisualEvent::swipe_down(
            next_touch_id(),
            source,
            session.serial(),
            params.x1,
            params.y1,
            params.x2,
            params.y2,
            screen_width,
            screen_height,
            planned_ms,
            start_ms,
        );
        let _ = self.touch_events.send(touch_ev.clone());

        let swipe_res = session
            .inject_swipe_timed(params.x1, params.y1, params.x2, params.y2, planned_ms)
            .await;
        let (down_at_ms, up_at_ms) = match &swipe_res {
            Ok(times) => *times,
            Err(_) => (start_ms, now_epoch_ms()),
        };
        let finished_ev = touch_ev.finish(down_at_ms, up_at_ms);
        let _ = self.touch_events.send(finished_ev.clone());
        swipe_res.map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "CONTROL_FAILED", e))?;

        self.audit
            .record(
                AuditSeverity::Info,
                if source == "mcp" { "mcp" } else { "control" },
                format!(
                    "[{source}] Swipe ({},{}) -> ({},{}) in {}ms",
                    params.x1, params.y1, params.x2, params.y2, finished_ev.duration_ms
                ),
            )
            .await;
        Ok(SwipeOutcome {
            down_at_ms,
            up_at_ms,
            duration_ms: finished_ev.duration_ms,
        })
    }

    pub async fn action_press_key(
        &self,
        source: &str,
        device_serial: Option<&str>,
        keycode: i32,
    ) -> Result<(), ActionError> {
        let (session, binding) = self
            .require_session_for(device_serial, source, "press_key", true)
            .await?;
        self.enforce_vault_clear(&session, &binding.vault, source, "press_key")
            .await?;
        session
            .inject_keycode(keycode)
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "CONTROL_FAILED", e))?;
        self.audit
            .record(
                AuditSeverity::Info,
                if source == "mcp" { "mcp" } else { "control" },
                format!("[{source}] Injected Android keycode {keycode}"),
            )
            .await;
        Ok(())
    }

    pub async fn action_type_text(
        &self,
        source: &str,
        device_serial: Option<&str>,
        text: &str,
    ) -> Result<(), ActionError> {
        let (session, binding) = self
            .require_session_for(device_serial, source, "type_text", true)
            .await?;
        self.enforce_vault_clear(&session, &binding.vault, source, "type_text")
            .await?;
        session
            .inject_text(text)
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_REQUEST, "TEXT_REJECTED", e))?;
        self.audit
            .record(
                AuditSeverity::Info,
                if source == "mcp" { "mcp" } else { "control" },
                format!("[{source}] Injected {} bytes of text", text.len()),
            )
            .await;
        Ok(())
    }

    pub async fn action_open_url(
        &self,
        source: &str,
        device_serial: Option<&str>,
        raw_url: &str,
    ) -> Result<String, ActionError> {
        let validated = match validate_open_url(raw_url) {
            Ok(u) => u,
            Err(err) => {
                self.audit
                    .record(
                        AuditSeverity::Block,
                        "uri_guard",
                        format!("[{source}] Rejected open_url '{raw_url}': {err}"),
                    )
                    .await;
                return Err(ActionError::new(StatusCode::FORBIDDEN, "URI_BLOCKED", err));
            }
        };

        let (session, binding) = self
            .require_session_for(device_serial, source, "open_url", true)
            .await?;
        self.enforce_vault_clear(&session, &binding.vault, source, "open_url")
            .await?;
        session
            .adb()
            .open_url_on_display(
                session.serial(),
                &validated,
                session
                    .is_virtual_display()
                    .then(|| session.display_id())
                    .flatten(),
            )
            .await
            .map_err(|e| ActionError::new(StatusCode::BAD_GATEWAY, "OPEN_URL_FAILED", e))?;
        self.audit
            .record(
                AuditSeverity::Info,
                "uri_guard",
                format!("[{source}] Opened {validated}"),
            )
            .await;
        Ok(validated)
    }
}

/// Maps standard Android key names (or raw numeric keycodes) to Android `KeyEvent.KEYCODE_*` ints.
pub fn parse_android_key(value: &serde_json::Value) -> Result<i32, String> {
    if let Some(code) = value.as_i64() {
        return i32::try_from(code).map_err(|_| format!("keycode out of range: {code}"));
    }
    if let Some(name) = value.as_str() {
        let key = name.trim().to_ascii_lowercase();
        if let Ok(parsed) = key.parse::<i32>() {
            return Ok(parsed);
        }
        return match key.as_str() {
            "home" => Ok(3),
            "back" => Ok(4),
            "volume_up" => Ok(24),
            "volume_down" => Ok(25),
            "power" => Ok(26),
            "tab" => Ok(61),
            "space" => Ok(62),
            "enter" => Ok(66),
            "delete" | "backspace" => Ok(67),
            "menu" => Ok(82),
            "search" => Ok(84),
            "escape" | "esc" => Ok(111),
            "recents" | "app_switch" | "overview" => Ok(187),
            other => Err(format!(
                "unknown Android key '{other}' (use numeric keycode or home/back/enter/delete/recents/volume_up/volume_down/power)"
            )),
        };
    }
    Err("`key` / `keycode` must be an integer or key name string".to_string())
}
