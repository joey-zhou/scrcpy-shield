use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Child;
use tokio::sync::{broadcast, mpsc, watch, RwLock};
use tokio::time::{sleep, timeout};

use crate::adb::client::{parse_virtual_display_id, AdbClient, AdbDevice, ScrcpyLaunchConfig};
use crate::adb::server_jar::{ScrcpyProtocolVersion, SCRCPY_REMOTE_JAR_PATH};
use crate::policy::approval::now_epoch_ms;
use crate::policy::audit::{AuditLog, AuditSeverity};
use crate::policy::vault::{ForegroundApp, ProtectedAppVault, VaultState};

pub const DEFAULT_TAP_HOLD_MS: u32 = 35;
pub const MIN_TOUCH_HOLD_MS: u32 = 20;
pub const MAX_TOUCH_HOLD_MS: u32 = 5_000;
pub const LONG_PRESS_THRESHOLD_MS: u32 = 400;
/// Short taps remain highlighted on the HUD for at least 250ms so human operators can spot them.
pub const MIN_TOUCH_DISPLAY_MS: u64 = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchKind {
    Tap,
    LongPress,
    Swipe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchPhase {
    Down,
    Up,
}

/// Real-time touch coordinate and duration telemetry broadcast to the WebCodecs HUD overlay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TouchVisualEvent {
    pub id: String,
    pub source: String,
    pub serial: String,
    pub kind: TouchKind,
    pub phase: TouchPhase,
    pub x: i32,
    pub y: i32,
    pub x2: Option<i32>,
    pub y2: Option<i32>,
    pub screen_width: u16,
    pub screen_height: u16,
    pub down_at_ms: u64,
    pub up_at_ms: Option<u64>,
    pub duration_ms: u64,
    pub hold_visible_ms: u64,
    pub label: Option<String>,
}

impl TouchVisualEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn tap_down(
        id: String,
        source: &str,
        serial: &str,
        kind: TouchKind,
        x: i32,
        y: i32,
        screen_width: u16,
        screen_height: u16,
        planned_ms: u32,
        down_at_ms: u64,
        label: Option<String>,
    ) -> Self {
        let duration_ms = u64::from(planned_ms);
        Self {
            id,
            source: source.to_string(),
            serial: serial.to_string(),
            kind,
            phase: TouchPhase::Down,
            x,
            y,
            x2: None,
            y2: None,
            screen_width,
            screen_height,
            down_at_ms,
            up_at_ms: None,
            duration_ms,
            hold_visible_ms: duration_ms.max(MIN_TOUCH_DISPLAY_MS),
            label,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn swipe_down(
        id: String,
        source: &str,
        serial: &str,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        screen_width: u16,
        screen_height: u16,
        planned_ms: u32,
        down_at_ms: u64,
    ) -> Self {
        let duration_ms = u64::from(planned_ms);
        Self {
            id,
            source: source.to_string(),
            serial: serial.to_string(),
            kind: TouchKind::Swipe,
            phase: TouchPhase::Down,
            x: x1,
            y: y1,
            x2: Some(x2),
            y2: Some(y2),
            screen_width,
            screen_height,
            down_at_ms,
            up_at_ms: None,
            duration_ms,
            hold_visible_ms: duration_ms.max(MIN_TOUCH_DISPLAY_MS),
            label: None,
        }
    }

    /// Finalizes the gesture with real down/up timestamps and guarantees >= 250ms display window.
    pub fn finish(&self, actual_down_ms: u64, up_at_ms: u64) -> Self {
        let duration_ms = up_at_ms.saturating_sub(actual_down_ms);
        Self {
            phase: TouchPhase::Up,
            down_at_ms: actual_down_ms,
            up_at_ms: Some(up_at_ms),
            duration_ms,
            hold_visible_ms: duration_ms.max(MIN_TOUCH_DISPLAY_MS),
            ..self.clone()
        }
    }
}

/// Normalizes optional tap duration and classifies holds >= 400ms as `LongPress`.
pub fn normalize_tap_duration_ms(raw: Option<u32>) -> (u32, TouchKind) {
    match raw {
        None => (DEFAULT_TAP_HOLD_MS, TouchKind::Tap),
        Some(ms) => {
            let clamped = ms.clamp(MIN_TOUCH_HOLD_MS, MAX_TOUCH_HOLD_MS);
            let kind = if clamped >= LONG_PRESS_THRESHOLD_MS {
                TouchKind::LongPress
            } else {
                TouchKind::Tap
            };
            (clamped, kind)
        }
    }
}
use crate::scrcpy::protocol::{
    encode_inject_keycode, encode_inject_text, encode_inject_touch, encode_reset_video,
    encode_start_app, encode_swipe_packets, encode_ws_meta_frame, encode_ws_vault_blank_frame,
    encode_ws_video_frame, parse_avc_codec_string, parse_device_name, parse_stream_packet_header,
    parse_video_codec_header, parse_video_header, ParsedStreamPacket, VideoStreamMeta, ACTION_DOWN,
    ACTION_UP, POINTER_ID_GENERIC_FINGER,
};

#[derive(Debug, Clone, Serialize)]
pub struct SessionStatus {
    pub connected: bool,
    pub serial: String,
    pub model: Option<String>,
    pub device_name: Option<String>,
    pub codec: Option<String>,
    pub avc_profile: Option<String>,
    pub width: u32,
    pub height: u32,
    pub frames_forwarded: u64,
    pub frames_masked: u64,
    pub bytes_forwarded: u64,
    pub scrcpy_version: String,
    pub virtual_display: bool,
    pub virtual_display_spec: Option<String>,
    pub display_id: Option<u32>,
    pub vd_desktop_mode: bool,
    pub isolated_app: Option<String>,
    pub vault: VaultState,
}

#[derive(Clone)]
pub struct VideoClientSnapshot {
    pub meta_frame: Option<Vec<u8>>,
    pub config_frame: Option<Vec<u8>>,
    pub vault_blocked: bool,
}

pub struct ScrcpySession {
    adb: AdbClient,
    device: AdbDevice,
    local_port: u16,
    server_version: ScrcpyProtocolVersion,
    virtual_display_spec: Option<String>,
    vd_desktop_mode: bool,
    vd_name: Option<String>,
    display_id_rx: watch::Receiver<Option<u32>>,
    isolated_app: Arc<RwLock<Option<String>>>,
    meta: Arc<RwLock<Option<VideoStreamMeta>>>,
    avc_profile: Arc<RwLock<Option<String>>>,
    cached_config_ws: Arc<RwLock<Option<Vec<u8>>>>,
    vault_state: Arc<RwLock<VaultState>>,
    vault_events: broadcast::Sender<VaultState>,
    video_tx: broadcast::Sender<Vec<u8>>,
    control_tx: mpsc::Sender<Vec<u8>>,
    frames_forwarded: Arc<AtomicU64>,
    frames_masked: Arc<AtomicU64>,
    bytes_forwarded: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
}

#[derive(Debug, Clone)]
pub struct StreamConfig {
    pub codec: String,
    pub max_fps: u32,
    pub max_size: u32,
    pub bit_rate: u32,
    pub virtual_display: Option<String>,
    pub start_app: Option<String>,
    pub start_app_force_stop: bool,
    pub vd_desktop_mode: bool,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            codec: "h264".to_string(),
            max_fps: 60,
            max_size: 1280,
            bit_rate: 4_000_000,
            virtual_display: None,
            start_app: None,
            start_app_force_stop: false,
            vd_desktop_mode: false,
        }
    }
}

impl ScrcpySession {
    pub async fn start(
        adb: AdbClient,
        device: AdbDevice,
        server_jar_path: &Path,
        server_version: ScrcpyProtocolVersion,
        stream: StreamConfig,
        vault: ProtectedAppVault,
        audit: AuditLog,
    ) -> Result<Arc<Self>, String> {
        adb.push_file(&device.serial, server_jar_path, SCRCPY_REMOTE_JAR_PATH)
            .await?;

        let scid = generate_scid()?;
        let socket_name = format!("scrcpy_{scid:08x}");
        let local_port = adb
            .forward_localabstract(&device.serial, &socket_name)
            .await?;

        let is_virtual_display = stream.virtual_display.is_some();
        let vd_name = is_virtual_display.then(|| format!("scrcpy-shield-{scid:08x}"));

        let launch_cfg = ScrcpyLaunchConfig {
            version: server_version,
            scid,
            codec: stream.codec,
            max_fps: stream.max_fps,
            max_size: stream.max_size,
            bit_rate: stream.bit_rate,
            virtual_display: stream.virtual_display.clone(),
            vd_desktop_mode: stream.vd_desktop_mode,
            vd_name: vd_name.clone(),
        };
        let mut child = match adb.spawn_scrcpy_server(&device.serial, &launch_cfg) {
            Ok(c) => c,
            Err(err) => {
                adb.remove_forward(&device.serial, local_port).await;
                return Err(err);
            }
        };

        let (display_id_tx, display_id_rx) = watch::channel::<Option<u32>>(None);
        if let Some(stdout) = child.stdout.take() {
            let tx = display_id_tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(did) = parse_virtual_display_id(&line) {
                        tx.send_replace(Some(did));
                    }
                }
            });
        }
        // Drain stderr so server log volume can never block the pipe.
        if let Some(mut stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut sink = tokio::io::sink();
                let _ = tokio::io::copy(&mut stderr, &mut sink).await;
            });
        }

        // Connect video socket first and read the 1-byte dummy byte emitted by scrcpy-server
        // once its LocalServerSocket is ready.
        let (mut video_stream, control_stream) =
            match connect_scrcpy_sockets(local_port, &mut child).await {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = child.kill().await;
                    adb.remove_forward(&device.serial, local_port).await;
                    return Err(err);
                }
            };

        let mut name_buf = [0u8; 64];
        video_stream
            .read_exact(&mut name_buf)
            .await
            .map_err(|e| format!("failed reading scrcpy device meta: {e}"))?;
        let device_name = parse_device_name(&name_buf);

        let (video_codec, width, height) = match server_version {
            ScrcpyProtocolVersion::V3_1 => {
                let mut header_buf = [0u8; 12];
                video_stream
                    .read_exact(&mut header_buf)
                    .await
                    .map_err(|e| format!("failed reading scrcpy v3.1 video header: {e}"))?;
                parse_video_header(&header_buf)?
            }
            ScrcpyProtocolVersion::V5_2 => {
                let mut codec_buf = [0u8; 4];
                video_stream
                    .read_exact(&mut codec_buf)
                    .await
                    .map_err(|e| format!("failed reading scrcpy v5.2 video codec header: {e}"))?;
                let codec = parse_video_codec_header(&codec_buf)?;
                let mut session_buf = [0u8; 12];
                video_stream
                    .read_exact(&mut session_buf)
                    .await
                    .map_err(|e| format!("failed reading scrcpy v5.2 session meta: {e}"))?;
                match parse_stream_packet_header(&session_buf, ScrcpyProtocolVersion::V5_2)? {
                    ParsedStreamPacket::Session { width, height, .. } => (codec, width, height),
                    ParsedStreamPacket::Frame(_) => {
                        return Err(
                            "expected scrcpy v5.2 session metadata packet before first video frame"
                                .to_string(),
                        );
                    }
                }
            }
        };
        let initial_meta = VideoStreamMeta {
            device_name,
            codec: video_codec,
            width,
            height,
        };

        // Wait briefly for scrcpy-server stdout to report the new virtual display ID.
        if is_virtual_display && display_id_rx.borrow().is_none() {
            let mut wait_rx = display_id_rx.clone();
            let _ = timeout(
                Duration::from_millis(1500),
                wait_rx.wait_for(|v| v.is_some()),
            )
            .await;
        }
        let initial_display_id = *display_id_rx.borrow();

        // Evaluate foreground app on target display immediately before releasing video frames (fail-closed).
        let initial_vault = if is_virtual_display {
            match initial_display_id {
                Some(did) => {
                    let fg = adb
                        .foreground_app_on_display(&device.serial, Some(did))
                        .await;
                    vault.evaluate(fg.as_ref())
                }
                None => VaultState::unknown_fail_closed(),
            }
        } else {
            let fg = adb.foreground_app_on_display(&device.serial, Some(0)).await;
            vault.evaluate(fg.as_ref())
        };

        let (video_tx, _) = broadcast::channel::<Vec<u8>>(64);
        let (vault_events, _) = broadcast::channel::<VaultState>(32);
        let (control_tx, mut control_rx) = mpsc::channel::<Vec<u8>>(128);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let meta_lock = Arc::new(RwLock::new(Some(initial_meta.clone())));
        let avc_profile = Arc::new(RwLock::new(None));
        let cached_config_ws = Arc::new(RwLock::new(None));
        let vault_state = Arc::new(RwLock::new(initial_vault.clone()));
        let isolated_app = Arc::new(RwLock::new(None));
        let frames_forwarded = Arc::new(AtomicU64::new(0));
        let frames_masked = Arc::new(AtomicU64::new(0));
        let bytes_forwarded = Arc::new(AtomicU64::new(0));

        // 1. Control writer task
        let mut ctrl_shutdown = shutdown_rx.clone();
        let (_, mut control_writer) = control_stream.into_split();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ctrl_shutdown.changed() => break,
                    maybe_pkt = control_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break; };
                        if control_writer.write_all(&pkt).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // 2. Video demuxer + fail-closed vault masking task
        let video_tx_clone = video_tx.clone();
        let meta_video = meta_lock.clone();
        let cached_cfg_clone = cached_config_ws.clone();
        let avc_profile_clone = avc_profile.clone();
        let vault_state_video = vault_state.clone();
        let fwd_counter = frames_forwarded.clone();
        let mask_counter = frames_masked.clone();
        let bytes_counter = bytes_forwarded.clone();
        let mut video_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut hdr = [0u8; 12];
            let mut last_sent_blank = false;
            loop {
                let read_res = tokio::select! {
                    _ = video_shutdown.changed() => break,
                    res = video_stream.read_exact(&mut hdr) => res,
                };
                if read_res.is_err() {
                    break;
                }
                let pkt_hdr = match parse_stream_packet_header(&hdr, server_version) {
                    Ok(ParsedStreamPacket::Session { width, height, .. }) => {
                        let updated_meta = {
                            let mut guard = meta_video.write().await;
                            if let Some(m) = guard.as_mut() {
                                m.width = width;
                                m.height = height;
                                Some(m.clone())
                            } else {
                                None
                            }
                        };
                        if let Some(m) = updated_meta {
                            if !vault_state_video.read().await.blocked {
                                let _ = video_tx_clone.send(encode_ws_meta_frame(&m));
                            }
                        }
                        continue;
                    }
                    Ok(ParsedStreamPacket::Frame(h)) => h,
                    Err(_) => break,
                };
                let mut payload = vec![0u8; pkt_hdr.packet_size as usize];
                if video_stream.read_exact(&mut payload).await.is_err() {
                    break;
                }

                let ws_frame = encode_ws_video_frame(&pkt_hdr, &payload);
                if pkt_hdr.is_config {
                    if let Some(profile) = parse_avc_codec_string(&payload) {
                        *avc_profile_clone.write().await = Some(profile);
                    }
                    *cached_cfg_clone.write().await = Some(ws_frame.clone());
                }

                let is_blocked = vault_state_video.read().await.blocked;
                if is_blocked {
                    mask_counter.fetch_add(1, Ordering::Relaxed);
                    if !last_sent_blank {
                        let _ = video_tx_clone.send(encode_ws_vault_blank_frame());
                        last_sent_blank = true;
                    }
                    continue;
                }

                last_sent_blank = false;
                fwd_counter.fetch_add(1, Ordering::Relaxed);
                bytes_counter.fetch_add(payload.len() as u64, Ordering::Relaxed);
                let _ = video_tx_clone.send(ws_frame);
            }
        });

        // 3. Real-time foreground package watcher scoped to target display (fail-closed)
        let adb_watch = adb.clone();
        let serial_watch = device.serial.clone();
        let vault_watch = vault.clone();
        let display_id_watch = display_id_rx.clone();
        let vault_state_watch = vault_state.clone();
        let vault_events_watch = vault_events.clone();
        let video_tx_watch = video_tx.clone();
        let control_tx_watch = control_tx.clone();
        let audit_watch = audit.clone();
        let mut fg_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = fg_shutdown.changed() => break,
                    _ = sleep(Duration::from_millis(450)) => {}
                }
                let next_state = if is_virtual_display {
                    let current_did = *display_id_watch.borrow();
                    match current_did {
                        Some(did) => {
                            let fg = adb_watch
                                .foreground_app_on_display(&serial_watch, Some(did))
                                .await;
                            vault_watch.evaluate(fg.as_ref())
                        }
                        None => VaultState::unknown_fail_closed(),
                    }
                } else {
                    let fg = adb_watch
                        .foreground_app_on_display(&serial_watch, Some(0))
                        .await;
                    vault_watch.evaluate(fg.as_ref())
                };
                let prev_state = {
                    let mut guard = vault_state_watch.write().await;
                    let prev = guard.clone();
                    if *guard != next_state {
                        *guard = next_state.clone();
                        Some(prev)
                    } else {
                        None
                    }
                };

                if let Some(prev) = prev_state {
                    let _ = vault_events_watch.send(next_state.clone());
                    if next_state.blocked {
                        let _ = video_tx_watch.send(encode_ws_vault_blank_frame());
                        let label = next_state
                            .foreground_package
                            .as_deref()
                            .unwrap_or("<unknown>");
                        audit_watch
                            .record(
                                AuditSeverity::Block,
                                "vault",
                                format!(
                                    "Protected App Vault ENGAGED for '{label}' (rule: {}) — frames masked & inputs blocked",
                                    next_state.matched_rule.as_deref().unwrap_or("fail-closed-unknown")
                                ),
                            )
                            .await;
                    } else if prev.blocked {
                        // Trigger an immediate fresh IDR keyframe when leaving a protected app.
                        let _ = control_tx_watch.send(encode_reset_video().to_vec()).await;
                        audit_watch
                            .record(
                                AuditSeverity::Info,
                                "vault",
                                format!(
                                    "Protected App Vault CLEARED — foreground '{}'",
                                    next_state.foreground_package.as_deref().unwrap_or("?")
                                ),
                            )
                            .await;
                    }
                }
            }
        });

        // 4. Child process supervisor & port forward cleanup task
        let adb_clean = adb.clone();
        let serial_clean = device.serial.clone();
        let mut child_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = child_shutdown.changed() => {
                    let _ = child.kill().await;
                }
                _ = child.wait() => {}
            }
            adb_clean.remove_forward(&serial_clean, local_port).await;
        });

        let vd_summary = match (&stream.virtual_display, initial_display_id) {
            (Some(spec), Some(did)) => format!(", virtual_display={spec} (id={did})"),
            (Some(spec), None) => format!(", virtual_display={spec} (id=pending)"),
            (None, _) => String::new(),
        };
        audit
            .record(
                AuditSeverity::Info,
                "scrcpy",
                format!(
                    "Connected {} ({} {}x{}, {}, server v{}{vd_summary})",
                    device.serial,
                    initial_meta.device_name,
                    initial_meta.width,
                    initial_meta.height,
                    initial_meta.codec.as_str(),
                    server_version.as_str()
                ),
            )
            .await;

        let session = Arc::new(Self {
            adb,
            device,
            local_port,
            server_version,
            virtual_display_spec: stream.virtual_display,
            vd_desktop_mode: stream.vd_desktop_mode,
            vd_name,
            display_id_rx,
            isolated_app,
            meta: meta_lock,
            avc_profile,
            cached_config_ws,
            vault_state,
            vault_events,
            video_tx,
            control_tx,
            frames_forwarded,
            frames_masked,
            bytes_forwarded,
            shutdown_tx,
        });

        if session.is_virtual_display() {
            if let Some(pkg) = stream.start_app.as_deref() {
                let eval = vault.evaluate(Some(&ForegroundApp {
                    package: pkg.to_string(),
                    activity: None,
                }));
                if eval.blocked {
                    audit
                        .record(
                            AuditSeverity::Block,
                            "vault",
                            format!(
                                "Refused to launch protected --start-app '{pkg}' on isolated virtual display (rule: {})",
                                eval.matched_rule.as_deref().unwrap_or("fail-closed")
                            ),
                        )
                        .await;
                } else if let Err(err) = session.start_app(pkg, stream.start_app_force_stop).await {
                    audit
                        .record(
                            AuditSeverity::Warn,
                            "virtual_display",
                            format!("Failed launching isolated app '{pkg}': {err}"),
                        )
                        .await;
                } else {
                    audit
                        .record(
                            AuditSeverity::Info,
                            "virtual_display",
                            format!("Launched isolated app '{pkg}' on virtual display"),
                        )
                        .await;
                }
            }
        }

        Ok(session)
    }

    pub fn serial(&self) -> &str {
        &self.device.serial
    }

    pub fn adb(&self) -> &AdbClient {
        &self.adb
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn server_version(&self) -> ScrcpyProtocolVersion {
        self.server_version
    }

    pub fn is_virtual_display(&self) -> bool {
        self.virtual_display_spec.is_some()
    }

    pub fn virtual_display_spec(&self) -> Option<&str> {
        self.virtual_display_spec.as_deref()
    }

    pub fn vd_desktop_mode(&self) -> bool {
        self.vd_desktop_mode
    }

    pub fn vd_name(&self) -> Option<&str> {
        self.vd_name.as_deref()
    }

    pub fn display_id(&self) -> Option<u32> {
        if self.is_virtual_display() {
            *self.display_id_rx.borrow()
        } else {
            Some(0)
        }
    }

    pub async fn start_app(&self, package: &str, force_stop: bool) -> Result<(), String> {
        let pkt = encode_start_app(package, force_stop)?;
        self.send_control_packet(pkt).await?;
        *self.isolated_app.write().await = Some(package.to_string());
        Ok(())
    }

    pub fn subscribe_video(&self) -> broadcast::Receiver<Vec<u8>> {
        self.video_tx.subscribe()
    }

    pub fn subscribe_vault(&self) -> broadcast::Receiver<VaultState> {
        self.vault_events.subscribe()
    }

    pub async fn vault_state(&self) -> VaultState {
        self.vault_state.read().await.clone()
    }

    /// Re-verifies foreground package on the target display right before high-stakes input actions.
    pub async fn verify_vault_live(&self, vault: &ProtectedAppVault) -> VaultState {
        let state = if self.is_virtual_display() {
            match self.display_id() {
                Some(did) => {
                    let fg = self
                        .adb
                        .foreground_app_on_display(&self.device.serial, Some(did))
                        .await;
                    vault.evaluate(fg.as_ref())
                }
                None => VaultState::unknown_fail_closed(),
            }
        } else {
            let fg = self
                .adb
                .foreground_app_on_display(&self.device.serial, Some(0))
                .await;
            vault.evaluate(fg.as_ref())
        };
        let mut guard = self.vault_state.write().await;
        if *guard != state {
            *guard = state.clone();
            let _ = self.vault_events.send(state.clone());
            if state.blocked {
                let _ = self.video_tx.send(encode_ws_vault_blank_frame());
            }
        }
        state
    }

    pub async fn video_dimensions(&self) -> (u16, u16) {
        let guard = self.meta.read().await;
        match guard.as_ref() {
            Some(m) => (
                m.width.min(u32::from(u16::MAX)) as u16,
                m.height.min(u32::from(u16::MAX)) as u16,
            ),
            None => (1080, 1920),
        }
    }

    pub async fn client_video_snapshot(&self) -> VideoClientSnapshot {
        let meta = self.meta.read().await.clone();
        let config_frame = self.cached_config_ws.read().await.clone();
        let vault_blocked = self.vault_state.read().await.blocked;
        VideoClientSnapshot {
            meta_frame: meta.as_ref().map(encode_ws_meta_frame),
            config_frame,
            vault_blocked,
        }
    }

    pub async fn status(&self) -> SessionStatus {
        let meta = self.meta.read().await.clone();
        let avc_profile = self.avc_profile.read().await.clone();
        let vault = self.vault_state.read().await.clone();
        let isolated_app = self.isolated_app.read().await.clone();
        SessionStatus {
            connected: true,
            serial: self.device.serial.clone(),
            model: self.device.model.clone(),
            device_name: meta.as_ref().map(|m| m.device_name.clone()),
            codec: meta.as_ref().map(|m| m.codec.as_str().to_string()),
            avc_profile,
            width: meta.as_ref().map_or(0, |m| m.width),
            height: meta.as_ref().map_or(0, |m| m.height),
            frames_forwarded: self.frames_forwarded.load(Ordering::Relaxed),
            frames_masked: self.frames_masked.load(Ordering::Relaxed),
            bytes_forwarded: self.bytes_forwarded.load(Ordering::Relaxed),
            scrcpy_version: self.server_version.as_str().to_string(),
            virtual_display: self.is_virtual_display(),
            virtual_display_spec: self.virtual_display_spec.clone(),
            display_id: self.display_id(),
            vd_desktop_mode: self.vd_desktop_mode,
            isolated_app,
            vault,
        }
    }

    pub async fn request_keyframe(&self) {
        let _ = self.control_tx.send(encode_reset_video().to_vec()).await;
    }

    pub async fn send_touch_down(&self, x: i32, y: i32) -> Result<u64, String> {
        let (w, h) = self.video_dimensions().await;
        let down = encode_inject_touch(ACTION_DOWN, POINTER_ID_GENERIC_FINGER, x, y, w, h, 0xFFFF);
        self.send_control_packet(down.to_vec()).await?;
        Ok(now_epoch_ms())
    }

    pub async fn send_touch_up(&self, x: i32, y: i32) -> Result<u64, String> {
        let (w, h) = self.video_dimensions().await;
        let up = encode_inject_touch(ACTION_UP, POINTER_ID_GENERIC_FINGER, x, y, w, h, 0x0000);
        self.send_control_packet(up.to_vec()).await?;
        Ok(now_epoch_ms())
    }

    pub async fn inject_tap(&self, x: i32, y: i32) -> Result<(), String> {
        self.send_touch_down(x, y).await?;
        sleep(Duration::from_millis(DEFAULT_TAP_HOLD_MS.into())).await;
        self.send_touch_up(x, y).await?;
        Ok(())
    }

    pub async fn inject_swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(), String> {
        self.inject_swipe_timed(x1, y1, x2, y2, duration_ms).await?;
        Ok(())
    }

    pub async fn inject_swipe_timed(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(u64, u64), String> {
        let (w, h) = self.video_dimensions().await;
        let steps = (duration_ms / 16).clamp(4, 30);
        let step_delay = Duration::from_millis((duration_ms.max(40) / steps).into());
        let packets = encode_swipe_packets(x1, y1, x2, y2, w, h, steps);
        let last_idx = packets.len().saturating_sub(1);
        let mut down_at_ms = now_epoch_ms();
        let mut up_at_ms = down_at_ms;
        for (idx, pkt) in packets.into_iter().enumerate() {
            self.send_control_packet(pkt.to_vec()).await?;
            let sent_ms = now_epoch_ms();
            if idx == 0 {
                down_at_ms = sent_ms;
            }
            if idx == last_idx {
                up_at_ms = sent_ms;
            } else {
                sleep(step_delay).await;
            }
        }
        Ok((down_at_ms, up_at_ms))
    }

    pub async fn inject_keycode(&self, keycode: i32) -> Result<(), String> {
        let down = encode_inject_keycode(ACTION_DOWN, keycode, 0, 0);
        let up = encode_inject_keycode(ACTION_UP, keycode, 0, 0);
        self.send_control_packet(down.to_vec()).await?;
        sleep(Duration::from_millis(20)).await;
        self.send_control_packet(up.to_vec()).await
    }

    pub async fn inject_text(&self, text: &str) -> Result<(), String> {
        let pkt = encode_inject_text(text)?;
        self.send_control_packet(pkt).await
    }

    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.adb
            .remove_forward(&self.device.serial, self.local_port)
            .await;
    }

    async fn send_control_packet(&self, packet: Vec<u8>) -> Result<(), String> {
        self.control_tx
            .send(packet)
            .await
            .map_err(|_| "scrcpy control channel is closed".to_string())
    }
}

fn generate_scid() -> Result<u32, String> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|e| format!("failed to generate scid: {e}"))?;
    // scrcpy requires a non-negative 31-bit scid.
    let val = u32::from_be_bytes(bytes) & 0x7FFF_FFFF;
    Ok(if val == 0 { 1 } else { val })
}

async fn connect_scrcpy_sockets(
    local_port: u16,
    child: &mut Child,
) -> Result<(TcpStream, TcpStream), String> {
    let addr = format!("127.0.0.1:{local_port}");
    for attempt in 0..45 {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "scrcpy-server exited prematurely with status {status} before accepting sockets"
            ));
        }

        if let Ok(Ok(mut video)) = timeout(Duration::from_secs(2), TcpStream::connect(&addr)).await
        {
            let _ = video.set_nodelay(true);
            let mut dummy = [0u8; 1];
            match timeout(Duration::from_millis(800), video.read_exact(&mut dummy)).await {
                Ok(Ok(_)) => {
                    let control = timeout(Duration::from_secs(3), TcpStream::connect(&addr))
                        .await
                        .map_err(|_| "timed out opening scrcpy control socket".to_string())?
                        .map_err(|e| format!("failed opening scrcpy control socket: {e}"))?;
                    let _ = control.set_nodelay(true);
                    return Ok((video, control));
                }
                _ => {
                    // adb forward accepts before remote LocalServerSocket binds and drops EOF; retry.
                }
            }
        }

        if attempt == 44 {
            break;
        }
        sleep(Duration::from_millis(120)).await;
    }

    Err(format!(
        "timed out waiting for scrcpy-server handshake on {addr}"
    ))
}
