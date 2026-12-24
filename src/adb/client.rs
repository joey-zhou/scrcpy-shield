use std::env;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Serialize;
use tokio::process::{Child, Command};
use tokio::time::timeout;

use crate::adb::server_jar::{ScrcpyProtocolVersion, SCRCPY_REMOTE_JAR_PATH};
use crate::policy::vault::ForegroundApp;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdbDevice {
    pub serial: String,
    pub state: String,
    pub model: Option<String>,
    pub product: Option<String>,
    pub device: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScrcpyLaunchConfig {
    pub version: ScrcpyProtocolVersion,
    pub scid: u32,
    pub codec: String,
    pub max_fps: u32,
    pub max_size: u32,
    pub bit_rate: u32,
    pub virtual_display: Option<String>,
    pub vd_desktop_mode: bool,
    pub vd_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AdbClient {
    adb_path: PathBuf,
}

impl AdbClient {
    pub fn discover() -> Result<Self, String> {
        let adb_path = find_adb_binary()?;
        Ok(Self { adb_path })
    }

    pub fn adb_path(&self) -> &Path {
        &self.adb_path
    }

    pub async fn list_devices(&self) -> Result<Vec<AdbDevice>, String> {
        let output = self
            .run_output(&["devices", "-l"], Duration::from_secs(8))
            .await?;
        Ok(parse_adb_devices(&output))
    }

    pub async fn resolve_device(&self, requested: Option<&str>) -> Result<AdbDevice, String> {
        let devices = self.list_devices().await?;
        if devices.is_empty() {
            return Err(
                "no Android devices detected via ADB; connect a phone with USB Debugging enabled"
                    .to_string(),
            );
        }

        if let Some(target) = requested {
            let found = devices
                .iter()
                .find(|d| d.serial == target)
                .cloned()
                .ok_or_else(|| format!("requested ADB serial '{target}' not found"))?;
            if found.state != "device" {
                return Err(format!(
                    "device '{}' is in state '{}' (expected 'device'; check USB authorization)",
                    found.serial, found.state
                ));
            }
            return Ok(found);
        }

        devices
            .into_iter()
            .find(|d| d.state == "device")
            .ok_or_else(|| {
                "no online Android device in 'device' state (check USB Debugging prompt on phone)"
                    .to_string()
            })
    }

    pub async fn push_file(
        &self,
        serial: &str,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<(), String> {
        let local_str = local_path
            .to_str()
            .ok_or_else(|| "local scrcpy-server path is not valid UTF-8".to_string())?;
        self.run_output(
            &["-s", serial, "push", local_str, remote_path],
            Duration::from_secs(20),
        )
        .await?;
        Ok(())
    }

    pub async fn forward_localabstract(
        &self,
        serial: &str,
        abstract_name: &str,
    ) -> Result<u16, String> {
        let remote = format!("localabstract:{abstract_name}");
        let out = self
            .run_output(
                &["-s", serial, "forward", "tcp:0", &remote],
                Duration::from_secs(8),
            )
            .await?;
        if let Ok(port) = out.trim().parse::<u16>() {
            if port > 0 {
                return Ok(port);
            }
        }

        // Fallback for older adb builds that do not print an ephemeral port for tcp:0.
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("failed to allocate ephemeral local port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect local port: {e}"))?
            .port();
        drop(listener);

        let local = format!("tcp:{port}");
        self.run_output(
            &["-s", serial, "forward", &local, &remote],
            Duration::from_secs(8),
        )
        .await?;
        Ok(port)
    }

    pub async fn remove_forward(&self, serial: &str, local_port: u16) {
        let local = format!("tcp:{local_port}");
        let _ = self
            .run_output(
                &["-s", serial, "forward", "--remove", &local],
                Duration::from_secs(5),
            )
            .await;
    }

    pub fn spawn_scrcpy_server(
        &self,
        serial: &str,
        cfg: &ScrcpyLaunchConfig,
    ) -> Result<Child, String> {
        let shell_cmd = build_scrcpy_server_command(cfg);

        let mut cmd = Command::new(&self.adb_path);
        cmd.args(["-s", serial, "shell", &shell_cmd])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        cmd.spawn()
            .map_err(|e| format!("failed to spawn scrcpy-server via ADB: {e}"))
    }

    /// Queries the current foreground Android package/activity.
    /// When `display_id > 0` (isolated virtual display), strictly scopes to that display block
    /// and never falls back to Display 0 so Vault fails closed on ambiguity.
    pub async fn foreground_app(&self, serial: &str) -> Option<ForegroundApp> {
        self.foreground_app_on_display(serial, None).await
    }

    pub async fn foreground_app_on_display(
        &self,
        serial: &str,
        display_id: Option<u32>,
    ) -> Option<ForegroundApp> {
        let isolated = display_id.is_some_and(|id| id > 0);
        if let Ok(win_out) = self
            .run_output(
                &["-s", serial, "shell", "dumpsys", "window", "displays"],
                Duration::from_secs(4),
            )
            .await
        {
            if let Some(app) = parse_foreground_app_for_display(&win_out, display_id) {
                return Some(app);
            }
        }

        let act_out = self
            .run_output(
                &["-s", serial, "shell", "dumpsys", "activity", "activities"],
                Duration::from_secs(4),
            )
            .await
            .ok()?;
        if isolated {
            parse_foreground_app_for_display(&act_out, display_id)
        } else {
            parse_foreground_app_for_display(&act_out, display_id)
                .or_else(|| parse_foreground_app(&act_out))
        }
    }

    /// Checks which logical display currently owns global input focus (used to guard stock `uiautomator dump`).
    pub async fn top_focused_display_id(&self, serial: &str) -> Option<u32> {
        if let Ok(win_out) = self
            .run_output(
                &["-s", serial, "shell", "dumpsys", "window", "displays"],
                Duration::from_secs(4),
            )
            .await
        {
            if let Some(did) = parse_top_focused_display_id(&win_out) {
                return Some(did);
            }
        }
        let input_out = self
            .run_output(
                &["-s", serial, "shell", "dumpsys", "input"],
                Duration::from_secs(4),
            )
            .await
            .ok()?;
        parse_top_focused_display_id(&input_out)
    }

    pub async fn pair_wireless(&self, address: &str, code: &str) -> Result<String, String> {
        let validated_addr = validate_wireless_adb_address(address)?;
        let validated_code = validate_pairing_code(code)?;
        let out = self
            .run_output(
                &["pair", &validated_addr, &validated_code],
                Duration::from_secs(15),
            )
            .await?;
        let trimmed = out.trim().to_string();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("failed")
            || lower.contains("unable to connect")
            || lower.contains("cannot connect")
            || lower.contains("wrong")
            || lower.contains("error")
        {
            return Err(format!("adb pair failed for {validated_addr}"));
        }
        Ok(trimmed)
    }

    pub async fn connect_wireless(&self, address: &str) -> Result<String, String> {
        let validated = validate_wireless_adb_address(address)?;
        let out = self
            .run_output(&["connect", &validated], Duration::from_secs(10))
            .await?;
        let trimmed = out.trim().to_string();
        if trimmed.to_ascii_lowercase().contains("unable to connect")
            || trimmed.to_ascii_lowercase().contains("cannot connect")
            || trimmed.to_ascii_lowercase().contains("failed to connect")
        {
            return Err(trimmed);
        }
        Ok(trimmed)
    }

    pub async fn open_url(&self, serial: &str, validated_url: &str) -> Result<String, String> {
        self.open_url_on_display(serial, validated_url, None).await
    }

    pub async fn open_url_on_display(
        &self,
        serial: &str,
        validated_url: &str,
        display_id: Option<u32>,
    ) -> Result<String, String> {
        let display_str = display_id.map(|id| id.to_string());
        let mut args = vec![
            "-s",
            serial,
            "shell",
            "am",
            "start",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            validated_url,
        ];
        if let Some(did) = display_str.as_deref() {
            args.push("--display");
            args.push(did);
        }
        self.run_output(&args, Duration::from_secs(8)).await
    }

    pub async fn dump_ui_hierarchy_xml(&self, serial: &str) -> Result<String, String> {
        const REMOTE_DUMP: &str = "/data/local/tmp/scrcpy_shield_ui.xml";
        self.run_output(
            &["-s", serial, "shell", "uiautomator", "dump", REMOTE_DUMP],
            Duration::from_secs(10),
        )
        .await?;

        let xml = self
            .run_output(
                &["-s", serial, "exec-out", "cat", REMOTE_DUMP],
                Duration::from_secs(8),
            )
            .await?;
        if !xml.contains("<hierarchy") {
            return Err("uiautomator dump did not produce a valid XML hierarchy".to_string());
        }
        Ok(xml)
    }

    pub async fn screencap_png(&self, serial: &str) -> Result<Vec<u8>, String> {
        self.screencap_png_on_display(serial, None, None).await
    }

    /// Captures a PNG for the specified display. For isolated virtual displays (`display_id > 0`),
    /// fails closed if the SurfaceFlinger display ID cannot be mapped—never falls back to Display 0.
    pub async fn screencap_png_on_display(
        &self,
        serial: &str,
        display_id: Option<u32>,
        vd_name: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let sf_id = match display_id {
            Some(did) if did > 0 => {
                let display_dump = self
                    .run_output(
                        &["-s", serial, "shell", "dumpsys", "display"],
                        Duration::from_secs(4),
                    )
                    .await
                    .unwrap_or_default();
                let sf_dump = self
                    .run_output(
                        &[
                            "-s",
                            serial,
                            "shell",
                            "dumpsys",
                            "SurfaceFlinger",
                            "--display-id",
                        ],
                        Duration::from_secs(4),
                    )
                    .await
                    .unwrap_or_default();
                let resolved = parse_surfaceflinger_display_id(&display_dump, &sf_dump, did, vd_name)
                    .ok_or_else(|| {
                        format!(
                            "cannot resolve SurfaceFlinger display ID for virtual display {did}; refusing to fall back to primary display 0"
                        )
                    })?;
                Some(resolved)
            }
            _ => None,
        };

        let bytes = match sf_id.as_deref() {
            Some(id) => {
                self.run_bytes(
                    &["-s", serial, "exec-out", "screencap", "-d", id, "-p"],
                    Duration::from_secs(10),
                )
                .await?
            }
            None => {
                self.run_bytes(
                    &["-s", serial, "exec-out", "screencap", "-p"],
                    Duration::from_secs(10),
                )
                .await?
            }
        };
        if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err("adb screencap did not return a valid PNG stream".to_string());
        }
        Ok(bytes)
    }

    async fn run_output(&self, args: &[&str], limit: Duration) -> Result<String, String> {
        let bytes = self.run_bytes(args, limit).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn run_bytes(&self, args: &[&str], limit: Duration) -> Result<Vec<u8>, String> {
        let mut cmd = Command::new(&self.adb_path);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let child = cmd
            .spawn()
            .map_err(|e| format!("failed to launch adb ({}): {e}", self.adb_path.display()))?;

        let output = timeout(limit, child.wait_with_output())
            .await
            .map_err(|_| {
                format!(
                    "adb command timed out after {}s: {}",
                    limit.as_secs(),
                    args.join(" ")
                )
            })?
            .map_err(|e| format!("adb execution error: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            return Err(format!(
                "adb `{}` failed (exit {:?}): {}{}",
                args.join(" "),
                output.status.code(),
                stderr.trim(),
                if stderr.trim().is_empty() {
                    stdout.trim()
                } else {
                    ""
                }
            ));
        }

        Ok(output.stdout)
    }
}

pub fn find_adb_binary() -> Result<PathBuf, String> {
    if let Ok(explicit) = env::var("ADB_PATH") {
        let path = PathBuf::from(explicit.trim());
        if path.is_file() {
            return Ok(path);
        }
    }

    let binary_name = if cfg!(windows) { "adb.exe" } else { "adb" };

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(binary_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    let mut fallback_candidates: Vec<PathBuf> = Vec::new();
    for env_key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(sdk) = env::var(env_key) {
            fallback_candidates.push(PathBuf::from(sdk).join("platform-tools").join(binary_name));
        }
    }

    #[cfg(windows)]
    {
        if let Ok(local_app) = env::var("LOCALAPPDATA") {
            fallback_candidates.push(
                PathBuf::from(local_app)
                    .join("Android")
                    .join("Sdk")
                    .join("platform-tools")
                    .join(binary_name),
            );
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            fallback_candidates.push(
                PathBuf::from(profile)
                    .join("scoop")
                    .join("apps")
                    .join("android-clt")
                    .join("current")
                    .join("platform-tools")
                    .join(binary_name),
            );
        }
    }

    #[cfg(not(windows))]
    {
        if let Ok(home) = env::var("HOME") {
            fallback_candidates.push(
                PathBuf::from(&home)
                    .join("Android/Sdk/platform-tools")
                    .join(binary_name),
            );
            fallback_candidates.push(
                PathBuf::from(home)
                    .join("Library/Android/sdk/platform-tools")
                    .join(binary_name),
            );
        }
    }

    for candidate in fallback_candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(format!(
        "could not locate `{binary_name}` in PATH or standard Android SDK locations (set ADB_PATH to override)"
    ))
}

pub fn parse_adb_devices(raw: &str) -> Vec<AdbDevice> {
    let mut devices = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("List of devices") || trimmed.starts_with('*')
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };

        let mut model = None;
        let mut product = None;
        let mut device = None;
        for token in parts {
            if let Some(val) = token.strip_prefix("model:") {
                model = Some(val.to_string());
            } else if let Some(val) = token.strip_prefix("product:") {
                product = Some(val.to_string());
            } else if let Some(val) = token.strip_prefix("device:") {
                device = Some(val.to_string());
            }
        }

        devices.push(AdbDevice {
            serial: serial.to_string(),
            state: state.to_string(),
            model,
            product,
            device,
        });
    }
    devices
}

/// Builds the `app_process` command line for upstream `scrcpy-server` v5.2 or legacy v3.1.
pub fn build_scrcpy_server_command(cfg: &ScrcpyLaunchConfig) -> String {
    let scid_hex = format!("{:08x}", cfg.scid);
    let meta_flag = if cfg.version.uses_stream_meta() {
        "send_stream_meta=true"
    } else {
        "send_codec_meta=true"
    };
    let mut parts = vec![
        format!("CLASSPATH={SCRCPY_REMOTE_JAR_PATH}"),
        "app_process".to_string(),
        "/".to_string(),
        "com.genymobile.scrcpy.Server".to_string(),
        cfg.version.as_str().to_string(),
        format!("scid={scid_hex}"),
        "tunnel_forward=true".to_string(),
        "video=true".to_string(),
        "audio=false".to_string(),
        "control=true".to_string(),
        format!("video_codec={}", cfg.codec),
        format!("max_fps={}", cfg.max_fps),
        format!("max_size={}", cfg.max_size),
        format!("video_bit_rate={}", cfg.bit_rate),
        "send_device_meta=true".to_string(),
        meta_flag.to_string(),
        "send_frame_meta=true".to_string(),
        "send_dummy_byte=true".to_string(),
        "cleanup=true".to_string(),
    ];

    if let Some(vd) = &cfg.virtual_display {
        parts.push(format!("new_display={vd}"));
        parts.push("vd_destroy_content=true".to_string());
        if cfg.version.supports_vd_name() {
            let name = cfg.vd_name.as_deref().unwrap_or("scrcpy-shield");
            parts.push(format!("vd_name={name}"));
        }
        if cfg.vd_desktop_mode && cfg.version.supports_vd_desktop_mode() {
            parts.push("vd_desktop_mode=true".to_string());
        }
    }

    parts.join(" ")
}

/// Parses the assigned virtual display ID emitted by `NewDisplayCapture` (`New display: ... (id=2)`).
pub fn parse_virtual_display_id(line: &str) -> Option<u32> {
    let idx = line.find("New display:")?;
    let rest = &line[idx..];
    let id_start = rest.find("(id=")? + 4;
    let digits: String = rest[id_start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let id: u32 = digits.parse().ok()?;
    (id > 0).then_some(id)
}

/// Parses foreground `package/activity` from `dumpsys window displays` or `dumpsys activity activities`.
/// Skips `WINDOW MANAGER LAST ANR` sections so historical crash snapshots never override live focus.
pub fn parse_foreground_app(dumpsys_output: &str) -> Option<ForegroundApp> {
    parse_foreground_app_for_display(dumpsys_output, None)
}

/// Scopes foreground focus extraction to a specific logical `display_id` when provided.
/// For virtual displays (`display_id > 0`), never reads lines outside that display's block.
pub fn parse_foreground_app_for_display(
    dumpsys_output: &str,
    target_display_id: Option<u32>,
) -> Option<ForegroundApp> {
    const MARKERS: &[&str] = &[
        "mCurrentFocus=",
        "mFocusedApp=",
        "topResumedActivity=",
        "mResumedActivity:",
        "ResumedActivity:",
    ];

    let mut live_lines = Vec::new();
    let mut in_last_anr = false;
    let mut current_display: Option<u32> = None;
    let mut saw_display_header = false;

    for line in dumpsys_output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("WINDOW MANAGER LAST ANR") {
            in_last_anr = true;
            current_display = None;
            continue;
        }
        if in_last_anr && trimmed.starts_with("WINDOW MANAGER ") {
            in_last_anr = false;
        }
        if in_last_anr {
            continue;
        }
        if let Some(did) = parse_display_section_header(trimmed) {
            saw_display_header = true;
            current_display = Some(did);
            continue;
        }
        match target_display_id {
            Some(target) if target > 0 => {
                if current_display == Some(target) {
                    live_lines.push(trimmed);
                }
            }
            Some(0) => {
                if current_display == Some(0) || !saw_display_header {
                    live_lines.push(trimmed);
                }
            }
            _ => live_lines.push(trimmed),
        }
    }

    for marker in MARKERS {
        for line in &live_lines {
            if !line.contains(marker) {
                continue;
            }
            if let Some(app) = extract_component_from_line(line) {
                return Some(app);
            }
        }
    }
    None
}

fn parse_display_section_header(trimmed: &str) -> Option<u32> {
    if let Some(rest) = trimmed.strip_prefix("Display: mDisplayId=") {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        return digits.parse().ok();
    }
    if let Some(rest) = trimmed.strip_prefix("Display #") {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        return digits.parse().ok();
    }
    None
}

/// Parses `mTopFocusedDisplayId=N` (`dumpsys window displays`) or `FocusedDisplayId: N` (`dumpsys input`).
pub fn parse_top_focused_display_id(dumpsys_output: &str) -> Option<u32> {
    for line in dumpsys_output.lines() {
        let trimmed = line.trim();
        for prefix in [
            "mTopFocusedDisplayId=",
            "mFocusedDisplayId=",
            "FocusedDisplayId:",
        ] {
            if let Some(idx) = trimmed.find(prefix) {
                let rest = trimmed[idx + prefix.len()..].trim_start();
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(id) = digits.parse::<u32>() {
                    return Some(id);
                }
            }
        }
    }
    None
}

/// Maps a logical Android virtual display ID (and optional `vd_name`) to its SurfaceFlinger ID for `screencap -d`.
pub fn parse_surfaceflinger_display_id(
    display_dump: &str,
    sf_dump: &str,
    logical_display_id: u32,
    vd_name: Option<&str>,
) -> Option<String> {
    if let Some(name) = vd_name.filter(|s| !s.is_empty()) {
        let needle = format!("displayName=\"{name}\"");
        for line in sf_dump.lines() {
            if line.contains(&needle) {
                if let Some(id) = extract_sf_numeric_id(line) {
                    return Some(id);
                }
            }
        }
    }

    // Fallback: extract uniqueId from `dumpsys display` for `mDisplayId=<N>`, then match in SurfaceFlinger output.
    let mut current_display: Option<u32> = None;
    let mut unique_id: Option<String> = None;
    for line in display_dump.lines() {
        let trimmed = line.trim();
        if let Some(idx) = trimmed.find("mDisplayId=") {
            let rest = &trimmed[idx + "mDisplayId=".len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(id) = digits.parse::<u32>() {
                current_display = Some(id);
            }
        }
        if current_display == Some(logical_display_id) {
            if let Some(idx) = trimmed.find("uniqueId=\"") {
                let rest = &trimmed[idx + "uniqueId=\"".len()..];
                if let Some(end) = rest.find('"') {
                    unique_id = Some(rest[..end].to_string());
                    break;
                }
            }
        }
    }

    if let Some(uid) = unique_id {
        for line in sf_dump.lines() {
            if line.contains(&uid) {
                if let Some(id) = extract_sf_numeric_id(line) {
                    return Some(id);
                }
            }
        }
    }

    None
}

fn extract_sf_numeric_id(line: &str) -> Option<String> {
    let rest = line.trim_start().strip_prefix("Display ")?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!digits.is_empty()).then_some(digits)
}

fn extract_component_from_line(line: &str) -> Option<ForegroundApp> {
    // Handles forms such as:
    //   mCurrentFocus=Window{19a96fa u0 com.android.settings/.Settings}
    //   topResumedActivity=ActivityRecord{e6557d8 u0 io.dcloud.HBuilder/io.dcloud.PandoraEntryActivity t286}
    for token in line.split(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | ',' | '=')) {
        if !token.contains('/') {
            continue;
        }
        let Some((pkg, act)) = token.split_once('/') else {
            continue;
        };
        if is_valid_android_package(pkg) {
            let activity = if act.is_empty() {
                None
            } else {
                Some(act.to_string())
            };
            return Some(ForegroundApp {
                package: pkg.to_string(),
                activity,
            });
        }
    }
    None
}

/// Validates a wireless ADB `host:port` endpoint, rejecting whitespace, leading flags, and shell metacharacters.
pub fn validate_wireless_adb_address(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("wireless ADB address must be a non-empty host:port".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("wireless ADB address must not start with '-'".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '"' | '\'' | '\\' | '/'
            )
    }) {
        return Err("wireless ADB address contains forbidden characters".to_string());
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(
            "wireless ADB address must include an explicit :port (e.g. 192.168.1.50:5555)"
                .to_string(),
        );
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid wireless ADB port '{port_str}'"))?;
    if host.is_empty() || port == 0 {
        return Err("wireless ADB host and port must be non-empty".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validates an Android 11+ wireless debugging pairing code (strictly 6 ASCII digits).
pub fn validate_pairing_code(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("pairing code must be exactly 6 ASCII digits".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validates a `scrcpy` virtual display spec (`<WxH>` or `<WxH/DPI>`).
pub fn validate_virtual_display_spec(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let (size_part, dpi_part) = match trimmed.split_once('/') {
        Some((s, d)) => (s, Some(d)),
        None => (trimmed, None),
    };
    let Some((w_str, h_str)) = size_part.split_once('x') else {
        return Err(
            "virtual display spec must match <WxH> or <WxH/DPI> (e.g. 1080x1920/240)".to_string(),
        );
    };
    let width: u32 = w_str
        .parse()
        .map_err(|_| format!("invalid virtual display width '{w_str}'"))?;
    let height: u32 = h_str
        .parse()
        .map_err(|_| format!("invalid virtual display height '{h_str}'"))?;
    if !(240..=4096).contains(&width) || !(240..=4096).contains(&height) {
        return Err("virtual display width and height must be between 240 and 4096".to_string());
    }
    if let Some(dpi_str) = dpi_part {
        let dpi: u32 = dpi_str
            .parse()
            .map_err(|_| format!("invalid virtual display DPI '{dpi_str}'"))?;
        if !(72..=960).contains(&dpi) {
            return Err("virtual display DPI must be between 72 and 960".to_string());
        }
        Ok(format!("{width}x{height}/{dpi}"))
    } else {
        Ok(format!("{width}x{height}"))
    }
}

/// Validates an Android application package ID (e.g. `com.example.app`), rejecting shell chars and fuzzy `?` syntax.
pub fn validate_android_package_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("Android package name must be 1..=255 characters".to_string());
    }
    let segments: Vec<&str> = trimmed.split('.').collect();
    if segments.len() < 2 {
        return Err(format!(
            "invalid Android package name '{trimmed}' (expected dot-separated segments)"
        ));
    }
    for seg in segments {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return Err(format!("invalid Android package name '{trimmed}'"));
        };
        if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("invalid Android package name '{trimmed}'"));
        }
    }
    Ok(trimmed.to_string())
}

fn is_valid_android_package(pkg: &str) -> bool {
    pkg.contains('.')
        && !pkg.starts_with('.')
        && !pkg.ends_with('.')
        && pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
}
