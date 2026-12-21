use std::env;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Serialize;
use tokio::process::{Child, Command};
use tokio::time::timeout;

use crate::adb::server_jar::{SCRCPY_REMOTE_JAR_PATH, SCRCPY_SERVER_VERSION};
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
    pub scid: u32,
    pub codec: String,
    pub max_fps: u32,
    pub max_size: u32,
    pub bit_rate: u32,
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
        let scid_hex = format!("{:08x}", cfg.scid);
        let shell_cmd = format!(
            "CLASSPATH={SCRCPY_REMOTE_JAR_PATH} app_process / com.genymobile.scrcpy.Server {SCRCPY_SERVER_VERSION} \
             scid={scid_hex} tunnel_forward=true video=true audio=false control=true \
             video_codec={} max_fps={} max_size={} video_bit_rate={} \
             send_device_meta=true send_codec_meta=true send_frame_meta=true send_dummy_byte=true cleanup=true",
            cfg.codec, cfg.max_fps, cfg.max_size, cfg.bit_rate
        );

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
    /// Uses `dumpsys window displays` (live displays only, avoiding stale `LAST ANR` snapshots)
    /// with fallback to `dumpsys activity activities`. Returns `None` on ambiguity so Vault fails closed.
    pub async fn foreground_app(&self, serial: &str) -> Option<ForegroundApp> {
        if let Ok(win_out) = self
            .run_output(
                &["-s", serial, "shell", "dumpsys", "window", "displays"],
                Duration::from_secs(4),
            )
            .await
        {
            if let Some(app) = parse_foreground_app(&win_out) {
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
        parse_foreground_app(&act_out)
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
        self.run_output(
            &[
                "-s",
                serial,
                "shell",
                "am",
                "start",
                "-a",
                "android.intent.action.VIEW",
                "-d",
                validated_url,
            ],
            Duration::from_secs(8),
        )
        .await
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
        let bytes = self
            .run_bytes(
                &["-s", serial, "exec-out", "screencap", "-p"],
                Duration::from_secs(10),
            )
            .await?;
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

/// Parses foreground `package/activity` from `dumpsys window displays` or `dumpsys activity activities`.
/// Skips `WINDOW MANAGER LAST ANR` sections so historical crash snapshots never override live focus.
pub fn parse_foreground_app(dumpsys_output: &str) -> Option<ForegroundApp> {
    const MARKERS: &[&str] = &[
        "mCurrentFocus=",
        "mFocusedApp=",
        "topResumedActivity=",
        "mResumedActivity:",
        "ResumedActivity:",
    ];

    let mut live_lines = Vec::new();
    let mut in_last_anr = false;
    for line in dumpsys_output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("WINDOW MANAGER LAST ANR") {
            in_last_anr = true;
            continue;
        }
        if in_last_anr && trimmed.starts_with("WINDOW MANAGER ") {
            in_last_anr = false;
        }
        if !in_last_anr {
            live_lines.push(trimmed);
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

/// Validates a wireless ADB `host:port` endpoint, rejecting whitespace and shell metacharacters.
pub fn validate_wireless_adb_address(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("wireless ADB address must be a non-empty host:port".to_string());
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

fn is_valid_android_package(pkg: &str) -> bool {
    pkg.contains('.')
        && !pkg.starts_with('.')
        && !pkg.ends_with('.')
        && pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
}
