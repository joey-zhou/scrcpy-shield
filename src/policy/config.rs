use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::cli::ServeArgs;
use crate::policy::device::DevicePolicySection;
use crate::scanner::{DEFAULT_ONNX_ENDPOINT, DEFAULT_ONNX_THRESHOLD, DEFAULT_ONNX_TIMEOUT_MS};

pub const STARTER_POLICY_TOML: &str = r#"# scrcpy-shield policy configuration (~/.scrcpy-shield/policy.toml)
# CLI flags always override values set in this file.

bind = "127.0.0.1:7788"
allow_lan = false
approval_timeout_secs = 30
codec = "h264"
max_fps = 60
max_size = 1280
bit_rate = 4000000

# Background Virtual Display Mode (scrcpy v5.2): isolate AI agent off the physical main screen.
# virtual_display = "1080x1920/240"
# start_app = "com.example.app"
# vd_desktop_mode = false

# Additional Android package or activity prefixes blocked fail-closed by Protected App Vault.
extra_protected_packages = [
    # "com.example.internalbank",
]

# Custom regex patterns requiring live red-crosshair approval (Space Allow / Esc Deny).
approve_patterns = [
    # "(?i)wire|export_key|导出私钥",
]

# Multi-device Fail-Closed serial allowlist (empty = allow any connected device).
# allowed_serials = ["LAB-PIXEL-01", "192.168.1.50:5555"]

# Per-device policy overrides keyed by exact ADB serial.
# [devices."LAB-PIXEL-01"]
# label = "CI Test Pixel"
# virtual_display = "1080x1920/240"
# approval_timeout_secs = 20
# extra_protected_packages = ["com.corp.internal"]
# approve_patterns = ["(?i)deploy|publish"]
# read_only = false

[onnx]
# Optional loopback-only ONNX prompt-injection sidecar (zzq980308/shield-onnx-bi).
enabled = false
endpoint = "http://127.0.0.1:18090/scan"
threshold = 0.85
timeout_ms = 300
"#;

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct PolicyFile {
    pub bind: Option<String>,
    pub allow_lan: Option<bool>,
    pub serial: Option<String>,
    pub scrcpy_server: Option<String>,
    pub virtual_display: Option<String>,
    pub start_app: Option<String>,
    pub vd_desktop_mode: Option<bool>,
    pub codec: Option<String>,
    pub max_fps: Option<u32>,
    pub max_size: Option<u32>,
    pub bit_rate: Option<u32>,
    pub approval_timeout_secs: Option<u64>,
    pub allowed_serials: Vec<String>,
    pub devices: BTreeMap<String, DevicePolicySection>,
    pub extra_protected_packages: Vec<String>,
    pub approve_patterns: Vec<String>,
    pub onnx: OnnxPolicySection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OnnxPolicySection {
    pub enabled: bool,
    pub endpoint: String,
    pub threshold: f32,
    pub timeout_ms: u64,
}

impl Default for OnnxPolicySection {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: DEFAULT_ONNX_ENDPOINT.to_string(),
            threshold: DEFAULT_ONNX_THRESHOLD,
            timeout_ms: DEFAULT_ONNX_TIMEOUT_MS,
        }
    }
}

pub fn default_policy_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let home = env::var("USERPROFILE").ok().map(PathBuf::from)?;
    #[cfg(not(windows))]
    let home = env::var("HOME").ok().map(PathBuf::from)?;
    Some(home.join(".scrcpy-shield").join("policy.toml"))
}

pub fn load_policy_file(
    explicit_path: Option<&str>,
) -> Result<(Option<PathBuf>, PolicyFile), String> {
    if let Some(raw) = explicit_path {
        let path = PathBuf::from(raw.trim());
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("failed reading policy config '{}': {e}", path.display()))?;
        let parsed = parse_policy_toml(&content)?;
        return Ok((Some(path), parsed));
    }

    if let Some(default_path) = default_policy_path() {
        if default_path.is_file() {
            let content = fs::read_to_string(&default_path).map_err(|e| {
                format!(
                    "failed reading default policy config '{}': {e}",
                    default_path.display()
                )
            })?;
            let parsed = parse_policy_toml(&content)?;
            return Ok((Some(default_path), parsed));
        }
    }

    Ok((None, PolicyFile::default()))
}

pub fn parse_policy_toml(raw: &str) -> Result<PolicyFile, String> {
    toml::from_str::<PolicyFile>(raw).map_err(|e| format!("invalid policy.toml syntax: {e}"))
}

pub fn write_starter_policy(target: Option<&Path>, force: bool) -> Result<PathBuf, String> {
    let path = match target {
        Some(p) => p.to_path_buf(),
        None => default_policy_path()
            .ok_or_else(|| "cannot resolve user home directory for policy.toml".to_string())?,
    };
    if path.exists() && !force {
        return Err(format!(
            "policy file already exists at {} (pass --force to overwrite)",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating dir '{}': {e}", parent.display()))?;
    }
    fs::write(&path, STARTER_POLICY_TOML)
        .map_err(|e| format!("failed writing policy file '{}': {e}", path.display()))?;
    Ok(path)
}

/// Merges `policy.toml` defaults underneath explicit CLI overrides (CLI always wins).
pub fn merge_policy_into_args(policy: &PolicyFile, args: &mut ServeArgs) {
    let defaults = ServeArgs::default();
    if args.bind == defaults.bind {
        if let Some(bind) = &policy.bind {
            args.bind = bind.clone();
        }
    }
    if !args.allow_lan && policy.allow_lan.unwrap_or(false) {
        args.allow_lan = true;
    }
    if args.serial.is_none() {
        args.serial = policy.serial.clone();
    }
    if args.allowed_serials.is_empty() && !policy.allowed_serials.is_empty() {
        args.allowed_serials = policy.allowed_serials.clone();
    }
    if args.scrcpy_server.is_none() {
        args.scrcpy_server = policy.scrcpy_server.clone();
    }
    if args.virtual_display.is_none() {
        args.virtual_display = policy.virtual_display.clone();
    }
    if args.start_app.is_none() {
        args.start_app = policy.start_app.clone();
    }
    if !args.vd_desktop_mode && policy.vd_desktop_mode.unwrap_or(false) {
        args.vd_desktop_mode = true;
    }
    if args.codec == defaults.codec {
        if let Some(codec) = &policy.codec {
            let lower = codec.trim().to_ascii_lowercase();
            if lower == "h264" || lower == "h265" {
                args.codec = lower;
            }
        }
    }
    if args.max_fps == defaults.max_fps {
        if let Some(fps) = policy.max_fps {
            if (1..=120).contains(&fps) {
                args.max_fps = fps;
            }
        }
    }
    if args.max_size == defaults.max_size {
        if let Some(sz) = policy.max_size {
            args.max_size = sz;
        }
    }
    if args.bit_rate == defaults.bit_rate {
        if let Some(br) = policy.bit_rate {
            args.bit_rate = br;
        }
    }
    if args.approval_timeout_secs == defaults.approval_timeout_secs {
        if let Some(t) = policy.approval_timeout_secs {
            if (1..=300).contains(&t) {
                args.approval_timeout_secs = t;
            }
        }
    }

    for pkg in &policy.extra_protected_packages {
        if !args.extra_protected_packages.contains(pkg) {
            args.extra_protected_packages.push(pkg.clone());
        }
    }
    for pat in &policy.approve_patterns {
        if !args.approve_patterns.contains(pat) {
            args.approve_patterns.push(pat.clone());
        }
    }

    if !args.onnx_guard && policy.onnx.enabled {
        args.onnx_guard = true;
    }
    if args.onnx_endpoint.is_none() && policy.onnx.enabled {
        args.onnx_endpoint = Some(policy.onnx.endpoint.clone());
    }
    if args.onnx_threshold.is_none() && policy.onnx.enabled {
        args.onnx_threshold = Some(policy.onnx.threshold.to_string());
    }
    args.onnx_timeout_ms = policy.onnx.timeout_ms.clamp(50, 5000);
}
