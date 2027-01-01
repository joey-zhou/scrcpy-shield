use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use serde::Deserialize;

use crate::adb::client::{validate_android_package_name, validate_virtual_display_spec, AdbDevice};
use crate::policy::approval::ApprovalGate;
use crate::policy::vault::ProtectedAppVault;
use crate::scrcpy::session::StreamConfig;

/// Per-device policy overrides declared under `[devices."<serial>"]` in `policy.toml`.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct DevicePolicySection {
    pub label: Option<String>,
    pub virtual_display: Option<String>,
    pub start_app: Option<String>,
    pub vd_desktop_mode: Option<bool>,
    pub approval_timeout_secs: Option<u64>,
    pub extra_protected_packages: Vec<String>,
    pub approve_patterns: Vec<String>,
    pub read_only: Option<bool>,
}

#[derive(Clone)]
pub struct DeviceBinding {
    pub serial: String,
    pub label: Option<String>,
    pub read_only: bool,
    pub vault: ProtectedAppVault,
    pub approval_gate: ApprovalGate,
    pub stream_config: StreamConfig,
    pub custom_patterns: usize,
    pub approval_timeout_secs: u64,
    pub has_override: bool,
}

#[derive(Clone)]
struct ResolvedDevicePolicy {
    label: Option<String>,
    read_only: bool,
    vault: ProtectedAppVault,
    approval_gate: ApprovalGate,
    stream_config: StreamConfig,
    custom_patterns: usize,
    approval_timeout_secs: u64,
}

/// Validates an ADB serial identifier and rejects whitespace, control bytes, or flag-like prefixes.
pub fn validate_device_serial(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("device serial must not be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "invalid device serial '{trimmed}': cannot start with '-'"
        ));
    }
    if trimmed.len() > 128 {
        return Err(format!("device serial '{trimmed}' exceeds 128 characters"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '|' | '&' | '`' | '$'))
    {
        return Err(format!(
            "invalid device serial '{trimmed}': contains disallowed characters"
        ));
    }
    Ok(trimmed.to_string())
}

/// Selects an online Android device while enforcing an optional Fail-Closed serial allowlist.
pub fn pick_device_from_list(
    devices: &[AdbDevice],
    requested: Option<&str>,
    allowed: Option<&[String]>,
) -> Result<AdbDevice, String> {
    if let Some(raw_target) = requested {
        let target = validate_device_serial(raw_target)?;
        // Enforce allowlist before checking attachment state so unauthorized serials fail closed immediately.
        if let Some(list) = allowed {
            if !list.iter().any(|s| s == &target) {
                return Err(format!(
                    "device serial '{target}' is not in allowed_serials whitelist (fail-closed)"
                ));
            }
        }
        if devices.is_empty() {
            return Err(
                "no Android devices detected via ADB; connect a phone with USB Debugging enabled"
                    .to_string(),
            );
        }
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

    if devices.is_empty() {
        return Err(
            "no Android devices detected via ADB; connect a phone with USB Debugging enabled"
                .to_string(),
        );
    }

    let mut online = devices.iter().filter(|d| d.state == "device");
    if let Some(list) = allowed {
        return online
            .find(|d| list.iter().any(|s| s == &d.serial))
            .cloned()
            .ok_or_else(|| {
                "no online Android device matches allowed_serials whitelist (fail-closed)"
                    .to_string()
            });
    }

    online.next().cloned().ok_or_else(|| {
        "no online Android device in 'device' state (check USB Debugging prompt on phone)"
            .to_string()
    })
}

/// Manages serial allowlist locking and pre-compiled per-`device_serial` policy bindings.
#[derive(Clone)]
pub struct DevicePolicyRegistry {
    allowed_serials: Option<Vec<String>>,
    default_vault: ProtectedAppVault,
    default_approval_gate: ApprovalGate,
    default_stream_config: StreamConfig,
    default_custom_patterns: usize,
    default_timeout_secs: u64,
    overrides: HashMap<String, ResolvedDevicePolicy>,
}

impl DevicePolicyRegistry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        allowed_serials: &[String],
        device_sections: &BTreeMap<String, DevicePolicySection>,
        base_extra_packages: &[String],
        default_vault: ProtectedAppVault,
        default_approval_gate: ApprovalGate,
        default_stream_config: StreamConfig,
        default_custom_patterns: usize,
        default_timeout_secs: u64,
    ) -> Result<Self, String> {
        let mut normalized_allowlist = Vec::new();
        for raw in allowed_serials {
            let valid = validate_device_serial(raw)?;
            if !normalized_allowlist.contains(&valid) {
                normalized_allowlist.push(valid);
            }
        }
        let allowlist = (!normalized_allowlist.is_empty()).then_some(normalized_allowlist);

        let mut overrides = HashMap::with_capacity(device_sections.len());
        for (raw_serial, section) in device_sections {
            let serial = validate_device_serial(raw_serial)?;
            let mut merged_packages = base_extra_packages.to_vec();
            for pkg in &section.extra_protected_packages {
                if !merged_packages.contains(pkg) {
                    merged_packages.push(pkg.clone());
                }
            }
            let vault = ProtectedAppVault::new(&merged_packages);

            let timeout_secs = match section.approval_timeout_secs {
                Some(secs) if (1..=300).contains(&secs) => secs,
                Some(secs) => {
                    return Err(format!(
                        "devices.{serial}.approval_timeout_secs must be between 1 and 300 (got {secs})"
                    ));
                }
                None => default_timeout_secs,
            };
            let approval_gate = default_approval_gate
                .derive_scoped(Duration::from_secs(timeout_secs), &section.approve_patterns)?;

            let mut stream_config = default_stream_config.clone();
            if let Some(raw_vd) = section.virtual_display.as_deref() {
                stream_config.virtual_display = Some(validate_virtual_display_spec(raw_vd)?);
            }
            if let Some(raw_app) = section.start_app.as_deref() {
                stream_config.start_app = Some(validate_android_package_name(raw_app)?);
            }
            if let Some(dm) = section.vd_desktop_mode {
                stream_config.vd_desktop_mode = dm;
            }

            let custom_patterns = default_custom_patterns
                + section
                    .approve_patterns
                    .iter()
                    .filter(|p| !p.trim().is_empty())
                    .count();

            overrides.insert(
                serial,
                ResolvedDevicePolicy {
                    label: section
                        .label
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    read_only: section.read_only.unwrap_or(false),
                    vault,
                    approval_gate,
                    stream_config,
                    custom_patterns,
                    approval_timeout_secs: timeout_secs,
                },
            );
        }

        Ok(Self {
            allowed_serials: allowlist,
            default_vault,
            default_approval_gate,
            default_stream_config,
            default_custom_patterns,
            default_timeout_secs,
            overrides,
        })
    }

    pub fn unrestricted(
        default_vault: ProtectedAppVault,
        default_approval_gate: ApprovalGate,
        default_stream_config: StreamConfig,
    ) -> Self {
        let default_timeout_secs = default_approval_gate.timeout().as_secs();
        let default_custom_patterns = default_approval_gate.custom_pattern_count();
        Self {
            allowed_serials: None,
            default_vault,
            default_approval_gate,
            default_stream_config,
            default_custom_patterns,
            default_timeout_secs,
            overrides: HashMap::new(),
        }
    }

    pub fn allowed_serials(&self) -> Option<&[String]> {
        self.allowed_serials.as_deref()
    }

    pub fn allowlist_vec(&self) -> Vec<String> {
        self.allowed_serials.clone().unwrap_or_default()
    }

    pub fn override_count(&self) -> usize {
        self.overrides.len()
    }

    /// Empty or unauthorized serials always fail closed when an allowlist is configured.
    pub fn is_allowed(&self, serial: &str) -> bool {
        let trimmed = serial.trim();
        if trimmed.is_empty() {
            return false;
        }
        match &self.allowed_serials {
            Some(list) => list.iter().any(|s| s == trimmed),
            None => true,
        }
    }

    pub fn check_allowed(&self, serial: &str) -> Result<(), String> {
        let valid = validate_device_serial(serial)?;
        if !self.is_allowed(&valid) {
            return Err(format!(
                "device serial '{valid}' is blocked by allowed_serials whitelist (fail-closed)"
            ));
        }
        Ok(())
    }

    pub fn binding_for(&self, serial: &str) -> DeviceBinding {
        let trimmed = serial.trim();
        if let Some(ov) = self.overrides.get(trimmed) {
            DeviceBinding {
                serial: trimmed.to_string(),
                label: ov.label.clone(),
                read_only: ov.read_only,
                vault: ov.vault.clone(),
                approval_gate: ov.approval_gate.clone(),
                stream_config: ov.stream_config.clone(),
                custom_patterns: ov.custom_patterns,
                approval_timeout_secs: ov.approval_timeout_secs,
                has_override: true,
            }
        } else {
            DeviceBinding {
                serial: trimmed.to_string(),
                label: None,
                read_only: false,
                vault: self.default_vault.clone(),
                approval_gate: self.default_approval_gate.clone(),
                stream_config: self.default_stream_config.clone(),
                custom_patterns: self.default_custom_patterns,
                approval_timeout_secs: self.default_timeout_secs,
                has_override: false,
            }
        }
    }
}
