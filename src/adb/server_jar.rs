use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio::time::timeout;

/// Pinned upstream Genymobile/scrcpy v5.2 server release (Apache-2.0).
pub const SCRCPY_SERVER_VERSION: &str = "5.2";
pub const SCRCPY_SERVER_FILENAME: &str = "scrcpy-server-v5.2";
pub const SCRCPY_SERVER_SHA256: &str =
    "24c077cb675b72adfa759e9d46a561585201a999fba172e196de85c71aae7e56";
pub const SCRCPY_SERVER_URL: &str =
    "https://github.com/Genymobile/scrcpy/releases/download/v5.2/scrcpy-server-v5.2";

/// Legacy v3.1 fallback kept for offline/pinned environments running an older server JAR.
pub const SCRCPY_SERVER_V3_1_VERSION: &str = "3.1";
pub const SCRCPY_SERVER_V3_1_FILENAME: &str = "scrcpy-server-v3.1";
pub const SCRCPY_SERVER_V3_1_SHA256: &str =
    "958f0944a62f23b1f33a16e9eb14844c1a04b882ca175a738c16d23cb22b86c0";
pub const SCRCPY_SERVER_V3_1_URL: &str =
    "https://github.com/Genymobile/scrcpy/releases/download/v3.1/scrcpy-server-v3.1";

pub const SCRCPY_REMOTE_JAR_PATH: &str = "/data/local/tmp/scrcpy-server.jar";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ScrcpyProtocolVersion {
    #[serde(rename = "5.2")]
    V5_2,
    #[serde(rename = "3.1")]
    V3_1,
}

impl ScrcpyProtocolVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V5_2 => SCRCPY_SERVER_VERSION,
            Self::V3_1 => SCRCPY_SERVER_V3_1_VERSION,
        }
    }

    pub fn filename(self) -> &'static str {
        match self {
            Self::V5_2 => SCRCPY_SERVER_FILENAME,
            Self::V3_1 => SCRCPY_SERVER_V3_1_FILENAME,
        }
    }

    pub fn sha256(self) -> &'static str {
        match self {
            Self::V5_2 => SCRCPY_SERVER_SHA256,
            Self::V3_1 => SCRCPY_SERVER_V3_1_SHA256,
        }
    }

    pub fn url(self) -> &'static str {
        match self {
            Self::V5_2 => SCRCPY_SERVER_URL,
            Self::V3_1 => SCRCPY_SERVER_V3_1_URL,
        }
    }

    /// v5.2 replaced `send_codec_meta` with `send_stream_meta` and introduced session meta packets.
    pub fn uses_stream_meta(self) -> bool {
        matches!(self, Self::V5_2)
    }

    pub fn supports_vd_desktop_mode(self) -> bool {
        matches!(self, Self::V5_2)
    }

    pub fn supports_vd_name(self) -> bool {
        matches!(self, Self::V5_2)
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedServerJar {
    pub path: PathBuf,
    pub version: ScrcpyProtocolVersion,
    pub sha256: String,
    pub verified_pinned: bool,
}

/// Identifies the scrcpy wire-protocol version by pinned SHA-256 first, then filename hint.
pub fn detect_server_version(sha256: &str, path: &Path) -> (ScrcpyProtocolVersion, bool) {
    if sha256 == SCRCPY_SERVER_SHA256 {
        return (ScrcpyProtocolVersion::V5_2, true);
    }
    if sha256 == SCRCPY_SERVER_V3_1_SHA256 {
        return (ScrcpyProtocolVersion::V3_1, true);
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if name.contains("3.1") || name.contains("v3") {
        (ScrcpyProtocolVersion::V3_1, false)
    } else {
        (ScrcpyProtocolVersion::V5_2, false)
    }
}

pub fn cache_path_for(version: ScrcpyProtocolVersion) -> Result<PathBuf, String> {
    #[cfg(windows)]
    let base = env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|_| env::var("USERPROFILE").map(|p| PathBuf::from(p).join(".cache")))
        .map_err(|_| "cannot determine Windows cache directory (LOCALAPPDATA unset)".to_string())?;

    #[cfg(not(windows))]
    let base = env::var("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|_| env::var("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .map_err(|_| "cannot determine cache directory (HOME unset)".to_string())?;

    Ok(base.join("scrcpy-shield").join(version.filename()))
}

pub fn default_cache_path() -> Result<PathBuf, String> {
    cache_path_for(ScrcpyProtocolVersion::V5_2)
}

pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

fn find_verified_local_jar(
    version: ScrcpyProtocolVersion,
) -> Result<Option<ResolvedServerJar>, String> {
    let cache_path = cache_path_for(version)?;
    if cache_path.is_file() {
        let sha256 = sha256_file_hex(&cache_path)?;
        if sha256 == version.sha256() {
            return Ok(Some(ResolvedServerJar {
                path: cache_path,
                version,
                sha256,
                verified_pinned: true,
            }));
        }
        // Corrupt or mismatched cached file: remove before re-downloading.
        let _ = fs::remove_file(&cache_path);
    }

    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidates: &[&str] = match version {
                ScrcpyProtocolVersion::V5_2 => &[SCRCPY_SERVER_FILENAME, "scrcpy-server"],
                ScrcpyProtocolVersion::V3_1 => &[SCRCPY_SERVER_V3_1_FILENAME, "scrcpy-server"],
            };
            for name in candidates {
                let sibling = dir.join(name);
                if sibling.is_file() {
                    let sha256 = sha256_file_hex(&sibling)?;
                    if sha256 == version.sha256() {
                        return Ok(Some(ResolvedServerJar {
                            path: sibling,
                            version,
                            sha256,
                            verified_pinned: true,
                        }));
                    }
                }
            }
        }
    }

    Ok(None)
}

pub async fn resolve_server_jar(
    explicit_path: Option<&str>,
    allow_download: bool,
) -> Result<ResolvedServerJar, String> {
    if let Some(raw) = explicit_path
        .map(str::to_string)
        .or_else(|| env::var("SCRCPY_SERVER_PATH").ok())
    {
        let path = PathBuf::from(raw.trim());
        if !path.is_file() {
            return Err(format!(
                "specified scrcpy-server path does not exist: {}",
                path.display()
            ));
        }
        let sha256 = sha256_file_hex(&path)?;
        let (version, verified_pinned) = detect_server_version(&sha256, &path);
        return Ok(ResolvedServerJar {
            path,
            version,
            sha256,
            verified_pinned,
        });
    }

    if let Some(jar) = find_verified_local_jar(ScrcpyProtocolVersion::V5_2)? {
        return Ok(jar);
    }

    if !allow_download {
        if let Some(legacy) = find_verified_local_jar(ScrcpyProtocolVersion::V3_1)? {
            return Ok(legacy);
        }
        let cache_path = default_cache_path()?;
        return Err(format!(
            "scrcpy-server v{SCRCPY_SERVER_VERSION} not found in cache ({}). \
             Run `scrcpy-shield doctor --download` or download from {SCRCPY_SERVER_URL} \
             (expected SHA-256: {SCRCPY_SERVER_SHA256}) and pass --scrcpy-server <PATH>. \
             Verified legacy v{SCRCPY_SERVER_V3_1_VERSION} JARs are also accepted as fallback.",
            cache_path.display()
        ));
    }

    let cache_path = default_cache_path()?;
    match download_pinned_server_jar_version(&cache_path, ScrcpyProtocolVersion::V5_2).await {
        Ok(jar) => Ok(jar),
        Err(v5_err) => {
            if let Some(legacy) = find_verified_local_jar(ScrcpyProtocolVersion::V3_1)? {
                return Ok(legacy);
            }
            Err(v5_err)
        }
    }
}

pub async fn download_pinned_server_jar(dest: &Path) -> Result<ResolvedServerJar, String> {
    download_pinned_server_jar_version(dest, ScrcpyProtocolVersion::V5_2).await
}

pub async fn download_pinned_server_jar_version(
    dest: &Path,
    version: ScrcpyProtocolVersion,
) -> Result<ResolvedServerJar, String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create cache dir '{}': {e}", parent.display()))?;
    }

    let tmp = dest.with_extension("tmp");
    let _ = fs::remove_file(&tmp);

    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let tmp_str = tmp
        .to_str()
        .ok_or_else(|| "cache temp path is not valid UTF-8".to_string())?;
    let url = version.url();
    let expected_sha = version.sha256();
    let ver_str = version.as_str();

    let mut cmd = Command::new(curl_bin);
    cmd.args([
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--connect-timeout",
        "12",
        "--max-time",
        "90",
        "--output",
        tmp_str,
        url,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to run `{curl_bin}` to fetch scrcpy-server: {e}"))?;

    let output = timeout(Duration::from_secs(95), child.wait_with_output())
        .await
        .map_err(|_| format!("timed out downloading upstream scrcpy-server-v{ver_str}"))?
        .map_err(|e| format!("curl execution error: {e}"))?;

    if !output.status.success() {
        let _ = fs::remove_file(&tmp);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("failed to download {url}: {}", stderr.trim()));
    }

    let sha256 = sha256_file_hex(&tmp)?;
    if sha256 != expected_sha {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "SHA-256 mismatch for downloaded scrcpy-server-v{ver_str}: expected {expected_sha}, got {sha256}"
        ));
    }

    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    fs::rename(&tmp, dest)
        .map_err(|e| format!("failed to move verified scrcpy-server into cache: {e}"))?;

    Ok(ResolvedServerJar {
        path: dest.to_path_buf(),
        version,
        sha256,
        verified_pinned: true,
    })
}
