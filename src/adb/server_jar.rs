use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio::time::timeout;

/// Pinned upstream Genymobile/scrcpy server release (Apache-2.0) for wire-protocol stability.
pub const SCRCPY_SERVER_VERSION: &str = "3.1";
pub const SCRCPY_SERVER_FILENAME: &str = "scrcpy-server-v3.1";
pub const SCRCPY_SERVER_SHA256: &str =
    "958f0944a62f23b1f33a16e9eb14844c1a04b882ca175a738c16d23cb22b86c0";
pub const SCRCPY_SERVER_URL: &str =
    "https://github.com/Genymobile/scrcpy/releases/download/v3.1/scrcpy-server-v3.1";
pub const SCRCPY_REMOTE_JAR_PATH: &str = "/data/local/tmp/scrcpy-server.jar";

#[derive(Debug, Clone)]
pub struct ResolvedServerJar {
    pub path: PathBuf,
    pub sha256: String,
    pub verified_pinned: bool,
}

pub fn default_cache_path() -> Result<PathBuf, String> {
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

    Ok(base.join("scrcpy-shield").join(SCRCPY_SERVER_FILENAME))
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
        return Ok(ResolvedServerJar {
            path,
            verified_pinned: sha256 == SCRCPY_SERVER_SHA256,
            sha256,
        });
    }

    let cache_path = default_cache_path()?;
    if cache_path.is_file() {
        let sha256 = sha256_file_hex(&cache_path)?;
        if sha256 == SCRCPY_SERVER_SHA256 {
            return Ok(ResolvedServerJar {
                path: cache_path,
                sha256,
                verified_pinned: true,
            });
        }
        // Corrupt or mismatched cached file: remove before re-downloading.
        let _ = fs::remove_file(&cache_path);
    }

    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in [SCRCPY_SERVER_FILENAME, "scrcpy-server"] {
                let sibling = dir.join(name);
                if sibling.is_file() {
                    let sha256 = sha256_file_hex(&sibling)?;
                    if sha256 == SCRCPY_SERVER_SHA256 {
                        return Ok(ResolvedServerJar {
                            path: sibling,
                            sha256,
                            verified_pinned: true,
                        });
                    }
                }
            }
        }
    }

    if !allow_download {
        return Err(format!(
            "scrcpy-server v{SCRCPY_SERVER_VERSION} not found in cache ({}). \
             Run `scrcpy-shield doctor --download` or download from {SCRCPY_SERVER_URL} \
             (expected SHA-256: {SCRCPY_SERVER_SHA256}) and pass --scrcpy-server <PATH>.",
            cache_path.display()
        ));
    }

    download_pinned_server_jar(&cache_path).await
}

pub async fn download_pinned_server_jar(dest: &Path) -> Result<ResolvedServerJar, String> {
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
        SCRCPY_SERVER_URL,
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
        .map_err(|_| "timed out downloading upstream scrcpy-server-v3.1".to_string())?
        .map_err(|e| format!("curl execution error: {e}"))?;

    if !output.status.success() {
        let _ = fs::remove_file(&tmp);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "failed to download {SCRCPY_SERVER_URL}: {}",
            stderr.trim()
        ));
    }

    let sha256 = sha256_file_hex(&tmp)?;
    if sha256 != SCRCPY_SERVER_SHA256 {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "SHA-256 mismatch for downloaded scrcpy-server-v{SCRCPY_SERVER_VERSION}: expected {SCRCPY_SERVER_SHA256}, got {sha256}"
        ));
    }

    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    fs::rename(&tmp, dest)
        .map_err(|e| format!("failed to move verified scrcpy-server into cache: {e}"))?;

    Ok(ResolvedServerJar {
        path: dest.to_path_buf(),
        sha256,
        verified_pinned: true,
    })
}
