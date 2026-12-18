use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Cryptographically random 32-byte (64 hex char) Bearer Token used for HTTP and WebSocket auth.
#[derive(Clone)]
pub struct BearerToken {
    value: String,
}

impl BearerToken {
    pub fn generate() -> Result<Self, String> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| format!("failed to generate random token: {e}"))?;
        let mut hex = String::with_capacity(64);
        for b in bytes {
            hex.push_str(&format!("{b:02x}"));
        }
        Ok(Self { value: hex })
    }

    pub fn from_user(raw: String) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.len() < 32 {
            return Err(
                "custom --token must be at least 32 characters (256-bit equivalent)".to_string(),
            );
        }
        if trimmed.chars().any(char::is_whitespace) {
            return Err("custom --token must not contain whitespace".to_string());
        }
        Ok(Self {
            value: trimmed.to_string(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Constant-time comparison avoids timing leaks on bearer credential checks.
    pub fn verify(&self, candidate: &str) -> bool {
        let a = self.value.as_bytes();
        let b = candidate.as_bytes();
        let mut diff = a.len() ^ b.len();
        let len = a.len().min(b.len());
        for i in 0..len {
            diff |= usize::from(a[i] ^ b[i]);
        }
        diff == 0
    }

    pub fn verify_authorization_header(&self, header_value: Option<&str>) -> bool {
        let Some(raw) = header_value else {
            return false;
        };
        let Some(token) = raw.strip_prefix("Bearer ") else {
            return false;
        };
        self.verify(token.trim())
    }
}

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}

/// Validates the bind address, enforcing strict loopback unless `--allow-lan` is explicitly set.
pub fn validate_bind_addr(raw: &str, allow_lan: bool) -> Result<SocketAddr, String> {
    let normalized = if let Some(port_part) = raw.strip_prefix("localhost:") {
        format!("127.0.0.1:{port_part}")
    } else {
        raw.to_string()
    };

    let addr: SocketAddr = normalized
        .parse()
        .map_err(|_| format!("invalid bind address '{raw}'; expected HOST:PORT"))?;

    if !addr.ip().is_loopback() && !allow_lan {
        return Err(format!(
            "refusing non-loopback bind '{addr}' without explicit --allow-lan flag"
        ));
    }

    if addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && !allow_lan {
        return Err("refusing 0.0.0.0 bind without explicit --allow-lan flag".to_string());
    }

    Ok(addr)
}
