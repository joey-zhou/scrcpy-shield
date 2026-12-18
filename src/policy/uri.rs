/// Validates an external URL before passing it to Android `am start`.
/// Strictly permits `http://` and `https://` and blocks dangerous schemes, USSD, and shell injection chars.
pub fn validate_open_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".to_string());
    }

    if trimmed.len() > 2048 {
        return Err("URL exceeds maximum allowed length (2048 bytes)".to_string());
    }

    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_shell_metachar(c))
    {
        return Err("URL contains forbidden whitespace, control, or shell characters".to_string());
    }

    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err("URL must use an explicit http:// or https:// scheme".to_string());
    };

    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return Err(format!(
            "scheme '{scheme_lower}:' is blocked; only http:// and https:// are allowed"
        ));
    }

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("URL must include a non-empty host".to_string());
    }
    if authority.contains('@') || authority.contains('*') {
        return Err("URL authority contains forbidden characters".to_string());
    }

    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };

    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err("URL host is invalid".to_string());
    }

    Ok(trimmed.to_string())
}

fn is_shell_metachar(c: char) -> bool {
    matches!(
        c,
        ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '"' | '\'' | '\\' | '\0'
    )
}
