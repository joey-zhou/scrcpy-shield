# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Security Invariants

`scrcpy-shield` is designed as a fail-closed local security gateway with the following baseline invariants:

1. **Memory Safety**: Entire Rust workspace enforces `#![forbid(unsafe_code)]`.
2. **Loopback Default + Constant-Time Bearer Auth**: Binds strictly to `127.0.0.1` unless `--allow-lan` is explicitly supplied, and verifies a cryptographically generated 32-byte Bearer Token on every HTTP API, `/mcp`, and WebSocket endpoint.
3. **Fail-Closed Protected App Vault**: Masks video streams, returns black placeholder PNGs to MCP, and hard-blocks all control packets when a protected app is active or when the foreground Android package cannot be determined.
4. **Human-in-the-Loop Approval Gate**: Sensitive UI targets and raw coordinate taps suspend until approved (`Space`); `Esc`, disconnects, and timeouts default strictly to `DENY`, with a post-approval TOCTOU vault re-check.
5. **URI Allowlist & Loopback-Only ONNX Sidecar**: `open_url` allows only `http://` and `https://`; optional local ONNX scanning refuses non-loopback endpoints.
6. **Pinned Upstream Binary Integrity**: Auto-fetched upstream `scrcpy-server` binaries are verified against a pinned SHA-256 digest before execution.

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/joey-zhou/scrcpy-shield/security/advisories/new) rather than opening a public issue. Include reproduction steps, affected version, and impact details; we aim to acknowledge reports within 48 hours.
