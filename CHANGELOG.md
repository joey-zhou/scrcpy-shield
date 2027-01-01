# Changelog

All notable changes to `scrcpy-shield` are documented in this file.

## [0.4.0] - 2027-01-01

### Added
- **Real-time WebCodecs HUD touch & duration overlay** (addressing `mobile-next/mobile-mcp#600`):
  - Dispatched `tap`, `long_press` (via optional `duration_ms >= 400` on `tap_node` / `tap_xy` / `/api/actions/tap`), and `swipe` actions emit resolved device coordinates `(x, y)` and actual press/lift timestamps over `/ws/events`, enforcing a minimum `250ms` HUD display window for short taps.
  - Vue 3 WebCodecs HUD renders smoothly fading red crosshairs, expanding touch rings (double pulsing amber ring for long presses), distortion-free SVG swipe trajectories with arrowheads, and a live millisecond duration ruler without relying on Android's "Show taps" developer toggle.
  - Added a `Touch Trace: ON/OFF` toggle and automatic overlay clearing when the Protected App Vault engages or the active device switches.
- **Multi-device serial allowlist lock & per-device policy isolation**:
  - Added repeatable `--allow-serial <SERIAL>` CLI flag (`serve`, `mcp`, `doctor`) and `allowed_serials` in `policy.toml` to enforce Fail-Closed allowlisting across auto-selection, explicit `--serial`, `select_device`, wireless ADB connects, and every device action (`DEVICE_SERIAL_NOT_ALLOWED`).
  - Added `[devices."<serial>"]` policy overrides (`label`, `virtual_display`, `start_app`, `vd_desktop_mode`, `approval_timeout_secs`, `extra_protected_packages`, `approve_patterns`, `read_only`) with pre-compiled validation at startup and unified approval channel sharing across device switches.
  - Added optional `device_serial` pinning to MCP device tools (`get_ui_tree`, `screenshot_crop`, `tap_node`, `tap_xy`, `swipe`, `type_text`, `press_key`, `open_url`, `launch_isolated_app`) to fail closed on unauthorized or mismatched active sessions (`DEVICE_SERIAL_MISMATCH`).
  - Enriched `list_devices`, `/api/devices`, `/api/status`, and the HUD **Security & Device** card with allowlist state, read-only markers, and `[BLOCKED]` guards on unauthorized serials.

### Changed
- Aligned `Cargo.toml`, `server.json` (`ghcr.io/joey-zhou/scrcpy-shield:0.4.0`), `web/package.json`, `web/package-lock.json`, and documentation to `v0.4.0`.
- Kept HuggingFace model references strictly under `zzq980308/shield-onnx-bi`.

## [0.3.0] - 2026-12-24

### Added
- Background Virtual Display Mode (`scrcpy v5.2` `new_display` + `vd_destroy_content=true`, optional `--vd-desktop-mode`) with verified `scrcpy-server-v5.2` and legacy `v3.1` fallback.
- 11th MCP tool `launch_isolated_app`, `scrcpy-shield pair <host:port> <code>` CLI command, HUD **Virtual Display Isolated** badge, and one-click Audit JSON export (`/api/audit/export`).

## [0.2.0] - 2026-12-21

### Added
- Persistent `~/.scrcpy-shield/policy.toml` (`init-policy`), live multi-device switching & wireless ADB connect, `demo-scan` offline injection playground, loopback ONNX sidecar (`zzq980308/shield-onnx-bi`), and Official MCP Registry metadata (`server.json`).

## [0.1.1] - 2026-12-20

### Added
- One-line installers (`install.sh`, `install.ps1`), `SECURITY.md`, Scoop manifest, and initial MCP registry metadata.
