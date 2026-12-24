# Architecture & Security Specification

## 1. Design Principles

`scrcpy-shield` is an independent, single-binary Rust security gateway and live browser HUD sitting between AI MCP clients and real Android devices connected via ADB / `scrcpy`.

Core architectural invariants:

1. **Zero Custom Android Encoder (Protocol Passthrough)**: Reuses the battle-tested upstream `scrcpy-server` binary deployed over ADB. `scrcpy-shield` forwards raw H.264/H.265 NAL units directly to the browser's native `WebCodecs` `VideoDecoder` and translates approved MCP actions into `scrcpy` binary control packets.
2. **Fail-Closed Security by Default**:
   - Binds strictly to `127.0.0.1` by default (refusing `0.0.0.0` without explicit opt-in) and requires a locally generated Bearer Token on all HTTP/WebSocket control endpoints.
   - If the active foreground Android package cannot be determined, high-risk input actions are rejected and screen frames are masked rather than leaked.
3. **Standalone Single-Repository Build**: All Rust and web HUD dependencies come exclusively from public registries (`crates.io` and `npm`), compiling cleanly with zero private libraries and `#![forbid(unsafe_code)]`.
4. **Windows-First Real-Device Reliability**: Native Rust ADB socket handling avoids fragile shell wrappers, path-translation bugs, and heavy Python/Node/Electron trees on Windows hosts.

---

## 2. Data & Control Flow

### 2.1 Video & Input Plane (`scrcpy-server` Passthrough)

1. `scrcpy-shield` locates the connected device via ADB, pushes the pinned `scrcpy-server` JAR to `/data/local/tmp/`, and opens an ADB localabstract tunnel.
2. Video stream bytes (SPS/PPS/IDR/P-frame NALUs) flow over binary WebSocket frames straight into the embedded Vue 3 browser HUD (`http://127.0.0.1:7788`), where `WebCodecs` decodes at 60fps in hardware with ~30ms end-to-end glass latency.
3. Touch, swipe, keycode, and clipboard actions emitted by the MCP layer are never forwarded raw; every action passes through the Policy Engine first and is serialized into `scrcpy` binary control messages only after policy clearance.

### 2.2 Token-Efficient Accessibility Tree Plane

Instead of sending full-resolution bitmaps on every agent turn:
- `scrcpy-shield` queries Android UI hierarchy metadata, prunes non-interactive layout wrappers, deduplicates invisible nodes, and assigns compact sequential integer IDs (`[1] Search`, `[2] Reply`, `[3] Send`) with normalized bounding boxes.
- Agents reference targets by semantic ID (`tap_node(id=2)`) or request cropped region snapshots on demand, reducing vision token consumption by ~85%.

---

## 3. Fail-Closed Security Firewall

### 3.1 Protected App Vault

Every frame and action checks the current foreground Android package against the configurable Protected App Vault (defaulting to Banking, Payment, 2FA Authenticator, Password Manager, and System Settings prefixes):
- **Frame Masking**: When a protected package is active, frames returned to MCP tools are replaced with a black placeholder card (`PROTECTED_APP_ACTIVE`) so credentials, balances, and OTP codes never leave the device.
- **Hard Tap Block**: Touch, text input, and intent launches targeting protected packages are immediately rejected with a structured audit event.

### 3.2 Interactive Red-Crosshair Approval Gate

Actions matching sensitive rules (button labels/resource IDs such as `Pay`, `Transfer`, `Send`, `Delete`, `Uninstall`, `Grant`, or coordinate taps outside known safe UI nodes) transition into `PENDING_APPROVAL`:
1. The MCP tool call suspends cleanly awaiting human confirmation (with a configurable timeout that defaults to `DENY`).
2. The browser HUD flashes a high-contrast red crosshair and bounding box over the exact target widget on the live 60fps mirror.
3. The human presses `Space` (Allow once) or `Esc` (Deny), immediately unblocking or aborting the action with an immutable audit entry.

### 3.3 Intent & On-Screen Prompt-Injection Guard

- **URI Scheme Allowlist**: `open_url` strictly allows `http://` and `https://`, rejecting `tel:`, `sms:`, `file:`, `content:`, `intent:`, and USSD codes.
- **Optional Local ONNX Scanner**: When enabled, extracted UI-tree text and notification strings pass through a local CPU ONNX binary classifier (such as Apache-2.0 `joey-zhou/shield-onnx-bi`, `<15ms`) before being returned to the LLM, flagging suspicious override instructions hidden inside incoming messages or webpages.

---

## 4. Module Layout

```text
src/
  ├── main.rs          # CLI entrypoint (serve / mcp / doctor), config bootstrap
  ├── cli.rs           # Zero-dep argument parsing and help output
  ├── adb/             # Native ADB client, wireless pairing, SHA-256 scrcpy-server v5.2/v3.1 jar manager, scoped UI-tree pruner, PNG cropper
  ├── scrcpy/          # scrcpy-server v5.2 (v3.1 fallback) NALU demuxer, virtual display isolation, vault blanking, binary control encoder
  ├── mcp/             # stdio & loopback HTTP (/mcp) JSON-RPC 2.0 MCP server (11 tools)
  ├── policy/          # Loopback + Bearer auth, Protected App Vault, URI guard, HITL red-crosshair gate, audit log
  ├── scanner/         # Always-on <1ms on-screen injection guard + loopback ONNX sidecar (joey-zhou/shield-onnx-bi)
  └── server/          # Shared action engine, axum HTTP/WS gateway, rust-embed HUD asset server

web/                   # Embedded zero-install Vue 3 + TypeScript + WebCodecs 60fps HUD
```
