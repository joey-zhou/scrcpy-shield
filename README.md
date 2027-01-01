<div align="center">

# scrcpy-shield

**Background Virtual Display Mode (`scrcpy v5.2`) — Isolate AI agents inside a dedicated hidden Android virtual display inside a `<2MB` (`1.8MB` measured), `#![forbid(unsafe_code)]` Rust security firewall, MCP gateway, and 60fps browser WebCodecs HUD.**

[![Crates.io](https://img.shields.io/crates/v/scrcpy-shield.svg)](https://crates.io/crates/scrcpy-shield)
[![CI](https://github.com/joey-zhou/scrcpy-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/joey-zhou/scrcpy-shield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/joey-zhou/scrcpy-shield?color=0F766E)](https://github.com/joey-zhou/scrcpy-shield/releases)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B%20%7C%20forbid(unsafe__code)-DEA584.svg)](https://www.rust-lang.org/)
[![Binary Size](https://img.shields.io/badge/Binary-1.8MB%20Single%20File-brightgreen.svg)](#quick-start)
[![Security](https://img.shields.io/badge/Default-127.0.0.1%20%2B%20Bearer-DC244C.svg)](#security-firewall)
[![Twin](https://img.shields.io/badge/PC%20Twin-hookwall-2563EB.svg)](https://github.com/joey-zhou/hookwall)
[![Glama MCP Server](https://glama.ai/mcp/servers/joey-zhou/scrcpy-shield/badges/score.svg)](https://glama.ai/mcp/servers/joey-zhou/scrcpy-shield)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-joey-zhou-scrcpy-shield-ad317bf3/badge.svg)](https://www.tensorblock.co/mcp/servers/github-joey-zhou-scrcpy-shield-ad317bf3)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

English | [简体中文](./README_CN.md)

</div>

---

> **Community Tool Notice**: `scrcpy-shield` is an **independent open-source security gateway and browser HUD** built to interoperate with [Genymobile/scrcpy](https://github.com/Genymobile/scrcpy) and Model Context Protocol (MCP) mobile agent workflows (not affiliated with or endorsed by Genymobile).

> **What's New in `v0.4.0` — Live Touch Trace Overlay (`mobile-mcp#600`) & Multi-Device Allowlist Lock**: Real-time WebCodecs HUD renders fading red crosshairs, expanding touch rings (pulsing amber for `duration_ms >= 400` long presses), SVG swipe trajectories with arrowheads, and a live millisecond duration ruler (`>=250ms` minimum display window)—no Android "Show taps" toggle required. New `--allow-serial` / `allowed_serials`, `[devices."<serial>"]` policy overrides (including `read_only = true`), and optional MCP `device_serial` pinning prevent AI agents from touching unauthorized devices fail-closed. See [CHANGELOG.md](./CHANGELOG.md).

## Live Demo: 60fps WebCodecs HUD, Red-Crosshair Approval & Protected App Vault

<p align="center">
  <img src="./docs/assets/demo.gif" alt="scrcpy-shield live demo: WebCodecs 60fps mirror, pruned UI tree boxes, red-crosshair Space/Esc approval gate, and Protected App Vault blackout" width="900" />
</p>

## Why `scrcpy-shield`?

Connecting AI coding and automation agents (**Claude Code, Cursor, OpenCode, Codex**) to a **real Android phone** unlocks powerful E2E testing and daily workflow automation—but raw ADB / generic mobile MCP bridges carry four critical operational risks:

1. **Zero Tap-Level Firewall Against On-Screen Prompt Injection**: Malicious instructions hidden inside an incoming SMS, chat message, or webpage can hijack an AI agent into tapping **Send**, **Delete**, **Pay**, or firing dangerous Android intents (`tel:`, `sms:`, USSD).
2. **Sensitive App Exposure**: Raw screenshot loops stream Banking, Alipay/WeChat Pay, 2FA Authenticators, Password Managers, and System Settings straight into third-party LLM APIs.
3. **Slow Polling & Token Burn**: Repeated `adb shell screencap` loops (~500–800ms per frame) lag behind real-time UI state and burn excessive vision tokens.
4. **Windows & Cross-Platform Friction**: Heavy Node/Python/Electron stacks frequently break on Windows USB ADB setups and offer no live visual HUD showing *where* the agent is about to tap.

`scrcpy-shield` solves all four inside a **single ~`1.8MB` Rust binary (`#![forbid(unsafe_code)]`)** with an **embedded zero-install Vue 3 + WebCodecs 60fps browser HUD**—reusing upstream `scrcpy-server` v5.2 binary streams (with verified `v3.1` fallback) while enforcing a deterministic, fail-closed security firewall between AI agents and your physical phone.

### Comparison vs. Raw ADB / Generic Mobile MCP Bridges

| Dimension | Raw ADB / Generic Mobile MCP | `scrcpy-shield` |
|---|---|---|
| **Live Touch Trace & Duration** | Relies on Android "Show taps" (broken for synthetic input) | **HUD red crosshair, touch ring, SVG swipe arrow & live ms duration ruler (`>=250ms` window)** |
| **Multi-Device Isolation** | Easy to send taps to the wrong plugged-in phone | **Fail-closed `--allow-serial` / `allowed_serials`, `[devices."<serial>"]` overrides & MCP `device_serial` lock** |
| **Background Virtual Display Mode** | Hijacks main screen & exposes notifications | **Isolated `scrcpy v5.2` virtual display (`--virtual-display` + `--start-app` + `vd_destroy_content=true`, optional `--vd-desktop-mode`)** |
| **Network Exposure** | Often binds open ports without auth | **Forced `127.0.0.1` loopback default + mandatory 32-byte Bearer Token** |
| **Sensitive Apps (Bank / 2FA / Pay)** | Full pixels sent to cloud LLMs | **Protected App Vault (44 default rules): fail-closed blackout + hard tap block** |
| **Destructive Actions** | Executes blindly immediately | **Live Red-Crosshair Browser Approval (`Space` Allow / `Esc` Deny / 30s auto-DENY)** |
| **On-Screen Prompt Injection** | Unchecked UI text fed to LLM | **Always-on `<1ms` Unicode/override redaction + optional local ONNX sidecar (`zzq980308/shield-onnx-bi`)** |
| **Video & Control Latency** | Slow `adb screencap` (~500–800ms) | **Native `scrcpy-server` H.264/H.265 passthrough (60fps WebCodecs, zero custom APK)** |
| **Vision Token Efficiency** | Full screenshots every turn | **Pruned numbered Accessibility Tree (`-68%` to `-85%` noise) + on-demand `screenshot_crop`** |
| **Deployment & OS Support** | Node/Python/Electron heavy trees | **Single `~1.8MB` static Rust binary (Windows / macOS / Linux native)** |

---

## Architecture

```mermaid
flowchart LR
    subgraph Client["AI Agents / MCP Clients"]
        CC["Claude Code / Cursor / OpenCode"]
    end

    subgraph Shield["scrcpy-shield (~1.8MB Rust Binary, 127.0.0.1 + Bearer)"]
        MCP["MCP Gateway (stdio & POST /mcp)\n11 Tools: Virtual Display + Multi-Device + Pruned UI-Tree"]
        POL["Fail-Closed Policy Engine\nProtected App Vault + Red-Crosshair Gate + URI Guard"]
        SCAN["On-Screen Injection Guard\nDeterministic (<1ms) + Optional Local ONNX Sidecar"]
        PASS["scrcpy-server v5.2 Passthrough (v3.1 fallback)\nH.264/H.265 NALU + Virtual Display + Binary Control"]
    end

    subgraph Human["Zero-Install Browser HUD (http://127.0.0.1:7788)"]
        HUD["WebCodecs 60fps Live Mirror\nNumbered Boxes + Red Crosshair (Space/Esc)"]
    end

    subgraph Phone["Real Android Device (USB / Wireless ADB)"]
        SRV["scrcpy-server + Accessibility Tree"]
    end

    CC <-->|MCP stdio / Bearer HTTP| MCP
    MCP --> POL
    POL <--> SCAN
    POL <-->|Pending Action & Live Frame| HUD
    POL -->|Approved Control Packets| PASS
    PASS <-->|ADB Tunnel| SRV
```

- Detailed protocol and security invariants: [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- On-screen prompt-injection guard & local ONNX sidecar setup: [docs/ONNX_GUARD.md](./docs/ONNX_GUARD.md)

---

## Quick Start

### 1. 1-Line Install or Build from Source

```bash
# Cargo (Rust 1.82+, includes prebuilt 60fps WebCodecs HUD)
cargo install scrcpy-shield

# macOS / Linux (SHA-256 verified single binary)
curl -fsSL https://raw.githubusercontent.com/joey-zhou/scrcpy-shield/main/install.sh | sh
```

```powershell
# Windows PowerShell (SHA-256 verified single binary)
irm https://raw.githubusercontent.com/joey-zhou/scrcpy-shield/main/install.ps1 | iex

# Or via Windows Scoop
scoop bucket add scrcpy-shield https://github.com/joey-zhou/scrcpy-shield
scoop install scrcpy-shield
```

Or download directly from [GitHub Releases](https://github.com/joey-zhou/scrcpy-shield/releases) / build from source (public `crates.io` + `npm` only):

```bash
git clone https://github.com/joey-zhou/scrcpy-shield.git
cd scrcpy-shield
cd web && npm ci && npm run build && cd ..
cargo build --release
```

### 2. Try the 30-Second Offline Prompt-Injection Demo (No Phone Needed)

```bash
# Built-in poisoned SMS hierarchy sample (<1ms redaction + red-crosshair tagging)
scrcpy-shield demo-scan

# Generate persistent policy file (~/.scrcpy-shield/policy.toml)
scrcpy-shield init-policy
```

### 3. Pair (Optional Wireless Debugging), Verify Device & Fetch Pinned `scrcpy-server v5.2`

```bash
# Android 11+ wireless debugging pairing (strictly validates host:port & 6-digit code)
scrcpy-shield pair 192.168.1.50:37099 123456

# Check ADB, policy.toml, and download SHA-256 verified scrcpy-server-v5.2 (v3.1 fallback supported)
scrcpy-shield doctor --download
```

### 4. Launch Background Virtual Display Mode (Recommended) or Main Mirror + HUD

```bash
# Background Virtual Display Mode: isolate the AI agent from your main screen & notifications
scrcpy-shield serve --virtual-display 1080x1920/240 --start-app com.example.app

# Enterprise multi-device lock: allow only the dedicated lab phone (fail-closed for other serials)
scrcpy-shield serve --allow-serial LAB-PIXEL-01

# Optional Android 17 desktop mode on virtual display (scrcpy v5.2)
scrcpy-shield serve --virtual-display 1920x1080/240 --start-app com.example.app --vd-desktop-mode

# Standard main display mirror
scrcpy-shield serve
```

Open the printed `HUD URL` (`http://127.0.0.1:7788/#token=...`) in Chrome or Edge. The token is stripped from the address bar immediately after authentication. Virtual display sessions display a **Virtual Display Isolated** badge, and the **Live Audit Timeline** includes one-click **Export JSON** download. Use the **Security & Device** card to live-switch between multiple USB/Wi-Fi ADB devices or connect a new wireless ADB endpoint (`host:port`).

### 5. Connect Claude Code / Cursor / OpenCode via MCP

**Option A · `stdio` MCP (launches companion 60fps browser HUD automatically)**

Once you save your preferred rules in `~/.scrcpy-shield/policy.toml` (`scrcpy-shield init-policy`), your MCP client config stays minimal:

```json
{
  "mcpServers": {
    "android-shield": {
      "command": "scrcpy-shield",
      "args": ["mcp"]
    }
  }
}
```

(CLI flags such as `--approve-pattern`, `--protect`, `--onnx-guard`, or `--config <path>` always override `policy.toml`.)

**Option B · Loopback HTTP MCP (`POST http://127.0.0.1:7788/mcp`)**

Point any HTTP MCP client at `http://127.0.0.1:7788/mcp` with header `Authorization: Bearer <token>`.

---

## MCP Tool Reference (11 Tools)

| Tool | Purpose | Security Enforcement |
|---|---|---|
| `list_devices` | List ADB Android devices & active session | Loopback + Bearer auth |
| `select_device` | Switch active `scrcpy` session to another USB/Wi-Fi ADB serial (or connect `host:port` first) | Strict `host:port` validation + clean session handoff + live HUD re-sync |
| `launch_isolated_app` | Launch an app inside a background virtual display (`new_display`, `vd_destroy_content=true`, optional `--vd-desktop-mode`) | Strict package/spec validation + Vault pre-check + isolated `display_id` scoping |
| `get_ui_tree` | Pruned numbered accessibility tree `[1] Label (x,y,w,h)` + HUD green box overlay | Fail-closed Vault block + `<1ms`/ONNX redaction + display-isolation guard (never leaks Display 0) |
| `screenshot_crop` | On-demand cropped PNG by `node_id` or `(x,y,w,h)` | Display-scoped `screencap -d` in virtual display mode + blank placeholder when Vault active |
| `tap_node` | Tap (or long-press with `duration_ms >= 400`) numbered UI node by `node_id` | Live Vault + Red-Crosshair Approval Gate + TOCTOU re-check + live HUD touch/ms overlay |
| `tap_xy` | Tap (or long-press with `duration_ms >= 400`) raw video coordinates `(x, y)` | Always requires Red-Crosshair Approval (`Space` Allow / `Esc` Deny / 30s DENY) + live HUD touch/ms overlay |
| `swipe` | Smooth interpolated touch swipe (`x1, y1, x2, y2, duration_ms`) | Live Vault check + SVG swipe trajectory & ms ruler on HUD |
| `type_text` | Inject UTF-8 text (`<=300` bytes) over `scrcpy` binary control channel | Live Vault check |
| `press_key` | Press Android key by name (`home`, `back`, `enter`, `recents`, ...) or keycode | Live Vault check |
| `open_url` | Open URL via Android `VIEW` intent | Strict `http://` & `https://` allowlist (blocks `tel:`, `sms:`, `file:`, `content:`, `intent:`, USSD, shell metachars) |

---

## Security Firewall

- **Forced Loopback + 32-Byte Bearer Token**: Refuses `0.0.0.0` or LAN addresses without explicit `--allow-lan`; constant-time token verification protects all `/api/*`, `/mcp`, and `/ws/*` endpoints.
- **Fail-Closed Protected App Vault (44 Built-In Rules)**: Continuously monitors live active display focus (`dumpsys window displays`, ignoring stale `LAST ANR` snapshots). Banking, Alipay, WeChat Pay activities, 2FA authenticators, password managers, System Settings, permission dialogs, and unknown foreground states instantaneously blank the stream and hard-block all control calls. Add custom prefixes via `--protect <pkg>`.
- **Red-Crosshair Human-in-the-Loop Gate**: Sensitive labels/IDs (or custom `--approve-pattern <REGEX>`) suspend MCP calls and flash a red crosshair + countdown bar on the 60fps HUD. `Space` allows once; `Esc`, channel drop, or timeout always resolves as `DENY`.
- **On-Screen Prompt-Injection Guard**: Strips invisible Unicode Tag/BiDi smuggling and override phrases in `<1ms`, with an offline `scrcpy-shield demo-scan` playground ([examples/demo-screen-injection](./examples/demo-screen-injection/)) and a ready-to-run loopback-only ONNX sidecar ([examples/shield_sidecar.py](./examples/shield_sidecar.py) serving [`zzq980308/shield-onnx-bi`](https://huggingface.co/zzq980308/shield-onnx-bi)).
- **Persistent Policy Config (`~/.scrcpy-shield/policy.toml`)**: Run `scrcpy-shield init-policy` once to persist `allowed_serials`, per-device `[devices."<serial>"]` overrides (`read_only`, `virtual_display`, `extra_protected_packages`, `approve_patterns`, `approval_timeout_secs`), global rules, and local ONNX sidecar settings across `serve`, `mcp`, and `doctor`.

---

## Ecosystem: Rust AI Agent Security Twins

| Project | Scope | Shared Philosophy |
|---|---|---|
| **[`hookwall`](https://github.com/joey-zhou/hookwall)** | **Desktop AI Coding Agents** (Shell, Files, Unicode `U+E0000`, Slopsquatting, ChainDrop) | Single `<5MB` `#![forbid(unsafe_code)]` Rust binary + shared `127.0.0.1:18090` ONNX sidecar contract |
| **[`scrcpy-shield`](https://github.com/joey-zhou/scrcpy-shield)** | **Mobile Android AI Agents** (`scrcpy` 60fps HUD, MCP UI Tree, Vault Blackout, Red-Crosshair Gate) | Single `<2MB` `#![forbid(unsafe_code)]` Rust binary + fail-closed local-first guardrails |

---

## MCP Registries & Inspector

- **Official MCP Registry**: `io.github.joey-zhou/scrcpy-shield` (OCI container `ghcr.io/joey-zhou/scrcpy-shield:0.4.0`)
- **Glama MCP Servers Directory**: Browse [`joey-zhou/scrcpy-shield`](https://glama.ai/mcp/servers/joey-zhou/scrcpy-shield) on [Glama MCP Servers](https://glama.ai/mcp/servers) to inspect its 11 MCP tools, check its quality score, or test tool schemas online with [MCP Inspector](https://glama.ai/mcp/inspector).

---

## Acknowledgments & License

- Built to interoperate cleanly with [Genymobile/scrcpy](https://github.com/Genymobile/scrcpy) and standard MCP clients.
- Released under the [Apache License 2.0](./LICENSE).
