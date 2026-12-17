# scrcpy-shield

<p align="center">
  <strong>Security Firewall, MCP Gateway &amp; Zero-Install 60fps Browser WebCodecs HUD for AI Agents Controlling Real Android Devices over <code>scrcpy</code>.</strong>
</p>

<p align="center">
  <a href="README.md">English</a> | <a href="README_CN.md">简体中文</a>
</p>

<p align="center">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-1.82%2B-orange?logo=rust" />
  <img alt="Binary Size" src="https://img.shields.io/badge/Binary-%3C8MB-0F766E" />
  <img alt="Protocol" src="https://img.shields.io/badge/Transport-scrcpy%2060fps-2563EB" />
  <img alt="Security" src="https://img.shields.io/badge/Default-127.0.0.1%20%2B%20Bearer-DC244C" />
  <img alt="License Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-blue" />
</p>

---

> **Community Tool Notice**: `scrcpy-shield` is an **independent open-source security gateway and browser HUD** built to interoperate with [Genymobile/scrcpy](https://github.com/Genymobile/scrcpy) and Model Context Protocol (MCP) mobile agent workflows (not affiliated with or endorsed by Genymobile).  
> **Project Status**: Early scaffold & protocol specification stage. Core Rust passthrough, WebCodecs HUD, and policy firewall are under active development. Star or watch this repo to follow upcoming releases.

## Why `scrcpy-shield`?

Connecting AI coding and automation agents (Claude Code, Cursor, Codex, OpenCode, or custom MCP clients) to a **real Android phone** unlocks powerful testing and daily-workflow automation—but raw ADB / generic mobile MCP bridges carry four critical operational risks:

1. **Zero Tap-Level Firewall Against On-Screen Prompt Injection**: Malicious text inside an incoming SMS, chat message, or webpage can hijack an AI agent into tapping **Send**, **Delete**, **Pay**, or triggering dangerous Android intents (`tel:`, `sms:`, USSD).
2. **Sensitive App Exposure**: Standard screenshot loops stream Banking, Alipay/WeChat Pay, 2FA Authenticators, Password Managers, and System Settings straight into third-party LLM APIs.
3. **Slow Polling & Token Burn**: Repeated `adb shell screencap` calls (~500–800ms per frame) plus raw full-resolution screenshots lag behind real-time UI state and burn excessive vision tokens.
4. **Windows & Cross-Platform Friction**: Heavy Node/Python/Electron stacks frequently break on Windows USB ADB setups and offer no live browser HUD showing *where* the agent is about to tap.

`scrcpy-shield` solves this in a **single `<8MB` Rust binary (`#![forbid(unsafe_code)]`)** with **zero external runtime dependencies** and an **embedded zero-install 60fps WebCodecs browser HUD**—reusing mature upstream `scrcpy-server` binary streams while placing a deterministic, fail-closed security firewall between AI agents and your physical phone.

### Comparison vs. Raw ADB / Generic Mobile MCP Bridges

| Dimension | Raw ADB / Generic Mobile MCP | `scrcpy-shield` |
|---|---|---|
| **Network Exposure** | Often binds open ports without auth | **Forced `127.0.0.1` loopback default + mandatory Bearer Token** |
| **Sensitive Apps (Bank / 2FA / Pay)** | Full pixels sent to cloud LLMs | **Protected App Vault: hard-block taps + auto-blank frames** |
| **Destructive Actions** | Executes blindly immediately | **Live Red-Crosshair Browser Approval (`Space` Allow / `Esc` Deny)** |
| **On-Screen Prompt Injection** | Unchecked UI text fed to LLM | **Deterministic URI/intent guard + optional local `<15ms` ONNX scanner (`joey-zhou/shield-onnx-bi`)** |
| **Video & Control Latency** | Slow `adb screencap` (~500–800ms) | **Native `scrcpy-server` H.264/H.265 passthrough (~30ms / 60fps WebCodecs)** |
| **Vision Token Efficiency** | Full screenshots every turn | **Pruned numbered Accessibility Tree (-85% vision tokens) + on-demand crop** |
| **Deployment & OS Support** | Node/Python/Electron heavy trees | **Single `<8MB` Rust binary (Windows / macOS / Linux native, zero install)** |

---

## Architecture

```mermaid
flowchart LR
    subgraph Client["AI Agents / MCP Clients"]
        CC["Claude Code / Cursor / OpenCode"]
    end

    subgraph Shield["scrcpy-shield (<8MB Rust Binary, 127.0.0.1 + Bearer)"]
        MCP["MCP Gateway\nPruned UI-Tree + Intent Guard"]
        POL["Fail-Closed Policy Engine\nProtected App Vault + Tap Approval"]
        SCAN["Optional Local ONNX Scanner\nOn-Screen Prompt-Injection Guard"]
        PASS["scrcpy-server Passthrough\nH.264/H.265 + Binary Control"]
    end

    subgraph Human["Zero-Install Browser HUD (localhost:7788)"]
        HUD["WebCodecs 60fps Live Mirror\nNumbered Boxes + Red Crosshair (Space/Esc)"]
    end

    subgraph Phone["Real Android Device (USB / Wireless ADB)"]
        SRV["scrcpy-server + Accessibility Tree"]
    end

    CC <-->|MCP stdio / loopback HTTP| MCP
    MCP --> POL
    POL <--> SCAN
    POL <-->|Pending Action & Live Frame| HUD
    POL -->|Approved Control Packets| PASS
    PASS <-->|ADB Tunnel| SRV
```

For detailed wire framing, `scrcpy-server` passthrough design, fail-closed policy transitions, and browser WebCodecs decoding architecture, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Planned Features

- [ ] **Loopback-First Security Core**: Mandatory Bearer Token authentication, strict `127.0.0.1` default binding, and URI scheme allowlisting (`http://`/`https://` only).
- [ ] **Native `scrcpy-server` Passthrough**: Zero custom Android encoder—streams upstream `scrcpy-server` H.264/H.265 frames directly to browser `WebCodecs` (`VideoDecoder`) at 60fps with sub-35ms input injection.
- [ ] **Protected App Vault (Fail-Closed)**: Automatically detects foreground package names, blanks captured frames, and blocks agent taps inside Banking, Payment, 2FA, Password Manager, and System Settings apps.
- [ ] **Interactive Browser Red-Crosshair Approval**: Freezes sensitive actions (`Pay`, `Send`, `Delete`, `Install`, `Grant`) with a visual target overlay in `localhost:7788` until confirmed (`Space`) or rejected (`Esc`).
- [ ] **Pruned Accessibility Tree MCP Tools**: Compact numbered UI-element JSON representation cutting ~85% of vision tokens compared to raw screenshot loops.
- [ ] **Optional Local Prompt-Injection Scanner**: Plug in Apache-2.0 `joey-zhou/shield-onnx-bi` (`<15ms` CPU ONNX) to flag hidden on-screen prompt injections inside notifications, SMS, and webviews before forwarding to the LLM.
- [ ] **First-Class Windows + Real Android Support**: Reliable USB and Wireless ADB device discovery with zero path/shell quirks.

---

## Quick Start

> Note: The repository is currently at scaffold stage (`v0.1.0-dev`). Prebuilt Windows/macOS/Linux binaries will be published under GitHub Releases starting with `v0.1.0`.

```bash
git clone https://github.com/joey-zhou/scrcpy-shield.git
cd scrcpy-shield
cargo run -- --help
cargo run -- serve
```

Planned runtime flow (`v0.1.0`):
1. Connect your Android phone via USB (or Wireless ADB) with USB Debugging enabled.
2. Run `scrcpy-shield serve` — opens the zero-install 60fps HUD at `http://127.0.0.1:7788` and prints your local Bearer token.
3. Point your MCP client (Claude Code / Cursor / Codex) to `scrcpy-shield` over `stdio` or authenticated loopback HTTP.

---

## Repository Structure

```text
scrcpy-shield/
├── Cargo.toml              # Standalone Rust crate (edition 2021, size-optimized release profile)
├── src/
│   └── main.rs             # Zero-unsafe Rust CLI entry point & policy invariants
├── web/
│   └── package.json        # Embedded zero-install Vue 3 + WebCodecs 60fps HUD
├── docs/
│   └── ARCHITECTURE.md     # Protocol passthrough, fail-closed vault & WebCodecs HUD spec
├── README.md
├── README_CN.md
└── LICENSE                 # Apache License 2.0
```

---

## Roadmap

- **v0.1 (Passthrough & Security Core)**: Loopback Bearer auth, `scrcpy-server` ADB bootstrap & H.264 passthrough, zero-install 60fps WebCodecs HUD, Protected App Vault (auto-blank & hard-block).
- **v0.2 (MCP & Red-Crosshair Approval)**: Pruned numbered Accessibility Tree MCP server, interactive `Space`/`Esc` visual tap-approval gate, Windows USB/Wi-Fi multi-device management, and audit log replay.
- **v0.3 (On-Screen Injection Guard)**: Optional pure-CPU ONNX screen-text prompt-injection firewall (`joey-zhou/shield-onnx-bi`), custom YAML policy packs, and CI mobile E2E recording export.

---

## Acknowledgments & License

- Built to interoperate cleanly with [Genymobile/scrcpy](https://github.com/Genymobile/scrcpy) and standard MCP clients.
- Released under the [Apache License 2.0](LICENSE).
