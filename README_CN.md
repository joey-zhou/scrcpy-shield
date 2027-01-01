<div align="center">

# scrcpy-shield

**Background Virtual Display Mode（后台隔离虚拟屏，`scrcpy v5.2`）— `<2MB`（实测 `1.8MB`）、`#![forbid(unsafe_code)]` 纯安全 Rust 编写的 Android AI 控屏防火墙、MCP 网关与零安装 60fps 浏览器 WebCodecs HUD。**

[![Crates.io](https://img.shields.io/crates/v/scrcpy-shield.svg)](https://crates.io/crates/scrcpy-shield)
[![CI](https://github.com/joey-zhou/scrcpy-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/joey-zhou/scrcpy-shield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/joey-zhou/scrcpy-shield?color=0F766E)](https://github.com/joey-zhou/scrcpy-shield/releases)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B%20%7C%20forbid(unsafe__code)-DEA584.svg)](https://www.rust-lang.org/)
[![Binary Size](https://img.shields.io/badge/Binary-1.8MB%20单文件-brightgreen.svg)](#快速上手)
[![Security](https://img.shields.io/badge/默认安全-127.0.0.1%20%2B%20Bearer-DC244C.svg)](#核心安全防线)
[![Twin](https://img.shields.io/badge/PC%20双子星-hookwall-2563EB.svg)](https://github.com/joey-zhou/hookwall)
[![Glama MCP Server](https://glama.ai/mcp/servers/joey-zhou/scrcpy-shield/badges/score.svg)](https://glama.ai/mcp/servers/joey-zhou/scrcpy-shield)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-joey-zhou-scrcpy-shield-ad317bf3/badge.svg)](https://www.tensorblock.co/mcp/servers/github-joey-zhou-scrcpy-shield-ad317bf3)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

[English](./README.md) | 简体中文

</div>

---

> **独立社区工具声明**：`scrcpy-shield` 是一个面向 [Genymobile/scrcpy](https://github.com/Genymobile/scrcpy) 与 MCP 手机 Agent 工作流的**独立开源安全网关与浏览器 HUD**（与 Genymobile 无隶属或背书关系）。

> **`v0.4.0` 头条新特性 — 实时触控落点轨迹可视化（`mobile-mcp#600`）与多设备序列号白名单锁**：无需依赖对合成输入失效的 Android“显示点按操作”开关，WebCodecs HUD 实时叠加渐隐红十字准星、触控圆环（`duration_ms >= 400` 长按显示双层琥珀脉冲环）、无畸变 SVG 滑动轨迹箭头与按压毫秒标尺（短按最小展示 `250ms`）。新增 `--allow-serial` / `allowed_serials` 白名单锁、`[devices."<serial>"]` 单设备策略覆盖（含 `read_only = true`）与 MCP 可选 `device_serial` 强校验，Fail-Closed 拦截误向私人主力机发送控屏操作。详见 [CHANGELOG.md](./CHANGELOG.md)。

## 真机实测演示：60fps WebCodecs HUD、红十字审批与黑屏保险箱

<p align="center">
  <img src="./docs/assets/demo.gif" alt="scrcpy-shield 真机实测演示：WebCodecs 实时投屏、绿色压缩无障碍树编号框、红十字准星 Space/Esc 审批与系统设置黑屏保险箱" width="900" />
</p>

## 为什么需要 `scrcpy-shield`？

把 **Claude Code、Cursor、OpenCode、Codex** 等 AI Agent 接到一台**真实 Android 手机**上能解锁极强的自动化与端到端测试能力，但裸接 ADB 或通用手机 MCP 桥接存在四个致命风险：

1. **零点击级防注入闸门**：短信、微信/聊天消息或网页里的隐藏提示词注入，可能诱导 Agent 直接点下**发送、删除、转账、支付**，或拉起危险 Intent（`tel:`、`sms:`、USSD）。
2. **敏感应用裸奔泄密**：普通截屏轮询会把银行 App、支付宝、微信支付、2FA 验证码、密码管理器与系统设置画面直接发往云端大模型 API。
3. **轮询延迟高且狂烧视觉 Token**：反复执行 `adb shell screencap` 延迟高达 500–800ms，每轮传全屏原图极度消耗视觉 Token。
4. **Windows 真机兼容差、过程黑盒**：重型 Node/Python/Electron 技术栈在 Windows USB ADB 环境下频频掉链子，且看不到 Agent 下一步究竟要点哪。

`scrcpy-shield` 用**单个约 `1.8MB` 的 Rust 二进制（`#![forbid(unsafe_code)]`）**外加**内嵌零安装 Vue 3 + WebCodecs 60fps 浏览器 HUD** 一次解决上述痛点——协议级复用成熟上游 `scrcpy-server` v5.2（保留 `v3.1` 兼容回退，绝不自研 Android 录屏编码器），在 AI Agent 与真机之间立起一道确定性 Fail-Closed 安全防火墙。

### 核心能力对比

| 维度 | 裸 ADB / 通用 Mobile MCP | `scrcpy-shield` |
|---|---|---|
| **实时触控落点与按压时长** | 依赖 Android“显示点按操作”（对合成输入失效） | **HUD 实时红十字准星、触控圆环、SVG 滑动轨迹与按压毫秒标尺（最小 `250ms` 展示窗）** |
| **多设备序列号隔离锁** | 多机直连易误控私人主力机 | **Fail-Closed `--allow-serial` / `allowed_serials`、`[devices."<serial>"]` 独立策略与 MCP `device_serial` 锁定** |
| **后台隔离虚拟屏模式** | 抢占主屏并暴露所有个人通知 | **独立 `scrcpy v5.2` 虚拟屏（`--virtual-display` + `--start-app` + `vd_destroy_content=true`，可选 `--vd-desktop-mode`）** |
| **网络暴露面** | 常裸绑公网/局域网端口且无鉴权 | **默认强锁 `127.0.0.1` 环回 + 强制 32 字节随机 Bearer Token** |
| **银行 / 支付 / 2FA / 设置** | 原图直接发给云端大模型 | **敏感 App 保险箱（内置 44 条规则）：Fail-Closed 黑屏占位 + 硬拒所有点击** |
| **高危破坏性操作** | 不经确认直接盲点 | **浏览器 60fps 画面弹出红十字准星悬停审批（`Space` 放行 / `Esc` 拒绝 / 30s 超时自动拒）** |
| **屏幕提示词注入防护** | 无检查直接喂给 LLM | **内置 `<1ms` 隐形 Unicode/指令覆写脱敏 + 可选本地环回 ONNX 侧车（`zzq980308/shield-onnx-bi`）** |
| **画面与操控延迟** | `adb screencap` 约 500–800ms | **原生 `scrcpy-server` H.264/H.265 零重编码透传（60fps WebCodecs 硬解）** |
| **视觉 Token 消耗** | 每轮传整张全屏截图 | **压缩编号无障碍树（过滤 68%–85% 空容器噪声）+ 按需局部裁图 `screenshot_crop`** |
| **分发与跨平台** | 依赖重型 Node/Python/Electron | **约 `1.8MB` 单文件（Windows / macOS / Linux 原生运行）** |

---

## 快速上手

### 1. 一行安装或源码编译

```bash
# Cargo（Rust 1.82+，已内置编译好的 60fps WebCodecs HUD）
cargo install scrcpy-shield

# macOS / Linux（SHA-256 校验单二进制）
curl -fsSL https://raw.githubusercontent.com/joey-zhou/scrcpy-shield/main/install.sh | sh
```

```powershell
# Windows PowerShell（SHA-256 校验单二进制）
irm https://raw.githubusercontent.com/joey-zhou/scrcpy-shield/main/install.ps1 | iex

# 或通过 Windows Scoop 安装
scoop bucket add scrcpy-shield https://github.com/joey-zhou/scrcpy-shield
scoop install scrcpy-shield
```

也可以直接从 [GitHub Releases](https://github.com/joey-zhou/scrcpy-shield/releases) 下载，或源码编译（全部公共源，零私有依赖）：

```bash
git clone https://github.com/joey-zhou/scrcpy-shield.git
cd scrcpy-shield
cd web && npm ci && npm run build && cd ..
cargo build --release
```

### 2. 30 秒离线体验屏幕注入拦截（无需插手机）

```bash
# 运行内置恶意短信 UI 树样例（<1ms 脱敏截断 + 红十字审批打标）
scrcpy-shield demo-scan

# 生成持久化策略文件（~/.scrcpy-shield/policy.toml）
scrcpy-shield init-policy
```

### 3. 无线调试配对（可选）、环境自检并拉取 SHA-256 校验版 `scrcpy-server v5.2`

```bash
# Android 11+ 无线调试配对（严格校验 host:port 与 6 位配对码）
scrcpy-shield pair 192.168.1.50:37099 123456

# 环境自检并自动下载 SHA-256 校验版 scrcpy-server-v5.2（支持 v3.1 回退）
scrcpy-shield doctor --download
```

### 4. 启动后台隔离虚拟屏模式（推荐）或主屏镜像 + HUD

```bash
# 后台隔离虚拟屏模式：不抢占主屏、不窥视个人通知
scrcpy-shield serve --virtual-display 1080x1920/240 --start-app com.example.app

# 企业多设备安全锁：仅放行指定测试机序列号（其余设备 Fail-Closed 硬拦）
scrcpy-shield serve --allow-serial LAB-PIXEL-01

# 可选开启 Android 17 虚拟屏桌面模式（scrcpy v5.2）
scrcpy-shield serve --virtual-display 1920x1080/240 --start-app com.example.app --vd-desktop-mode

# 标准主屏镜像
scrcpy-shield serve
```

在 Chrome / Edge 打开终端打印的 `HUD URL`（`http://127.0.0.1:7788/#token=...`），页面解锁后会自动从地址栏抹除 Token。虚拟屏模式下顶部会显示 **Virtual Display Isolated** 徽章，右侧 **Live Audit Timeline** 支持一键 **Export JSON** 导出完整审计日志，**Security & Device** 卡片支持实时刷新并热切换多台 USB / 无线 ADB 设备。

### 5. 接入 Claude Code / Cursor / OpenCode

**方式 A · `stdio` 模式（自动伴生 60fps 浏览器 HUD 供实时监督与红十字审批）**

将常用规则写入 `~/.scrcpy-shield/policy.toml`（`scrcpy-shield init-policy`）后，MCP 客户端配置保持极简：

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

（命令行参数 `--approve-pattern`、`--protect`、`--onnx-guard`、`--config` 始终优先覆盖 `policy.toml`。）

**方式 B · 环回 HTTP MCP（`POST http://127.0.0.1:7788/mcp`）**

携带 `Authorization: Bearer <token>` 请求头直连本地 `/mcp` JSON-RPC 2.0 端点。

---

## 内置 11 个 MCP 工具

| 工具名 | 作用 | 安全策略 |
|---|---|---|
| `list_devices` | 列举 ADB 连接的 Android 设备与活跃会话 | 环回 + Bearer 鉴权 |
| `select_device` | 热切换 `scrcpy` 活跃设备，支持先连接无线 ADB `host:port` | 严格 `host:port` 校验 + 平滑切换会话与 HUD 流 |
| `launch_isolated_app` | 在后台隔离虚拟屏（`new_display` + `vd_destroy_content=true`，可选桌面模式）启动指定 App | 严格包名/规格校验 + Vault 预检 + `display_id` 隔离 |
| `get_ui_tree` | 抓取并剪枝无障碍树为 `[1] 文本 (x,y,w,h)`，同步在 HUD 叠加绿色编号框 | 保险箱 Fail-Closed 硬拦 + `<1ms`/ONNX 脱敏 + 虚拟屏隔离（严禁泄漏主屏 0） |
| `screenshot_crop` | 按 `node_id` 或 `(x,y,w,h)` 按需局部裁图返回 PNG | 虚拟屏按 `display_id` 定向 `screencap -d`；保险箱激活时返回纯黑红框占位 PNG |
| `tap_node` | 按编号 `node_id` 点击控件（传 `duration_ms >= 400` 触发长按） | 实时保险箱 + 红十字审批 + TOCTOU 复核 + HUD 实时落点/毫秒标尺 |
| `tap_xy` | 点击指定视频坐标 `(x, y)`（传 `duration_ms >= 400` 触发长按） | 强制触发红十字审批（`Space` 放行 / `Esc` 拒绝 / 30s 超时自动拒）+ HUD 实时落点/毫秒标尺 |
| `swipe` | 平滑插值滑动手势（`x1, y1, x2, y2, duration_ms`） | 实时保险箱校验 + HUD SVG 滑动轨迹与毫秒标尺 |
| `type_text` | 经 `scrcpy` 控制通道注入 UTF-8 文本（`<=300` 字节） | 实时保险箱校验 |
| `press_key` | 按键名（`home`/`back`/`enter`/`recents` 等）或键码触发按键 | 实时保险箱校验 |
| `open_url` | 拉起 Android `VIEW` Intent 打开网页 | 仅放行 `http://` 与 `https://`，硬拦 `tel:`、`sms:`、`file:`、`content:`、`intent:`、USSD 与 Shell 注入字符 |

---

## 核心安全防线

- **环回强锁 + 32 字节随机 Bearer Token**：未传 `--allow-lan` 严禁绑定 `0.0.0.0` 或局域网 IP；所有 `/api/*`、`/mcp`、`/ws/*` 均做恒定时间 Token 校验。
- **Fail-Closed 敏感 App 保险箱**：持续监控实时显示层焦点（`dumpsys window displays`，自动规避历史 `LAST ANR` 残影），内置 44 条银行/支付宝/微信支付 Activity/2FA/密码管理/系统设置/权限弹窗规则，且未知前台包名一律按阻断处理；支持 `--protect <pkg>` 追加规则。
- **红十字准星人工审批**：命中高危关键词或 `--approve-pattern <REGEX>` 时挂起 MCP 调用并在 60fps 画面对应坐标弹出红十字准星与倒计时进度条，按 `Space` 放行一次、按 `Esc` 或超时一律 `DENY`。
- **屏幕提示词注入防护**：内置 `<1ms` 隐形 Unicode Tag/BiDi 走私与指令覆写截断，内置零手机依赖的 `scrcpy-shield demo-scan` 演示靶场（[examples/demo-screen-injection](./examples/demo-screen-injection/)），并附带开箱即用的本地环回 ONNX 侧车脚本（[examples/shield_sidecar.py](./examples/shield_sidecar.py)，对接 [`zzq980308/shield-onnx-bi`](https://huggingface.co/zzq980308/shield-onnx-bi)，详见 [docs/ONNX_GUARD.md](./docs/ONNX_GUARD.md)）。
- **持久化策略文件（`~/.scrcpy-shield/policy.toml`）**：执行 `scrcpy-shield init-policy` 一次生成，自动在 `serve`、`mcp`、`doctor` 间复用 `allowed_serials` 白名单、`[devices."<serial>"]` 单设备覆盖（`read_only`、`virtual_display`、`extra_protected_packages`、`approve_patterns`、`approval_timeout_secs`）、全局规则与 ONNX 侧车配置。
- **Official MCP Registry**：`io.github.joey-zhou/scrcpy-shield`（配套 OCI 镜像 `ghcr.io/joey-zhou/scrcpy-shield:0.4.0`）。

---

## Rust AI Agent 安全双子星生态

| 项目 | 防护战场 | 共同架构基因 |
|---|---|---|
| **[`hookwall`](https://github.com/joey-zhou/hookwall)** | **PC 端 AI 编程代理防火墙**（Shell 管道、密钥外泄、隐形 `U+E0000` 注入、幻觉包、ChainDrop） | `<5MB` 纯安全 Rust 单二进制 + 共享 `127.0.0.1:18090` ONNX 侧车协议 |
| **[`scrcpy-shield`](https://github.com/joey-zhou/scrcpy-shield)** | **Android 端 AI 控屏防火墙**（`scrcpy` 60fps HUD、MCP 压缩无障碍树、黑屏保险箱、红十字审批） | `<2MB` 纯安全 Rust 单二进制 + 确定性 Fail-Closed 本地优先防线 |

---

## 致谢与协议

- 面向 [Genymobile/scrcpy](https://github.com/Genymobile/scrcpy) 协议与标准 MCP 客户端打造。
- 基于 [Apache License 2.0](./LICENSE) 开源。
