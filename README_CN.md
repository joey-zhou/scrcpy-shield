# scrcpy-shield

<p align="center">
  <strong>面向 Android 真机 AI 控屏 Agent 的轻量 Rust 安全防火墙、MCP 网关与零安装 60fps 浏览器 WebCodecs 实时监控台（基于 <code>scrcpy</code> 协议透传）。</strong>
</p>

<p align="center">
  <a href="README.md">English</a> | <a href="README_CN.md">简体中文</a>
</p>

<p align="center">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-1.82%2B-orange?logo=rust" />
  <img alt="Binary Size" src="https://img.shields.io/badge/单二进制-%3C8MB-0F766E" />
  <img alt="Protocol" src="https://img.shields.io/badge/协议透传-scrcpy%2060fps-2563EB" />
  <img alt="Security" src="https://img.shields.io/badge/默认防护-127.0.0.1%20%2B%20Bearer-DC244C" />
  <img alt="License Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-blue" />
</p>

---

> **独立社区工具声明**：`scrcpy-shield` 是面向 [Genymobile/scrcpy](https://github.com/Genymobile/scrcpy) 与 MCP 移动端 Agent 生态打造的**独立开源安全网关与浏览器监控台**，非 Genymobile 官方项目。  
> **项目状态**：当前处于仓库骨架与架构对齐阶段，Rust 核心透传、WebCodecs HUD 与策略防火墙正在持续开发中，欢迎 Star / Watch 关注后续版本。

## 为什么需要 `scrcpy-shield`？

让 AI 编程与自动化 Agent（Claude Code、Cursor、Codex、OpenCode 等）直接操控**真实的 Android 手机**效率极高，但裸连 ADB 或通用手机 MCP 工具普遍存在四大痛点：

1. **缺乏屏幕级 Prompt 注入防火墙**：手机收到的恶意短信、聊天消息或网页文本可能诱导 Agent 误点**转账、发送、删除、授权**，甚至触发高危 Android Intent（`tel:`、`sms:`、USSD）。
2. **敏感应用隐私裸奔**：无差别截屏轮询会把银行、支付宝、微信支付、2FA 验证码、密码管理器和系统设置画面直接送进云端大模型。
3. **截图慢、Token 烧钱**：高频调用 `adb shell screencap` 延迟常达 500–800ms，每步传整张高清大图极度消耗视觉 Token。
4. **Windows 真机环境折腾且缺少实时可视化监督**：重型 Node/Python/Electron 依赖在 Windows USB ADB 下频出故障，且缺少直观画面实时显示 AI 下一秒要点击哪个像素点。

`scrcpy-shield` 用**单个 `<8MB` Rust 原生二进制（`#![forbid(unsafe_code)]`）**解决上述问题——协议级复用成熟的 `scrcpy-server` 视频与控制流（绝不重造 Android 编码器），在 AI Agent 与真实手机之间架起一层**默认闭环（Fail-Closed）的本地安全防火墙**与**零安装浏览器 60fps WebCodecs 实时监控台**。

### 与裸 ADB / 通用手机 MCP 对比

| 对比维度 | 裸 ADB / 通用手机 MCP | `scrcpy-shield` |
|---|---|---|
| **网络默认安全** | 常出现未鉴权监听全网卡风险 | **强制默认绑定 `127.0.0.1` + 必填 Bearer Token** |
| **敏感 App 保护** | 支付/银行/2FA 画面照常回传 LLM | **敏感 App 保险箱：自动遮黑屏 + 硬拦截点击** |
| **高危操作控制** | 指令直达真机，无人工拦截点 | **浏览器红十字准星悬停审批（`Space` 放行 / `Esc` 拒绝）** |
| **屏幕文本注入防护** | 页面文本直接喂给模型 | **严格 Intent Scheme 白名单 + 可选本地 `<15ms` ONNX 注入扫描（`joey-zhou/shield-onnx-bi`）** |
| **画面与操控延迟** | `adb screencap` ~500–800ms | **`scrcpy-server` H.264/H.265 透传（~30ms / 浏览器 60fps WebCodecs）** |
| **Token 消耗** | 每步全图视觉输入 | **压缩编号无障碍树（省约 85% 视觉 Token）+ 按需局部裁图** |
| **安装与跨平台** | 依赖 Node/Python/Electron | **单个 `<8MB` Rust 二进制（原生支持 Windows / macOS / Linux）** |

---

## 系统架构

```mermaid
flowchart LR
    subgraph Client["AI Agent / MCP 客户端"]
        CC["Claude Code / Cursor / OpenCode"]
    end

    subgraph Shield["scrcpy-shield (<8MB Rust 单二进制，127.0.0.1 + Bearer)"]
        MCP["MCP 网关\n压缩无障碍树 + Intent 白名单"]
        POL["Fail-Closed 策略引擎\n敏感 App 保险箱 + 点击审批闸门"]
        SCAN["可选本地 ONNX 扫描器\n屏幕文本 Prompt 注入拦截"]
        PASS["scrcpy-server 协议透传\nH.264/H.265 视频 + 二进制控制"]
    end

    subgraph Human["零安装浏览器监控台 (localhost:7788)"]
        HUD["WebCodecs 60fps 实时投屏\n绿色编号框 + 红十字准星审批 (Space/Esc)"]
    end

    subgraph Phone["真实 Android 手机 (USB / 无线 ADB)"]
        SRV["scrcpy-server + 无障碍 UI 树"]
    end

    CC <-->|MCP stdio / 本机环回 HTTP| MCP
    MCP --> POL
    POL <--> SCAN
    POL <-->|待审批坐标与实时画面| HUD
    POL -->|放行后的控制指令| PASS
    PASS <-->|ADB 隧道| SRV
```

完整协议透传机制、Fail-Closed 策略状态机与浏览器 WebCodecs 解码架构请参阅 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 规划特性

- [ ] **环回优先安全底座**：默认强锁 `127.0.0.1`、强制 Bearer Token 鉴权、严格限制 Android Intent 协议白名单（仅放行 `http://`/`https://`）。
- [ ] **`scrcpy-server` 协议级 60fps 透传**：直接复用上游成熟 `scrcpy-server` 二进制流，原生透传 H.264/H.265 到浏览器 `WebCodecs` 硬件解码，操作注入低至 ~30ms。
- [ ] **敏感 App 黑屏保险箱（Fail-Closed）**：实时识别前台包名，一旦进入银行、支付、2FA 验证器、密码管理或系统设置自动黑屏遮挡并硬拦截点击。
- [ ] **浏览器红十字准星点击审批**：涉及支付、发送、删除、安装、授权等敏感动作时自动冻结点击，在 `localhost:7788` 弹出红色准星框，按 `Space` 放行或 `Esc` 拒绝。
- [ ] **压缩无障碍树 MCP 工具集**：输出极简编号控件树 JSON，相比纯截图轮询节省约 85% 视觉 Token。
- [ ] **可选本地屏幕注入扫描**：支持挂载 Apache-2.0 纯 CPU ONNX 模型 `joey-zhou/shield-onnx-bi`（`<15ms`），在喂给大模型前截获短信/网页里的隐藏 Prompt 注入。
- [ ] **Windows 真机一等公民体验**：原生稳定处理 Windows USB / 无线 ADB 设备发现与断线重连。

---

## 快速开始

> 说明：当前为仓库骨架阶段（`v0.1.0-dev`），预编译 Windows / macOS / Linux 单文件二进制将从 `v0.1.0` 起发布至 GitHub Releases。

```bash
git clone https://github.com/joey-zhou/scrcpy-shield.git
cd scrcpy-shield
cargo run -- --help
cargo run -- serve
```

规划使用流程（`v0.1.0`）：
1. 开启 Android 手机 USB 调试，通过 USB 或无线 ADB 连接电脑。
2. 运行 `scrcpy-shield serve`，自动在 `http://127.0.0.1:7788` 拉起零安装 60fps 浏览器监控台并输出本机 Bearer Token。
3. 将 Claude Code / Cursor / Codex 等 MCP 客户端接入 `scrcpy-shield`。

---

## 目录结构

```text
scrcpy-shield/
├── Cargo.toml              # 独立自包含 Rust 工程（2021 edition，极致体积发布配置）
├── src/
│   └── main.rs             # 零 unsafe Rust CLI 入口与安全策略不变量
├── web/
│   └── package.json        # 内嵌零安装 Vue 3 + WebCodecs 60fps 监控台
├── docs/
│   └── ARCHITECTURE.md     # 协议透传、安全保险箱与 WebCodecs 架构文档
├── README.md
├── README_CN.md
└── LICENSE                 # Apache License 2.0
```

---

## 路线图

- **v0.1（透传与安全内核）**：环回 Bearer 鉴权、`scrcpy-server` 自动部署与 H.264 透传、零安装浏览器 60fps WebCodecs HUD、敏感 App 黑屏保险箱。
- **v0.2（MCP 与红十字准星审批）**：压缩编号无障碍树 MCP 工具集、浏览器红十字准星 `Space`/`Esc` 交互审批、Windows 多机管理与审计回放。
- **v0.3（屏幕注入防护与扩展）**：可选接入纯 CPU ONNX 注入分类器（`joey-zhou/shield-onnx-bi`）、自定义 YAML 安全策略包与自动化操作录屏导出。

---

## 致谢与协议

- 致敬优秀的开源投屏项目 [Genymobile/scrcpy](https://github.com/Genymobile/scrcpy) 与 MCP 开源社区。
- 本项目基于 [Apache License 2.0](LICENSE) 开源。
