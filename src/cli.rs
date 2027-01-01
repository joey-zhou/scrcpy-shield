use crate::adb::client::{
    validate_android_package_name, validate_pairing_code, validate_virtual_display_spec,
    validate_wireless_adb_address,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_BIND: &str = "127.0.0.1:7788";
pub const DEFAULT_MAX_FPS: u32 = 60;
pub const DEFAULT_MAX_SIZE: u32 = 1280;
pub const DEFAULT_BIT_RATE: u32 = 4_000_000;
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_ONNX_TIMEOUT_MS: u64 = 300;
pub const DEFAULT_VIRTUAL_DISPLAY_SPEC: &str = "1080x1920/240";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Serve(ServeArgs),
    Mcp(McpArgs),
    Pair(PairArgs),
    Doctor(DoctorArgs),
    InitPolicy(InitPolicyArgs),
    DemoScan(DemoScanArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairArgs {
    pub address: String,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeArgs {
    pub config_path: Option<String>,
    pub bind: String,
    pub allow_lan: bool,
    pub serial: Option<String>,
    pub allowed_serials: Vec<String>,
    pub scrcpy_server: Option<String>,
    pub virtual_display: Option<String>,
    pub start_app: Option<String>,
    pub vd_desktop_mode: bool,
    pub max_fps: u32,
    pub max_size: u32,
    pub bit_rate: u32,
    pub codec: String,
    pub approval_timeout_secs: u64,
    pub extra_protected_packages: Vec<String>,
    pub approve_patterns: Vec<String>,
    pub onnx_guard: bool,
    pub onnx_endpoint: Option<String>,
    pub onnx_threshold: Option<String>,
    pub onnx_timeout_ms: u64,
    pub token: Option<String>,
    pub auto_download_server: bool,
}

impl Default for ServeArgs {
    fn default() -> Self {
        Self {
            config_path: None,
            bind: DEFAULT_BIND.to_string(),
            allow_lan: false,
            serial: None,
            allowed_serials: Vec::new(),
            scrcpy_server: None,
            virtual_display: None,
            start_app: None,
            vd_desktop_mode: false,
            max_fps: DEFAULT_MAX_FPS,
            max_size: DEFAULT_MAX_SIZE,
            bit_rate: DEFAULT_BIT_RATE,
            codec: "h264".to_string(),
            approval_timeout_secs: DEFAULT_APPROVAL_TIMEOUT_SECS,
            extra_protected_packages: Vec::new(),
            approve_patterns: Vec::new(),
            onnx_guard: false,
            onnx_endpoint: None,
            onnx_threshold: None,
            onnx_timeout_ms: DEFAULT_ONNX_TIMEOUT_MS,
            token: None,
            auto_download_server: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpArgs {
    pub serve: ServeArgs,
    pub enable_hud: bool,
}

impl Default for McpArgs {
    fn default() -> Self {
        Self {
            serve: ServeArgs::default(),
            enable_hud: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DoctorArgs {
    pub serial: Option<String>,
    pub allowed_serials: Vec<String>,
    pub scrcpy_server: Option<String>,
    pub config_path: Option<String>,
    pub download: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitPolicyArgs {
    pub path: Option<String>,
    pub force: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DemoScanArgs {
    pub xml_path: Option<String>,
    pub onnx_endpoint: Option<String>,
}

pub fn parse_args<I, S>(iter: I) -> Result<Command, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = iter.into_iter().map(Into::into).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Ok(Command::Help);
    };

    match cmd {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" => Ok(Command::Version),
        "serve" => parse_serve(&args[1..]).map(Command::Serve),
        "mcp" => parse_mcp(&args[1..]).map(Command::Mcp),
        "pair" => parse_pair(&args[1..]).map(Command::Pair),
        "doctor" => parse_doctor(&args[1..]).map(Command::Doctor),
        "init-policy" => parse_init_policy(&args[1..]).map(Command::InitPolicy),
        "demo-scan" => parse_demo_scan(&args[1..]).map(Command::DemoScan),
        other => Err(format!(
            "unknown command '{other}'. Run `scrcpy-shield --help` for usage."
        )),
    }
}

fn parse_mcp(args: &[String]) -> Result<McpArgs, String> {
    let mut enable_hud = true;
    let mut forwarded = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--no-hud" {
            enable_hud = false;
        } else {
            forwarded.push(arg.clone());
        }
    }
    let serve = parse_serve(&forwarded)?;
    Ok(McpArgs { serve, enable_hud })
}

fn parse_pair(args: &[String]) -> Result<PairArgs, String> {
    if args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help") {
        return Err("HELP".to_string());
    }
    if args.len() != 2 {
        return Err("usage: scrcpy-shield pair <host:port> <6-digit-code>".to_string());
    }
    let address = validate_wireless_adb_address(&args[0])?;
    let code = validate_pairing_code(&args[1])?;
    Ok(PairArgs { address, code })
}

fn parse_serve(args: &[String]) -> Result<ServeArgs, String> {
    let mut cfg = ServeArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Err("HELP".to_string()),
            "--config" | "-c" => {
                cfg.config_path = Some(next_value(args, &mut i, "--config")?);
            }
            "--bind" => {
                cfg.bind = next_value(args, &mut i, "--bind")?;
            }
            "--allow-lan" => {
                cfg.allow_lan = true;
            }
            "--serial" | "-s" => {
                cfg.serial = Some(next_value(args, &mut i, "--serial")?);
            }
            "--allow-serial" => {
                let raw = next_value(args, &mut i, "--allow-serial")?;
                let valid = crate::policy::device::validate_device_serial(&raw)?;
                if !cfg.allowed_serials.contains(&valid) {
                    cfg.allowed_serials.push(valid);
                }
            }
            "--scrcpy-server" => {
                cfg.scrcpy_server = Some(next_value(args, &mut i, "--scrcpy-server")?);
            }
            "--virtual-display" => {
                let raw = next_value(args, &mut i, "--virtual-display")?;
                cfg.virtual_display = Some(validate_virtual_display_spec(&raw)?);
            }
            "--start-app" => {
                let raw = next_value(args, &mut i, "--start-app")?;
                cfg.start_app = Some(validate_android_package_name(&raw)?);
            }
            "--vd-desktop-mode" => {
                cfg.vd_desktop_mode = true;
            }
            "--max-fps" => {
                let raw = next_value(args, &mut i, "--max-fps")?;
                cfg.max_fps = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-fps value: '{raw}'"))?;
                if cfg.max_fps == 0 || cfg.max_fps > 120 {
                    return Err("--max-fps must be between 1 and 120".to_string());
                }
            }
            "--max-size" => {
                let raw = next_value(args, &mut i, "--max-size")?;
                cfg.max_size = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-size value: '{raw}'"))?;
            }
            "--bit-rate" => {
                let raw = next_value(args, &mut i, "--bit-rate")?;
                cfg.bit_rate = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --bit-rate value: '{raw}'"))?;
            }
            "--codec" => {
                let codec = next_value(args, &mut i, "--codec")?.to_ascii_lowercase();
                if codec != "h264" && codec != "h265" {
                    return Err(format!(
                        "unsupported --codec '{codec}'; supported values: h264, h265"
                    ));
                }
                cfg.codec = codec;
            }
            "--approval-timeout" => {
                let raw = next_value(args, &mut i, "--approval-timeout")?;
                cfg.approval_timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --approval-timeout value: '{raw}'"))?;
                if cfg.approval_timeout_secs == 0 || cfg.approval_timeout_secs > 300 {
                    return Err("--approval-timeout must be between 1 and 300 seconds".to_string());
                }
            }
            "--protect" => {
                cfg.extra_protected_packages
                    .push(next_value(args, &mut i, "--protect")?);
            }
            "--approve-pattern" => {
                cfg.approve_patterns
                    .push(next_value(args, &mut i, "--approve-pattern")?);
            }
            "--onnx-guard" => {
                cfg.onnx_guard = true;
            }
            "--onnx-endpoint" => {
                cfg.onnx_guard = true;
                cfg.onnx_endpoint = Some(next_value(args, &mut i, "--onnx-endpoint")?);
            }
            "--onnx-threshold" => {
                cfg.onnx_threshold = Some(next_value(args, &mut i, "--onnx-threshold")?);
            }
            "--token" => {
                cfg.token = Some(next_value(args, &mut i, "--token")?);
            }
            "--no-download" => {
                cfg.auto_download_server = false;
            }
            unknown => {
                return Err(format!("unknown flag '{unknown}'"));
            }
        }
        i += 1;
    }
    Ok(cfg)
}

fn parse_doctor(args: &[String]) -> Result<DoctorArgs, String> {
    let mut cfg = DoctorArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Err("HELP".to_string()),
            "--serial" | "-s" => {
                cfg.serial = Some(next_value(args, &mut i, "--serial")?);
            }
            "--allow-serial" => {
                let raw = next_value(args, &mut i, "--allow-serial")?;
                let valid = crate::policy::device::validate_device_serial(&raw)?;
                if !cfg.allowed_serials.contains(&valid) {
                    cfg.allowed_serials.push(valid);
                }
            }
            "--scrcpy-server" => {
                cfg.scrcpy_server = Some(next_value(args, &mut i, "--scrcpy-server")?);
            }
            "--config" | "-c" => {
                cfg.config_path = Some(next_value(args, &mut i, "--config")?);
            }
            "--download" => {
                cfg.download = true;
            }
            unknown => {
                return Err(format!("unknown flag '{unknown}' for `doctor`"));
            }
        }
        i += 1;
    }
    Ok(cfg)
}

fn parse_init_policy(args: &[String]) -> Result<InitPolicyArgs, String> {
    let mut cfg = InitPolicyArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Err("HELP".to_string()),
            "--path" | "-o" => {
                cfg.path = Some(next_value(args, &mut i, "--path")?);
            }
            "--force" => {
                cfg.force = true;
            }
            unknown => {
                return Err(format!("unknown flag '{unknown}' for `init-policy`"));
            }
        }
        i += 1;
    }
    Ok(cfg)
}

fn parse_demo_scan(args: &[String]) -> Result<DemoScanArgs, String> {
    let mut cfg = DemoScanArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Err("HELP".to_string()),
            "--xml" => {
                cfg.xml_path = Some(next_value(args, &mut i, "--xml")?);
            }
            "--onnx-endpoint" => {
                cfg.onnx_endpoint = Some(next_value(args, &mut i, "--onnx-endpoint")?);
            }
            unknown => {
                return Err(format!("unknown flag '{unknown}' for `demo-scan`"));
            }
        }
        i += 1;
    }
    Ok(cfg)
}

fn next_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

pub fn print_help() {
    println!("scrcpy-shield {VERSION}");
    println!("Security firewall, MCP gateway, and 60fps WebCodecs HUD for Android AI agents over scrcpy.");
    println!();
    println!("USAGE:");
    println!("  scrcpy-shield <COMMAND> [OPTIONS]");
    println!();
    println!("COMMANDS:");
    println!(
        "  serve        Start loopback-only HTTP MCP (/mcp) & 60fps browser HUD ({DEFAULT_BIND})"
    );
    println!("  mcp          Run stdio MCP server for Claude Code / Cursor / OpenCode (with companion HUD)");
    println!(
        "  pair         Pair an Android 11+ device via wireless debugging: pair <host:port> <code>"
    );
    println!(
        "  doctor       Check local ADB, connected Android devices, policy.toml, and scrcpy-server"
    );
    println!("  init-policy  Write a starter ~/.scrcpy-shield/policy.toml configuration file");
    println!(
        "  demo-scan    Run a harmless offline on-screen prompt-injection + approval-gate demo"
    );
    println!("  --help       Print help information");
    println!("  --version    Print version information");
    println!();
    println!("SERVE / MCP OPTIONS:");
    println!("  -c, --config <PATH>        Path to policy.toml (defaults to ~/.scrcpy-shield/policy.toml if present)");
    println!("  --bind <ADDR>              Listen address (default: {DEFAULT_BIND}; loopback required unless --allow-lan)");
    println!("  --allow-lan                Explicitly allow non-loopback bind (Bearer Token remains mandatory)");
    println!(
        "  -s, --serial <SERIAL>      Target Android device serial (USB or host:port wireless ADB)"
    );
    println!(
        "  --allow-serial <SERIAL>    Restrict control to allowlisted ADB serial(s) (repeatable, fail-closed)"
    );
    println!(
        "  --scrcpy-server <PATH>     Path to upstream scrcpy-server-v5.2 (or legacy v3.1) jar"
    );
    println!(
        "  --virtual-display <SPEC>   Isolate agent in a background virtual display (<WxH/DPI>, vd_destroy_content=true)"
    );
    println!("  --start-app <PKG>          Launch an Android app package inside the isolated virtual display");
    println!(
        "  --vd-desktop-mode          Opt-in Android 17 virtual display desktop mode (scrcpy v5.2)"
    );
    println!("  --codec <h264|h265>        Video codec passthrough (default: h264)");
    println!("  --max-fps <1..120>         Maximum stream frame rate (default: {DEFAULT_MAX_FPS})");
    println!(
        "  --max-size <PX>            Max video dimension in pixels (default: {DEFAULT_MAX_SIZE})"
    );
    println!("  --bit-rate <BPS>           Video bit rate in bps (default: {DEFAULT_BIT_RATE})");
    println!("  --approval-timeout <SECS>  Red-crosshair approval timeout before DENY (default: {DEFAULT_APPROVAL_TIMEOUT_SECS})");
    println!("  --protect <PKG_PREFIX>     Add a protected package/activity prefix to the Vault (repeatable)");
    println!("  --approve-pattern <REGEX>  Require red-crosshair approval on UI labels/IDs matching regex (repeatable)");
    println!("  --onnx-guard               Enable optional loopback ONNX screen-injection sidecar (zzq980308/shield-onnx-bi)");
    println!("  --onnx-endpoint <URL>      Loopback ONNX sidecar URL (default: http://127.0.0.1:18090/scan)");
    println!("  --onnx-threshold <0.1..1>  ONNX prompt-injection score threshold (default: 0.85)");
    println!("  --token <SECRET>           Override generated 32-byte Bearer Token (min 32 chars)");
    println!("  --no-download              Do not auto-download pinned upstream scrcpy-server if missing");
    println!("  --no-hud                   (`mcp` only) Disable companion browser HUD listener");
    println!();
    println!("DEMO-SCAN OPTIONS:");
    println!("  --xml <PATH>               Optional Android uiautomator XML file (defaults to built-in harmless attack sample)");
    println!("  --onnx-endpoint <URL>      Optional loopback ONNX sidecar URL to include semantic scoring");
}
