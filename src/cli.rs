pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_BIND: &str = "127.0.0.1:7788";
pub const DEFAULT_MAX_FPS: u32 = 60;
pub const DEFAULT_MAX_SIZE: u32 = 1280;
pub const DEFAULT_BIT_RATE: u32 = 4_000_000;
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Serve(ServeArgs),
    Mcp(McpArgs),
    Doctor(DoctorArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeArgs {
    pub bind: String,
    pub allow_lan: bool,
    pub serial: Option<String>,
    pub scrcpy_server: Option<String>,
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
    pub token: Option<String>,
    pub auto_download_server: bool,
}

impl Default for ServeArgs {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_string(),
            allow_lan: false,
            serial: None,
            scrcpy_server: None,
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
    pub scrcpy_server: Option<String>,
    pub download: bool,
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
        "doctor" => parse_doctor(&args[1..]).map(Command::Doctor),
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

fn parse_serve(args: &[String]) -> Result<ServeArgs, String> {
    let mut cfg = ServeArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Err("HELP".to_string()),
            "--bind" => {
                cfg.bind = next_value(args, &mut i, "--bind")?;
            }
            "--allow-lan" => {
                cfg.allow_lan = true;
            }
            "--serial" | "-s" => {
                cfg.serial = Some(next_value(args, &mut i, "--serial")?);
            }
            "--scrcpy-server" => {
                cfg.scrcpy_server = Some(next_value(args, &mut i, "--scrcpy-server")?);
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
            "--scrcpy-server" => {
                cfg.scrcpy_server = Some(next_value(args, &mut i, "--scrcpy-server")?);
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
        "  serve       Start loopback-only HTTP MCP (/mcp) & 60fps browser HUD ({DEFAULT_BIND})"
    );
    println!("  mcp         Run stdio MCP server for Claude Code / Cursor / OpenCode (with companion HUD)");
    println!("  doctor      Check local ADB, connected Android devices, and scrcpy-server");
    println!("  --help      Print help information");
    println!("  --version   Print version information");
    println!();
    println!("SERVE / MCP OPTIONS:");
    println!("  --bind <ADDR>              Listen address (default: {DEFAULT_BIND}; loopback required unless --allow-lan)");
    println!("  --allow-lan                Explicitly allow non-loopback bind (Bearer Token remains mandatory)");
    println!("  -s, --serial <SERIAL>      Target Android device serial");
    println!("  --scrcpy-server <PATH>     Path to upstream scrcpy-server-v3.1 jar");
    println!("  --codec <h264|h265>        Video codec passthrough (default: h264)");
    println!("  --max-fps <1..120>         Maximum stream frame rate (default: {DEFAULT_MAX_FPS})");
    println!(
        "  --max-size <PX>            Max video dimension in pixels (default: {DEFAULT_MAX_SIZE})"
    );
    println!("  --bit-rate <BPS>           Video bit rate in bps (default: {DEFAULT_BIT_RATE})");
    println!("  --approval-timeout <SECS>  Red-crosshair approval timeout before DENY (default: {DEFAULT_APPROVAL_TIMEOUT_SECS})");
    println!("  --protect <PKG_PREFIX>     Add a protected package/activity prefix to the Vault (repeatable)");
    println!("  --approve-pattern <REGEX>  Require red-crosshair approval on UI labels/IDs matching regex (repeatable)");
    println!("  --onnx-guard               Enable optional loopback ONNX screen-injection sidecar (joey-zhou/shield-onnx-bi)");
    println!("  --onnx-endpoint <URL>      Loopback ONNX sidecar URL (default: http://127.0.0.1:18090/scan)");
    println!("  --onnx-threshold <0.1..1>  ONNX prompt-injection score threshold (default: 0.85)");
    println!("  --token <SECRET>           Override generated 32-byte Bearer Token (min 32 chars)");
    println!("  --no-download              Do not auto-download pinned upstream scrcpy-server if missing");
    println!("  --no-hud                   (`mcp` only) Disable companion browser HUD listener");
    println!();
    println!("DOCTOR OPTIONS:");
    println!("  -s, --serial <SERIAL>      Target Android device serial");
    println!("  --scrcpy-server <PATH>     Path to upstream scrcpy-server-v3.1 jar");
    println!("  --download                 Download and SHA-256 verify scrcpy-server-v3.1 into local cache");
}
