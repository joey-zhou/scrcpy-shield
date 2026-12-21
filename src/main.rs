#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, RwLock};

use scrcpy_shield::adb::client::AdbClient;
use scrcpy_shield::adb::server_jar::{
    resolve_server_jar, SCRCPY_SERVER_SHA256, SCRCPY_SERVER_VERSION,
};
use scrcpy_shield::cli::{
    parse_args, print_help, Command, DoctorArgs, McpArgs, ServeArgs, VERSION,
};
use scrcpy_shield::mcp::run_stdio_server;
use scrcpy_shield::policy::approval::ApprovalGate;
use scrcpy_shield::policy::audit::{AuditLog, AuditSeverity};
use scrcpy_shield::policy::auth::{validate_bind_addr, BearerToken};
use scrcpy_shield::policy::vault::ProtectedAppVault;
use scrcpy_shield::scanner::{
    OnnxSidecarConfig, PromptInjectionScanner, ScreenInjectionScanner, DEFAULT_ONNX_ENDPOINT,
    DEFAULT_ONNX_THRESHOLD,
};
use scrcpy_shield::scrcpy::session::{ScrcpySession, StreamConfig};
use scrcpy_shield::server::{build_router, AppState};

#[tokio::main]
async fn main() -> ExitCode {
    match parse_args(env::args().skip(1)) {
        Ok(Command::Help) => {
            print_help();
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("scrcpy-shield {VERSION}");
            ExitCode::SUCCESS
        }
        Ok(Command::Doctor(args)) => match run_doctor(args).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("doctor error: {err}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Serve(args)) => match run_serve(args).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("serve error: {err}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Mcp(args)) => match run_mcp(args).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("mcp error: {err}");
                ExitCode::FAILURE
            }
        },
        Err(msg) if msg == "HELP" => {
            print_help();
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

async fn run_doctor(args: DoctorArgs) -> Result<(), String> {
    println!("scrcpy-shield {VERSION} doctor");
    println!("----------------------------------------");

    let adb = AdbClient::discover()?;
    println!("[OK] ADB binary       : {}", adb.adb_path().display());

    let devices = adb.list_devices().await?;
    if devices.is_empty() {
        println!(
            "[WARN] Devices        : none detected (connect Android phone with USB Debugging)"
        );
    } else {
        println!("[OK] Devices ({}):", devices.len());
        for d in &devices {
            println!(
                "     - {}  state={}  model={}",
                d.serial,
                d.state,
                d.model.as_deref().unwrap_or("unknown")
            );
        }
    }

    if let Ok(device) = adb.resolve_device(args.serial.as_deref()).await {
        let vault = ProtectedAppVault::new(&[]);
        let fg = adb.foreground_app(&device.serial).await;
        let eval = vault.evaluate(fg.as_ref());
        println!(
            "[OK] Target device    : {} ({})",
            device.serial,
            device.model.as_deref().unwrap_or("Android")
        );
        println!(
            "[OK] Foreground app   : {} (vault_blocked={})",
            eval.foreground_package.as_deref().unwrap_or("<unknown>"),
            eval.blocked
        );
    }

    match resolve_server_jar(args.scrcpy_server.as_deref(), args.download).await {
        Ok(jar) => {
            println!(
                "[OK] scrcpy-server    : {} (v{SCRCPY_SERVER_VERSION}, sha256_verified={})",
                jar.path.display(),
                jar.verified_pinned
            );
        }
        Err(err) => {
            println!("[WARN] scrcpy-server  : {err}");
            println!("       expected sha256: {SCRCPY_SERVER_SHA256}");
        }
    }

    let scanner = ScreenInjectionScanner::default();
    println!(
        "[INFO] Injection guard: deterministic (<1ms) + optional loopback ONNX ({}, sidecar_enabled={})",
        scanner.model_id(),
        scanner.is_active()
    );

    Ok(())
}

async fn build_base_state(args: &ServeArgs) -> Result<AppState, String> {
    let bind_addr = validate_bind_addr(&args.bind, args.allow_lan)?;
    let token = match &args.token {
        Some(custom) => BearerToken::from_user(custom.clone())?,
        None => BearerToken::generate()?,
    };
    let approval_gate = ApprovalGate::with_patterns(
        Duration::from_secs(args.approval_timeout_secs),
        &args.approve_patterns,
    )?;

    let vault = ProtectedAppVault::new(&args.extra_protected_packages);
    let audit = AuditLog::new();
    let threshold = match &args.onnx_threshold {
        Some(raw) => raw
            .parse::<f32>()
            .map_err(|_| format!("invalid --onnx-threshold value: '{raw}'"))?,
        None => DEFAULT_ONNX_THRESHOLD,
    };
    let sidecar_cfg = OnnxSidecarConfig {
        enabled: args.onnx_guard,
        endpoint: args
            .onnx_endpoint
            .clone()
            .unwrap_or_else(|| DEFAULT_ONNX_ENDPOINT.to_string()),
        threshold,
        ..OnnxSidecarConfig::default()
    };
    let scanner: Arc<dyn PromptInjectionScanner> =
        Arc::new(ScreenInjectionScanner::new(sidecar_cfg)?);

    let (ui_tree_events, _) = broadcast::channel(16);
    Ok(AppState {
        bind_addr,
        token,
        vault,
        approval_gate,
        audit,
        scanner,
        session: None,
        latest_ui_tree: Arc::new(RwLock::new(None)),
        ui_tree_events,
    })
}

async fn attach_device_session(
    args: &ServeArgs,
    state: &AppState,
) -> Result<Arc<ScrcpySession>, String> {
    let adb = AdbClient::discover()?;
    let device = adb.resolve_device(args.serial.as_deref()).await?;
    let server_jar =
        resolve_server_jar(args.scrcpy_server.as_deref(), args.auto_download_server).await?;

    ScrcpySession::start(
        adb,
        device,
        &server_jar.path,
        StreamConfig {
            codec: args.codec.clone(),
            max_fps: args.max_fps,
            max_size: args.max_size,
            bit_rate: args.bit_rate,
        },
        state.vault.clone(),
        state.audit.clone(),
    )
    .await
}

async fn bootstrap_runtime(args: &ServeArgs) -> Result<(AppState, Arc<ScrcpySession>), String> {
    let mut state = build_base_state(args).await?;
    let session = attach_device_session(args, &state).await?;
    state.session = Some(session.clone());
    Ok((state, session))
}

async fn run_serve(args: ServeArgs) -> Result<(), String> {
    let (state, session) = bootstrap_runtime(&args).await?;

    let listener = TcpListener::bind(state.bind_addr)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", state.bind_addr))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect bound address: {e}"))?;

    let status = session.status().await;
    state
        .audit
        .record(
            AuditSeverity::Info,
            "gateway",
            format!("Listening on http://{actual_addr} (HTTP MCP /mcp + 60fps HUD)"),
        )
        .await;

    println!("scrcpy-shield {VERSION}");
    println!("------------------------------------------------------------");
    println!("Bind Address : http://{actual_addr}");
    println!(
        "HUD URL      : http://{actual_addr}/#token={}",
        state.token.as_str()
    );
    println!("MCP HTTP URL : http://{actual_addr}/mcp (Authorization: Bearer <token>)");
    println!("Bearer Token : {}", state.token.as_str());
    println!(
        "Device       : {} ({}, {}x{} {})",
        status.serial,
        status.device_name.as_deref().unwrap_or("Android"),
        status.width,
        status.height,
        status.codec.as_deref().unwrap_or("h264")
    );
    println!(
        "Security     : {} vault rules | {} custom regexes | approval timeout {}s | ONNX slot: joey-zhou/shield-onnx-bi",
        state.vault.rule_count(),
        args.approve_patterns.len(),
        args.approval_timeout_secs
    );
    println!("Press Ctrl+C to stop and cleanly release the ADB tunnel.");
    println!("------------------------------------------------------------");

    let app = build_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("HTTP server error: {e}"))?;

    session.shutdown().await;
    Ok(())
}

async fn run_mcp(args: McpArgs) -> Result<(), String> {
    let mut state = build_base_state(&args.serve).await?;
    let session = match attach_device_session(&args.serve, &state).await {
        Ok(s) => {
            state.session = Some(s.clone());
            Some(s)
        }
        Err(reason) => {
            // Allow stdio MCP introspection (initialize / tools/list) even when no Android device
            // or ADB binary is attached in headless/containerized environments.
            eprintln!(
                "[scrcpy-shield mcp] Standby mode ({reason}); MCP introspection remains active."
            );
            None
        }
    };

    let (hud_shutdown_tx, mut hud_shutdown_rx) = watch::channel(false);

    let hud_handle = if args.enable_hud {
        let listener = TcpListener::bind(state.bind_addr)
            .await
            .map_err(|e| format!("failed to bind companion HUD {}: {e}", state.bind_addr))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect HUD bound address: {e}"))?;

        // All diagnostics go strictly to stderr so stdout remains pure JSON-RPC 2.0 MCP frames.
        eprintln!(
            "[scrcpy-shield mcp] Companion 60fps HUD: http://{actual_addr}/#token={}",
            state.token.as_str()
        );
        eprintln!(
            "[scrcpy-shield mcp] HTTP MCP endpoint : http://{actual_addr}/mcp (Bearer auth required)"
        );

        let app = build_router(state.clone());
        Some(tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = hud_shutdown_rx.changed().await;
                })
                .await;
        }))
    } else {
        eprintln!("[scrcpy-shield mcp] Running in headless stdio mode (--no-hud)");
        None
    };

    let result = run_stdio_server(state).await;
    let _ = hud_shutdown_tx.send(true);
    if let Some(handle) = hud_handle {
        let _ = handle.await;
    }
    if let Some(s) = session {
        s.shutdown().await;
    }
    result
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    eprintln!("\nShutting down scrcpy-shield and cleaning up ADB tunnel...");
}
