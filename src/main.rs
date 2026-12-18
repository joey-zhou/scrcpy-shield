#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{broadcast, RwLock};

use scrcpy_shield::adb::client::AdbClient;
use scrcpy_shield::adb::server_jar::{
    resolve_server_jar, SCRCPY_SERVER_SHA256, SCRCPY_SERVER_VERSION,
};
use scrcpy_shield::cli::{parse_args, print_help, Command, DoctorArgs, ServeArgs, VERSION};
use scrcpy_shield::policy::approval::ApprovalGate;
use scrcpy_shield::policy::audit::{AuditLog, AuditSeverity};
use scrcpy_shield::policy::auth::{validate_bind_addr, BearerToken};
use scrcpy_shield::policy::vault::ProtectedAppVault;
use scrcpy_shield::scanner::{PromptInjectionScanner, ReservedOnnxScanner};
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

    let scanner = ReservedOnnxScanner;
    println!(
        "[INFO] ONNX slot      : {} (active={})",
        scanner.model_id(),
        scanner.is_active()
    );

    Ok(())
}

async fn run_serve(args: ServeArgs) -> Result<(), String> {
    let bind_addr = validate_bind_addr(&args.bind, args.allow_lan)?;
    let token = match args.token {
        Some(custom) => BearerToken::from_user(custom)?,
        None => BearerToken::generate()?,
    };

    let adb = AdbClient::discover()?;
    let device = adb.resolve_device(args.serial.as_deref()).await?;
    let server_jar =
        resolve_server_jar(args.scrcpy_server.as_deref(), args.auto_download_server).await?;

    let vault = ProtectedAppVault::new(&args.extra_protected_packages);
    let approval_gate = ApprovalGate::new(Duration::from_secs(args.approval_timeout_secs));
    let audit = AuditLog::new();
    let scanner: Arc<dyn PromptInjectionScanner> = Arc::new(ReservedOnnxScanner);

    let session = ScrcpySession::start(
        adb,
        device.clone(),
        &server_jar.path,
        StreamConfig {
            codec: args.codec,
            max_fps: args.max_fps,
            max_size: args.max_size,
            bit_rate: args.bit_rate,
        },
        vault.clone(),
        audit.clone(),
    )
    .await?;

    let (ui_tree_events, _) = broadcast::channel(16);
    let state = AppState {
        bind_addr,
        token: token.clone(),
        vault: vault.clone(),
        approval_gate,
        audit: audit.clone(),
        scanner,
        session: Some(session.clone()),
        latest_ui_tree: Arc::new(RwLock::new(None)),
        ui_tree_events,
    };

    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect bound address: {e}"))?;

    let status = session.status().await;
    audit
        .record(
            AuditSeverity::Info,
            "gateway",
            format!("Listening on http://{actual_addr} (Bearer auth enforced)"),
        )
        .await;

    println!("scrcpy-shield {VERSION}");
    println!("------------------------------------------------------------");
    println!("Bind Address : http://{actual_addr}");
    println!(
        "HUD URL      : http://{actual_addr}/#token={}",
        token.as_str()
    );
    println!("Bearer Token : {}", token.as_str());
    println!(
        "Device       : {} ({}, {}x{} {})",
        status.serial,
        status.device_name.as_deref().unwrap_or("Android"),
        status.width,
        status.height,
        status.codec.as_deref().unwrap_or("h264")
    );
    println!(
        "Security     : {} vault rules | approval timeout {}s | ONNX slot: joey-zhou/shield-onnx-bi",
        vault.rule_count(),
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

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    eprintln!("\nShutting down scrcpy-shield and cleaning up ADB tunnel...");
}
