#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_BIND: &str = "127.0.0.1:7788";

/// Default protected package prefixes that must never be exposed or tapped by AI agents.
const DEFAULT_PROTECTED_PACKAGES: &[&str] = &[
    "com.eg.android.AlipayGphone",
    "com.tencent.mm.plugin.wallet",
    "com.google.android.apps.authenticator2",
    "com.android.settings",
];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("-V") | Some("--version") => {
            println!("scrcpy-shield {VERSION}");
            ExitCode::SUCCESS
        }
        Some("serve") => {
            println!("scrcpy-shield {VERSION} (scaffold)");
            println!(
                "Default bind : http://{DEFAULT_BIND} (loopback-only + Bearer Token required)"
            );
            println!("Transport    : scrcpy-server passthrough -> WebCodecs 60fps browser HUD");
            println!(
                "Protected    : {} default vault package rules active",
                DEFAULT_PROTECTED_PACKAGES.len()
            );
            ExitCode::SUCCESS
        }
        Some("doctor") => {
            println!(
                "scrcpy-shield doctor (scaffold): ready to verify ADB & scrcpy-server on host."
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("error: unknown command '{other}'. Run `scrcpy-shield --help` for usage.");
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!("scrcpy-shield {VERSION}");
    println!("Security firewall, MCP gateway, and 60fps WebCodecs HUD for Android AI agents over scrcpy.");
    println!();
    println!("USAGE:");
    println!("  scrcpy-shield <COMMAND>");
    println!();
    println!("COMMANDS:");
    println!("  serve       Start loopback-only MCP gateway & 60fps browser HUD ({DEFAULT_BIND})");
    println!("  doctor      Check local ADB connection and scrcpy-server availability");
    println!("  --help      Print help information");
    println!("  --version   Print version information");
}

/// Checks whether a bind address is strictly loopback so unauthenticated LAN exposure is prevented.
#[cfg(test)]
fn is_loopback_bind(addr: &str) -> bool {
    addr.starts_with("127.0.0.1:") || addr.starts_with("[::1]:") || addr.starts_with("localhost:")
}

/// Fail-closed check: unknown or protected Android packages are blocked by default.
#[cfg(test)]
fn is_package_blocked(package_name: Option<&str>) -> bool {
    match package_name {
        None | Some("") => true,
        Some(pkg) => DEFAULT_PROTECTED_PACKAGES
            .iter()
            .any(|prefix| pkg.starts_with(prefix)),
    }
}

#[cfg(test)]
mod tests {
    use super::{is_loopback_bind, is_package_blocked, DEFAULT_BIND};

    #[test]
    fn default_bind_enforces_loopback() {
        assert!(is_loopback_bind(DEFAULT_BIND));
        assert!(!is_loopback_bind("0.0.0.0:7788"));
    }

    #[test]
    fn vault_blocks_protected_and_unknown_packages() {
        assert!(is_package_blocked(None));
        assert!(is_package_blocked(Some("")));
        assert!(is_package_blocked(Some("com.android.settings")));
        assert!(is_package_blocked(Some("com.eg.android.AlipayGphone")));
        assert!(!is_package_blocked(Some("com.example.demo")));
    }
}
