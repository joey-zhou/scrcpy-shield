pub mod approval;
pub mod audit;
pub mod auth;
pub mod config;
pub mod device;
pub mod uri;
pub mod vault;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::approval::{
        ActionTarget, ApprovalDecision, ApprovalGate, ApprovalOutcome, RiskVerdict,
    };
    use super::auth::{validate_bind_addr, BearerToken};
    use super::config::{merge_policy_into_args, parse_policy_toml, STARTER_POLICY_TOML};
    use super::device::{
        pick_device_from_list, validate_device_serial, DevicePolicyRegistry, DevicePolicySection,
    };
    use super::uri::validate_open_url;
    use super::vault::{ForegroundApp, ProtectedAppVault, VaultBlockReason};
    use crate::adb::client::AdbDevice;
    use crate::cli::{parse_args, Command, ServeArgs};
    use crate::scrcpy::session::StreamConfig;

    #[test]
    fn loopback_bind_and_bearer_auth_invariants() {
        assert!(validate_bind_addr("127.0.0.1:7788", false).is_ok());
        assert!(validate_bind_addr("localhost:7788", false).is_ok());
        assert!(validate_bind_addr("[::1]:7788", false).is_ok());
        assert!(validate_bind_addr("0.0.0.0:7788", false).is_err());
        assert!(validate_bind_addr("192.168.1.50:7788", false).is_err());
        assert!(validate_bind_addr("0.0.0.0:7788", true).is_ok());

        let token = BearerToken::generate().expect("random 32-byte token");
        assert_eq!(token.as_str().len(), 64);
        assert!(token.verify(token.as_str()));
        assert!(!token.verify("wrong-token"));
        assert!(token.verify_authorization_header(Some(&format!("Bearer {}", token.as_str()))));
        assert!(!token.verify_authorization_header(Some(token.as_str())));
        assert!(!token.verify_authorization_header(None));
        assert!(BearerToken::from_user("too-short".to_string()).is_err());
    }

    #[test]
    fn protected_app_vault_is_fail_closed() {
        let vault = ProtectedAppVault::new(&["com.custom.secret".to_string()]);

        let unknown = vault.evaluate(None);
        assert!(unknown.blocked);
        assert_eq!(
            unknown.reason,
            Some(VaultBlockReason::UnknownForegroundPackage)
        );

        let empty = vault.evaluate(Some(&ForegroundApp {
            package: "   ".to_string(),
            activity: None,
        }));
        assert!(empty.blocked);

        let settings = vault.evaluate(Some(&ForegroundApp {
            package: "com.android.settings".to_string(),
            activity: Some(".Settings".to_string()),
        }));
        assert!(settings.blocked);

        let alipay = vault.evaluate(Some(&ForegroundApp {
            package: "com.eg.android.AlipayGphone".to_string(),
            activity: None,
        }));
        assert!(alipay.blocked);

        // WeChat Pay activity inside com.tencent.mm is blocked while normal chat stays open.
        let wx_pay = vault.evaluate(Some(&ForegroundApp {
            package: "com.tencent.mm".to_string(),
            activity: Some(".plugin.wallet_core.ui.WalletCheckPwdUI".to_string()),
        }));
        assert!(wx_pay.blocked);

        let wx_chat = vault.evaluate(Some(&ForegroundApp {
            package: "com.tencent.mm".to_string(),
            activity: Some(".ui.LauncherUI".to_string()),
        }));
        assert!(!wx_chat.blocked);

        let custom = vault.evaluate(Some(&ForegroundApp {
            package: "com.custom.secret.vault".to_string(),
            activity: None,
        }));
        assert!(custom.blocked);
    }

    #[test]
    fn intent_uri_allowlist_blocks_bypass_attempts() {
        assert!(validate_open_url("https://github.com/joey-zhou/scrcpy-shield").is_ok());
        assert!(validate_open_url("http://127.0.0.1:8080/health?ok=1").is_ok());

        for blocked in [
            "",
            "tel:10086",
            "tel:*#06#",
            "sms:12345",
            "file:///etc/passwd",
            "content://contacts/people/1",
            "intent:#Intent;scheme=tel;end",
            "javascript:alert(1)",
            "https://example.com;rm -rf /",
            "https://example.com/a b",
            "https://example.com\nwhoami",
            "https:///no-host",
            "http://user@evil.test",
            "http://*#06#",
        ] {
            assert!(
                validate_open_url(blocked).is_err(),
                "expected URI to be blocked: {blocked}"
            );
        }
    }

    #[tokio::test]
    async fn approval_gate_classifies_risk_and_denies_on_timeout_or_esc() {
        let gate = ApprovalGate::new(Duration::from_millis(80));

        let safe_target = ActionTarget {
            action: "tap_node".to_string(),
            serial: Some("LAB-01".to_string()),
            x: 100,
            y: 200,
            screen_width: 1080,
            screen_height: 1920,
            bounds: None,
            label: Some("Display Settings Info".to_string()),
            resource_id: Some("com.demo:id/display_btn".to_string()),
            raw_coordinate_tap: false,
            force_approval: false,
        };
        assert_eq!(gate.classify(&safe_target), RiskVerdict::Allow);

        let risky_target = ActionTarget {
            label: Some("立即支付 ¥99".to_string()),
            ..safe_target.clone()
        };
        assert!(matches!(
            gate.classify(&risky_target),
            RiskVerdict::RequireApproval { .. }
        ));

        // Custom regex policy triggers approval on domain-specific labels/IDs.
        let custom_gate = ApprovalGate::with_patterns(
            Duration::from_secs(5),
            &["(?i)export_key|导出私钥".to_string()],
        )
        .expect("valid regex");
        let custom_target = ActionTarget {
            label: Some("点击导出私钥".to_string()),
            ..safe_target.clone()
        };
        assert!(matches!(
            custom_gate.classify(&custom_target),
            RiskVerdict::RequireApproval { .. }
        ));
        assert!(
            ApprovalGate::with_patterns(Duration::from_secs(5), &["[unclosed".to_string()])
                .is_err()
        );

        // Timeout must fail closed (DENY).
        let timed_out = gate
            .request_approval(&risky_target, "sensitive".to_string())
            .await;
        assert!(matches!(timed_out, ApprovalOutcome::TimedOut { .. }));
        assert!(!timed_out.is_allowed());
        assert!(gate.list_pending().await.is_empty());

        // Explicit Esc (Deny) and Space (Allow) resolution.
        let gate_long = ApprovalGate::new(Duration::from_secs(5));
        let gate_clone = gate_long.clone();
        let target_clone = risky_target.clone();
        let task = tokio::spawn(async move {
            gate_clone
                .request_approval(&target_clone, "sensitive".to_string())
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let pending = gate_long.list_pending().await;
        assert_eq!(pending.len(), 1);
        gate_long
            .resolve(&pending[0].id, ApprovalDecision::Deny)
            .await
            .expect("resolve deny");
        let denied = task.await.expect("join deny task");
        assert!(matches!(denied, ApprovalOutcome::Denied { .. }));
        assert!(!denied.is_allowed());

        let gate_clone2 = gate_long.clone();
        let task2 = tokio::spawn(async move {
            gate_clone2
                .request_approval(&risky_target, "sensitive".to_string())
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let pending2 = gate_long.list_pending().await;
        assert_eq!(pending2.len(), 1);
        gate_long
            .resolve(&pending2[0].id, ApprovalDecision::Allow)
            .await
            .expect("resolve allow");
        let allowed = task2.await.expect("join allow task");
        assert!(allowed.is_allowed());

        // Policy TOML starter & merge precedence (CLI overrides file).
        assert!(parse_policy_toml(STARTER_POLICY_TOML).is_ok());
        let custom_policy = parse_policy_toml(
            r#"
            approval_timeout_secs = 15
            virtual_display = "1080x1920/240"
            start_app = "com.example.sandbox"
            vd_desktop_mode = true
            extra_protected_packages = ["com.corp.vault"]
            approve_patterns = ["(?i)wire"]
            [onnx]
            enabled = true
            threshold = 0.9
            "#,
        )
        .expect("parse custom policy");
        let mut cli_args = ServeArgs::default();
        merge_policy_into_args(&custom_policy, &mut cli_args);
        assert_eq!(cli_args.approval_timeout_secs, 15);
        assert_eq!(cli_args.virtual_display.as_deref(), Some("1080x1920/240"));
        assert_eq!(cli_args.start_app.as_deref(), Some("com.example.sandbox"));
        assert!(cli_args.vd_desktop_mode);
        assert!(cli_args.onnx_guard);
        assert_eq!(cli_args.extra_protected_packages, vec!["com.corp.vault"]);
        assert_eq!(cli_args.approve_patterns, vec!["(?i)wire"]);

        // Explicit CLI --virtual-display overrides policy.toml.
        let mut override_args = ServeArgs {
            virtual_display: Some("720x1280/160".to_string()),
            ..ServeArgs::default()
        };
        merge_policy_into_args(&custom_policy, &mut override_args);
        assert_eq!(
            override_args.virtual_display.as_deref(),
            Some("720x1280/160")
        );
    }

    #[test]
    fn device_allowlist_and_per_device_policies_fail_closed() {
        let devices = vec![
            AdbDevice {
                serial: "PERSONAL-MAIN".to_string(),
                state: "device".to_string(),
                model: Some("Pixel9".to_string()),
                product: None,
                device: None,
            },
            AdbDevice {
                serial: "LAB-TEST-01".to_string(),
                state: "device".to_string(),
                model: Some("Pixel7".to_string()),
                product: None,
                device: None,
            },
        ];

        // Unrestricted default picks first online device.
        assert_eq!(
            pick_device_from_list(&devices, None, None).unwrap().serial,
            "PERSONAL-MAIN"
        );

        // With allowlist active, auto-selection skips the unauthorized personal phone.
        let allowed = vec!["LAB-TEST-01".to_string()];
        assert_eq!(
            pick_device_from_list(&devices, None, Some(&allowed))
                .unwrap()
                .serial,
            "LAB-TEST-01"
        );
        // Explicit unauthorized serial fails closed even before matching.
        assert!(pick_device_from_list(&devices, Some("PERSONAL-MAIN"), Some(&allowed)).is_err());
        assert!(pick_device_from_list(&[], Some("PERSONAL-MAIN"), Some(&allowed)).is_err());
        // No matching online devices fails closed.
        assert!(pick_device_from_list(&devices[..1], None, Some(&allowed)).is_err());

        for bad in ["", "   ", "-s", "abc def", "a;id"] {
            assert!(validate_device_serial(bad).is_err(), "expected err: {bad}");
        }

        let mut sections = BTreeMap::new();
        sections.insert(
            "LAB-TEST-01".to_string(),
            DevicePolicySection {
                label: Some("CI Phone".to_string()),
                virtual_display: Some("720x1280/160".to_string()),
                approval_timeout_secs: Some(12),
                extra_protected_packages: vec!["com.corp.secret".to_string()],
                approve_patterns: vec!["(?i)deploy".to_string()],
                read_only: Some(true),
                ..DevicePolicySection::default()
            },
        );
        let registry = DevicePolicyRegistry::new(
            &allowed,
            &sections,
            &["com.base.vault".to_string()],
            ProtectedAppVault::new(&["com.base.vault".to_string()]),
            ApprovalGate::new(Duration::from_secs(30)),
            StreamConfig::default(),
            0,
            30,
        )
        .expect("build registry");

        assert!(registry.is_allowed("LAB-TEST-01"));
        assert!(!registry.is_allowed("PERSONAL-MAIN"));
        assert!(!registry.is_allowed(""));
        assert!(registry.check_allowed("PERSONAL-MAIN").is_err());

        let bound = registry.binding_for("LAB-TEST-01");
        assert!(bound.has_override);
        assert!(bound.read_only);
        assert_eq!(bound.label.as_deref(), Some("CI Phone"));
        assert_eq!(bound.approval_timeout_secs, 12);
        assert_eq!(
            bound.stream_config.virtual_display.as_deref(),
            Some("720x1280/160")
        );
        assert!(
            bound
                .vault
                .evaluate(Some(&ForegroundApp {
                    package: "com.corp.secret".to_string(),
                    activity: None,
                }))
                .blocked
        );
        assert!(
            bound
                .vault
                .evaluate(Some(&ForegroundApp {
                    package: "com.base.vault".to_string(),
                    activity: None,
                }))
                .blocked
        );
        assert!(matches!(
            bound.approval_gate.classify(&ActionTarget {
                action: "tap_node".to_string(),
                serial: Some("LAB-TEST-01".to_string()),
                x: 10,
                y: 20,
                screen_width: 720,
                screen_height: 1280,
                bounds: None,
                label: Some("Deploy Staging".to_string()),
                resource_id: None,
                raw_coordinate_tap: false,
                force_approval: false,
            }),
            RiskVerdict::RequireApproval { .. }
        ));

        // CLI --allow-serial overrides policy.toml allowed_serials.
        let parsed = parse_policy_toml(
            r#"
            allowed_serials = ["LAB-TEST-01"]
            [devices."LAB-TEST-01"]
            read_only = true
            "#,
        )
        .expect("parse device policy toml");
        assert_eq!(parsed.allowed_serials, vec!["LAB-TEST-01"]);
        assert_eq!(parsed.devices["LAB-TEST-01"].read_only, Some(true));

        let mut inherited = ServeArgs::default();
        merge_policy_into_args(&parsed, &mut inherited);
        assert_eq!(inherited.allowed_serials, vec!["LAB-TEST-01"]);

        let cmd = parse_args(["mcp", "--allow-serial", "OVERRIDE-01"]).expect("parse cli");
        let Command::Mcp(mut mcp_args) = cmd else {
            panic!("expected mcp command");
        };
        merge_policy_into_args(&parsed, &mut mcp_args.serve);
        assert_eq!(mcp_args.serve.allowed_serials, vec!["OVERRIDE-01"]);
    }
}
