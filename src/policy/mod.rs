pub mod approval;
pub mod audit;
pub mod auth;
pub mod config;
pub mod uri;
pub mod vault;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::approval::{
        ActionTarget, ApprovalDecision, ApprovalGate, ApprovalOutcome, RiskVerdict,
    };
    use super::auth::{validate_bind_addr, BearerToken};
    use super::config::{merge_policy_into_args, parse_policy_toml, STARTER_POLICY_TOML};
    use super::uri::validate_open_url;
    use super::vault::{ForegroundApp, ProtectedAppVault, VaultBlockReason};
    use crate::cli::ServeArgs;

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
}
