use serde::Serialize;

/// Default protected Android package and activity prefixes (Banking, Payment, 2FA, Password Managers, Settings).
pub const DEFAULT_PROTECTED_PREFIXES: &[&str] = &[
    // Payment & digital wallets
    "com.eg.android.AlipayGphone",
    "com.tencent.mm.plugin.wallet",
    "com.tencent.mm.plugin.offline",
    "com.tencent.mm.plugin.remittance",
    "com.unionpay",
    "com.google.android.apps.walletnfcrel",
    "com.paypal.android",
    // Banking apps
    "com.icbc",
    "com.chinamworld.main",
    "com.chinamworld.bocmbci",
    "com.android.bankabc",
    "cmb.pb",
    "com.bankcomm",
    "com.pingan.paces.ccms",
    "com.chase.sig.android",
    "com.wf.wellsfargomobile",
    "com.infonow.bofa",
    "com.citi.mobile",
    "com.revolut.revolut",
    // 2FA authenticators
    "com.google.android.apps.authenticator2",
    "com.azure.authenticator",
    "com.authy.authy",
    "com.duosecurity.duomobile",
    "com.yubico.yubioath",
    "org.fedorahosted.freeotp",
    "com.beemdevelopment.aegis",
    // Password managers
    "com.agilebits.onepassword",
    "com.x8bit.bitwarden",
    "keepass2android",
    "com.lastpass.lpandroid",
    "com.dashlane",
    "com.nordpass",
    // System settings, security & permission dialogs
    "com.android.settings",
    "com.miui.securitycenter",
    "com.huawei.systemmanager",
    "com.coloros.safecenter",
    "com.vivo.permissionmanager",
    "com.samsung.android.lool",
    "com.android.gms.auth",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller",
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
    "com.android.vpndialogs",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForegroundApp {
    pub package: String,
    pub activity: Option<String>,
}

impl ForegroundApp {
    /// Expands shorthand Android activity names like `.Settings` into `com.android.settings.Settings`.
    pub fn expanded_activity(&self) -> Option<String> {
        let act = self.activity.as_deref()?.trim();
        if act.is_empty() {
            return None;
        }
        if act.starts_with('.') {
            Some(format!("{}{}", self.package, act))
        } else {
            Some(act.to_string())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultBlockReason {
    UnknownForegroundPackage,
    ProtectedPackageMatched,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultState {
    pub blocked: bool,
    pub foreground_package: Option<String>,
    pub foreground_activity: Option<String>,
    pub matched_rule: Option<String>,
    pub reason: Option<VaultBlockReason>,
}

impl VaultState {
    pub fn unknown_fail_closed() -> Self {
        Self {
            blocked: true,
            foreground_package: None,
            foreground_activity: None,
            matched_rule: None,
            reason: Some(VaultBlockReason::UnknownForegroundPackage),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProtectedAppVault {
    rules: Vec<String>,
}

impl ProtectedAppVault {
    pub fn new(extra_prefixes: &[String]) -> Self {
        let mut rules: Vec<String> = DEFAULT_PROTECTED_PREFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for prefix in extra_prefixes {
            let trimmed = prefix.trim();
            if !trimmed.is_empty() && !rules.iter().any(|r| r.eq_ignore_ascii_case(trimmed)) {
                rules.push(trimmed.to_string());
            }
        }
        Self { rules }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Fail-closed check: unknown/empty foreground packages and any matched protected prefix are blocked.
    pub fn evaluate(&self, foreground: Option<&ForegroundApp>) -> VaultState {
        let Some(app) = foreground else {
            return VaultState::unknown_fail_closed();
        };

        let pkg = app.package.trim();
        if pkg.is_empty() {
            return VaultState::unknown_fail_closed();
        }

        let expanded_activity = app.expanded_activity();
        for rule in &self.rules {
            if matches_component_prefix(pkg, rule)
                || expanded_activity
                    .as_deref()
                    .is_some_and(|act| matches_component_prefix(act, rule))
            {
                return VaultState {
                    blocked: true,
                    foreground_package: Some(pkg.to_string()),
                    foreground_activity: expanded_activity,
                    matched_rule: Some(rule.clone()),
                    reason: Some(VaultBlockReason::ProtectedPackageMatched),
                };
            }
        }

        VaultState {
            blocked: false,
            foreground_package: Some(pkg.to_string()),
            foreground_activity: expanded_activity,
            matched_rule: None,
            reason: None,
        }
    }
}

/// Matches an Android package or activity name against a prefix on dot/underscore/exact boundaries.
fn matches_component_prefix(target: &str, rule: &str) -> bool {
    let target_l = target.to_ascii_lowercase();
    let rule_l = rule.to_ascii_lowercase();
    if target_l == rule_l {
        return true;
    }
    if let Some(rest) = target_l.strip_prefix(&rule_l) {
        return rest.starts_with('.') || rest.starts_with('_');
    }
    false
}
