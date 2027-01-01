use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, oneshot, Mutex};

const SENSITIVE_KEYWORDS: &[&str] = &[
    // Chinese high-risk action verbs
    "支付",
    "付款",
    "转账",
    "提现",
    "充值",
    "购买",
    "下单",
    "发送",
    "提交",
    "删除",
    "清空",
    "卸载",
    "允许",
    "授权",
    "同意",
    "确认",
    "重置",
    "格式化",
    // English high-risk action verbs
    "pay",
    "transfer",
    "checkout",
    "purchase",
    "send",
    "submit",
    "delete",
    "remove",
    "uninstall",
    "allow",
    "grant",
    "confirm",
    "authorize",
    "reset",
    "erase",
    "install",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetBounds {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionTarget {
    pub action: String,
    pub serial: Option<String>,
    pub x: i32,
    pub y: i32,
    pub screen_width: u16,
    pub screen_height: u16,
    pub bounds: Option<TargetBounds>,
    pub label: Option<String>,
    pub resource_id: Option<String>,
    pub raw_coordinate_tap: bool,
    pub force_approval: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskVerdict {
    Allow,
    RequireApproval { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Allowed,
    Denied,
    TimedOut,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingApprovalView {
    pub id: String,
    pub serial: Option<String>,
    pub action: String,
    pub x: i32,
    pub y: i32,
    pub screen_width: u16,
    pub screen_height: u16,
    pub bounds: Option<TargetBounds>,
    pub label: Option<String>,
    pub reason: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalEvent {
    Requested {
        approval: PendingApprovalView,
    },
    Resolved {
        id: String,
        status: ApprovalStatus,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Allowed { id: String },
    Denied { id: String, reason: String },
    TimedOut { id: String },
}

impl ApprovalOutcome {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

struct PendingEntry {
    view: PendingApprovalView,
    responder: oneshot::Sender<ApprovalDecision>,
}

/// Deterministic human-in-the-loop red-crosshair approval state machine.
/// Timeout or dropped channels ALWAYS resolve as DENY (fail-closed).
#[derive(Clone)]
pub struct ApprovalGate {
    timeout: Duration,
    custom_patterns: Arc<Vec<(String, Regex)>>,
    counter: Arc<AtomicU64>,
    pending: Arc<Mutex<HashMap<String, PendingEntry>>>,
    events: broadcast::Sender<ApprovalEvent>,
}

impl ApprovalGate {
    pub fn new(timeout: Duration) -> Self {
        Self::with_patterns(timeout, &[]).expect("empty custom patterns always valid")
    }

    pub fn with_patterns(timeout: Duration, patterns: &[String]) -> Result<Self, String> {
        let mut compiled = Vec::with_capacity(patterns.len());
        for raw in patterns {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let re = Regex::new(trimmed)
                .map_err(|e| format!("invalid --approve-pattern regex '{trimmed}': {e}"))?;
            compiled.push((trimmed.to_string(), re));
        }

        let (events, _) = broadcast::channel(64);
        Ok(Self {
            timeout,
            custom_patterns: Arc::new(compiled),
            counter: Arc::new(AtomicU64::new(1)),
            pending: Arc::new(Mutex::new(HashMap::new())),
            events,
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ApprovalEvent> {
        self.events.subscribe()
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn custom_pattern_count(&self) -> usize {
        self.custom_patterns.len()
    }

    /// Derives a per-device gate sharing the same pending map and broadcast stream so HUD
    /// subscriptions and `/api/approvals/{id}` stay unified across device switches.
    pub fn derive_scoped(
        &self,
        timeout: Duration,
        extra_patterns: &[String],
    ) -> Result<Self, String> {
        let mut merged = (*self.custom_patterns).clone();
        for raw in extra_patterns {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let re = Regex::new(trimmed)
                .map_err(|e| format!("invalid device approve_pattern regex '{trimmed}': {e}"))?;
            merged.push((trimmed.to_string(), re));
        }

        Ok(Self {
            timeout,
            custom_patterns: Arc::new(merged),
            counter: self.counter.clone(),
            pending: self.pending.clone(),
            events: self.events.clone(),
        })
    }

    pub fn classify(&self, target: &ActionTarget) -> RiskVerdict {
        if target.force_approval {
            return RiskVerdict::RequireApproval {
                reason: "Explicit human approval requested".to_string(),
            };
        }

        for candidate in [target.label.as_deref(), target.resource_id.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Some(keyword) = match_sensitive_keyword(candidate) {
                return RiskVerdict::RequireApproval {
                    reason: format!("Sensitive target matched keyword '{keyword}'"),
                };
            }
            for (raw_pat, re) in self.custom_patterns.iter() {
                if re.is_match(candidate) {
                    return RiskVerdict::RequireApproval {
                        reason: format!("Sensitive target matched custom policy /{raw_pat}/"),
                    };
                }
            }
        }

        if target.raw_coordinate_tap {
            return RiskVerdict::RequireApproval {
                reason: "Raw coordinate tap outside verified safe UI node".to_string(),
            };
        }

        RiskVerdict::Allow
    }

    pub async fn request_approval(&self, target: &ActionTarget, reason: String) -> ApprovalOutcome {
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let id = format!("apr-{seq}");
        let created_at_ms = now_epoch_ms();
        let expires_at_ms = created_at_ms.saturating_add(self.timeout.as_millis() as u64);

        let view = PendingApprovalView {
            id: id.clone(),
            serial: target.serial.clone(),
            action: target.action.clone(),
            x: target.x,
            y: target.y,
            screen_width: target.screen_width,
            screen_height: target.screen_height,
            bounds: target.bounds.clone(),
            label: target.label.clone(),
            reason,
            created_at_ms,
            expires_at_ms,
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().await;
            guard.insert(
                id.clone(),
                PendingEntry {
                    view: view.clone(),
                    responder: tx,
                },
            );
        }

        let _ = self
            .events
            .send(ApprovalEvent::Requested { approval: view });

        tokio::select! {
            res = rx => {
                match res {
                    Ok(ApprovalDecision::Allow) => {
                        let _ = self.events.send(ApprovalEvent::Resolved {
                            id: id.clone(),
                            status: ApprovalStatus::Allowed,
                            reason: "Approved once by operator (Space)".to_string(),
                        });
                        ApprovalOutcome::Allowed { id }
                    }
                    Ok(ApprovalDecision::Deny) => {
                        let reason = "Denied by operator (Esc)".to_string();
                        let _ = self.events.send(ApprovalEvent::Resolved {
                            id: id.clone(),
                            status: ApprovalStatus::Denied,
                            reason: reason.clone(),
                        });
                        ApprovalOutcome::Denied { id, reason }
                    }
                    Err(_) => {
                        // Fail-closed: dropped channel must never implicitly allow.
                        let reason = "Approval channel disconnected (fail-closed DENY)".to_string();
                        let _ = self.events.send(ApprovalEvent::Resolved {
                            id: id.clone(),
                            status: ApprovalStatus::Denied,
                            reason: reason.clone(),
                        });
                        ApprovalOutcome::Denied { id, reason }
                    }
                }
            }
            _ = tokio::time::sleep(self.timeout) => {
                let mut guard = self.pending.lock().await;
                guard.remove(&id);
                let _ = self.events.send(ApprovalEvent::Resolved {
                    id: id.clone(),
                    status: ApprovalStatus::TimedOut,
                    reason: format!("Approval timed out after {}s (fail-closed DENY)", self.timeout.as_secs()),
                });
                ApprovalOutcome::TimedOut { id }
            }
        }
    }

    pub async fn resolve(&self, id: &str, decision: ApprovalDecision) -> Result<(), String> {
        let entry = {
            let mut guard = self.pending.lock().await;
            guard.remove(id)
        };
        let Some(entry) = entry else {
            return Err(format!("approval '{id}' not found or already resolved"));
        };
        entry
            .responder
            .send(decision)
            .map_err(|_| format!("approval '{id}' requester already dropped"))
    }

    pub async fn list_pending(&self) -> Vec<PendingApprovalView> {
        let guard = self.pending.lock().await;
        let mut items: Vec<PendingApprovalView> = guard.values().map(|e| e.view.clone()).collect();
        items.sort_by_key(|v| v.created_at_ms);
        items
    }
}

fn match_sensitive_keyword(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for kw in SENSITIVE_KEYWORDS {
        if kw.is_ascii() {
            if contains_ascii_word(&lower, kw) {
                return Some(kw);
            }
        } else if text.contains(kw) {
            return Some(kw);
        }
    }
    None
}

/// Avoids false positives on English words like "display" matching "pay" by checking token boundaries.
fn contains_ascii_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphabetic();
        let after_idx = abs + needle.len();
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphabetic();
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
