use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::Serialize;
use tokio::sync::{broadcast, Mutex};

use crate::policy::approval::now_epoch_ms;

const MAX_AUDIT_ENTRIES: usize = 200;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Info,
    Warn,
    Block,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub severity: AuditSeverity,
    pub category: String,
    pub message: String,
}

#[derive(Clone)]
pub struct AuditLog {
    next_id: Arc<AtomicU64>,
    entries: Arc<Mutex<VecDeque<AuditEntry>>>,
    tx: broadcast::Sender<AuditEntry>,
}

impl AuditLog {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(128);
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            entries: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_AUDIT_ENTRIES))),
            tx,
        }
    }

    pub async fn record(
        &self,
        severity: AuditSeverity,
        category: &str,
        message: impl Into<String>,
    ) -> AuditEntry {
        let entry = AuditEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: now_epoch_ms(),
            severity,
            category: category.to_string(),
            message: message.into(),
        };
        {
            let mut guard = self.entries.lock().await;
            if guard.len() >= MAX_AUDIT_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.tx.send(entry.clone());
        entry
    }

    pub async fn recent(&self) -> Vec<AuditEntry> {
        let guard = self.entries.lock().await;
        guard.iter().cloned().collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AuditEntry> {
        self.tx.subscribe()
    }
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new()
    }
}
