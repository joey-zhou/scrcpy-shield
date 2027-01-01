export interface AdbDevice {
  serial: string;
  state: string;
  model: string | null;
  product: string | null;
  device: string | null;
  allowed?: boolean;
  policy_label?: string | null;
  read_only?: boolean;
  has_policy_override?: boolean;
}

export interface ActiveDevicePolicyView {
  serial: string;
  label: string | null;
  allowed: boolean;
  read_only: boolean;
  vault_rules: number;
  custom_patterns: number;
  approval_timeout_secs: number;
  has_override: boolean;
}

export interface TargetBounds {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface VaultState {
  blocked: boolean;
  foreground_package: string | null;
  foreground_activity: string | null;
  matched_rule: string | null;
  reason: "unknown_foreground_package" | "protected_package_matched" | null;
}

export interface SessionStatus {
  connected: boolean;
  serial: string;
  model: string | null;
  device_name: string | null;
  codec: string | null;
  avc_profile: string | null;
  width: number;
  height: number;
  frames_forwarded: number;
  frames_masked: number;
  bytes_forwarded: number;
  scrcpy_version: string;
  virtual_display: boolean;
  virtual_display_spec: string | null;
  display_id: number | null;
  vd_desktop_mode: boolean;
  isolated_app: string | null;
  vault: VaultState;
}

export interface PendingApprovalView {
  id: string;
  serial?: string | null;
  action: string;
  x: number;
  y: number;
  screen_width: number;
  screen_height: number;
  bounds: TargetBounds | null;
  label: string | null;
  reason: string;
  created_at_ms: number;
  expires_at_ms: number;
}

export interface AuditEntry {
  id: number;
  timestamp_ms: number;
  severity: "info" | "warn" | "block";
  category: string;
  message: string;
}

export interface ScanResult {
  safe: boolean;
  score: number;
  engine: string;
  model_id: string;
  flagged_reason: string | null;
}

export interface UiNode {
  id: number;
  label: string;
  resource_id: string | null;
  class_short: string;
  clickable: boolean;
  scrollable: boolean;
  editable: boolean;
  bounds: TargetBounds;
  center_x: number;
  center_y: number;
  requires_approval: boolean;
  risk_reason: string | null;
  injection_blocked?: boolean;
}

export interface PrunedUiTree {
  total_raw_nodes: number;
  kept_nodes: number;
  reduction_percent: number;
  nodes: UiNode[];
  compact_text: string;
  injection_scan: ScanResult;
}

export interface StatusResponse {
  version: string;
  bind: string;
  vault_rules: number;
  allowed_serials?: string[];
  configured_device_policies?: number;
  active_device_policy?: ActiveDevicePolicyView | null;
  scanner_model_id: string;
  scanner_active: boolean;
  session: SessionStatus | null;
  pending_approvals: PendingApprovalView[];
  recent_audit: AuditEntry[];
}

export interface TouchVisualEvent {
  id: string;
  source: string;
  serial: string;
  kind: "tap" | "long_press" | "swipe";
  phase: "down" | "up";
  x: number;
  y: number;
  x2: number | null;
  y2: number | null;
  screen_width: number;
  screen_height: number;
  down_at_ms: number;
  up_at_ms: number | null;
  duration_ms: number;
  hold_visible_ms: number;
  label: string | null;
}

export type ApprovalEvent =
  | { kind: "requested"; approval: PendingApprovalView }
  | { kind: "resolved"; id: string; status: "allowed" | "denied" | "timed_out"; reason: string };

export type ServerWsEvent =
  | { type: "init"; status: StatusResponse; ui_tree: PrunedUiTree | null }
  | { type: "session_changed"; status: StatusResponse }
  | { type: "vault_changed"; vault: VaultState }
  | { type: "approval"; event: ApprovalEvent }
  | { type: "audit"; entry: AuditEntry }
  | { type: "ui_tree_updated"; ui_tree: PrunedUiTree | null }
  | { type: "touch"; event: TouchVisualEvent };
