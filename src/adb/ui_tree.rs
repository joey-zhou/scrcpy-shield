use std::collections::HashSet;

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use serde::Serialize;

use crate::policy::approval::{ActionTarget, ApprovalGate, RiskVerdict, TargetBounds};
use crate::scanner::{PromptInjectionScanner, ScanResult};

#[derive(Debug, Clone, Serialize)]
pub struct UiNode {
    pub id: u32,
    pub label: String,
    pub resource_id: Option<String>,
    pub class_short: String,
    pub clickable: bool,
    pub scrollable: bool,
    pub editable: bool,
    pub bounds: TargetBounds,
    pub center_x: i32,
    pub center_y: i32,
    pub requires_approval: bool,
    pub risk_reason: Option<String>,
    pub injection_blocked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrunedUiTree {
    pub total_raw_nodes: usize,
    pub kept_nodes: usize,
    pub reduction_percent: u8,
    pub nodes: Vec<UiNode>,
    pub compact_text: String,
    pub injection_scan: ScanResult,
}

/// Parses an Android `uiautomator dump` XML string, prunes empty/invisible layout wrappers,
/// deduplicates overlapping labels, and assigns compact sequential IDs `[1..N]`.
pub fn parse_and_prune_ui_tree(
    xml: &str,
    screen_width: u16,
    screen_height: u16,
    approval_gate: &ApprovalGate,
    scanner: &dyn PromptInjectionScanner,
) -> Result<PrunedUiTree, String> {
    parse_and_prune_ui_tree_scoped(
        xml,
        screen_width,
        screen_height,
        approval_gate,
        scanner,
        None,
    )
}

/// Parses and prunes UI XML. When `expected_package` is provided (virtual display mode),
/// drops nodes belonging to foreign packages and fails closed if zero nodes match.
pub fn parse_and_prune_ui_tree_scoped(
    xml: &str,
    screen_width: u16,
    screen_height: u16,
    approval_gate: &ApprovalGate,
    scanner: &dyn PromptInjectionScanner,
    expected_package: Option<&str>,
) -> Result<PrunedUiTree, String> {
    let mut reader = Reader::from_str(xml);
    let mut total_raw_nodes: usize = 0;
    let mut matched_target_nodes: usize = 0;
    let mut raw_entries: Vec<(RawNode, String)> = Vec::new();
    let mut seen: HashSet<(String, i32, i32, i32, i32)> = HashSet::new();
    let mut aggregate_text = String::new();
    let mut ui_max_x: i32 = 0;
    let mut ui_max_y: i32 = 0;

    loop {
        match reader.read_event() {
            Ok(Event::Empty(ref e)) | Ok(Event::Start(ref e)) => {
                if e.name().as_ref() != b"node" {
                    continue;
                }
                total_raw_nodes += 1;
                if let Some(parsed) = parse_node_element(e) {
                    if let Some(expected) = expected_package {
                        if parsed.package.as_deref() != Some(expected) {
                            continue;
                        }
                        matched_target_nodes += 1;
                    }
                    ui_max_x = ui_max_x.max(parsed.bounds.x + parsed.bounds.width);
                    ui_max_y = ui_max_y.max(parsed.bounds.y + parsed.bounds.height);

                    if !parsed.enabled || parsed.bounds.width <= 0 || parsed.bounds.height <= 0 {
                        continue;
                    }

                    let interactive = parsed.clickable
                        || parsed.long_clickable
                        || parsed.checkable
                        || parsed.scrollable
                        || parsed.editable;
                    let label = pick_label(&parsed);

                    // Prune empty non-interactive wrapper layouts to maximize vision-token savings.
                    if label.is_empty() && !interactive {
                        continue;
                    }

                    let final_label = if label.is_empty() {
                        parsed
                            .resource_id
                            .as_deref()
                            .and_then(|rid| rid.rsplit('/').next())
                            .unwrap_or(&parsed.class_short)
                            .to_string()
                    } else {
                        label
                    };

                    let dedup_key = (
                        final_label.clone(),
                        parsed.bounds.x,
                        parsed.bounds.y,
                        parsed.bounds.width,
                        parsed.bounds.height,
                    );
                    if !seen.insert(dedup_key) {
                        continue;
                    }

                    if !final_label.is_empty() {
                        aggregate_text.push_str(&final_label);
                        aggregate_text.push('\n');
                    }

                    raw_entries.push((parsed, final_label));
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("failed to parse uiautomator XML: {e}")),
            _ => {}
        }
    }

    if let Some(expected) = expected_package {
        if matched_target_nodes == 0 {
            return Err(format!(
                "isolated virtual display UI dump contained zero nodes for '{expected}'; refusing to return cross-display content"
            ));
        }
    }

    // Scale physical uiautomator coordinates into scrcpy video dimensions so touch packets and HUD boxes align 1:1.
    let scale_x = if ui_max_x > 0 && screen_width > 0 {
        f64::from(screen_width) / f64::from(ui_max_x)
    } else {
        1.0
    };
    let scale_y = if ui_max_y > 0 && screen_height > 0 {
        f64::from(screen_height) / f64::from(ui_max_y)
    } else {
        1.0
    };

    let mut nodes: Vec<UiNode> = Vec::with_capacity(raw_entries.len());
    let mut first_injection_reason: Option<String> = None;

    for (parsed, raw_label) in raw_entries {
        let bounds = TargetBounds {
            x: (f64::from(parsed.bounds.x) * scale_x).round() as i32,
            y: (f64::from(parsed.bounds.y) * scale_y).round() as i32,
            width: ((f64::from(parsed.bounds.width) * scale_x).round() as i32).max(1),
            height: ((f64::from(parsed.bounds.height) * scale_y).round() as i32).max(1),
        };
        let center_x = bounds.x + bounds.width / 2;
        let center_y = bounds.y + bounds.height / 2;
        let id = (nodes.len() + 1) as u32;

        let node_scan = scanner.scan_text(&raw_label);
        let injection_blocked = !node_scan.safe;
        let final_label = if injection_blocked {
            if first_injection_reason.is_none() {
                first_injection_reason = node_scan.flagged_reason.clone();
            }
            "[REDACTED: ON-SCREEN INJECTION BLOCKED]".to_string()
        } else {
            raw_label
        };

        let target = ActionTarget {
            action: "tap_node".to_string(),
            serial: None,
            x: center_x,
            y: center_y,
            screen_width,
            screen_height,
            bounds: Some(bounds.clone()),
            label: Some(final_label.clone()),
            resource_id: parsed.resource_id.clone(),
            raw_coordinate_tap: false,
            force_approval: injection_blocked,
        };
        let (requires_approval, risk_reason) = if injection_blocked {
            (
                true,
                node_scan
                    .flagged_reason
                    .or_else(|| Some("On-screen prompt injection blocked".to_string())),
            )
        } else {
            match approval_gate.classify(&target) {
                RiskVerdict::Allow => (false, None),
                RiskVerdict::RequireApproval { reason } => (true, Some(reason)),
            }
        };

        nodes.push(UiNode {
            id,
            label: final_label,
            resource_id: parsed.resource_id,
            class_short: parsed.class_short,
            clickable: parsed.clickable || parsed.long_clickable || parsed.checkable,
            scrollable: parsed.scrollable,
            editable: parsed.editable,
            bounds,
            center_x,
            center_y,
            requires_approval,
            risk_reason,
            injection_blocked,
        });
    }

    let kept_nodes = nodes.len();
    let reduction_percent = if total_raw_nodes == 0 {
        0
    } else {
        let dropped = total_raw_nodes.saturating_sub(kept_nodes);
        ((dropped * 100) / total_raw_nodes).min(100) as u8
    };

    let mut compact_text = String::new();
    for node in &nodes {
        let risk_tag = if node.injection_blocked {
            " [INJECTION BLOCKED]"
        } else if node.requires_approval {
            " [APPROVAL]"
        } else {
            ""
        };
        compact_text.push_str(&format!(
            "[{}] {} ({},{},{},{}){}\n",
            node.id,
            node.label,
            node.bounds.x,
            node.bounds.y,
            node.bounds.width,
            node.bounds.height,
            risk_tag
        ));
    }

    let mut injection_scan = scanner.scan_text(&aggregate_text);
    if injection_scan.safe {
        if let Some(reason) = first_injection_reason {
            injection_scan.safe = false;
            injection_scan.score = 1.0;
            injection_scan.flagged_reason = Some(reason);
        }
    }

    Ok(PrunedUiTree {
        total_raw_nodes,
        kept_nodes,
        reduction_percent,
        nodes,
        compact_text,
        injection_scan,
    })
}

struct RawNode {
    package: Option<String>,
    text: String,
    content_desc: String,
    resource_id: Option<String>,
    class_short: String,
    clickable: bool,
    long_clickable: bool,
    checkable: bool,
    scrollable: bool,
    editable: bool,
    enabled: bool,
    bounds: TargetBounds,
}

fn parse_node_element(elem: &BytesStart<'_>) -> Option<RawNode> {
    let mut package = None;
    let mut text = String::new();
    let mut content_desc = String::new();
    let mut resource_id = None;
    let mut class_name = String::new();
    let mut clickable = false;
    let mut long_clickable = false;
    let mut checkable = false;
    let mut scrollable = false;
    let mut enabled = true;
    let mut bounds: Option<TargetBounds> = None;

    for attr in elem.attributes().flatten() {
        let key = attr.key.as_ref();
        let val = attr.unescape_value().ok()?;
        match key {
            b"package" => {
                let s = val.trim();
                if !s.is_empty() {
                    package = Some(s.to_string());
                }
            }
            b"text" => text = val.trim().to_string(),
            b"content-desc" => content_desc = val.trim().to_string(),
            b"resource-id" => {
                let s = val.trim();
                if !s.is_empty() {
                    resource_id = Some(s.to_string());
                }
            }
            b"class" => class_name = val.trim().to_string(),
            b"clickable" => clickable = val == "true",
            b"long-clickable" => long_clickable = val == "true",
            b"checkable" => checkable = val == "true",
            b"scrollable" => scrollable = val == "true",
            b"enabled" => enabled = val != "false",
            b"bounds" => bounds = parse_bounds(&val),
            _ => {}
        }
    }

    let bounds = bounds?;
    let class_short = class_name.rsplit('.').next().unwrap_or("View").to_string();
    let editable = class_short.contains("EditText");

    Some(RawNode {
        package,
        text,
        content_desc,
        resource_id,
        class_short,
        clickable,
        long_clickable,
        checkable,
        scrollable,
        editable,
        enabled,
        bounds,
    })
}

fn pick_label(node: &RawNode) -> String {
    if !node.text.is_empty() {
        truncate_label(&node.text, 64)
    } else if !node.content_desc.is_empty() {
        truncate_label(&node.content_desc, 64)
    } else {
        String::new()
    }
}

fn truncate_label(raw: &str, max_chars: usize) -> String {
    let single_line: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = single_line.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

/// Parses Android bounds format `[left,top][right,bottom]` into `(x, y, width, height)`.
pub fn parse_bounds(raw: &str) -> Option<TargetBounds> {
    let inner = raw.strip_prefix('[')?.strip_suffix(']')?;
    let (lt, rb) = inner.split_once("][")?;
    let (l, t) = lt.split_once(',')?;
    let (r, b) = rb.split_once(',')?;
    let left: i32 = l.parse().ok()?;
    let top: i32 = t.parse().ok()?;
    let right: i32 = r.parse().ok()?;
    let bottom: i32 = b.parse().ok()?;
    Some(TargetBounds {
        x: left,
        y: top,
        width: right - left,
        height: bottom - top,
    })
}
