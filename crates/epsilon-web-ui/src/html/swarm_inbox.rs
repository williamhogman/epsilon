//! Full-width center workspaces and on-demand modals replacing the retired
//! right-hand inspector sidebar (`#235`, `[D72]`, `[D78]`, `[D83]`, ADR 0021):
//! - Global mesh-wide Attention Inbox (`render_inbox_canvas`) consuming canonical
//!   `epsilon_proto::InboxProjectionSnapshot`
//! - First-class Swarm Board center tab (`render_swarm_board_canvas`)
//! - First-class Swarm Agents center tab (`render_swarm_agents_canvas`)
//! - On-demand "Branches" visual session timeline modal (`render_branches_modal`)
//! - On-demand Background Tasks log modal (`render_tasks_modal`)

use std::fmt::Write as _;

use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, InboxItemKind, InboxProjectionItem, InboxTier, MemberState,
    PeerId, TaskState,
};

use crate::html::{
    approval_status_badge, escape_html, is_urgent_board_body, member_dot_class, member_state_label,
    trust_tier_class, trust_tier_label,
};
use crate::icons;
use crate::markdown::{push_escaped, render_markdown};
use crate::state::{WebCardKind, WebCardStatus, WebCardView, WebUiState, truncate_single_line};
use crate::transport::InboxFilter;

const SNOOZE_1H_MS: u64 = 3_600_000;
const SNOOZE_4H_MS: u64 = 14_400_000;
const SNOOZE_TOMORROW_MS: u64 = 86_400_000;

const fn depth_class(depth: usize) -> &'static str {
    match depth {
        0 => "eps-depth-0",
        1 => "eps-depth-1",
        2 => "eps-depth-2",
        3 => "eps-depth-3",
        _ => "eps-depth-deep",
    }
}

fn is_raw_hex_peer_id(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn human_remote_node_label<'a>(state: &'a WebUiState, peer: &PeerId) -> Option<&'a str> {
    if let Some(lbl) = state.peer_labels.get(peer) {
        let trimmed = lbl.trim();
        if !trimmed.is_empty() && !is_raw_hex_peer_id(trimmed) {
            return Some(trimmed);
        }
    }
    if let Some(node) = state.mesh_nodes.iter().find(|n| &n.peer_id == peer) {
        let trimmed = node.label.trim();
        if !trimmed.is_empty() && !is_raw_hex_peer_id(trimmed) {
            return Some(trimmed);
        }
    }
    None
}

fn human_item_node_label<'a>(
    state: &'a WebUiState,
    item: &'a InboxProjectionItem,
) -> Option<&'a str> {
    if let Some(lbl) = item.node_label.as_deref().map(str::trim)
        && !lbl.is_empty()
        && !is_raw_hex_peer_id(lbl)
    {
        return Some(lbl);
    }
    if let Some(peer) = &item.peer_id {
        return human_remote_node_label(state, peer);
    }
    None
}

fn looks_like_markdown_report(body: &str) -> bool {
    body.contains('\n')
        || body.contains("```")
        || body.contains("**")
        || body.starts_with("# ")
        || body.starts_with("## ")
        || body.starts_with("- ")
}

fn format_duration_ms(ms: u64) -> String {
    let secs = ms / 1_000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3_600, (secs % 3_600) / 60)
    }
}

fn role_badge_display(kind_badge: &str) -> (&'static str, &'static str) {
    match kind_badge {
        "user" => ("User", "eps-role-user"),
        "assistant" => ("Assistant", "eps-role-assistant"),
        "tool" | "result" => ("Tool", "eps-role-tool"),
        "compact" => ("Compaction", "eps-role-compact"),
        "branch" => ("Branch", "eps-role-branch"),
        "model" => ("Model", "eps-role-meta"),
        "notice" => ("System", "eps-role-meta"),
        "cancelled" => ("Cancelled", "eps-role-warn"),
        _ => ("Session", "eps-role-meta"),
    }
}

// -----------------------------------------------------------------------------
// 1. Full-Width Center Workspace: Global Attention Inbox (Canonical Projection)
// -----------------------------------------------------------------------------

pub(crate) fn render_inbox_canvas(state: &WebUiState, out: &mut String) {
    out.push_str(
        r#"<div class="eps-scroll-area eps-center-scroll" data-scroll-key="inbox"><main class="eps-center-main eps-inbox-canvas">"#,
    );
    out.push_str(r#"<section class="eps-panel eps-inbox" aria-label="Attention Inbox">"#);

    // Top bar: title, open count, offline peer pills, Pair Mobile, Refresh
    out.push_str(r#"<div class="eps-center-head"><div class="eps-panel-title-group"><h2>Attention Inbox</h2>"#);
    let open_count = state.inbox_projection.counts.all_open();
    if open_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-warn eps-tabular">{open_count} open</span>"#
        );
    }
    let snoozed_count = state.inbox_projection.counts.snoozed;
    if snoozed_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-subtle eps-tabular">{snoozed_count} snoozed</span>"#
        );
    }
    out.push_str(r#"</div><div class="eps-panel-actions">"#);

    let (pair_cls, pair_dot_cls) = if state.rendezvous_pairing.is_some() {
        (" is-paired", "dot-ok")
    } else {
        ("", "dot-muted")
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-pair-trigger{pair_cls}" data-action="open-modal" data-modal="pair_mobile" title="Pair mobile device for zero-knowledge remote approvals"><span class="eps-dot {pair_dot_cls}"></span><span>Pair Mobile</span></button>"#
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-inbox" title="Refresh inbox across mesh" aria-label="Refresh inbox">{}</button></div></div>"#,
        icons::REFRESH
    );

    // Soft-failed offline peer pills (`remote_nodes` with `ok: false`)
    let offline_peers: Vec<_> = state.inbox_remote_nodes.iter().filter(|n| !n.ok).collect();
    if !offline_peers.is_empty() {
        out.push_str(
            r#"<div class="eps-inbox-peer-strip" role="status" aria-label="Unreachable mesh peers">"#,
        );
        for peer in offline_peers {
            let label =
                if !peer.node_label.trim().is_empty() && !is_raw_hex_peer_id(&peer.node_label) {
                    peer.node_label.trim()
                } else {
                    "remote node"
                };
            let title_attr = peer
                .error
                .as_deref()
                .map(|e| format!("{label} unreachable: {e}"))
                .unwrap_or_else(|| format!("{label} unreachable"));
            let _ = write!(
                out,
                r#"<span class="eps-peer-offline-pill" title="{}"><span class="eps-dot dot-waiting" aria-hidden="true"></span><span>{} · offline</span></span>"#,
                escape_html(&title_attr),
                escape_html(label)
            );
        }
        out.push_str("</div>");
    }

    // 5 Canonical Filter Pills driven directly from `inbox_projection.counts`
    let counts = state.inbox_filter_counts();
    out.push_str(r#"<div class="eps-inbox-filters" role="tablist" aria-label="Filter inbox">"#);
    for (filter, key, label, count) in [
        (
            InboxFilter::AllOpen,
            "all_open",
            "All Open",
            counts.all_open,
        ),
        (
            InboxFilter::Approvals,
            "approvals",
            "Approvals",
            counts.approvals,
        ),
        (
            InboxFilter::Questions,
            "questions",
            "Questions",
            counts.questions,
        ),
        (InboxFilter::Snoozed, "snoozed", "Snoozed", counts.snoozed),
        (
            InboxFilter::Resolved,
            "resolved",
            "Resolved",
            counts.resolved,
        ),
    ] {
        let is_active = state.inbox_filter == filter;
        let active_cls = if is_active { " is-active" } else { "" };
        let aria_sel = if is_active { "true" } else { "false" };
        let _ = write!(
            out,
            r#"<button type="button" role="tab" aria-selected="{aria_sel}" class="eps-inbox-filter-pill{active_cls}" data-action="set-inbox-filter" data-filter="{key}"><span>{label}</span><span class="eps-filter-count eps-tabular">{count}</span></button>"#
        );
    }
    out.push_str("</div>");

    let visible_items = state.visible_inbox_items();
    let focused_id = visible_items
        .get(state.inbox_selected_index)
        .map(|it| it.id.as_str());

    match state.inbox_filter {
        InboxFilter::AllOpen => {
            if visible_items.is_empty() {
                render_calm_inbox_empty_state(state, out);
            } else {
                for (tier, tier_title) in [
                    (InboxTier::NeedsApproval, "Needs Approval"),
                    (InboxTier::Questions, "Questions"),
                    (InboxTier::AlertsAndUpdates, "Alerts & Updates"),
                ] {
                    let tier_items: Vec<&InboxProjectionItem> = visible_items
                        .iter()
                        .copied()
                        .filter(|it| it.tier == tier)
                        .collect();
                    if !tier_items.is_empty() {
                        let _ = write!(
                            out,
                            r#"<div class="eps-inbox-tier" data-tier="{}"><div class="eps-group-head eps-inbox-tier-head"><span>{tier_title}</span><span class="eps-group-count eps-tabular">{}</span></div><ul class="eps-card-list eps-inbox-tier-list">"#,
                            tier.rank(),
                            tier_items.len()
                        );
                        for item in tier_items {
                            render_projection_item(
                                state,
                                item,
                                focused_id == Some(item.id.as_str()),
                                out,
                            );
                        }
                        out.push_str("</ul></div>");
                    }
                }
            }

            let snoozed_items = state.snoozed_inbox_items();
            if !snoozed_items.is_empty() {
                let _ = write!(
                    out,
                    r#"<details class="eps-inbox-snoozed"><summary class="eps-inbox-snoozed-summary"><span>Snoozed</span><span class="eps-group-count eps-tabular">{}</span></summary><ul class="eps-card-list eps-inbox-tier-list">"#,
                    snoozed_items.len()
                );
                for item in snoozed_items {
                    render_projection_item(state, item, false, out);
                }
                out.push_str("</ul></details>");
            }
        }
        other_filter => {
            if visible_items.is_empty() {
                let (title, desc) = match other_filter {
                    InboxFilter::Approvals => (
                        "No pending approvals",
                        "Dispatch and governance approval requests across your Personal Mesh appear here.",
                    ),
                    InboxFilter::Questions => (
                        "No open questions",
                        "Blocking agent questions directed to @user appear here.",
                    ),
                    InboxFilter::Snoozed => (
                        "No snoozed items",
                        "Press s or click Snooze on any open card or approval to defer it with wake-on-activity.",
                    ),
                    InboxFilter::Resolved => (
                        "No resolved items yet",
                        "Answered cards and decided approvals are archived here.",
                    ),
                    InboxFilter::AllOpen => unreachable!(),
                };
                let _ = write!(
                    out,
                    r#"<div class="eps-empty eps-inbox-empty"><span class="eps-empty-ico">{}</span><p class="eps-empty-title">{title}</p><p class="eps-empty-desc">{desc}</p></div>"#,
                    icons::INBOX
                );
            } else {
                out.push_str(r#"<ul class="eps-card-list eps-inbox-tier-list">"#);
                for item in visible_items {
                    render_projection_item(state, item, focused_id == Some(item.id.as_str()), out);
                }
                out.push_str("</ul>");
            }
        }
    }

    out.push_str(
        r#"<div class="eps-inbox-shortcuts" aria-label="Inbox keyboard shortcuts">j/k navigate · ⏎ open · a approve · d deny · s snooze</div>"#,
    );
    out.push_str("</section></main></div>");
}

fn render_calm_inbox_empty_state(state: &WebUiState, out: &mut String) {
    let active_agents = state.total_active_agents_count();
    let title = match active_agents {
        0 => "All clear — 0 agents active".to_owned(),
        1 => "All clear — 1 agent active".to_owned(),
        n => format!("All clear — {n} agents active"),
    };
    let snoozed = state.inbox_projection.counts.snoozed;
    let snoozed_html = if snoozed > 0 {
        format!(
            r#"<p class="eps-empty-snoozed eps-tabular">{snoozed} snoozed (wake-on-activity enabled)</p>"#
        )
    } else {
        String::new()
    };
    let _ = write!(
        out,
        r#"<div class="eps-empty eps-inbox-empty"><span class="eps-empty-ico">{}</span><p class="eps-empty-title">{}</p>{snoozed_html}<p class="eps-empty-desc">Approvals, blocking Questions, and Alerts across your Personal Mesh land here when human judgment is needed.</p></div>"#,
        icons::INBOX,
        escape_html(&title)
    );
}

fn render_provenance_badge(from: Option<&str>, delegated_by: Option<&str>, out: &mut String) {
    let Some(acting) = from.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    if let Some(principal) = delegated_by.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = write!(
            out,
            r#"<span class="eps-provenance-badge" title="Delegated provenance (non-impersonating)"><strong>{}</strong><span class="eps-provenance-sep">·</span><span>delegated by {}</span></span>"#,
            escape_html(acting),
            escape_html(principal)
        );
    } else {
        let _ = write!(
            out,
            r#"<strong class="eps-card-author">{}</strong>"#,
            escape_html(acting)
        );
    }
}

fn render_snooze_footer(
    item_card_id: &str,
    peer_attr: &str,
    is_snoozed: bool,
    is_resolved: bool,
    is_approval: bool,
    wake_on_activity: bool,
    out: &mut String,
) {
    let cid = escape_html(item_card_id);
    let is_appr_str = if is_approval { "true" } else { "false" };
    out.push_str(r#"<div class="eps-card-footer-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-cos-btn" data-action="discuss-with-cos" data-card-id="{cid}" data-is-approval="{is_appr_str}">{}<span>Discuss with Chief of Staff</span></button>"#,
        icons::SPARKLE
    );
    if !is_resolved {
        out.push_str(r#"<div class="eps-snooze-group">"#);
        if is_snoozed {
            if wake_on_activity {
                out.push_str(r#"<span class="eps-chip eps-chip-subtle">wakes on activity</span>"#);
            }
            let _ = write!(
                out,
                r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-snooze-btn" data-action="unsnooze-card" data-card-id="{cid}"{peer_attr}>Unsnooze</button>"#
            );
        } else {
            let _ = write!(
                out,
                r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-snooze-btn" data-action="snooze-card" data-card-id="{cid}" data-duration-ms="{SNOOZE_1H_MS}"{peer_attr} title="Snooze 1 hour (wake on activity)">Snooze 1h</button>"#
            );
            let _ = write!(
                out,
                r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-snooze-btn" data-action="snooze-card" data-card-id="{cid}" data-duration-ms="{SNOOZE_4H_MS}"{peer_attr} title="Snooze 4 hours (wake on activity)">4h</button>"#
            );
            let _ = write!(
                out,
                r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-snooze-btn" data-action="snooze-card" data-card-id="{cid}" data-duration-ms="{SNOOZE_TOMORROW_MS}"{peer_attr} title="Snooze until tomorrow (wake on activity)">Tomorrow</button>"#
            );
        }
        out.push_str("</div>");
    }
    out.push_str("</div>");
}

fn render_projection_item(
    state: &WebUiState,
    item: &InboxProjectionItem,
    is_focused: bool,
    out: &mut String,
) {
    let is_expanded = state.inbox_expanded_ids.contains(&item.id);
    let is_snoozed = item.tier == InboxTier::Snoozed;
    let is_resolved = item.tier == InboxTier::Resolved;
    let node_label = human_item_node_label(state, item);
    let peer_attr = item
        .peer_id
        .as_ref()
        .map(|p| format!(r#" data-peer-id="{}""#, escape_html(p.as_str())))
        .unwrap_or_default();

    let card_error = item
        .card_id
        .as_deref()
        .and_then(|id| state.inbox_card_errors.get(id))
        .or_else(|| {
            item.approval_id
                .as_deref()
                .and_then(|id| state.inbox_card_errors.get(id))
        })
        .or_else(|| state.inbox_card_errors.get(&item.id))
        .map(String::as_str);

    let opts = CardRenderOpts {
        read_only: false,
        in_inbox: true,
        is_focused,
        is_expanded,
        is_snoozed,
        expand_item_id: Some(item.id.as_str()),
        node_label,
        peer_id: item.peer_id.as_ref(),
        delegated_by: item.delegated_by.as_deref(),
        wake_on_activity: item.wake_on_activity,
        card_error,
    };

    // If we have a rich ApprovalRecord detail cache for this approval, render it enriched with node & provenance
    if let Some(aid) = item.approval_id.as_deref()
        && let Some(rec) = state.inbox_approvals.iter().find(|a| a.approval_id == aid)
    {
        render_approval_card(rec, opts, out);
        return;
    }

    // If we have a rich WebCardView detail cache (with interactive choices/custom actions), render it enriched
    if let Some(cid) = item.card_id.as_deref().or(Some(item.id.as_str()))
        && let Some(card) = state.inbox_cards.iter().find(|c| c.card_id == cid)
    {
        let depth = usize::from(card.parent_card_id.is_some());
        render_web_card(card, depth, opts, out);
        return;
    }

    // Direct canonical InboxProjectionItem renderer (works identically for cross-node remote items
    // even when local detail caches do not contain the remote card!)
    let id_esc = escape_html(&item.id);
    let card_id = item.card_id.as_deref().unwrap_or(item.id.as_str());
    let card_id_esc = escape_html(card_id);
    let swarm_attr = item
        .swarm_id
        .as_ref()
        .map(|s| format!(r#" data-swarm-id="{}""#, escape_html(s.as_str())))
        .unwrap_or_default();

    let focused_cls = if is_focused {
        " eps-triage-focused"
    } else {
        ""
    };
    let expanded_cls = if is_expanded { " is-expanded" } else { "" };
    let snoozed_cls = if is_snoozed { " is-snoozed" } else { "" };
    let open_cls = if !is_resolved { " is-open" } else { "" };

    let is_approval = item.item_kind == Some(InboxItemKind::Approval)
        || item.card_kind.as_deref() == Some("approval")
        || item.approval_id.is_some();
    let is_question = item.card_kind.as_deref() == Some("question");

    let (kind_cls, kind_lbl) = if is_approval {
        ("eps-card-approval", "Approval")
    } else if is_question {
        ("eps-card-question", "Question")
    } else {
        match item.card_kind.as_deref().unwrap_or("alert") {
            "handoff" => ("eps-card-handoff", "Handoff"),
            "review" => ("eps-card-review", "Review"),
            "artifact" => ("eps-card-artifact", "Artifact"),
            "alert" => ("eps-card-alert", "Alert"),
            other => ("eps-card-custom", other),
        }
    };
    let (status_cls, status_lbl) = if is_resolved {
        ("eps-chip-ok", item.status.as_str())
    } else if is_snoozed {
        ("eps-chip-subtle", "Snoozed")
    } else {
        ("eps-chip-warn", "Open")
    };

    let _ = write!(
        out,
        r#"<li class="eps-card {kind_cls}{open_cls}{focused_cls}{expanded_cls}{snoozed_cls}" data-card-id="{card_id_esc}" data-item-id="{id_esc}">"#
    );
    out.push_str(r#"<div class="eps-card-head">"#);
    let _ = write!(
        out,
        r#"<span class="eps-card-kind eps-chip eps-chip-subtle">{}</span>"#,
        escape_html(kind_lbl)
    );
    render_provenance_badge(item.from.as_deref(), item.delegated_by.as_deref(), out);
    if let Some(node) = node_label {
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Origin node {}">{}</span>"#,
            escape_html(node),
            escape_html(node)
        );
    }
    if let Some(sw) = &item.swarm_id {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-subtle">swarm:{}</span>"#,
            escape_html(sw.as_str())
        );
    }
    let _ = write!(
        out,
        r#"<span class="eps-chip {status_cls}">{}</span>"#,
        escape_html(status_lbl)
    );
    let expand_lbl = if is_expanded {
        "Collapse item"
    } else {
        "Expand item"
    };
    let expand_ico = if is_expanded {
        icons::CHEVRON_DOWN
    } else {
        icons::CHEVRON_RIGHT
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-card-expand-btn" data-action="inbox-toggle-expand" data-item-id="{id_esc}" title="{expand_lbl}" aria-label="{expand_lbl}">{expand_ico}</button>"#
    );
    out.push_str("</div>");

    if !item.title.trim().is_empty() {
        let _ = write!(
            out,
            r#"<div class="eps-card-title">{}</div>"#,
            escape_html(&item.title)
        );
    }
    if !item.summary.trim().is_empty() {
        let _ = write!(
            out,
            r#"<p class="eps-card-body">{}</p>"#,
            escape_html(&item.summary)
        );
    }

    // Actions for open canonical projection items
    if !is_resolved {
        if is_approval {
            let aid = escape_html(item.approval_id.as_deref().unwrap_or(item.id.as_str()));
            let _ = write!(
                out,
                r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-card-id="{card_id_esc}" data-for-swarm="false"{peer_attr}>Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-card-id="{card_id_esc}" data-for-swarm="true"{peer_attr}>Approve for Swarm</button><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}" data-card-id="{card_id_esc}"{peer_attr}>Deny</button></div>"#
            );
        } else if is_question {
            let choices = extract_projection_choices(&item.metadata);
            if !choices.is_empty() {
                out.push_str(r#"<div class="eps-card-choices">"#);
                for (choice_id, choice_label) in choices {
                    let id_attr = escape_html(&choice_id);
                    let label_esc = escape_html(&choice_label);
                    let _ = write!(
                        out,
                        r#"<button type="button" class="eps-card-choice" data-action="respond-card" data-card-id="{card_id_esc}"{swarm_attr}{peer_attr} data-choice="{id_attr}">{label_esc}</button>"#
                    );
                }
                out.push_str("</div>");
            }
            let _ = write!(
                out,
                r#"<form class="eps-card-reply-form" data-action="respond-card-form" data-card-id="{card_id_esc}"{swarm_attr}{peer_attr}><input type="text" class="eps-input eps-input-sm" name="card_reply" placeholder="Write a reply…" autocomplete="off" /><button type="submit" class="eps-btn eps-btn-primary eps-btn-xs">Send</button></form>"#
            );
        } else {
            let actions = extract_projection_actions(&item.metadata);
            if !actions.is_empty() {
                out.push_str(r#"<div class="eps-card-choices">"#);
                for act in actions {
                    let esc = escape_html(&act);
                    let _ = write!(
                        out,
                        r#"<button type="button" class="eps-card-choice" data-action="respond-card" data-card-id="{card_id_esc}"{swarm_attr}{peer_attr} data-action-name="{esc}" data-choice="{esc}">{esc}</button>"#
                    );
                }
                out.push_str("</div>");
            }
        }
    }

    if let Some(resp) = item.metadata.get("response_summary")
        && !resp.trim().is_empty()
    {
        let _ = write!(
            out,
            r#"<div class="eps-card-response">Response: <span>{}</span></div>"#,
            escape_html(resp)
        );
    }

    render_card_error(card_error, out);

    render_snooze_footer(
        card_id,
        &peer_attr,
        is_snoozed,
        is_resolved,
        is_approval,
        item.wake_on_activity,
        out,
    );
    out.push_str("</li>");
}

// -----------------------------------------------------------------------------
// 2. First-Class Center Tab: Swarm Board (Full Center Reading Width)
// -----------------------------------------------------------------------------

pub(crate) fn render_swarm_board_canvas(state: &WebUiState, out: &mut String) {
    out.push_str(
        r#"<div class="eps-scroll-area eps-center-scroll" data-scroll-key="board"><main class="eps-center-main eps-board-canvas">"#,
    );
    out.push_str(r#"<section class="eps-panel eps-swarm" aria-label="Swarm Board">"#);

    out.push_str(
        r#"<div class="eps-center-head"><div class="eps-panel-title-group"><h2>Swarm Board</h2>"#,
    );
    if let Some(roster) = &state.swarm_roster {
        let _ = write!(
            out,
            r#"<span class="eps-swarm-slug eps-tabular">{}</span>"#,
            escape_html(roster.swarm_id.as_str())
        );
        if let Some(project) = &roster.project {
            let _ = write!(
                out,
                r#"<span class="eps-chip eps-chip-accent eps-project-badge">[proj:{}]</span>"#,
                escape_html(project.as_str())
            );
        }
    }
    let _ = write!(
        out,
        r#"</div><div class="eps-panel-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh swarm and board" aria-label="Refresh swarm and board">{}</button></div></div>"#,
        icons::REFRESH
    );

    if !state.sidebar_open && state.swarms.len() > 1 {
        out.push_str(r#"<div class="eps-swarm-picker" role="group" aria-label="Switch swarm">"#);
        for sw in &state.swarms {
            let sw_key = sw.key();
            let sid = escape_html(sw.swarm_id.as_str());
            let host_attr = sw
                .host_peer
                .as_ref()
                .filter(|p| state.is_remote_peer(p))
                .map(|p| format!(r#" data-host-peer="{}""#, escape_html(p.as_str())))
                .unwrap_or_default();
            let active = if state.active_swarm_key().as_ref() == Some(&sw_key) {
                " is-active"
            } else {
                ""
            };
            let node_badge = sw
                .host_peer
                .as_ref()
                .filter(|p| state.is_remote_peer(p))
                .and_then(|p| human_remote_node_label(state, p))
                .map(|lbl| format!(r#"<span class="eps-node-pill">{}</span>"#, escape_html(lbl)))
                .unwrap_or_default();
            let _ = write!(
                out,
                r#"<button type="button" class="eps-chip-btn{active}" data-action="open-swarm" data-swarm-id="{sid}"{host_attr}><span>{sid}</span>{node_badge}<span class="eps-swarm-picker-count eps-tabular">{}</span></button>"#,
                sw.member_count
            );
        }
        out.push_str("</div>");
    }

    if !state.board_cards.is_empty() {
        let is_remote_board_read_only = state.is_active_swarm_read_only();
        out.push_str(r#"<div class="eps-center-group">"#);
        let _ = write!(
            out,
            r#"<div class="eps-group-head"><span>Cards</span><span class="eps-group-count eps-tabular">{}</span></div>"#,
            state.board_cards.len()
        );
        render_web_card_list(
            &state.board_cards,
            &state.inbox_card_errors,
            is_remote_board_read_only,
            out,
        );
        out.push_str("</div>");
    }

    out.push_str(r#"<div class="eps-center-group">"#);
    let _ = write!(
        out,
        r#"<div class="eps-group-head"><span>Discussion &amp; Reports</span><span class="eps-group-count eps-tabular">{}</span></div>"#,
        state.board_messages.len()
    );

    if state.board_messages.is_empty() {
        out.push_str(
            r#"<div class="eps-empty">No board messages yet. Mention an agent with <code>@name</code> below.</div>"#,
        );
    } else {
        out.push_str(r#"<ol class="eps-board-list eps-board-list-wide">"#);
        for msg in &state.board_messages {
            let is_urgent = is_urgent_board_body(&msg.body);
            let urgent_cls = if is_urgent { " is-urgent" } else { "" };
            let _ = write!(out, r#"<li class="eps-board-msg{urgent_cls}">"#);
            let _ = write!(
                out,
                r#"<div class="eps-board-head"><strong class="eps-board-author">{}</strong>"#,
                escape_html(&msg.from)
            );
            if is_urgent {
                out.push_str(r#"<span class="eps-chip eps-chip-err">urgent</span>"#);
            }
            let _ = write!(
                out,
                r#"<span class="eps-board-seq eps-tabular">#{}</span></div>"#,
                msg.seq
            );
            if !msg.mentions.is_empty() {
                out.push_str(r#"<div class="eps-board-mentions">"#);
                for target in &msg.mentions {
                    let _ = write!(
                        out,
                        r#"<span class="eps-chip eps-chip-accent eps-mention">@{}</span>"#,
                        escape_html(target)
                    );
                }
                out.push_str("</div>");
            }
            if looks_like_markdown_report(&msg.body) {
                out.push_str(r#"<div class="eps-board-body eps-prose">"#);
                out.push_str(&render_markdown(&msg.body));
                out.push_str("</div>");
            } else {
                out.push_str(r#"<div class="eps-board-body">"#);
                render_board_body_with_mentions(&msg.body, out);
                out.push_str("</div>");
            }
            out.push_str("</li>");
        }
        out.push_str("</ol>");
    }
    out.push_str("</div></section></main></div>");

    // Docked Board composer (read-only bar ONLY when viewing a non-writable remote peer)
    if state.is_active_swarm_read_only()
        && let Some(remote_peer) = state.active_swarm_key().and_then(|k| k.host_peer)
    {
        let label = human_remote_node_label(state, &remote_peer).unwrap_or("remote node");
        let _ = write!(
            out,
            r#"<div class="eps-board-dock"><div class="eps-board-readonly-note" role="status">{}<span>Viewing remote board on <strong>{}</strong> — read-only</span></div></div>"#,
            icons::NODE,
            escape_html(label)
        );
    } else {
        out.push_str(r#"<div class="eps-board-dock">"#);
        render_board_composer(state, out);
        out.push_str("</div>");
    }
}

fn render_board_composer(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<form class="eps-board-composer" data-action="post-board">"#);
    out.push_str(r#"<div class="eps-board-composer-row eps-board-composer-meta">"#);
    if let Some(remote_peer) = state.active_swarm_key().and_then(|k| k.host_peer) {
        let label = human_remote_node_label(state, &remote_peer).unwrap_or("remote node");
        let _ = write!(
            out,
            r#"<span class="eps-board-composer-author">Posting to <strong>{}</strong> as <strong>{}</strong></span>"#,
            escape_html(label),
            escape_html(&state.board_author)
        );
    } else {
        let _ = write!(
            out,
            r#"<span class="eps-board-composer-author">Posting as <strong>{}</strong></span>"#,
            escape_html(&state.board_author)
        );
    }
    out.push_str(
        r#"<label class="eps-check-inline"><input type="checkbox" name="urgent" /><span>Urgent</span></label></div>"#,
    );
    out.push_str(
        r#"<div class="eps-board-composer-row"><input type="text" name="body" class="eps-input" placeholder="Post to board (@worker to mention)..." aria-label="Board message" /><button type="submit" class="eps-btn eps-btn-primary eps-btn-sm">Post</button></div></form>"#,
    );
}

fn render_board_body_with_mentions(body: &str, out: &mut String) {
    let bytes = body.as_bytes();
    let mut i = 0;
    let mut plain_start = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let preceded_by_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if !preceded_by_ident {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'_'
                        || bytes[end] == b'-')
                {
                    end += 1;
                }
                if end > start {
                    push_escaped(out, &body[plain_start..i]);
                    out.push_str(r#"<span class="eps-inline-mention">"#);
                    push_escaped(out, &body[i..end]);
                    out.push_str("</span>");
                    i = end;
                    plain_start = i;
                    continue;
                }
            }
        }
        let ch_len = body[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    if plain_start < bytes.len() {
        push_escaped(out, &body[plain_start..]);
    }
}

// -----------------------------------------------------------------------------
// 3. First-Class Center Tab: Swarm Agents
// -----------------------------------------------------------------------------

pub(crate) fn render_swarm_agents_canvas(state: &WebUiState, out: &mut String) {
    out.push_str(
        r#"<div class="eps-scroll-area eps-center-scroll" data-scroll-key="agents"><main class="eps-center-main eps-agents-canvas">"#,
    );
    out.push_str(r#"<section class="eps-panel eps-swarm-agents" aria-label="Swarm Agents">"#);
    out.push_str(
        r#"<div class="eps-center-head"><div class="eps-panel-title-group"><h2>Swarm Agents</h2>"#,
    );
    if let Some(roster) = &state.swarm_roster
        && let Some(project) = &roster.project
    {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-accent eps-project-badge">[proj:{}]</span>"#,
            escape_html(project.as_str())
        );
    }
    out.push_str(r#"</div><div class="eps-panel-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="open-modal" data-modal="spawn_agent">{}<span>Spawn Agent</span></button>"#,
        icons::PLUS
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh agents" aria-label="Refresh agents">{}</button></div></div>"#,
        icons::REFRESH
    );

    if let Some(roster) = &state.swarm_roster {
        let rows = state.build_swarm_tree_rows();
        let working_count = rows
            .iter()
            .filter(|r| matches!(r.state, MemberState::Working))
            .count();

        out.push_str(r#"<div class="eps-swarm-meta"><div class="eps-swarm-meta-top">"#);
        let _ = write!(
            out,
            r#"<strong class="eps-swarm-title">{}</strong><span class="eps-swarm-slug eps-tabular">{}</span>"#,
            escape_html(&roster.title),
            escape_html(roster.swarm_id.as_str())
        );
        out.push_str("</div>");
        let agent_word = if rows.len() == 1 { "agent" } else { "agents" };
        let _ = write!(
            out,
            r#"<div class="eps-swarm-meta-sub"><span class="eps-tabular">{} {agent_word}</span><span class="eps-meta-sep" aria-hidden="true">·</span><span class="eps-tabular">{working_count} active</span></div></div>"#,
            rows.len()
        );

        if !rows.is_empty() {
            let (active_rows, retired_rows) = state.partition_swarm_tree_rows(&rows);
            let show_retired = state
                .active_swarm_key()
                .is_some_and(|k| state.show_retired_workers.contains(&k));
            let visible_rows: Vec<&_> = if show_retired {
                rows.iter().collect()
            } else {
                active_rows
            };
            let roster_sid = escape_html(roster.swarm_id.as_str());
            let active_host_attr = state
                .active_swarm_host_peer
                .as_ref()
                .filter(|p| state.is_remote_peer(p))
                .map(|p| format!(r#" data-host-peer="{}""#, escape_html(p.as_str())))
                .unwrap_or_default();

            if !visible_rows.is_empty() {
                out.push_str(r#"<ul class="eps-worker-tree">"#);
                for row in visible_rows {
                    let name = escape_html(&row.name);
                    let depth_cls = depth_class(row.depth);
                    let sel_cls = if row.is_selected { " is-selected" } else { "" };
                    let current_cls = if state.active_session_id.as_ref() == Some(&row.session_id) {
                        " is-current"
                    } else {
                        ""
                    };
                    let retired_cls =
                        if matches!(row.state, MemberState::Stopped | MemberState::Killed) {
                            " is-retired"
                        } else {
                            ""
                        };
                    let dot_cls = member_dot_class(row.state);
                    let state_lbl = member_state_label(row.state);
                    let unread = if let Some(key) = state.active_swarm_key() {
                        state.worker_unread_mentions_for_key(&key, &row.name)
                    } else {
                        state.worker_unread_mentions(&roster.swarm_id, &row.name)
                    };

                    let _ = write!(
                        out,
                        r#"<li class="eps-worker-row {depth_cls}{sel_cls}{current_cls}{retired_cls}" data-depth="{}" data-member="{name}">"#,
                        row.depth
                    );
                    let _ = write!(
                        out,
                        r#"<div class="eps-worker-main"><span class="eps-dot {dot_cls}" title="{state_lbl}"></span><button type="button" class="eps-worker-name" data-action="select-swarm-member" data-member="{name}">{name}</button>"#
                    );
                    if unread > 0 {
                        let _ = write!(
                            out,
                            r#"<span class="eps-unread-badge eps-tabular" title="{unread} unread mention(s)">@{unread}</span>"#
                        );
                    }
                    let _ = write!(
                        out,
                        r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-worker-jump" data-action="jump-worker" data-swarm-id="{roster_sid}"{active_host_attr} data-member="{name}">Jump</button></div>"#
                    );

                    out.push_str(r#"<div class="eps-worker-meta">"#);
                    let _ = write!(
                        out,
                        r#"<span class="eps-worker-state eps-member-{state_lbl}">{state_lbl}</span>"#
                    );
                    if !row.model.model.trim().is_empty() {
                        let _ = write!(
                            out,
                            r#"<span class="eps-worker-tag eps-tabular" title="Model">{}</span>"#,
                            escape_html(&row.model.model)
                        );
                    }
                    if let Some(agent_rec) =
                        state.agents.iter().find(|a| a.session_id == row.session_id)
                        && let Some(wm) = agent_rec.workspace_mode
                    {
                        let _ = write!(
                            out,
                            r#"<span class="eps-worker-tag eps-tabular" title="Workspace mode">ws:{}</span>"#,
                            escape_html(wm.as_str())
                        );
                    }
                    if let Some(branch) = &row.branch
                        && !branch.trim().is_empty()
                    {
                        let _ = write!(
                            out,
                            r#"<span class="eps-worker-tag eps-worker-branch eps-tabular" title="Branch">{}</span>"#,
                            escape_html(branch)
                        );
                    }
                    if let Some(peer) = &row.host_peer
                        && state.is_remote_peer(peer)
                        && let Some(label) = human_remote_node_label(state, peer)
                    {
                        let esc_label = escape_html(label);
                        let _ = write!(
                            out,
                            r#"<span class="eps-node-pill" title="Remote node {esc_label}">{esc_label}</span>"#
                        );
                    }
                    out.push_str("</div></li>");
                }
                out.push_str("</ul>");
            }
            if !retired_rows.is_empty() {
                let retired_count = retired_rows.len();
                let verb = if show_retired { "Hide" } else { "Show" };
                let _ = write!(
                    out,
                    r#"<div class="eps-retired-toggle-wrap"><button type="button" class="eps-retired-toggle eps-tabular" data-action="toggle-retired-workers" data-swarm-id="{roster_sid}"{active_host_attr}>{verb} {retired_count} retired</button></div>"#
                );
            }
        }
    } else {
        out.push_str(
            r#"<div class="eps-empty">Select a swarm from the sidebar to inspect its agents.</div>"#,
        );
    }

    out.push_str("</section></main></div>");
}

// -----------------------------------------------------------------------------
// 4. On-Demand "Branches" Modal (Visual Session Timeline, Cmd+T / Ctrl+T)
// -----------------------------------------------------------------------------

pub(crate) fn render_branches_modal(state: &WebUiState, out: &mut String) {
    out.push_str(
        r#"<div class="eps-modal-backdrop" data-action="close-modal" role="dialog" aria-modal="true" aria-label="Session Branches">"#,
    );
    out.push_str(
        r#"<div class="eps-modal eps-modal-wide eps-branches-modal" data-stop-propagation="true">"#,
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><div class="eps-panel-title-group">{}<h3>Session Branches</h3><span class="eps-chip eps-chip-subtle">⌘T</span></div><div class="eps-panel-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tree" title="Refresh branches" aria-label="Refresh branches">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div></div>"#,
        icons::BRANCH,
        icons::REFRESH,
        icons::CLOSE
    );

    out.push_str(r#"<div class="eps-modal-scroll eps-branches-body" data-scroll-key="branches">"#);
    let rows = state.build_tree_rows();
    if rows.is_empty() {
        out.push_str(
            r#"<div class="eps-empty">No session turns loaded yet. Send a message or open a session to browse branches.</div>"#,
        );
    } else {
        out.push_str(r#"<ol class="eps-branch-timeline">"#);
        for row in &rows {
            let depth_cls = depth_class(row.depth);
            let active_cls = if row.is_active_branch {
                " is-active-branch"
            } else {
                ""
            };
            let head_cls = if row.is_head { " is-head" } else { "" };
            let sel_cls = if row.is_selected { " is-selected" } else { "" };
            let fork_cls = if row.is_fork_point {
                " is-fork-point"
            } else {
                ""
            };
            let eid = escape_html(row.entry_id.as_str());
            let (role_lbl, role_cls) = role_badge_display(row.kind_badge);

            let _ = write!(
                out,
                r#"<li class="eps-timeline-row {depth_cls}{active_cls}{head_cls}{sel_cls}{fork_cls}" data-depth="{}" data-entry-id="{eid}">"#,
                row.depth
            );
            let _ = write!(
                out,
                r#"<div class="eps-timeline-node"><span class="eps-timeline-dot" aria-hidden="true"></span><button type="button" class="eps-timeline-select" data-action="select-tree-node" data-entry-id="{eid}"><span class="eps-chip {role_cls}">{role_lbl}</span><span class="eps-timeline-preview">{}</span>"#,
                escape_html(&row.label)
            );
            if row.is_fork_point {
                out.push_str(r#"<span class="eps-chip eps-chip-warn">Fork point</span>"#);
            }
            if row.is_head {
                out.push_str(
                    r#"<span class="eps-chip eps-chip-accent eps-head-badge">HEAD</span>"#,
                );
            }
            out.push_str("</button>");
            if !row.is_head {
                let _ = write!(
                    out,
                    r#"<div class="eps-timeline-actions"><button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-tree-switch" data-action="switch-branch" data-entry-id="{eid}">Jump</button><button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-tree-fork" data-action="fork-branch" data-entry-id="{eid}">Fork</button></div>"#
                );
            }
            out.push_str("</div></li>");
        }
        out.push_str("</ol>");
    }
    out.push_str("</div></div></div>");
}

// -----------------------------------------------------------------------------
// 5. On-Demand Background Tasks Modal (Opened from Header Live Pill)
// -----------------------------------------------------------------------------

pub(crate) fn render_tasks_modal(state: &WebUiState, out: &mut String) {
    let running_count = state
        .tasks
        .iter()
        .filter(|t| matches!(t.state, TaskState::Running))
        .count();

    out.push_str(
        r#"<div class="eps-modal-backdrop" data-action="close-modal" role="dialog" aria-modal="true" aria-label="Background Tasks">"#,
    );
    out.push_str(
        r#"<div class="eps-modal eps-modal-wide eps-tasks-modal" data-stop-propagation="true">"#,
    );
    out.push_str(
        r#"<div class="eps-modal-head"><div class="eps-panel-title-group"><h3>Background Tasks</h3>"#,
    );
    if running_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-accent eps-tabular">{running_count} running</span>"#
        );
    }
    let _ = write!(
        out,
        r#"</div><div class="eps-panel-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tasks" title="Refresh background tasks" aria-label="Refresh background tasks">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div></div>"#,
        icons::REFRESH,
        icons::CLOSE
    );

    out.push_str(r#"<div class="eps-modal-scroll eps-tasks-body" data-scroll-key="tasks">"#);
    if state.tasks.is_empty() {
        out.push_str(r#"<div class="eps-empty">No background tasks running or recent.</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-task-list">"#);
        for task in &state.tasks {
            let tid = escape_html(task.id.as_str());
            let (pill_cls, pill_text, is_running) = match &task.state {
                TaskState::Running => ("eps-chip-accent", "running".to_owned(), true),
                TaskState::Exited { exit_code } => (
                    if *exit_code == 0 {
                        "eps-chip-ok"
                    } else {
                        "eps-chip-err"
                    },
                    format!("exit {exit_code}"),
                    false,
                ),
                TaskState::Killed => ("eps-chip-warn", "stopped".to_owned(), false),
                TaskState::Failed { .. } => ("eps-chip-err", "failed".to_owned(), false),
            };
            let running_cls = if is_running { " is-running" } else { "" };
            let _ = write!(
                out,
                r#"<li class="eps-task-card{running_cls}"><div class="eps-task-head"><span class="eps-chip {pill_cls} eps-tabular">{}</span><span class="eps-task-id eps-tabular">{tid}</span>"#,
                escape_html(&pill_text)
            );
            if let Some(finished) = task.finished_at_ms
                && finished >= task.started_at_ms
            {
                let _ = write!(
                    out,
                    r#"<span class="eps-task-duration eps-tabular">{}</span>"#,
                    escape_html(&format_duration_ms(finished - task.started_at_ms))
                );
            }
            if is_running {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="kill-task" data-task-id="{tid}">Stop</button>"#
                );
            }
            let _ = write!(
                out,
                r#"</div><code class="eps-task-cmd">$ {}</code>"#,
                escape_html(&truncate_single_line(&task.command, 140))
            );
            if let Some(log) = &task.log_path {
                let _ = write!(
                    out,
                    r#"<div class="eps-task-meta">log: <code>{}</code></div>"#,
                    escape_html(log)
                );
            }
            if let TaskState::Failed { message } = &task.state {
                let _ = write!(
                    out,
                    r#"<div class="eps-task-err">{}</div>"#,
                    escape_html(message)
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</div></div></div>");
}

// -----------------------------------------------------------------------------
// Shared Card & Approval Renderers (Inbox + Swarm Board)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct CardRenderOpts<'a> {
    read_only: bool,
    in_inbox: bool,
    is_focused: bool,
    is_expanded: bool,
    is_snoozed: bool,
    expand_item_id: Option<&'a str>,
    node_label: Option<&'a str>,
    peer_id: Option<&'a PeerId>,
    delegated_by: Option<&'a str>,
    wake_on_activity: bool,
    card_error: Option<&'a str>,
}

fn render_card_error(err: Option<&str>, out: &mut String) {
    if let Some(msg) = err
        && !msg.trim().is_empty()
    {
        let _ = write!(
            out,
            r#"<div class="eps-card-error" role="alert">{}</div>"#,
            escape_html(msg)
        );
    }
}

fn extract_projection_choices(
    metadata: &std::collections::BTreeMap<String, String>,
) -> Vec<(String, String)> {
    if let Some(raw_json) = metadata.get("choices_json")
        && let Ok(serde_json::Value::Array(arr)) =
            serde_json::from_str::<serde_json::Value>(raw_json)
    {
        let mut out = Vec::with_capacity(arr.len());
        for entry in arr {
            match entry {
                serde_json::Value::Object(obj) => {
                    let id = obj
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let label = obj
                        .get("label")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(id_val) = id.or(label) {
                        out.push((id_val.to_owned(), label.unwrap_or(id_val).to_owned()));
                    }
                }
                serde_json::Value::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.push((trimmed.to_owned(), trimmed.to_owned()));
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(choices_raw) = metadata.get("choices")
        && !choices_raw.trim().is_empty()
    {
        let sep = if choices_raw.contains('|') { '|' } else { ',' };
        return choices_raw
            .split(sep)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| (s.to_owned(), s.to_owned()))
            .collect();
    }
    Vec::new()
}

fn extract_projection_actions(
    metadata: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    if let Some(raw_json) = metadata.get("actions_json")
        && let Ok(serde_json::Value::Array(arr)) =
            serde_json::from_str::<serde_json::Value>(raw_json)
    {
        let mut out = Vec::with_capacity(arr.len());
        for entry in arr {
            match entry {
                serde_json::Value::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_owned());
                    }
                }
                serde_json::Value::Object(obj) => {
                    let name = obj
                        .get("id")
                        .or_else(|| obj.get("name"))
                        .or_else(|| obj.get("action"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(n) = name {
                        out.push(n.to_owned());
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(actions_raw) = metadata.get("actions")
        && !actions_raw.trim().is_empty()
    {
        let sep = if actions_raw.contains('|') { '|' } else { ',' };
        return actions_raw
            .split(sep)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    Vec::new()
}

fn card_status_chip(status: WebCardStatus) -> (&'static str, &'static str) {
    match status {
        WebCardStatus::Open => ("eps-chip-warn", "Open"),
        WebCardStatus::Responded => ("eps-chip-accent", "Responded"),
        WebCardStatus::Resolved => ("eps-chip-ok", "Resolved"),
        WebCardStatus::Expired => ("eps-chip-subtle", "Expired"),
        WebCardStatus::Cancelled => ("eps-chip-subtle", "Cancelled"),
    }
}

fn lookup_web_card_error<'a>(
    card: &WebCardView,
    card_errors: &'a std::collections::BTreeMap<String, String>,
) -> Option<&'a str> {
    card_errors
        .get(&card.card_id)
        .or_else(|| match &card.kind {
            WebCardKind::Approval { approval_id, .. } => card_errors.get(approval_id),
            _ => None,
        })
        .map(String::as_str)
}

fn render_web_card_list(
    cards: &[WebCardView],
    card_errors: &std::collections::BTreeMap<String, String>,
    read_only: bool,
    out: &mut String,
) {
    out.push_str(r#"<ul class="eps-card-list">"#);
    let base_opts = CardRenderOpts {
        read_only,
        ..CardRenderOpts::default()
    };
    let mut rendered = std::collections::BTreeSet::new();
    for card in cards {
        if card.parent_card_id.is_none() && rendered.insert(card.card_id.as_str()) {
            let opts = CardRenderOpts {
                card_error: lookup_web_card_error(card, card_errors),
                ..base_opts
            };
            render_web_card(card, 0, opts, out);
            for child in cards {
                if child.parent_card_id.as_deref() == Some(card.card_id.as_str())
                    && rendered.insert(child.card_id.as_str())
                {
                    let child_opts = CardRenderOpts {
                        card_error: lookup_web_card_error(child, card_errors),
                        ..base_opts
                    };
                    render_web_card(child, 1, child_opts, out);
                }
            }
        }
    }
    for card in cards {
        if rendered.insert(card.card_id.as_str()) {
            let depth = usize::from(card.parent_card_id.is_some());
            let opts = CardRenderOpts {
                card_error: lookup_web_card_error(card, card_errors),
                ..base_opts
            };
            render_web_card(card, depth, opts, out);
        }
    }
    out.push_str("</ul>");
}

fn render_web_card(card: &WebCardView, depth: usize, opts: CardRenderOpts<'_>, out: &mut String) {
    let cid = escape_html(&card.card_id);
    let swarm_attr = card
        .swarm_id
        .as_ref()
        .map(|s| format!(r#" data-swarm-id="{}""#, escape_html(s.as_str())))
        .unwrap_or_default();
    let peer_attr = opts
        .peer_id
        .or(card.peer_id.as_ref())
        .map(|p| format!(r#" data-peer-id="{}""#, escape_html(p.as_str())))
        .unwrap_or_default();
    let (status_cls, status_lbl) = card_status_chip(card.status);
    let depth_cls = depth_class(depth);
    let open_cls = if card.status == WebCardStatus::Open {
        " is-open"
    } else {
        ""
    };
    let focused_cls = if opts.is_focused {
        " eps-triage-focused"
    } else {
        ""
    };
    let expanded_cls = if opts.is_expanded { " is-expanded" } else { "" };
    let snoozed_cls = if opts.is_snoozed { " is-snoozed" } else { "" };

    let (kind_cls, kind_label) = match &card.kind {
        WebCardKind::Question { .. } => ("eps-card-question", "Question"),
        WebCardKind::Approval { .. } => ("eps-card-approval", "Approval"),
        WebCardKind::Handoff { .. } => ("eps-card-handoff", "Handoff"),
        WebCardKind::Review { .. } => ("eps-card-review", "Review"),
        WebCardKind::Artifact { .. } => ("eps-card-artifact", "Artifact"),
        WebCardKind::Alert { .. } => ("eps-card-alert", "Alert"),
        WebCardKind::Custom { type_tag, .. } => ("eps-card-custom", type_tag.as_str()),
    };

    let _ = write!(
        out,
        r#"<li class="eps-card {kind_cls} {depth_cls}{open_cls}{focused_cls}{expanded_cls}{snoozed_cls}" data-card-id="{cid}">"#
    );
    out.push_str(r#"<div class="eps-card-head">"#);
    let _ = write!(
        out,
        r#"<span class="eps-card-kind eps-chip eps-chip-subtle">{}</span>"#,
        escape_html(kind_label)
    );
    render_provenance_badge(
        Some(&card.author),
        opts.delegated_by.or(card.delegated_by.as_deref()),
        out,
    );
    if let Some(node) = opts
        .node_label
        .or(card.node_label.as_deref())
        .filter(|s| !s.trim().is_empty() && !is_raw_hex_peer_id(s))
    {
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Origin node {}">{}</span>"#,
            escape_html(node),
            escape_html(node)
        );
    }
    let _ = write!(
        out,
        r#"<span class="eps-chip {status_cls}">{status_lbl}</span>"#
    );
    if opts.in_inbox {
        let expand_lbl = if opts.is_expanded {
            "Collapse card"
        } else {
            "Expand card"
        };
        let expand_ico = if opts.is_expanded {
            icons::CHEVRON_DOWN
        } else {
            icons::CHEVRON_RIGHT
        };
        let expand_id = escape_html(opts.expand_item_id.unwrap_or(card.card_id.as_str()));
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-card-expand-btn" data-action="inbox-toggle-expand" data-item-id="{expand_id}" title="{expand_lbl}" aria-label="{expand_lbl}">{expand_ico}</button>"#
        );
    }
    out.push_str("</div>");
    if !card.title.trim().is_empty() {
        let _ = write!(
            out,
            r#"<div class="eps-card-title">{}</div>"#,
            escape_html(&card.title)
        );
    }

    match &card.kind {
        WebCardKind::Question {
            prompt,
            choices,
            allow_freeform,
            ..
        } => {
            if !prompt.trim().is_empty() {
                let _ = write!(
                    out,
                    r#"<p class="eps-card-prompt">{}</p>"#,
                    escape_html(prompt)
                );
            }
            if card.status == WebCardStatus::Open && !opts.read_only {
                if !choices.is_empty() {
                    out.push_str(r#"<div class="eps-card-choices">"#);
                    for choice in choices {
                        let esc_id = escape_html(&choice.id);
                        let esc_label = escape_html(&choice.label);
                        let title_attr = choice
                            .description
                            .as_deref()
                            .map(|d| format!(r#" title="{}""#, escape_html(d)))
                            .unwrap_or_default();
                        let _ = write!(
                            out,
                            r#"<button type="button" class="eps-card-choice" data-action="respond-card" data-card-id="{cid}"{swarm_attr}{peer_attr} data-choice="{esc_id}"{title_attr}>{esc_label}</button>"#
                        );
                    }
                    out.push_str("</div>");
                }
                if *allow_freeform {
                    let _ = write!(
                        out,
                        r#"<form class="eps-card-reply-form" data-action="respond-card-form" data-card-id="{cid}"{swarm_attr}{peer_attr}><input type="text" class="eps-input eps-input-sm" name="card_reply" placeholder="Write a reply…" autocomplete="off" /><button type="submit" class="eps-btn eps-btn-primary eps-btn-xs">Send</button></form>"#
                    );
                }
            }
        }
        WebCardKind::Approval {
            approval_id,
            requester_label,
            project,
            swarm_id,
            op_summary,
        } => {
            let aid = escape_html(approval_id);
            let _ = write!(
                out,
                r#"<div class="eps-card-body"><strong>{}</strong> requests dispatch in <code>{}</code> / <code>{}</code></div><div class="eps-approval-op"><code>{}</code></div>"#,
                escape_html(requester_label),
                escape_html(project),
                escape_html(swarm_id),
                escape_html(op_summary)
            );
            if card.status == WebCardStatus::Open && !opts.read_only {
                let _ = write!(
                    out,
                    r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-card-id="{cid}" data-for-swarm="false"{peer_attr}>Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-card-id="{cid}" data-for-swarm="true"{peer_attr}>Approve for Swarm</button><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}" data-card-id="{cid}"{peer_attr}>Deny</button></div>"#
                );
            }
        }
        WebCardKind::Handoff {
            branch,
            commit,
            checks,
            summary,
            ..
        } => {
            if !summary.trim().is_empty() {
                let _ = write!(
                    out,
                    r#"<p class="eps-card-body">{}</p>"#,
                    escape_html(summary)
                );
            }
            out.push_str(r#"<div class="eps-card-tags">"#);
            if let Some(b) = branch {
                let _ = write!(
                    out,
                    r#"<span class="eps-chip eps-chip-mono">branch: {}</span>"#,
                    escape_html(b)
                );
            }
            if let Some(c) = commit {
                let _ = write!(
                    out,
                    r#"<span class="eps-chip eps-chip-mono">{}</span>"#,
                    escape_html(c)
                );
            }
            if let Some(chk) = checks {
                let _ = write!(
                    out,
                    r#"<span class="eps-chip eps-chip-ok">{}</span>"#,
                    escape_html(chk)
                );
            }
            out.push_str("</div>");
        }
        WebCardKind::Review {
            verdict, findings, ..
        } => {
            let verdict_cls = if verdict.to_ascii_uppercase().contains("REFUTED")
                && !verdict.to_ascii_uppercase().contains("NO REFUTATION")
            {
                "eps-chip-err"
            } else {
                "eps-chip-ok"
            };
            let _ = write!(
                out,
                r#"<div class="eps-card-tags"><span class="eps-chip {verdict_cls}">{}</span></div>"#,
                escape_html(verdict)
            );
            if !findings.is_empty() {
                out.push_str(r#"<ul class="eps-card-findings">"#);
                for f in findings {
                    let _ = write!(out, "<li>{}</li>", escape_html(f));
                }
                out.push_str("</ul>");
            }
        }
        WebCardKind::Artifact {
            artifact_kind,
            preview,
        } => {
            let _ = write!(
                out,
                r#"<div class="eps-card-tags"><span class="eps-chip eps-chip-subtle">{}</span></div><pre class="eps-card-preview">{}</pre>"#,
                escape_html(artifact_kind),
                escape_html(preview)
            );
        }
        WebCardKind::Alert { severity, message } => {
            let _ = write!(
                out,
                r#"<p class="eps-card-body"><strong>{}</strong>: {}</p><div class="eps-card-actions"><button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="open-diagnostics">Inspect Diagnostics</button></div>"#,
                escape_html(severity),
                escape_html(message)
            );
        }
        WebCardKind::Custom {
            body_md, actions, ..
        } => {
            if !body_md.trim().is_empty() {
                let _ = write!(
                    out,
                    r#"<p class="eps-card-body">{}</p>"#,
                    escape_html(body_md)
                );
            }
            if card.status == WebCardStatus::Open && !opts.read_only && !actions.is_empty() {
                out.push_str(r#"<div class="eps-card-choices">"#);
                for act in actions {
                    let esc_act = escape_html(act);
                    let _ = write!(
                        out,
                        r#"<button type="button" class="eps-card-choice" data-action="respond-card" data-card-id="{cid}"{swarm_attr}{peer_attr} data-action-name="{esc_act}" data-choice="{esc_act}">{esc_act}</button>"#
                    );
                }
                out.push_str("</div>");
            }
        }
    }

    if let Some(resp) = &card.response_summary
        && !resp.trim().is_empty()
    {
        let _ = write!(
            out,
            r#"<div class="eps-card-response">Response: <span>{}</span></div>"#,
            escape_html(resp)
        );
    }

    render_card_error(opts.card_error, out);

    if opts.in_inbox {
        let is_approval = matches!(card.kind, WebCardKind::Approval { .. });
        let is_resolved = card.status != WebCardStatus::Open;
        render_snooze_footer(
            &card.card_id,
            &peer_attr,
            opts.is_snoozed,
            is_resolved,
            is_approval,
            opts.wake_on_activity,
            out,
        );
    }

    out.push_str("</li>");
}

fn render_approval_card(rec: &ApprovalRecord, opts: CardRenderOpts<'_>, out: &mut String) {
    let aid = escape_html(&rec.approval_id);
    let req_label = escape_html(&rec.requester_label);
    let tier_cls = trust_tier_class(rec.requester_tier);
    let tier_lbl = trust_tier_label(rec.requester_tier);
    let proj = escape_html(rec.project.as_str());
    let sw = escape_html(rec.swarm_id.as_str());
    let op = escape_html(&rec.op_summary);
    let (status_cls, status_lbl) = approval_status_badge(rec.status);
    let peer_attr = opts
        .peer_id
        .map(|p| format!(r#" data-peer-id="{}""#, escape_html(p.as_str())))
        .unwrap_or_default();
    let pending_cls = if rec.status == ApprovalStatus::Pending {
        " is-pending"
    } else {
        ""
    };
    let focused_cls = if opts.is_focused {
        " eps-triage-focused"
    } else {
        ""
    };
    let expanded_cls = if opts.is_expanded { " is-expanded" } else { "" };
    let snoozed_cls = if opts.is_snoozed { " is-snoozed" } else { "" };

    let _ = write!(
        out,
        r#"<li class="eps-approval-card{pending_cls}{focused_cls}{expanded_cls}{snoozed_cls}" data-approval-id="{aid}"><div class="eps-approval-head"><span class="eps-approval-requester">{}<strong>{req_label}</strong><span class="eps-chip {tier_cls}">{tier_lbl}</span>"#,
        icons::NODE
    );
    if let Some(node) = opts
        .node_label
        .filter(|s| !s.trim().is_empty() && !is_raw_hex_peer_id(s))
    {
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Origin node {}">{}</span>"#,
            escape_html(node),
            escape_html(node)
        );
    }
    if let Some(principal) = opts.delegated_by.filter(|s| !s.trim().is_empty()) {
        let _ = write!(
            out,
            r#"<span class="eps-provenance-badge">delegated by {}</span>"#,
            escape_html(principal)
        );
    }
    let _ = write!(
        out,
        r#"</span><span class="eps-chip {status_cls}">{status_lbl}</span></div>"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-approval-targets"><span class="eps-chip eps-chip-mono">proj:{proj}</span><span class="eps-chip eps-chip-subtle">swarm:{sw}</span></div>"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-approval-op"><code>{op}</code></div>"#
    );
    out.push_str(r#"<div class="eps-approval-meta eps-tabular">"#);
    let _ = write!(out, r#"<span>id: {aid}</span>"#);
    if let Some(decided_by) = &rec.decided_by
        && !decided_by.trim().is_empty()
    {
        let _ = write!(out, r#"<span>by {}</span>"#, escape_html(decided_by));
    }
    out.push_str("</div>");

    if rec.status == ApprovalStatus::Pending {
        let _ = write!(
            out,
            r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="false"{peer_attr}>Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="true"{peer_attr}>Approve for Swarm</button><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}"{peer_attr}>Deny</button></div>"#
        );
    }

    render_card_error(opts.card_error, out);

    if opts.in_inbox {
        render_snooze_footer(
            &rec.approval_id,
            &peer_attr,
            opts.is_snoozed,
            rec.status != ApprovalStatus::Pending,
            true,
            opts.wake_on_activity,
            out,
        );
    }

    out.push_str("</li>");
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        ApprovalRecord, ApprovalStatus, BoardMessage, EntryId, EntryKind, InboxProjectionItem,
        InboxProjectionSnapshot, InboxTier, MemberState, ModelConfig, NodeTrustTier, PeerId,
        ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, SessionEntry, SessionId, SwarmId,
        SwarmMember, SwarmRoster, WorkspaceMode,
    };

    use super::*;
    use crate::state::RendezvousPairingView;

    fn make_member(
        name: &str,
        parent: Option<&str>,
        state: MemberState,
        host_peer: Option<PeerId>,
    ) -> SwarmMember {
        SwarmMember {
            name: name.to_owned(),
            session_id: SessionId::from(format!("sess-{name}")),
            model: ModelConfig::new("gemini-4-neon"),
            workspace_path: format!("/tmp/{name}"),
            workspace_mode: WorkspaceMode::Worktree,
            branch: Some(format!("swarm/{name}")),
            state,
            depth: 0,
            last_board_seq: 0,
            spawned_by: parent.map(str::to_owned),
            parent: parent.map(str::to_owned),
            host_peer,
            ephemeral: false,
        }
    }

    #[test]
    fn swarm_board_and_agents_tabs_render_retired_disclosure_mentions_and_zero_inline_styles() {
        let mut state = WebUiState::new();
        let raw_hex_peer = PeerId::from("a".repeat(64));
        state
            .peer_labels
            .insert(raw_hex_peer.clone(), "dev-server".to_owned());
        state.local_peer_id = Some(PeerId::from("b".repeat(64)));

        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            make_member("coordinator", None, MemberState::Working, None),
        );
        members.insert(
            "ui-director".to_owned(),
            make_member(
                "ui-director",
                Some("coordinator"),
                MemberState::Waiting,
                None,
            ),
        );
        members.insert(
            "ui-swarm-inbox".to_owned(),
            make_member(
                "ui-swarm-inbox",
                Some("ui-director"),
                MemberState::Working,
                Some(raw_hex_peer.clone()),
            ),
        );
        members.insert(
            "depth-3-worker".to_owned(),
            make_member(
                "depth-3-worker",
                Some("ui-swarm-inbox"),
                MemberState::Stopped,
                None,
            ),
        );
        members.insert(
            "depth-4-worker".to_owned(),
            make_member(
                "depth-4-worker",
                Some("depth-3-worker"),
                MemberState::Killed,
                None,
            ),
        );

        let roster = SwarmRoster {
            swarm_id: SwarmId::from("sw-ui"),
            title: "UI Polish".to_owned(),
            base_repo_path: "/tmp/repo".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members,
            stall_timeout_ms: None,
            created_at_ms: 1,
            archived: false,
            archived_at_ms: None,
        };
        let board = vec![BoardMessage {
            seq: 1,
            ts_ms: 10,
            swarm_id: SwarmId::from("sw-ui"),
            from: "ui-director".to_owned(),
            delegated_by: None,
            mentions: vec!["ui-swarm-inbox".to_owned()],
            body: "[URGENT] @ui-swarm-inbox polish the board renderer".to_owned(),
            op_id: None,
            origin_peer: None,
            lamport_ts: Some(0),
        }];
        state.hydrate_swarm(roster, board, 1);
        state
            .unread_mentions_by_swarm
            .entry(crate::state::SwarmKey::local(SwarmId::from("sw-ui")))
            .or_default()
            .insert("ui-swarm-inbox".to_owned(), 3);

        let mut board_html = String::new();
        render_swarm_board_canvas(&state, &mut board_html);
        assert!(!board_html.contains("style=\""));
        assert!(board_html.contains("[proj:epsilon]"));
        assert!(board_html.contains("eps-board-msg is-urgent"));
        assert!(board_html.contains(r#"class="eps-inline-mention">@ui-swarm-inbox</span>"#));
        assert!(board_html.contains(r#"data-action="post-board""#));
        assert!(board_html.contains("Posting as <strong>user</strong>"));

        let mut agents_html = String::new();
        render_swarm_agents_canvas(&state, &mut agents_html);
        assert!(!agents_html.contains("style=\""));
        assert!(agents_html.contains("Show 2 retired"));
        assert!(!agents_html.contains("depth-3-worker"));
        assert!(!agents_html.contains("depth-4-worker"));
        assert!(agents_html.contains("dev-server"));
        assert!(!agents_html.contains(raw_hex_peer.as_str()));
        assert!(agents_html.contains("@3"));

        state
            .show_retired_workers
            .insert(crate::state::SwarmKey::local(SwarmId::from("sw-ui")));
        let mut expanded_html = String::new();
        render_swarm_agents_canvas(&state, &mut expanded_html);
        assert!(expanded_html.contains("Hide 2 retired"));
        assert!(expanded_html.contains("eps-depth-3"));
        assert!(expanded_html.contains("eps-depth-deep"));
        assert!(expanded_html.contains("depth-3-worker"));
        assert!(expanded_html.contains("depth-4-worker"));
    }

    #[test]
    fn inbox_canvas_and_branches_modal_render_without_secret_echo_or_inline_styles() {
        let mut state = WebUiState::new();
        state.rendezvous_pairing = Some(RendezvousPairingView {
            rendezvous_url: "https://relay.example.invalid".to_owned(),
            swarm_id: SwarmId::from("sw-secret"),
            target_peer_id: PeerId::from("c".repeat(64)),
            swarm_id_hash: "deadbeef1234567890".to_owned(),
        });
        state.inbox_approvals = vec![ApprovalRecord {
            approval_id: "appr-1".to_owned(),
            dispatch_id: "disp-1".to_owned(),
            requester_peer: PeerId::from("d".repeat(64)),
            requester_label: "dev-server".to_owned(),
            requester_tier: NodeTrustTier::DevServer,
            swarm_id: SwarmId::from("sw-ui"),
            project: ProjectSlug::from("epsilon"),
            op_summary: "spawn_member:ui-swarm-inbox".to_owned(),
            payload_sha256_hex: "e".repeat(64),
            request: RemoteDispatchRequest {
                dispatch_id: "disp-1".to_owned(),
                requester_peer: PeerId::from("d".repeat(64)),
                target_peer: PeerId::from("local"),
                swarm_id: SwarmId::from("sw-ui"),
                project: ProjectSlug::from("epsilon"),
                op: RemoteDispatchOp::SpawnMember {
                    swarm_id: SwarmId::from("sw-ui"),
                    project: ProjectSlug::from("epsilon"),
                    member_name: "ui-swarm-inbox".to_owned(),
                    brief: "Polish inspector".to_owned(),
                    model: Some(ModelConfig::new("gemini-4-neon")),
                    workspace_mode: WorkspaceMode::Worktree,
                    git_bundle_b64: None,
                    git_ref: None,
                },
                issued_at_ms: 1,
                expires_at_ms: 60_001,
                payload_sha256_hex: "e".repeat(64),
                signature_hex: "f".repeat(128),
            },
            status: ApprovalStatus::Pending,
            created_at_ms: 1,
            expires_at_ms: 60_001,
            decided_at_ms: None,
            decided_by: None,
        }];
        state.inbox_projection = InboxProjectionSnapshot::from_items(
            vec![InboxProjectionItem {
                id: "appr-1".to_owned(),
                approval_id: Some("appr-1".to_owned()),
                tier: InboxTier::NeedsApproval,
                item_kind: Some(InboxItemKind::Approval),
                card_kind: Some("approval".to_owned()),
                node_label: Some("mac".to_owned()),
                from: Some("chief-of-staff".to_owned()),
                delegated_by: Some("user".to_owned()),
                title: "Dispatch approval".to_owned(),
                summary: "spawn_member:ui-swarm-inbox".to_owned(),
                status: "pending".to_owned(),
                ..InboxProjectionItem::default()
            }],
            100,
            1,
            None,
        );
        state.recompute_inbox_pending_count();

        let mut inbox_html = String::new();
        render_inbox_canvas(&state, &mut inbox_html);
        assert!(!inbox_html.contains("style=\""));
        assert!(inbox_html.contains(r#"data-action="open-modal" data-modal="pair_mobile""#));
        assert!(inbox_html.contains("Pair Mobile"));
        assert!(inbox_html.contains("delegated by user"));
        assert!(inbox_html.contains("mac"));
        assert!(!inbox_html.contains("deadbeef1234567890"));
        assert!(!inbox_html.contains("relay.example.invalid"));
        assert!(!inbox_html.contains(&"c".repeat(64)));
        assert!(!inbox_html.contains(&"d".repeat(64)));

        // Branches visual timeline modal
        state.tree_entries = vec![
            SessionEntry {
                id: EntryId::from("e0"),
                parent_id: None,
                ts_ms: 1,
                kind: EntryKind::UserMessage {
                    text: "root prompt".to_owned(),
                    mode: epsilon_proto::PromptMode::Normal,
                },
            },
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::UserMessage {
                    text: "child branch".to_owned(),
                    mode: epsilon_proto::PromptMode::Normal,
                },
            },
        ];
        let mut tree_html = String::new();
        render_branches_modal(&state, &mut tree_html);
        assert!(!tree_html.contains("style=\""));
        assert!(tree_html.contains("eps-depth-0"));
        assert!(tree_html.contains("eps-depth-1"));
        assert!(tree_html.contains("root prompt"));
        assert!(tree_html.contains(r#"data-action="switch-branch""#));
        assert!(tree_html.contains(r#"data-action="fork-branch""#));
    }
}
