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
    ApprovalRecord, ApprovalStatus, BoardEntryKind, BoardMessage, InboxItemKind,
    InboxProjectionItem, InboxTier, MemberState, PeerId, TaskInfo, TaskState,
};

use crate::artifact_state::ArtifactBoardFilter;
use crate::html::artifact_drawer::{format_bytes, format_provenance_badge};
use crate::html::{
    approval_status_badge, escape_html, is_urgent_board_body, member_dot_class, member_state_label,
    trust_tier_class, trust_tier_label,
};
use crate::icons;
use crate::markdown::{escape_html_attr, render_markdown, strip_ansi};
use crate::state::{
    SwarmTreeRow, WebCardKind, WebCardStatus, WebCardView, WebUiState, is_member_active,
    truncate_single_line,
};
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

fn card_sort_ts(card: &WebCardView) -> u64 {
    if card.created_at_ms > 0 {
        card.created_at_ms
    } else {
        card.updated_at_ms
    }
}

/// Highlight `@mention` tokens in already-escaped HTML produced by [`render_markdown`],
/// strictly skipping HTML tag markup and skipping inside `<code>`, `<pre>`, `<a>`, and `<button>`.
fn highlight_mentions_in_html(html: &str, out: &mut String) {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut skip_depth: usize = 0;

    while i < len {
        if bytes[i] == b'<' {
            let start = i;
            let mut end = i + 1;
            while end < len && bytes[end] != b'>' {
                end += 1;
            }
            if end < len {
                end += 1;
            }
            let tag = &html[start..end];
            let inner = tag.trim_start_matches('<').trim_end_matches('>').trim();
            let is_closing = inner.starts_with('/');
            let tag_name = inner
                .trim_start_matches('/')
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            if tag_name.eq_ignore_ascii_case("code")
                || tag_name.eq_ignore_ascii_case("pre")
                || tag_name.eq_ignore_ascii_case("a")
                || tag_name.eq_ignore_ascii_case("button")
            {
                if is_closing {
                    skip_depth = skip_depth.saturating_sub(1);
                } else if !inner.ends_with('/') {
                    skip_depth = skip_depth.saturating_add(1);
                }
            }
            out.push_str(tag);
            i = end;
            continue;
        }

        if skip_depth == 0 && bytes[i] == b'@' {
            let preceded_by_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if !preceded_by_ident {
                let start = i + 1;
                let mut end = start;
                while end < len
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'_'
                        || bytes[end] == b'-')
                {
                    end += 1;
                }
                if end > start {
                    out.push_str(r#"<span class="eps-inline-mention">"#);
                    out.push_str(&html[i..end]);
                    out.push_str("</span>");
                    i = end;
                    continue;
                }
            }
        }

        let ch_len = html[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&html[i..i + ch_len]);
        i += ch_len;
    }
}

fn render_board_markdown_with_mentions(body: &str, out: &mut String) {
    let rendered = render_markdown(body);
    highlight_mentions_in_html(&rendered, out);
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

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

const fn month_abbr(month: u32) -> &'static str {
    match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        _ => "???",
    }
}

/// Deterministically render a `<time class="eps-ts">` element from a millisecond timestamp
/// without wall-clock dependencies (`WUI-P1-15`).
fn render_time_el(ts_ms: u64, out: &mut String) {
    if ts_ms == 0 {
        return;
    }
    const Y2K_MS: u64 = 946_684_800_000;
    if ts_ms < Y2K_MS {
        let _ = write!(
            out,
            r#"<time class="eps-ts eps-tabular" title="{ts_ms} ms">{ts_ms} ms</time>"#
        );
        return;
    }
    let total_secs = ts_ms / 1_000;
    let days = (total_secs / 86_400) as i64;
    let sec_of_day = total_secs % 86_400;
    let hour = sec_of_day / 3_600;
    let min = (sec_of_day % 3_600) / 60;
    let sec = sec_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    let mon = month_abbr(month);
    let _ = write!(
        out,
        r#"<time class="eps-ts eps-tabular" datetime="{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z" title="{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC">{mon} {day:02} {hour:02}:{min:02}</time>"#
    );
}

/// Calm shimmer loading placeholder preventing fake empty-state flashes (`WUI-P0-07`).
fn render_loading_skeleton(label: &str, card_count: usize, out: &mut String) {
    let _ = write!(
        out,
        r#"<div class="eps-loading-state" role="status" aria-live="polite" aria-label="{}">"#,
        escape_html(label)
    );
    out.push_str(r#"<span class="eps-skeleton eps-skeleton-title" aria-hidden="true"></span>"#);
    for _ in 0..card_count {
        out.push_str(r#"<span class="eps-skeleton eps-skeleton-card" aria-hidden="true"></span>"#);
    }
    out.push_str(
        r#"<span class="eps-skeleton eps-skeleton-line is-short" aria-hidden="true"></span></div>"#,
    );
}

const fn board_kind_badge(kind: BoardEntryKind) -> Option<(&'static str, &'static str)> {
    match kind {
        BoardEntryKind::Message => None,
        BoardEntryKind::DecisionRequest => Some(("Decision", "eps-chip-warn")),
        BoardEntryKind::Handoff => Some(("Handoff", "eps-chip-accent")),
        BoardEntryKind::TaskCard => Some(("Task", "eps-chip-subtle")),
        BoardEntryKind::ReviewVerdict => Some(("Review", "eps-chip-ok")),
        BoardEntryKind::SystemAlert => Some(("Alert", "eps-chip-err")),
        BoardEntryKind::Card => Some(("Card", "eps-chip-accent")),
        BoardEntryKind::CardResponse => Some(("Resolution", "eps-chip-ok")),
    }
}

const fn member_sort_rank(state: MemberState) -> u8 {
    match state {
        MemberState::Working => 0,
        MemberState::Waiting => 1,
        MemberState::Stopped => 2,
        MemberState::Killed => 3,
    }
}

const fn is_task_running(state: &TaskState) -> bool {
    matches!(state, TaskState::Running)
}

const fn is_task_failed(state: &TaskState) -> bool {
    matches!(state, TaskState::Failed { .. })
        || matches!(state, TaskState::Exited { exit_code } if *exit_code != 0)
}

const fn task_sort_rank(state: &TaskState) -> u8 {
    if is_task_running(state) {
        0
    } else if is_task_failed(state) {
        1
    } else {
        2
    }
}

fn active_swarm_board_key(state: &WebUiState) -> String {
    if let Some(key) = state.active_swarm_key() {
        let host = key
            .host_peer
            .as_ref()
            .map(|p| p.as_str())
            .unwrap_or("local");
        return format!("{host}:{}", key.swarm_id.as_str());
    }
    if let Some(roster) = &state.swarm_roster {
        return format!("local:{}", roster.swarm_id.as_str());
    }
    "local:default".to_owned()
}

fn active_remote_peer_label(state: &WebUiState) -> Option<&str> {
    state
        .active_swarm_host_peer
        .as_ref()
        .and_then(|p| human_remote_node_label(state, p))
        .or_else(|| {
            state
                .remote_session_view
                .as_ref()
                .and_then(|r| human_remote_node_label(state, &r.peer_id))
        })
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
        r#"<div class="eps-scroll-area eps-center-scroll" data-scroll-key="inbox" tabindex="0"><main class="eps-center-main eps-inbox-canvas">"#,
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

    if state.inbox_loading && state.inbox_projection.items.is_empty() {
        render_loading_skeleton("Loading attention inbox", 3, out);
    } else {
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
                        render_projection_item(
                            state,
                            item,
                            focused_id == Some(item.id.as_str()),
                            out,
                        );
                    }
                    out.push_str("</ul>");
                }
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
    let item_ts_ms = if item.updated_at_ms > 0 {
        item.updated_at_ms
    } else {
        item.created_at_ms
    };
    render_time_el(item_ts_ms, out);
    let expand_lbl = if is_expanded {
        "Collapse item"
    } else {
        "Expand item"
    };
    let aria_expanded = if is_expanded { "true" } else { "false" };
    let expand_ico = if is_expanded {
        icons::CHEVRON_DOWN
    } else {
        icons::CHEVRON_RIGHT
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-card-expand-btn" data-action="inbox-toggle-expand" data-item-id="{id_esc}" aria-expanded="{aria_expanded}" title="{expand_lbl}" aria-label="{expand_lbl}">{expand_ico}</button>"#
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
        let collapsed_cls = if is_expanded { "" } else { " is-collapsed" };
        let _ = write!(
            out,
            r#"<div class="eps-card-body eps-prose{collapsed_cls}">{}</div>"#,
            render_markdown(&item.summary)
        );
    }

    // Actions for open canonical projection items
    if !is_resolved {
        if is_approval {
            let aid = escape_html(item.approval_id.as_deref().unwrap_or(item.id.as_str()));
            let _ = write!(
                out,
                r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-card-id="{card_id_esc}" data-for-swarm="false"{peer_attr}>Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-card-id="{card_id_esc}" data-for-swarm="true"{peer_attr} title="Warning: grants ongoing approval for matching dispatches in this swarm without prompting again">Approve for Swarm</button><input type="text" class="eps-input" name="deny_reason" aria-label="Optional reason for denial" placeholder="Deny reason (optional)…" autocomplete="off" /><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}" data-card-id="{card_id_esc}"{peer_attr}>Deny</button></div>"#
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
                r#"<form class="eps-card-reply-form" data-action="respond-card-form" data-card-id="{card_id_esc}"{swarm_attr}{peer_attr}><input type="text" class="eps-input eps-inbox-reply-input" name="card_reply" aria-label="Reply to inbox item" placeholder="Write a reply…" autocomplete="off" /><button type="submit" class="eps-btn eps-btn-primary eps-btn-xs">Send</button></form>"#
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
    let board_swarm_key = active_swarm_board_key(state);
    let board_swarm_key_esc = escape_html(&board_swarm_key);
    let _ = write!(
        out,
        r#"<div class="eps-scroll-area eps-center-scroll" data-scroll-key="board" data-board-swarm-key="{board_swarm_key_esc}" tabindex="0"><main class="eps-center-main eps-board-canvas">"#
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
    if state.is_remote_swarm() {
        let peer_lbl = active_remote_peer_label(state).unwrap_or("remote");
        if state.is_active_swarm_read_only() {
            let _ = write!(
                out,
                r#"<span class="eps-peer-badge" title="Remote peer swarm is read-only">[{}] read-only</span>"#,
                escape_html(peer_lbl)
            );
        } else {
            let _ = write!(
                out,
                r#"<span class="eps-peer-badge" title="Remote peer swarm">[{}]</span>"#,
                escape_html(peer_lbl)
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
            let has_roster = state.swarm_rosters.contains_key(&sw_key)
                || (state.swarm_roster.is_some()
                    && state.active_swarm_key().as_ref() == Some(&sw_key));
            let display_count = if has_roster {
                state.swarm_active_member_count(&sw_key)
            } else {
                sw.member_count
            };
            let _ = write!(
                out,
                r#"<button type="button" class="eps-chip-btn{active}" data-action="open-swarm" data-swarm-id="{sid}"{host_attr}><span>{sid}</span>{node_badge}<span class="eps-swarm-picker-count eps-tabular">{display_count}</span></button>"#
            );
        }
        out.push_str("</div>");
    }

    let is_remote_board_read_only = state.is_active_swarm_read_only();
    let non_artifact_cards: Vec<WebCardView> = state
        .board_cards
        .iter()
        .filter(|c| !matches!(c.kind, WebCardKind::Artifact { .. }))
        .cloned()
        .collect();
    let open_non_artifact_cards: Vec<WebCardView> = non_artifact_cards
        .iter()
        .filter(|c| c.status == WebCardStatus::Open)
        .cloned()
        .collect();
    let mut artifact_cards: Vec<&WebCardView> = state
        .board_cards
        .iter()
        .filter(|c| matches!(c.kind, WebCardKind::Artifact { .. }))
        .collect();
    artifact_cards.sort_by(|a, b| {
        card_sort_ts(a)
            .cmp(&card_sort_ts(b))
            .then_with(|| a.card_id.cmp(&b.card_id))
    });

    // Crisp filter bar: [All | Open Cards | Artifacts (N)]
    let filter = state.board_artifact_filter;
    let all_active = filter == ArtifactBoardFilter::All;
    let open_active = filter == ArtifactBoardFilter::OpenCards;
    let art_active = filter == ArtifactBoardFilter::Artifacts;
    let _ = write!(
        out,
        r#"<div class="eps-board-filter-bar" role="group" aria-label="Filter swarm board"><button type="button" class="eps-board-filter-btn{}" data-action="set-board-artifact-filter" data-filter="all" aria-pressed="{}">All</button><button type="button" class="eps-board-filter-btn{}" data-action="set-board-artifact-filter" data-filter="open_cards" aria-pressed="{}">Open Cards</button><button type="button" class="eps-board-filter-btn{}" data-action="set-board-artifact-filter" data-filter="artifacts" aria-pressed="{}">Artifacts ({})</button></div>"#,
        if all_active { " is-active" } else { "" },
        if all_active { "true" } else { "false" },
        if open_active { " is-active" } else { "" },
        if open_active { "true" } else { "false" },
        if art_active { " is-active" } else { "" },
        if art_active { "true" } else { "false" },
        artifact_cards.len(),
    );

    match filter {
        ArtifactBoardFilter::OpenCards => {
            out.push_str(r#"<div class="eps-center-group">"#);
            let _ = write!(
                out,
                r#"<div class="eps-group-head"><span>Open Cards</span><span class="eps-group-count eps-tabular">{}</span></div>"#,
                open_non_artifact_cards.len()
            );
            if open_non_artifact_cards.is_empty() {
                out.push_str(r#"<div class="eps-empty">No open cards on this board.</div>"#);
            } else {
                render_web_card_list(
                    &open_non_artifact_cards,
                    &state.inbox_card_errors,
                    is_remote_board_read_only,
                    out,
                );
            }
            out.push_str("</div>");
        }
        ArtifactBoardFilter::Artifacts => {
            out.push_str(r#"<div class="eps-center-group">"#);
            let _ = write!(
                out,
                r#"<div class="eps-group-head"><span>Artifacts</span><span class="eps-group-count eps-tabular">{}</span></div>"#,
                artifact_cards.len()
            );
            if state.swarm_loading && artifact_cards.is_empty() {
                render_loading_skeleton("Loading swarm artifacts", 3, out);
            } else if artifact_cards.is_empty() {
                out.push_str(
                    r#"<div class="eps-empty">No artifacts shared on this board yet.</div>"#,
                );
            } else {
                out.push_str(
                    r#"<ol class="eps-board-list eps-board-list-wide" role="log" aria-live="polite" aria-label="Swarm board artifacts">"#,
                );
                for card in &artifact_cards {
                    let opts = CardRenderOpts {
                        read_only: is_remote_board_read_only,
                        card_error: lookup_web_card_error(card, &state.inbox_card_errors),
                        ..CardRenderOpts::default()
                    };
                    render_web_card(card, 0, opts, out);
                }
                out.push_str("</ol>");
            }
            out.push_str("</div>");
        }
        ArtifactBoardFilter::All => {
            // Non-artifact open cards remain in the top section; CardKind::Artifact cards
            // are NEVER hoisted above messages and instead merge chronologically inline below.
            if !open_non_artifact_cards.is_empty() {
                out.push_str(r#"<div class="eps-center-group">"#);
                let _ = write!(
                    out,
                    r#"<div class="eps-group-head"><span>Open Cards</span><span class="eps-group-count eps-tabular">{}</span></div>"#,
                    open_non_artifact_cards.len()
                );
                render_web_card_list(
                    &open_non_artifact_cards,
                    &state.inbox_card_errors,
                    is_remote_board_read_only,
                    out,
                );
                out.push_str("</div>");
            }

            let closed_non_artifact_cards: Vec<&WebCardView> = state
                .board_cards
                .iter()
                .filter(|c| {
                    !matches!(c.kind, WebCardKind::Artifact { .. })
                        && c.status != WebCardStatus::Open
                })
                .collect();

            enum BoardStreamItem<'a> {
                Message(&'a BoardMessage, u64),
                Card(&'a WebCardView, u64),
            }
            impl<'a> BoardStreamItem<'a> {
                fn sort_key(&self) -> (u64, u8, u64, &'a str) {
                    match self {
                        Self::Message(msg, ts) => (*ts, 0, msg.seq, ""),
                        Self::Card(card, ts) => (*ts, 1, 0, card.card_id.as_str()),
                    }
                }
            }

            let mut stream: Vec<BoardStreamItem<'_>> = Vec::with_capacity(
                state.board_messages.len() + artifact_cards.len() + closed_non_artifact_cards.len(),
            );
            for msg in &state.board_messages {
                let ts_ms = state
                    .board_message_view(msg.seq)
                    .map(|v| v.ts_ms)
                    .filter(|&t| t > 0)
                    .unwrap_or(msg.ts_ms);
                stream.push(BoardStreamItem::Message(msg, ts_ms));
            }
            for card in &artifact_cards {
                stream.push(BoardStreamItem::Card(card, card_sort_ts(card)));
            }
            for card in &closed_non_artifact_cards {
                stream.push(BoardStreamItem::Card(card, card_sort_ts(card)));
            }
            stream.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));

            out.push_str(r#"<div class="eps-center-group">"#);
            let total_entries = stream.len();
            let _ = write!(
                out,
                r#"<div class="eps-group-head"><span>Discussion &amp; Reports</span><span class="eps-group-count eps-tabular">{total_entries}</span></div>"#
            );

            if state.swarm_loading && stream.is_empty() {
                render_loading_skeleton("Loading swarm board", 4, out);
            } else if stream.is_empty() {
                out.push_str(
                    r#"<div class="eps-empty">No board messages yet. Mention an agent with <code>@name</code> below.</div>"#,
                );
            } else {
                // Windowed latest-N rendering (default 40, WUI-P0-04) so giant boards stay <2,500 DOM nodes.
                let visible_limit = state.board_visible_limit.max(1);
                let start_idx = total_entries.saturating_sub(visible_limit);
                let visible_items = &stream[start_idx..];
                let remaining = start_idx;

                if remaining > 0 {
                    let _ = write!(
                        out,
                        r#"<div class="eps-board-load-more-wrap"><button type="button" class="eps-board-load-more" data-action="load-more-board">Load earlier ({remaining} remaining)</button></div>"#
                    );
                }

                out.push_str(
                    r#"<ol class="eps-board-list eps-board-list-wide" role="log" aria-live="polite" aria-label="Swarm board messages">"#,
                );
                for entry in visible_items {
                    match entry {
                        BoardStreamItem::Message(msg, ts_ms) => {
                            let view = state.board_message_view(msg.seq);
                            let is_urgent = is_urgent_board_body(&msg.body);
                            let urgent_cls = if is_urgent { " is-urgent" } else { "" };
                            let _ = write!(
                                out,
                                r#"<li class="eps-board-msg{urgent_cls}" data-seq="{}">"#,
                                msg.seq
                            );
                            out.push_str(r#"<div class="eps-board-head">"#);

                            // Author + Board v2 delegated_by provenance (`WUI-P0-15`)
                            let delegated_by = view
                                .and_then(|v| v.delegated_by.as_deref())
                                .or(msg.delegated_by.as_deref())
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            if delegated_by.is_some() {
                                render_provenance_badge(Some(&msg.from), delegated_by, out);
                            } else {
                                let _ = write!(
                                    out,
                                    r#"<strong class="eps-board-author">{}</strong>"#,
                                    escape_html(&msg.from)
                                );
                            }

                            // Board v2 kind, resolved, and thread_id badges (`WUI-P0-15`)
                            if let Some(v) = view {
                                if let Some((kind_lbl, kind_cls)) = board_kind_badge(v.kind) {
                                    let _ = write!(
                                        out,
                                        r#"<span class="eps-chip {kind_cls}">{kind_lbl}</span>"#
                                    );
                                }
                                if v.is_resolved {
                                    out.push_str(
                                        r#"<span class="eps-chip eps-chip-ok">Resolved</span>"#,
                                    );
                                }
                                if let Some(tid) = v
                                    .thread_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    let esc_tid = escape_html(tid);
                                    let _ = write!(
                                        out,
                                        r#"<span class="eps-chip eps-chip-mono eps-chip-subtle" title="Thread {esc_tid}">thread:{esc_tid}</span>"#
                                    );
                                }
                            }

                            if is_urgent {
                                out.push_str(
                                    r#"<span class="eps-chip eps-chip-err">urgent</span>"#,
                                );
                            }

                            let _ = write!(
                                out,
                                r#"<span class="eps-board-seq eps-tabular">#{}</span>"#,
                                msg.seq
                            );

                            // Timestamp (`WUI-P1-15`)
                            render_time_el(*ts_ms, out);

                            // Copy button (`WUI-P0-12`, `WUI-P1-15`)
                            let copy_attr = escape_html_attr(&msg.body);
                            let _ = write!(
                                out,
                                r#"<button type="button" class="eps-msg-copy-btn eps-msg-copy" data-action="copy-text" data-copy-target="board" data-copy-text="{copy_attr}" title="Copy message" aria-label="Copy message">{}<span>Copy</span></button></div>"#,
                                icons::COPY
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
                            out.push_str(r#"<div class="eps-board-body eps-prose">"#);
                            render_board_markdown_with_mentions(&msg.body, out);
                            out.push_str("</div>");
                            out.push_str("</li>");
                        }
                        BoardStreamItem::Card(card, _) => {
                            let opts = CardRenderOpts {
                                read_only: is_remote_board_read_only,
                                card_error: lookup_web_card_error(card, &state.inbox_card_errors),
                                ..CardRenderOpts::default()
                            };
                            render_web_card(card, 0, opts, out);
                        }
                    }
                }
                out.push_str("</ol>");
            }
            out.push_str("</div>");
        }
    }

    out.push_str("</section></main></div>");

    // Docked Board composer with Jump-to-latest anchored inside `.eps-board-dock` (`WUI-P0-11`).
    let _ = write!(
        out,
        r#"<div class="eps-board-dock" data-board-swarm-key="{board_swarm_key_esc}"><button type="button" class="eps-jump-latest" data-action="jump-latest" hidden>↓ Jump to latest</button>"#
    );
    if state.is_active_swarm_read_only()
        && let Some(remote_peer) = state.active_swarm_key().and_then(|k| k.host_peer)
    {
        let label = human_remote_node_label(state, &remote_peer).unwrap_or("remote node");
        let label_esc = escape_html(label);
        let _ = write!(
            out,
            r#"<div class="eps-board-readonly-note" role="status">{}<span>Viewing remote board on <strong>{label_esc}</strong> — read-only</span></div>"#,
            icons::NODE
        );
        let _ = write!(
            out,
            r#"<div class="eps-board-composer is-readonly" aria-disabled="true"><div class="eps-board-composer-row eps-board-composer-meta"><span class="eps-board-composer-author">Remote peer <strong>{label_esc}</strong> is read-only</span><label class="eps-check-inline"><input type="checkbox" name="urgent" disabled /><span>Urgent</span></label></div><div class="eps-board-composer-row"><textarea name="board_text" class="eps-board-input" rows="1" aria-label="Post to swarm board" placeholder="Remote swarm board on {label_esc} is read-only" disabled></textarea><button type="button" class="eps-btn eps-btn-primary eps-btn-sm" disabled>Post</button></div></div>"#
        );
    } else {
        render_board_composer(state, &board_swarm_key, out);
    }
    out.push_str("</div>");
}

fn render_board_composer(state: &WebUiState, board_swarm_key: &str, out: &mut String) {
    let active_mentions: Vec<&str> = state
        .swarm_roster
        .as_ref()
        .map(|r| {
            let mut names: Vec<&str> = r
                .members
                .values()
                .filter(|m| is_member_active(m.state))
                .map(|m| m.name.as_str())
                .collect();
            names.sort_unstable();
            names
        })
        .unwrap_or_default();
    let mentions_csv = active_mentions.join(",");
    let _ = write!(
        out,
        r#"<form class="eps-board-composer" data-action="post-board" data-board-swarm-key="{}" data-board-mentions="{}">"#,
        escape_html(board_swarm_key),
        escape_html(&mentions_csv)
    );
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
    if !active_mentions.is_empty() {
        out.push_str(r#"<div class="eps-board-mentions" aria-label="Quick mentions">"#);
        for name in active_mentions.iter().take(6) {
            let esc = escape_html(name);
            let _ = write!(
                out,
                r#"<button type="button" class="eps-chip eps-chip-subtle eps-mention-chip" data-action="insert-mention" data-mention-name="{esc}" title="Mention @{esc}">@{esc}</button>"#
            );
        }
        out.push_str("</div>");
    }
    let urgent_checked = if state.board_urgent { " checked" } else { "" };
    let _ = write!(
        out,
        r#"<label class="eps-check-inline"><input type="checkbox" name="urgent" data-action="toggle-board-urgent"{urgent_checked} /><span>Urgent</span></label></div>"#
    );
    out.push_str(
        r#"<div class="eps-board-composer-row"><textarea name="board_text" class="eps-board-input" rows="1" aria-label="Post to swarm board" placeholder="Post to swarm board… (Enter to post, Shift+Enter for newline, @ to mention)"></textarea><button type="submit" class="eps-btn eps-btn-primary eps-btn-sm">Post</button></div></form>"#,
    );
}

// -----------------------------------------------------------------------------
// 3. First-Class Center Tab: Swarm Agents
// -----------------------------------------------------------------------------

fn agent_matches_query(row: &SwarmTreeRow, query_lower: &str) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    row.name.to_ascii_lowercase().contains(query_lower)
        || row.model.model.to_ascii_lowercase().contains(query_lower)
        || member_state_label(row.state).contains(query_lower)
        || row
            .branch
            .as_deref()
            .is_some_and(|b| b.to_ascii_lowercase().contains(query_lower))
}

fn render_agent_row(
    state: &WebUiState,
    row: &SwarmTreeRow,
    roster_swarm_id: &epsilon_proto::SwarmId,
    roster_sid_esc: &str,
    active_host_attr: &str,
    out: &mut String,
) {
    let name = escape_html(&row.name);
    let depth_cls = depth_class(row.depth);
    let sel_cls = if row.is_selected { " is-selected" } else { "" };
    let current_cls = if state.active_session_id.as_ref() == Some(&row.session_id) {
        " is-current"
    } else {
        ""
    };
    let retired_cls = if !is_member_active(row.state) {
        " is-retired"
    } else {
        ""
    };
    let dot_cls = member_dot_class(row.state);
    let state_lbl = member_state_label(row.state);
    let unread = if let Some(key) = state.active_swarm_key() {
        state.worker_unread_mentions_for_key(&key, &row.name)
    } else {
        state.worker_unread_mentions(roster_swarm_id, &row.name)
    };

    let _ = write!(
        out,
        r#"<li class="eps-worker-row {depth_cls}{sel_cls}{current_cls}{retired_cls}" data-depth="{}" data-member="{name}">"#,
        row.depth
    );
    let _ = write!(
        out,
        r#"<div class="eps-worker-main"><span class="eps-dot {dot_cls}" title="{state_lbl}"></span><button type="button" class="eps-worker-name" data-action="jump-worker" data-swarm-id="{roster_sid_esc}"{active_host_attr} data-member="{name}" title="Open chat with {name}">{name}</button>"#
    );
    if unread > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-unread-badge eps-tabular" title="{unread} unread mention(s)">@{unread}</span>"#
        );
    }
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-worker-jump" data-action="jump-worker" data-swarm-id="{roster_sid_esc}"{active_host_attr} data-member="{name}">Jump</button></div>"#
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
    if let Some(agent_rec) = state.agents.iter().find(|a| a.session_id == row.session_id)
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

pub(crate) fn render_swarm_agents_canvas(state: &WebUiState, out: &mut String) {
    let is_remote = state.is_remote_swarm() || state.is_viewing_remote();
    out.push_str(
        r#"<div class="eps-scroll-area eps-center-scroll" data-scroll-key="agents" tabindex="0"><main class="eps-center-main eps-agents-canvas">"#,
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
    if is_remote {
        let peer_lbl = active_remote_peer_label(state).unwrap_or("remote");
        let _ = write!(
            out,
            r#"<span class="eps-peer-badge" title="Spawning on remote peer swarms is disabled">[{}] read-only</span>"#,
            escape_html(peer_lbl)
        );
    } else {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="open-modal" data-modal="spawn_agent">{}<span>Spawn Agent</span></button>"#,
            icons::PLUS
        );
    }
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh agents" aria-label="Refresh agents">{}</button></div></div>"#,
        icons::REFRESH
    );

    if state.swarm_loading
        && state
            .swarm_roster
            .as_ref()
            .is_none_or(|r| r.members.is_empty())
    {
        render_loading_skeleton("Loading swarm agents", 4, out);
    } else if let Some(roster) = &state.swarm_roster {
        let rows = state.build_swarm_tree_rows();
        let active_count = rows.iter().filter(|r| is_member_active(r.state)).count();
        let retired_count = rows.len().saturating_sub(active_count);

        out.push_str(r#"<div class="eps-swarm-meta"><div class="eps-swarm-meta-top">"#);
        let _ = write!(
            out,
            r#"<strong class="eps-swarm-title">{}</strong><span class="eps-swarm-slug eps-tabular">{}</span>"#,
            escape_html(&roster.title),
            escape_html(roster.swarm_id.as_str())
        );
        out.push_str("</div>");
        let _ = write!(
            out,
            r#"<div class="eps-swarm-meta-sub" title="{active_count} active · {retired_count} retired"><span class="eps-tabular">{active_count} active</span><span class="eps-meta-sep" aria-hidden="true">·</span><span class="eps-tabular">{retired_count} retired</span><span class="eps-meta-sep" aria-hidden="true">·</span><span class="eps-tabular">{} total</span></div></div>"#,
            rows.len()
        );

        // Search + status filter toolbar (`WUI-P1-09`)
        let status_filter = match state
            .agents_status_filter
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "active" => "active",
            "retired" => "retired",
            _ => "all",
        };
        let _ = write!(
            out,
            r#"<div class="eps-agents-toolbar"><input type="search" class="eps-input eps-agents-search" data-action="agents-filter" value="{}" aria-label="Filter agents" placeholder="Filter agents…" autocomplete="off" /><div class="eps-agents-filters" role="group" aria-label="Filter agents by status">"#,
            escape_html(&state.agents_filter)
        );
        for (status_key, label, count) in [
            ("all", "All", rows.len()),
            ("active", "Active", active_count),
            ("retired", "Retired", retired_count),
        ] {
            let is_selected = status_filter == status_key;
            let active_cls = if is_selected { " is-active" } else { "" };
            let pressed = if is_selected { "true" } else { "false" };
            let _ = write!(
                out,
                r#"<button type="button" class="eps-agent-filter-chip{active_cls}" data-action="agents-status-filter" data-status="{status_key}" aria-pressed="{pressed}"><span>{label}</span><span class="eps-filter-count eps-tabular">{count}</span></button>"#
            );
        }
        out.push_str("</div></div>");

        if !rows.is_empty() {
            let query_lower = state.agents_filter.trim().to_ascii_lowercase();
            let mut active_rows: Vec<&SwarmTreeRow> = rows
                .iter()
                .filter(|r| is_member_active(r.state) && agent_matches_query(r, &query_lower))
                .collect();
            let mut retired_rows: Vec<&SwarmTreeRow> = rows
                .iter()
                .filter(|r| !is_member_active(r.state) && agent_matches_query(r, &query_lower))
                .collect();

            // Sort active-first (`Working` -> `Waiting` -> `Stopped` -> `Killed`, then name) (`WUI-P1-09`)
            active_rows.sort_by(|a, b| {
                member_sort_rank(a.state)
                    .cmp(&member_sort_rank(b.state))
                    .then_with(|| a.name.cmp(&b.name))
            });
            retired_rows.sort_by(|a, b| {
                member_sort_rank(a.state)
                    .cmp(&member_sort_rank(b.state))
                    .then_with(|| a.name.cmp(&b.name))
            });

            let roster_sid = escape_html(roster.swarm_id.as_str());
            let active_host_attr = state
                .active_swarm_host_peer
                .as_ref()
                .filter(|p| state.is_remote_peer(p))
                .map(|p| format!(r#" data-host-peer="{}""#, escape_html(p.as_str())))
                .unwrap_or_default();

            match status_filter {
                "active" => {
                    if active_rows.is_empty() {
                        out.push_str(r#"<div class="eps-empty">No matching active agents.</div>"#);
                    } else {
                        out.push_str(r#"<ul class="eps-worker-tree">"#);
                        for row in active_rows {
                            render_agent_row(
                                state,
                                row,
                                &roster.swarm_id,
                                &roster_sid,
                                &active_host_attr,
                                out,
                            );
                        }
                        out.push_str("</ul>");
                    }
                }
                "retired" => {
                    if retired_rows.is_empty() {
                        out.push_str(r#"<div class="eps-empty">No matching retired agents.</div>"#);
                    } else {
                        out.push_str(r#"<ul class="eps-worker-tree">"#);
                        for row in retired_rows {
                            render_agent_row(
                                state,
                                row,
                                &roster.swarm_id,
                                &roster_sid,
                                &active_host_attr,
                                out,
                            );
                        }
                        out.push_str("</ul>");
                    }
                }
                _ => {
                    if active_rows.is_empty() && retired_rows.is_empty() {
                        out.push_str(
                            r#"<div class="eps-empty">No agents match your current filter.</div>"#,
                        );
                    } else {
                        if !active_rows.is_empty() {
                            out.push_str(r#"<ul class="eps-worker-tree">"#);
                            for row in active_rows {
                                render_agent_row(
                                    state,
                                    row,
                                    &roster.swarm_id,
                                    &roster_sid,
                                    &active_host_attr,
                                    out,
                                );
                            }
                            out.push_str("</ul>");
                        }
                        if !retired_rows.is_empty() {
                            // Decoupled toggle placed ABOVE retired sublist (`Δy = 0` on collapse, `WUI-P1-09`)
                            let show_retired = state.agents_show_retired;
                            let verb = if show_retired { "Hide" } else { "Show" };
                            let aria_exp = if show_retired { "true" } else { "false" };
                            let _ = write!(
                                out,
                                r#"<div class="eps-retired-toggle-wrap"><button type="button" class="eps-retired-toggle eps-tabular" data-action="toggle-agents-retired" aria-expanded="{aria_exp}">{verb} {} retired</button></div>"#,
                                retired_rows.len()
                            );
                            if show_retired {
                                out.push_str(
                                    r#"<ul class="eps-worker-tree eps-worker-tree-retired">"#,
                                );
                                for row in retired_rows {
                                    render_agent_row(
                                        state,
                                        row,
                                        &roster.swarm_id,
                                        &roster_sid,
                                        &active_host_attr,
                                        out,
                                    );
                                }
                                out.push_str("</ul>");
                            }
                        }
                    }
                }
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
    out.push_str(r#"<div class="eps-modal-backdrop" data-action="close-modal">"#);
    out.push_str(
        r#"<div class="eps-modal eps-modal-wide eps-branches-modal" data-modal-kind="branches" role="dialog" aria-modal="true" aria-label="Session Branches" data-stop-propagation="true">"#,
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><div class="eps-panel-title-group">{}<h3>Session Branches</h3><span class="eps-chip eps-chip-subtle">⌘T</span></div><div class="eps-panel-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tree" title="Refresh branches" aria-label="Refresh branches">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div></div>"#,
        icons::BRANCH,
        icons::REFRESH,
        icons::CLOSE
    );

    out.push_str(
        r#"<div class="eps-modal-scroll eps-branches-body" data-scroll-key="branches" tabindex="0">"#,
    );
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
    let mut visible_tasks: Vec<&TaskInfo> = state
        .tasks
        .iter()
        .filter(|t| !state.dismissed_task_ids.contains(t.id.as_str()))
        .collect();

    // Sort: Running -> Failed -> Exited/Completed, newest first within each group (`WUI-P1-03`)
    visible_tasks.sort_by(|a, b| {
        task_sort_rank(&a.state)
            .cmp(&task_sort_rank(&b.state))
            .then_with(|| {
                let a_ts = a.finished_at_ms.unwrap_or(a.started_at_ms);
                let b_ts = b.finished_at_ms.unwrap_or(b.started_at_ms);
                b_ts.cmp(&a_ts)
            })
            .then_with(|| b.started_at_ms.cmp(&a.started_at_ms))
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });

    let all_count = visible_tasks.len();
    let running_count = visible_tasks
        .iter()
        .filter(|t| is_task_running(&t.state))
        .count();
    let failed_count = visible_tasks
        .iter()
        .filter(|t| is_task_failed(&t.state))
        .count();
    let exited_count = all_count.saturating_sub(running_count + failed_count);
    let clearable_count = all_count.saturating_sub(running_count);

    out.push_str(r#"<div class="eps-modal-backdrop" data-action="close-modal">"#);
    out.push_str(
        r#"<div class="eps-modal eps-modal-wide eps-tasks-modal" data-modal-kind="tasks" role="dialog" aria-modal="true" aria-label="Background Tasks" data-stop-propagation="true">"#,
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
    if failed_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-err eps-tabular">{failed_count} failed</span>"#
        );
    }
    let _ = write!(
        out,
        r#"</div><div class="eps-panel-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tasks" title="Refresh background tasks" aria-label="Refresh background tasks">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div></div>"#,
        icons::REFRESH,
        icons::CLOSE
    );

    out.push_str(
        r#"<div class="eps-modal-scroll eps-tasks-body" data-scroll-key="tasks" tabindex="0">"#,
    );

    // Filter tabs + Clear completed / failed toolbar (`WUI-P1-03`)
    let active_filter = match state.tasks_filter.trim().to_ascii_lowercase().as_str() {
        "running" => "running",
        "failed" => "failed",
        "exited" => "exited",
        _ => "all",
    };
    out.push_str(
        r#"<div class="eps-tasks-toolbar"><div class="eps-tasks-filters" role="tablist" aria-label="Filter background tasks">"#,
    );
    for (filter_key, label, count) in [
        ("all", "All", all_count),
        ("running", "Running", running_count),
        ("failed", "Failed", failed_count),
        ("exited", "Exited", exited_count),
    ] {
        let is_selected = active_filter == filter_key;
        let active_cls = if is_selected { " is-active" } else { "" };
        let aria_sel = if is_selected { "true" } else { "false" };
        let _ = write!(
            out,
            r#"<button type="button" role="tab" aria-selected="{aria_sel}" class="eps-task-filter-pill{active_cls}" data-action="tasks-filter" data-filter="{filter_key}"><span>{label}</span><span class="eps-filter-count eps-tabular">{count}</span></button>"#
        );
    }
    out.push_str("</div>");
    if clearable_count > 0 {
        out.push_str(
            r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="dismiss-completed-tasks">Clear completed / failed</button>"#,
        );
    }
    out.push_str("</div>");

    let filtered_tasks: Vec<&TaskInfo> = visible_tasks
        .into_iter()
        .filter(|t| match active_filter {
            "running" => is_task_running(&t.state),
            "failed" => is_task_failed(&t.state),
            "exited" => !is_task_running(&t.state) && !is_task_failed(&t.state),
            _ => true,
        })
        .collect();

    if filtered_tasks.is_empty() {
        let empty_msg = match active_filter {
            "running" => "No running background tasks.",
            "failed" => "No failed background tasks.",
            "exited" => "No completed background tasks.",
            _ => "No background tasks running or recent.",
        };
        let _ = write!(out, r#"<div class="eps-empty">{empty_msg}</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-task-list">"#);
        for task in filtered_tasks {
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
            let failed_cls = if is_task_failed(&task.state) {
                " is-failed"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<li class="eps-task-card{running_cls}{failed_cls}" data-task-id="{tid}"><div class="eps-task-head"><span class="eps-chip {pill_cls} eps-tabular">{}</span><span class="eps-task-id eps-tabular">{tid}</span>"#,
                escape_html(&pill_text)
            );
            render_time_el(task.finished_at_ms.unwrap_or(task.started_at_ms), out);
            if let Some(finished) = task.finished_at_ms
                && finished >= task.started_at_ms
            {
                let _ = write!(
                    out,
                    r#"<span class="eps-task-duration eps-tabular">{}</span>"#,
                    escape_html(&format_duration_ms(finished - task.started_at_ms))
                );
            }
            let is_log_expanded = state.expanded_task_log_ids.contains(task.id.as_str());
            let log_lbl = if is_log_expanded {
                "Hide log"
            } else {
                "View log"
            };
            let log_aria_exp = if is_log_expanded { "true" } else { "false" };
            let _ = write!(
                out,
                r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="toggle-task-log" data-task-id="{tid}" aria-expanded="{log_aria_exp}">{log_lbl}</button>"#
            );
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
                let clean_err = strip_ansi(message);
                let _ = write!(
                    out,
                    r#"<div class="eps-task-err">{}</div>"#,
                    escape_html(&clean_err)
                );
            }
            if is_log_expanded {
                let mut preview = String::new();
                let _ = writeln!(preview, "$ {}", strip_ansi(&task.command));
                if !task.cwd.trim().is_empty() {
                    let _ = writeln!(preview, "cwd: {}", task.cwd);
                }
                if let Some(log) = &task.log_path {
                    let _ = writeln!(preview, "log: {log}");
                }
                match &task.state {
                    TaskState::Running => {
                        let _ = writeln!(preview, "status: running");
                    }
                    TaskState::Exited { exit_code } => {
                        let _ = writeln!(preview, "status: exited (code {exit_code})");
                    }
                    TaskState::Killed => {
                        let _ = writeln!(preview, "status: stopped");
                    }
                    TaskState::Failed { message } => {
                        let _ = writeln!(preview, "error: {}", strip_ansi(message));
                    }
                }
                let _ = write!(
                    out,
                    r#"<pre class="eps-task-log-pre">{}</pre>"#,
                    escape_html(preview.trim_end())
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
    let card_ts_ms = if card.updated_at_ms > 0 {
        card.updated_at_ms
    } else {
        card.created_at_ms
    };
    render_time_el(card_ts_ms, out);
    if opts.in_inbox {
        let expand_lbl = if opts.is_expanded {
            "Collapse card"
        } else {
            "Expand card"
        };
        let aria_expanded = if opts.is_expanded { "true" } else { "false" };
        let expand_ico = if opts.is_expanded {
            icons::CHEVRON_DOWN
        } else {
            icons::CHEVRON_RIGHT
        };
        let expand_id = escape_html(opts.expand_item_id.unwrap_or(card.card_id.as_str()));
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-card-expand-btn" data-action="inbox-toggle-expand" data-item-id="{expand_id}" aria-expanded="{aria_expanded}" title="{expand_lbl}" aria-label="{expand_lbl}">{expand_ico}</button>"#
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

    let collapsed_cls = if opts.in_inbox && !opts.is_expanded {
        " is-collapsed"
    } else {
        ""
    };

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
                    r#"<div class="eps-card-body eps-card-prompt eps-prose{collapsed_cls}">{}</div>"#,
                    render_markdown(prompt)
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
                        r#"<form class="eps-card-reply-form" data-action="respond-card-form" data-card-id="{cid}"{swarm_attr}{peer_attr}><input type="text" class="eps-input eps-inbox-reply-input" name="card_reply" aria-label="Reply to inbox item" placeholder="Write a reply…" autocomplete="off" /><button type="submit" class="eps-btn eps-btn-primary eps-btn-xs">Send</button></form>"#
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
                r#"<div class="eps-card-body{collapsed_cls}"><strong>{}</strong> requests dispatch in <code>{}</code> / <code>{}</code></div><div class="eps-approval-op"><code>{}</code></div>"#,
                escape_html(requester_label),
                escape_html(project),
                escape_html(swarm_id),
                escape_html(op_summary)
            );
            if card.status == WebCardStatus::Open && !opts.read_only {
                let _ = write!(
                    out,
                    r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-card-id="{cid}" data-for-swarm="false"{peer_attr}>Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-card-id="{cid}" data-for-swarm="true"{peer_attr} title="Warning: grants ongoing approval for matching dispatches in this swarm without prompting again">Approve for Swarm</button><input type="text" class="eps-input" name="deny_reason" aria-label="Optional reason for denial" placeholder="Deny reason (optional)…" autocomplete="off" /><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}" data-card-id="{cid}"{peer_attr}>Deny</button></div>"#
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
                    r#"<div class="eps-card-body eps-prose{collapsed_cls}">{}</div>"#,
                    render_markdown(summary)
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
            path,
            files,
            is_snapshot,
            short_sha,
            node_label,
            pinned,
        } => {
            let scope_attr = card
                .swarm_id
                .as_ref()
                .map(|s| format!(r#" data-scope-id="{}""#, escape_html_attr(s.as_str())))
                .unwrap_or_default();
            let prov = format_provenance_badge(
                *is_snapshot,
                node_label
                    .as_deref()
                    .or(opts.node_label)
                    .or(card.node_label.as_deref()),
                short_sha.as_deref(),
            );

            out.push_str(r#"<div class="eps-artifact-card">"#);
            out.push_str(r#"<div class="eps-card-tags">"#);
            let _ = write!(
                out,
                r#"<span class="eps-chip eps-chip-subtle">{}</span>"#,
                escape_html(artifact_kind)
            );
            let _ = write!(
                out,
                r#"<span class="eps-provenance-badge">{}</span>"#,
                escape_html(&prov)
            );
            if *pinned {
                out.push_str(r#"<span class="eps-chip eps-chip-accent">Pinned</span>"#);
            }
            if !opts.in_inbox {
                out.push_str(
                    r#"<span class="eps-artifact-info-badge">Informational · not in Inbox</span>"#,
                );
            }
            out.push_str("</div>");

            let display_path = path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    files.first().and_then(|f| {
                        f.rel_path
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                (!f.filename.trim().is_empty()).then_some(f.filename.as_str())
                            })
                    })
                });
            if let Some(p) = display_path {
                let _ = write!(
                    out,
                    r#"<div class="eps-artifact-card-path eps-mono">{}</div>"#,
                    escape_html(p)
                );
            }

            if !files.is_empty() {
                out.push_str(r#"<div class="eps-artifact-file-chips">"#);
                for (idx, file) in files.iter().enumerate() {
                    let fname = if !file.filename.trim().is_empty() {
                        file.filename.as_str()
                    } else if !file.title.trim().is_empty() {
                        file.title.as_str()
                    } else {
                        "file"
                    };
                    let _ = write!(
                        out,
                        r#"<button type="button" class="eps-file-chip" data-action="open-artifact-card" data-card-id="{cid}"{scope_attr} data-item-idx="{idx}"><span class="eps-file-chip-name">{}</span>"#,
                        escape_html(fname)
                    );
                    if let Some(size) = file.size_bytes {
                        let _ = write!(
                            out,
                            r#"<span class="eps-file-chip-meta eps-tabular">{}</span>"#,
                            escape_html(&format_bytes(size))
                        );
                    }
                    out.push_str("</button>");
                }
                out.push_str("</div>");
            }

            if !preview.trim().is_empty() {
                let _ = write!(
                    out,
                    r#"<div class="eps-artifact-card-preview eps-prose{collapsed_cls}">{}</div>"#,
                    render_markdown(preview)
                );
            }

            let _ = write!(
                out,
                r#"<div class="eps-card-actions eps-artifact-card-actions"><button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="open-artifact-card" data-card-id="{cid}"{scope_attr} data-item-idx="0">Inspect ↗</button><button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="open-artifact-card" data-card-id="{cid}"{scope_attr} data-item-idx="0">Download ↓</button></div>"#
            );
            out.push_str("</div>");
        }
        WebCardKind::Alert { severity, message } => {
            let _ = write!(
                out,
                r#"<div class="eps-card-tags"><span class="eps-chip eps-chip-warn">{}</span></div><div class="eps-card-body eps-prose{collapsed_cls}">{}</div><div class="eps-card-actions"><button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="open-diagnostics">Inspect Diagnostics</button></div>"#,
                escape_html(severity),
                render_markdown(message)
            );
        }
        WebCardKind::Custom {
            body_md, actions, ..
        } => {
            if !body_md.trim().is_empty() {
                let _ = write!(
                    out,
                    r#"<div class="eps-card-body eps-prose{collapsed_cls}">{}</div>"#,
                    render_markdown(body_md)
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

    let expand_item_id = opts.expand_item_id.unwrap_or(rec.approval_id.as_str());
    let expand_id_esc = escape_html(expand_item_id);
    let _ = write!(
        out,
        r#"<li class="eps-approval-card{pending_cls}{focused_cls}{expanded_cls}{snoozed_cls}" data-approval-id="{aid}" data-item-id="{expand_id_esc}"><div class="eps-approval-head"><span class="eps-approval-requester">{}<strong>{req_label}</strong><span class="eps-chip {tier_cls}">{tier_lbl}</span>"#,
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
        r#"</span><span class="eps-chip {status_cls}">{status_lbl}</span>"#
    );
    render_time_el(rec.decided_at_ms.unwrap_or(rec.created_at_ms), out);
    if opts.in_inbox {
        let expand_lbl = if opts.is_expanded {
            "Collapse approval"
        } else {
            "Expand approval"
        };
        let aria_expanded = if opts.is_expanded { "true" } else { "false" };
        let expand_ico = if opts.is_expanded {
            icons::CHEVRON_DOWN
        } else {
            icons::CHEVRON_RIGHT
        };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-card-expand-btn" data-action="inbox-toggle-expand" data-item-id="{expand_id_esc}" aria-expanded="{aria_expanded}" title="{expand_lbl}" aria-label="{expand_lbl}">{expand_ico}</button>"#
        );
    }
    out.push_str("</div>");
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
            r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="false"{peer_attr}>Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="true"{peer_attr} title="Warning: grants ongoing approval for matching dispatches in this swarm without prompting again">Approve for Swarm</button><input type="text" class="eps-input" name="deny_reason" aria-label="Optional reason for denial" placeholder="Deny reason (optional)…" autocomplete="off" /><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}"{peer_attr}>Deny</button></div>"#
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
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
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

        // Sidebar toggle must NOT leak into Agents tab (decoupled, WUI-P1-09)
        state
            .show_retired_workers
            .insert(crate::state::SwarmKey::local(SwarmId::from("sw-ui")));
        let mut still_collapsed_html = String::new();
        render_swarm_agents_canvas(&state, &mut still_collapsed_html);
        assert!(still_collapsed_html.contains("Show 2 retired"));
        assert!(!still_collapsed_html.contains("depth-3-worker"));

        // Expanding Agents tab retired toggle renders toggle ABOVE retired sublist (Δy = 0)
        state.agents_show_retired = true;
        let mut expanded_html = String::new();
        render_swarm_agents_canvas(&state, &mut expanded_html);
        assert!(expanded_html.contains("Hide 2 retired"));
        assert!(expanded_html.contains(r#"data-action="toggle-agents-retired""#));
        assert!(expanded_html.contains("eps-depth-3"));
        assert!(expanded_html.contains("eps-depth-deep"));
        assert!(expanded_html.contains("depth-3-worker"));
        assert!(expanded_html.contains("depth-4-worker"));
        let pos_toggle = expanded_html
            .find("Hide 2 retired")
            .expect("retired toggle");
        let pos_retired = expanded_html
            .find("depth-3-worker")
            .expect("retired worker");
        assert!(
            pos_toggle < pos_retired,
            "retired toggle must appear ABOVE the retired sublist"
        );
    }

    #[test]
    fn p0_04_p0_12_p0_15_p1_10_board_windowing_v2_metadata_copy_jump_latest_and_composer() {
        use epsilon_proto::{BoardEntry, BoardEntryKind};

        let mut state = WebUiState::new();
        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            make_member("coordinator", None, MemberState::Working, None),
        );
        members.insert(
            "maker-a".to_owned(),
            make_member("maker-a", Some("coordinator"), MemberState::Waiting, None),
        );
        members.insert(
            "retired-b".to_owned(),
            make_member("retired-b", Some("coordinator"), MemberState::Stopped, None),
        );
        let roster = SwarmRoster {
            swarm_id: SwarmId::from("self-host"),
            title: "Self Host".to_owned(),
            base_repo_path: "/tmp/repo".to_owned(),
            project: None,
            members,
            stall_timeout_ms: None,
            created_at_ms: 1,
            archived: false,
            archived_at_ms: None,
        };
        let mut board = Vec::new();
        for seq in 1..=55u64 {
            board.push(BoardMessage {
                seq,
                ts_ms: 1_750_000_000_000 + seq * 1_000,
                swarm_id: SwarmId::from("self-host"),
                from: "maker-a".to_owned(),
                delegated_by: if seq == 55 {
                    Some("user".to_owned())
                } else {
                    None
                },
                mentions: vec![],
                body: format!("Line 1 of post #{seq}\nLine 2 with `code`"),
                op_id: None,
                origin_peer: None,
                lamport_ts: Some(seq),
            });
        }
        state.hydrate_swarm(roster, board, 55);
        state.board_message_views.insert(
            55,
            crate::state::BoardMessageView::from_entry(
                &BoardEntry {
                    seq: 55,
                    ts_ms: 1_750_000_055_000,
                    swarm_id: SwarmId::from("self-host"),
                    from: "maker-a".to_owned(),
                    delegated_by: Some("user".to_owned()),
                    mentions: vec![],
                    body: "Line 1 of post #55\nLine 2 with `code`".to_owned(),
                    kind: BoardEntryKind::DecisionRequest,
                    thread_id: Some("thr-42".to_owned()),
                    reply_to: None,
                    payload: None,
                    resolution: None,
                    resolves_op_id: None,
                    op_id: None,
                    origin_peer: None,
                    lamport_ts: Some(55),
                },
                true,
            ),
        );
        state.board_urgent = true;

        let mut html = String::new();
        render_swarm_board_canvas(&state, &mut html);

        assert!(!html.contains("style=\""));
        // Windowed to latest 40 messages: #1..#15 omitted, #16..#55 rendered
        assert!(html.contains("Load earlier (15 remaining)"));
        assert!(html.contains(r#"data-action="load-more-board""#));
        assert!(!html.contains(r#"data-seq="1""#));
        assert!(!html.contains(r#"data-seq="15""#));
        assert!(html.contains(r#"data-seq="16""#));
        assert!(html.contains(r#"data-seq="55""#));

        // ARIA & keyboard scrolling + jump-to-latest inside .eps-board-dock
        assert!(html.contains(r#"data-scroll-key="board""#));
        assert!(html.contains(r#"tabindex="0""#));
        assert!(html.contains(r#"role="log" aria-live="polite""#));
        let dock_pos = html
            .find(r#"<div class="eps-board-dock""#)
            .expect("board dock");
        let jump_pos = html
            .find(r#"class="eps-jump-latest" data-action="jump-latest" hidden>↓ Jump to latest</button>"#)
            .expect("jump-latest inside board dock");
        assert!(jump_pos > dock_pos);

        // Board v2 metadata, provenance, timestamp & copy button with newline-safe attribute
        assert!(html.contains("Decision"));
        assert!(html.contains("Resolved"));
        assert!(html.contains("thread:thr-42"));
        assert!(html.contains("delegated by user"));
        assert!(html.contains(r#"<time class="eps-ts eps-tabular""#));
        assert!(html.contains(r#"data-action="copy-text""#));
        assert!(html.contains(r#"data-copy-text="Line 1 of post #55&#10;Line 2 with `code`""#));

        // Board composer textarea, board_urgent binding, and @mentions
        assert!(html.contains(r#"<textarea name="board_text" class="eps-board-input""#));
        assert!(html.contains(r#"data-action="toggle-board-urgent" checked"#));
        assert!(html.contains(r#"data-board-mentions="coordinator,maker-a""#));
        assert!(html.contains(r#"data-action="insert-mention" data-mention-name="coordinator""#));
    }

    #[test]
    fn p0_07_calm_loading_skeletons_prevent_fake_empty_flashes() {
        let mut state = WebUiState::new();
        state.swarm_loading = true;
        state.inbox_loading = true;

        let mut board_html = String::new();
        render_swarm_board_canvas(&state, &mut board_html);
        assert!(board_html.contains("eps-loading-state"));
        assert!(board_html.contains("eps-skeleton"));
        assert!(!board_html.contains("No board messages yet"));

        let mut agents_html = String::new();
        render_swarm_agents_canvas(&state, &mut agents_html);
        assert!(agents_html.contains("eps-loading-state"));
        assert!(!agents_html.contains("0 agents"));

        let mut inbox_html = String::new();
        render_inbox_canvas(&state, &mut inbox_html);
        assert!(inbox_html.contains("eps-loading-state"));
        assert!(!inbox_html.contains("All clear"));
    }

    #[test]
    fn p0_13_p1_09_remote_agents_readonly_search_sort_and_name_jump() {
        let mut state = WebUiState::new();
        let remote_peer = PeerId::from("peer-mac");
        state.local_peer_id = Some(PeerId::from("peer-local"));
        state
            .peer_labels
            .insert(remote_peer.clone(), "mac".to_owned());

        let mut members = BTreeMap::new();
        members.insert(
            "zeta-waiting".to_owned(),
            make_member("zeta-waiting", None, MemberState::Waiting, None),
        );
        members.insert(
            "alpha-retired".to_owned(),
            make_member("alpha-retired", None, MemberState::Stopped, None),
        );
        members.insert(
            "mid-working".to_owned(),
            make_member("mid-working", None, MemberState::Working, None),
        );
        let roster = SwarmRoster {
            swarm_id: SwarmId::from("sw-remote"),
            title: "Remote Swarm".to_owned(),
            base_repo_path: "/tmp/repo".to_owned(),
            project: None,
            members,
            stall_timeout_ms: None,
            created_at_ms: 1,
            archived: false,
            archived_at_ms: None,
        };
        state.hydrate_swarm(roster, vec![], 0);
        state.active_swarm_host_peer = Some(remote_peer);

        // Remote agents tab hides + Spawn Agent and shows [mac] read-only badge
        let mut agents_html = String::new();
        render_swarm_agents_canvas(&state, &mut agents_html);
        assert!(!agents_html.contains("style=\""));
        assert!(!agents_html.contains(r#"data-modal="spawn_agent""#));
        assert!(agents_html.contains("[mac] read-only"));
        // Active-first sorting: Working appears before Waiting
        let pos_working = agents_html.find("mid-working").expect("mid-working");
        let pos_waiting = agents_html.find("zeta-waiting").expect("zeta-waiting");
        assert!(pos_working < pos_waiting);
        // Clicking agent name triggers jump-worker
        assert!(agents_html.contains(
            r#"class="eps-worker-name" data-action="jump-worker" data-swarm-id="sw-remote" data-host-peer="peer-mac" data-member="mid-working""#
        ));
        // Toolbar search + filter chips + unified active count (Working + Waiting = 2)
        assert!(agents_html.contains(r#"data-action="agents-filter""#));
        assert!(agents_html.contains(r#"data-action="agents-status-filter" data-status="active""#));
        assert!(agents_html.contains("2 active"));

        // Filter query narrows visible agents
        state.agents_filter = "zeta".to_owned();
        let mut filtered_html = String::new();
        render_swarm_agents_canvas(&state, &mut filtered_html);
        assert!(filtered_html.contains("zeta-waiting"));
        assert!(!filtered_html.contains("mid-working"));

        // Read-only remote board disables textarea, urgent checkbox, and post button
        let mut board_html = String::new();
        render_swarm_board_canvas(&state, &mut board_html);
        assert!(!board_html.contains(r#"data-action="post-board""#));
        assert!(board_html.contains("Remote swarm board on mac is read-only"));
        assert!(board_html.contains("<textarea name=\"board_text\""));
        assert!(board_html.contains("disabled></textarea>"));
        assert!(board_html.contains(r#"<input type="checkbox" name="urgent" disabled />"#));
    }

    #[test]
    fn p1_03_tasks_modal_sorts_filters_dismisses_and_expands_logs() {
        use epsilon_proto::{TaskId, TaskInfo, TaskState};

        let mut state = WebUiState::new();
        state.tasks = vec![
            TaskInfo {
                id: TaskId::from("t-exited"),
                session_id: SessionId::from("s1"),
                command: "echo ok".to_owned(),
                cwd: "/tmp".to_owned(),
                state: TaskState::Exited { exit_code: 0 },
                started_at_ms: 1_750_000_001_000,
                finished_at_ms: Some(1_750_000_002_000),
                log_path: Some("/tmp/t-exited.log".to_owned()),
            },
            TaskInfo {
                id: TaskId::from("t-failed"),
                session_id: SessionId::from("s1"),
                command: "cargo test".to_owned(),
                cwd: "/tmp".to_owned(),
                state: TaskState::Failed {
                    message: "\x1b[31mboom\x1b[0m".to_owned(),
                },
                started_at_ms: 1_750_000_003_000,
                finished_at_ms: Some(1_750_000_004_000),
                log_path: Some("/tmp/t-failed.log".to_owned()),
            },
            TaskInfo {
                id: TaskId::from("t-running"),
                session_id: SessionId::from("s1"),
                command: "sleep 60".to_owned(),
                cwd: "/tmp".to_owned(),
                state: TaskState::Running,
                started_at_ms: 1_750_000_005_000,
                finished_at_ms: None,
                log_path: None,
            },
            TaskInfo {
                id: TaskId::from("t-dismissed"),
                session_id: SessionId::from("s1"),
                command: "old cmd".to_owned(),
                cwd: "/tmp".to_owned(),
                state: TaskState::Exited { exit_code: 0 },
                started_at_ms: 1_750_000_000_000,
                finished_at_ms: Some(1_750_000_000_500),
                log_path: None,
            },
        ];
        state.dismissed_task_ids.insert("t-dismissed".to_owned());
        state.expanded_task_log_ids.insert("t-failed".to_owned());

        let mut html = String::new();
        render_tasks_modal(&state, &mut html);
        assert!(!html.contains("style=\""));
        assert!(!html.contains("t-dismissed"));
        assert!(html.contains(r#"data-action="dismiss-completed-tasks""#));
        assert!(html.contains(r#"data-action="tasks-filter" data-filter="failed""#));
        assert!(html.contains(
            r#"data-action="toggle-task-log" data-task-id="t-failed" aria-expanded="true""#
        ));
        assert!(html.contains(r#"<pre class="eps-task-log-pre">"#));
        assert!(html.contains("error: boom"));
        assert!(!html.contains("\x1b[31m"));

        // Order: Running -> Failed -> Exited
        let pos_run = html.find("t-running").expect("t-running");
        let pos_fail = html.find("t-failed").expect("t-failed");
        let pos_exit = html.find("t-exited").expect("t-exited");
        assert!(pos_run < pos_fail && pos_fail < pos_exit);

        // Filter to failed only
        state.tasks_filter = "failed".to_owned();
        let mut failed_html = String::new();
        render_tasks_modal(&state, &mut failed_html);
        assert!(failed_html.contains("t-failed"));
        assert!(!failed_html.contains("t-running"));
        assert!(!failed_html.contains("t-exited"));
    }

    #[test]
    fn p1_11_p1_15_p1_16_inbox_markdown_collapse_reply_and_approval_guards() {
        let mut state = WebUiState::new();
        state.inbox_projection = InboxProjectionSnapshot::from_items(
            vec![
                InboxProjectionItem {
                    id: "q-md".to_owned(),
                    card_id: Some("q-md".to_owned()),
                    tier: InboxTier::Questions,
                    item_kind: Some(InboxItemKind::Card),
                    card_kind: Some("question".to_owned()),
                    title: "Need decision".to_owned(),
                    summary: "Run `cargo test` before **merge**?".to_owned(),
                    status: "open".to_owned(),
                    created_at_ms: 1_750_000_010_000,
                    updated_at_ms: 1_750_000_020_000,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "appr-guard".to_owned(),
                    approval_id: Some("appr-guard".to_owned()),
                    tier: InboxTier::NeedsApproval,
                    item_kind: Some(InboxItemKind::Approval),
                    card_kind: Some("approval".to_owned()),
                    title: "Approve dispatch".to_owned(),
                    summary: "Dispatch worker".to_owned(),
                    status: "pending".to_owned(),
                    created_at_ms: 1_750_000_030_000,
                    ..InboxProjectionItem::default()
                },
            ],
            1_750_000_040_000,
            2,
            None,
        );
        state.recompute_inbox_pending_count();

        let mut collapsed_html = String::new();
        render_inbox_canvas(&state, &mut collapsed_html);
        assert!(!collapsed_html.contains("style=\""));
        assert!(!collapsed_html.contains("eps-input-sm"));
        assert!(collapsed_html.contains("eps-inbox-reply-input"));
        assert!(collapsed_html.contains(r#"aria-label="Reply to inbox item""#));
        assert!(collapsed_html.contains(r#"class="eps-card-body eps-prose is-collapsed""#));
        assert!(collapsed_html.contains(r#"aria-expanded="false""#));
        assert!(collapsed_html.contains(r#"<code class="eps-inline-code">cargo test</code>"#));
        assert!(collapsed_html.contains("<strong>merge</strong>"));
        assert!(collapsed_html.contains(r#"<time class="eps-ts eps-tabular""#));
        assert!(
            collapsed_html
                .contains(r#"name="deny_reason" aria-label="Optional reason for denial""#)
        );
        assert!(collapsed_html.contains("title=\"Warning: grants ongoing approval"));

        state.inbox_expanded_ids.insert("q-md".to_owned());
        let mut expanded_html = String::new();
        render_inbox_canvas(&state, &mut expanded_html);
        assert!(expanded_html.contains(r#"data-item-id="q-md" aria-expanded="true""#));
        assert!(expanded_html.contains(
            r#"class="eps-card-body eps-prose"><p class="eps-md-p">Run <code class="eps-inline-code">cargo test</code>"#
        ));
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
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::UserMessage {
                    text: "child branch".to_owned(),
                    mode: epsilon_proto::PromptMode::Normal,
                },
                idempotency_key: None,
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

    #[test]
    fn gap3_board_chronological_artifacts_filters_upgraded_card_and_short_markdown() {
        use crate::artifact_state::{ArtifactBoardFilter, WebArtifactFileSummary};

        let mut state = WebUiState::new();
        let mut members = BTreeMap::new();
        members.insert(
            "eng".to_owned(),
            make_member("eng", None, MemberState::Working, None),
        );
        let roster = SwarmRoster {
            swarm_id: SwarmId::from("sw-art"),
            title: "Artifact Swarm".to_owned(),
            base_repo_path: "/tmp/repo".to_owned(),
            project: None,
            members,
            stall_timeout_ms: None,
            created_at_ms: 1,
            archived: false,
            archived_at_ms: None,
        };
        let board = vec![
            BoardMessage {
                seq: 1,
                ts_ms: 1_750_000_010_000,
                swarm_id: SwarmId::from("sw-art"),
                from: "eng".to_owned(),
                delegated_by: None,
                mentions: vec!["reviewer".to_owned()],
                body: "Check `card.rs` and @reviewer [spec](https://example.com/spec)".to_owned(),
                op_id: None,
                origin_peer: None,
                lamport_ts: Some(1),
            },
            BoardMessage {
                seq: 2,
                ts_ms: 1_750_000_030_000,
                swarm_id: SwarmId::from("sw-art"),
                from: "reviewer".to_owned(),
                delegated_by: None,
                mentions: vec![],
                body: "Looks clean after inspecting the diff!".to_owned(),
                op_id: None,
                origin_peer: None,
                lamport_ts: Some(2),
            },
        ];
        state.hydrate_swarm(roster, board, 2);
        state.board_cards = vec![
            WebCardView {
                card_id: "card-q1".to_owned(),
                parent_card_id: None,
                thread_id: None,
                swarm_id: Some(SwarmId::from("sw-art")),
                peer_id: None,
                node_label: None,
                author: "eng".to_owned(),
                delegated_by: None,
                title: "Approve schema?".to_owned(),
                status: WebCardStatus::Open,
                kind: WebCardKind::Question {
                    prompt: "Ship v2?".to_owned(),
                    choices: vec![],
                    multi_select: false,
                    allow_freeform: true,
                },
                response_summary: None,
                created_at_ms: 1_750_000_005_000,
                updated_at_ms: 1_750_000_005_000,
            },
            WebCardView {
                card_id: "art-mid".to_owned(),
                parent_card_id: None,
                thread_id: None,
                swarm_id: Some(SwarmId::from("sw-art")),
                peer_id: None,
                node_label: Some("orcrist".to_owned()),
                author: "eng".to_owned(),
                delegated_by: None,
                title: "Card v2 Protocol Diff".to_owned(),
                status: WebCardStatus::Open,
                kind: WebCardKind::Artifact {
                    artifact_kind: "diff".to_owned(),
                    preview: "Updated **canonical** tag `0x08`".to_owned(),
                    path: Some("patches/card-v2.diff".to_owned()),
                    files: vec![
                        WebArtifactFileSummary {
                            title: "Diff".to_owned(),
                            filename: "card-v2.diff".to_owned(),
                            media_type: "text/x-diff".to_owned(),
                            size_bytes: Some(9_625),
                            sha256: Some("c04f18aa".to_owned()),
                            rel_path: Some("patches/card-v2.diff".to_owned()),
                            is_snapshot: true,
                            node_label: Some("orcrist".to_owned()),
                            line_start: None,
                            line_end: None,
                        },
                        WebArtifactFileSummary {
                            title: "Notes".to_owned(),
                            filename: "notes.md".to_owned(),
                            media_type: "text/markdown".to_owned(),
                            size_bytes: Some(512),
                            sha256: None,
                            rel_path: None,
                            is_snapshot: true,
                            node_label: None,
                            line_start: None,
                            line_end: None,
                        },
                    ],
                    is_snapshot: true,
                    short_sha: Some("c04f18".to_owned()),
                    node_label: Some("orcrist".to_owned()),
                    pinned: false,
                },
                response_summary: None,
                created_at_ms: 1_750_000_020_000,
                updated_at_ms: 1_750_000_020_000,
            },
        ];

        // 1. Default All filter: non-artifact open card stays above, artifact merges chronologically
        //    strictly between msg #1 (t=10s) and msg #2 (t=30s)!
        let mut all_html = String::new();
        render_swarm_board_canvas(&state, &mut all_html);
        assert!(all_html.contains(r#"data-action="set-board-artifact-filter" data-filter="all" aria-pressed="true">All</button>"#));
        assert!(all_html.contains(r#"data-action="set-board-artifact-filter" data-filter="artifacts" aria-pressed="false">Artifacts (1)</button>"#));

        let pos_q1 = all_html.find("Approve schema?").expect("open card");
        let pos_msg1 = all_html.find(r#"data-seq="1""#).expect("msg 1");
        let pos_art = all_html.find("Card v2 Protocol Diff").expect("artifact");
        let pos_msg2 = all_html.find(r#"data-seq="2""#).expect("msg 2");
        assert!(
            pos_q1 < pos_msg1 && pos_msg1 < pos_art && pos_art < pos_msg2,
            "expected Open Card < msg #1 < chronological Artifact < msg #2"
        );

        // Short single-line markdown renders inline code, link, AND @mention highlight!
        assert!(all_html.contains(r#"<code class="eps-inline-code">card.rs</code>"#));
        assert!(all_html.contains(r#"class="eps-inline-mention">@reviewer</span>"#));
        assert!(all_html.contains(r#"href="https://example.com/spec""#));

        // Upgraded Artifact card renders path (not dropped!), provenance, bundled file chips,
        // informational badge, markdown preview, and Inspect/Download actions.
        assert!(all_html.contains("patches/card-v2.diff"));
        assert!(
            all_html
                .contains(r#"<span class="eps-provenance-badge">snap · orcrist · c04f18</span>"#)
        );
        assert!(all_html.contains(
            r#"<span class="eps-artifact-info-badge">Informational · not in Inbox</span>"#
        ));
        assert!(all_html.contains(r#"data-action="open-artifact-card" data-card-id="art-mid" data-scope-id="sw-art" data-item-idx="0""#));
        assert!(all_html.contains(r#"data-action="open-artifact-card" data-card-id="art-mid" data-scope-id="sw-art" data-item-idx="1""#));
        assert!(all_html.contains("<strong>canonical</strong>"));
        assert!(all_html.contains("Inspect ↗"));
        assert!(all_html.contains("Download ↓"));
        assert!(!all_html.contains("style=\""));

        // 2. OpenCards filter: shows non-artifact open card only, hides messages & artifacts.
        state.board_artifact_filter = ArtifactBoardFilter::OpenCards;
        let mut open_html = String::new();
        render_swarm_board_canvas(&state, &mut open_html);
        assert!(open_html.contains("Approve schema?"));
        assert!(!open_html.contains("Card v2 Protocol Diff"));
        assert!(!open_html.contains(r#"data-seq="1""#));

        // 3. Artifacts filter: shows Artifact cards only, hides non-artifact open cards & messages.
        state.board_artifact_filter = ArtifactBoardFilter::Artifacts;
        let mut art_html = String::new();
        render_swarm_board_canvas(&state, &mut art_html);
        assert!(art_html.contains("Card v2 Protocol Diff"));
        assert!(!art_html.contains("Approve schema?"));
        assert!(!art_html.contains(r#"data-seq="1""#));

        // 4. Resolved/closed non-artifact cards stay visible chronologically in `All`,
        // while staying out of `Open Cards` and `Artifacts`.
        state.board_cards.push(WebCardView {
            card_id: "card-resolved-1".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(SwarmId::from("sw-art")),
            peer_id: None,
            node_label: None,
            author: "reviewer".to_owned(),
            delegated_by: None,
            title: "Resolved Approval Decision".to_owned(),
            status: WebCardStatus::Resolved,
            kind: WebCardKind::Approval {
                approval_id: "apr-1".to_owned(),
                requester_label: "reviewer".to_owned(),
                project: "epsilon".to_owned(),
                swarm_id: "sw-art".to_owned(),
                op_summary: "Deploy schema".to_owned(),
            },
            response_summary: Some("Approved".to_owned()),
            created_at_ms: 1_750_000_025_000,
            updated_at_ms: 1_750_000_025_000,
        });
        state.board_artifact_filter = ArtifactBoardFilter::All;
        let mut all_with_closed = String::new();
        render_swarm_board_canvas(&state, &mut all_with_closed);
        assert!(
            all_with_closed.contains("Resolved Approval Decision"),
            "resolved non-artifact cards must remain visible in All view"
        );
        state.board_artifact_filter = ArtifactBoardFilter::OpenCards;
        let mut open_without_closed = String::new();
        render_swarm_board_canvas(&state, &mut open_without_closed);
        assert!(
            !open_without_closed.contains("Resolved Approval Decision"),
            "resolved non-artifact cards must not appear in Open Cards view"
        );
    }
}
