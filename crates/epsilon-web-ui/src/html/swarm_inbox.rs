//! Right inspector drawer: Nested Swarm Tree, Swarm Board, Session Tree, Tasks, and Attention Inbox (`[D72]`).

use std::fmt::Write as _;

use epsilon_proto::{ApprovalRecord, ApprovalStatus, TaskState};

use crate::html::{
    approval_status_badge, escape_html, is_urgent_board_body, member_dot_class, member_state_label,
    trust_tier_class, trust_tier_label,
};
use crate::icons;
use crate::markdown::push_escaped;
use crate::state::{WebUiState, truncate_single_line};
use crate::transport::InspectorTab;

pub(crate) fn render_inspector(state: &WebUiState, active_tab: InspectorTab, out: &mut String) {
    out.push_str(r#"<aside class="eps-inspector" aria-label="Inspector drawer">"#);

    let board_count = state.board_messages.len();
    let tree_count = state.tree_entries.len();
    let running_tasks = state
        .tasks
        .iter()
        .filter(|t| matches!(t.state, TaskState::Running))
        .count();
    let total_tasks = state.tasks.len();

    out.push_str(r#"<div class="eps-inspector-top"><div class="eps-seg-tabs" role="tablist">"#);
    let pending_inbox = state.inbox_pending_count;
    for (tab, key, label, badge, tone_cls) in [
        (InspectorTab::Board, "board", "Board", board_count, ""),
        (InspectorTab::Tree, "tree", "Tree", tree_count, ""),
        (
            InspectorTab::Tasks,
            "tasks",
            "Tasks",
            if running_tasks > 0 {
                running_tasks
            } else {
                total_tasks
            },
            if running_tasks > 0 { " is-accent" } else { "" },
        ),
        (
            InspectorTab::Inbox,
            "inbox",
            "Inbox",
            pending_inbox,
            if pending_inbox > 0 { " is-amber" } else { "" },
        ),
    ] {
        let active = if active_tab == tab { " is-active" } else { "" };
        let _ = write!(
            out,
            r#"<button type="button" role="tab" class="eps-seg-tab{active}" data-action="switch-inspector-tab" data-tab="{key}"><span>{label}</span><span class="eps-tab-count{tone_cls} eps-tabular">{badge}</span></button>"#
        );
    }
    let _ = write!(
        out,
        r#"</div><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="toggle-inspector" title="Close inspector (⌘.)" aria-label="Close inspector">{}</button></div>"#,
        icons::CLOSE
    );

    out.push_str(r#"<div class="eps-inspector-scroll" data-scroll-key="inspector">"#);
    match active_tab {
        InspectorTab::Board => render_board_inspector(state, out),
        InspectorTab::Tree => render_tree_inspector(state, out),
        InspectorTab::Tasks => render_tasks_inspector(state, out),
        InspectorTab::Inbox => render_inbox_inspector(state, out),
    }
    out.push_str("</div></aside>");
}

fn render_board_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-swarm">"#);
    out.push_str(r#"<div class="eps-panel-header"><h3>Swarm Board</h3>"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh swarm & board">{}</button></div>"#,
        icons::REFRESH
    );

    if state.swarms.len() > 1 {
        out.push_str(r#"<div class="eps-swarm-picker">"#);
        for sw in &state.swarms {
            let sid = escape_html(sw.swarm_id.as_str());
            let active = if state.active_swarm_id.as_ref() == Some(&sw.swarm_id) {
                " is-active"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<button type="button" class="eps-chip-btn{active}" data-action="open-swarm" data-swarm-id="{sid}">{sid} ({})</button>"#,
                sw.member_count
            );
        }
        out.push_str("</div>");
    }

    if let Some(roster) = &state.swarm_roster {
        let _ = write!(
            out,
            r#"<div class="eps-swarm-meta"><strong>{}</strong> <span class="eps-muted">({})</span>"#,
            escape_html(&roster.title),
            escape_html(roster.swarm_id.as_str())
        );
        if let Some(project) = &roster.project {
            let _ = write!(
                out,
                r#" <span class="eps-chip eps-chip-accent eps-project-badge">[proj:{}]</span>"#,
                escape_html(project.as_str())
            );
        }
        out.push_str("</div>");

        // Compact hierarchical roster inside Board tab for rapid inspection & Jump
        let rows = state.build_swarm_tree_rows();
        if !rows.is_empty() {
            out.push_str(r#"<ul class="eps-worker-tree">"#);
            for row in &rows {
                let name = escape_html(&row.name);
                let sel = if row.is_selected { " is-selected" } else { "" };
                let dot_cls = member_dot_class(row.state);
                let _ = write!(
                    out,
                    r#"<li class="eps-worker-row{sel}" data-depth="{}" data-member="{name}"><span class="eps-tree-prefix">{}</span><span class="eps-dot {dot_cls}"></span><button type="button" class="eps-worker-name" data-action="select-swarm-member" data-member="{name}">{name}</button><span class="eps-chip eps-chip-subtle eps-member-{}">{}</span>"#,
                    row.depth,
                    escape_html(&row.prefix),
                    member_state_label(row.state),
                    member_state_label(row.state)
                );
                if let Some(peer) = &row.host_peer
                    && state.is_remote_peer(peer)
                {
                    let label = state.peer_label(peer);
                    let _ = write!(
                        out,
                        r#"<span class="eps-node-pill" title="Remote node {}">{}</span>"#,
                        escape_html(&label),
                        escape_html(&label)
                    );
                }
                let roster_sid = escape_html(roster.swarm_id.as_str());
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="jump-worker" data-swarm-id="{roster_sid}" data-member="{name}">Jump</button></li>"#
                );
            }
            out.push_str("</ul>");
        }
    }

    if state.board_messages.is_empty() {
        out.push_str(r#"<div class="eps-empty">No board messages yet.</div>"#);
    } else {
        out.push_str(r#"<ol class="eps-board-list">"#);
        for msg in &state.board_messages {
            let is_urgent = is_urgent_board_body(&msg.body);
            let urgent_cls = if is_urgent { " is-urgent" } else { "" };
            let _ = write!(out, r#"<li class="eps-board-msg{urgent_cls}">"#);
            let _ = write!(
                out,
                r#"<div class="eps-board-head"><span class="eps-muted eps-tabular">#{}</span> <strong>{}</strong>"#,
                msg.seq,
                escape_html(&msg.from)
            );
            if is_urgent {
                out.push_str(r#" <span class="eps-chip eps-chip-err">urgent</span>"#);
            }
            for target in &msg.mentions {
                let _ = write!(
                    out,
                    r#" <span class="eps-chip eps-chip-accent eps-mention">@{}</span>"#,
                    escape_html(target)
                );
            }
            out.push_str(r#"</div><div class="eps-board-body">"#);
            render_board_body_with_mentions(&msg.body, out);
            out.push_str("</div></li>");
        }
        out.push_str("</ol>");
    }

    out.push_str(r#"<form class="eps-board-composer" data-action="post-board">"#);
    out.push_str(r#"<div class="eps-board-composer-row">"#);
    let _ = write!(
        out,
        r#"<input type="text" name="from" class="eps-input eps-input-sm" value="{}" placeholder="from" aria-label="Board sender" />"#,
        escape_html(&state.board_author)
    );
    out.push_str(
        r#"<label class="eps-check-inline"><input type="checkbox" name="urgent" /><span>Urgent</span></label></div>"#,
    );
    out.push_str(
        r#"<div class="eps-board-composer-row"><input type="text" name="body" class="eps-input" placeholder="Post to board (@worker to mention)..." aria-label="Board message" /><button type="submit" class="eps-btn eps-btn-primary eps-btn-sm">Post</button></div></form>"#,
    );
    out.push_str("</section>");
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

fn render_tree_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-tree">"#);
    let _ = write!(
        out,
        r#"<div class="eps-panel-header"><h3>Session Tree (/tree)</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tree" title="Refresh tree">{}</button></div>"#,
        icons::REFRESH
    );
    let rows = state.build_tree_rows();
    if rows.is_empty() {
        out.push_str(r#"<div class="eps-empty">No session tree entries loaded.</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-tree-list">"#);
        for row in &rows {
            let active_cls = if row.is_active_branch {
                " is-active-branch"
            } else {
                ""
            };
            let head_cls = if row.is_head { " is-head" } else { "" };
            let sel_cls = if row.is_selected { " is-selected" } else { "" };
            let eid = escape_html(row.entry_id.as_str());
            let _ = write!(
                out,
                r#"<li class="eps-tree-row{active_cls}{head_cls}{sel_cls}" data-entry-id="{eid}">"#
            );
            let _ = write!(
                out,
                r#"<button type="button" class="eps-tree-select" data-action="select-tree-node" data-entry-id="{eid}"><span class="eps-tree-prefix">{}</span><span class="eps-chip eps-chip-subtle">[{}]</span> <span class="eps-tree-label">{}</span>"#,
                escape_html(&row.prefix),
                escape_html(row.kind_badge),
                escape_html(&row.label)
            );
            if row.is_head {
                out.push_str(
                    r#" <span class="eps-chip eps-chip-accent eps-head-badge">HEAD</span>"#,
                );
            }
            out.push_str("</button>");
            if !row.is_head {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="switch-branch" data-entry-id="{eid}">Switch</button>"#
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

fn render_tasks_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-tasks">"#);
    let _ = write!(
        out,
        r#"<div class="eps-panel-header"><h3>Background Tasks</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tasks" title="Refresh tasks">{}</button></div>"#,
        icons::REFRESH
    );
    if state.tasks.is_empty() {
        out.push_str(r#"<div class="eps-empty">No background bash tasks.</div>"#);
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
                TaskState::Killed => ("eps-chip-warn", "killed".to_owned(), false),
                TaskState::Failed { .. } => ("eps-chip-err", "failed".to_owned(), false),
            };
            let _ = write!(
                out,
                r#"<li class="eps-task-card"><div class="eps-task-head"><span class="eps-chip {pill_cls} eps-tabular">{}</span><span class="eps-muted eps-tabular">{tid}</span>"#,
                escape_html(&pill_text)
            );
            if is_running {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="kill-task" data-task-id="{tid}">Kill</button>"#
                );
            }
            let _ = write!(
                out,
                r#"</div><code class="eps-task-cmd">$ {}</code>"#,
                escape_html(&truncate_single_line(&task.command, 96))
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
    out.push_str("</section>");
}

fn render_inbox_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-inbox">"#);
    out.push_str(r#"<div class="eps-panel-header"><h3>Attention Inbox</h3>"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-inbox" title="Refresh approvals">{}</button></div>"#,
        icons::REFRESH
    );

    if state.inbox_approvals.is_empty() {
        out.push_str(
            r#"<div class="eps-empty">No remote dispatch approvals yet. Incoming <code>ask</code>-policy requests from paired mesh nodes appear here.</div>"#,
        );
    } else {
        out.push_str(r#"<ul class="eps-approval-list">"#);
        for rec in &state.inbox_approvals {
            render_approval_card(rec, out);
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

fn render_approval_card(rec: &ApprovalRecord, out: &mut String) {
    let aid = escape_html(&rec.approval_id);
    let req_label = escape_html(&rec.requester_label);
    let tier_cls = trust_tier_class(rec.requester_tier);
    let tier_lbl = trust_tier_label(rec.requester_tier);
    let proj = escape_html(rec.project.as_str());
    let sw = escape_html(rec.swarm_id.as_str());
    let op = escape_html(&rec.op_summary);
    let (status_cls, status_lbl) = approval_status_badge(rec.status);
    let pending_cls = if rec.status == ApprovalStatus::Pending {
        " is-pending"
    } else {
        ""
    };

    let _ = write!(
        out,
        r#"<li class="eps-approval-card{pending_cls}" data-approval-id="{aid}"><div class="eps-approval-head"><span class="eps-approval-requester">{}<strong>{req_label}</strong><span class="eps-chip {tier_cls}">{tier_lbl}</span></span><span class="eps-chip {status_cls}">{status_lbl}</span></div>"#,
        icons::NODE
    );
    let _ = write!(
        out,
        r#"<div class="eps-approval-targets"><span class="eps-chip eps-chip-mono">proj:{proj}</span><span class="eps-chip eps-chip-subtle">swarm:{sw}</span></div>"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-approval-op"><code>{op}</code></div>"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-approval-meta eps-tabular"><span>id: {aid}</span><span>expires: {} ms</span></div>"#,
        rec.expires_at_ms
    );

    if rec.status == ApprovalStatus::Pending {
        let _ = write!(
            out,
            r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="false">Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="true">Approve for Swarm</button><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}">Deny</button></div>"#
        );
    }
    out.push_str("</li>");
}

// -----------------------------------------------------------------------------
// Modals: Command Palette, New Session, New Swarm, Promote Session
// -----------------------------------------------------------------------------
