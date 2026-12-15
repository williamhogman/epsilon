//! Right inspector drawer: Nested Swarm Tree, Swarm Board, Session Tree,
//! Background Tasks, and Attention Inbox (`[D72]`).

use std::fmt::Write as _;

use epsilon_proto::{ApprovalRecord, ApprovalStatus, MemberState, PeerId, TaskState};

use crate::html::{
    approval_status_badge, escape_html, is_urgent_board_body, member_dot_class, member_state_label,
    trust_tier_class, trust_tier_label,
};
use crate::icons;
use crate::markdown::push_escaped;
use crate::state::{
    InboxItemKind, InboxTriageRow, WebCardKind, WebCardStatus, WebCardView, WebUiState,
    truncate_single_line,
};
use crate::transport::{InboxFilter, InspectorTab};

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

pub(crate) fn render_inspector(state: &WebUiState, active_tab: InspectorTab, out: &mut String) {
    out.push_str(r#"<aside class="eps-inspector" aria-label="Inspector drawer">"#);

    let board_count = state.board_messages.len();
    let active_swarm_unread = state
        .active_swarm_key()
        .as_ref()
        .map_or(0, |k| state.swarm_unread_mentions_for_key(k));
    let tree_count = state.tree_entries.len();
    let running_tasks = state
        .tasks
        .iter()
        .filter(|t| matches!(t.state, TaskState::Running))
        .count();
    let total_tasks = state.tasks.len();
    let pending_inbox = state.inbox_pending_count;

    out.push_str(r#"<div class="eps-inspector-top"><div class="eps-seg-tabs" role="tablist">"#);
    for (tab, key, label, badge, tone_cls) in [
        (
            InspectorTab::Board,
            "board",
            "Board",
            board_count,
            if active_swarm_unread > 0 {
                " is-accent"
            } else {
                ""
            },
        ),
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
        let is_active = active_tab == tab;
        let active_cls = if is_active { " is-active" } else { "" };
        let aria_selected = if is_active { "true" } else { "false" };
        let _ = write!(
            out,
            r#"<button type="button" role="tab" aria-selected="{aria_selected}" class="eps-seg-tab{active_cls}" data-action="switch-inspector-tab" data-tab="{key}"><span>{label}</span><span class="eps-tab-count{tone_cls} eps-tabular">{badge}</span></button>"#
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
    out.push_str("</div>");

    if active_tab == InspectorTab::Board {
        if let Some(remote_peer) = state.active_swarm_key().and_then(|k| k.host_peer) {
            let label = human_remote_node_label(state, &remote_peer).unwrap_or("remote node");
            let _ = write!(
                out,
                r#"<div class="eps-board-readonly-note" role="status">{}<span>Viewing remote board on <strong>{}</strong> — read-only</span></div>"#,
                icons::NODE,
                escape_html(label)
            );
        } else {
            render_board_composer(state, out);
        }
    }

    out.push_str("</aside>");
}

fn render_board_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-swarm">"#);
    out.push_str(r#"<div class="eps-panel-header"><div class="eps-panel-title-group"><h3>Swarm Board</h3></div><div class="eps-panel-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh swarm and board" aria-label="Refresh swarm and board">{}</button></div></div>"#,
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
        if let Some(project) = &roster.project {
            let _ = write!(
                out,
                r#"<span class="eps-chip eps-chip-accent eps-project-badge">[proj:{}]</span>"#,
                escape_html(project.as_str())
            );
        }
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

            out.push_str(r#"<div class="eps-inspector-group">"#);
            let _ = write!(
                out,
                r#"<div class="eps-group-head"><span>Agents</span><span class="eps-group-count eps-tabular">{}</span></div>"#,
                rows.len()
            );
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
            out.push_str("</div>");
        }
    }

    if !state.board_cards.is_empty() {
        let is_remote_board = state
            .active_swarm_key()
            .is_some_and(|k| k.host_peer.is_some());
        out.push_str(r#"<div class="eps-inspector-group">"#);
        let _ = write!(
            out,
            r#"<div class="eps-group-head"><span>Cards</span><span class="eps-group-count eps-tabular">{}</span></div>"#,
            state.board_cards.len()
        );
        render_web_card_list(&state.board_cards, is_remote_board, out);
        out.push_str("</div>");
    }

    out.push_str(r#"<div class="eps-inspector-group">"#);
    let _ = write!(
        out,
        r#"<div class="eps-group-head"><span>Messages</span><span class="eps-group-count eps-tabular">{}</span></div>"#,
        state.board_messages.len()
    );

    if state.board_messages.is_empty() {
        out.push_str(
            r#"<div class="eps-empty">No board messages yet. Mention an agent with <code>@name</code> below.</div>"#,
        );
    } else {
        out.push_str(r#"<ol class="eps-board-list">"#);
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
            out.push_str(r#"<div class="eps-board-body">"#);
            render_board_body_with_mentions(&msg.body, out);
            out.push_str("</div></li>");
        }
        out.push_str("</ol>");
    }
    out.push_str("</div></section>");
}

fn render_board_composer(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<form class="eps-board-composer" data-action="post-board">"#);
    out.push_str(r#"<div class="eps-board-composer-row eps-board-composer-meta">"#);
    let _ = write!(
        out,
        r#"<span class="eps-board-composer-author">Posting as <strong>{}</strong></span>"#,
        escape_html(&state.board_author)
    );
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

fn render_tree_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-tree">"#);
    let _ = write!(
        out,
        r#"<div class="eps-panel-header"><div class="eps-panel-title-group">{}<h3>Session Tree</h3></div><div class="eps-panel-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tree" title="Refresh session tree" aria-label="Refresh session tree">{}</button></div></div>"#,
        icons::BRANCH,
        icons::REFRESH
    );
    let rows = state.build_tree_rows();
    if rows.is_empty() {
        out.push_str(r#"<div class="eps-empty">No session tree entries loaded.</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-tree-list">"#);
        for row in &rows {
            let depth_cls = depth_class(row.depth);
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
                r#"<li class="eps-tree-row {depth_cls}{active_cls}{head_cls}{sel_cls}" data-depth="{}" data-entry-id="{eid}">"#,
                row.depth
            );
            let _ = write!(
                out,
                r#"<button type="button" class="eps-tree-select" data-action="select-tree-node" data-entry-id="{eid}"><span class="eps-chip eps-chip-subtle eps-tree-kind">{}</span><span class="eps-tree-label">{}</span>"#,
                escape_html(row.kind_badge),
                escape_html(&row.label)
            );
            if row.is_head {
                out.push_str(
                    r#"<span class="eps-chip eps-chip-accent eps-head-badge">HEAD</span>"#,
                );
            }
            out.push_str("</button>");
            if !row.is_head {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-tree-switch" data-action="switch-branch" data-entry-id="{eid}">Switch</button>"#
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

fn render_tasks_inspector(state: &WebUiState, out: &mut String) {
    let running_count = state
        .tasks
        .iter()
        .filter(|t| matches!(t.state, TaskState::Running))
        .count();

    out.push_str(r#"<section class="eps-panel eps-tasks">"#);
    out.push_str(r#"<div class="eps-panel-header"><div class="eps-panel-title-group"><h3>Background Tasks</h3>"#);
    if running_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-accent eps-tabular">{running_count} running</span>"#
        );
    }
    let _ = write!(
        out,
        r#"</div><div class="eps-panel-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tasks" title="Refresh background tasks" aria-label="Refresh background tasks">{}</button></div></div>"#,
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
            let running_cls = if is_running { " is-running" } else { "" };
            let _ = write!(
                out,
                r#"<li class="eps-task-card{running_cls}"><div class="eps-task-head"><span class="eps-chip {pill_cls} eps-tabular">{}</span><span class="eps-task-id eps-tabular">{tid}</span>"#,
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

#[derive(Debug, Clone, Copy, Default)]
struct CardRenderOpts {
    read_only: bool,
    in_inbox: bool,
    is_focused: bool,
    is_expanded: bool,
    is_snoozed: bool,
}

fn render_inbox_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-inbox">"#);
    out.push_str(r#"<div class="eps-panel-header"><div class="eps-panel-title-group"><h3>Attention Inbox</h3>"#);
    if state.inbox_pending_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-warn eps-tabular">{} pending</span>"#,
            state.inbox_pending_count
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
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-inbox" title="Refresh inbox" aria-label="Refresh inbox">{}</button></div></div>"#,
        icons::REFRESH
    );

    // Calm Filter Pills with compact tabular counts ([D83])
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

    let visible_rows = state.build_inbox_triage_rows();
    let focused_id = visible_rows
        .get(state.inbox_selected_index)
        .map(|r| r.id.as_str());

    match state.inbox_filter {
        InboxFilter::AllOpen => {
            if visible_rows.is_empty() {
                render_calm_inbox_empty_state(state, out);
            } else {
                for (tier_id, tier_title) in [
                    (0u8, "Needs Approval"),
                    (1u8, "Questions"),
                    (2u8, "Alerts & Updates"),
                ] {
                    let tier_rows: Vec<&InboxTriageRow> =
                        visible_rows.iter().filter(|r| r.tier == tier_id).collect();
                    if !tier_rows.is_empty() {
                        let _ = write!(
                            out,
                            r#"<div class="eps-inbox-tier" data-tier="{tier_id}"><div class="eps-group-head eps-inbox-tier-head"><span>{tier_title}</span><span class="eps-group-count eps-tabular">{}</span></div><ul class="eps-card-list eps-inbox-tier-list">"#,
                            tier_rows.len()
                        );
                        for row in tier_rows {
                            render_inbox_triage_row(
                                state,
                                row,
                                focused_id == Some(row.id.as_str()),
                                out,
                            );
                        }
                        out.push_str("</ul></div>");
                    }
                }
            }

            let snoozed_rows = state.inbox_snoozed_rows();
            if !snoozed_rows.is_empty() {
                let _ = write!(
                    out,
                    r#"<details class="eps-inbox-snoozed"><summary class="eps-inbox-snoozed-summary"><span>Snoozed</span><span class="eps-group-count eps-tabular">{}</span></summary><ul class="eps-card-list eps-inbox-tier-list">"#,
                    snoozed_rows.len()
                );
                for row in &snoozed_rows {
                    render_inbox_triage_row(state, row, false, out);
                }
                out.push_str("</ul></details>");
            }
        }
        other_filter => {
            if visible_rows.is_empty() {
                let (title, desc) = match other_filter {
                    InboxFilter::Approvals => (
                        "No pending approvals",
                        "Dispatch and governance approval requests will appear here.",
                    ),
                    InboxFilter::Questions => (
                        "No open questions",
                        "Agent questions directed to @user will appear here.",
                    ),
                    InboxFilter::Snoozed => (
                        "No snoozed items",
                        "Press s or click Snooze on any open card or approval to defer it.",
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
                for row in &visible_rows {
                    render_inbox_triage_row(state, row, focused_id == Some(row.id.as_str()), out);
                }
                out.push_str("</ul>");
            }
        }
    }

    out.push_str(
        r#"<div class="eps-inbox-shortcuts" aria-label="Inbox keyboard shortcuts">j/k navigate · ⏎ open · a approve · d deny · s snooze</div>"#,
    );
    out.push_str("</section>");
}

fn render_calm_inbox_empty_state(state: &WebUiState, out: &mut String) {
    let active_agents = state.total_active_agents_count();
    let title = match active_agents {
        0 => "All clear".to_owned(),
        1 => "All clear — 1 agent active".to_owned(),
        n => format!("All clear — {n} agents active"),
    };
    let _ = write!(
        out,
        r#"<div class="eps-empty eps-inbox-empty"><span class="eps-empty-ico">{}</span><p class="eps-empty-title">{}</p><p class="eps-empty-desc">No open cards or pending approvals. Incoming questions, handoffs, and approval requests appear here.</p></div>"#,
        icons::INBOX,
        escape_html(&title)
    );
}

fn render_inbox_triage_row(
    state: &WebUiState,
    row: &InboxTriageRow,
    is_focused: bool,
    out: &mut String,
) {
    let is_expanded = state.inbox_expanded_ids.contains(&row.id);
    let opts = CardRenderOpts {
        read_only: false,
        in_inbox: true,
        is_focused,
        is_expanded,
        is_snoozed: row.is_snoozed,
    };
    match row.kind {
        InboxItemKind::Approval => {
            if let Some(rec) = state
                .inbox_approvals
                .iter()
                .find(|a| a.approval_id == row.id)
            {
                render_approval_card(rec, opts, out);
            }
        }
        InboxItemKind::Card => {
            if let Some(card) = state.inbox_cards.iter().find(|c| c.card_id == row.id) {
                let depth = usize::from(card.parent_card_id.is_some());
                render_web_card(card, depth, opts, out);
            }
        }
    }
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

fn render_web_card_list(cards: &[WebCardView], read_only: bool, out: &mut String) {
    out.push_str(r#"<ul class="eps-card-list">"#);
    let opts = CardRenderOpts {
        read_only,
        in_inbox: false,
        is_focused: false,
        is_expanded: false,
        is_snoozed: false,
    };
    // Render root cards first, followed by nested child cards via CSS depth classes (zero inline styles).
    let mut rendered = std::collections::BTreeSet::new();
    for card in cards {
        if card.parent_card_id.is_none() && rendered.insert(card.card_id.as_str()) {
            render_web_card(card, 0, opts, out);
            for child in cards {
                if child.parent_card_id.as_deref() == Some(card.card_id.as_str())
                    && rendered.insert(child.card_id.as_str())
                {
                    render_web_card(child, 1, opts, out);
                }
            }
        }
    }
    for card in cards {
        if rendered.insert(card.card_id.as_str()) {
            let depth = usize::from(card.parent_card_id.is_some());
            render_web_card(card, depth, opts, out);
        }
    }
    out.push_str("</ul>");
}

fn render_web_card(card: &WebCardView, depth: usize, opts: CardRenderOpts, out: &mut String) {
    let cid = escape_html(&card.card_id);
    let author = escape_html(&card.author);
    let swarm_attr = card
        .swarm_id
        .as_ref()
        .map(|s| format!(r#" data-swarm-id="{}""#, escape_html(s.as_str())))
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
    let _ = write!(
        out,
        r#"<div class="eps-card-head"><span class="eps-card-kind eps-chip eps-chip-subtle">{}</span><strong class="eps-card-author">{author}</strong><span class="eps-chip {status_cls}">{status_lbl}</span>"#,
        escape_html(kind_label)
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
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-card-expand-btn" data-action="inbox-toggle-expand" data-item-id="{cid}" title="{expand_lbl}" aria-label="{expand_lbl}">{expand_ico}</button>"#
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
                            r#"<button type="button" class="eps-card-choice" data-action="respond-card" data-card-id="{cid}"{swarm_attr} data-choice="{esc_id}"{title_attr}>{esc_label}</button>"#
                        );
                    }
                    out.push_str("</div>");
                }
                if *allow_freeform {
                    let _ = write!(
                        out,
                        r#"<form class="eps-card-reply-form" data-action="respond-card-form" data-card-id="{cid}"{swarm_attr}><input type="text" class="eps-input eps-input-sm" name="card_reply" placeholder="Write a reply…" autocomplete="off" /><button type="submit" class="eps-btn eps-btn-primary eps-btn-xs">Send</button></form>"#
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
                    r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="false">Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="true">Approve for Swarm</button><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}">Deny</button></div>"#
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
                        r#"<button type="button" class="eps-card-choice" data-action="respond-card" data-card-id="{cid}"{swarm_attr} data-choice="{esc_act}">{esc_act}</button>"#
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

    if opts.in_inbox {
        out.push_str(r#"<div class="eps-card-footer-actions">"#);
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-cos-btn" data-action="discuss-with-cos" data-card-id="{cid}" data-is-approval="false">{}<span>Discuss with Chief of Staff</span></button>"#,
            icons::SPARKLE
        );
        if card.status == WebCardStatus::Open {
            if opts.is_snoozed {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-snooze-btn" data-action="unsnooze-card" data-card-id="{cid}">Unsnooze</button>"#
                );
            } else {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-snooze-btn" data-action="snooze-card" data-card-id="{cid}">Snooze</button>"#
                );
            }
        }
        out.push_str("</div>");
    }

    out.push_str("</li>");
}

fn render_approval_card(rec: &ApprovalRecord, opts: CardRenderOpts, out: &mut String) {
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
    let focused_cls = if opts.is_focused {
        " eps-triage-focused"
    } else {
        ""
    };
    let expanded_cls = if opts.is_expanded { " is-expanded" } else { "" };
    let snoozed_cls = if opts.is_snoozed { " is-snoozed" } else { "" };

    let _ = write!(
        out,
        r#"<li class="eps-approval-card{pending_cls}{focused_cls}{expanded_cls}{snoozed_cls}" data-approval-id="{aid}"><div class="eps-approval-head"><span class="eps-approval-requester">{}<strong>{req_label}</strong><span class="eps-chip {tier_cls}">{tier_lbl}</span></span><span class="eps-chip {status_cls}">{status_lbl}</span></div>"#,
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
            r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="false">Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="true">Approve for Swarm</button><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}">Deny</button></div>"#
        );
    }

    if opts.in_inbox {
        out.push_str(r#"<div class="eps-card-footer-actions">"#);
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-cos-btn" data-action="discuss-with-cos" data-card-id="{aid}" data-is-approval="true">{}<span>Discuss with Chief of Staff</span></button>"#,
            icons::SPARKLE
        );
        if rec.status == ApprovalStatus::Pending {
            if opts.is_snoozed {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-snooze-btn" data-action="unsnooze-card" data-card-id="{aid}">Unsnooze</button>"#
                );
            } else {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-snooze-btn" data-action="snooze-card" data-card-id="{aid}">Snooze</button>"#
                );
            }
        }
        out.push_str("</div>");
    }

    out.push_str("</li>");
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        ApprovalRecord, ApprovalStatus, BoardMessage, EntryId, EntryKind, MemberState, ModelConfig,
        NodeTrustTier, PeerId, ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, SessionEntry,
        SessionId, SwarmId, SwarmMember, SwarmRoster, WorkspaceMode,
    };

    use super::*;
    use crate::state::RendezvousPairingView;
    use crate::transport::WebView;

    fn make_member(
        name: &str,
        parent: Option<&str>,
        state: MemberState,
        host_peer: Option<PeerId>,
    ) -> SwarmMember {
        SwarmMember {
            name: name.to_owned(),
            session_id: SessionId::from(format!("sess-{name}")),
            state,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_mode: WorkspaceMode::Worktree,
            workspace_path: format!("/tmp/{name}"),
            branch: Some(format!("epsilon/{name}")),
            spawned_by: parent.map(str::to_owned),
            last_board_seq: 0,
            parent: parent.map(str::to_owned),
            depth: 0,
            host_peer,
        }
    }

    #[test]
    fn nested_swarm_tree_uses_depth_classes_hides_raw_hex_and_shows_unread_mentions() {
        let raw_hex_peer = PeerId::from("a".repeat(64));
        let named_peer = PeerId::from("b".repeat(64));

        let mut members = BTreeMap::new();
        for m in [
            make_member("coordinator", None, MemberState::Working, None),
            make_member(
                "ui-director",
                Some("coordinator"),
                MemberState::Working,
                Some(named_peer.clone()),
            ),
            make_member(
                "ui-swarm-inbox",
                Some("ui-director"),
                MemberState::Waiting,
                Some(raw_hex_peer.clone()),
            ),
            make_member(
                "depth-3-worker",
                Some("ui-swarm-inbox"),
                MemberState::Stopped,
                None,
            ),
            make_member(
                "depth-4-worker",
                Some("depth-3-worker"),
                MemberState::Killed,
                None,
            ),
        ] {
            members.insert(m.name.clone(), m);
        }

        let roster = SwarmRoster {
            swarm_id: SwarmId::from("sw-ui"),
            title: "UI Overhaul".to_owned(),
            base_repo_path: "/tmp/repo".to_owned(),
            members,
            stall_timeout_ms: None,
            project: Some(ProjectSlug::from("epsilon")),
            created_at_ms: 1,
        };

        let mut state = WebUiState::new();
        state.local_peer_id = Some(PeerId::from("local-laptop"));
        state
            .peer_labels
            .insert(named_peer, "dev-server".to_owned());
        state.hydrate_swarm(
            roster,
            vec![BoardMessage {
                seq: 1,
                swarm_id: SwarmId::from("sw-ui"),
                from: "ui-director".to_owned(),
                delegated_by: None,
                mentions: vec!["ui-swarm-inbox".to_owned()],
                body: "[urgent] @ui-swarm-inbox ship the inspector".to_owned(),
                ts_ms: 10,
                op_id: None,
                origin_peer: None,
                lamport_ts: None,
            }],
            1,
        );
        state
            .unread_mentions_by_swarm
            .entry(crate::state::SwarmKey::local(SwarmId::from("sw-ui")))
            .or_default()
            .insert("ui-swarm-inbox".to_owned(), 3);
        state.active_view = WebView::Swarm;

        let mut html = String::new();
        render_inspector(&state, InspectorTab::Board, &mut html);

        assert!(!html.contains("style=\""), "zero inline styles");
        assert!(!html.contains("onclick="), "zero inline onclick");
        assert!(html.contains("eps-depth-0"));
        assert!(html.contains("eps-depth-1"));
        assert!(html.contains("eps-depth-2"));
        // Retired workers (depth-3 Stopped, depth-4 Killed) are hidden behind disclosure by default ([D83]).
        assert!(html.contains("Show 2 retired"));
        assert!(!html.contains("depth-3-worker"));
        assert!(!html.contains("depth-4-worker"));
        assert!(html.contains("[proj:epsilon]"));
        assert!(html.contains("dev-server"));
        assert!(
            !html.contains(raw_hex_peer.as_str()),
            "raw 64-char hex PeerId must never appear in Swarm Tree"
        );
        assert!(html.contains("@3"));
        assert!(html.contains("eps-board-msg is-urgent"));
        assert!(html.contains(r#"class="eps-inline-mention">@ui-swarm-inbox</span>"#));
        assert!(html.contains(r#"data-action="post-board""#));
        assert!(!html.contains(r#"name="from""#));
        assert!(html.contains("Posting as <strong>user</strong>"));
        assert!(html.contains(r#"name="body""#));
        assert!(html.contains(r#"name="urgent""#));

        // Expanding retired workers reveals depth-3 and depth-deep rows cleanly.
        state
            .show_retired_workers
            .insert(crate::state::SwarmKey::local(SwarmId::from("sw-ui")));
        let mut expanded_html = String::new();
        render_inspector(&state, InspectorTab::Board, &mut expanded_html);
        assert!(expanded_html.contains("Hide 2 retired"));
        assert!(expanded_html.contains("eps-depth-3"));
        assert!(expanded_html.contains("eps-depth-deep"));
        assert!(expanded_html.contains("depth-3-worker"));
        assert!(expanded_html.contains("depth-4-worker"));
    }

    #[test]
    fn inbox_renders_pair_mobile_without_secret_echo_and_tree_uses_depth_classes() {
        let mut state = WebUiState::new();
        state.rendezvous_pairing = Some(RendezvousPairingView {
            rendezvous_url: "https://relay.example.invalid".to_owned(),
            swarm_id: SwarmId::from("sw-secret"),
            target_peer_id: PeerId::from("c".repeat(64)),
            swarm_id_hash: "deadbeef1234567890".to_owned(),
        });
        state.inbox_pending_count = 1;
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

        let mut inbox_html = String::new();
        render_inspector(&state, InspectorTab::Inbox, &mut inbox_html);
        assert!(!inbox_html.contains("style=\""));
        assert!(inbox_html.contains(r#"data-action="open-modal" data-modal="pair_mobile""#));
        assert!(inbox_html.contains("Pair Mobile"));
        assert!(!inbox_html.contains("deadbeef1234567890"));
        assert!(!inbox_html.contains("relay.example.invalid"));
        assert!(!inbox_html.contains(&"c".repeat(64)));
        assert!(!inbox_html.contains(&"d".repeat(64)));

        // Session tree depth classes
        state.tree_entries = vec![
            SessionEntry {
                id: EntryId::from("e0"),
                parent_id: None,
                ts_ms: 1,
                kind: EntryKind::UserMessage {
                    text: "root".to_owned(),
                    mode: epsilon_proto::PromptMode::Normal,
                },
            },
            SessionEntry {
                id: EntryId::from("e1"),
                parent_id: Some(EntryId::from("e0")),
                ts_ms: 2,
                kind: EntryKind::UserMessage {
                    text: "child".to_owned(),
                    mode: epsilon_proto::PromptMode::Normal,
                },
            },
        ];
        let mut tree_html = String::new();
        render_inspector(&state, InspectorTab::Tree, &mut tree_html);
        assert!(!tree_html.contains("style=\""));
        assert!(tree_html.contains("eps-depth-0"));
        assert!(tree_html.contains("eps-depth-1"));
        assert!(tree_html.contains(r#"data-action="select-tree-node""#));
        assert!(tree_html.contains(r#"data-action="switch-branch""#));
    }
}
