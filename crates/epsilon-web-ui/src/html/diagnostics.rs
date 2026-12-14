//! On-demand engineering Diagnostics drawer (`[D72]`).
//!
//! Strictly hidden from the DOM unless `state.diagnostics_open == true`.
//! Every untrusted string passes through `push_escaped`.

use std::fmt::Write as _;

use crate::html::{connection_pill, format_compact_tokens, short_peer_id, trust_tier_label};
use crate::icons;
use crate::markdown::push_escaped;
use crate::state::WebUiState;

/// Render the on-demand Diagnostics drawer overlay.
pub(crate) fn render_diagnostics_drawer(state: &WebUiState, out: &mut String) {
    let (conn_cls, conn_label) = connection_pill(&state.connection);
    let snapshot_json = state.format_diagnostic_snapshot();

    out.push_str(
        r#"<div class="eps-diag-backdrop" data-action="close-diagnostics" role="dialog" aria-modal="true" aria-label="System Diagnostics">"#,
    );
    out.push_str(r#"<aside class="eps-diagnostics-drawer" data-stop-propagation="1">"#);

    out.push_str(r#"<header class="eps-diag-header">"#);
    out.push_str(r#"<div class="eps-diag-title-group">"#);
    out.push_str(r#"<h2 class="eps-diag-title">Diagnostics</h2>"#);
    let _ = write!(
        out,
        r#"<span class="eps-diag-pill {conn_cls}"><span class="eps-dot"></span>"#
    );
    push_escaped(out, &conn_label);
    out.push_str("</span>");
    if state.diagnostics_loading {
        out.push_str(r#"<span class="eps-diag-loading">Refreshing…</span>"#);
    }
    out.push_str("</div>");

    out.push_str(r#"<div class="eps-diag-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-subtle eps-btn-sm" data-action="refresh-diagnostics">{}<span>Refresh Mesh</span></button>"#,
        icons::REFRESH
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-subtle eps-btn-sm" data-action="copy-text" data-copy-target="diagnostics">{}<span>Copy Diagnostic Snapshot</span></button>"#,
        icons::COPY
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn" data-action="close-diagnostics" title="Close Diagnostics (Esc)">{}</button>"#,
        icons::CLOSE
    );
    out.push_str("</div></header>");

    out.push_str(r#"<div class="eps-diag-body" data-scroll-key="diagnostics">"#);

    // Section 1: Mesh & Connectivity
    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Mesh &amp; Connectivity</h3>"#);
    if let Some(mesh) = &state.mesh_status {
        out.push_str(r#"<dl class="eps-diag-kv">"#);
        out.push_str(r#"<dt>Local Peer</dt><dd class="eps-mono">"#);
        push_escaped(out, &short_peer_id(mesh.peer_id.as_str()));
        out.push_str("</dd>");
        out.push_str("<dt>Relay Mode</dt><dd>");
        push_escaped(out, &mesh.iroh_relay_mode);
        out.push_str("</dd>");
        out.push_str(r#"<dt>Relay URL</dt><dd class="eps-mono">"#);
        push_escaped(out, mesh.relay_url.as_deref().unwrap_or("none"));
        out.push_str("</dd>");
        let _ = write!(
            out,
            "<dt>Listener</dt><dd>{}</dd>",
            if mesh.iroh_listening {
                "listening"
            } else {
                "idle"
            }
        );
        out.push_str("</dl>");
    } else {
        out.push_str(r#"<p class="eps-diag-empty">Mesh status not loaded yet.</p>"#);
    }

    if !state.mesh_nodes.is_empty() {
        out.push_str(r#"<ul class="eps-diag-peer-list">"#);
        for node in &state.mesh_nodes {
            let dot = if node.online {
                "dot-working"
            } else {
                "dot-muted"
            };
            out.push_str(r#"<li class="eps-diag-peer-row">"#);
            let _ = write!(out, r#"<span class="eps-dot {dot}"></span><strong>"#);
            push_escaped(out, &node.label);
            out.push_str(r#"</strong><span class="eps-diag-meta eps-mono">"#);
            push_escaped(out, &short_peer_id(node.peer_id.as_str()));
            out.push_str(r#"</span><span class="eps-diag-badge">"#);
            push_escaped(out, trust_tier_label(node.trust_tier));
            out.push_str("</span></li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");

    // Section 2: Daemon & Runtime
    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Daemon &amp; Runtime</h3>"#);
    if let Some(daemon) = &state.daemon_info {
        out.push_str(r#"<dl class="eps-diag-kv">"#);
        let _ = write!(
            out,
            r#"<dt>PID</dt><dd class="eps-mono">{}</dd>"#,
            daemon.pid
        );
        out.push_str(r#"<dt>Default Model</dt><dd class="eps-mono">"#);
        push_escaped(out, &daemon.default_model);
        out.push_str("</dd>");
        let _ = write!(
            out,
            "<dt>Active Turns / Tasks</dt><dd>{} / {}</dd>",
            daemon.active_turns, daemon.running_tasks
        );
        let _ = write!(
            out,
            "<dt>Draining</dt><dd>{}</dd>",
            if daemon.draining { "yes" } else { "no" }
        );
        out.push_str("</dl>");
    } else {
        out.push_str(r#"<p class="eps-diag-empty">Daemon runtime info unavailable.</p>"#);
    }
    out.push_str("</section>");

    // Section 3: Inbound Policy
    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Inbound Policy</h3>"#);
    if let Some(pol) = &state.inbound_policy {
        out.push_str(r#"<dl class="eps-diag-kv">"#);
        out.push_str("<dt>Local Tier</dt><dd>");
        push_escaped(out, trust_tier_label(pol.local_tier));
        out.push_str("</dd>");
        let _ = write!(
            out,
            "<dt>Dev Server / Ephemeral / Unknown</dt><dd>{:?} / {:?} / {:?}</dd>",
            pol.policy.default_dev_server,
            pol.policy.default_ephemeral_vm,
            pol.policy.default_unknown
        );
        let _ = write!(
            out,
            "<dt>Max Concurrent Remote Workers</dt><dd>{}</dd>",
            pol.policy.max_concurrent_remote_workers
        );
        out.push_str("</dl>");
    } else {
        out.push_str(r#"<p class="eps-diag-empty">Inbound policy not loaded yet.</p>"#);
    }
    out.push_str("</section>");

    // Section 4: Token Spend
    let budgets = state
        .budget_summary
        .as_ref()
        .map(|b| b.budgets.as_slice())
        .unwrap_or(state.cross_node_budgets.as_slice());
    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Token Spend</h3>"#);
    if budgets.is_empty() {
        out.push_str(r#"<p class="eps-diag-empty">No project token spend recorded.</p>"#);
    } else {
        out.push_str(r#"<ul class="eps-diag-budget-list">"#);
        for b in budgets {
            out.push_str(r#"<li class="eps-diag-budget-row"><strong>"#);
            push_escaped(out, b.project.as_str());
            let _ = write!(
                out,
                r#"</strong><span class="eps-mono">{}</span></li>"#,
                format_compact_tokens(b.aggregate_spent_total)
            );
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");

    // Section 5: Recent RPC Errors & Events
    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Recent RPC Errors &amp; Events</h3>"#);
    if state.recent_rpc_errors.is_empty() {
        out.push_str(r#"<p class="eps-diag-empty">No recent RPC or connection errors.</p>"#);
    } else {
        out.push_str(r#"<ul class="eps-diag-log-list">"#);
        for entry in state.recent_rpc_errors.iter().rev() {
            out.push_str(
                r#"<li class="eps-diag-log-row"><span class="eps-diag-log-src eps-mono">"#,
            );
            push_escaped(out, &entry.source);
            out.push_str(r#"</span><span class="eps-diag-log-msg">"#);
            push_escaped(out, &entry.message);
            out.push_str("</span></li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");

    out.push_str(r#"<pre class="eps-diag-snapshot-source" hidden>"#);
    push_escaped(out, &snapshot_json);
    out.push_str("</pre>");

    out.push_str("</div></aside></div>");
}
