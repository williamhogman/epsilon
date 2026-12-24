//! On-demand engineering Diagnostics drawer (`[D72]`).
//!
//! Strictly hidden from the DOM unless `state.diagnostics_open == true`.
//! Every untrusted string passes through `push_escaped` / `escape_html`, with
//! zero inline `style="..."` attributes, zero inline scripts, and zero secrets.

use std::fmt::Write as _;

use epsilon_proto::{CrossNodeBudgetSummary, InboundPolicyMode, NodeHealthState};
use epsilon_ui_model::{
    JoinedPeer, budget_bar_bucket, collect_joined_peers, format_duration_ms, format_timestamp_ms,
    resolve_local_node_label,
};

use crate::html::{
    connection_pill, format_compact_tokens, format_transport_chip, node_health_badge,
    short_peer_id, trust_tier_class, trust_tier_label,
};
use crate::icons;
use crate::markdown::push_escaped;
use crate::state::WebUiState;

/// Render the on-demand Diagnostics drawer overlay.
pub(crate) fn render_diagnostics_drawer(state: &WebUiState, out: &mut String) {
    let (conn_cls, conn_label) = connection_pill(&state.connection);
    let snapshot_json = state.format_diagnostic_snapshot();

    out.push_str(r#"<div class="eps-diag-backdrop" data-action="close-diagnostics">"#);
    out.push_str(
        r#"<aside class="eps-diagnostics-drawer" role="dialog" aria-modal="true" aria-label="Diagnostics" data-stop-propagation="1">"#,
    );

    render_header(state, conn_cls, &conn_label, out);

    out.push_str(r#"<div class="eps-diag-body" data-scroll-key="diagnostics" tabindex="0">"#);
    render_trust_mode_card(state, out);
    if !state.recent_rpc_errors.is_empty() {
        render_errors_card(state, out);
    }
    render_mesh_card(state, out);
    render_daemon_card(state, out);
    render_policy_card(state, out);
    render_budget_card(state, out);
    if state.recent_rpc_errors.is_empty() {
        render_errors_card(state, out);
    }

    out.push_str(r#"<pre class="eps-diag-snapshot-source" hidden>"#);
    push_escaped(out, &snapshot_json);
    out.push_str("</pre>");

    out.push_str("</div></aside></div>");
}

fn render_header(state: &WebUiState, conn_cls: &str, conn_label: &str, out: &mut String) {
    out.push_str(r#"<header class="eps-diag-header">"#);
    out.push_str(r#"<div class="eps-diag-title-group">"#);
    let _ = write!(
        out,
        r#"<span class="eps-diag-title-icon" aria-hidden="true">{}</span>"#,
        icons::DIAGNOSTICS
    );
    out.push_str(r#"<h2 class="eps-diag-title">Diagnostics</h2>"#);
    let _ = write!(
        out,
        r#"<span class="eps-diag-pill {conn_cls}"><span class="eps-dot" aria-hidden="true"></span>"#
    );
    push_escaped(out, conn_label);
    out.push_str("</span>");
    if state.diagnostics_loading {
        out.push_str(
            r#"<span class="eps-diag-loading" role="status" aria-live="polite"><span class="eps-diag-spinner" aria-hidden="true"></span>Refreshing…</span>"#,
        );
    }
    out.push_str("</div>");

    out.push_str(r#"<div class="eps-diag-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-diag-btn" data-action="refresh-diagnostics" title="Refresh diagnostics">{}<span>Refresh</span></button>"#,
        icons::REFRESH
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-diag-btn" data-action="copy-text" data-copy-target="diagnostics" title="Copy diagnostic snapshot">{}<span>Copy snapshot</span></button>"#,
        icons::COPY
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-diag-icon-btn" data-action="close-diagnostics" aria-label="Close Diagnostics" title="Close Diagnostics (Esc)">{}</button>"#,
        icons::CLOSE
    );
    out.push_str("</div></header>");
}

fn render_trust_mode_card(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-diag-card eps-diag-trust-card">"#);
    out.push_str(r#"<div class="eps-diag-card-head">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Trust &amp; Transport Posture</h3>"#);
    crate::html::render_trust_mode_badge(state, out);
    out.push_str("</div>");
    crate::html::render_trust_mode_disclosure(state, out);

    // Signed PWA release manifest & TOFU pin diagnostics.
    out.push_str(r#"<dl class="eps-diag-kv eps-diag-release-kv">"#);
    out.push_str(
        r#"<div class="eps-diag-kv-row"><dt>Release verification</dt><dd class="eps-diag-mono">"#,
    );
    push_escaped(out, &state.pwa_release.diagnostic_label());
    out.push_str("</dd></div>");
    if let epsilon_ui_model::PwaReleaseVerification::Verified {
        release_pubkey_hex, ..
    } = &state.pwa_release
    {
        let short_pk: String = release_pubkey_hex.chars().take(16).collect();
        out.push_str(
            r#"<div class="eps-diag-kv-row"><dt>TOFU pinned key</dt><dd class="eps-diag-mono">"#,
        );
        push_escaped(out, &short_pk);
        out.push_str("…</dd></div>");
    }
    if let Some(ref pending) = state.pending_pwa_update {
        out.push_str(r#"<div class="eps-diag-kv-row"><dt>Staged update</dt><dd>"#);
        push_escaped(out, &pending.banner_text());
        out.push_str(r#" <button type="button" class="eps-diag-btn" data-action="activate-pwa-update">Reload to activate</button></dd></div>"#);
    }
    out.push_str("</dl>");

    // Daemon configured blind-relay coordinator infrastructure summary.
    if let Some(ref relay) = state.mesh_relay
        && (relay.domain.is_some()
            || !relay.coords.is_empty()
            || !relay.relay_tunnels.is_empty()
            || relay.pwa_url.is_some())
    {
        out.push_str(r#"<div class="eps-diag-relay-section" data-section="diag-daemon-relay">"#);
        out.push_str(r#"<div class="eps-diag-subhead">Daemon Blind-Relay Infrastructure</div>"#);
        out.push_str(r#"<dl class="eps-diag-kv">"#);
        if let Some(ref domain) = relay.domain
            && !domain.trim().is_empty()
        {
            out.push_str(
                r#"<div class="eps-diag-kv-row"><dt>Domain</dt><dd class="eps-diag-mono">"#,
            );
            push_escaped(out, domain.trim());
            out.push_str("</dd></div>");
        }
        if let Some(ref pwa_url) = relay.pwa_url
            && !pwa_url.trim().is_empty()
        {
            out.push_str(
                r#"<div class="eps-diag-kv-row"><dt>Hosted PWA URL</dt><dd class="eps-diag-mono">"#,
            );
            push_escaped(out, pwa_url.trim());
            out.push_str("</dd></div>");
        }
        out.push_str("</dl>");
        if !relay.relay_tunnels.is_empty() || !relay.coords.is_empty() {
            out.push_str(r#"<ul class="eps-relay-list">"#);
            let entries: Vec<(&str, Option<bool>)> = if !relay.relay_tunnels.is_empty() {
                relay
                    .relay_tunnels
                    .iter()
                    .map(|t| (t.coord.as_str(), Some(t.connected)))
                    .collect()
            } else {
                relay.coords.iter().map(|c| (c.as_str(), None)).collect()
            };
            for (idx, (coord, connected)) in entries.into_iter().enumerate() {
                let role = if idx == 0 {
                    "Primary (coordA)"
                } else {
                    "Failover (coordB)"
                };
                let state_lbl = match connected {
                    Some(true) => "Connected",
                    Some(false) => "Connecting",
                    None => "Configured",
                };
                let _ = write!(
                    out,
                    r#"<li class="eps-relay-row"><span class="eps-relay-role">{role}</span><code class="eps-diag-mono eps-relay-url">"#
                );
                push_escaped(out, coord);
                let _ = write!(
                    out,
                    r#"</code><span class="eps-relay-active">{state_lbl}</span></li>"#
                );
            }
            out.push_str("</ul>");
        }
        out.push_str("</div>");
    }

    // Ordered [coordA, coordB] blind relay failover telemetry.
    if !state.relay_failover.relays.is_empty() {
        out.push_str(r#"<div class="eps-diag-relay-section">"#);
        out.push_str(r#"<div class="eps-diag-subhead">Blind Relay Failover</div>"#);
        out.push_str(r#"<ul class="eps-relay-list">"#);
        for (idx, relay) in state.relay_failover.relays.iter().enumerate() {
            let role = if idx == 0 {
                "Primary (coordA)"
            } else {
                "Failover (coordB)"
            };
            let is_active = state.relay_failover.active_relay_index == Some(idx)
                || state.relay_failover.active_relay.as_deref() == Some(relay.as_str());
            let active_cls = if is_active { " is-active" } else { "" };
            let _ = write!(out, r#"<li class="eps-relay-row{active_cls}">"#);
            let _ = write!(out, r#"<span class="eps-relay-role">{role}</span>"#);
            out.push_str(r#"<code class="eps-diag-mono eps-relay-url">"#);
            push_escaped(out, relay);
            out.push_str("</code>");
            if is_active {
                out.push_str(r#"<span class="eps-relay-active">Active</span>"#);
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
        if state.relay_failover.failover_count > 0 || !state.relay_failover.status.is_empty() {
            out.push_str(r#"<div class="eps-diag-relay-meta eps-diag-mono">"#);
            if !state.relay_failover.status.is_empty() {
                out.push_str("Status: ");
                push_escaped(out, &state.relay_failover.status);
                out.push_str(" · ");
            }
            let _ = write!(out, "Failovers: {}", state.relay_failover.failover_count);
            if let Some(ref reason) = state.relay_failover.last_failover_reason
                && !reason.trim().is_empty()
            {
                out.push_str(" · Last: ");
                push_escaped(out, reason);
            }
            out.push_str("</div>");
        }
        out.push_str("</div>");
    }

    // Hardware passkey (WebAuthn UV=1) enrollment action for remote/browser trust modes.
    if !matches!(
        state.effective_trust_mode(),
        epsilon_ui_model::UiTrustMode::LocalDirectLoopback
    ) {
        out.push_str(r#"<div class="eps-diag-passkey-row">"#);
        out.push_str(
            r#"<button type="button" class="eps-diag-btn" data-action="enroll-webauthn-passkey" title="Enroll a hardware/biometric UV=1 Passkey for browser approvals">Enroll Hardware Passkey (UV=1)</button>"#,
        );
        out.push_str("</div>");
    }

    out.push_str("</section>");
}

fn render_mesh_card(state: &WebUiState, out: &mut String) {
    let joined_peers = collect_joined_peers(state);
    let online_count = joined_peers
        .iter()
        .filter(|p| p.online == Some(true) && !p.revoked)
        .count();

    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<div class="eps-diag-card-head">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Mesh &amp; Connectivity</h3>"#);
    if !joined_peers.is_empty() {
        let _ = write!(
            out,
            r#"<span class="eps-diag-card-meta eps-diag-mono">{online_count}/{} online</span>"#,
            joined_peers.len()
        );
    } else if let Some(mesh) = &state.mesh_status {
        let _ = write!(
            out,
            r#"<span class="eps-diag-card-meta eps-diag-mono">{} peers</span>"#,
            mesh.peer_count
        );
    }
    out.push_str("</div>");

    if let Some(mesh) = &state.mesh_status {
        let local_label = resolve_local_node_label(state, &mesh.peer_id, mesh.node_cert.as_ref());
        let short_local = short_peer_id(mesh.peer_id.as_str());

        out.push_str(r#"<dl class="eps-diag-kv">"#);

        out.push_str("<dt>Local Node</dt><dd><div class=\"eps-diag-inline-group\"><strong>");
        push_escaped(out, local_label);
        out.push_str(r#"</strong><code class="eps-diag-code" title=""#);
        push_escaped(out, mesh.peer_id.as_str());
        out.push_str(r#"">"#);
        push_escaped(out, &short_local);
        out.push_str("</code></div></dd>");

        out.push_str("<dt>Mesh State</dt><dd><div class=\"eps-diag-inline-group\">");
        if mesh.initialized {
            out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-ok">Initialized</span>"#);
        } else {
            out.push_str(
                r#"<span class="eps-diag-badge eps-diag-badge-warn">Not Initialized</span>"#,
            );
        }
        if mesh.has_root_ca {
            out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-accent">Root CA</span>"#);
        } else {
            out.push_str(r#"<span class="eps-diag-badge">No Root CA</span>"#);
        }
        out.push_str("</div></dd>");

        out.push_str("<dt>Listener</dt><dd>");
        if mesh.iroh_listening {
            out.push_str(
                r#"<span class="eps-diag-badge eps-diag-badge-ok"><span class="eps-diag-dot is-online"></span>Listening</span>"#,
            );
        } else {
            out.push_str(
                r#"<span class="eps-diag-badge"><span class="eps-diag-dot is-offline"></span>Idle</span>"#,
            );
        }
        out.push_str("</dd>");

        out.push_str("<dt>Relay Mode</dt><dd class=\"eps-diag-mono\">");
        let relay_mode = if mesh.iroh_relay_mode.trim().is_empty() {
            "default"
        } else {
            mesh.iroh_relay_mode.as_str()
        };
        push_escaped(out, relay_mode);
        out.push_str("</dd>");

        out.push_str(r#"<dt>Relay URL</dt><dd class="eps-diag-mono">"#);
        match mesh.relay_url.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(url) => {
                out.push_str(r#"<code class="eps-diag-code eps-diag-path">"#);
                push_escaped(out, url);
                out.push_str("</code>");
            }
            None => out.push_str(r#"<span class="eps-diag-muted">direct / none</span>"#),
        }
        out.push_str("</dd>");

        out.push_str("<dt>Direct Addrs</dt><dd>");
        if mesh.bound_addrs.is_empty() {
            out.push_str(r#"<span class="eps-diag-muted">none</span>"#);
        } else {
            out.push_str(r#"<div class="eps-diag-addr-list">"#);
            for addr in &mesh.bound_addrs {
                out.push_str(r#"<code class="eps-diag-code">"#);
                push_escaped(out, addr);
                out.push_str("</code>");
            }
            out.push_str("</div>");
        }
        out.push_str("</dd>");

        out.push_str("<dt>Peers / Revoked</dt><dd><div class=\"eps-diag-inline-group\">");
        let _ = write!(
            out,
            r#"<span class="eps-diag-mono">{} paired</span>"#,
            mesh.peer_count
        );
        if mesh.revoked_count > 0 {
            let _ = write!(
                out,
                r#"<span class="eps-diag-badge eps-diag-badge-revoked eps-diag-mono">{} revoked</span>"#,
                mesh.revoked_count
            );
        } else {
            out.push_str(r#"<span class="eps-diag-muted eps-diag-mono">0 revoked</span>"#);
        }
        out.push_str("</div></dd>");

        out.push_str("</dl>");
    } else if let Some(local_id) = &state.local_peer_id {
        out.push_str(r#"<dl class="eps-diag-kv">"#);
        out.push_str(r#"<dt>Local Peer</dt><dd><code class="eps-diag-code" title=""#);
        push_escaped(out, local_id.as_str());
        out.push_str(r#"">"#);
        push_escaped(out, &short_peer_id(local_id.as_str()));
        out.push_str("</code></dd></dl>");
        out.push_str(
            r#"<p class="eps-diag-empty eps-diag-spacer-top">Mesh status not loaded yet.</p>"#,
        );
    } else {
        out.push_str(r#"<p class="eps-diag-empty">Mesh status not loaded yet.</p>"#);
    }

    if !joined_peers.is_empty() {
        out.push_str(r#"<div class="eps-diag-subhead">Mesh Peers</div>"#);
        out.push_str(r#"<ul class="eps-diag-peer-list">"#);
        for peer in &joined_peers {
            render_peer_row(peer, state, out);
        }
        out.push_str("</ul>");
    }

    out.push_str("</section>");
}

fn render_peer_row(peer: &JoinedPeer<'_>, state: &WebUiState, out: &mut String) {
    let effective_health = if peer.revoked || peer.health_state == Some(NodeHealthState::Revoked) {
        NodeHealthState::Revoked
    } else if let Some(hs) = peer.health_state {
        hs
    } else if peer.online == Some(true) {
        NodeHealthState::Online
    } else {
        NodeHealthState::Offline
    };

    let dot_cls = match effective_health {
        NodeHealthState::Revoked | NodeHealthState::AuthDenied => "is-revoked",
        NodeHealthState::Online => "is-online",
        NodeHealthState::Degraded | NodeHealthState::VersionSkew => "is-warn",
        NodeHealthState::Offline => "is-offline",
    };
    let row_cls = match effective_health {
        NodeHealthState::Revoked | NodeHealthState::AuthDenied => "eps-diag-peer-item is-revoked",
        NodeHealthState::Degraded | NodeHealthState::VersionSkew => "eps-diag-peer-item is-warn",
        NodeHealthState::Online | NodeHealthState::Offline => "eps-diag-peer-item",
    };
    let short_id = short_peer_id(peer.peer_id.as_str());
    let display_label = if peer.label.trim().is_empty() {
        short_id.as_str()
    } else {
        peer.label
    };
    let tier_cls = trust_tier_class(peer.trust_tier);
    let tier_label = trust_tier_label(peer.trust_tier);

    // For local node rows that don't have a separate PeerRecord, fall back to mesh_status endpoints.
    let effective_direct: &[String] = if !peer.direct_addrs.is_empty() {
        peer.direct_addrs
    } else if peer.is_local {
        state
            .mesh_status
            .as_ref()
            .map(|m| m.bound_addrs.as_slice())
            .unwrap_or(&[])
    } else {
        &[]
    };
    let effective_relay: Option<&str> =
        peer.relay_url.filter(|s| !s.trim().is_empty()).or_else(|| {
            if peer.is_local {
                state
                    .mesh_status
                    .as_ref()
                    .and_then(|m| m.relay_url.as_deref())
                    .filter(|s| !s.trim().is_empty())
            } else {
                None
            }
        });

    let _ = write!(out, r#"<li class="{row_cls}">"#);
    out.push_str(r#"<div class="eps-diag-peer-head">"#);
    let _ = write!(
        out,
        r#"<span class="eps-diag-dot {dot_cls}" aria-hidden="true"></span>"#
    );
    out.push_str(r#"<strong class="eps-diag-peer-name">"#);
    push_escaped(out, display_label);
    out.push_str("</strong>");
    if peer.is_local {
        out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-local">local</span>"#);
    }
    out.push_str(r#"<code class="eps-diag-code" title=""#);
    push_escaped(out, peer.peer_id.as_str());
    out.push_str(r#"">"#);
    push_escaped(out, &short_id);
    out.push_str("</code>");

    out.push_str(r#"<div class="eps-diag-badge-group">"#);
    if let Some(transport_chip) = format_transport_chip(peer.transport_path, peer.rtt_ms, false) {
        let _ = write!(
            out,
            r#"<span class="eps-diag-badge eps-diag-badge-accent eps-diag-mono" data-transport-path="{}">"#,
            peer.transport_path.as_str()
        );
        push_escaped(out, &transport_chip);
        out.push_str("</span>");
    }
    if let Some(ver) = peer.daemon_version.filter(|v| !v.trim().is_empty()) {
        let proto_title = peer
            .protocol_version
            .map(|pv| format!("protocol v{pv}"))
            .unwrap_or_else(|| "daemon version".to_owned());
        out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-local eps-diag-mono" title=""#);
        push_escaped(out, &proto_title);
        out.push_str(r#"">"#);
        push_escaped(out, ver);
        out.push_str("</span>");
    }
    let (health_cls, health_label) = node_health_badge(effective_health);
    let _ = write!(
        out,
        r#"<span class="eps-diag-badge {health_cls}" data-health="{}">"#,
        effective_health.as_str()
    );
    push_escaped(out, health_label);
    out.push_str("</span>");
    let _ = write!(out, r#"<span class="eps-diag-badge {tier_cls}">"#);
    push_escaped(out, tier_label);
    out.push_str("</span>");
    if peer.can_enroll_ephemeral {
        out.push_str(
            r#"<span class="eps-diag-badge eps-diag-badge-delegate" title="Delegated authority to enroll EphemeralVm peers">Can Enroll Ephemeral</span>"#,
        );
    }
    out.push_str("</div></div>");

    out.push_str(r#"<div class="eps-diag-peer-details">"#);
    out.push_str(r#"<div class="eps-diag-peer-endpoints">"#);
    let mut has_endpoint = false;
    if !effective_direct.is_empty() {
        has_endpoint = true;
        out.push_str(r#"<span class="eps-diag-endpoint-tag">direct</span>"#);
        for addr in effective_direct {
            out.push_str(r#"<code class="eps-diag-code">"#);
            push_escaped(out, addr);
            out.push_str("</code>");
        }
    } else if let Some(active) = peer.active_addr.filter(|a| !a.trim().is_empty()) {
        has_endpoint = true;
        out.push_str(
            r#"<span class="eps-diag-endpoint-tag">active</span><code class="eps-diag-code">"#,
        );
        push_escaped(out, active);
        out.push_str("</code>");
    }
    if let Some(relay) = effective_relay {
        has_endpoint = true;
        out.push_str(r#"<span class="eps-diag-endpoint-tag">relay</span><code class="eps-diag-code eps-diag-path">"#);
        push_escaped(out, relay);
        out.push_str("</code>");
    }
    if !has_endpoint {
        out.push_str(r#"<span class="eps-diag-muted">direct / none</span>"#);
    }
    out.push_str("</div>");

    if let Some(ts) = peer.last_refreshed_ms {
        let formatted = format_timestamp_ms(ts);
        let _ = write!(
            out,
            r#"<span class="eps-diag-meta eps-diag-mono" title="last_refreshed_ms: {ts}">refreshed "#
        );
        push_escaped(out, &formatted);
        out.push_str("</span>");
    } else if let Some(ts) = peer.last_seen_ms {
        let formatted = format_timestamp_ms(ts);
        let _ = write!(
            out,
            r#"<span class="eps-diag-meta eps-diag-mono" title="last_seen_ms: {ts}">seen "#
        );
        push_escaped(out, &formatted);
        out.push_str("</span>");
    } else {
        out.push_str(r#"<span class="eps-diag-meta">not refreshed</span>"#);
    }
    out.push_str("</div>");

    if effective_health != NodeHealthState::Online
        && (peer.last_error.is_some_and(|e| !e.trim().is_empty()) || peer.last_error_code.is_some())
    {
        out.push_str(r#"<div class="eps-diag-peer-error" role="status">"#);
        if let Some(code) = peer.last_error_code {
            out.push_str(r#"<span class="eps-diag-code">"#);
            push_escaped(out, code.as_str());
            out.push_str("</span>");
        }
        if let Some(err) = peer.last_error.filter(|e| !e.trim().is_empty()) {
            out.push_str(r#"<span class="eps-diag-peer-error-msg">"#);
            push_escaped(out, err);
            out.push_str("</span>");
        }
        out.push_str("</div>");
    }
    out.push_str("</li>");
}

fn render_daemon_card(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<div class="eps-diag-card-head">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Daemon &amp; Runtime</h3>"#);
    if let Some(daemon) = &state.daemon_info {
        if !matches!(
            state.connection,
            crate::transport::ConnectionStatus::Connected
        ) {
            out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-warn">Last known</span>"#);
        } else if daemon.draining {
            out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-warn">Draining</span>"#);
        } else {
            out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-ok">Active</span>"#);
        }
    }
    out.push_str("</div>");

    if let Some(daemon) = &state.daemon_info {
        let auth_error = daemon
            .model_auth_error
            .as_deref()
            .filter(|s| !s.trim().is_empty());

        out.push_str(r#"<dl class="eps-diag-kv">"#);
        let _ = write!(
            out,
            r#"<dt>PID</dt><dd class="eps-diag-mono">{}</dd>"#,
            daemon.pid
        );

        out.push_str(r#"<dt>Default Model</dt><dd class="eps-diag-mono">"#);
        if daemon.default_model.trim().is_empty() {
            out.push_str(r#"<span class="eps-diag-muted">unconfigured</span>"#);
        } else {
            push_escaped(out, &daemon.default_model);
        }
        out.push_str("</dd>");

        out.push_str("<dt>Model Auth</dt><dd>");
        if auth_error.is_some() {
            out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-err">Auth Error</span>"#);
        } else if daemon.model_configured {
            out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-ok">Configured</span>"#);
        } else {
            out.push_str(
                r#"<span class="eps-diag-badge eps-diag-badge-warn">Not Configured</span>"#,
            );
        }
        out.push_str("</dd>");

        out.push_str(r#"<dt>Relay Mode</dt><dd class="eps-diag-mono">"#);
        let relay_mode = if daemon.iroh_relay_mode.trim().is_empty() {
            "default"
        } else {
            daemon.iroh_relay_mode.as_str()
        };
        push_escaped(out, relay_mode);
        out.push_str("</dd>");

        let _ = write!(
            out,
            r#"<dt>Active Turns / Tasks</dt><dd class="eps-diag-mono">{} / {}</dd>"#,
            daemon.active_turns, daemon.running_tasks
        );

        let _ = write!(
            out,
            r#"<dt>Inventory</dt><dd class="eps-diag-mono">{} sessions · {} swarms · {} tasks · {} schedules</dd>"#,
            daemon.sessions_count, daemon.swarms_count, daemon.tasks_count, daemon.schedules_count
        );

        let _ = write!(
            out,
            r#"<dt>Latest Seq</dt><dd class="eps-diag-mono">#{}</dd>"#,
            daemon.latest_seq
        );

        out.push_str("<dt>Draining</dt><dd>");
        if daemon.draining {
            out.push_str(r#"<span class="eps-diag-badge eps-diag-badge-warn">Draining</span>"#);
        } else {
            out.push_str(r#"<span class="eps-diag-muted">No</span>"#);
        }
        out.push_str("</dd>");

        out.push_str("<dt>Local Socket</dt><dd>");
        if daemon.socket_path.trim().is_empty() {
            out.push_str(r#"<span class="eps-diag-muted">unavailable</span>"#);
        } else {
            out.push_str(r#"<code class="eps-diag-code eps-diag-path">"#);
            push_escaped(out, &daemon.socket_path);
            out.push_str("</code>");
        }
        out.push_str("</dd>");
        out.push_str("</dl>");

        if let Some(err) = auth_error {
            out.push_str(r#"<div class="eps-diag-callout eps-diag-callout-err" role="alert">"#);
            out.push_str(r#"<span class="eps-diag-callout-label">Model Auth Error</span>"#);
            out.push_str(r#"<span class="eps-diag-callout-msg">"#);
            push_escaped(out, err);
            out.push_str("</span></div>");
        }
    } else {
        out.push_str(r#"<p class="eps-diag-empty">Daemon runtime info unavailable.</p>"#);
    }

    out.push_str("</section>");
}

fn render_policy_card(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<div class="eps-diag-card-head">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Inbound Policy</h3>"#);
    out.push_str(r#"<span class="eps-diag-card-meta eps-diag-mono">policy.get</span>"#);
    out.push_str("</div>");

    if let Some(pol) = &state.inbound_policy {
        let tier_cls = trust_tier_class(pol.local_tier);
        let tier_label = trust_tier_label(pol.local_tier);
        let ttl_label = format_duration_ms(pol.policy.max_dispatch_ttl_ms);

        out.push_str(r#"<dl class="eps-diag-kv">"#);

        out.push_str("<dt>Local Trust Tier</dt><dd>");
        let _ = write!(out, r#"<span class="eps-diag-badge {tier_cls}">"#);
        push_escaped(out, tier_label);
        out.push_str("</span></dd>");

        out.push_str("<dt>Dev Server</dt><dd>");
        render_policy_mode_pill(pol.policy.default_dev_server, out);
        out.push_str("</dd>");

        out.push_str("<dt>Ephemeral VM</dt><dd>");
        render_policy_mode_pill(pol.policy.default_ephemeral_vm, out);
        out.push_str("</dd>");

        out.push_str("<dt>Unknown Peer</dt><dd>");
        render_policy_mode_pill(pol.policy.default_unknown, out);
        out.push_str("</dd>");

        let _ = write!(
            out,
            r#"<dt>Max Remote Workers</dt><dd class="eps-diag-mono">{}</dd>"#,
            pol.policy.max_concurrent_remote_workers
        );

        let _ = write!(
            out,
            r#"<dt>Max Dispatch TTL</dt><dd class="eps-diag-mono" title="{} ms">{}</dd>"#,
            pol.policy.max_dispatch_ttl_ms, ttl_label
        );

        let _ = write!(
            out,
            r#"<dt>Overrides</dt><dd class="eps-diag-mono">{} project · {} peer</dd>"#,
            pol.policy.per_project.len(),
            pol.policy.per_peer.len()
        );

        out.push_str("</dl>");
    } else {
        out.push_str(r#"<p class="eps-diag-empty">Inbound policy not loaded yet.</p>"#);
    }

    out.push_str("</section>");
}

fn render_policy_mode_pill(mode: InboundPolicyMode, out: &mut String) {
    let cls = match mode {
        InboundPolicyMode::Off => "eps-diag-mode-off",
        InboundPolicyMode::Ask => "eps-diag-mode-ask",
        InboundPolicyMode::Auto => "eps-diag-mode-auto",
    };
    let _ = write!(
        out,
        r#"<span class="eps-diag-mode {cls} eps-diag-mono">{}</span>"#,
        mode.as_str()
    );
}

fn render_budget_card(state: &WebUiState, out: &mut String) {
    let budgets: &[CrossNodeBudgetSummary] = state
        .budget_summary
        .as_ref()
        .map(|b| b.budgets.as_slice())
        .unwrap_or(state.cross_node_budgets.as_slice());

    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<div class="eps-diag-card-head">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Token Spend</h3>"#);
    out.push_str(r#"<span class="eps-diag-card-meta eps-diag-mono">mesh.budget.summary</span>"#);
    out.push_str("</div>");

    if budgets.is_empty() && state.budget_summary.is_none() {
        out.push_str(r#"<p class="eps-diag-empty">Token spend not loaded yet.</p>"#);
    } else if budgets.is_empty() {
        out.push_str(r#"<p class="eps-diag-empty">No project token spend recorded.</p>"#);
    } else {
        out.push_str(r#"<ul class="eps-diag-budget-list">"#);
        for b in budgets {
            render_budget_item(b, out);
        }
        out.push_str("</ul>");
    }

    out.push_str("</section>");
}

fn render_budget_item(b: &CrossNodeBudgetSummary, out: &mut String) {
    out.push_str(r#"<li class="eps-diag-budget-item">"#);

    out.push_str(r#"<div class="eps-diag-budget-head">"#);
    out.push_str(r#"<strong class="eps-diag-budget-project">"#);
    push_escaped(out, b.project.as_str());
    let _ = write!(
        out,
        r#"</strong><span class="eps-diag-budget-agg eps-diag-mono">Mesh {}</span></div>"#,
        format_compact_tokens(b.aggregate_spent_total)
    );

    out.push_str(r#"<div class="eps-diag-budget-local">"#);
    if let Some(cap) = b.local_cap_total.filter(|&c| c > 0) {
        let raw_pct = ((b.local_spent_total as u128).saturating_mul(100)) / (cap as u128);
        let aria_pct = raw_pct.min(100) as u8;
        let bucket = budget_bar_bucket(b.local_spent_total, cap);
        let tone_cls = if b.local_spent_total >= cap {
            "eps-diag-bar-err"
        } else if raw_pct >= 80 {
            "eps-diag-bar-warn"
        } else {
            "eps-diag-bar-ok"
        };

        let _ = write!(
            out,
            r#"<div class="eps-diag-budget-meta"><span class="eps-diag-meta">Local spend</span><span class="eps-diag-mono">{} / {} ({raw_pct}%)</span></div>"#,
            format_compact_tokens(b.local_spent_total),
            format_compact_tokens(cap),
        );
        let _ = write!(
            out,
            r#"<div class="eps-diag-bar-track" role="progressbar" aria-valuenow="{aria_pct}" aria-valuemin="0" aria-valuemax="100" aria-label="Local token spend"><span class="eps-diag-bar-fill eps-diag-bar-{bucket} {tone_cls}"></span></div>"#
        );
    } else {
        let _ = write!(
            out,
            r#"<div class="eps-diag-budget-meta"><span class="eps-diag-meta">Local spend</span><span class="eps-diag-mono">{} · uncapped</span></div>"#,
            format_compact_tokens(b.local_spent_total),
        );
    }
    out.push_str("</div>");

    if !b.per_node.is_empty() {
        out.push_str(r#"<details class="eps-diag-node-spend" open>"#);
        let _ = write!(
            out,
            r#"<summary class="eps-diag-node-spend-summary">Per-node spend ({})</summary>"#,
            b.per_node.len()
        );
        out.push_str(r#"<ul class="eps-diag-node-spend-list">"#);
        for report in &b.per_node {
            let short_id = short_peer_id(report.peer_id.as_str());
            let label = if report.peer_label.trim().is_empty() {
                short_id.as_str()
            } else {
                report.peer_label.as_str()
            };
            out.push_str(r#"<li class="eps-diag-node-spend-row">"#);
            out.push_str(r#"<span class="eps-diag-node-spend-peer">"#);
            push_escaped(out, label);
            out.push_str(r#" <code class="eps-diag-code" title=""#);
            push_escaped(out, report.peer_id.as_str());
            out.push_str(r#"">"#);
            push_escaped(out, &short_id);
            out.push_str("</code></span>");
            let _ = write!(
                out,
                r#"<span class="eps-diag-node-spend-tokens eps-diag-mono">in {} · out {} · <strong>{}</strong></span>"#,
                format_compact_tokens(report.spent_prompt_tokens),
                format_compact_tokens(report.spent_output_tokens),
                format_compact_tokens(report.spent_total_tokens),
            );
            out.push_str("</li>");
        }
        out.push_str("</ul></details>");
    }

    out.push_str("</li>");
}

fn render_errors_card(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-diag-card">"#);
    out.push_str(r#"<div class="eps-diag-card-head">"#);
    out.push_str(r#"<h3 class="eps-diag-card-title">Recent RPC Errors &amp; Events</h3>"#);
    if state.recent_rpc_errors.is_empty() {
        out.push_str(r#"<span class="eps-diag-card-meta">0 events</span>"#);
    } else {
        let _ = write!(
            out,
            r#"<div class="eps-diag-card-head-actions"><span class="eps-diag-badge eps-diag-badge-err eps-diag-mono">{}</span><button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="clear-diagnostic-errors">Clear</button></div>"#,
            state.recent_rpc_errors.len()
        );
    }
    out.push_str("</div>");

    if state.recent_rpc_errors.is_empty()
        && !matches!(
            state.connection,
            crate::transport::ConnectionStatus::Connected
        )
    {
        out.push_str(r#"<p class="eps-diag-empty">No recent errors recorded. Waiting for the daemon connection.</p>"#);
    } else if state.recent_rpc_errors.is_empty() {
        out.push_str(
            r#"<div class="eps-diag-nominal"><span class="eps-diag-dot is-online" aria-hidden="true"></span><span>All systems nominal — no recent RPC or transport errors.</span></div>"#,
        );
    } else {
        out.push_str(r#"<ul class="eps-diag-log-list">"#);
        for entry in state.recent_rpc_errors.iter().rev() {
            out.push_str(r#"<li class="eps-diag-log-row">"#);
            out.push_str(r#"<div class="eps-diag-log-meta">"#);
            let _ = write!(
                out,
                r#"<span class="eps-diag-log-seq eps-diag-mono">#{}</span>"#,
                entry.seq
            );
            out.push_str(r#"<span class="eps-diag-log-src eps-diag-mono">"#);
            push_escaped(out, &entry.source);
            out.push_str("</span>");
            if let Some(code) = entry.code {
                let _ = write!(
                    out,
                    r#"<span class="eps-diag-log-code eps-diag-mono">code {code}</span>"#
                );
            }
            out.push_str("</div>");
            out.push_str(r#"<p class="eps-diag-log-msg">"#);
            push_escaped(out, &entry.message);
            out.push_str("</p></li>");
        }
        out.push_str("</ul>");
    }

    out.push_str("</section>");
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{MeshErrorKind, TransportPath};

    use crate::state::WebUiRenderExt;

    use epsilon_proto::{
        CrossNodeBudgetSummary, GatewayNodeSnapshot, InboundPolicyConfig, InboundPolicyMode,
        NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord, ProjectInboundPolicy,
        ProjectSlug, ProjectSpendReport, SignedNodeCert,
    };

    use super::*;
    use crate::state::{
        BudgetSummarySnapshot, DaemonInfoSnapshot, InboundPolicySnapshot, MeshStatusSnapshot,
    };
    use crate::transport::ConnectionStatus;

    fn sample_cert(peer_id: &str, label: &str, tier: NodeTrustTier) -> SignedNodeCert {
        SignedNodeCert {
            claims: NodeCertClaims {
                cert_id: "cert-1".to_owned(),
                peer_id: PeerId::parse(peer_id).expect("peer id"),
                label: label.to_owned(),
                trust_tier: tier,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                issued_at_ms: 1_700_000_000_000,
                expires_at_ms: 1_800_000_000_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            issuer_public_key_hex: "00".repeat(32),
            signature_hex: "11".repeat(64),
            delegation_chain: None,
        }
    }

    #[test]
    fn renders_loading_and_calm_empty_states_with_zero_inline_styles() {
        let mut state = WebUiState::new();
        state.diagnostics_open = true;
        state.diagnostics_loading = true;
        state.connection = ConnectionStatus::Connected;

        let mut html = String::new();
        render_diagnostics_drawer(&state, &mut html);

        assert!(html.contains(r#"class="eps-diag-backdrop""#));
        assert!(html.contains(r#"class="eps-diagnostics-drawer""#));
        assert!(html.contains(r#"data-stop-propagation="1""#));
        assert!(html.contains(r#"data-action="refresh-diagnostics""#));
        assert!(html.contains(r#"data-action="copy-text" data-copy-target="diagnostics""#));
        assert!(html.contains(r#"data-action="close-diagnostics""#));
        assert!(html.contains("Refreshing…"));
        assert!(html.contains("All systems nominal — no recent RPC or transport errors."));
        assert!(html.contains(r#"<pre class="eps-diag-snapshot-source" hidden>"#));
        assert!(
            !html.contains("style="),
            "must contain zero inline style attributes"
        );
        assert!(
            !html.contains("onclick="),
            "must contain zero inline event handlers"
        );
    }

    #[test]
    fn renders_all_five_engineering_cards_with_joined_peers_policy_spend_and_errors() {
        let mut state = WebUiState::new();
        state.diagnostics_open = true;
        state.connection = ConnectionStatus::Connected;

        let local_pid = PeerId::parse("peer-local-1234567890abcd").expect("local peer");
        let dev_pid = PeerId::parse("peer-dev-server-9876543210").expect("dev peer");
        let revoked_pid = PeerId::parse("peer-ephemeral-revoked-0001").expect("revoked peer");
        state.local_peer_id = Some(local_pid.clone());

        state.mesh_status = Some(MeshStatusSnapshot {
            peer_id: local_pid.clone(),
            initialized: true,
            has_root_ca: true,
            mesh_ca_public_key_hex: Some("aa".repeat(32)),
            node_cert: Some(sample_cert(
                local_pid.as_str(),
                "laptop-primary",
                NodeTrustTier::OwnerDevice,
            )),
            iroh_listening: true,
            iroh_relay_mode: "default".to_owned(),
            relay_url: Some("https://relay.example.invalid/".to_owned()),
            bound_addrs: vec!["127.0.0.1:4433".to_owned()],
            peer_count: 2,
            revoked_count: 1,
        });

        state.mesh_nodes = vec![
            GatewayNodeSnapshot {
                peer_id: local_pid.clone(),
                label: "laptop-primary".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                is_local: true,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(1_700_000_000_000),
                health_state: None,
                transport_path: Default::default(),
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
            GatewayNodeSnapshot {
                peer_id: dev_pid.clone(),
                label: "build-box".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                is_local: false,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(42_000),
                health_state: None,
                transport_path: Default::default(),
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
        ];

        state.mesh_peers = vec![
            PeerRecord {
                peer_id: dev_pid.clone(),
                label: "build-box".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: true,
                cert: sample_cert(dev_pid.as_str(), "build-box", NodeTrustTier::DevServer),
                direct_addrs: vec!["10.0.0.12:4433".to_owned()],
                relay_url: Some("https://relay.dev.invalid/".to_owned()),
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: None,
                paired_at_ms: 1_000,
                last_seen_ms: Some(42_000),
                bound_origin: None,
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            },
            PeerRecord {
                peer_id: revoked_pid.clone(),
                label: "ephemeral-worker-7".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                can_enroll_ephemeral: false,
                cert: sample_cert(
                    revoked_pid.as_str(),
                    "ephemeral-worker-7",
                    NodeTrustTier::EphemeralVm,
                ),
                direct_addrs: Vec::new(),
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: true,
                enrolled_by_cert_id: Some("cert-1".to_owned()),
                paired_at_ms: 2_000,
                last_seen_ms: None,
                bound_origin: None,
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            },
        ];

        state.daemon_info = Some(DaemonInfoSnapshot {
            pid: 4242,
            home_dir: "/tmp/eps".to_owned(),
            socket_path: "/run/user/1000/epsilon.sock".to_owned(),
            sessions_count: 5,
            swarms_count: 2,
            tasks_count: 3,
            schedules_count: 1,
            latest_seq: 987,
            default_model: "gemini-2.5-pro".to_owned(),
            model_configured: false,
            model_auth_error: Some("API key expired".to_owned()),
            draining: true,
            active_turns: 2,
            running_tasks: 1,
            iroh_relay_mode: "default".to_owned(),
            ..DaemonInfoSnapshot::default()
        });

        let mut per_project = BTreeMap::new();
        per_project.insert(
            ProjectSlug::parse("epsilon").expect("slug"),
            ProjectInboundPolicy {
                mode: InboundPolicyMode::Auto,
                allowed_peers: vec![dev_pid.clone()],
            },
        );
        let mut per_peer = BTreeMap::new();
        per_peer.insert(dev_pid.clone(), InboundPolicyMode::Ask);
        state.inbound_policy = Some(InboundPolicySnapshot {
            policy: InboundPolicyConfig {
                default_unknown: InboundPolicyMode::Off,
                default_dev_server: InboundPolicyMode::Ask,
                default_ephemeral_vm: InboundPolicyMode::Auto,
                per_project,
                per_peer,
                max_dispatch_ttl_ms: 300_000,
                max_concurrent_remote_workers: 4,
            },
            local_tier: NodeTrustTier::OwnerDevice,
            path: "/tmp/inbound-policy.json".to_owned(),
        });

        state.budget_summary = Some(BudgetSummarySnapshot {
            budgets: vec![CrossNodeBudgetSummary {
                project: ProjectSlug::parse("epsilon").expect("slug"),
                local_spent_total: 85_000,
                local_cap_total: Some(100_000),
                aggregate_spent_total: 120_000,
                per_node: vec![
                    ProjectSpendReport {
                        peer_id: local_pid.clone(),
                        peer_label: "laptop-primary".to_owned(),
                        project: ProjectSlug::parse("epsilon").expect("slug"),
                        spent_prompt_tokens: 60_000,
                        spent_output_tokens: 25_000,
                        spent_total_tokens: 85_000,
                        local_cap_total_tokens: Some(100_000),
                        reported_at_ms: 1_700_000_000_000,
                    },
                    ProjectSpendReport {
                        peer_id: dev_pid.clone(),
                        peer_label: "build-box".to_owned(),
                        project: ProjectSlug::parse("epsilon").expect("slug"),
                        spent_prompt_tokens: 25_000,
                        spent_output_tokens: 10_000,
                        spent_total_tokens: 35_000,
                        local_cap_total_tokens: None,
                        reported_at_ms: 1_700_000_000_000,
                    },
                ],
            }],
        });

        state.record_diagnostic_error("mesh.status", Some(-32001), "first failure");
        state.record_diagnostic_error("policy.get", None, "second failure");

        let mut html = String::new();
        render_diagnostics_drawer(&state, &mut html);

        // Mesh & Connectivity
        assert!(html.contains("laptop-primary"));
        assert!(html.contains("Initialized"));
        assert!(html.contains("Root CA"));
        assert!(html.contains("Listening"));
        assert!(html.contains("127.0.0.1:4433"));
        assert!(html.contains("1 revoked"));
        assert!(html.contains("build-box"));
        assert!(html.contains("Can Enroll Ephemeral"));
        assert!(html.contains("10.0.0.12:4433"));
        assert!(html.contains("ephemeral-worker-7"));
        assert!(html.contains("Revoked"));
        assert!(html.contains("2023-11-14 22:13:20 UTC"));
        assert!(html.contains("42000 ms"));

        // Daemon & Runtime
        assert!(html.contains("4242"));
        assert!(html.contains("gemini-2.5-pro"));
        assert!(html.contains("API key expired"));
        assert!(html.contains("5 sessions · 2 swarms · 3 tasks · 1 schedules"));
        assert!(html.contains("#987"));
        assert!(html.contains("Draining"));
        assert!(html.contains("/run/user/1000/epsilon.sock"));

        // Inbound Policy
        assert!(html.contains("eps-diag-mode-off"));
        assert!(html.contains("eps-diag-mode-ask"));
        assert!(html.contains("eps-diag-mode-auto"));
        assert!(html.contains("5m"));
        assert!(html.contains("1 project · 1 peer"));

        // Token Spend
        assert!(html.contains("Mesh 120.0k"));
        assert!(html.contains("85.0k / 100.0k (85%)"));
        assert!(html.contains("eps-diag-bar-85 eps-diag-bar-warn"));
        assert!(html.contains("Per-node spend (2)"));
        assert!(html.contains("in 60.0k · out 25.0k"));

        // Recent RPC Errors (reverse chronological: second before first)
        let pos_second = html.find("second failure").expect("second error");
        let pos_first = html.find("first failure").expect("first error");
        assert!(
            pos_second < pos_first,
            "errors must render reverse-chronologically"
        );
        assert!(html.contains("code -32001"));

        assert!(!html.contains("style="));
    }

    #[test]
    fn escapes_untrusted_strings_across_all_cards() {
        let xss = r#"<script>alert("xss")</script>" onclick="evil()"#;
        let mut state = WebUiState::new();
        state.diagnostics_open = true;

        let pid = PeerId::parse("peer-xss-check-1234567890").expect("peer");
        state.mesh_status = Some(MeshStatusSnapshot {
            peer_id: pid.clone(),
            initialized: false,
            has_root_ca: false,
            mesh_ca_public_key_hex: None,
            node_cert: None,
            iroh_listening: false,
            iroh_relay_mode: xss.to_owned(),
            relay_url: Some(xss.to_owned()),
            bound_addrs: vec![xss.to_owned()],
            peer_count: 1,
            revoked_count: 0,
        });
        state.mesh_nodes = vec![GatewayNodeSnapshot {
            peer_id: pid.clone(),
            label: xss.to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            is_local: false,
            online: false,
            capabilities: NodeCapabilities::default(),
            projects: Vec::new(),
            swarms: Vec::new(),
            sessions: Vec::new(),
            cos_agents: Vec::new(),
            last_refreshed_ms: None,
            health_state: Some(NodeHealthState::VersionSkew),
            transport_path: TransportPath::Relay,
            rtt_ms: Some(42),
            active_addr: Some(xss.to_owned()),
            daemon_version: Some(xss.to_owned()),
            protocol_version: Some(1),
            cert_expires_at_ms: None,
            last_error_code: Some(MeshErrorKind::VersionSkew),
            last_error: Some(xss.to_owned()),
        }];
        state.mesh_peers = vec![PeerRecord {
            peer_id: pid.clone(),
            label: xss.to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: false,
            cert: sample_cert(pid.as_str(), xss, NodeTrustTier::DevServer),
            direct_addrs: vec![xss.to_owned()],
            relay_url: Some(xss.to_owned()),
            capabilities: NodeCapabilities::default(),
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: 1,
            last_seen_ms: None,
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        }];
        state.daemon_info = Some(DaemonInfoSnapshot {
            pid: 1,
            home_dir: xss.to_owned(),
            socket_path: xss.to_owned(),
            sessions_count: 0,
            swarms_count: 0,
            tasks_count: 0,
            schedules_count: 0,
            latest_seq: 0,
            default_model: xss.to_owned(),
            model_configured: false,
            model_auth_error: Some(xss.to_owned()),
            draining: false,
            active_turns: 0,
            running_tasks: 0,
            iroh_relay_mode: xss.to_owned(),
            ..DaemonInfoSnapshot::default()
        });
        state.cross_node_budgets = vec![CrossNodeBudgetSummary {
            project: ProjectSlug::parse("safe-slug").expect("slug"),
            local_spent_total: 10,
            local_cap_total: None,
            aggregate_spent_total: 10,
            per_node: vec![ProjectSpendReport {
                peer_id: pid,
                peer_label: xss.to_owned(),
                project: ProjectSlug::parse("safe-slug").expect("slug"),
                spent_prompt_tokens: 4,
                spent_output_tokens: 6,
                spent_total_tokens: 10,
                local_cap_total_tokens: None,
                reported_at_ms: 1,
            }],
        }];
        state.record_diagnostic_error(xss, Some(500), xss);

        let mut html = String::new();
        render_diagnostics_drawer(&state, &mut html);

        assert!(!html.contains("<script>"), "raw <script> leaked into HTML");
        assert!(
            !html.contains(r#"onclick="evil()""#),
            "raw attribute breakout leaked"
        );
        assert!(!html.contains("style="), "inline style must never appear");
    }

    #[test]
    fn duration_and_budget_bar_helpers_handle_boundaries() {
        assert_eq!(format_duration_ms(0), "0s");
        assert_eq!(format_duration_ms(450), "450ms");
        assert_eq!(format_duration_ms(30_000), "30s");
        assert_eq!(format_duration_ms(60_000), "1m");
        assert_eq!(format_duration_ms(90_000), "1m 30s");
        assert_eq!(format_duration_ms(300_000), "5m");
        assert_eq!(format_duration_ms(7_200_000), "2h");
        assert_eq!(format_duration_ms(8_100_000), "2h 15m");

        assert_eq!(budget_bar_bucket(0, 100), 0);
        assert_eq!(budget_bar_bucket(1, 1_000), 5);
        assert_eq!(budget_bar_bucket(50, 100), 50);
        assert_eq!(budget_bar_bucket(83, 100), 85);
        assert_eq!(budget_bar_bucket(150, 100), 100);
    }

    #[test]
    fn renders_transport_path_rtt_health_state_version_and_inline_errors() {
        let mut state = WebUiState::new();
        state.diagnostics_open = true;

        let local_pid = PeerId::parse("peer-local-laptop-1111").expect("peer");
        let direct_pid = PeerId::parse("peer-orcrist-direct-2222").expect("peer");
        let relay_pid = PeerId::parse("peer-cloud-relay-3333").expect("peer");
        let revoked_pid = PeerId::parse("peer-old-box-revoked-4444").expect("peer");
        let skew_pid = PeerId::parse("peer-legacy-skew-5555").expect("peer");
        let denied_pid = PeerId::parse("peer-auth-denied-6666").expect("peer");

        state.local_peer_id = Some(local_pid.clone());
        state.mesh_nodes = vec![
            GatewayNodeSnapshot {
                peer_id: local_pid.clone(),
                label: "laptop".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                is_local: true,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(1_000),
                health_state: Some(NodeHealthState::Online),
                transport_path: TransportPath::Local,
                rtt_ms: None,
                active_addr: None,
                daemon_version: Some("0.5.0".to_owned()),
                protocol_version: Some(2),
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
            GatewayNodeSnapshot {
                peer_id: direct_pid.clone(),
                label: "orcrist".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                is_local: false,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(2_000),
                health_state: Some(NodeHealthState::Online),
                transport_path: TransportPath::DirectQuic,
                rtt_ms: Some(3),
                active_addr: Some("10.0.0.8:4433".to_owned()),
                daemon_version: Some("0.5.0".to_owned()),
                protocol_version: Some(2),
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
            GatewayNodeSnapshot {
                peer_id: relay_pid.clone(),
                label: "cloud-runner".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                is_local: false,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(3_000),
                health_state: Some(NodeHealthState::Online),
                transport_path: TransportPath::Relay,
                rtt_ms: Some(35),
                active_addr: None,
                daemon_version: Some("0.5.0".to_owned()),
                protocol_version: Some(2),
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
            GatewayNodeSnapshot {
                peer_id: revoked_pid.clone(),
                label: "retired-node".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                is_local: false,
                online: false,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(4_000),
                health_state: Some(NodeHealthState::Revoked),
                transport_path: TransportPath::Unreachable,
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: Some(MeshErrorKind::PeerRevoked),
                last_error: Some("certificate revoked by owner".to_owned()),
            },
            GatewayNodeSnapshot {
                peer_id: skew_pid.clone(),
                label: "legacy-node".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                is_local: false,
                online: false,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(5_000),
                health_state: Some(NodeHealthState::VersionSkew),
                transport_path: TransportPath::Relay,
                rtt_ms: Some(50),
                active_addr: None,
                daemon_version: Some("0.2.0".to_owned()),
                protocol_version: Some(1),
                cert_expires_at_ms: None,
                last_error_code: Some(MeshErrorKind::VersionSkew),
                last_error: Some("remote protocol v1 incompatible with min v2".to_owned()),
            },
            GatewayNodeSnapshot {
                peer_id: denied_pid.clone(),
                label: "locked-box".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                is_local: false,
                online: false,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(6_000),
                health_state: Some(NodeHealthState::AuthDenied),
                transport_path: TransportPath::DirectQuic,
                rtt_ms: Some(5),
                active_addr: None,
                daemon_version: Some("0.5.0".to_owned()),
                protocol_version: Some(2),
                cert_expires_at_ms: None,
                last_error_code: Some(MeshErrorKind::AuthDenied),
                last_error: Some("inbound policy denied request".to_owned()),
            },
        ];

        // Capability checks reflect live health and trust tier cleanly.
        assert!(state.is_peer_writable(&local_pid));
        assert!(state.is_peer_writable(&direct_pid));
        assert!(state.is_peer_writable(&relay_pid));
        assert!(!state.is_peer_writable(&revoked_pid));
        assert!(!state.is_peer_writable(&skew_pid));
        assert!(!state.is_peer_writable(&denied_pid));

        let mut diag_html = String::new();
        render_diagnostics_drawer(&state, &mut diag_html);

        // Transport path + RTT chips
        assert!(diag_html.contains("direct 3ms"));
        assert!(diag_html.contains("relay 35ms"));
        assert!(diag_html.contains(r#"data-transport-path="direct_quic""#));
        assert!(diag_html.contains(r#"data-transport-path="relay""#));
        assert!(diag_html.contains(r#"data-transport-path="local""#));

        // Version chips
        assert!(diag_html.contains("0.5.0"));
        assert!(diag_html.contains("0.2.0"));

        // Health chips + inline errors for degraded/revoked/version_skew/auth_denied peers
        assert!(diag_html.contains(r#"data-health="online""#));
        assert!(diag_html.contains(r#"data-health="revoked""#));
        assert!(diag_html.contains(r#"data-health="version_skew""#));
        assert!(diag_html.contains(r#"data-health="auth_denied""#));
        assert!(diag_html.contains("peer_revoked"));
        assert!(diag_html.contains("certificate revoked by owner"));
        assert!(diag_html.contains("remote protocol v1 incompatible with min v2"));
        assert!(diag_html.contains("inbound policy denied request"));
        assert!(!diag_html.contains("style="));

        // Sidebar devices strip also surfaces compact transport path + health chips.
        let app_html = state.render_app_html();
        assert!(app_html.contains("direct 3ms"));
        assert!(app_html.contains("relay 35ms"));
        assert!(app_html.contains("revoked"));
        assert!(app_html.contains("version_skew"));
        assert!(!app_html.contains("style="));
    }

    #[test]
    fn diagnostics_drawer_places_dialog_aria_on_aside_and_makes_body_scrollable() {
        let mut state = WebUiState::new();
        state.diagnostics_open = true;

        let mut html = String::new();
        render_diagnostics_drawer(&state, &mut html);

        assert!(
            html.contains(r#"<div class="eps-diag-backdrop" data-action="close-diagnostics">"#)
        );
        assert!(html.contains(
            r#"<aside class="eps-diagnostics-drawer" role="dialog" aria-modal="true" aria-label="Diagnostics" data-stop-propagation="1">"#
        ));
        assert!(
            html.contains(
                r#"<div class="eps-diag-body" data-scroll-key="diagnostics" tabindex="0">"#
            )
        );
    }
}
