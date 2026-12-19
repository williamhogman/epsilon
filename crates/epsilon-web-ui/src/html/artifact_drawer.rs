//! Pure-Rust deterministic HTML renderers for the Turn Artifact Strip and
//! Slide-Over Split-Pane File & Artifact Viewer Drawer (ADR 0011).
//!
//! Security invariants:
//! - ALL untrusted text and attributes pass through [`escape_html`] / [`escape_html_attr`].
//! - ZERO raw HTML passthrough and ZERO inline `style=` attributes.
//! - HTML previews ALWAYS default to static `sandbox=""` (JS off), offer explicit opt-in
//!   `sandbox="allow-scripts"`, and NEVER emit `allow-same-origin` or `srcdoc`.
//! - URLs (`preview_url`, `download_url`, `raw_url`) strictly allow safe relative `/` or
//!   `http://`/`https://` URLs (NEVER `javascript:`, `data:`, `blob:`, or protocol-relative `//`).
//! - Inline image previews strictly allow verified raster `data:image/{png,jpeg,jpg,webp,gif};base64,...`
//!   URIs (NEVER `data:image/svg`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::artifact_render::{
    ArtifactFormatKind, detect_preview_kind, render_artifact_preview_html,
};
use crate::artifact_state::{ArtifactPreviewMode, TurnArtifactItem};
use crate::html::escape_html;
use crate::icons;
use crate::markdown::escape_html_attr;
use crate::state::WebUiState;

/// Format a byte count into a concise human-readable size (`B`, `KiB`, `MiB`).
pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Crisp monospaced format glyph for an [`ArtifactFormatKind`].
pub(crate) const fn format_glyph(kind: ArtifactFormatKind) -> &'static str {
    match kind {
        ArtifactFormatKind::Markdown => "MD",
        ArtifactFormatKind::Org => "ORG",
        ArtifactFormatKind::Diff => "±",
        ArtifactFormatKind::Csv => "CSV",
        ArtifactFormatKind::Image => "IMG",
        ArtifactFormatKind::Html => "HTML",
        ArtifactFormatKind::Code => "</>",
        ArtifactFormatKind::PlainText => "TXT",
        ArtifactFormatKind::Binary => "BIN",
    }
}

/// Human-readable provenance badge for a [`TurnArtifactItem`] or card summary.
pub(crate) fn format_provenance_badge(
    is_snapshot: bool,
    node_label: Option<&str>,
    short_sha: Option<&str>,
) -> String {
    let node = node_label.map(str::trim).filter(|s| !s.is_empty());
    let sha = short_sha.map(str::trim).filter(|s| !s.is_empty());
    match (is_snapshot, node, sha) {
        (true, Some(n), Some(s)) => format!("snap · {n} · {s}"),
        (true, None, Some(s)) => format!("snap · {s}"),
        (true, Some(n), None) => format!("snap · {n}"),
        (true, None, None) => "snap".to_owned(),
        (false, Some(n), _) => format!("{n} · live"),
        (false, None, _) => "local · live".to_owned(),
    }
}

/// Validate that a URL for `preview_url`, `download_url`, or `raw_url` is strictly
/// a safe relative path starting with `/` (not `//`) or an `http://`/`https://` URL.
/// Rejects `javascript:`, `data:`, `blob:`, `vbscript:`, `file:`, and control chars.
pub(crate) fn is_safe_artifact_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return false;
    }
    if trimmed.starts_with('/') {
        // Reject protocol-relative `//evil.com` AND WHATWG backslash normalization `/\evil.com`.
        return !trimmed.starts_with("//") && !trimmed.contains('\\');
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Validate that an inline `<img>` data URI is strictly a verified raster image
/// (`png`, `jpeg`, `jpg`, `webp`, `gif`) with clean base64 payload — NEVER `image/svg`.
pub(crate) fn is_safe_raster_data_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((prefix, payload)) = trimmed.split_once(',') else {
        return false;
    };
    if payload.is_empty() {
        return false;
    }
    let prefix_lower = prefix.to_ascii_lowercase();
    let allowed_prefix = matches!(
        prefix_lower.as_str(),
        "data:image/png;base64"
            | "data:image/jpeg;base64"
            | "data:image/jpg;base64"
            | "data:image/webp;base64"
            | "data:image/gif;base64"
    );
    if !allowed_prefix {
        return false;
    }
    payload
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Render the compact, deduplicated Turn Artifact Strip directly beneath an
/// assistant turn in 1:1 Solo Chat, Chief-of-Staff, or Swarm Chat.
pub fn render_turn_artifact_strip(items: &[TurnArtifactItem], out: &mut String) {
    if items.is_empty() {
        return;
    }

    let mut seen_cards: BTreeSet<&str> = BTreeSet::new();
    let mut seen_uris: BTreeSet<&str> = BTreeSet::new();
    let mut deduped: Vec<&TurnArtifactItem> = Vec::with_capacity(items.len());

    for item in items {
        let card_id = item.card_id.trim();
        let uri = item.uri.trim();
        if !card_id.is_empty() {
            if seen_cards.insert(card_id) {
                deduped.push(item);
            }
        } else if !uri.is_empty() && seen_uris.insert(uri) {
            deduped.push(item);
        }
    }

    if deduped.is_empty() {
        return;
    }

    out.push_str(
        r#"<div class="eps-turn-artifact-strip" role="region" aria-label="Turn artifacts">"#,
    );
    for item in deduped {
        let kind = detect_preview_kind(&item.media_type, &item.filename);
        let glyph = format_glyph(kind);
        let label = if !item.title.trim().is_empty() {
            item.title.as_str()
        } else if !item.filename.trim().is_empty() {
            item.filename.as_str()
        } else {
            "Artifact"
        };
        let label_esc = escape_html(label);
        let prov = format_provenance_badge(
            item.is_snapshot,
            item.node_label.as_deref(),
            item.short_sha.as_deref(),
        );
        let prov_esc = escape_html(&prov);

        let card_id = item.card_id.trim();
        let uri = item.uri.trim();
        if !card_id.is_empty() {
            let cid_attr = escape_html_attr(card_id);
            let scope_attr = escape_html_attr(item.scope_id.trim());
            let uri_attr = escape_html_attr(uri);
            let _ = write!(
                out,
                r#"<button type="button" class="eps-turn-artifact-pill" data-action="open-artifact-card" data-card-id="{cid_attr}" data-scope-id="{scope_attr}" data-uri="{uri_attr}">"#
            );
        } else {
            let uri_attr = escape_html_attr(uri);
            let title_attr = escape_html_attr(label);
            let _ = write!(
                out,
                r#"<button type="button" class="eps-turn-artifact-pill" data-action="open-file-ref" data-uri="{uri_attr}" data-title="{title_attr}">"#
            );
        }

        let _ = write!(
            out,
            r#"<span class="eps-artifact-glyph" aria-hidden="true">{glyph}</span><span class="eps-turn-artifact-title">{label_esc}</span>"#
        );
        if item.file_count > 1 {
            let _ = write!(
                out,
                r#"<span class="eps-artifact-count-pill eps-tabular">{} files</span>"#,
                item.file_count
            );
        }
        let _ = write!(
            out,
            r#"<span class="eps-provenance-badge">{prov_esc}</span></button>"#
        );
    }
    out.push_str("</div>");
}

/// Render the Slide-Over Split-Pane File & Artifact Viewer Drawer when open.
pub fn render_artifact_drawer(state: &WebUiState, out: &mut String) {
    let drawer = &state.artifact_drawer;
    if !drawer.open {
        return;
    }

    let active_tab = drawer.active_item();
    let mode_str = drawer.mode.as_str();
    let _ = write!(
        out,
        r#"<aside class="eps-artifact-drawer" role="complementary" aria-label="File and artifact viewer" data-drawer-mode="{mode_str}">"#
    );

    // 1. Header: title, close button (Esc), provenance, size/lines, drift warning
    let header_title = if !drawer.title.trim().is_empty() {
        drawer.title.as_str()
    } else if let Some(tab) = active_tab {
        if !tab.title.trim().is_empty() {
            tab.title.as_str()
        } else if !tab.filename.trim().is_empty() {
            tab.filename.as_str()
        } else {
            "Artifact"
        }
    } else {
        "Artifact"
    };

    out.push_str(r#"<header class="eps-artifact-header"><div class="eps-artifact-header-top">"#);
    let _ = write!(
        out,
        r#"<h2 class="eps-artifact-title">{}</h2>"#,
        escape_html(header_title)
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-artifact-close-btn" data-action="close-artifact-drawer" aria-label="Close artifact viewer" title="Close (Esc)">{}<kbd>Esc</kbd></button>"#,
        icons::CLOSE
    );
    out.push_str("</div>");

    out.push_str(r#"<div class="eps-artifact-meta">"#);
    if let Some(tab) = active_tab {
        let prov = tab.provenance_badge();
        let _ = write!(
            out,
            r#"<span class="eps-provenance-badge">{}</span>"#,
            escape_html(&prov)
        );
        if let Some(size) = tab.size_bytes {
            let _ = write!(
                out,
                r#"<span class="eps-artifact-meta-item eps-tabular">{}</span>"#,
                escape_html(&format_bytes(size))
            );
        }
        if !tab.media_type.trim().is_empty() {
            let _ = write!(
                out,
                r#"<span class="eps-artifact-meta-item eps-mono">{}</span>"#,
                escape_html(&tab.media_type)
            );
        }
    }
    if let Some(lines) = drawer.total_lines {
        let _ = write!(
            out,
            r#"<span class="eps-artifact-meta-item eps-tabular">{lines} lines</span>"#
        );
    }
    if let Some(drift) = drawer
        .drift_status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(
            out,
            r#"<span class="eps-artifact-drift-pill" role="status">{}</span>"#,
            escape_html(drift)
        );
    }
    out.push_str("</div></header>");

    // 2. Multi-file Bundle Tabs (when tabs.len() > 1)
    if drawer.tabs.len() > 1 {
        let active_idx = if drawer.active_tab < drawer.tabs.len() {
            drawer.active_tab
        } else {
            0
        };
        out.push_str(
            r#"<div class="eps-artifact-tabs" role="tablist" aria-label="Artifact files">"#,
        );
        for (idx, tab) in drawer.tabs.iter().enumerate() {
            let is_active = idx == active_idx;
            let active_cls = if is_active { " is-active" } else { "" };
            let aria_sel = if is_active { "true" } else { "false" };
            let tab_label = if !tab.filename.trim().is_empty() {
                tab.filename.as_str()
            } else if !tab.title.trim().is_empty() {
                tab.title.as_str()
            } else {
                "File"
            };
            let _ = write!(
                out,
                r#"<button type="button" class="eps-artifact-tab{active_cls}" role="tab" aria-selected="{aria_sel}" data-action="select-artifact-tab" data-tab-index="{idx}">{}</button>"#,
                escape_html(tab_label)
            );
        }
        out.push_str("</div>");
    }

    // 3. Mode Switcher Toolbar
    let format_kind = active_tab
        .map(|tab| detect_preview_kind(&tab.media_type, &tab.filename))
        .unwrap_or(ArtifactFormatKind::PlainText);
    let rendered_active = drawer.mode != ArtifactPreviewMode::Source;
    let source_active = drawer.mode == ArtifactPreviewMode::Source;
    let rendered_cls = if rendered_active { " is-active" } else { "" };
    let source_cls = if source_active { " is-active" } else { "" };
    let rendered_pressed = if rendered_active { "true" } else { "false" };
    let source_pressed = if source_active { "true" } else { "false" };

    out.push_str(r#"<div class="eps-artifact-toolbar" role="toolbar" aria-label="Preview mode">"#);
    let _ = write!(
        out,
        r#"<div class="eps-artifact-mode-group"><button type="button" class="eps-artifact-mode-btn{rendered_cls}" data-action="set-artifact-preview-mode" data-mode="rendered" aria-pressed="{rendered_pressed}">Rendered</button><button type="button" class="eps-artifact-mode-btn{source_cls}" data-action="set-artifact-preview-mode" data-mode="source" aria-pressed="{source_pressed}">Source</button></div>"#
    );
    let _ = write!(
        out,
        r#"<span class="eps-artifact-format-tag eps-mono">{}</span>"#,
        format_glyph(format_kind)
    );
    out.push_str("</div>");

    // 4. Content Area
    out.push_str(r#"<div class="eps-artifact-body" tabindex="0">"#);
    if drawer.loading {
        out.push_str(
            r#"<div class="eps-artifact-loading" role="status"><span class="eps-dot dot-pulse"></span><span>Loading artifact preview…</span></div><div class="eps-loading-state" aria-hidden="true"><span class="eps-skeleton eps-skeleton-title"></span><span class="eps-skeleton eps-skeleton-line"></span><span class="eps-skeleton eps-skeleton-line is-short"></span></div>"#,
        );
    } else if let Some(err) = drawer
        .error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(
            out,
            r#"<div class="eps-artifact-error" role="alert">{}</div>"#,
            escape_html(err)
        );
    } else {
        if drawer.truncated {
            out.push_str(
                r#"<div class="eps-artifact-truncated" role="status">Preview truncated for display. Download or Open Raw for the complete file.</div>"#,
            );
        }

        if drawer.mode == ArtifactPreviewMode::Source {
            if let Some(text) = &drawer.content_text {
                let _ = write!(
                    out,
                    r#"<pre class="eps-artifact-source"><code>{}</code></pre>"#,
                    escape_html(text)
                );
            } else {
                out.push_str(
                    r#"<div class="eps-artifact-empty">Source text is not available for this artifact.</div>"#,
                );
            }
        } else if format_kind == ArtifactFormatKind::Image
            || (format_kind != ArtifactFormatKind::Html
                && drawer
                    .content_data_uri
                    .as_deref()
                    .is_some_and(is_safe_raster_data_uri))
        {
            if let Some(uri) = drawer
                .content_data_uri
                .as_deref()
                .filter(|u| is_safe_raster_data_uri(u))
            {
                let alt = active_tab
                    .map(|t| {
                        if !t.title.trim().is_empty() {
                            t.title.as_str()
                        } else if !t.filename.trim().is_empty() {
                            t.filename.as_str()
                        } else {
                            "Artifact image"
                        }
                    })
                    .unwrap_or("Artifact image");
                let _ = write!(
                    out,
                    r#"<div class="eps-artifact-img-wrap"><img class="eps-artifact-img" src="{}" alt="{}"></div>"#,
                    escape_html_attr(uri.trim()),
                    escape_html_attr(alt)
                );
            } else {
                out.push_str(
                    r#"<div class="eps-artifact-empty">Verified raster image preview is not available. Switch to Source or Download to inspect safely.</div>"#,
                );
            }
        } else if format_kind == ArtifactFormatKind::Html {
            let is_interactive = drawer.mode == ArtifactPreviewMode::SandboxedInteractive;
            out.push_str(r#"<div class="eps-sandbox-banner" role="status">"#);
            out.push_str(r#"<div class="eps-sandbox-banner-copy">"#);
            out.push_str(icons::SHIELD);
            if is_interactive {
                out.push_str(
                    r#"<div class="eps-sandbox-banner-text"><strong>Sandboxed HTML (Interactive Opt-In)</strong><span>Local scripts enabled inside opaque origin; zero cookies, storage, or network access.</span></div>"#,
                );
            } else {
                out.push_str(
                    r#"<div class="eps-sandbox-banner-text"><strong>Sandboxed HTML (Static Default)</strong><span>JavaScript disabled (<code>sandbox=""</code>), opaque origin, zero cookies or network access.</span></div>"#,
                );
            }
            out.push_str("</div>");
            if is_interactive {
                out.push_str(
                    r#"<button type="button" class="eps-sandbox-toggle-btn is-active" data-action="set-artifact-preview-mode" data-mode="sandboxed_static">Disable Scripts (Static)</button>"#,
                );
            } else {
                out.push_str(
                    r#"<button type="button" class="eps-sandbox-toggle-btn" data-action="set-artifact-preview-mode" data-mode="sandboxed_interactive">Enable Local Scripts (Sandboxed)</button>"#,
                );
            }
            out.push_str("</div>");

            if let Some(url) = active_tab
                .and_then(|t| t.preview_url.as_deref())
                .filter(|u| is_safe_artifact_url(u))
            {
                // HARD SECURITY INVARIANT: NEVER emit `allow-same-origin` and NEVER emit `srcdoc`!
                let sandbox_attr = if is_interactive { "allow-scripts" } else { "" };
                let iframe_title = format!("Sandboxed preview of {header_title}");
                let _ = write!(
                    out,
                    r#"<iframe class="eps-artifact-iframe" title="{}" sandbox="{sandbox_attr}" referrerpolicy="no-referrer" src="{}"></iframe>"#,
                    escape_html_attr(&iframe_title),
                    escape_html_attr(url.trim())
                );
            } else {
                out.push_str(
                    r#"<div class="eps-artifact-fallback-note" role="status">Sandboxed preview URL is not available yet. Showing escaped source fallback:</div>"#,
                );
                if let Some(text) = &drawer.content_text {
                    let _ = write!(
                        out,
                        r#"<pre class="eps-artifact-source"><code>{}</code></pre>"#,
                        escape_html(text)
                    );
                }
            }
        } else if let Some(text) = &drawer.content_text {
            let (media_type, filename, highlight_lines) = match active_tab {
                Some(tab) => (
                    tab.media_type.as_str(),
                    tab.filename.as_str(),
                    tab.line_start.map(|s| (s, tab.line_end.unwrap_or(s))),
                ),
                None => ("text/plain", "artifact.txt", None),
            };
            let rendered =
                render_artifact_preview_html(media_type, filename, text, highlight_lines);
            out.push_str(&rendered);
        } else {
            out.push_str(
                r#"<div class="eps-artifact-empty">No inline preview available. Use Download or Open Raw below.</div>"#,
            );
        }
    }
    out.push_str("</div>");

    // 5. Action Footer: Download, Copy Path, Open Raw, Close (Esc)
    out.push_str(r#"<footer class="eps-artifact-footer">"#);
    if let Some(tab) = active_tab {
        if let Some(dl_url) = tab
            .download_url
            .as_deref()
            .filter(|u| is_safe_artifact_url(u))
        {
            let dl_name = if !tab.filename.trim().is_empty() {
                tab.filename.as_str()
            } else {
                "artifact"
            };
            let _ = write!(
                out,
                r#"<a class="eps-artifact-action-btn" href="{}" download="{}">Download</a>"#,
                escape_html_attr(dl_url.trim()),
                escape_html_attr(dl_name)
            );
        }

        let copy_path = tab.copyable_path();
        if !copy_path.trim().is_empty() {
            let _ = write!(
                out,
                r#"<button type="button" class="eps-artifact-action-btn" data-action="copy-artifact-path" data-copy-path="{}"><span>Copy Path</span></button>"#,
                escape_html_attr(&copy_path)
            );
        }

        if let Some(raw_url) = tab.raw_url.as_deref().filter(|u| is_safe_artifact_url(u)) {
            let _ = write!(
                out,
                r#"<a class="eps-artifact-action-btn" href="{}" target="_blank" rel="noopener noreferrer">Open Raw</a>"#,
                escape_html_attr(raw_url.trim())
            );
        }
    }
    out.push_str(
        r#"<button type="button" class="eps-artifact-action-btn eps-artifact-action-close" data-action="close-artifact-drawer">Close <kbd>Esc</kbd></button>"#,
    );
    out.push_str("</footer>");

    out.push_str("</aside>");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact_state::{ArtifactDrawerState, ArtifactTabItem};
    use crate::html::render_app_html;
    use crate::transport::ThemeMode;

    #[test]
    fn turn_artifact_strip_dedups_and_escapes_with_provenance_and_file_count() {
        let items = vec![
            TurnArtifactItem {
                card_id: "card-1".to_owned(),
                scope_id: "scope-solo".to_owned(),
                title: "Q4 <script>alert(1)</script> Bundle".to_owned(),
                media_type: "text/csv".to_owned(),
                filename: "q4.csv".to_owned(),
                file_count: 3,
                is_snapshot: true,
                node_label: Some("orcrist".to_owned()),
                short_sha: Some("9c21e0".to_owned()),
                uri: "epsilon://artifact/card-1".to_owned(),
                tool_call_id: None,
                entry_id: None,
            },
            // Duplicate card_id should be dropped preserving first-seen order.
            TurnArtifactItem {
                card_id: "card-1".to_owned(),
                scope_id: "scope-solo".to_owned(),
                title: "Duplicate".to_owned(),
                media_type: "text/csv".to_owned(),
                filename: "dup.csv".to_owned(),
                file_count: 1,
                is_snapshot: false,
                node_label: None,
                short_sha: None,
                uri: "epsilon://artifact/card-1".to_owned(),
                tool_call_id: None,
                entry_id: None,
            },
            // Empty card_id with URI falls back to open-file-ref.
            TurnArtifactItem {
                card_id: String::new(),
                scope_id: String::new(),
                title: String::new(),
                media_type: "text/plain".to_owned(),
                filename: "src/card.rs".to_owned(),
                file_count: 1,
                is_snapshot: false,
                node_label: None,
                short_sha: None,
                uri: "epsilon://ws/src/card.rs#L10-L20".to_owned(),
                tool_call_id: None,
                entry_id: None,
            },
        ];

        let mut html = String::new();
        render_turn_artifact_strip(&items, &mut html);

        assert!(html.contains(
            r#"class="eps-turn-artifact-strip" role="region" aria-label="Turn artifacts""#
        ));
        assert!(html.contains(
            r#"data-action="open-artifact-card" data-card-id="card-1" data-scope-id="scope-solo""#
        ));
        assert!(html.contains("Q4 &lt;script&gt;alert(1)&lt;/script&gt; Bundle"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("Duplicate"));
        assert!(
            html.contains(r#"<span class="eps-artifact-count-pill eps-tabular">3 files</span>"#)
        );
        assert!(
            html.contains(r#"<span class="eps-provenance-badge">snap · orcrist · 9c21e0</span>"#)
        );
        assert!(html.contains(r#"data-action="open-file-ref" data-uri="epsilon://ws/src/card.rs#L10-L20" data-title="src/card.rs""#));
        assert!(html.contains(r#"<span class="eps-provenance-badge">local · live</span>"#));
        assert!(!html.contains("style="));
    }

    #[test]
    fn turn_artifact_strip_emits_nothing_when_empty() {
        let mut html = String::new();
        render_turn_artifact_strip(&[], &mut html);
        assert!(html.is_empty());
    }

    #[test]
    fn drawer_renders_tabs_metadata_actions_and_themes_without_inline_styles() {
        let mut state = WebUiState::new();
        state.artifact_drawer = ArtifactDrawerState {
            open: true,
            uri: Some("epsilon://artifact/art-1".to_owned()),
            card_id: Some("art-1".to_owned()),
            scope_id: Some("scope-1".to_owned()),
            title: "Audit Bundle".to_owned(),
            tabs: vec![
                ArtifactTabItem {
                    title: "Card Source".to_owned(),
                    filename: "card.rs".to_owned(),
                    media_type: "text/x-rust".to_owned(),
                    size_bytes: Some(2048),
                    sha256: Some("8a3f1c99deadbeef".to_owned()),
                    rel_path: Some("crates/proto/src/card.rs".to_owned()),
                    node_label: Some("orcrist".to_owned()),
                    is_snapshot: true,
                    line_start: Some(42),
                    line_end: Some(88),
                    preview_url: None,
                    download_url: Some("/artifacts/art-1/download".to_owned()),
                    raw_url: Some("/artifacts/art-1/raw".to_owned()),
                },
                ArtifactTabItem {
                    title: "Metrics".to_owned(),
                    filename: "metrics.csv".to_owned(),
                    media_type: "text/csv".to_owned(),
                    size_bytes: Some(512),
                    sha256: None,
                    rel_path: Some("metrics.csv".to_owned()),
                    node_label: None,
                    is_snapshot: false,
                    line_start: None,
                    line_end: None,
                    preview_url: None,
                    download_url: Some("javascript:alert(1)".to_owned()),
                    raw_url: Some("data:text/html,<script>".to_owned()),
                },
            ],
            active_tab: 0,
            mode: ArtifactPreviewMode::Rendered,
            loading: false,
            error: None,
            content_text: Some("fn main() { println!(\"<b>hi</b>\"); }".to_owned()),
            content_data_uri: None,
            truncated: true,
            total_lines: Some(120),
            drift_status: Some("Modified on disk since snapshot".to_owned()),
        };

        for theme in [ThemeMode::Dark, ThemeMode::Light] {
            state.theme = theme;
            let app_html = render_app_html(&state);
            assert!(app_html.contains("has-artifact-drawer"));
            assert!(app_html.contains(r#"data-artifact-drawer-open="1""#));
            assert!(app_html.contains(r#"class="eps-artifact-drawer" role="complementary" aria-label="File and artifact viewer" data-drawer-mode="rendered""#));
            assert!(app_html.contains(r#"role="tab" aria-selected="true" data-action="select-artifact-tab" data-tab-index="0">card.rs</button>"#));
            assert!(app_html.contains(r#"role="tab" aria-selected="false" data-action="select-artifact-tab" data-tab-index="1">metrics.csv</button>"#));
            assert!(
                app_html.contains(
                    r#"<span class="eps-provenance-badge">snap · orcrist · 8a3f1c</span>"#
                )
            );
            assert!(app_html.contains("2.0 KiB"));
            assert!(app_html.contains("120 lines"));
            assert!(app_html.contains(r#"<span class="eps-artifact-drift-pill" role="status">Modified on disk since snapshot</span>"#));
            assert!(app_html.contains("Preview truncated"));
            assert!(app_html.contains(r#"href="/artifacts/art-1/download" download="card.rs""#));
            assert!(app_html.contains(r#"data-action="copy-artifact-path" data-copy-path="orcrist:crates/proto/src/card.rs:L42-L88""#));
            assert!(app_html.contains(r#"href="/artifacts/art-1/raw" target="_blank" rel="noopener noreferrer">Open Raw</a>"#));
            assert!(!app_html.contains("<b>hi</b>"));
            assert!(!app_html.contains("style="));
        }

        // Unsafe URLs on tab 1 must never render as download/raw links.
        state.artifact_drawer.active_tab = 1;
        let mut tab1_html = String::new();
        render_artifact_drawer(&state, &mut tab1_html);
        assert!(!tab1_html.contains("javascript:"));
        assert!(!tab1_html.contains("data:text/html"));
        assert!(!tab1_html.contains(">Open Raw</a>"));
        assert!(!tab1_html.contains(">Download</a>"));
    }

    #[test]
    fn html_sandbox_enforces_static_default_opt_in_scripts_and_forbids_same_origin_and_srcdoc() {
        let mut state = WebUiState::new();
        state.artifact_drawer = ArtifactDrawerState {
            open: true,
            title: "Latency Dashboard".to_owned(),
            tabs: vec![ArtifactTabItem {
                title: "Dashboard".to_owned(),
                filename: "dashboard.html".to_owned(),
                media_type: "text/html".to_owned(),
                preview_url: Some("http://preview.localhost:9999/preview/ticket-1".to_owned()),
                ..Default::default()
            }],
            active_tab: 0,
            mode: ArtifactPreviewMode::Rendered,
            content_text: Some("<html><body><script>alert(1)</script></body></html>".to_owned()),
            ..Default::default()
        };

        // Default static mode: sandbox="" + opt-in button, NEVER allow-same-origin or srcdoc.
        let mut static_html = String::new();
        render_artifact_drawer(&state, &mut static_html);
        assert!(static_html.contains(r#"class="eps-sandbox-banner""#));
        assert!(static_html.contains(
            r#"data-mode="sandboxed_interactive">Enable Local Scripts (Sandboxed)</button>"#
        ));
        assert!(static_html.contains(r#"<iframe class="eps-artifact-iframe" title="Sandboxed preview of Latency Dashboard" sandbox="" referrerpolicy="no-referrer" src="http://preview.localhost:9999/preview/ticket-1"></iframe>"#));
        assert!(!static_html.contains("allow-same-origin"));
        assert!(!static_html.contains("srcdoc"));

        // Explicit interactive opt-in: sandbox="allow-scripts", STILL NEVER allow-same-origin or srcdoc.
        state.artifact_drawer.mode = ArtifactPreviewMode::SandboxedInteractive;
        let mut interactive_html = String::new();
        render_artifact_drawer(&state, &mut interactive_html);
        assert!(
            interactive_html
                .contains(r#"data-mode="sandboxed_static">Disable Scripts (Static)</button>"#)
        );
        assert!(interactive_html.contains(r#"<iframe class="eps-artifact-iframe" title="Sandboxed preview of Latency Dashboard" sandbox="allow-scripts" referrerpolicy="no-referrer" src="http://preview.localhost:9999/preview/ticket-1"></iframe>"#));
        assert!(!interactive_html.contains("allow-same-origin"));
        assert!(!interactive_html.contains("srcdoc"));

        // Unsafe preview_url schemes must NEVER emit an <iframe>.
        for bad_url in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "blob:http://127.0.0.1/abc",
            "//evil.example/x",
            "/\\evil.example/x",
        ] {
            state.artifact_drawer.tabs[0].preview_url = Some(bad_url.to_owned());
            let mut bad_html = String::new();
            render_artifact_drawer(&state, &mut bad_html);
            assert!(!bad_html.contains("<iframe"), "must reject {bad_url}");
            assert!(!bad_html.contains("allow-same-origin"));
            assert!(!bad_html.contains("srcdoc"));
        }
    }

    #[test]
    fn image_drawer_allows_raster_data_uri_and_rejects_svg_data_uri() {
        let mut state = WebUiState::new();
        state.artifact_drawer = ArtifactDrawerState {
            open: true,
            title: "Diagram".to_owned(),
            tabs: vec![ArtifactTabItem {
                title: "Diagram".to_owned(),
                filename: "chart.png".to_owned(),
                media_type: "image/png".to_owned(),
                ..Default::default()
            }],
            mode: ArtifactPreviewMode::Rendered,
            content_data_uri: Some("data:image/png;base64,iVBORw0KGgo=".to_owned()),
            ..Default::default()
        };

        let mut png_html = String::new();
        render_artifact_drawer(&state, &mut png_html);
        assert!(png_html.contains(r#"<div class="eps-artifact-img-wrap"><img class="eps-artifact-img" src="data:image/png;base64,iVBORw0KGgo=" alt="Diagram"></div>"#));

        // Reject SVG data URI even when filename/media_type claims image/png!
        state.artifact_drawer.content_data_uri =
            Some("data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+".to_owned());
        let mut svg_html = String::new();
        render_artifact_drawer(&state, &mut svg_html);
        assert!(!svg_html.contains("<img "));
        assert!(!svg_html.contains("image/svg"));
    }

    #[test]
    fn artifact_url_rejects_whatwg_backslash_protocol_relative_bypass() {
        assert!(is_safe_artifact_url("/api/artifacts/art-1/0/preview"));
        assert!(is_safe_artifact_url("https://preview.localhost/art-1"));
        assert!(!is_safe_artifact_url("//evil.com/phish.html"));
        assert!(!is_safe_artifact_url("/\\evil.com/phish.html"));
        assert!(!is_safe_artifact_url("/api/..\\evil"));
        assert!(!is_safe_artifact_url("javascript:alert(1)"));
        assert!(!is_safe_artifact_url(
            "data:text/html,<script>alert(1)</script>"
        ));
    }
}
