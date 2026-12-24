//! Crisp inline geometric SVG icons (100% offline, zero external icon fonts or CDNs).
//!
//! Optical grid: `16x16` (`stroke-width="1.45"` at 15px, `1.65` at 12px) and
//! `20x20` for `BRAND_MARK`. Every icon uses `currentColor`, rounded terminals,
//! and `aria-hidden="true"` with zero inline styles or external URLs.

pub const SIDEBAR: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="2.5" width="12" height="11" rx="2.2"/><line x1="6" y1="2.5" x2="6" y2="13.5"/></svg>"#;

pub const INSPECTOR: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="2.5" width="12" height="11" rx="2.2"/><line x1="10" y1="2.5" x2="10" y2="13.5"/></svg>"#;

pub const SUN: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="2.8"/><line x1="8" y1="1.8" x2="8" y2="3.2"/><line x1="8" y1="12.8" x2="8" y2="14.2"/><line x1="1.8" y1="8" x2="3.2" y2="8"/><line x1="12.8" y1="8" x2="14.2" y2="8"/><line x1="3.6" y1="3.6" x2="4.6" y2="4.6"/><line x1="11.4" y1="11.4" x2="12.4" y2="12.4"/><line x1="12.4" y1="3.6" x2="11.4" y2="4.6"/><line x1="4.6" y1="11.4" x2="3.6" y2="12.4"/></svg>"#;

pub const MOON: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13.2 9.8A5.4 5.4 0 0 1 6.2 2.8a5.4 5.4 0 1 0 7 7Z"/></svg>"#;

pub const SEARCH: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.2" cy="7.2" r="4.4"/><line x1="10.4" y1="10.4" x2="13.8" y2="13.8"/></svg>"#;

pub const PLUS: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><line x1="8" y1="3.2" x2="8" y2="12.8"/><line x1="3.2" y1="8" x2="12.8" y2="8"/></svg>"#;

pub const CHEVRON_DOWN: &str = r#"<svg class="eps-ico eps-ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4.2 6.2 8 10 11.8 6.2"/></svg>"#;

pub const CHEVRON_RIGHT: &str = r#"<svg class="eps-ico eps-ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6.2 4.2 10 8 6.2 11.8"/></svg>"#;

pub const CHEVRON_LEFT: &str = r#"<svg class="eps-ico eps-ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9.8 4.2 6 8 9.8 11.8"/></svg>"#;

pub const TERMINAL: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3.2 5 6.8 8 3.2 11"/><line x1="8.2" y1="11" x2="12.8" y2="11"/></svg>"#;

pub const SPARKLE: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2Q8.7 7.3 14 8Q8.7 8.7 8 14Q7.3 8.7 2 8Q7.3 7.3 8 2Z"/></svg>"#;

pub const BRANCH: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="4.5" cy="3.6" r="1.5"/><circle cx="4.5" cy="12.4" r="1.5"/><circle cx="11.5" cy="6.2" r="1.5"/><line x1="4.5" y1="5.1" x2="4.5" y2="10.9"/><path d="M4.5 10.4c0-2.1 7-1.1 7-2.7"/></svg>"#;

pub const FOLDER: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 4.5A1.5 1.5 0 0 1 3.5 3h2.7l1.4 1.5h4.9A1.5 1.5 0 0 1 14 6v6a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 12Z"/></svg>"#;

pub const SWARM: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="3.6" r="1.6"/><circle cx="3.8" cy="12" r="1.6"/><circle cx="12.2" cy="12" r="1.6"/><line x1="7.2" y1="5" x2="4.6" y2="10.5"/><line x1="8.8" y1="5" x2="11.4" y2="10.5"/></svg>"#;

pub const CHAT: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.2 3.2h9.6A1.7 1.7 0 0 1 14.5 4.9v5.4a1.7 1.7 0 0 1-1.7 1.7H6.6L3.6 13.8V12h-.4a1.7 1.7 0 0 1-1.7-1.7V4.9a1.7 1.7 0 0 1 1.7-1.7Z"/></svg>"#;

pub const STOP: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><rect x="4" y="4" width="8" height="8" rx="1.8"/></svg>"#;

pub const SEND: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="8" y1="12.5" x2="8" y2="3.5"/><polyline points="4.3 7.2 8 3.5 11.7 7.2"/></svg>"#;

pub const COMPACT: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="5.2 2.8 8 5.6 10.8 2.8"/><polyline points="5.2 13.2 8 10.4 10.8 13.2"/><line x1="2.5" y1="8" x2="13.5" y2="8"/></svg>"#;

pub const REFRESH: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 8a5 5 0 1 1-1.4-3.5"/><polyline points="13 2.4 13 5.5 9.9 5.5"/></svg>"#;

pub const CLOSE: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><line x1="4.2" y1="4.2" x2="11.8" y2="11.8"/><line x1="11.8" y1="4.2" x2="4.2" y2="11.8"/></svg>"#;

pub const ARROW_DOWN: &str = r#"<svg class="eps-ico eps-ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="8" y1="3.2" x2="8" y2="12.6"/><polyline points="4.5 9.1 8 12.6 11.5 9.1"/></svg>"#;

pub const IMAGE: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="2.5" width="12" height="11" rx="2"/><circle cx="5.7" cy="6" r="1.1"/><path d="M2.6 11.9 6.2 8.3 9.1 11l2-2 2.3 2.5"/></svg>"#;

pub const INBOX: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.4 9.4 4 3.5h8l1.6 5.9v2.8a1.5 1.5 0 0 1-1.5 1.5H3.9a1.5 1.5 0 0 1-1.5-1.5Z"/><path d="M2.4 9.4h3.5l1 1.8h2.2l1-1.8h3.5"/></svg>"#;

pub const MOBILE: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="1.8" width="7" height="12.4" rx="1.6"/><line x1="7.2" y1="11.6" x2="8.8" y2="11.6"/></svg>"#;

pub const NODE: &str = r#"<svg class="eps-ico eps-ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.4" y="2.8" width="11.2" height="7.6" rx="1.8"/><line x1="5.4" y1="13" x2="10.6" y2="13"/><line x1="8" y1="10.4" x2="8" y2="13"/></svg>"#;

pub const PROMOTE: &str = r#"<svg class="eps-ico eps-ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="8" y1="12.6" x2="8" y2="3.4"/><polyline points="4.5 6.9 8 3.4 11.5 6.9"/></svg>"#;

/// Half of the branching ornament flanking the mark in the empty conversation.
pub const BRANCHES: &str = r#"<svg class="eps-branches" viewBox="0 0 124 64" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M8 32h109M42 8h19c22 0 20 24 42 24M24 56h17c23 0 21-24 44-24"/><g fill="currentColor" stroke="none"><circle cx="8" cy="32" r="3"/><circle cx="42" cy="8" r="3"/><circle cx="24" cy="56" r="3"/><circle cx="104" cy="32" r="3"/></g></svg>"#;

pub const BRAND_MARK: &str = r#"<svg class="eps-brand-svg" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.2 5H8a2.5 2.5 0 0 0 0 5h4M8 10a2.5 2.5 0 0 0 0 5h6.2"/></svg>"#;

pub const COPY: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.6"/><path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5"/></svg>"#;

pub const DIAGNOSTICS: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="1.8 8.2 4.6 8.2 6.3 3.8 9.5 12.2 11.4 8.2 14.2 8.2"/></svg>"#;

pub const CHECK: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3.2 8.4 6.5 11.6 12.8 4.8"/></svg>"#;

pub const SHIELD: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2.2 13 4.2v3.7c0 3-2.1 5.1-5 6-2.9-.9-5-3-5-6V4.2Z"/></svg>"#;

pub const SETTINGS: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="2.1"/><path d="M6.8 2.4h2.4l.4 1.5a4.6 4.6 0 0 1 1.2.7l1.4-.5 1.2 2.1-1.1 1a4.7 4.7 0 0 1 0 1.6l1.1 1-1.2 2.1-1.4-.5a4.6 4.6 0 0 1-1.2.7l-.4 1.5H6.8l-.4-1.5a4.6 4.6 0 0 1-1.2-.7l-1.4.5-1.2-2.1 1.1-1a4.7 4.7 0 0 1 0-1.6l-1.1-1 1.2-2.1 1.4.5a4.6 4.6 0 0 1 1.2-.7Z"/></svg>"#;

pub const SLIDERS: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="2.2" y1="4.2" x2="4.1" y2="4.2"/><circle cx="5.5" cy="4.2" r="1.4"/><line x1="6.9" y1="4.2" x2="13.8" y2="4.2"/><line x1="2.2" y1="8" x2="9.1" y2="8"/><circle cx="10.5" cy="8" r="1.4"/><line x1="11.9" y1="8" x2="13.8" y2="8"/><line x1="2.2" y1="11.8" x2="5.1" y2="11.8"/><circle cx="6.5" cy="11.8" r="1.4"/><line x1="7.9" y1="11.8" x2="13.8" y2="11.8"/></svg>"#;

pub const LOCK: &str = r#"<svg class="eps-ico eps-ico-xs" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.2" y="7.2" width="9.6" height="6.6" rx="1.6"/><path d="M5.4 7.2V5.3a2.6 2.6 0 0 1 5.2 0v1.9"/></svg>"#;

pub const LAYERS: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="8 2.4 13.6 5.4 8 8.4 2.4 5.4 8 2.4"/><polyline points="2.4 8.2 8 11.2 13.6 8.2"/><polyline points="2.4 11 8 14 13.6 11"/></svg>"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_icons_are_offline_csp_safe_inline_svgs() {
        let icons = [
            ("SIDEBAR", SIDEBAR),
            ("INSPECTOR", INSPECTOR),
            ("SUN", SUN),
            ("MOON", MOON),
            ("SEARCH", SEARCH),
            ("PLUS", PLUS),
            ("CHEVRON_DOWN", CHEVRON_DOWN),
            ("CHEVRON_RIGHT", CHEVRON_RIGHT),
            ("CHEVRON_LEFT", CHEVRON_LEFT),
            ("TERMINAL", TERMINAL),
            ("SPARKLE", SPARKLE),
            ("BRANCH", BRANCH),
            ("FOLDER", FOLDER),
            ("SWARM", SWARM),
            ("CHAT", CHAT),
            ("STOP", STOP),
            ("SEND", SEND),
            ("COMPACT", COMPACT),
            ("REFRESH", REFRESH),
            ("CLOSE", CLOSE),
            ("ARROW_DOWN", ARROW_DOWN),
            ("IMAGE", IMAGE),
            ("INBOX", INBOX),
            ("NODE", NODE),
            ("PROMOTE", PROMOTE),
            ("BRAND_MARK", BRAND_MARK),
            ("COPY", COPY),
            ("DIAGNOSTICS", DIAGNOSTICS),
            ("CHECK", CHECK),
            ("SHIELD", SHIELD),
            ("SETTINGS", SETTINGS),
            ("SLIDERS", SLIDERS),
            ("LOCK", LOCK),
            ("LAYERS", LAYERS),
        ];

        for (name, svg) in icons {
            assert!(
                svg.starts_with("<svg ") && svg.ends_with("</svg>"),
                "{name} must be a single inline <svg> element"
            );
            assert!(
                svg.contains(r#"aria-hidden="true""#),
                "{name} must mark decorative icon aria-hidden"
            );
            assert!(
                !svg.contains("style=")
                    && !svg.contains("http://")
                    && !svg.contains("https://")
                    && !svg.contains("<script")
                    && !svg.contains("onclick"),
                "{name} must stay CSP-safe and 100% offline"
            );
        }
    }
}
