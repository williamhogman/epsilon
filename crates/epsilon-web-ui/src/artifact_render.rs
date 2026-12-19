//! Pure-Rust deterministic preview renderers for File & Artifact Presentation
//! (Markdown, Org-mode, syntax-highlighted Code with `#L..` highlight, Unified Diff,
//! CSV/Table with CWE-1236 formula flagging, and safe raster Images; ADR 0011).

use std::fmt::Write as _;

use crate::csv::render_csv_html;
use crate::markdown::{
    allowlisted_raster_mime, build_safe_image_data_uri, highlight_code, push_escaped,
    push_escaped_attr, render_markdown, strip_ansi,
};
use crate::org::render_org;

/// Maximum number of lines rendered in Code / PlainText / Diff previews before truncating.
const MAX_PREVIEW_LINES: usize = 4096;

/// Classified preview format driving the viewer toolbar and renderer dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactFormatKind {
    Markdown,
    Org,
    Diff,
    Csv,
    Image,
    Html,
    Code,
    PlainText,
    Binary,
}

/// Classify a file into an [`ArtifactFormatKind`] from its MIME type and filename.
pub fn detect_preview_kind(media_type: &str, filename: &str) -> ArtifactFormatKind {
    let mime = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    if mime == "text/html"
        || mime == "application/xhtml+xml"
        || matches!(ext.as_str(), "html" | "htm")
    {
        return ArtifactFormatKind::Html;
    }
    if matches!(
        mime.as_str(),
        "image/png" | "image/jpeg" | "image/jpg" | "image/webp" | "image/gif"
    ) || matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif")
    {
        return ArtifactFormatKind::Image;
    }
    if mime == "text/markdown"
        || mime == "text/x-markdown"
        || matches!(ext.as_str(), "md" | "markdown")
    {
        return ArtifactFormatKind::Markdown;
    }
    if mime == "text/org" || mime == "text/x-org" || ext == "org" {
        return ArtifactFormatKind::Org;
    }
    if mime == "text/x-diff" || mime == "text/x-patch" || matches!(ext.as_str(), "diff" | "patch") {
        return ArtifactFormatKind::Diff;
    }
    if mime == "text/csv"
        || mime == "text/tab-separated-values"
        || matches!(ext.as_str(), "csv" | "tsv")
    {
        return ArtifactFormatKind::Csv;
    }
    if matches!(
        ext.as_str(),
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "py"
            | "go"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "java"
            | "swift"
            | "kt"
            | "rb"
            | "sh"
            | "bash"
            | "zsh"
            | "nix"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "sql"
            | "css"
            | "xml"
            | "dockerfile"
            | "makefile"
    ) || mime == "application/json"
        || mime == "application/toml"
        || mime == "application/xml"
    {
        return ArtifactFormatKind::Code;
    }
    if mime.starts_with("text/") || ext == "txt" || ext == "log" {
        return ArtifactFormatKind::PlainText;
    }
    ArtifactFormatKind::Binary
}

/// Pure-Rust zero-XSS artifact preview renderer dispatching across Markdown, Org-mode,
/// CSV/TSV (with CWE-1236 warnings), Unified Diff, syntax-highlighted line-numbered
/// Code/PlainText/HTML-source (with `#L<start>-L<end>` highlighting), magic-byte-verified
/// Raster Images, and Binary fallbacks.
pub fn render_artifact_preview_html(
    media_type: &str,
    filename: &str,
    content: &str,
    highlight_lines: Option<(u32, u32)>,
) -> String {
    match detect_preview_kind(media_type, filename) {
        ArtifactFormatKind::Markdown => {
            let clean = strip_ansi(content);
            format!(
                r#"<div class="eps-artifact-md">{}</div>"#,
                render_markdown(&clean)
            )
        }
        ArtifactFormatKind::Org => {
            let clean = strip_ansi(content);
            format!(
                r#"<div class="eps-artifact-org">{}</div>"#,
                render_org(&clean)
            )
        }
        ArtifactFormatKind::Csv => {
            let clean = strip_ansi(content);
            let mime = media_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let ext = filename
                .rsplit_once('.')
                .map_or("", |(_, e)| e)
                .to_ascii_lowercase();
            let is_tsv = mime == "text/tab-separated-values" || ext == "tsv";
            render_csv_html(&clean, is_tsv)
        }
        ArtifactFormatKind::Diff => render_diff_preview(&strip_ansi(content), highlight_lines),
        ArtifactFormatKind::Code | ArtifactFormatKind::PlainText | ArtifactFormatKind::Html => {
            let clean = strip_ansi(content);
            let lang = infer_code_lang(media_type, filename);
            render_code_lines_preview(&clean, lang, highlight_lines)
        }
        ArtifactFormatKind::Image => render_image_preview(media_type, filename, content),
        ArtifactFormatKind::Binary => render_binary_fallback(filename),
    }
}

fn infer_code_lang<'a>(media_type: &str, filename: &'a str) -> &'a str {
    if let Some((_, ext)) = filename.rsplit_once('.')
        && !ext.is_empty()
    {
        return ext;
    }
    let mime = media_type.split(';').next().unwrap_or("").trim();
    if mime.eq_ignore_ascii_case("application/json") {
        return "json";
    }
    ""
}

fn is_line_highlighted(line_no: u32, highlight_lines: Option<(u32, u32)>) -> bool {
    highlight_lines.is_some_and(|(start, end)| start <= end && line_no >= start && line_no <= end)
}

fn render_code_lines_preview(
    content: &str,
    lang: &str,
    highlight_lines: Option<(u32, u32)>,
) -> String {
    let mut out = String::with_capacity(content.len().min(65_536) + 256);
    out.push_str(r#"<div class="eps-code-lines">"#);

    let mut total_seen = 0usize;
    let mut truncated = false;
    for line in content.lines() {
        if total_seen >= MAX_PREVIEW_LINES {
            truncated = true;
            break;
        }
        total_seen += 1;
        let line_no = total_seen as u32;
        let hl = if is_line_highlighted(line_no, highlight_lines) {
            " eps-code-line-highlight"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<div class="eps-code-line{hl}" data-line="{line_no}"><span class="eps-line-no">{line_no}</span><span class="eps-code-text">"#
        );
        out.push_str(&highlight_code(line, lang));
        out.push_str("</span></div>");
    }

    if truncated {
        let _ = write!(
            out,
            r#"<div class="eps-preview-truncated">Preview truncated at {MAX_PREVIEW_LINES} lines.</div>"#
        );
    }
    out.push_str("</div>");
    out
}

fn render_diff_preview(content: &str, highlight_lines: Option<(u32, u32)>) -> String {
    let mut out = String::with_capacity(content.len().min(65_536) + 256);
    out.push_str(r#"<div class="eps-diff-view">"#);

    let mut total_seen = 0usize;
    let mut truncated = false;
    for line in content.lines() {
        if total_seen >= MAX_PREVIEW_LINES {
            truncated = true;
            break;
        }
        total_seen += 1;
        let line_no = total_seen as u32;
        let diff_cls = if line.starts_with("diff --git")
            || line.starts_with("diff ")
            || line.starts_with("index ")
            || line.starts_with("---")
            || line.starts_with("+++")
        {
            "eps-diff-meta"
        } else if line.starts_with("@@") {
            "eps-diff-hunk"
        } else if line.starts_with('+') {
            "eps-diff-add"
        } else if line.starts_with('-') {
            "eps-diff-del"
        } else {
            "eps-diff-ctx"
        };
        let hl = if is_line_highlighted(line_no, highlight_lines) {
            " eps-code-line-highlight"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<div class="eps-diff-line {diff_cls}{hl}" data-line="{line_no}"><span class="eps-line-no">{line_no}</span><span class="eps-code-text">"#
        );
        push_escaped(&mut out, line);
        out.push_str("</span></div>");
    }

    if truncated {
        let _ = write!(
            out,
            r#"<div class="eps-preview-truncated">Diff preview truncated at {MAX_PREVIEW_LINES} lines.</div>"#
        );
    }
    out.push_str("</div>");
    out
}

fn infer_raster_mime_from_filename(filename: &str) -> Option<&'static str> {
    let ext = filename.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}

fn parse_and_verify_image_content(
    media_type: &str,
    filename: &str,
    content: &str,
) -> Option<String> {
    let trimmed = content.trim();
    if trimmed
        .as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"data:"))
    {
        let rest = &trimmed[5..];
        let (declared_mime, b64) = rest.split_once(";base64,").or_else(|| {
            let lower = rest.to_ascii_lowercase();
            let pos = lower.find(";base64,")?;
            Some((&rest[..pos], &rest[pos + 8..]))
        })?;
        return build_safe_image_data_uri(declared_mime, b64);
    }

    let effective_mime = allowlisted_raster_mime(media_type)
        .or_else(|| infer_raster_mime_from_filename(filename))?;
    build_safe_image_data_uri(effective_mime, trimmed)
}

fn render_image_preview(media_type: &str, filename: &str, content: &str) -> String {
    if let Some(safe_uri) = parse_and_verify_image_content(media_type, filename, content) {
        let mut out = String::with_capacity(safe_uri.len() + filename.len() + 96);
        out.push_str(r#"<div class="eps-artifact-image"><img class="eps-artifact-img" src=""#);
        push_escaped_attr(&mut out, &safe_uri);
        out.push_str(r#"" alt=""#);
        push_escaped_attr(&mut out, filename);
        out.push_str(r#"" /></div>"#);
        return out;
    }

    let mut out = String::with_capacity(filename.len() + 128);
    out.push_str(
        r#"<div class="eps-artifact-binary">Image preview unavailable: invalid or unverified raster payload ("#,
    );
    push_escaped(&mut out, filename);
    out.push_str(").</div>");
    out
}

fn render_binary_fallback(filename: &str) -> String {
    let mut out = String::with_capacity(filename.len() + 96);
    out.push_str(r#"<div class="eps-artifact-binary">Binary artifact preview unavailable ("#);
    push_escaped(&mut out, filename);
    out.push_str(").</div>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_markdown_and_org_with_ansi_stripping() {
        let md_html = render_artifact_preview_html(
            "text/markdown",
            "README.md",
            "\x1b[32m# Hello\x1b[0m\n\nSee [cfg](epsilon://ws/src/main.rs#L10).",
            None,
        );
        assert!(md_html.contains(r#"<div class="eps-artifact-md">"#));
        assert!(md_html.contains(r#"<h1 class="eps-md-h eps-md-h1">Hello</h1>"#));
        assert!(!md_html.contains('\x1b'));
        assert!(md_html.contains(r#"class="eps-file-chip""#));

        let org_html = render_artifact_preview_html(
            "text/org",
            "notes.org",
            "* TODO \x1b[1mReview\x1b[0m\n#+HTML: <script>alert(1)</script>",
            None,
        );
        assert!(org_html.contains(r#"<div class="eps-artifact-org">"#));
        assert!(org_html.contains(r#"<span class="eps-org-todo">TODO</span>"#));
        assert!(!org_html.contains("<script>"));
        assert!(!org_html.contains('\x1b'));
    }

    #[test]
    fn dispatches_code_with_line_numbers_syntax_highlight_and_line_range() {
        let src = "fn alpha() {}\npub fn beta() -> usize {\n    42\n}\n";
        let html = render_artifact_preview_html("text/plain", "lib.rs", src, Some((2, 3)));
        assert!(html.contains(r#"<div class="eps-code-lines">"#));
        assert!(html.contains(
            r#"<div class="eps-code-line" data-line="1"><span class="eps-line-no">1</span>"#
        ));
        assert!(html.contains(r#"<div class="eps-code-line eps-code-line-highlight" data-line="2"><span class="eps-line-no">2</span>"#));
        assert!(html.contains(r#"<div class="eps-code-line eps-code-line-highlight" data-line="3"><span class="eps-line-no">3</span>"#));
        assert!(html.contains(
            r#"<div class="eps-code-line" data-line="4"><span class="eps-line-no">4</span>"#
        ));
        assert!(html.contains(r#"<span class="tok-kw">pub</span>"#));
        assert!(html.contains(r#"<span class="tok-num">42</span>"#));

        // HTML files render strictly as escaped source fallback in Tier A
        let html_src = render_artifact_preview_html(
            "text/html",
            "report.html",
            "<script>alert(1)</script>",
            None,
        );
        assert!(html_src.contains(r#"<div class="eps-code-lines">"#));
        assert!(!html_src.contains("<script>"));
        assert!(html_src.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn dispatches_unified_diff_with_classes_line_highlight_and_bidi_neutralization() {
        let diff = concat!(
            "diff --git a/a.rs b/a.rs\n",
            "--- a/a.rs\n",
            "+++ b/a.rs\n",
            "@@ -1,2 +1,2 @@\n",
            "-let old = \"<script>\";\n",
            "+let new = \"ok\u{202E}\";\n"
        );
        let html = render_artifact_preview_html("text/x-diff", "fix.diff", diff, Some((5, 6)));
        assert!(html.contains(r#"<div class="eps-diff-view">"#));
        assert!(html.contains(r#"class="eps-diff-line eps-diff-meta" data-line="1""#));
        assert!(html.contains(r#"class="eps-diff-line eps-diff-hunk" data-line="4""#));
        assert!(html.contains(
            r#"class="eps-diff-line eps-diff-del eps-code-line-highlight" data-line="5""#
        ));
        assert!(html.contains(
            r#"class="eps-diff-line eps-diff-add eps-code-line-highlight" data-line="6""#
        ));
        assert!(!html.contains("<script>"));
        assert!(!html.contains('\u{202E}'));
        assert!(html.contains("[U+202E]"));
    }

    #[test]
    fn dispatches_csv_and_tsv_tables() {
        let csv_html = render_artifact_preview_html("text/csv", "data.csv", "a,b\n1,=2+2\n", None);
        assert!(csv_html.contains(r#"<div class="eps-csv-wrap">"#));
        assert!(csv_html.contains(r#"<div class="eps-csv-formula-banner">"#));

        let tsv_html = render_artifact_preview_html(
            "text/tab-separated-values",
            "data.tsv",
            "col1\tcol2\nv1\tv2\n",
            None,
        );
        assert!(tsv_html.contains(r#"<table class="eps-csv-table">"#));
        assert!(tsv_html.contains("col1"));
        assert!(tsv_html.contains("v2"));
    }

    #[test]
    fn dispatches_images_valid_and_rejects_spoofed_or_svg_fail_closed() {
        // Valid raw PNG base64
        let valid_raw =
            render_artifact_preview_html("image/png", "chart.png", "iVBORw0KGgo=", None);
        assert!(valid_raw.contains(
            r#"<div class="eps-artifact-image"><img class="eps-artifact-img" src="data:image/png;base64,iVBORw0KGgo=" alt="chart.png" /></div>"#
        ));

        // Valid data: URI PNG
        let valid_uri = render_artifact_preview_html(
            "image/png",
            "shot\"x.png",
            "data:image/png;base64,iVBORw0KGgo=",
            None,
        );
        assert!(valid_uri.contains(r#"alt="shot&quot;x.png""#));
        assert!(valid_uri.contains(r#"src="data:image/png;base64,iVBORw0KGgo=""#));

        // Spoofed SVG disguised as PNG rejected fail-closed
        let spoofed = render_artifact_preview_html(
            "image/png",
            "evil.png",
            "data:image/png;base64,PHN2Zz48L3N2Zz4=",
            None,
        );
        assert!(!spoofed.contains("<img"));
        assert!(!spoofed.contains("<svg"));
        assert!(spoofed.contains(r#"<div class="eps-artifact-binary">"#));

        // SVG data URI rejected fail-closed
        let svg_uri = render_artifact_preview_html(
            "image/png",
            "evil.png",
            "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
            None,
        );
        assert!(!svg_uri.contains("<img"));
        assert!(!svg_uri.contains("data:image/svg+xml"));

        // Binary fallback
        let bin = render_artifact_preview_html(
            "application/octet-stream",
            "archive<1>.tar.gz",
            "\x00\x01\x02",
            None,
        );
        assert!(bin.contains(r#"<div class="eps-artifact-binary">"#));
        assert!(bin.contains("archive&lt;1&gt;.tar.gz"));
    }
}
