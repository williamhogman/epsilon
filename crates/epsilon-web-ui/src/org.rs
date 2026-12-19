//! Pure-Rust deterministic bounded Org-mode renderer (`ADR 0011`, Spec Section 7.1–7.2).
//!
//! Security invariants:
//! - ZERO raw HTML passthrough: `#+HTML:` directives and `#+BEGIN_EXPORT ...` blocks
//!   are always rendered strictly escaped inside `<pre class="eps-org-raw-export">`.
//! - Org links `[[target][label]]` / `[[target]]` scrub `elisp:`, `shell:`,
//!   `javascript:`, `data:`, `file:`, `vbscript:`, and all non-allowlisted or
//!   loopback/private targets strictly fail-closed to escaped plain text (ZERO `<a>`).
//! - Validated `epsilon://` links render strictly via [`markdown::render_epsilon_chip`]
//!   as inert non-fetching `<button>` chips with anti-spoofing canonical path display.
//! - Unicode BiDi control characters are neutralized everywhere (Trojan Source CVE-2021-42574).
//! - Bounded linear-time scanning (`MAX_ORG_LINES = 4096`) prevents DoS.

use std::fmt::Write as _;

use crate::markdown::{
    highlight_code, is_safe_href, push_escaped, push_escaped_attr, render_epsilon_chip,
};

/// Maximum number of Org-mode lines parsed into rich blocks; any trailing tail is
/// rendered strictly escaped inside `<pre class="eps-org-overflow">`.
pub const MAX_ORG_LINES: usize = 4096;

/// Maximum nesting depth for recursive Org blocks/inline spans.
const MAX_ORG_NESTING: usize = 4;

/// Maximum byte window scanned when looking for closing inline delimiters or links.
const MAX_INLINE_SCAN_BYTES: usize = 2048;

/// Render untrusted Org-mode text into strictly XSS-safe, BiDi-neutralized HTML.
pub fn render_org(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let lines: Vec<&str> = input.lines().collect();
    let mut out = String::with_capacity(input.len() + 128);
    if lines.len() <= MAX_ORG_LINES {
        render_org_blocks(&lines, 0, &mut out);
    } else {
        render_org_blocks(&lines[..MAX_ORG_LINES], 0, &mut out);
        out.push_str(r#"<pre class="eps-org-overflow">"#);
        for (idx, line) in lines[MAX_ORG_LINES..].iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            push_escaped(&mut out, line);
        }
        out.push_str("</pre>");
    }
    out
}

fn render_org_blocks(lines: &[&str], depth: usize, out: &mut String) {
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // 1. Org comment line (`#` or `# ...`, NOT `#+...`)
        if trimmed == "#" || trimmed.starts_with("# ") {
            i += 1;
            continue;
        }

        // 2. #+BEGIN_SRC [lang] .. #+END_SRC (case-insensitive)
        if let Some(lang) = parse_begin_src(trimmed) {
            i += 1;
            let start = i;
            while i < lines.len() && !is_end_directive(lines[i], "#+end_src") {
                i += 1;
            }
            let code = lines[start..i].join("\n");
            if i < lines.len() {
                i += 1; // consume #+END_SRC
            }
            out.push_str(r#"<pre class="eps-code-block"><code class="eps-code""#);
            if !lang.is_empty() {
                out.push_str(r#" data-lang=""#);
                push_escaped_attr(out, lang);
                out.push('"');
            }
            out.push('>');
            out.push_str(&highlight_code(&code, lang));
            out.push_str("</code></pre>");
            continue;
        }

        // 3. #+BEGIN_EXPORT ... .. #+END_EXPORT (FAIL-CLOSED: NEVER emit raw HTML!)
        if is_begin_export(trimmed) {
            let header_line = line;
            i += 1;
            let start = i;
            while i < lines.len() && !is_end_directive(lines[i], "#+end_export") {
                i += 1;
            }
            let body_end = i;
            if i < lines.len() {
                i += 1; // consume #+END_EXPORT
            }
            out.push_str(r#"<pre class="eps-org-raw-export">"#);
            push_escaped(out, header_line.trim());
            for raw_line in &lines[start..body_end] {
                out.push('\n');
                push_escaped(out, raw_line);
            }
            out.push_str("</pre>");
            continue;
        }

        // 4. #+BEGIN_QUOTE .. #+END_QUOTE
        if is_begin_directive(trimmed, "#+begin_quote") && depth < MAX_ORG_NESTING {
            i += 1;
            let start = i;
            while i < lines.len() && !is_end_directive(lines[i], "#+end_quote") {
                i += 1;
            }
            let inner = &lines[start..i];
            if i < lines.len() {
                i += 1; // consume #+END_QUOTE
            }
            out.push_str(r#"<blockquote class="eps-org-quote">"#);
            render_org_blocks(inner, depth + 1, out);
            out.push_str("</blockquote>");
            continue;
        }

        // 5. #+HTML: / #+ATTR_HTML: / #+EXPORT_HTML: directives (FAIL-CLOSED!)
        if is_raw_html_directive(trimmed) {
            out.push_str(r#"<pre class="eps-org-raw-export">"#);
            push_escaped(out, trimmed);
            out.push_str("</pre>");
            i += 1;
            continue;
        }

        // 6. Other #+KEY: metadata directives (e.g. #+TITLE:)
        if let Some((key, val)) = parse_org_keyword(trimmed) {
            if key.eq_ignore_ascii_case("title") {
                out.push_str(r#"<div class="eps-org-title">"#);
                render_org_inline(val, 0, out);
                out.push_str("</div>");
            } else {
                out.push_str(r#"<div class="eps-org-meta">"#);
                push_escaped(out, trimmed);
                out.push_str("</div>");
            }
            i += 1;
            continue;
        }

        // 7. Horizontal rule (5+ hyphens)
        if trimmed.len() >= 5 && trimmed.bytes().all(|b| b == b'-') {
            out.push_str(r#"<hr class="eps-org-hr" />"#);
            i += 1;
            continue;
        }

        // 8. Headings (* .. ******)
        if let Some((level, rest)) = parse_org_heading(line) {
            render_org_heading(level, rest, out);
            i += 1;
            continue;
        }

        // 9. Org Table (lines starting with `|`)
        if trimmed.starts_with('|') {
            let start = i;
            while i < lines.len() && lines[i].trim().starts_with('|') {
                i += 1;
            }
            render_org_table(&lines[start..i], out);
            continue;
        }

        // 10. Unordered list (- / +)
        if parse_org_ul_item(line).is_some() {
            out.push_str(r#"<ul class="eps-org-ul">"#);
            while i < lines.len() {
                if let Some(item_text) = parse_org_ul_item(lines[i]) {
                    out.push_str("<li>");
                    render_org_list_item(item_text, out);
                    out.push_str("</li>");
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ul>");
            continue;
        }

        // 11. Ordered list (1. / 1) )
        if parse_org_ol_item(line).is_some() {
            out.push_str(r#"<ol class="eps-org-ol">"#);
            while i < lines.len() {
                if let Some(item_text) = parse_org_ol_item(lines[i]) {
                    out.push_str("<li>");
                    render_org_list_item(item_text, out);
                    out.push_str("</li>");
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ol>");
            continue;
        }

        // 12. Paragraph: collect until blank line or next block opener
        let start = i;
        i += 1;
        while i < lines.len() {
            let next = lines[i];
            let nt = next.trim();
            if nt.is_empty()
                || nt == "#"
                || nt.starts_with("# ")
                || nt.starts_with("#+")
                || parse_org_heading(next).is_some()
                || nt.starts_with('|')
                || parse_org_ul_item(next).is_some()
                || parse_org_ol_item(next).is_some()
                || (nt.len() >= 5 && nt.bytes().all(|b| b == b'-'))
            {
                break;
            }
            i += 1;
        }
        out.push_str(r#"<p class="eps-org-p">"#);
        for (idx, para_line) in lines[start..i].iter().enumerate() {
            if idx > 0 {
                out.push_str("<br />");
            }
            render_org_inline(para_line, 0, out);
        }
        out.push_str("</p>");
    }
}

fn parse_begin_src(trimmed: &str) -> Option<&str> {
    let prefix = "#+begin_src";
    if trimmed.len() < prefix.len() {
        return None;
    }
    let head = trimmed.as_bytes().get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return None;
    }
    let rest = &trimmed[prefix.len()..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let lang = rest.split_whitespace().next().unwrap_or("");
    Some(lang)
}

fn is_begin_export(trimmed: &str) -> bool {
    let prefix = "#+begin_export";
    let Some(head) = trimmed.as_bytes().get(..prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return false;
    }
    let rest = &trimmed[prefix.len()..];
    rest.is_empty() || rest.starts_with([' ', '\t'])
}

fn is_begin_directive(trimmed: &str, expected_lower: &str) -> bool {
    let Some(head) = trimmed.as_bytes().get(..expected_lower.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(expected_lower.as_bytes()) {
        return false;
    }
    let rest = &trimmed[expected_lower.len()..];
    rest.is_empty() || rest.starts_with([' ', '\t'])
}

fn is_end_directive(line: &str, expected_lower: &str) -> bool {
    let trimmed = line.trim();
    trimmed.len() == expected_lower.len() && trimmed.eq_ignore_ascii_case(expected_lower)
}

fn is_raw_html_directive(trimmed: &str) -> bool {
    for prefix in ["#+html:", "#+attr_html:", "#+export_html:"] {
        if trimmed
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
        {
            return true;
        }
    }
    false
}

fn parse_org_keyword(trimmed: &str) -> Option<(&str, &str)> {
    let rest = trimmed.strip_prefix("#+")?;
    let (key, val) = rest.split_once(':')?;
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some((key, val.trim()))
}

fn parse_org_heading(line: &str) -> Option<(usize, &str)> {
    let stars = line.bytes().take_while(|&b| b == b'*').count();
    if stars == 0 || stars > 6 {
        return None;
    }
    let rest = &line[stars..];
    let content = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('\t'))?;
    Some((stars, content.trim()))
}

fn split_trailing_org_tags(text: &str) -> (&str, Vec<&str>) {
    let trimmed = text.trim_end();
    if !trimmed.ends_with(':') {
        return (trimmed, Vec::new());
    }
    let Some(ws_pos) = trimmed.rfind(|c: char| c.is_ascii_whitespace()) else {
        return (trimmed, Vec::new());
    };
    let candidate = &trimmed[ws_pos + 1..];
    if candidate.len() < 3 || !candidate.starts_with(':') || !candidate.ends_with(':') {
        return (trimmed, Vec::new());
    }
    let inner = &candidate[1..candidate.len() - 1];
    let tags: Vec<&str> = inner.split(':').collect();
    if tags.is_empty()
        || tags.iter().any(|t| {
            t.is_empty()
                || !t
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '@' | '#' | '%'))
        })
    {
        return (trimmed, Vec::new());
    }
    (trimmed[..ws_pos].trim_end(), tags)
}

fn render_org_heading(level: usize, raw_content: &str, out: &mut String) {
    let _ = write!(out, r#"<h{level} class="eps-org-h{level}">"#);

    let (mut rest, tags) = split_trailing_org_tags(raw_content);

    // Optional leading TODO keyword
    if let Some((kw, after_kw)) = take_leading_word(rest) {
        if matches!(kw, "TODO" | "NEXT" | "WAITING") {
            out.push_str(r#"<span class="eps-org-todo">"#);
            push_escaped(out, kw);
            out.push_str("</span> ");
            rest = after_kw;
        } else if matches!(kw, "DONE" | "CANCELLED") {
            out.push_str(r#"<span class="eps-org-done">"#);
            push_escaped(out, kw);
            out.push_str("</span> ");
            rest = after_kw;
        }
    }

    // Optional priority cookie [#A], [#B], [#C]
    if let Some((cookie, after_cookie)) = take_priority_cookie(rest) {
        out.push_str(r#"<span class="eps-org-priority">"#);
        push_escaped(out, cookie);
        out.push_str("</span> ");
        rest = after_cookie;
    }

    render_org_inline(rest, 0, out);

    if !tags.is_empty() {
        out.push_str(r#" <span class="eps-org-tags">"#);
        for tag in tags {
            out.push_str(r#"<span class="eps-org-tag">"#);
            push_escaped(out, tag);
            out.push_str("</span>");
        }
        out.push_str("</span>");
    }

    let _ = write!(out, "</h{level}>");
}

fn take_leading_word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => Some((&s[..idx], s[idx..].trim_start())),
        None => Some((s, "")),
    }
}

fn take_priority_cookie(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    for cookie in ["[#A]", "[#B]", "[#C]"] {
        if let Some(after) = s.strip_prefix(cookie)
            && (after.is_empty() || after.starts_with([' ', '\t']))
        {
            return Some((cookie, after.trim_start()));
        }
    }
    None
}

fn parse_org_ul_item(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(' ');
    for prefix in ["- ", "+ "] {
        if let Some(item) = rest.strip_prefix(prefix) {
            return Some(item);
        }
    }
    None
}

fn parse_org_ol_item(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(' ');
    let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits > 9 {
        return None;
    }
    let after = &rest[digits..];
    after
        .strip_prefix(". ")
        .or_else(|| after.strip_prefix(") "))
}

fn render_org_list_item(item_text: &str, out: &mut String) {
    if let Some(rest) = item_text.strip_prefix("[ ] ") {
        out.push_str(r#"<span class="eps-org-cb eps-org-cb-unchecked">[ ]</span> "#);
        render_org_inline(rest, 0, out);
    } else if let Some(rest) = item_text
        .strip_prefix("[X] ")
        .or_else(|| item_text.strip_prefix("[x] "))
    {
        out.push_str(r#"<span class="eps-org-cb eps-org-cb-checked">[X]</span> "#);
        render_org_inline(rest, 0, out);
    } else if let Some(rest) = item_text.strip_prefix("[-] ") {
        out.push_str(r#"<span class="eps-org-cb eps-org-cb-partial">[-]</span> "#);
        render_org_inline(rest, 0, out);
    } else {
        render_org_inline(item_text, 0, out);
    }
}

fn is_org_table_separator(line: &str) -> bool {
    let trimmed = line.trim();
    let Some(inner) = trimmed.strip_prefix('|') else {
        return false;
    };
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.contains('-')
        && inner
            .bytes()
            .all(|b| matches!(b, b'-' | b'+' | b'|' | b' ' | b'\t'))
}

fn split_org_table_row(line: &str) -> Vec<&str> {
    let trimmed = line.trim();
    let inner = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.split('|').map(str::trim).collect()
}

fn render_org_table(table_lines: &[&str], out: &mut String) {
    let has_header = table_lines.len() >= 2
        && !is_org_table_separator(table_lines[0])
        && is_org_table_separator(table_lines[1]);

    let mut data_rows: Vec<Vec<&str>> = Vec::new();
    let mut header_row: Option<Vec<&str>> = None;

    for (idx, line) in table_lines.iter().enumerate() {
        if is_org_table_separator(line) {
            continue;
        }
        let cells = split_org_table_row(line);
        if has_header && idx == 0 {
            header_row = Some(cells);
        } else {
            data_rows.push(cells);
        }
    }

    let col_count = header_row
        .as_ref()
        .map_or(0, Vec::len)
        .max(data_rows.iter().map(Vec::len).max().unwrap_or(0));
    if col_count == 0 {
        return;
    }

    out.push_str(r#"<div class="eps-org-table-wrap"><table class="eps-org-table">"#);
    if let Some(headers) = header_row {
        out.push_str("<thead><tr>");
        for idx in 0..col_count {
            let cell = headers.get(idx).copied().unwrap_or("");
            out.push_str("<th>");
            render_org_inline(cell, 0, out);
            out.push_str("</th>");
        }
        out.push_str("</tr></thead>");
    }
    if !data_rows.is_empty() {
        out.push_str("<tbody>");
        for row in data_rows {
            out.push_str("<tr>");
            for idx in 0..col_count {
                let cell = row.get(idx).copied().unwrap_or("");
                out.push_str("<td>");
                render_org_inline(cell, 0, out);
                out.push_str("</td>");
            }
            out.push_str("</tr>");
        }
        out.push_str("</tbody>");
    }
    out.push_str("</table></div>");
}

fn render_org_inline(input: &str, depth: usize, out: &mut String) {
    if depth >= MAX_ORG_NESTING {
        push_escaped(out, input);
        return;
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut plain_start = 0;

    while i < len {
        match bytes[i] {
            // Org link: [[target][label]] or [[target]]
            b'[' if i + 1 < len && bytes[i + 1] == b'[' => {
                if let Some((target, label, next_idx)) = parse_org_link(input, i) {
                    push_escaped(out, &input[plain_start..i]);
                    render_org_link(target, label, depth, out);
                    i = next_idx;
                    plain_start = i;
                    continue;
                }
                i += 2;
            }
            // Inline code ~code~ or verbatim =verbatim=
            b'~' | b'=' if is_org_boundary_before(bytes, i) => {
                let delim = bytes[i];
                if let Some(close_idx) = find_org_delim(input, i + 1, delim)
                    && is_org_boundary_after(bytes, close_idx + 1)
                {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str(r#"<code class="eps-inline-code">"#);
                    push_escaped(out, &input[i + 1..close_idx]);
                    out.push_str("</code>");
                    i = close_idx + 1;
                    plain_start = i;
                    continue;
                }
                i += 1;
            }
            // *bold*
            b'*' if is_org_boundary_before(bytes, i) => {
                if let Some(close_idx) = find_org_delim(input, i + 1, b'*')
                    && is_org_boundary_after(bytes, close_idx + 1)
                {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<strong>");
                    render_org_inline(&input[i + 1..close_idx], depth + 1, out);
                    out.push_str("</strong>");
                    i = close_idx + 1;
                    plain_start = i;
                    continue;
                }
                i += 1;
            }
            // /italic/
            b'/' if is_org_boundary_before(bytes, i) => {
                if let Some(close_idx) = find_org_delim(input, i + 1, b'/')
                    && is_org_boundary_after(bytes, close_idx + 1)
                {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<em>");
                    render_org_inline(&input[i + 1..close_idx], depth + 1, out);
                    out.push_str("</em>");
                    i = close_idx + 1;
                    plain_start = i;
                    continue;
                }
                i += 1;
            }
            // +strike+
            b'+' if is_org_boundary_before(bytes, i) => {
                if let Some(close_idx) = find_org_delim(input, i + 1, b'+')
                    && is_org_boundary_after(bytes, close_idx + 1)
                {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<del>");
                    render_org_inline(&input[i + 1..close_idx], depth + 1, out);
                    out.push_str("</del>");
                    i = close_idx + 1;
                    plain_start = i;
                    continue;
                }
                i += 1;
            }
            // _underline_
            b'_' if is_org_boundary_before(bytes, i) => {
                if let Some(close_idx) = find_org_delim(input, i + 1, b'_')
                    && is_org_boundary_after(bytes, close_idx + 1)
                {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<u>");
                    render_org_inline(&input[i + 1..close_idx], depth + 1, out);
                    out.push_str("</u>");
                    i = close_idx + 1;
                    plain_start = i;
                    continue;
                }
                i += 1;
            }
            _ => {
                let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
        }
    }

    if plain_start < len {
        push_escaped(out, &input[plain_start..]);
    }
}

fn parse_org_link(input: &str, start: usize) -> Option<(&str, Option<&str>, usize)> {
    let bytes = input.as_bytes();
    if start + 4 > bytes.len() || bytes[start] != b'[' || bytes[start + 1] != b'[' {
        return None;
    }
    let limit = (start + 2 + MAX_INLINE_SCAN_BYTES).min(bytes.len());
    let mut j = start + 2;
    while j < limit {
        if bytes[j] == b'\n' {
            return None;
        }
        if bytes[j] == b']' {
            if j + 1 < bytes.len() && bytes[j + 1] == b']' {
                // [[target]]
                let target = &input[start + 2..j];
                if target.is_empty() {
                    return None;
                }
                return Some((target, None, j + 2));
            }
            if j + 1 < bytes.len() && bytes[j + 1] == b'[' {
                // [[target][label]]
                let target = &input[start + 2..j];
                if target.is_empty() {
                    return None;
                }
                let label_start = j + 2;
                let label_limit = (label_start + MAX_INLINE_SCAN_BYTES).min(bytes.len());
                let mut k = label_start;
                while k + 1 < label_limit {
                    if bytes[k] == b'\n' {
                        return None;
                    }
                    if bytes[k] == b']' && bytes[k + 1] == b']' {
                        let label = &input[label_start..k];
                        return Some((target, Some(label), k + 2));
                    }
                    k += 1;
                }
                return None;
            }
            return None;
        }
        j += 1;
    }
    None
}

fn render_org_link(target: &str, label: Option<&str>, depth: usize, out: &mut String) {
    let trimmed_target = target.trim();
    let is_epsilon_scheme = trimmed_target
        .as_bytes()
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"epsilon://"));

    if is_epsilon_scheme {
        if let Ok(parsed) = epsilon_proto::parse_epsilon_uri(trimmed_target) {
            render_epsilon_chip(label.unwrap_or(""), &parsed, out);
        } else {
            // Malformed epsilon:// degrades strictly fail-closed to plain escaped text.
            match label {
                Some(l) if !l.trim().is_empty() => push_escaped(out, l),
                _ => push_escaped(out, trimmed_target),
            }
        }
        return;
    }

    if is_safe_href(trimmed_target) {
        out.push_str(r#"<a class="eps-org-link" href=""#);
        push_escaped_attr(out, trimmed_target);
        out.push_str(r#"" target="_blank" rel="noopener noreferrer nofollow">"#);
        match label {
            Some(l) if !l.is_empty() => render_org_inline(l, depth + 1, out),
            _ => push_escaped(out, trimmed_target),
        }
        out.push_str("</a>");
        return;
    }

    // Fail-closed scrubbing for elisp:, shell:, javascript:, data:, file:, vbscript:,
    // loopback/private HTTP, and all other unknown/unsafe schemes: ZERO <a> tags.
    match label {
        Some(l) if !l.trim().is_empty() => push_escaped(out, l),
        _ => push_escaped(out, trimmed_target),
    }
}

fn is_org_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0
        || matches!(
            bytes[idx - 1],
            b' ' | b'\t' | b'\n' | b'(' | b'{' | b'[' | b'\'' | b'"' | b'-'
        )
}

fn is_org_boundary_after(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len()
        || matches!(
            bytes[idx],
            b' ' | b'\t'
                | b'\n'
                | b'.'
                | b','
                | b';'
                | b':'
                | b'!'
                | b'?'
                | b')'
                | b'}'
                | b']'
                | b'\''
                | b'"'
                | b'-'
        )
}

fn find_org_delim(input: &str, start: usize, delim: u8) -> Option<usize> {
    let bytes = input.as_bytes();
    if start >= bytes.len() || bytes[start].is_ascii_whitespace() || bytes[start] == delim {
        return None;
    }
    let limit = (start + MAX_INLINE_SCAN_BYTES).min(bytes.len());
    let mut i = start;
    while i < limit {
        if bytes[i] == b'\n' {
            return None;
        }
        if bytes[i] == delim {
            if i > start && !bytes[i - 1].is_ascii_whitespace() {
                return Some(i);
            }
            return None;
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn org_renders_headings_todos_priorities_tags_lists_tables_and_code() {
        let doc = concat!(
            "#+TITLE: Sprint Plan\n\n",
            "* TODO [#A] Ship parser :core:security:\n",
            "** DONE Verify invariants :qa:\n",
            "*** NEXT Write tests\n",
            "**** WAITING Review\n",
            "***** CANCELLED Old path\n\n",
            "- [X] Escape *bold* and ~code~\n",
            "- [ ] Pending item\n",
            "- [-] Partial item\n\n",
            "1. Step one\n",
            "2. Step two\n\n",
            "| Name | Status |\n",
            "|------+--------|\n",
            "| org  | ok     |\n\n",
            "#+BEGIN_SRC rust\n",
            "pub fn ok() -> bool { true }\n",
            "#+END_SRC\n\n",
            "#+BEGIN_QUOTE\n",
            "Deterministic rendering.\n",
            "#+END_QUOTE\n"
        );
        let html = render_org(doc);
        assert!(html.contains(r#"<div class="eps-org-title">Sprint Plan</div>"#));
        assert!(html.contains(r#"<h1 class="eps-org-h1"><span class="eps-org-todo">TODO</span> <span class="eps-org-priority">[#A]</span> Ship parser <span class="eps-org-tags"><span class="eps-org-tag">core</span><span class="eps-org-tag">security</span></span></h1>"#));
        assert!(html.contains(r#"<h2 class="eps-org-h2"><span class="eps-org-done">DONE</span> Verify invariants <span class="eps-org-tags"><span class="eps-org-tag">qa</span></span></h2>"#));
        assert!(html.contains(r#"<span class="eps-org-todo">NEXT</span>"#));
        assert!(html.contains(r#"<span class="eps-org-todo">WAITING</span>"#));
        assert!(html.contains(r#"<span class="eps-org-done">CANCELLED</span>"#));
        assert!(html.contains(r#"<span class="eps-org-cb eps-org-cb-checked">[X]</span>"#));
        assert!(html.contains(r#"<span class="eps-org-cb eps-org-cb-unchecked">[ ]</span>"#));
        assert!(html.contains(r#"<span class="eps-org-cb eps-org-cb-partial">[-]</span>"#));
        assert!(html.contains("<strong>bold</strong>"));
        assert!(html.contains(r#"<code class="eps-inline-code">code</code>"#));
        assert!(html.contains(r#"<ol class="eps-org-ol">"#));
        assert!(html.contains(r#"<table class="eps-org-table">"#));
        assert!(html.contains("<thead><tr><th>Name</th><th>Status</th></tr></thead>"));
        assert!(html.contains("<tbody><tr><td>org</td><td>ok</td></tr></tbody>"));
        assert!(
            html.contains(
                r#"<pre class="eps-code-block"><code class="eps-code" data-lang="rust">"#
            )
        );
        assert!(html.contains(r#"<span class="tok-kw">pub</span>"#));
        assert!(html.contains(r#"<blockquote class="eps-org-quote"><p class="eps-org-p">Deterministic rendering.</p></blockquote>"#));
    }

    #[test]
    fn org_escapes_raw_html_directives_and_export_blocks_fail_closed() {
        let evil = concat!(
            "#+HTML: <script>alert(1)</script>\n",
            "#+ATTR_HTML: :onload alert(2)\n",
            "#+BEGIN_EXPORT html\n",
            "<img src=x onerror=alert(3)><iframe src=\"javascript:alert(4)\"></iframe>\n",
            "#+END_EXPORT\n",
            "#+begin_export HTML\n",
            "<svg onload=alert(5)></svg>\n",
            "#+end_export\n"
        );
        let html = render_org(evil);
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img "));
        assert!(!html.contains("<iframe"));
        assert!(!html.contains("<svg "));
        assert!(html.contains(r#"<pre class="eps-org-raw-export">"#));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(3)&gt;"));
        assert!(html.contains("&lt;svg onload=alert(5)&gt;&lt;/svg&gt;"));
    }

    #[test]
    fn org_scrubs_unsafe_link_schemes_and_renders_epsilon_chips_and_safe_links() {
        let doc = concat!(
            "Safe: [[https://example.com/docs][Docs]] and [[mailto:dev@example.com][Mail]].\n",
            "Unsafe: [[elisp:(delete-file \"a\")][Run Elisp]] ",
            "[[shell:rm -rf /][Run Shell]] ",
            "[[javascript:alert(1)][JS]] ",
            "[[data:text/html,<script>1</script>][Data]] ",
            "[[file:///etc/passwd][File]] ",
            "[[vbscript:msgbox(1)][VB]] ",
            "[[http://127.0.0.1:8080/admin][Local]].\n",
            "Chip: [[epsilon://ws/secrets/config.yaml#L1-L5][README.md]] ",
            "and [[epsilon://artifact/art_deadbeef][Report]] ",
            "and bad [[epsilon://ws/../etc/passwd][Escape]].\n"
        );
        let html = render_org(doc);
        assert!(html.contains(
            r#"<a class="eps-org-link" href="https://example.com/docs" target="_blank" rel="noopener noreferrer nofollow">Docs</a>"#
        ));
        assert!(html.contains(
            r#"<a class="eps-org-link" href="mailto:dev@example.com" target="_blank" rel="noopener noreferrer nofollow">Mail</a>"#
        ));
        // Only the 2 safe links emit <a
        assert_eq!(html.matches("<a ").count(), 2);
        assert!(!html.contains("elisp:"));
        assert!(!html.contains("shell:"));
        assert!(!html.contains("javascript:"));
        assert!(!html.contains("file:///etc/passwd"));
        assert!(!html.contains("127.0.0.1"));
        assert!(html.contains("Run Elisp"));
        assert!(html.contains("Run Shell"));

        // Valid epsilon:// chips with anti-spoofing canonical path + badge
        assert!(html.contains(r#"class="eps-file-chip" data-action="open-file-ref" data-uri="epsilon://ws/secrets/config.yaml#L1-L5""#));
        assert!(html.contains(r#"<span class="eps-file-chip-label">README.md</span><span class="eps-file-chip-path">secrets/config.yaml:1-5</span><span class="eps-file-chip-badge">[live]</span>"#));
        assert!(html.contains(r#"data-uri="epsilon://artifact/art_deadbeef""#));
        assert!(html.contains(r#"<span class="eps-file-chip-badge">[snap]</span>"#));
        // Malformed epsilon:// produces zero button
        assert_eq!(html.matches("<button ").count(), 2);
    }

    #[test]
    fn org_neutralizes_bidi_controls_and_bounds_line_count() {
        let bidi = "* Heading \u{202E}evil\u{2066}\nText \u{200F}\u{061C}end";
        let html = render_org(bidi);
        for ch in ['\u{202E}', '\u{2066}', '\u{200F}', '\u{061C}'] {
            assert!(!html.contains(ch), "raw BiDi char leaked");
        }
        assert!(html.contains("[U+202E]"));
        assert!(html.contains("[U+2066]"));
        assert!(html.contains("[U+200F]"));
        assert!(html.contains("[U+061C]"));

        // Bounded MAX_ORG_LINES overflow
        let huge = "line\n".repeat(MAX_ORG_LINES + 10);
        let overflow_html = render_org(&huge);
        assert!(overflow_html.contains(r#"<pre class="eps-org-overflow">"#));
    }
}
