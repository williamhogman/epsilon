//! Pure-Rust, zero-XSS Markdown renderer, safe syntax highlighter, and media
//! sanitization helpers (`[D55]`, `[D65]`).
//!
//! Security invariants:
//! - ALL untrusted text is strictly HTML-escaped (`<`, `>`, `&`, `"`, `'`).
//! - ZERO raw HTML passthrough under any circumstances.
//! - Links strictly allow `https://`, `http://`, and `mailto:` ONLY; any other
//!   scheme (`javascript:`, `data:`, `vbscript:`, etc.) is rendered as plain
//!   escaped text with no `<a>` element.
//! - Inline image previews strictly allow raster MIME types (`image/png`,
//!   `image/jpeg`, `image/webp`, `image/gif` — NEVER `image/svg+xml`), strict
//!   base64 characters only, and bounded size (`<= 4 MiB`).
//! - Bounded linear-time block/inline scanning prevents quadratic backtracking
//!   and stack-overflow recursion on adversarial inputs.

use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Maximum base64 byte length allowed for an inline `view_image` preview (4 MiB).
pub const MAX_INLINE_IMAGE_BASE64_BYTES: usize = 4 * 1024 * 1024;

/// Maximum recursion depth for nested blockquotes / inline emphasis.
const MAX_NESTING_DEPTH: usize = 4;

/// Maximum byte window scanned when looking for a closing inline delimiter.
const MAX_INLINE_SCAN_BYTES: usize = 2048;

/// Maximum byte length for syntax-highlighted code blocks (larger blocks fall
/// back to plain escaped text so rendering remains instant).
const MAX_HIGHLIGHT_BYTES: usize = 64 * 1024;

/// Maximum number of Markdown lines processed per message to prevent DoS on
/// pathological payloads (remaining tail is rendered as an escaped `<pre>`).
const MAX_MARKDOWN_LINES: usize = 4096;

/// Maximum number of cached Markdown renders held per thread (`WUI-P0-04`/`WUI-P0-15`).
const MARKDOWN_CACHE_CAPACITY: usize = 512;

/// Skip memoizing pathological giant inputs so WASM linear memory stays bounded.
const MAX_CACHED_MARKDOWN_INPUT_BYTES: usize = 128 * 1024;

#[derive(Default)]
struct MarkdownCache {
    map: BTreeMap<(usize, u64), (String, String)>,
    order: VecDeque<(usize, u64)>,
}

impl MarkdownCache {
    fn get(&self, key: (usize, u64), input: &str) -> Option<&str> {
        self.map
            .get(&key)
            .filter(|(cached_input, _)| cached_input == input)
            .map(|(_, html)| html.as_str())
    }

    fn insert(&mut self, key: (usize, u64), input: String, html: String) {
        if let Entry::Occupied(mut occ) = self.map.entry(key) {
            occ.insert((input, html));
            return;
        }
        while self.map.len() >= MARKDOWN_CACHE_CAPACITY {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            } else {
                self.map.clear();
                break;
            }
        }
        self.order.push_back(key);
        self.map.insert(key, (input, html));
    }
}

thread_local! {
    static MARKDOWN_CACHE: RefCell<MarkdownCache> = RefCell::new(MarkdownCache::default());
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Returns `true` iff `ch` is a Unicode BiDi control character neutralized to
/// prevent Trojan Source (CVE-2021-42574) visual spoofing.
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

/// Escape HTML special characters and neutralize Unicode BiDi controls for safe
/// interpolation into text nodes and double-quoted HTML attributes.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    push_escaped_attr(&mut out, input);
    out
}

/// Escape HTML special characters, neutralize Unicode BiDi controls, AND encode
/// control newlines (`\n` -> `&#10;`, `\r` -> `&#13;`) for safe interpolation into
/// HTML attributes such as `data-copy-text` (`WUI-P0-12`).
pub fn escape_html_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            c if is_bidi_control(c) => {
                let _ = write!(out, "[U+{:04X}]", c as u32);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Strip ANSI CSI (`\x1b[...<final>`), OSC (`\x1b]...(\x07|\x1b\\)`), string
/// (`DCS`/`SOS`/`PM`/`APC`), charset, and lone ESC control sequences (`WUI-P0-15`).
pub fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    if !bytes.contains(&0x1b) {
        return input.to_owned();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != 0x1b {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        // Found ESC (0x1b)
        if i + 1 >= bytes.len() {
            // Lone trailing ESC
            break;
        }
        match bytes[i + 1] {
            // CSI: ESC '[' parameter bytes (0x30..=0x3f), intermediate (0x20..=0x2f), final (0x40..=0x7e)
            b'[' => {
                i += 2;
                while i < bytes.len() && (0x20..=0x3f).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() && (0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
            }
            // OSC: ESC ']' ... (BEL 0x07 | ST ESC '\')
            // DCS / SOS / PM / APC: ESC ('P'|'X'|'^'|'_') ... (ST ESC '\' | BEL 0x07)
            b']' | b'P' | b'X' | b'^' | b'_' => {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            // Charset designation sequences like ESC '(' B, ESC ')' 0 (only skip 3rd byte if printable ASCII)
            b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/' => {
                if i + 2 < bytes.len() && (0x20..=0x7e).contains(&bytes[i + 2]) {
                    i += 3;
                } else {
                    i += 2;
                }
            }
            // 2-byte Fe / Fp / Fs ESC sequence (0x30..=0x7e)
            0x30..=0x7e => {
                i += 2;
            }
            // Lone ESC followed by non-sequence byte: drop only ESC
            _ => {
                i += 1;
            }
        }
    }
    // SAFETY: We only skipped ASCII ESC control sequences (bytes < 0x80) and preserved all
    // non-ASCII UTF-8 byte sequences intact from valid UTF-8 `input`.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Append HTML-escaped body text directly into `out`, neutralizing Unicode BiDi
/// control characters into visible `<span class="eps-bidi-warn">` markers
/// (Trojan Source CVE-2021-42574).
pub(crate) fn push_escaped(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if is_bidi_control(c) => {
                let warning = "Unicode BiDi control neutralized";
                let code = c as u32;
                let _ = write!(
                    out,
                    r#"<span role="img" aria-label="{warning}: [U+{code:04X}]"><span class="eps-bidi-warn" title="{warning}">[U+{code:04X}]</span></span>"#
                );
            }
            _ => out.push(ch),
        }
    }
}

/// Append HTML-escaped text safe for HTML attribute values (`href`, `data-uri`,
/// `data-title`, `alt`, etc.), replacing Unicode BiDi control characters with
/// plain `[U+XXXX]` markers (never nested `<span>` tags).
pub(crate) fn push_escaped_attr(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if is_bidi_control(c) => {
                let _ = write!(out, "[U+{:04X}]", c as u32);
            }
            _ => out.push(ch),
        }
    }
}

/// Render a validated `epsilon://` URI as an inert, non-fetching interactive
/// `<button>` chip with anti-spoofing canonical path/card_id display and
/// provenance badge (`[snap]` or `[live]`).
pub(crate) fn render_epsilon_chip(label: &str, uri: &epsilon_proto::EpsilonUri, out: &mut String) {
    let canonical_uri = uri.to_canonical_uri();
    let canonical = uri.canonical_display_label();
    let trimmed_label = label.trim();
    let badge = match uri {
        epsilon_proto::EpsilonUri::Artifact { .. } => "[snap]",
        epsilon_proto::EpsilonUri::Workspace { .. } => "[live]",
    };
    let show_author_label = !trimmed_label.is_empty() && trimmed_label != canonical;
    let title = if show_author_label {
        format!("{trimmed_label} ({canonical})")
    } else {
        canonical.clone()
    };

    out.push_str(
        r#"<button type="button" class="eps-file-chip" data-action="open-file-ref" data-uri=""#,
    );
    push_escaped_attr(out, &canonical_uri);
    out.push_str(r#"" data-title=""#);
    push_escaped_attr(out, &title);
    out.push_str(r#"">"#);
    if show_author_label {
        out.push_str(r#"<span class="eps-file-chip-label">"#);
        push_escaped(out, trimmed_label);
        out.push_str(r#"</span><span class="eps-file-chip-path">"#);
        push_escaped(out, &canonical);
        out.push_str("</span>");
    } else {
        out.push_str(r#"<span class="eps-file-chip-path">"#);
        push_escaped(out, &canonical);
        out.push_str("</span>");
    }
    out.push_str(r#"<span class="eps-file-chip-badge">"#);
    out.push_str(badge);
    out.push_str("</span></button>");
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    a == 0
        // 127.0.0.0/8 (loopback)
        || a == 127
        // 10.0.0.0/8 (RFC 1918)
        || a == 10
        // 172.16.0.0/12 (RFC 1918)
        || (a == 172 && (16..=31).contains(&b))
        // 192.168.0.0/16 (RFC 1918)
        || (a == 192 && b == 168)
        // 169.254.0.0/16 (RFC 3927 link-local / cloud metadata)
        || (a == 169 && b == 254)
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let segs = ip.segments();
    // Deprecated IPv4-compatible IPv6 ::a.b.c.d (excluding :: and ::1 already caught above)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(v4);
    }
    // fe80::/10 link-local
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // fc00::/7 unique local address (ULA)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    false
}

fn is_valid_http_host(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return false;
    }

    // Bracketed IPv6 literal: [::1] or [2001:db8::1]:8443
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return false;
        };
        let ipv6_str = &rest[..close_idx];
        let after = &rest[close_idx + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().is_err()
            {
                return false;
            }
        }
        let Ok(v6) = ipv6_str.parse::<Ipv6Addr>() else {
            return false;
        };
        return !is_blocked_ipv6(v6);
    }

    if authority.contains('[') || authority.contains(']') {
        return false;
    }

    // Optional :port suffix (at most one ':')
    let host_raw = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().is_err()
            {
                return false;
            }
            h
        }
        None => authority,
    };

    // Allow at most a single trailing DNS root dot (reject empty, leading dot, or "..")
    let host = host_raw.strip_suffix('.').unwrap_or(host_raw);
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }

    // Reject localhost and *.localhost (RFC 6761) and localhost.localdomain
    if host == "localhost"
        || host.ends_with(".localhost")
        || host == "localhost.localdomain"
        || host.ends_with(".localhost.localdomain")
    {
        return false;
    }

    // Standard dotted-quad IPv4 literal
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return !is_blocked_ipv4(v4);
    }

    // Reject non-standard / obfuscated numeric IPv4 forms (integer 2130706433,
    // hex 0x7f000001, octal 0177.0.0.1, shorthand 127.1, 0, etc.).
    let last_label = host.rsplit('.').next().unwrap_or("");
    let is_numeric_label = !last_label.is_empty()
        && (last_label.bytes().all(|b| b.is_ascii_digit())
            || last_label
                .strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())));
    if is_numeric_label {
        return false;
    }

    // Reject non-ASCII bytes and invalid ASCII punctuation (only ASCII alnum, '-', '.'
    // permitted in host labels; prevents UTS #46 / IDNA fullwidth or ideographic dot
    // normalization from bypassing loopback/private IP blocking. Legitimate IDNs use
    // ASCII punycode `xn--...`).
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }

    true
}

/// Return `true` iff `url` is a strictly allowlisted hyperlink target
/// (`https://`, `http://`, or `mailto:`) containing no control/BiDi characters,
/// whitespace, or loopback/private/unspecified hosts (`GAP-4`).
pub fn is_safe_href(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_INLINE_SCAN_BYTES {
        return false;
    }
    if trimmed.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || b == b'"' || b == b'\'' || b == b'<' || b == b'>' || b == b'\\'
    }) {
        return false;
    }
    if trimmed
        .chars()
        .any(epsilon_proto::is_forbidden_bidi_or_invisible)
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        is_valid_http_host(authority)
    } else if let Some(rest) = lower.strip_prefix("mailto:") {
        if let Some((local, domain)) = rest.split_once('@') {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        } else {
            false
        }
    } else {
        false
    }
}

/// Normalize and allowlist a safe raster MIME type for inline `<img>` previews.
/// Strictly rejects `image/svg+xml` and all non-allowlisted types.
pub fn allowlisted_raster_mime(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "image/png" => Some("image/png"),
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/webp" => Some("image/webp"),
        "image/gif" => Some("image/gif"),
        _ => None,
    }
}

/// Validate and sanitize a base64 image payload for safe interpolation into a
/// `data:{mime};base64,{data}` URI.
///
/// Rejects empty payloads, payloads exceeding [`MAX_INLINE_IMAGE_BASE64_BYTES`],
/// any character outside `[A-Za-z0-9+/=]` (and ASCII whitespace), invalid
/// length mod 4, or misplaced `=` padding characters.
pub fn sanitize_inline_image_base64(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_INLINE_IMAGE_BASE64_BYTES + 65_536 {
        return None;
    }
    let mut clean = String::with_capacity(raw.len().min(MAX_INLINE_IMAGE_BASE64_BYTES));
    let mut seen_pad = 0usize;
    for b in raw.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if clean.len() >= MAX_INLINE_IMAGE_BASE64_BYTES {
            return None;
        }
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
            if seen_pad > 0 {
                return None;
            }
            clean.push(b as char);
        } else if b == b'=' {
            seen_pad += 1;
            if seen_pad > 2 {
                return None;
            }
            clean.push('=');
        } else {
            return None;
        }
    }
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }
    Some(clean)
}

fn matches_raster_magic(safe_mime: &str, header: &[u8]) -> bool {
    match safe_mime {
        "image/png" => {
            header.len() >= 8 && header[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        }
        "image/jpeg" => header.len() >= 3 && header[..3] == [0xFF, 0xD8, 0xFF],
        "image/gif" => {
            header.len() >= 6 && (&header[..6] == b"GIF87a" || &header[..6] == b"GIF89a")
        }
        "image/webp" => header.len() >= 12 && &header[..4] == b"RIFF" && &header[8..12] == b"WEBP",
        _ => false,
    }
}

/// Build a safe `data:{mime};base64,{sanitized}` URI if and only if MIME type,
/// base64 encoding, AND decoded raster magic bytes all pass strict fail-closed
/// validation (`GAP-4`).
pub fn build_safe_image_data_uri(mime_type: &str, base64_data: &str) -> Option<String> {
    let safe_mime = allowlisted_raster_mime(mime_type)?;
    let clean_b64 = sanitize_inline_image_base64(base64_data)?;
    let prefix_len = clean_b64.len().min(16);
    let header = epsilon_crypto::decode_base64(&clean_b64[..prefix_len]).ok()?;
    if !matches_raster_magic(safe_mime, &header) {
        return None;
    }
    Some(format!("data:{safe_mime};base64,{clean_b64}"))
}

/// Render untrusted Markdown into strictly XSS-safe HTML (with bounded per-thread memoization).
pub fn render_markdown(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    if input.len() <= MAX_CACHED_MARKDOWN_INPUT_BYTES {
        let key = (input.len(), fnv1a_64(input.as_bytes()));
        if let Some(cached) =
            MARKDOWN_CACHE.with(|cache| cache.borrow().get(key, input).map(str::to_owned))
        {
            return cached;
        }
        let rendered = render_markdown_uncached(input);
        MARKDOWN_CACHE.with(|cache| {
            cache
                .borrow_mut()
                .insert(key, input.to_owned(), rendered.clone());
        });
        return rendered;
    }
    render_markdown_uncached(input)
}

fn render_markdown_uncached(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    let mut out = String::with_capacity(input.len() + 128);
    if lines.len() <= MAX_MARKDOWN_LINES {
        render_blocks(&lines, 0, &mut out);
    } else {
        render_blocks(&lines[..MAX_MARKDOWN_LINES], 0, &mut out);
        out.push_str(r#"<pre class="eps-md-overflow">"#);
        for (idx, line) in lines[MAX_MARKDOWN_LINES..].iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            push_escaped(&mut out, line);
        }
        out.push_str("</pre>");
    }
    out
}

fn render_blocks(lines: &[&str], depth: usize, out: &mut String) {
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // 1. Fenced code block (``` or ~~~)
        if let Some((fence_char, fence_len, lang)) = parse_fence_open(line) {
            i += 1;
            let start = i;
            while i < lines.len() && !is_fence_close(lines[i], fence_char, fence_len) {
                i += 1;
            }
            let code = lines[start..i].join("\n");
            if i < lines.len() {
                i += 1; // consume closing fence
            }
            render_code_block(&code, lang, out);
            continue;
        }

        // 2. Horizontal rule (---, ***, ___)
        if is_horizontal_rule(trimmed) {
            out.push_str(r#"<hr class="eps-md-hr" />"#);
            i += 1;
            continue;
        }

        // 3. ATX Heading (# .. ######)
        if let Some((level, content)) = parse_heading(trimmed) {
            let _ = write!(out, r#"<h{level} class="eps-md-h eps-md-h{level}">"#);
            render_inline(content, 0, out);
            let _ = write!(out, "</h{level}>");
            i += 1;
            continue;
        }

        // 4. Blockquote (> ...)
        if trimmed.starts_with('>') && depth < MAX_NESTING_DEPTH {
            let mut quoted = Vec::new();
            while i < lines.len() {
                let t = lines[i].trim_start();
                if let Some(rest) = t.strip_prefix('>') {
                    quoted.push(rest.strip_prefix(' ').unwrap_or(rest));
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str(r#"<blockquote class="eps-md-quote">"#);
            render_blocks(&quoted, depth + 1, out);
            out.push_str("</blockquote>");
            continue;
        }

        // 5. GFM Table (header row + separator row)
        if i + 1 < lines.len() && is_table_separator(lines[i + 1]) && lines[i].contains('|') {
            let headers = split_table_row(lines[i]);
            let alignments = parse_table_alignments(lines[i + 1]);
            if !headers.is_empty() && !alignments.is_empty() {
                i += 2;
                let mut rows = Vec::new();
                while i < lines.len() {
                    let row_line = lines[i].trim();
                    if row_line.is_empty()
                        || !row_line.contains('|')
                        || parse_fence_open(lines[i]).is_some()
                    {
                        break;
                    }
                    rows.push(split_table_row(lines[i]));
                    i += 1;
                }
                render_table(&headers, &alignments, &rows, out);
                continue;
            }
        }

        // 6. Unordered list (- / * / +) with bounded nested sub-lists
        if parse_ul_item(line).is_some() {
            let base_indent = leading_spaces(line);
            out.push_str(r#"<ul class="eps-md-ul">"#);
            while i < lines.len() {
                let indent = leading_spaces(lines[i]);
                if indent > base_indent {
                    break;
                }
                if let Some(item_text) = parse_ul_item(lines[i]) {
                    out.push_str("<li>");
                    render_inline(item_text, 0, out);
                    i += 1;
                    render_nested_list_children(lines, &mut i, base_indent, depth, out);
                    out.push_str("</li>");
                } else {
                    break;
                }
            }
            out.push_str("</ul>");
            continue;
        }

        // 7. Ordered list (1. / 1) ) with bounded nested sub-lists
        if parse_ol_item(line).is_some() {
            let base_indent = leading_spaces(line);
            out.push_str(r#"<ol class="eps-md-ol">"#);
            while i < lines.len() {
                let indent = leading_spaces(lines[i]);
                if indent > base_indent {
                    break;
                }
                if let Some(item_text) = parse_ol_item(lines[i]) {
                    out.push_str("<li>");
                    render_inline(item_text, 0, out);
                    i += 1;
                    render_nested_list_children(lines, &mut i, base_indent, depth, out);
                    out.push_str("</li>");
                } else {
                    break;
                }
            }
            out.push_str("</ol>");
            continue;
        }

        // 8. Paragraph: collect until blank line or next block opener
        let start = i;
        i += 1;
        while i < lines.len() {
            let next = lines[i];
            let next_trimmed = next.trim();
            if next_trimmed.is_empty()
                || parse_fence_open(next).is_some()
                || is_horizontal_rule(next_trimmed)
                || parse_heading(next_trimmed).is_some()
                || next_trimmed.starts_with('>')
                || parse_ul_item(next).is_some()
                || parse_ol_item(next).is_some()
                || (i + 1 < lines.len() && next.contains('|') && is_table_separator(lines[i + 1]))
            {
                break;
            }
            i += 1;
        }
        out.push_str(r#"<p class="eps-md-p">"#);
        for (idx, para_line) in lines[start..i].iter().enumerate() {
            if idx > 0 {
                out.push_str("<br />");
            }
            render_inline(para_line, 0, out);
        }
        out.push_str("</p>");
    }
}

fn parse_fence_open(line: &str) -> Option<(char, usize, &str)> {
    let leading = line.bytes().take_while(|&b| b == b' ').count();
    if leading > 3 {
        return None;
    }
    let rest = &line[leading..];
    let fence_char = if rest.starts_with("```") {
        '`'
    } else if rest.starts_with("~~~") {
        '~'
    } else {
        return None;
    };
    let fence_len = rest.chars().take_while(|&c| c == fence_char).count();
    let info = rest[fence_len..].trim();
    // Backtick info strings must not contain backticks (CommonMark).
    if fence_char == '`' && info.contains('`') {
        return None;
    }
    let lang = info.split_whitespace().next().unwrap_or("");
    Some((fence_char, fence_len, lang))
}

fn is_fence_close(line: &str, fence_char: char, min_len: usize) -> bool {
    let leading = line.bytes().take_while(|&b| b == b' ').count();
    if leading > 3 {
        return false;
    }
    let rest = line[leading..].trim_end();
    let count = rest.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && count == rest.len()
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let mut marker: Option<char> = None;
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            continue;
        }
        if ch == '-' || ch == '*' || ch == '_' {
            if let Some(m) = marker {
                if m != ch {
                    return false;
                }
            } else {
                marker = Some(ch);
            }
            count += 1;
        } else {
            return false;
        }
    }
    count >= 3
}

fn parse_heading(trimmed: &str) -> Option<(usize, &str)> {
    let level = trimmed.bytes().take_while(|&b| b == b'#').count();
    if level == 0 || level > 6 {
        return None;
    }
    let rest = &trimmed[level..];
    let content = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('\t'))?;
    let content = content.trim_end_matches('#').trim();
    if content.is_empty() {
        return None;
    }
    Some((level, content))
}

fn parse_ul_item(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(' ');
    for prefix in ["- ", "* ", "+ "] {
        if let Some(item) = rest.strip_prefix(prefix) {
            return Some(item);
        }
    }
    None
}

fn parse_ol_item(line: &str) -> Option<&str> {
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

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn render_nested_list_children(
    lines: &[&str],
    i: &mut usize,
    parent_indent: usize,
    depth: usize,
    out: &mut String,
) {
    if depth >= MAX_NESTING_DEPTH {
        return;
    }
    let start = *i;
    let mut min_child_indent: Option<usize> = None;
    while *i < lines.len() {
        let candidate = lines[*i];
        let indent = leading_spaces(candidate);
        if indent > parent_indent
            && (parse_ul_item(candidate).is_some() || parse_ol_item(candidate).is_some())
        {
            min_child_indent = Some(min_child_indent.map_or(indent, |cur| cur.min(indent)));
            *i += 1;
        } else {
            break;
        }
    }
    if let Some(strip_n) = min_child_indent {
        let sub_lines: Vec<&str> = lines[start..*i]
            .iter()
            .map(|l| l.get(strip_n..).unwrap_or(l.trim_start()))
            .collect();
        render_blocks(&sub_lines, depth + 1, out);
    }
}

fn split_table_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let without_leading = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut chars = without_leading.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            chars.next();
            current.push('|');
        } else if ch == '|' {
            cells.push(current.trim().to_owned());
            current.clear();
        } else {
            current.push(ch);
        }
    }
    let trailing = current.trim();
    // Omit the empty sentinel after a trailing unescaped closing `|`.
    if !trailing.is_empty() || !trimmed.ends_with('|') || trimmed.ends_with("\\|") {
        cells.push(trailing.to_owned());
    }
    cells
}

#[derive(Clone, Copy)]
enum Align {
    Default,
    Left,
    Center,
    Right,
}

fn is_table_separator(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.contains('-') || !trimmed.contains('|') {
        return false;
    }
    let cells = split_table_row(trimmed);
    !cells.is_empty()
        && cells.iter().all(|cell| {
            let c = cell.trim();
            if c.len() < 3 {
                return false;
            }
            let inner = c
                .strip_prefix(':')
                .unwrap_or(c)
                .strip_suffix(':')
                .unwrap_or_else(|| c.strip_prefix(':').unwrap_or(c));
            !inner.is_empty() && inner.bytes().all(|b| b == b'-')
        })
}

fn parse_table_alignments(line: &str) -> Vec<Align> {
    split_table_row(line)
        .into_iter()
        .map(|cell| {
            let left = cell.starts_with(':');
            let right = cell.ends_with(':');
            match (left, right) {
                (true, true) => Align::Center,
                (true, false) => Align::Left,
                (false, true) => Align::Right,
                (false, false) => Align::Default,
            }
        })
        .collect()
}

fn align_class(align: Align) -> &'static str {
    match align {
        Align::Default | Align::Left => "",
        Align::Center => r#" class="is-center""#,
        Align::Right => r#" class="is-right""#,
    }
}

fn render_table(headers: &[String], alignments: &[Align], rows: &[Vec<String>], out: &mut String) {
    out.push_str(r#"<div class="eps-md-table-wrap"><table class="eps-md-table"><thead><tr>"#);
    for (idx, cell) in headers.iter().enumerate() {
        let cls = align_class(alignments.get(idx).copied().unwrap_or(Align::Default));
        let _ = write!(out, "<th{cls}>");
        render_inline(cell, 0, out);
        out.push_str("</th>");
    }
    out.push_str("</tr></thead><tbody>");
    for row in rows {
        out.push_str("<tr>");
        for idx in 0..headers.len() {
            let cls = align_class(alignments.get(idx).copied().unwrap_or(Align::Default));
            let cell = row.get(idx).map(String::as_str).unwrap_or("");
            let _ = write!(out, "<td{cls}>");
            render_inline(cell, 0, out);
            out.push_str("</td>");
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");
}

fn render_code_block(code: &str, lang: &str, out: &mut String) {
    let display_lang = if lang.is_empty() { "text" } else { lang };
    let is_diff = detect_lang(lang) == CodeLang::Diff;
    let block_cls = if is_diff {
        "eps-codeblock is-diff"
    } else {
        "eps-codeblock"
    };
    let _ = write!(
        out,
        r#"<div class="{block_cls}"><div class="eps-codeblock-head"><span class="eps-code-lang">"#
    );
    push_escaped(out, display_lang);
    out.push_str(
        r#"</span><button type="button" class="eps-copy-btn" data-action="copy-text" data-copy-target="code">Copy</button></div><pre class="eps-code-pre"><code class="eps-code">"#,
    );
    out.push_str(&highlight_code(code, lang));
    out.push_str("</code></pre></div>");
}

fn render_inline(input: &str, depth: usize, out: &mut String) {
    if depth >= MAX_NESTING_DEPTH {
        push_escaped(out, input);
        return;
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut plain_start = 0;

    while i < len {
        match bytes[i] {
            b'`' => {
                let tick_len = bytes[i..].iter().take_while(|&&b| b == b'`').count();
                let search_end = (i + tick_len + MAX_INLINE_SCAN_BYTES).min(len);
                if let Some(close_rel) =
                    find_exact_ticks(&bytes[i + tick_len..search_end], tick_len)
                {
                    push_escaped(out, &input[plain_start..i]);
                    let inner = &input[i + tick_len..i + tick_len + close_rel];
                    out.push_str(r#"<code class="eps-inline-code">"#);
                    push_escaped(out, inner.trim());
                    out.push_str("</code>");
                    i = i + tick_len + close_rel + tick_len;
                    plain_start = i;
                    continue;
                }
                i += tick_len;
            }
            b'[' => {
                if let Some((label, url, next_idx)) = parse_inline_link(input, i) {
                    push_escaped(out, &input[plain_start..i]);
                    let trimmed_url = url.trim();
                    let is_epsilon_scheme = trimmed_url
                        .as_bytes()
                        .get(..10)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"epsilon://"));
                    if is_epsilon_scheme {
                        if let Ok(parsed) = epsilon_proto::parse_epsilon_uri(trimmed_url) {
                            render_epsilon_chip(label, &parsed, out);
                        } else {
                            // Malformed epsilon:// URI degrades fail-closed to plain escaped text.
                            push_escaped(out, &input[i..next_idx]);
                        }
                    } else if is_safe_href(trimmed_url) {
                        out.push_str(r#"<a class="eps-md-link" href=""#);
                        push_escaped_attr(out, trimmed_url);
                        out.push_str(r#"" target="_blank" rel="noopener noreferrer">"#);
                        render_inline(label, depth + 1, out);
                        out.push_str("</a>");
                    } else {
                        // Unsafe scheme or blocked host -> render strictly as plain text.
                        push_escaped(out, &input[i..next_idx]);
                    }
                    i = next_idx;
                    plain_start = i;
                    continue;
                }
                i += 1;
            }
            b'*' if i + 1 < len && bytes[i + 1] == b'*' => {
                if let Some(close_idx) = find_delim_pair(input, i + 2, "**") {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<strong>");
                    render_inline(&input[i + 2..close_idx], depth + 1, out);
                    out.push_str("</strong>");
                    i = close_idx + 2;
                    plain_start = i;
                    continue;
                }
                i += 2;
            }
            b'_' if i + 1 < len && bytes[i + 1] == b'_' && is_word_boundary_before(bytes, i) => {
                if let Some(close_idx) = find_delim_pair(input, i + 2, "__")
                    && is_word_boundary_after(bytes, close_idx + 2)
                {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<strong>");
                    render_inline(&input[i + 2..close_idx], depth + 1, out);
                    out.push_str("</strong>");
                    i = close_idx + 2;
                    plain_start = i;
                    continue;
                }
                i += 2;
            }
            b'~' if i + 1 < len && bytes[i + 1] == b'~' => {
                if let Some(close_idx) = find_delim_pair(input, i + 2, "~~") {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<del>");
                    render_inline(&input[i + 2..close_idx], depth + 1, out);
                    out.push_str("</del>");
                    i = close_idx + 2;
                    plain_start = i;
                    continue;
                }
                i += 2;
            }
            b'*' => {
                if let Some(close_idx) = find_single_delim(input, i + 1, b'*') {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<em>");
                    render_inline(&input[i + 1..close_idx], depth + 1, out);
                    out.push_str("</em>");
                    i = close_idx + 1;
                    plain_start = i;
                    continue;
                }
                i += 1;
            }
            b'_' if is_word_boundary_before(bytes, i) => {
                if let Some(close_idx) = find_single_delim(input, i + 1, b'_')
                    && is_word_boundary_after(bytes, close_idx + 1)
                {
                    push_escaped(out, &input[plain_start..i]);
                    out.push_str("<em>");
                    render_inline(&input[i + 1..close_idx], depth + 1, out);
                    out.push_str("</em>");
                    i = close_idx + 1;
                    plain_start = i;
                    continue;
                }
                i += 1;
            }
            _ => {
                // Advance cleanly by one UTF-8 character.
                let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
        }
    }

    if plain_start < len {
        push_escaped(out, &input[plain_start..]);
    }
}

fn find_exact_ticks(haystack: &[u8], tick_len: usize) -> Option<usize> {
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i] == b'`' {
            let run = haystack[i..].iter().take_while(|&&b| b == b'`').count();
            if run == tick_len {
                return Some(i);
            }
            i += run;
        } else {
            i += 1;
        }
    }
    None
}

fn parse_inline_link(input: &str, start: usize) -> Option<(&str, &str, usize)> {
    let bytes = input.as_bytes();
    let label_end_limit = (start + 1 + 512).min(bytes.len());
    let mut j = start + 1;
    while j < label_end_limit {
        if bytes[j] == b']' {
            break;
        }
        if bytes[j] == b'[' || bytes[j] == b'\n' {
            return None;
        }
        j += 1;
    }
    if j >= label_end_limit || bytes[j] != b']' || j + 1 >= bytes.len() || bytes[j + 1] != b'(' {
        return None;
    }
    let url_start = j + 2;
    let url_limit = (url_start + MAX_INLINE_SCAN_BYTES).min(bytes.len());
    let mut k = url_start;
    let mut paren_depth = 0usize;
    while k < url_limit {
        match bytes[k] {
            b'(' => paren_depth += 1,
            b')' => {
                if paren_depth == 0 {
                    let label = &input[start + 1..j];
                    let url = &input[url_start..k];
                    if label.is_empty() {
                        return None;
                    }
                    return Some((label, url, k + 1));
                }
                paren_depth -= 1;
            }
            b'\n' => return None,
            _ => {}
        }
        k += 1;
    }
    None
}

fn find_delim_pair(input: &str, start: usize, delim: &str) -> Option<usize> {
    if start >= input.len() {
        return None;
    }
    let bytes = input.as_bytes();
    if bytes[start].is_ascii_whitespace() {
        return None;
    }
    let limit = clamp_char_boundary(input, (start + MAX_INLINE_SCAN_BYTES).min(input.len()));
    let rel = input[start..limit].find(delim)?;
    if rel == 0 {
        return None;
    }
    let close = start + rel;
    if bytes[close - 1].is_ascii_whitespace() {
        return None;
    }
    Some(close)
}

fn find_single_delim(input: &str, start: usize, delim: u8) -> Option<usize> {
    let bytes = input.as_bytes();
    if start >= bytes.len() || bytes[start].is_ascii_whitespace() || bytes[start] == delim {
        return None;
    }
    let limit = (start + MAX_INLINE_SCAN_BYTES).min(bytes.len());
    let mut i = start;
    while i < limit {
        if bytes[i] == b'`' {
            let run = bytes[i..limit].iter().take_while(|&&b| b == b'`').count();
            if let Some(rel) = find_exact_ticks(&bytes[i + run..limit], run) {
                i = i + run + rel + run;
                continue;
            }
        }
        if bytes[i] == delim {
            // Do not match part of a double delimiter.
            if i + 1 < bytes.len() && bytes[i + 1] == delim {
                i += 2;
                continue;
            }
            if i > start && !bytes[i - 1].is_ascii_whitespace() {
                return Some(i);
            }
            return None;
        }
        i += 1;
    }
    None
}

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn is_word_boundary_after(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || !bytes[idx].is_ascii_alphanumeric()
}

fn clamp_char_boundary(s: &str, mut idx: usize) -> usize {
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

// -----------------------------------------------------------------------------
// Safe deterministic syntax highlighter (Rust, JS/TS, Python, Bash, JSON, Nix)
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum CodeLang {
    Rust,
    JsTs,
    Python,
    Bash,
    Json,
    Nix,
    Diff,
    Plain,
}

fn detect_lang(raw: &str) -> CodeLang {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rust" | "rs" => CodeLang::Rust,
        "js" | "javascript" | "ts" | "typescript" | "jsx" | "tsx" => CodeLang::JsTs,
        "py" | "python" => CodeLang::Python,
        "sh" | "bash" | "zsh" | "shell" => CodeLang::Bash,
        "json" | "jsonc" => CodeLang::Json,
        "nix" => CodeLang::Nix,
        "diff" | "patch" => CodeLang::Diff,
        _ => CodeLang::Plain,
    }
}

/// Highlight unified diff / patch lines with strictly HTML-escaped line spans.
fn highlight_diff(code: &str) -> String {
    let mut out = String::with_capacity(code.len() + code.len() / 2);
    for (idx, line) in code.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let cls = if line.starts_with("+++")
            || line.starts_with("---")
            || line.starts_with("diff ")
            || line.starts_with("index ")
        {
            "eps-diff-line eps-diff-meta"
        } else if line.starts_with("@@") {
            "eps-diff-line eps-diff-hunk"
        } else if line.starts_with('+') {
            "eps-diff-line eps-diff-add"
        } else if line.starts_with('-') {
            "eps-diff-line eps-diff-del"
        } else {
            "eps-diff-line"
        };
        let _ = write!(out, r#"<span class="{cls}">"#);
        push_escaped(&mut out, line);
        out.push_str("</span>");
    }
    out
}

/// Highlight code into strictly HTML-escaped `<span class="tok-*">` markup
/// (or `<span class="eps-diff-line ...">` spans for `diff` / `patch` blocks).
pub fn highlight_code(code: &str, lang: &str) -> String {
    let kind = detect_lang(lang);
    if kind == CodeLang::Plain || code.len() > MAX_HIGHLIGHT_BYTES {
        let mut out = String::with_capacity(code.len());
        push_escaped(&mut out, code);
        return out;
    }
    if kind == CodeLang::Diff {
        return highlight_diff(code);
    }

    let mut out = String::with_capacity(code.len() + code.len() / 4);
    let bytes = code.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        let b = bytes[i];

        // Line comments: // (Rust, JsTs) or # (Python, Bash, Nix)
        if matches!(kind, CodeLang::Rust | CodeLang::JsTs)
            && b == b'/'
            && i + 1 < len
            && bytes[i + 1] == b'/'
        {
            let end = bytes[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(len, |rel| i + rel);
            push_token(&mut out, "tok-comment", &code[i..end]);
            i = end;
            continue;
        }
        if matches!(kind, CodeLang::Python | CodeLang::Bash | CodeLang::Nix) && b == b'#' {
            let end = bytes[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(len, |rel| i + rel);
            push_token(&mut out, "tok-comment", &code[i..end]);
            i = end;
            continue;
        }

        // Block comments /* ... */ for Rust / JsTs / Nix
        if matches!(kind, CodeLang::Rust | CodeLang::JsTs | CodeLang::Nix)
            && b == b'/'
            && i + 1 < len
            && bytes[i + 1] == b'*'
        {
            let end = code[i + 2..].find("*/").map_or(len, |rel| i + 2 + rel + 2);
            push_token(&mut out, "tok-comment", &code[i..end]);
            i = end;
            continue;
        }

        // String literals
        let is_quote = b == b'"'
            || (b == b'\'' && kind != CodeLang::Json && kind != CodeLang::Rust)
            || (b == b'`' && kind == CodeLang::JsTs);
        if is_quote {
            let mut j = i + 1;
            while j < len {
                if bytes[j] == b'\\' && j + 1 < len {
                    j += 2;
                    continue;
                }
                if bytes[j] == b {
                    j += 1;
                    break;
                }
                if bytes[j] == b'\n' && b != b'`' {
                    break;
                }
                j += 1;
            }
            let cls = if kind == CodeLang::Json && next_non_ws_is(bytes, j, b':') {
                "tok-key"
            } else {
                "tok-str"
            };
            push_token(&mut out, cls, &code[i..j]);
            i = j;
            continue;
        }

        // Numbers
        if b.is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 1;
            while j < len
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'.')
            {
                j += 1;
            }
            push_token(&mut out, "tok-num", &code[i..j]);
            i = j;
            continue;
        }

        // Identifiers / keywords
        if b.is_ascii_alphabetic() || b == b'_' {
            let mut j = i + 1;
            while j < len
                && (bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'_'
                    || (kind == CodeLang::Nix && bytes[j] == b'-'))
            {
                j += 1;
            }
            let ident = &code[i..j];
            if is_keyword(kind, ident) {
                push_token(&mut out, "tok-kw", ident);
            } else if is_type_or_const(kind, ident) {
                push_token(&mut out, "tok-type", ident);
            } else {
                push_escaped(&mut out, ident);
            }
            i = j;
            continue;
        }

        // Single UTF-8 character fallback
        let ch_len = code[i..].chars().next().map_or(1, char::len_utf8);
        push_escaped(&mut out, &code[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn push_token(out: &mut String, cls: &str, text: &str) {
    let _ = write!(out, r#"<span class="{cls}">"#);
    push_escaped(out, text);
    out.push_str("</span>");
}

fn next_non_ws_is(bytes: &[u8], mut idx: usize, target: u8) -> bool {
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    idx < bytes.len() && bytes[idx] == target
}

fn is_keyword(kind: CodeLang, ident: &str) -> bool {
    match kind {
        CodeLang::Rust => matches!(
            ident,
            "fn" | "let"
                | "mut"
                | "pub"
                | "struct"
                | "enum"
                | "impl"
                | "trait"
                | "for"
                | "while"
                | "loop"
                | "if"
                | "else"
                | "match"
                | "return"
                | "use"
                | "mod"
                | "crate"
                | "const"
                | "static"
                | "type"
                | "where"
                | "async"
                | "await"
                | "move"
                | "ref"
                | "unsafe"
                | "extern"
                | "as"
                | "in"
                | "break"
                | "continue"
        ),
        CodeLang::JsTs => matches!(
            ident,
            "const"
                | "let"
                | "var"
                | "function"
                | "return"
                | "if"
                | "else"
                | "for"
                | "while"
                | "switch"
                | "case"
                | "default"
                | "break"
                | "continue"
                | "class"
                | "extends"
                | "new"
                | "import"
                | "export"
                | "from"
                | "async"
                | "await"
                | "try"
                | "catch"
                | "finally"
                | "throw"
                | "typeof"
                | "interface"
                | "type"
                | "enum"
        ),
        CodeLang::Python => matches!(
            ident,
            "def"
                | "class"
                | "return"
                | "if"
                | "elif"
                | "else"
                | "for"
                | "while"
                | "in"
                | "not"
                | "and"
                | "or"
                | "import"
                | "from"
                | "as"
                | "with"
                | "try"
                | "except"
                | "finally"
                | "raise"
                | "pass"
                | "break"
                | "continue"
                | "lambda"
                | "yield"
                | "async"
                | "await"
        ),
        CodeLang::Bash => matches!(
            ident,
            "if" | "then"
                | "else"
                | "elif"
                | "fi"
                | "for"
                | "while"
                | "do"
                | "done"
                | "case"
                | "esac"
                | "in"
                | "function"
                | "local"
                | "export"
                | "set"
                | "return"
                | "exit"
        ),
        CodeLang::Nix => matches!(
            ident,
            "let" | "in" | "with" | "rec" | "inherit" | "if" | "then" | "else" | "assert" | "or"
        ),
        CodeLang::Json | CodeLang::Diff | CodeLang::Plain => false,
    }
}

fn is_type_or_const(kind: CodeLang, ident: &str) -> bool {
    match kind {
        CodeLang::Rust => matches!(
            ident,
            "true"
                | "false"
                | "self"
                | "Self"
                | "Some"
                | "None"
                | "Ok"
                | "Err"
                | "Option"
                | "Result"
                | "String"
                | "Vec"
                | "BTreeMap"
                | "BTreeSet"
                | "usize"
                | "u64"
                | "u32"
                | "i32"
                | "bool"
                | "str"
        ),
        CodeLang::JsTs => matches!(
            ident,
            "true" | "false" | "null" | "undefined" | "this" | "Promise" | "Uint8Array" | "JSON"
        ),
        CodeLang::Python => matches!(ident, "True" | "False" | "None" | "self"),
        CodeLang::Json => matches!(ident, "true" | "false" | "null"),
        CodeLang::Nix => matches!(ident, "true" | "false" | "null" | "pkgs" | "lib"),
        CodeLang::Bash => matches!(ident, "true" | "false"),
        CodeLang::Diff | CodeLang::Plain => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_code_block_highlights_lines_and_escapes_xss() {
        let md = concat!(
            "```diff\n",
            "--- a/src/app.rs\n",
            "+++ b/src/app.rs\n",
            "@@ -1,3 +1,3 @@\n",
            " fn main() {\n",
            "-    let old = \"<script>alert(1)</script>\";\n",
            "+    let next = \"<img src=x onerror=alert(2)>\";\n",
            " }\n",
            "```"
        );
        let html = render_markdown(md);
        assert!(html.contains(r#"<div class="eps-codeblock is-diff">"#));
        assert!(html.contains(r#"<span class="eps-code-lang">diff</span>"#));
        assert!(html.contains(r#"data-action="copy-text" data-copy-target="code""#));
        assert!(
            html.contains(r#"<span class="eps-diff-line eps-diff-meta">--- a/src/app.rs</span>"#)
        );
        assert!(
            html.contains(r#"<span class="eps-diff-line eps-diff-meta">+++ b/src/app.rs</span>"#)
        );
        assert!(
            html.contains(r#"<span class="eps-diff-line eps-diff-hunk">@@ -1,3 +1,3 @@</span>"#)
        );
        assert!(html.contains(r#"<span class="eps-diff-line eps-diff-del">-    let old = &quot;&lt;script&gt;alert(1)&lt;/script&gt;&quot;;</span>"#));
        assert!(html.contains(r#"<span class="eps-diff-line eps-diff-add">+    let next = &quot;&lt;img src=x onerror=alert(2)&gt;&quot;;</span>"#));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img "));
        assert!(!html.contains("style="));
    }

    #[test]
    fn strip_ansi_removes_csi_osc_charset_and_lone_esc_cleanly() {
        assert_eq!(strip_ansi("plain text 123"), "plain text 123");
        assert_eq!(
            strip_ansi("\x1b[1m\x1b[92mPASS\x1b[0m: cargo test \x1b[38;5;208mok\x1b[m"),
            "PASS: cargo test ok"
        );
        // OSC with BEL and with ST (ESC \)
        assert_eq!(
            strip_ansi(
                "\x1b]0;Window Title\x07hello \x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\"
            ),
            "hello link"
        );
        // Charset designation + lone trailing ESC + UTF-8 preserved (including non-ASCII after ESC '(')
        assert_eq!(strip_ansi("\x1b(B✓ café \x1b[2Kdone\x1b"), "✓ café done");
        assert_eq!(strip_ansi("\x1b(é"), "é");
        assert!(!strip_ansi("\x1b[31merr\x1b[0m").contains('\x1b'));
    }

    #[test]
    fn escape_html_attr_preserves_newlines_and_escapes_quotes() {
        let raw = "line 1 \"quoted\" & <tag>\r\nline 2 'single'";
        assert_eq!(
            escape_html_attr(raw),
            "line 1 &quot;quoted&quot; &amp; &lt;tag&gt;&#13;&#10;line 2 &#39;single&#39;"
        );
    }

    #[test]
    fn render_markdown_memoization_returns_exact_html_and_bounds_cache() {
        let sample = "## Board Report\n\n- **item**: `cargo test`\n";
        let first = render_markdown(sample);
        let second = render_markdown(sample);
        assert_eq!(first, second);
        assert!(first.contains(r#"<h2 class="eps-md-h eps-md-h2">Board Report</h2>"#));

        // Exercise >512 distinct inputs to verify bounded eviction never panics or misreturns.
        for i in 0..600 {
            let input = format!("Post #{i} with `code_{i}`");
            let rendered = render_markdown(&input);
            assert!(rendered.contains(&format!("Post #{i}")));
            assert!(
                rendered.contains(&format!(r#"<code class="eps-inline-code">code_{i}</code>"#))
            );
        }
    }

    #[test]
    fn epsilon_uri_links_render_anti_spoofed_chips_and_degrade_malformed_fail_closed() {
        let oid = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let md = format!(
            concat!(
                "Spoof attempt: [README.md](epsilon://ws/secrets/config.yaml)\n\n",
                "Exact label: [src/lib.rs](epsilon://ws/src/lib.rs)\n\n",
                "Pinned rev: [card.rs](epsilon://ws/crates/epsilon-proto/src/card.rs?rev={oid}#L10-L20)\n\n",
                "Artifact: [Summary](epsilon://artifact/art_7f3a9c21/2?scope=swarm-abc#L5)\n\n",
                "Malformed: [bad](epsilon://ws/../etc/passwd) [upper](EPSILON://ws/src/lib.rs)\n"
            ),
            oid = oid
        );
        let html = render_markdown(&md);

        // ZERO <a href="epsilon://..."> ever emitted
        assert!(
            !html.contains("<a "),
            "epsilon:// must never emit <a>: {html}"
        );
        assert!(!html.contains("href=\"epsilon://"));

        // Anti-spoofing: displays BOTH author label and canonical path + [live]
        assert!(html.contains(
            r#"<button type="button" class="eps-file-chip" data-action="open-file-ref" data-uri="epsilon://ws/secrets/config.yaml" data-title="README.md (secrets/config.yaml)"><span class="eps-file-chip-label">README.md</span><span class="eps-file-chip-path">secrets/config.yaml</span><span class="eps-file-chip-badge">[live]</span></button>"#
        ));

        // Identical label omits duplicate label span
        assert!(html.contains(
            r#"<button type="button" class="eps-file-chip" data-action="open-file-ref" data-uri="epsilon://ws/src/lib.rs" data-title="src/lib.rs"><span class="eps-file-chip-path">src/lib.rs</span><span class="eps-file-chip-badge">[live]</span></button>"#
        ));

        // Pinned workspace rev keeps [live] badge
        assert!(html.contains(&format!(
            r#"data-uri="epsilon://ws/crates/epsilon-proto/src/card.rs?rev={oid}#L10-L20""#
        )));
        assert!(html.contains(
            r#"<span class="eps-file-chip-path">crates/epsilon-proto/src/card.rs:10-20</span><span class="eps-file-chip-badge">[live]</span>"#
        ));

        // Artifact snapshot chip shows [snap]
        assert!(
            html.contains(r#"data-uri="epsilon://artifact/art_7f3a9c21/2?scope=swarm-abc#L5""#)
        );
        assert!(html.contains(
            r#"<span class="eps-file-chip-label">Summary</span><span class="eps-file-chip-path">art_7f3a9c21/2:5</span><span class="eps-file-chip-badge">[snap]</span>"#
        ));

        // Exactly 4 valid chips; malformed & uppercase EPSILON:// degraded to plain text
        assert_eq!(html.matches("<button ").count(), 4);
        assert!(html.contains("[bad](epsilon://ws/../etc/passwd)"));
        assert!(html.contains("[upper](EPSILON://ws/src/lib.rs)"));
    }

    #[test]
    fn is_safe_href_blocks_loopback_private_obfuscated_and_unsafe_schemes() {
        for safe in [
            "https://example.com/docs",
            "https://EXAMPLE.COM:8443/path?a=1#frag",
            "http://docs.rs/serde",
            "https://1.1.1.1/dns-query",
            "https://[2606:4700:4700::1111]/",
            "https://xn--bcher-kva.example/docs",
            "mailto:user@example.com",
        ] {
            assert!(is_safe_href(safe), "expected safe href: {safe}");
        }

        for blocked in [
            // Non-ASCII UTS #46 / IDNA loopback normalization bypass vectors (GAP-4)
            "http://127\u{3002}0\u{3002}0\u{3002}1:7878/",
            "http://\u{FF4C}\u{FF4F}\u{FF43}\u{FF41}\u{FF4C}\u{FF48}\u{FF4F}\u{FF53}\u{FF54}:7878/",
            "http://\u{FF11}\u{FF12}\u{FF17}.\u{FF10}.\u{FF10}.\u{FF11}:7878/",
            "http://\u{2460}\u{2461}\u{2466}.0.0.1/",
            // Unsafe schemes
            "epsilon://ws/src/lib.rs",
            "EPSILON://artifact/art_12345678",
            "javascript:alert(1)",
            "data:text/html,<script>1</script>",
            "file:///etc/passwd",
            "vbscript:msgbox(1)",
            "elisp:(delete-file \"x\")",
            "shell:rm -rf /",
            // Loopback & localhost
            "http://localhost/admin",
            "https://LOCALHOST:3000/",
            "http://localhost./",
            "http://preview.localhost/x",
            "https://sub.preview.localhost:8080/y",
            "http://127.0.0.1/",
            "https://127.0.0.1:8080/api",
            "http://127.1.2.3/",
            "http://0.0.0.0/",
            "http://0.1.2.3/",
            // Obfuscated numeric IPv4
            "http://0x7f000001/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://0/",
            // IPv6 loopback / unspecified / mapped / link-local / ULA
            "http://[::1]/",
            "https://[::1]:8080/",
            "http://[0:0:0:0:0:0:0:1]/",
            "http://[::]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[::ffff:0:0]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456:789a::1]/",
            // RFC 1918 & link-local IPv4
            "http://10.0.0.1/",
            "https://172.16.0.1/",
            "http://172.31.255.254/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            // Userinfo spoofing & percent-encoded hosts & BiDi
            "http://example.com@127.0.0.1/",
            "https://user:pass@example.com/",
            "http://%31%32%37.0.0.1/",
            "https://example.com/\u{202E}evil",
            "https://example.com\\@127.0.0.1",
            "mailto:@",
            "mailto:nobody",
        ] {
            assert!(!is_safe_href(blocked), "expected blocked href: {blocked}");
        }
    }

    #[test]
    fn bidi_trojan_source_controls_are_neutralized_in_body_and_attributes() {
        let controls = [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{061C}',
        ];
        let mut input = String::from("access ");
        for ch in controls {
            input.push(ch);
        }
        input.push_str(" check");

        let md_html = render_markdown(&input);
        for ch in controls {
            assert!(
                !md_html.contains(ch),
                "raw BiDi U+{:04X} leaked into markdown HTML",
                ch as u32
            );
            let marker = format!(
                r#"<span class="eps-bidi-warn" title="Unicode BiDi control neutralized">[U+{:04X}]</span>"#,
                ch as u32
            );
            assert!(md_html.contains(&marker), "missing marker {marker}");
        }

        // Attribute escaping uses plain [U+XXXX] with zero nested <span> tags
        let mut attr_out = String::new();
        push_escaped_attr(&mut attr_out, "a\u{202E}\"b<c>");
        assert_eq!(attr_out, "a[U+202E]&quot;b&lt;c&gt;");
        assert!(!attr_out.contains('\u{202E}'));
        assert!(!attr_out.contains("<span"));

        // escape_html and escape_html_attr are also attribute-safe with BiDi neutralized
        assert_eq!(escape_html("x\u{202E}y"), "x[U+202E]y");
        assert_eq!(escape_html_attr("x\u{2066}\ny"), "x[U+2066]&#10;y");
    }

    #[test]
    fn build_safe_image_data_uri_verifies_raster_magic_bytes_fail_closed() {
        // Valid magic headers for all 4 allowlisted raster formats
        assert_eq!(
            build_safe_image_data_uri("image/png", "iVBORw0KGgo=").as_deref(),
            Some("data:image/png;base64,iVBORw0KGgo=")
        );
        assert_eq!(
            build_safe_image_data_uri("image/jpeg", "/9j/4AAQ").as_deref(),
            Some("data:image/jpeg;base64,/9j/4AAQ")
        );
        assert_eq!(
            build_safe_image_data_uri("image/gif", "R0lGODdh").as_deref(),
            Some("data:image/gif;base64,R0lGODdh")
        );
        assert_eq!(
            build_safe_image_data_uri("image/gif", "R0lGODlh").as_deref(),
            Some("data:image/gif;base64,R0lGODlh")
        );
        // RIFF\x24\x00\x00\x00WEBPVP8 (16 bytes -> 24 base64 chars)
        let webp_b64 = epsilon_crypto::encode_base64(b"RIFF\x24\x00\x00\x00WEBPVP8 ");
        assert!(build_safe_image_data_uri("image/webp", &webp_b64).is_some());

        // Truncated 6-byte PNG header rejected
        assert!(build_safe_image_data_uri("image/png", "iVBORw0K").is_none());
        // SVG disguised as image/png rejected
        let svg_b64 = epsilon_crypto::encode_base64(b"<svg onload=alert(1)></svg>");
        assert!(build_safe_image_data_uri("image/png", &svg_b64).is_none());
        assert!(build_safe_image_data_uri("image/svg+xml", &svg_b64).is_none());
        // HTML disguised as image/jpeg rejected
        let html_b64 = epsilon_crypto::encode_base64(b"<html><script>alert(1)</script></html>");
        assert!(build_safe_image_data_uri("image/jpeg", &html_b64).is_none());
        // PNG bytes disguised as image/jpeg rejected
        assert!(build_safe_image_data_uri("image/jpeg", "iVBORw0KGgo=").is_none());
        // RIFF without WEBP (e.g. WAV) rejected
        let wav_b64 = epsilon_crypto::encode_base64(b"RIFF\x24\x00\x00\x00WAVEfmt ");
        assert!(build_safe_image_data_uri("image/webp", &wav_b64).is_none());
    }

    #[test]
    fn table_escaped_pipe_preserves_literal_pipe_and_trailing_pass_column() {
        let md = "| Gate | Pattern | Verdict |\n| --- | --- | --- |\n| Pipe | `a \\| b` | PASS |\n";
        let html = render_markdown(md);
        assert!(html.contains("<td>PASS</td>"), "missing PASS cell: {html}");
        assert!(html.contains("a | b"), "missing unescaped pipe: {html}");
    }

    #[test]
    fn ordered_list_nests_indented_child_lists_inside_parent_li() {
        let md = "1. Outer\n   - Inner A\n   - Inner B\n2. Second\n";
        let html = render_markdown(md);
        assert!(
            html.contains(r#"<li>Outer<ul class="eps-md-ul"><li>Inner A</li><li>Inner B</li></ul></li><li>Second</li>"#),
            "unexpected nested list HTML: {html}"
        );
    }
}
