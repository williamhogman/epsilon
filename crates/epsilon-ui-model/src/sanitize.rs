//! Pure-Rust deterministic sanitization, safe raster data URI construction,
//! safe hyperlink validation, and UTC calendar/duration formatting (`GAP-4`, ADR 0011).

use std::net::{Ipv4Addr, Ipv6Addr};

/// Maximum decoded/base64 size permitted for inline raster images (4 MiB base64).
pub const MAX_INLINE_IMAGE_BASE64_BYTES: usize = 4 * 1024 * 1024;

/// Maximum byte length permitted for hyperlink targets.
const MAX_HREF_BYTES: usize = 2048;

/// Return `true` if `ch` is a Unicode BiDi or invisible formatting control character.
pub fn is_bidi_control(ch: char) -> bool {
    epsilon_proto::is_forbidden_bidi_or_invisible(ch)
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 0
        || a == 127
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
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
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(v4);
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    false
}

fn is_valid_http_host(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return false;
    }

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

    let host = host_raw.strip_suffix('.').unwrap_or(host_raw);
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }

    if host == "localhost"
        || host.ends_with(".localhost")
        || host == "localhost.localdomain"
        || host.ends_with(".localhost.localdomain")
    {
        return false;
    }

    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return !is_blocked_ipv4(v4);
    }

    let last_label = host.rsplit('.').next().unwrap_or("");
    let is_numeric_label = !last_label.is_empty()
        && (last_label.bytes().all(|b| b.is_ascii_digit())
            || last_label
                .strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())));
    if is_numeric_label {
        return false;
    }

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
    if trimmed.is_empty() || trimmed.len() > MAX_HREF_BYTES {
        return false;
    }
    if trimmed.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || b == b'"' || b == b'\'' || b == b'<' || b == b'>' || b == b'\\'
    }) {
        return false;
    }
    if trimmed.chars().any(is_bidi_control) {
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

/// Normalize and allowlist a safe raster MIME type for inline image previews.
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

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Pure-Rust standard base64 decoder (zero external deps, ADR 0025).
pub fn decode_base64(raw: &str) -> Result<Vec<u8>, &'static str> {
    let clean: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = b64_val(chunk[0]).ok_or("invalid base64 byte")?;
        let b = b64_val(chunk[1]).ok_or("invalid base64 byte")?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2]).ok_or("invalid base64 byte")?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3]).ok_or("invalid base64 byte")?;
                out.push((c << 6) | d);
            } else if !is_last {
                return Err("misplaced base64 padding");
            }
        } else if chunk[3] != b'=' || !is_last {
            return Err("invalid base64 padding");
        }
    }
    Ok(out)
}

/// Pure-Rust standard base64 encoder (zero external deps, ADR 0025).
pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64_prefix(clean: &str) -> Option<Vec<u8>> {
    decode_base64(clean).ok()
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
    let header = decode_base64_prefix(&clean_b64[..prefix_len])?;
    if !matches_raster_magic(safe_mime, &header) {
        return None;
    }
    Some(format!("data:{safe_mime};base64,{clean_b64}"))
}

/// Howard Hinnant's proleptic Gregorian algorithm converting Unix epoch days to `(year, month, day)`.
pub fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Format a millisecond duration cleanly (`0s`, `450ms`, `1.5s`, `30s`, `5m`, `1m 30s`, `2h`).
pub fn format_duration_ms(ms: u64) -> String {
    if ms == 0 {
        return "0s".to_owned();
    }
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    let total_secs = ms / 1_000;
    let rem_ms = ms % 1_000;
    if total_secs < 60 {
        if rem_ms == 0 {
            format!("{total_secs}s")
        } else {
            format!("{:.1}s", ms as f64 / 1_000.0)
        }
    } else if total_secs < 3_600 {
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        if secs == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {secs}s")
        }
    } else {
        let hours = total_secs / 3_600;
        let mins = (total_secs % 3_600) / 60;
        let secs = total_secs % 60;
        if mins == 0 && secs == 0 {
            format!("{hours}h")
        } else if secs == 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h {mins}m {secs}s")
        }
    }
}

/// Format a millisecond timestamp deterministically without wall-clock dependencies:
/// epoch values (`>= 2000-01-01 UTC`) format as `YYYY-MM-DD HH:MM:SS UTC`;
/// smaller synthetic monotonic test values render as `<ms> ms`.
pub fn format_timestamp_ms(ms: u64) -> String {
    const Y2K_MS: u64 = 946_684_800_000;
    if ms < Y2K_MS {
        return format!("{ms} ms");
    }
    let total_secs = (ms / 1_000) as i64;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Return `true` if `s` looks like a raw 32+ char hex peer/node identifier (to avoid displaying raw hashes as labels).
pub fn is_raw_hex_id(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Sanitize a human display label: strips control/BiDi chars and never leaks raw 32+ char hex
/// PeerIds or Unix socket paths into navigation surfaces (`[D72]`).
pub fn sanitize_human_label(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_control(*c))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty()
        || is_raw_hex_id(trimmed)
        || trimmed.starts_with('/')
        || trimmed.ends_with(".sock")
    {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}
