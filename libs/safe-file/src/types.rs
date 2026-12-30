//! Pure, deterministic file-slice DTOs, path validators, SHA-256 digest helpers, and bounded
//! table-preview slicing primitives.
//!
//! Zero OS or network I/O, zero `unsafe`, `wasm32-unknown-unknown`-clean.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Maximum UTF-8 byte length for a single artifact filename / path segment.
pub const MAX_ARTIFACT_FILENAME_BYTES: usize = 255;
/// Maximum raw chunk size for `artifact.read` / `file.read` / `artifact.put_chunk` (1 MiB).
pub const MAX_PRESENTATION_CHUNK_BYTES: usize = 1024 * 1024;
/// Maximum byte length of a validated presentation relative path.
pub const MAX_PRESENTATION_REL_PATH_BYTES: usize = 4096;
/// Maximum segment depth of a validated presentation relative path.
pub const MAX_PRESENTATION_PATH_DEPTH: usize = 64;
/// Maximum line span returned by a single line-slice read.
pub const MAX_FILE_READ_LINES: u32 = 1000;
/// Maximum raw bytes returned by a single line-slice read.
pub const MAX_FILE_READ_LINE_BYTES: usize = 512 * 1024;

/// Returns `true` iff `c` is a Unicode BiDi control or invisible format character
/// blocked to prevent Trojan Source (CVE-2021-42574) and path spoofing.
pub const fn is_forbidden_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{FEFF}'
            | '\u{200B}'..='\u{200D}'
    )
}

/// Returns `true` iff `segment` (case-insensitively, ignoring any extension after the first `.`)
/// matches a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Strict fail-closed validation of a workspace-relative presentation path.
///
/// Enforces all transfer path invariants (non-empty, relative, no `\`, no `:`, no NUL/control,
/// no leading `/`, no empty segments, no `.`/`..`, no leading `-` on any segment) plus:
/// - max byte length [`MAX_PRESENTATION_REL_PATH_BYTES`] (`4096`),
/// - max segment length [`MAX_ARTIFACT_FILENAME_BYTES`] (`255`),
/// - max segment depth [`MAX_PRESENTATION_PATH_DEPTH`] (`64`),
/// - zero Unicode BiDi or zero-width invisible characters,
/// - zero Windows reserved device names,
/// - zero trailing `.` or `' '` on any segment.
pub fn validate_presentation_rel_path(rel_path: &str) -> Result<(), String> {
    if rel_path.is_empty() {
        return Err("presentation rel_path must not be empty".to_owned());
    }
    if rel_path.len() > MAX_PRESENTATION_REL_PATH_BYTES {
        return Err(format!(
            "presentation rel_path exceeds max {MAX_PRESENTATION_REL_PATH_BYTES} bytes"
        ));
    }
    if rel_path
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_forbidden_bidi_or_invisible(c))
    {
        return Err(
            "presentation rel_path contains NUL, control, BiDi, or invisible characters".to_owned(),
        );
    }
    if rel_path.contains('\\') {
        return Err(format!(
            "presentation rel_path '{rel_path}' must not contain backslashes"
        ));
    }
    if rel_path.contains(':') {
        return Err(format!(
            "presentation rel_path '{rel_path}' must not contain colons"
        ));
    }
    if rel_path.starts_with('/') {
        return Err(format!(
            "presentation rel_path '{rel_path}' must be relative, not absolute"
        ));
    }
    let mut depth = 0usize;
    for segment in rel_path.split('/') {
        depth += 1;
        if depth > MAX_PRESENTATION_PATH_DEPTH {
            return Err(format!(
                "presentation rel_path exceeds max depth {MAX_PRESENTATION_PATH_DEPTH}"
            ));
        }
        if segment.is_empty() {
            return Err(format!(
                "presentation rel_path '{rel_path}' contains empty path segment"
            ));
        }
        if segment.len() > MAX_ARTIFACT_FILENAME_BYTES {
            return Err(format!(
                "presentation rel_path segment exceeds max {MAX_ARTIFACT_FILENAME_BYTES} bytes"
            ));
        }
        if segment == "." || segment == ".." {
            return Err(format!(
                "presentation rel_path '{rel_path}' must not contain '.' or '..' segments"
            ));
        }
        if segment.starts_with('-') {
            return Err(format!(
                "presentation rel_path segment '{segment}' must not start with '-'"
            ));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(format!(
                "presentation rel_path segment '{segment}' must not end with '.' or space"
            ));
        }
        if is_windows_reserved_name(segment) {
            return Err(format!(
                "presentation rel_path segment '{segment}' is a reserved OS device name"
            ));
        }
    }
    Ok(())
}

/// Returns `true` iff `raw` is a 40-char (SHA-1) or 64-char (SHA-256) lowercase hex Git OID.
pub fn is_valid_git_oid(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64)
        && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validated 64-char lowercase hex SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sha256Digest(pub String);

impl Sha256Digest {
    pub fn is_valid(raw: &str) -> bool {
        raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if !Self::is_valid(&s) {
            return Err(format!(
                "invalid sha256 digest '{s}': expected 64 lowercase hex chars"
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Short 6-hex prefix used in compact UI provenance pills (`[snap · 8a3f1c]`).
    pub fn short_prefix(&self) -> &str {
        self.0.get(0..6).unwrap_or(&self.0)
    }

    pub fn fanout_prefix(&self) -> Result<(&str, &str), String> {
        if !Self::is_valid(&self.0) {
            return Err("invalid sha256 digest".to_owned());
        }
        Ok((&self.0[0..2], &self.0[2..4]))
    }

    pub fn validate(&self) -> Result<(), String> {
        if !Self::is_valid(&self.0) {
            return Err(format!(
                "invalid sha256 digest '{}': expected 64 lowercase hex chars",
                self.0
            ));
        }
        Ok(())
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&(self.0.len() as u64).to_be_bytes());
        buf.extend_from_slice(self.0.as_bytes());
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Slice specifier for bounded file / artifact reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "slice_kind", rename_all = "snake_case")]
pub enum ArtifactReadSlice {
    Bytes { offset: u64, max_bytes: usize },
    Lines { start_line: u32, end_line: u32 },
    TablePreview { max_rows: u32, max_cols: u32 },
}

// ---------------------------------------------------------------------------
// Self-Contained FIPS 180-4 Incremental SHA-256 Hasher (Zero Extra Dependencies)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Incremental FIPS 180-4 SHA-256 hasher (`O(1)` RAM for arbitrarily large blobs).
#[derive(Debug, Clone)]
pub struct IncrementalSha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for IncrementalSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl IncrementalSha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    /// One-shot lowercase hex SHA-256 helper.
    pub fn hash_hex(data: &[u8]) -> String {
        let mut h = Self::new();
        h.update(data);
        h.finalize_hex()
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = (self.total_bytes as u128).wrapping_mul(8) as u64;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf.fill(0);
            self.buf_len = 0;
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let final_block = self.buf;
        self.compress(&final_block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        let digest = self.finalize();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in digest {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// Extract a bounded CSV/TSV table preview from a raw prefix buffer.
pub fn extract_table_preview_from_bytes(
    raw: &[u8],
    max_rows: u32,
    max_cols: u32,
    source_truncated: bool,
) -> (Vec<u8>, bool, Option<u32>) {
    let row_cap = max_rows.clamp(1, MAX_FILE_READ_LINES) as usize;
    let col_cap = max_cols.clamp(1, 256) as usize;

    let text = String::from_utf8_lossy(raw);
    let first_line = text.lines().next().unwrap_or("");
    let delimiter = if first_line.contains('\t') && !first_line.contains(',') {
        '\t'
    } else {
        ','
    };

    let mut out = String::new();
    let mut rows_written = 0usize;
    let mut total_rows = 0u32;
    let mut truncated = source_truncated;

    for line in text.lines() {
        total_rows = total_rows.saturating_add(1);
        if rows_written >= row_cap {
            truncated = true;
            continue;
        }
        let mut cols = 0usize;
        let mut in_quotes = false;
        let mut end_idx = line.len();
        let chars: Vec<(usize, char)> = line.char_indices().collect();
        let mut idx = 0usize;
        while idx < chars.len() {
            let (byte_i, ch) = chars[idx];
            if ch == '"' {
                if in_quotes && idx + 1 < chars.len() && chars[idx + 1].1 == '"' {
                    idx += 2;
                    continue;
                }
                in_quotes = !in_quotes;
            } else if ch == delimiter && !in_quotes {
                cols += 1;
                if cols >= col_cap {
                    end_idx = byte_i;
                    truncated = true;
                    break;
                }
            }
            idx += 1;
        }
        let slice = &line[..end_idx];
        if out.len() + slice.len() + 1 > MAX_FILE_READ_LINE_BYTES {
            truncated = true;
            break;
        }
        out.push_str(slice);
        out.push('\n');
        rows_written += 1;
    }

    let total_lines = if source_truncated {
        None
    } else {
        Some(total_rows)
    };
    (out.into_bytes(), !truncated, total_lines)
}
