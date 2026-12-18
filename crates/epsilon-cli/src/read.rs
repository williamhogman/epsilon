//! Deterministic code reading & structured inspection CLI (`epsilon read`).
//!
//! Stays strictly inside epsilon's 2-tool core (`bash` + `view_image`, `[D17]`, ADR 0003) by
//! providing an ultra-fast, zero-external-dependency subcommand for line slicing, canonical
//! hashline tagging (shared bit-for-bit with `epsilon patch`), structural outlines, enclosing
//! block extraction (`--around`), smart progressive defaults, and binary/image fail-closed guards.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use clap::Args;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default line threshold before smart progressive auto-outline activates.
pub const DEFAULT_MAX_LINES: usize = 250;
/// Default line bound for `--around <LINE>` enclosing block extraction.
pub const DEFAULT_AROUND_MAX_LINES: usize = 200;
/// Default byte threshold before smart progressive auto-outline activates.
pub const DEFAULT_MAX_BYTES: usize = 16_384;
/// Default byte cap when explicit `--lines` / inline ranges are requested.
pub const DEFAULT_EXPLICIT_LINES_MAX_BYTES: usize = 32_768;
/// Number of leading lines emitted in the smart progressive preview.
pub const PROGRESSIVE_PREVIEW_LINES: usize = 40;
/// Maximum number of outline entries emitted in smart progressive mode before capping.
const PROGRESSIVE_OUTLINE_CAP: usize = 80;
/// Per-line character cap in non-raw modes to protect context against minified files.
pub const MAX_LINE_CHARS: usize = 1_000;
/// Maximum characters rendered for a single outline entry signature.
const MAX_OUTLINE_SIGNATURE_CHARS: usize = 120;
/// Number of leading bytes inspected for image magic headers and NUL bytes.
const BINARY_SNIFF_BYTES: usize = 8_192;

const READ_AFTER_HELP: &str = "\
Examples:
  Small file or smart progressive preview (auto-outline + first 40 lines for large files):
    epsilon read crates/epsilon-cli/src/read.rs

  Line slices (inline multi-range or --lines / -r):
    epsilon read src/lib.rs:1-40,210-260
    epsilon read src/lib.rs --lines 10:50 --hashline
    epsilon read src/lib.rs -r -20:

  Structural outline & enclosing block extraction:
    epsilon read src/lib.rs --outline
    epsilon read src/lib.rs --around 142 --hashline

  Raw unmodified output or machine-readable JSON:
    epsilon read data.json --raw
    epsilon read src/lib.rs --lines 1:20 --json";

/// CLI arguments for `epsilon read [OPTIONS] <PATHS>...`.
#[derive(Debug, Clone, Args)]
#[command(after_help = READ_AFTER_HELP)]
pub struct ReadArgs {
    /// File path(s) to inspect. Supports inline range shorthand like `path.rs:1-40`,
    /// `path.rs:1:40`, or multi-range `path.rs:1-40,210-260`.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<String>,

    /// Explicit 1-based inclusive line range(s): `A:B`, `A-B`, `A:`, `:B`, `-N:`, or `A`
    /// (comma-separated and/or repeatable).
    #[arg(
        long = "lines",
        short = 'r',
        value_name = "SPEC",
        allow_hyphen_values = true
    )]
    pub lines: Vec<String>,

    /// Prefix every line with `<line>:<2-char-hash>|` matching `epsilon patch` hashline anchors.
    #[arg(long = "hashline", short = 'H')]
    pub hashline: bool,

    /// Emit compact structural outline with 1-based `[Lstart-Lend]` line spans.
    #[arg(long = "outline", short = 'O')]
    pub outline: bool,

    /// Extract the enclosing structural block (fn/struct/impl/class/heading) around 1-based `<LINE>`.
    #[arg(long = "around", value_name = "LINE")]
    pub around: Option<usize>,

    /// Maximum lines for progressive auto-outline threshold (default 250) or `--around` bound (default 200).
    #[arg(long = "max-lines", value_name = "N")]
    pub max_lines: Option<usize>,

    /// Maximum bytes before progressive outline (default 16384) or explicit `--lines` truncation (default 32768).
    #[arg(long = "max-bytes", value_name = "N")]
    pub max_bytes: Option<usize>,

    /// Print raw unmodified lines (no line numbers, no per-line truncation, no auto-outline cap).
    #[arg(long = "raw")]
    pub raw: bool,

    /// Emit machine-readable JSON output.
    #[arg(long = "json")]
    pub json: bool,
}

/// Deterministic fail-closed error surface for `epsilon read`.
#[derive(Debug, Error)]
pub enum ReadError {
    #[error("file not found: '{path}'")]
    NotFound { path: String },

    #[error("'{path}' is a directory")]
    IsDirectory { path: String },

    #[error("image file '{path}' ({format}, {size} bytes); use `view_image` to inspect images")]
    ImageFile {
        path: String,
        format: &'static str,
        size: u64,
    },

    #[error("'{path}': binary file ({size} bytes); refusing to dump raw bytes")]
    BinaryFile { path: String, size: u64 },

    #[error("invalid line range '{spec}': {reason}")]
    InvalidRange { spec: String, reason: String },

    #[error("invalid arguments: {0}")]
    Usage(String),

    #[error("failed to read '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("failed to write output: {0}")]
    Stdout(#[source] io::Error),

    #[error("failed to serialize JSON output: {0}")]
    Json(#[from] serde_json::Error),
}

/// Canonical deterministic 2-char lowercase hex hashline tag (FNV-1a 32-bit XOR-folded over `line.trim()`).
/// Shared contract between `epsilon read --hashline` and `epsilon patch` hashline anchors.
pub fn compute_hashline_tag(line: &str) -> String {
    let trimmed = line.trim();
    let mut hash: u32 = 0x811c_9dc5;
    for byte in trimmed.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!(
        "{:02x}",
        (hash ^ (hash >> 8) ^ (hash >> 16) ^ (hash >> 24)) & 0xff
    )
}

/// Parsed 1-based line range specification prior to clamping against a file's line count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineRangeSpec {
    /// `A:B` or `A-B` (1-based inclusive, `start >= 1`, `start <= end`).
    StartEnd(usize, usize),
    /// `A:` (1-based `start >= 1` through EOF).
    ToEnd(usize),
    /// `:B` (line 1 through `end >= 1`).
    FromStart(usize),
    /// `-N:` (last `n >= 1` lines of the file).
    Tail(usize),
    /// `A` (single 1-based line `line >= 1`).
    Single(usize),
}

/// A structural outline item extracted deterministically from a source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlineEntry {
    pub kind: String,
    pub signature: String,
    pub start_line: usize,
    pub end_line: usize,
    pub depth: usize,
}

/// Machine-readable JSON output for `epsilon read --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadJsonOutput {
    pub files: Vec<FileReadJson>,
}

/// Machine-readable per-file inspection payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadJson {
    pub path: String,
    pub total_lines: usize,
    pub total_bytes: u64,
    pub mode: String,
    pub truncated: bool,
    pub ranges: Vec<[usize; 2]>,
    pub outline: Vec<OutlineEntry>,
    pub lines: Vec<RenderedLineJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer: Option<String>,
}

/// Machine-readable line record emitted inside `FileReadJson::lines`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedLineJson {
    pub line: usize,
    pub hash: String,
    pub text: String,
}

/// Internal per-file result carrying both rendered text and structured JSON metadata.
struct FileReadResult {
    display_path: String,
    total_lines: usize,
    text_body: String,
    json: FileReadJson,
}

/// Run `epsilon read` and write formatted output directly to stdout.
pub fn run_read_command(args: ReadArgs) -> Result<(), ReadError> {
    let rendered = execute_read(&args)?;
    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout.write_all(rendered.as_bytes()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(ReadError::Stdout(err));
    }
    Ok(())
}

/// Execute `epsilon read` and return the complete rendered output (text or JSON).
pub fn execute_read(args: &ReadArgs) -> Result<String, ReadError> {
    validate_args(args)?;

    let cli_ranges = parse_all_line_specs(&args.lines)?;
    let mut results = Vec::with_capacity(args.paths.len());

    for raw_arg in &args.paths {
        let (path, inline_ranges) = split_path_and_inline_range(raw_arg)?;
        let mut combined_ranges = inline_ranges;
        combined_ranges.extend(cli_ranges.iter().copied());

        if !combined_ranges.is_empty() && args.outline {
            return Err(ReadError::Usage(
                "cannot combine --outline with --lines or inline path line ranges".to_string(),
            ));
        }
        if !combined_ranges.is_empty() && args.around.is_some() {
            return Err(ReadError::Usage(
                "cannot combine --around with --lines or inline path line ranges".to_string(),
            ));
        }

        let res = read_single_file(&path, &combined_ranges, args)?;
        results.push(res);
    }

    if args.json {
        let payload = ReadJsonOutput {
            files: results.into_iter().map(|r| r.json).collect(),
        };
        let mut out = serde_json::to_string_pretty(&payload)?;
        out.push('\n');
        return Ok(out);
    }

    if results.len() == 1 {
        return Ok(results.remove(0).text_body);
    }

    let mut combined = String::new();
    for (idx, res) in results.iter().enumerate() {
        if idx > 0 {
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push('\n');
        }
        combined.push_str(&format!(
            "==> {} ({} lines) <==\n",
            res.display_path, res.total_lines
        ));
        combined.push_str(&res.text_body);
    }
    Ok(combined)
}

fn validate_args(args: &ReadArgs) -> Result<(), ReadError> {
    if args.paths.is_empty() {
        return Err(ReadError::Usage(
            "at least one file path is required".to_string(),
        ));
    }
    if args.raw && args.hashline {
        return Err(ReadError::Usage(
            "cannot combine --raw with --hashline".to_string(),
        ));
    }
    if args.raw && args.outline {
        return Err(ReadError::Usage(
            "cannot combine --raw with --outline".to_string(),
        ));
    }
    if args.outline && args.around.is_some() {
        return Err(ReadError::Usage(
            "cannot combine --outline with --around".to_string(),
        ));
    }
    if args.around == Some(0) {
        return Err(ReadError::Usage(
            "--around line number must be >= 1 (1-based)".to_string(),
        ));
    }
    if args.max_lines == Some(0) {
        return Err(ReadError::Usage("--max-lines must be >= 1".to_string()));
    }
    if args.max_bytes == Some(0) {
        return Err(ReadError::Usage("--max-bytes must be >= 1".to_string()));
    }
    Ok(())
}

/// Parse a slice of `--lines` / `-r` flag arguments (each may be comma-separated).
pub fn parse_all_line_specs(specs: &[String]) -> Result<Vec<LineRangeSpec>, ReadError> {
    let mut out = Vec::new();
    for spec in specs {
        out.extend(parse_range_specs(spec)?);
    }
    Ok(out)
}

/// Parse a comma-separated line range specification like `1-40,210-260`, `1:10`, `5:`, `:10`, `-20:`, or `7`.
pub fn parse_range_specs(spec: &str) -> Result<Vec<LineRangeSpec>, ReadError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ReadError::InvalidRange {
            spec: spec.to_string(),
            reason: "empty range specification".to_string(),
        });
    }
    let mut ranges = Vec::new();
    for part in trimmed.split(',') {
        ranges.push(parse_single_range_spec(part.trim())?);
    }
    Ok(ranges)
}

fn parse_single_range_spec(tok: &str) -> Result<LineRangeSpec, ReadError> {
    if tok.is_empty() {
        return Err(ReadError::InvalidRange {
            spec: tok.to_string(),
            reason: "empty range element".to_string(),
        });
    }

    // `-N:` -> last N lines
    if let Some(rest) = tok.strip_prefix('-') {
        let Some(num_str) = rest.strip_suffix(':') else {
            return Err(ReadError::InvalidRange {
                spec: tok.to_string(),
                reason: "tail range must use `-N:` format (e.g. `-20:`)".to_string(),
            });
        };
        let n = parse_positive_line_number(num_str, tok)?;
        return Ok(LineRangeSpec::Tail(n));
    }

    // `A:B`, `A:`, `:B`
    if let Some((left, right)) = tok.split_once(':') {
        if right.contains(':') {
            return Err(ReadError::InvalidRange {
                spec: tok.to_string(),
                reason: "too many `:` separators".to_string(),
            });
        }
        return match (left.is_empty(), right.is_empty()) {
            (true, true) => Err(ReadError::InvalidRange {
                spec: tok.to_string(),
                reason: "range `:` requires a start or end line number".to_string(),
            }),
            (true, false) => {
                let b = parse_positive_line_number(right, tok)?;
                Ok(LineRangeSpec::FromStart(b))
            }
            (false, true) => {
                let a = parse_positive_line_number(left, tok)?;
                Ok(LineRangeSpec::ToEnd(a))
            }
            (false, false) => {
                let a = parse_positive_line_number(left, tok)?;
                let b = parse_positive_line_number(right, tok)?;
                if a > b {
                    return Err(ReadError::InvalidRange {
                        spec: tok.to_string(),
                        reason: format!("start line {a} is greater than end line {b}"),
                    });
                }
                Ok(LineRangeSpec::StartEnd(a, b))
            }
        };
    }

    // `A-B`
    if let Some((left, right)) = tok.split_once('-') {
        if left.is_empty() || right.is_empty() || right.contains('-') {
            return Err(ReadError::InvalidRange {
                spec: tok.to_string(),
                reason: "expected `A-B` with positive 1-based line numbers".to_string(),
            });
        }
        let a = parse_positive_line_number(left, tok)?;
        let b = parse_positive_line_number(right, tok)?;
        if a > b {
            return Err(ReadError::InvalidRange {
                spec: tok.to_string(),
                reason: format!("start line {a} is greater than end line {b}"),
            });
        }
        return Ok(LineRangeSpec::StartEnd(a, b));
    }

    // `A`
    let line = parse_positive_line_number(tok, tok)?;
    Ok(LineRangeSpec::Single(line))
}

fn parse_positive_line_number(raw: &str, full_spec: &str) -> Result<usize, ReadError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ReadError::InvalidRange {
            spec: full_spec.to_string(),
            reason: format!("'{raw}' is not a positive integer line number"),
        });
    }
    let val = raw.parse::<usize>().map_err(|_| ReadError::InvalidRange {
        spec: full_spec.to_string(),
        reason: format!("'{raw}' overflows line number range"),
    })?;
    if val == 0 {
        return Err(ReadError::InvalidRange {
            spec: full_spec.to_string(),
            reason: "line numbers are 1-based and must be >= 1".to_string(),
        });
    }
    Ok(val)
}

/// Split an argument like `path.rs:1-40,210-260` or `path.rs:1:40` into `(path, inline_ranges)`.
///
/// Only splits when the full argument is NOT itself an existing path on disk. When a prefix
/// before `:` exists on disk, its suffix is validated as a range spec (failing closed on inverted
/// or malformed inline ranges like `path.rs:10-5`). When neither prefix nor full path exists on
/// disk, splits at the leftmost valid range suffix (so `missing.rs:1:40` yields `missing.rs`).
pub fn split_path_and_inline_range(raw: &str) -> Result<(PathBuf, Vec<LineRangeSpec>), ReadError> {
    if Path::new(raw).exists() {
        return Ok((PathBuf::from(raw), Vec::new()));
    }

    let candidate_colons: Vec<usize> = raw
        .match_indices(':')
        .filter_map(|(idx, _)| {
            if idx == 0 {
                return None;
            }
            let suffix = &raw[idx + 1..];
            if suffix.is_empty() || suffix.contains('/') || suffix.contains('\\') {
                return None;
            }
            Some(idx)
        })
        .collect();

    if candidate_colons.is_empty() {
        return Ok((PathBuf::from(raw), Vec::new()));
    }

    // Prefer the longest existing prefix on disk (rightmost colon whose prefix exists).
    // If the prefix exists, fail closed if the trailing range suffix is invalid.
    for &idx in candidate_colons.iter().rev() {
        let prefix = &raw[..idx];
        let suffix = &raw[idx + 1..];
        if Path::new(prefix).exists() {
            let ranges = parse_range_specs(suffix)?;
            return Ok((PathBuf::from(prefix), ranges));
        }
    }

    // No prefix exists on disk (e.g., pure parsing tests or missing file with range shorthand):
    // choose the leftmost colon whose suffix parses cleanly as a valid range spec so
    // `missing.rs:1:40` splits into `missing.rs` + `1:40` rather than `missing.rs:1` + `40`.
    for &idx in &candidate_colons {
        let prefix = &raw[..idx];
        let suffix = &raw[idx + 1..];
        if let Ok(ranges) = parse_range_specs(suffix) {
            return Ok((PathBuf::from(prefix), ranges));
        }
    }

    Ok((PathBuf::from(raw), Vec::new()))
}

/// Detect common image magic headers from leading file bytes.
pub fn detect_image_format(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"\x89PNG") {
        return Some("PNG");
    }
    if head.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("JPEG");
    }
    if head.starts_with(b"GIF8") {
        return Some("GIF");
    }
    if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some("WebP");
    }
    None
}

/// Inspect file metadata and leading 8 KiB to fail closed on missing files, directories,
/// images, and binary files before loading the full file into memory.
fn load_text_file(path: &Path) -> Result<(String, u64), ReadError> {
    let display = path.display().to_string();
    let meta = fs::metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ReadError::NotFound {
                path: display.clone(),
            }
        } else {
            ReadError::Io {
                path: display.clone(),
                source: err,
            }
        }
    })?;

    if meta.is_dir() {
        return Err(ReadError::IsDirectory { path: display });
    }

    let file_size = meta.len();
    let mut file = File::open(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ReadError::NotFound {
                path: display.clone(),
            }
        } else {
            ReadError::Io {
                path: display.clone(),
                source: err,
            }
        }
    })?;

    // Inspect first 8 KiB for image magic headers or NUL bytes before reading full file.
    let mut sniff = vec![0u8; BINARY_SNIFF_BYTES.min(file_size as usize)];
    let sniff_read = read_exact_up_to(&mut file, &mut sniff).map_err(|source| ReadError::Io {
        path: display.clone(),
        source,
    })?;
    sniff.truncate(sniff_read);

    if let Some(format) = detect_image_format(&sniff) {
        return Err(ReadError::ImageFile {
            path: display,
            format,
            size: file_size,
        });
    }
    if sniff.contains(&0u8) {
        return Err(ReadError::BinaryFile {
            path: display,
            size: file_size,
        });
    }

    let mut bytes = Vec::with_capacity(file_size as usize);
    bytes.extend_from_slice(&sniff);
    file.read_to_end(&mut bytes)
        .map_err(|source| ReadError::Io {
            path: display.clone(),
            source,
        })?;

    let actual_size = bytes.len() as u64;
    let text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => {
            let raw = err.into_bytes();
            if raw.contains(&0u8) {
                return Err(ReadError::BinaryFile {
                    path: display,
                    size: actual_size,
                });
            }
            String::from_utf8_lossy(&raw).into_owned()
        }
    };

    Ok((text, actual_size))
}

fn read_exact_up_to(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

/// Apply the per-line 1,000-char safety cap unless `--raw` is active.
pub fn cap_line_display(line: &str, raw: bool) -> String {
    if raw {
        return line.to_string();
    }
    let char_count = line.chars().count();
    if char_count <= MAX_LINE_CHARS {
        return line.to_string();
    }
    let prefix: String = line.chars().take(MAX_LINE_CHARS).collect();
    let omitted = char_count - MAX_LINE_CHARS;
    format!("{prefix}... [+{omitted} chars omitted; use --raw]")
}

fn format_rendered_line(
    line_num: usize,
    raw_line: &str,
    hashline: bool,
    raw: bool,
) -> (String, RenderedLineJson) {
    let hash = compute_hashline_tag(raw_line);
    let display_text = cap_line_display(raw_line, raw);
    let formatted = if raw {
        format!("{display_text}\n")
    } else if hashline {
        format!("{line_num}:{hash}|{display_text}\n")
    } else {
        format!("{line_num}|{display_text}\n")
    };
    let json_line = RenderedLineJson {
        line: line_num,
        hash,
        text: display_text,
    };
    (formatted, json_line)
}

/// Resolve and merge 1-based inclusive line ranges against `total_lines`.
fn resolve_ranges(specs: &[LineRangeSpec], total_lines: usize) -> Vec<(usize, usize)> {
    if total_lines == 0 {
        return Vec::new();
    }
    let mut resolved = Vec::new();
    for &spec in specs {
        let range = match spec {
            LineRangeSpec::StartEnd(a, b) => {
                if a <= total_lines {
                    Some((a, b.min(total_lines)))
                } else {
                    None
                }
            }
            LineRangeSpec::ToEnd(a) => {
                if a <= total_lines {
                    Some((a, total_lines))
                } else {
                    None
                }
            }
            LineRangeSpec::FromStart(b) => Some((1, b.min(total_lines))),
            LineRangeSpec::Tail(n) => {
                let start = total_lines.saturating_sub(n) + 1;
                Some((start.max(1), total_lines))
            }
            LineRangeSpec::Single(a) => {
                if a <= total_lines {
                    Some((a, a))
                } else {
                    None
                }
            }
        };
        if let Some(r) = range {
            resolved.push(r);
        }
    }

    if resolved.is_empty() {
        return resolved;
    }

    // Sort and coalesce overlapping ranges while keeping disjoint ranges distinct.
    resolved.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(resolved.len());
    for (start, end) in resolved {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn read_single_file(
    path: &Path,
    ranges: &[LineRangeSpec],
    args: &ReadArgs,
) -> Result<FileReadResult, ReadError> {
    let display_path = path.display().to_string();
    let (content, total_bytes) = load_text_file(path)?;
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();

    // Mode 1: `--outline`
    if args.outline {
        let outline = extract_outline(path, &lines);
        let text_body = if outline.is_empty() {
            format!("[{display_path}: {total_lines} lines, no structural outline entries]\n")
        } else {
            render_outline_entries(&outline, None)
        };
        let json = FileReadJson {
            path: display_path.clone(),
            total_lines,
            total_bytes,
            mode: "outline".to_string(),
            truncated: false,
            ranges: Vec::new(),
            outline,
            lines: Vec::new(),
            footer: None,
        };
        return Ok(FileReadResult {
            display_path,
            total_lines,
            text_body,
            json,
        });
    }

    // Mode 2: `--around <LINE>`
    if let Some(target_line) = args.around {
        if total_lines == 0 || target_line > total_lines {
            return Err(ReadError::InvalidRange {
                spec: format!("--around {target_line}"),
                reason: format!(
                    "line {target_line} exceeds file length ({total_lines} lines in '{display_path}')"
                ),
            });
        }
        let max_lines = args.max_lines.unwrap_or(DEFAULT_AROUND_MAX_LINES);
        let outline = extract_outline(path, &lines);
        let around = compute_around_extraction(&lines, &outline, target_line, max_lines);

        let mut text_body = String::new();
        let mut json_lines = Vec::new();
        let mut prev_line_num: Option<usize> = None;

        for &line_num in &around.selected_lines {
            if let Some(prev) = prev_line_num
                && line_num > prev + 1
                && !args.raw
            {
                text_body.push_str("...\n");
            }
            let (formatted, jline) =
                format_rendered_line(line_num, lines[line_num - 1], args.hashline, args.raw);
            text_body.push_str(&formatted);
            json_lines.push(jline);
            prev_line_num = Some(line_num);
        }

        let footer = if around.truncated {
            let msg = format!(
                "[{display_path}: enclosing block spans L{}-L{} (bounded to --max-lines {max_lines}); use: epsilon read {display_path} --lines {}:{}]",
                around.block_start, around.block_end, around.block_start, around.block_end
            );
            if !args.raw {
                text_body.push_str(&msg);
                text_body.push('\n');
            }
            Some(msg)
        } else {
            None
        };

        let json_ranges = compress_line_numbers_to_ranges(&around.selected_lines);
        let json = FileReadJson {
            path: display_path.clone(),
            total_lines,
            total_bytes,
            mode: "around".to_string(),
            truncated: around.truncated,
            ranges: json_ranges,
            outline,
            lines: json_lines,
            footer,
        };
        return Ok(FileReadResult {
            display_path,
            total_lines,
            text_body,
            json,
        });
    }

    // Mode 3: Explicit `--lines` or inline ranges
    if !ranges.is_empty() {
        let resolved = resolve_ranges(ranges, total_lines);
        let max_bytes = args.max_bytes.unwrap_or(DEFAULT_EXPLICIT_LINES_MAX_BYTES);

        if resolved.is_empty() {
            let footer = format!(
                "[{display_path}: requested range(s) past EOF (file has {total_lines} lines)]"
            );
            let text_body = if args.raw {
                String::new()
            } else {
                format!("{footer}\n")
            };
            let json = FileReadJson {
                path: display_path.clone(),
                total_lines,
                total_bytes,
                mode: if args.raw { "raw" } else { "lines" }.to_string(),
                truncated: false,
                ranges: Vec::new(),
                outline: Vec::new(),
                lines: Vec::new(),
                footer: Some(footer),
            };
            return Ok(FileReadResult {
                display_path,
                total_lines,
                text_body,
                json,
            });
        }

        let mut text_body = String::new();
        let mut json_lines = Vec::new();
        let mut emitted_ranges: Vec<[usize; 2]> = Vec::new();
        let mut truncated = false;
        let mut footer: Option<String> = None;
        let mut last_emitted_line = 0usize;
        let mut bytes_used = 0usize;
        let overall_end = resolved.last().map(|r| r.1).unwrap_or(total_lines);

        'outer: for (range_idx, &(start, end)) in resolved.iter().enumerate() {
            if range_idx > 0 && !args.raw {
                text_body.push_str("...\n");
                bytes_used += 4;
            }
            let mut range_first: Option<usize> = None;
            let mut range_last: Option<usize> = None;

            for line_num in start..=end {
                let (formatted, jline) =
                    format_rendered_line(line_num, lines[line_num - 1], args.hashline, args.raw);
                if !args.raw && !json_lines.is_empty() && bytes_used + formatted.len() > max_bytes {
                    truncated = true;
                    let continue_end = end.max(overall_end);
                    let msg = format!(
                        "[truncated at line {last_emitted_line}; continue with: epsilon read {display_path} --lines {}:{continue_end}]",
                        last_emitted_line + 1
                    );
                    text_body.push_str(&msg);
                    text_body.push('\n');
                    footer = Some(msg);
                    if let (Some(rf), Some(rl)) = (range_first, range_last) {
                        emitted_ranges.push([rf, rl]);
                    }
                    break 'outer;
                }
                bytes_used += formatted.len();
                text_body.push_str(&formatted);
                json_lines.push(jline);
                last_emitted_line = line_num;
                if range_first.is_none() {
                    range_first = Some(line_num);
                }
                range_last = Some(line_num);
            }
            if let (Some(rf), Some(rl)) = (range_first, range_last) {
                emitted_ranges.push([rf, rl]);
            }
        }

        let json = FileReadJson {
            path: display_path.clone(),
            total_lines,
            total_bytes,
            mode: if args.raw { "raw" } else { "lines" }.to_string(),
            truncated,
            ranges: emitted_ranges,
            outline: Vec::new(),
            lines: json_lines,
            footer,
        };
        return Ok(FileReadResult {
            display_path,
            total_lines,
            text_body,
            json,
        });
    }

    // Mode 4: `--raw` (full file unmodified)
    if args.raw {
        let json_lines: Vec<RenderedLineJson> = lines
            .iter()
            .enumerate()
            .map(|(idx, line)| RenderedLineJson {
                line: idx + 1,
                hash: compute_hashline_tag(line),
                text: (*line).to_string(),
            })
            .collect();
        let ranges_vec = if total_lines > 0 {
            vec![[1, total_lines]]
        } else {
            Vec::new()
        };
        let json = FileReadJson {
            path: display_path.clone(),
            total_lines,
            total_bytes,
            mode: "raw".to_string(),
            truncated: false,
            ranges: ranges_vec,
            outline: Vec::new(),
            lines: json_lines,
            footer: None,
        };
        return Ok(FileReadResult {
            display_path,
            total_lines,
            text_body: content,
            json,
        });
    }

    // Mode 5: Smart Progressive Default vs Full File
    let max_lines = args.max_lines.unwrap_or(DEFAULT_MAX_LINES);
    let max_bytes = args.max_bytes.unwrap_or(DEFAULT_MAX_BYTES);

    if total_lines > max_lines || total_bytes > max_bytes as u64 {
        let outline = extract_outline(path, &lines);
        let preview_end = total_lines.min(PROGRESSIVE_PREVIEW_LINES);
        let mut text_body = String::new();

        if !outline.is_empty() {
            text_body.push_str("# Outline\n");
            text_body.push_str(&render_outline_entries(
                &outline,
                Some(PROGRESSIVE_OUTLINE_CAP),
            ));
            text_body.push('\n');
        }

        let mut json_lines = Vec::with_capacity(preview_end);
        let mut actual_preview_end = 0usize;
        if preview_end > 0 {
            text_body.push_str(&format!("# Preview (first {preview_end} lines)\n"));
            let mut preview_bytes = 0usize;
            for (idx, raw_line) in lines.iter().take(preview_end).enumerate() {
                let line_num = idx + 1;
                let (formatted, jline) =
                    format_rendered_line(line_num, raw_line, args.hashline, false);
                if !json_lines.is_empty() && preview_bytes + formatted.len() > max_bytes {
                    break;
                }
                preview_bytes += formatted.len();
                text_body.push_str(&formatted);
                json_lines.push(jline);
                actual_preview_end = line_num;
            }
        }

        let footer = format!(
            "[{display_path}: {total_lines} lines, {total_bytes} bytes. Use: epsilon read {display_path} --lines A:B | --outline | --around <line> | --hashline | --raw]"
        );
        text_body.push_str(&footer);
        text_body.push('\n');

        let ranges_vec = if actual_preview_end > 0 {
            vec![[1, actual_preview_end]]
        } else {
            Vec::new()
        };
        let json = FileReadJson {
            path: display_path.clone(),
            total_lines,
            total_bytes,
            mode: "progressive".to_string(),
            truncated: true,
            ranges: ranges_vec,
            outline,
            lines: json_lines,
            footer: Some(footer),
        };
        return Ok(FileReadResult {
            display_path,
            total_lines,
            text_body,
            json,
        });
    }

    // Small file: emit complete file with line numbers (and hashline if set) + per-line safety cap.
    let mut text_body = String::with_capacity(content.len() + total_lines * 8);
    let mut json_lines = Vec::with_capacity(total_lines);
    for (idx, raw_line) in lines.iter().enumerate() {
        let line_num = idx + 1;
        let (formatted, jline) = format_rendered_line(line_num, raw_line, args.hashline, false);
        text_body.push_str(&formatted);
        json_lines.push(jline);
    }
    let ranges_vec = if total_lines > 0 {
        vec![[1, total_lines]]
    } else {
        Vec::new()
    };
    let json = FileReadJson {
        path: display_path.clone(),
        total_lines,
        total_bytes,
        mode: "full".to_string(),
        truncated: false,
        ranges: ranges_vec,
        outline: Vec::new(),
        lines: json_lines,
        footer: None,
    };
    Ok(FileReadResult {
        display_path,
        total_lines,
        text_body,
        json,
    })
}

fn render_outline_entries(entries: &[OutlineEntry], cap: Option<usize>) -> String {
    let mut out = String::new();
    let limit = cap.unwrap_or(entries.len()).min(entries.len());
    for entry in entries.iter().take(limit) {
        for _ in 0..entry.depth {
            out.push_str("  ");
        }
        out.push_str(&format!(
            "{} [L{}-L{}]\n",
            entry.signature, entry.start_line, entry.end_line
        ));
    }
    if entries.len() > limit {
        let remaining = entries.len() - limit;
        out.push_str(&format!(
            "... (+{remaining} more outline entries; use --outline for full list)\n"
        ));
    }
    out
}

fn compress_line_numbers_to_ranges(nums: &[usize]) -> Vec<[usize; 2]> {
    if nums.is_empty() {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut start = nums[0];
    let mut prev = nums[0];
    for &n in &nums[1..] {
        if n == prev + 1 {
            prev = n;
        } else {
            ranges.push([start, prev]);
            start = n;
            prev = n;
        }
    }
    ranges.push([start, prev]);
    ranges
}

// ============================================================================
// Structural Outline Extraction (pure Rust, zero external dependencies)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Language {
    Rust,
    Python,
    TypeScriptJs,
    Go,
    Swift,
    Markdown,
    Toml,
    Unknown,
}

fn detect_language(path: &Path) -> Language {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("rs") => Language::Rust,
        Some("py") | Some("pyi") => Language::Python,
        Some("ts") | Some("tsx") | Some("js") | Some("jsx") | Some("mjs") | Some("cjs") => {
            Language::TypeScriptJs
        }
        Some("go") => Language::Go,
        Some("swift") => Language::Swift,
        Some("md") | Some("markdown") => Language::Markdown,
        Some("toml") => Language::Toml,
        _ => Language::Unknown,
    }
}

/// Extract a deterministic structural outline with 1-based `[Lstart-Lend]` spans.
pub fn extract_outline(path: &Path, lines: &[&str]) -> Vec<OutlineEntry> {
    if lines.is_empty() {
        return Vec::new();
    }
    match detect_language(path) {
        Language::Rust => extract_brace_outline(lines, BraceLang::Rust),
        Language::Python => extract_python_outline(lines),
        Language::TypeScriptJs => extract_brace_outline(lines, BraceLang::TypeScriptJs),
        Language::Go => extract_brace_outline(lines, BraceLang::Go),
        Language::Swift => extract_brace_outline(lines, BraceLang::Swift),
        Language::Markdown => extract_markdown_outline(lines),
        Language::Toml => extract_toml_outline(lines),
        Language::Unknown => extract_fallback_outline(lines),
    }
}

fn clean_signature(line: &str) -> String {
    let mut s = line.trim();
    if let Some(stripped) = s.strip_suffix('{') {
        s = stripped.trim_end();
    }
    let char_count = s.chars().count();
    if char_count <= MAX_OUTLINE_SIGNATURE_CHARS {
        s.to_string()
    } else {
        let mut truncated: String = s.chars().take(MAX_OUTLINE_SIGNATURE_CHARS - 3).collect();
        truncated.push_str("...");
        truncated
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BraceLang {
    Rust,
    TypeScriptJs,
    Go,
    Swift,
}

#[derive(Debug, Default, Clone)]
struct BraceLexState {
    block_comment_depth: usize,
    raw_string_hashes: Option<usize>,
    in_double_quote: bool,
    in_backtick: bool,
}

#[derive(Debug, Clone, Copy)]
struct LineLexSummary {
    /// True if the entire line started inside a multi-line comment or raw/template/multiline string.
    starts_in_non_code: bool,
    /// True if a top-level `;` (outside `[]`/`()`) appeared at `start_depth` before any `{`.
    has_semicolon_at_base: bool,
    /// Brace depth right after scanning this line.
    end_depth: usize,
}

/// Scan a single line for code-level `{`, `}`, `[`, `]`, `(`, `)`, and `;`, ignoring comments and
/// string literals (including Rust multi-line strings and raw strings).
fn scan_brace_line(
    line: &str,
    lang: BraceLang,
    state: &mut BraceLexState,
    start_depth: usize,
    mut on_token: impl FnMut(char, usize),
) -> LineLexSummary {
    let starts_in_non_code = state.block_comment_depth > 0
        || state.raw_string_hashes.is_some()
        || state.in_double_quote
        || state.in_backtick;
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut depth = start_depth;
    let mut open_braces = 0usize;
    let mut has_semicolon_at_base = false;
    let nested_comments = matches!(lang, BraceLang::Rust | BraceLang::Swift);
    let multiline_double_quote = lang == BraceLang::Rust;

    while i < len {
        // 1. Inside Rust raw string `r#"..."#`
        if let Some(hashes) = state.raw_string_hashes {
            if bytes[i] == b'"' {
                let mut matched = 0usize;
                while matched < hashes && i + 1 + matched < len && bytes[i + 1 + matched] == b'#' {
                    matched += 1;
                }
                if matched == hashes {
                    state.raw_string_hashes = None;
                    i += 1 + hashes;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        // 2. Inside multi-line Rust double-quoted string `"..."`
        if state.in_double_quote {
            if bytes[i] == b'\\' {
                i = (i + 2).min(len);
                continue;
            }
            if bytes[i] == b'"' {
                state.in_double_quote = false;
            }
            i += 1;
            continue;
        }

        // 3. Inside JS/TS backtick template string or Go raw string
        if state.in_backtick {
            if lang == BraceLang::TypeScriptJs && bytes[i] == b'\\' {
                i = (i + 2).min(len);
                continue;
            }
            if bytes[i] == b'`' {
                state.in_backtick = false;
            }
            i += 1;
            continue;
        }

        // 4. Inside block comment `/* ... */`
        if state.block_comment_depth > 0 {
            if nested_comments && i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                state.block_comment_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                state.block_comment_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        // 5. Line comment `//`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }

        // 6. Block comment start `/*`
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            state.block_comment_depth = 1;
            i += 2;
            continue;
        }

        // 7. Rust raw string start `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
        if lang == BraceLang::Rust
            && bytes[i] == b'r'
            && (i == 0
                || !bytes[i - 1].is_ascii_alphanumeric()
                || (i >= 1
                    && (bytes[i - 1] == b'b' || bytes[i - 1] == b'c')
                    && (i == 1 || !bytes[i - 2].is_ascii_alphanumeric())))
        {
            let mut j = i + 1;
            while j < len && bytes[j] == b'#' {
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                state.raw_string_hashes = Some(j - (i + 1));
                i = j + 1;
                continue;
            }
        }

        // 8. Double-quoted string `"..."`
        if bytes[i] == b'"' {
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed && multiline_double_quote {
                state.in_double_quote = true;
            }
            continue;
        }

        // 9. Backtick string (JS/TS template literal or Go raw string)
        if matches!(lang, BraceLang::TypeScriptJs | BraceLang::Go) && bytes[i] == b'`' {
            state.in_backtick = true;
            i += 1;
            continue;
        }

        // 10. Single-quoted string (JS/TS) or char literal (Rust/Go)
        if bytes[i] == b'\'' {
            if lang == BraceLang::TypeScriptJs {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(len);
                        continue;
                    }
                    if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            } else if matches!(lang, BraceLang::Rust | BraceLang::Go) {
                // Distinguish char literal `'x'` / `'\n'` from Rust lifetime `'a`.
                if let Some(advance) = try_consume_char_literal(&line[i..]) {
                    i += advance;
                    continue;
                }
            }
        }

        // 11. Structural tokens
        match bytes[i] {
            b'{' => {
                depth += 1;
                open_braces += 1;
                on_token('{', depth);
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                on_token('}', depth);
            }
            b'[' => on_token('[', depth),
            b']' => on_token(']', depth),
            b'(' => on_token('(', depth),
            b')' => on_token(')', depth),
            b';' => {
                if depth == start_depth && open_braces == 0 {
                    has_semicolon_at_base = true;
                }
                on_token(';', depth);
            }
            _ => {}
        }
        i += 1;
    }

    LineLexSummary {
        starts_in_non_code,
        has_semicolon_at_base,
        end_depth: depth,
    }
}

/// If `s` starts with a single-quoted char literal like `'{'`, `'\''`, or `'\u{7b}'`, return its
/// byte length. Returns `None` for Rust lifetimes like `'a` or `'static`.
fn try_consume_char_literal(s: &str) -> Option<usize> {
    let mut chars = s.char_indices();
    let (_, first) = chars.next()?;
    if first != '\'' {
        return None;
    }
    let (_, next_ch) = chars.next()?;
    if next_ch == '\\' {
        // Escaped char literal: find closing `'` on same line (at most 12 bytes for `\u{10FFFF}`).
        for (idx, ch) in chars {
            if idx > 14 {
                return None;
            }
            if ch == '\'' {
                return Some(idx + 1);
            }
        }
        None
    } else if next_ch != '\'' {
        let (close_idx, close_ch) = chars.next()?;
        if close_ch == '\'' {
            Some(close_idx + 1)
        } else {
            None
        }
    } else {
        None
    }
}

fn extract_brace_outline(lines: &[&str], lang: BraceLang) -> Vec<OutlineEntry> {
    let total = lines.len();
    // Pass 1: record starting brace depth and lex state before each line.
    let mut start_depths = Vec::with_capacity(total);
    let mut lex_states_before = Vec::with_capacity(total);
    let mut starts_in_non_code = Vec::with_capacity(total);

    let mut state = BraceLexState::default();
    let mut depth = 0usize;
    for &line in lines {
        start_depths.push(depth);
        lex_states_before.push(state.clone());
        let summary = scan_brace_line(line, lang, &mut state, depth, |_, _| {});
        starts_in_non_code.push(summary.starts_in_non_code);
        depth = summary.end_depth;
    }

    // Track enclosing container kinds so e.g. JS/TS class methods or Rust impl consts know context.
    let mut container_stack: Vec<(usize, String)> = Vec::new();
    let mut entries = Vec::new();

    for idx in 0..total {
        let line_depth = start_depths[idx];
        while container_stack
            .last()
            .is_some_and(|(d, _)| *d >= line_depth)
        {
            container_stack.pop();
        }
        if starts_in_non_code[idx] {
            continue;
        }
        let trimmed = lines[idx].trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("#[")
            || trimmed.starts_with("#![")
        {
            continue;
        }

        let parent_kind = container_stack.last().map(|(_, k)| k.as_str());
        let matched_kind = match lang {
            BraceLang::Rust => match_rust_decl(trimmed, line_depth, parent_kind),
            BraceLang::TypeScriptJs => match_ts_js_decl(trimmed, line_depth, parent_kind),
            BraceLang::Go => match_go_decl(trimmed, line_depth),
            BraceLang::Swift => match_swift_decl(trimmed, line_depth, parent_kind),
        };

        let Some(kind) = matched_kind else {
            continue;
        };

        let end_line =
            find_brace_item_end(lines, idx, line_depth, lex_states_before[idx].clone(), lang);

        let entry_depth = container_stack.len();
        entries.push(OutlineEntry {
            kind: kind.to_string(),
            signature: clean_signature(trimmed),
            start_line: idx + 1,
            end_line,
            depth: entry_depth,
        });

        // Push block-forming containers onto stack so nested methods get indented depth.
        if end_line > idx + 1
            && matches!(
                kind,
                "mod"
                    | "impl"
                    | "trait"
                    | "struct"
                    | "enum"
                    | "class"
                    | "interface"
                    | "protocol"
                    | "extension"
                    | "actor"
            )
        {
            container_stack.push((line_depth, kind.to_string()));
        }
    }

    entries
}

fn find_brace_item_end(
    lines: &[&str],
    start_idx: usize,
    base_depth: usize,
    mut state: BraceLexState,
    lang: BraceLang,
) -> usize {
    let mut depth = base_depth;
    let mut bracket_paren_depth = 0usize;
    let mut saw_open_brace = false;
    let mut found_end: Option<usize> = None;

    for (offset, &line) in lines[start_idx..].iter().enumerate() {
        let line_num = start_idx + offset + 1;
        let summary = scan_brace_line(line, lang, &mut state, depth, |tok, new_depth| {
            if found_end.is_some() {
                return;
            }
            match tok {
                '[' | '(' => {
                    bracket_paren_depth += 1;
                }
                ']' | ')' => {
                    bracket_paren_depth = bracket_paren_depth.saturating_sub(1);
                }
                '{' => {
                    saw_open_brace = true;
                }
                '}' if saw_open_brace && new_depth <= base_depth => {
                    found_end = Some(line_num);
                }
                ';' if !saw_open_brace && new_depth == base_depth && bracket_paren_depth == 0 => {
                    found_end = Some(line_num);
                }
                _ => {}
            }
        });
        depth = summary.end_depth;
        if let Some(end) = found_end {
            return end;
        }
        // Handle single-line TS/Go declarations without `{` or `;` (e.g., `type Foo = string` in TS/Go).
        if offset == 0
            && matches!(lang, BraceLang::TypeScriptJs | BraceLang::Go)
            && !saw_open_brace
            && !summary.has_semicolon_at_base
            && !line.trim_end().ends_with('{')
            && !line.trim_end().ends_with('(')
            && !line.trim_end().ends_with(',')
            && !line.trim_end().ends_with('=')
            && !line.trim_end().ends_with('|')
            && !line.trim_end().ends_with('&')
            && (line.trim().starts_with("type ") || line.trim().starts_with("export type "))
        {
            return line_num;
        }
    }

    lines.len()
}

fn strip_word_prefix<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(word)?;
    if rest.is_empty() {
        return None;
    }
    let first = rest.as_bytes()[0];
    if first.is_ascii_whitespace() {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn match_rust_decl(trimmed: &str, depth: usize, parent_kind: Option<&str>) -> Option<&'static str> {
    if depth > 3 {
        return None;
    }
    if trimmed.starts_with("macro_rules!") {
        return Some("macro");
    }

    let mut rest = trimmed;
    // Strip optional visibility (`pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`).
    if let Some(after_pub) = rest.strip_prefix("pub") {
        if after_pub.starts_with('(') {
            if let Some(close) = after_pub.find(')') {
                rest = after_pub[close + 1..].trim_start();
            }
        } else if after_pub.starts_with(char::is_whitespace) {
            rest = after_pub.trim_start();
        }
    }

    // Track if we see `const` before `fn` vs standalone `const NAME: ...`.
    let mut saw_const = false;
    loop {
        if let Some(r) = strip_word_prefix(rest, "default") {
            rest = r;
        } else if let Some(r) = strip_word_prefix(rest, "async") {
            rest = r;
        } else if let Some(r) = strip_word_prefix(rest, "unsafe") {
            rest = r;
        } else if let Some(r) = strip_word_prefix(rest, "const") {
            saw_const = true;
            rest = r;
        } else if let Some(r) = strip_word_prefix(rest, "extern") {
            // Handle `extern "C" fn ...` or `extern "C" { ... }`
            let r_trim = r.trim_start();
            if let Some(after_quote) = r_trim.strip_prefix('"')
                && let Some(end_quote) = after_quote.find('"')
            {
                rest = after_quote[end_quote + 1..].trim_start();
            } else {
                rest = r_trim;
            }
        } else {
            break;
        }
    }

    if strip_word_prefix(rest, "fn").is_some() {
        return Some("fn");
    }
    if saw_const {
        // Only emit `const` items at top-level or inside `mod`/`impl`/`trait` (not local fn consts).
        if depth == 0 || matches!(parent_kind, Some("mod" | "impl" | "trait")) {
            return Some("const");
        }
        return None;
    }
    if strip_word_prefix(rest, "struct").is_some() {
        return Some("struct");
    }
    if strip_word_prefix(rest, "enum").is_some() {
        return Some("enum");
    }
    if strip_word_prefix(rest, "trait").is_some() {
        return Some("trait");
    }
    if strip_word_prefix(rest, "impl").is_some() || rest.starts_with("impl<") {
        return Some("impl");
    }
    if strip_word_prefix(rest, "mod").is_some() {
        return Some("mod");
    }
    if strip_word_prefix(rest, "type").is_some()
        && (depth == 0 || matches!(parent_kind, Some("mod" | "impl" | "trait")))
    {
        return Some("type");
    }
    None
}

fn match_ts_js_decl(
    trimmed: &str,
    depth: usize,
    parent_kind: Option<&str>,
) -> Option<&'static str> {
    if depth > 2 {
        return None;
    }
    let mut rest = trimmed;
    while let Some(r) = strip_word_prefix(rest, "export")
        .or_else(|| strip_word_prefix(rest, "default"))
        .or_else(|| strip_word_prefix(rest, "declare"))
        .or_else(|| strip_word_prefix(rest, "abstract"))
        .or_else(|| strip_word_prefix(rest, "async"))
        .or_else(|| strip_word_prefix(rest, "public"))
        .or_else(|| strip_word_prefix(rest, "private"))
        .or_else(|| strip_word_prefix(rest, "protected"))
        .or_else(|| strip_word_prefix(rest, "static"))
        .or_else(|| strip_word_prefix(rest, "readonly"))
        .or_else(|| strip_word_prefix(rest, "override"))
    {
        rest = r;
    }

    if strip_word_prefix(rest, "function").is_some() || rest.starts_with("function*") {
        return Some("function");
    }
    if strip_word_prefix(rest, "class").is_some() {
        return Some("class");
    }
    if strip_word_prefix(rest, "interface").is_some() {
        return Some("interface");
    }
    if strip_word_prefix(rest, "type").is_some() && rest.contains('=') {
        return Some("type");
    }
    if strip_word_prefix(rest, "enum").is_some() {
        return Some("enum");
    }
    if depth == 0
        && let Some(after_const) = strip_word_prefix(rest, "const")
        && (after_const.contains("=>")
            || after_const.contains("= function")
            || after_const.contains("= async "))
    {
        return Some("const");
    }

    // Class methods inside a `class` block.
    if parent_kind == Some("class") && depth == 1 {
        let method_head = strip_word_prefix(rest, "get")
            .or_else(|| strip_word_prefix(rest, "set"))
            .unwrap_or(rest);
        if let Some(paren_idx) = method_head.find('(') {
            let name = method_head[..paren_idx].trim();
            let valid_name = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'#')
                && !matches!(
                    name,
                    "if" | "for" | "while" | "switch" | "catch" | "return" | "throw" | "super"
                );
            if valid_name && (method_head.contains('{') || method_head.ends_with(')')) {
                return Some("method");
            }
        }
    }

    None
}

fn match_go_decl(trimmed: &str, depth: usize) -> Option<&'static str> {
    if depth != 0 {
        return None;
    }
    if strip_word_prefix(trimmed, "func").is_some() {
        return Some("func");
    }
    if let Some(after_type) = strip_word_prefix(trimmed, "type") {
        if after_type.contains(" struct") {
            return Some("struct");
        }
        if after_type.contains(" interface") {
            return Some("interface");
        }
        return Some("type");
    }
    None
}

fn match_swift_decl(
    trimmed: &str,
    depth: usize,
    parent_kind: Option<&str>,
) -> Option<&'static str> {
    if depth > 2 {
        return None;
    }
    let mut rest = trimmed;
    // Strip leading `@Attr` tokens on the same line (e.g. `@MainActor public struct Foo`).
    while rest.starts_with('@') {
        let ws = rest.find(char::is_whitespace)?;
        rest = rest[ws..].trim_start();
    }
    loop {
        if let Some(r) = strip_word_prefix(rest, "public")
            .or_else(|| strip_word_prefix(rest, "private"))
            .or_else(|| strip_word_prefix(rest, "fileprivate"))
            .or_else(|| strip_word_prefix(rest, "internal"))
            .or_else(|| strip_word_prefix(rest, "open"))
            .or_else(|| strip_word_prefix(rest, "final"))
            .or_else(|| strip_word_prefix(rest, "static"))
            .or_else(|| strip_word_prefix(rest, "override"))
            .or_else(|| strip_word_prefix(rest, "mutating"))
            .or_else(|| strip_word_prefix(rest, "nonmutating"))
            .or_else(|| strip_word_prefix(rest, "convenience"))
            .or_else(|| strip_word_prefix(rest, "required"))
            .or_else(|| strip_word_prefix(rest, "nonisolated"))
            .or_else(|| strip_word_prefix(rest, "async"))
        {
            rest = r;
        } else if let Some(r) = strip_word_prefix(rest, "class")
            && (strip_word_prefix(r, "func").is_some() || strip_word_prefix(r, "var").is_some())
        {
            rest = r;
        } else {
            break;
        }
    }

    if strip_word_prefix(rest, "func").is_some() {
        return Some("func");
    }
    if (rest.starts_with("init(") || rest.starts_with("init?(") || rest.starts_with("init!("))
        && parent_kind.is_some()
    {
        return Some("init");
    }
    if strip_word_prefix(rest, "struct").is_some() {
        return Some("struct");
    }
    if strip_word_prefix(rest, "class").is_some() {
        return Some("class");
    }
    if strip_word_prefix(rest, "enum").is_some() {
        return Some("enum");
    }
    if strip_word_prefix(rest, "protocol").is_some() {
        return Some("protocol");
    }
    if strip_word_prefix(rest, "extension").is_some() {
        return Some("extension");
    }
    if strip_word_prefix(rest, "actor").is_some() {
        return Some("actor");
    }
    None
}

fn measure_indent(line: &str) -> usize {
    let mut indent = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => indent += 1,
            '\t' => indent += 4,
            _ => break,
        }
    }
    indent
}

/// Advance triple-quoted string state across a Python line.
fn update_python_triple_quote(line: &str, in_triple: &mut Option<&'static str>) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if let Some(delim) = *in_triple {
            let db = delim.as_bytes();
            if bytes[i] == b'\\' {
                i = (i + 2).min(len);
                continue;
            }
            if i + 3 <= len && &bytes[i..i + 3] == db {
                *in_triple = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        // Outside triple quote: `#` starts a comment for the rest of the line.
        if bytes[i] == b'#' {
            break;
        }
        if i + 3 <= len && &bytes[i..i + 3] == b"\"\"\"" {
            *in_triple = Some("\"\"\"");
            i += 3;
            continue;
        }
        if i + 3 <= len && &bytes[i..i + 3] == b"'''" {
            *in_triple = Some("'''");
            i += 3;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
}

fn extract_python_outline(lines: &[&str]) -> Vec<OutlineEntry> {
    let total = lines.len();
    let mut in_triple_before = Vec::with_capacity(total);
    let mut in_triple: Option<&'static str> = None;

    for &line in lines {
        in_triple_before.push(in_triple.is_some());
        update_python_triple_quote(line, &mut in_triple);
    }

    let mut entries = Vec::new();
    let mut scope_indents: Vec<usize> = Vec::new();

    for idx in 0..total {
        if in_triple_before[idx] {
            continue;
        }
        let line = lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = measure_indent(line);
        let kind = if trimmed.starts_with("class ") {
            "class"
        } else if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
            "def"
        } else {
            continue;
        };

        while scope_indents.last().is_some_and(|&d| d >= indent) {
            scope_indents.pop();
        }
        let depth = scope_indents.len();
        scope_indents.push(indent);

        // Find end line by scanning until a non-blank, non-comment code line at `<= indent`.
        let mut last_body_line = idx + 1;
        let mut header_done = trimmed.ends_with(':');
        for scan_idx in (idx + 1)..total {
            let scan_line = lines[scan_idx];
            if in_triple_before[scan_idx] {
                last_body_line = scan_idx + 1;
                continue;
            }
            let scan_trim = scan_line.trim();
            if scan_trim.is_empty() {
                continue;
            }
            if !header_done {
                last_body_line = scan_idx + 1;
                if scan_trim.ends_with(':') {
                    header_done = true;
                }
                continue;
            }
            let scan_indent = measure_indent(scan_line);
            if scan_trim.starts_with('#') {
                if scan_indent > indent {
                    last_body_line = scan_idx + 1;
                }
                continue;
            }
            if scan_indent <= indent {
                break;
            }
            last_body_line = scan_idx + 1;
        }

        entries.push(OutlineEntry {
            kind: kind.to_string(),
            signature: clean_signature(trimmed),
            start_line: idx + 1,
            end_line: last_body_line,
            depth,
        });
    }

    entries
}

fn extract_markdown_outline(lines: &[&str]) -> Vec<OutlineEntry> {
    let total = lines.len();
    let mut fence: Option<(char, usize)> = None;
    let mut headings: Vec<(usize, usize, String)> = Vec::new(); // (line_num, level, signature)

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if let Some((fence_ch, fence_len)) = fence {
            let run_len = trimmed.chars().take_while(|&c| c == fence_ch).count();
            if run_len >= fence_len && trimmed[run_len..].trim().is_empty() {
                fence = None;
            }
            continue;
        }

        // Opening fenced code block (``` or ~~~)
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let fence_ch = trimmed.chars().next().unwrap_or('`');
            let run_len = trimmed.chars().take_while(|&c| c == fence_ch).count();
            let rest = &trimmed[run_len..];
            if fence_ch != '`' || !rest.contains('`') {
                fence = Some((fence_ch, run_len));
                continue;
            }
        }

        // Match `#`..`####` headings followed by space.
        let hashes = trimmed.chars().take_while(|&c| c == '#').count();
        if (1..=4).contains(&hashes)
            && trimmed
                .as_bytes()
                .get(hashes)
                .is_some_and(|&b| b == b' ' || b == b'\t')
        {
            headings.push((idx + 1, hashes, clean_signature(trimmed)));
        }
    }

    let mut entries = Vec::with_capacity(headings.len());
    for (i, &(start_line, level, ref sig)) in headings.iter().enumerate() {
        let mut end_line = total;
        for &(next_line, next_level, _) in &headings[i + 1..] {
            if next_level <= level {
                end_line = next_line - 1;
                break;
            }
        }
        // Trim trailing blank lines from heading span.
        while end_line > start_line && lines[end_line - 1].trim().is_empty() {
            end_line -= 1;
        }
        entries.push(OutlineEntry {
            kind: format!("h{level}"),
            signature: sig.clone(),
            start_line,
            end_line,
            depth: level - 1,
        });
    }
    entries
}

fn extract_toml_outline(lines: &[&str]) -> Vec<OutlineEntry> {
    let total = lines.len();
    let mut sections: Vec<(usize, &'static str, String, usize)> = Vec::new();

    for (idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Strip trailing inline comment outside quotes.
        let head = strip_toml_inline_comment(trimmed).trim_end();
        if head.starts_with("[[") && head.ends_with("]]") && head.len() > 4 {
            let inner = head[2..head.len() - 2].trim();
            let depth = inner.matches('.').count();
            sections.push((idx + 1, "array_table", clean_signature(head), depth));
        } else if head.starts_with('[')
            && head.ends_with(']')
            && head.len() > 2
            && !head.starts_with("[[")
        {
            let inner = head[1..head.len() - 1].trim();
            let depth = inner.matches('.').count();
            sections.push((idx + 1, "table", clean_signature(head), depth));
        }
    }

    let mut entries = Vec::with_capacity(sections.len());
    for (i, &(start_line, kind, ref sig, depth)) in sections.iter().enumerate() {
        let mut end_line = if i + 1 < sections.len() {
            sections[i + 1].0 - 1
        } else {
            total
        };
        while end_line > start_line && lines[end_line - 1].trim().is_empty() {
            end_line -= 1;
        }
        entries.push(OutlineEntry {
            kind: kind.to_string(),
            signature: sig.clone(),
            start_line,
            end_line,
            depth,
        });
    }
    entries
}

fn strip_toml_inline_comment(s: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in s.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &s[..idx],
            _ => {}
        }
    }
    s
}

fn extract_fallback_outline(lines: &[&str]) -> Vec<OutlineEntry> {
    let mut entries = Vec::new();
    for (idx, &line) in lines.iter().enumerate() {
        if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("--")
            || trimmed.starts_with(';')
        {
            continue;
        }
        entries.push(OutlineEntry {
            kind: "item".to_string(),
            signature: clean_signature(trimmed),
            start_line: idx + 1,
            end_line: idx + 1,
            depth: 0,
        });
        if entries.len() >= 60 {
            break;
        }
    }

    if entries.is_empty() {
        for (idx, &line) in lines.iter().take(PROGRESSIVE_PREVIEW_LINES).enumerate() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                entries.push(OutlineEntry {
                    kind: "line".to_string(),
                    signature: clean_signature(trimmed),
                    start_line: idx + 1,
                    end_line: idx + 1,
                    depth: 0,
                });
            }
        }
    }

    entries
}

// ============================================================================
// `--around <LINE>` Enclosing Block Extraction
// ============================================================================

struct AroundExtraction {
    selected_lines: Vec<usize>,
    block_start: usize,
    block_end: usize,
    truncated: bool,
}

fn compute_around_extraction(
    lines: &[&str],
    outline: &[OutlineEntry],
    target_line: usize,
    max_lines: usize,
) -> AroundExtraction {
    let total = lines.len();

    // Find all structural outline blocks containing `target_line`.
    let mut containing: Vec<&OutlineEntry> = outline
        .iter()
        .filter(|e| e.start_line <= target_line && target_line <= e.end_line)
        .collect();
    // Sort outermost-first (largest span, lowest depth).
    containing.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| (b.end_line - b.start_line).cmp(&(a.end_line - a.start_line)))
    });

    if let Some(&inner) = containing.last() {
        let mut parent_header_lines: Vec<usize> = containing[..containing.len() - 1]
            .iter()
            .map(|p| p.start_line)
            .collect();
        parent_header_lines.sort_unstable();
        parent_header_lines.dedup();

        // Include contiguous doc comments / attributes / decorators immediately above `inner.start_line`.
        let block_start = include_leading_annotations(lines, inner.start_line);
        let block_end = inner.end_line.min(total);

        let block_len = block_end.saturating_sub(block_start) + 1;
        let budget_for_block = max_lines.saturating_sub(parent_header_lines.len()).max(1);

        if block_len <= budget_for_block {
            let mut selected = parent_header_lines;
            for n in block_start..=block_end {
                selected.push(n);
            }
            selected.sort_unstable();
            selected.dedup();
            return AroundExtraction {
                selected_lines: selected,
                block_start,
                block_end,
                truncated: false,
            };
        }

        // Enclosing block exceeds `max_lines`: always keep parent headers + block header line
        // + centered window around `target_line`.
        let mut selected = parent_header_lines;
        selected.push(inner.start_line);
        let window_budget = max_lines.saturating_sub(selected.len()).max(1);
        let half = window_budget / 2;
        let mut win_start = target_line.saturating_sub(half).max(block_start);
        let mut win_end = (win_start + window_budget - 1).min(block_end);
        if win_end - win_start + 1 < window_budget {
            win_start = win_end.saturating_sub(window_budget - 1).max(block_start);
        }
        if target_line > win_end {
            win_end = target_line;
        }
        for n in win_start..=win_end {
            selected.push(n);
        }
        selected.sort_unstable();
        selected.dedup();
        return AroundExtraction {
            selected_lines: selected,
            block_start,
            block_end,
            truncated: true,
        };
    }

    // Fallback: indentation + brace outward walk when no outline entry encloses `target_line`.
    let (block_start, block_end) = fallback_enclosing_block(lines, target_line, max_lines);
    let block_len = block_end.saturating_sub(block_start) + 1;
    let truncated = block_len > max_lines;
    let (win_start, win_end) = if truncated {
        let half = max_lines / 2;
        let s = target_line.saturating_sub(half).max(block_start);
        let e = (s + max_lines - 1).min(block_end);
        (s, e)
    } else {
        (block_start, block_end)
    };

    AroundExtraction {
        selected_lines: (win_start..=win_end).collect(),
        block_start,
        block_end,
        truncated,
    }
}

fn include_leading_annotations(lines: &[&str], start_line: usize) -> usize {
    let mut cur = start_line;
    let mut added = 0usize;
    while cur > 1 && added < 10 {
        let prev = lines[cur - 2].trim();
        let is_annotation = prev.starts_with("///")
            || prev.starts_with("#[")
            || prev.starts_with('@')
            || prev.starts_with("// ");
        if is_annotation {
            cur -= 1;
            added += 1;
        } else {
            break;
        }
    }
    cur
}

fn fallback_enclosing_block(
    lines: &[&str],
    target_line: usize,
    max_lines: usize,
) -> (usize, usize) {
    let total = lines.len();
    let idx = target_line - 1;

    // 1. Try indentation-based enclosing block (Codex `mode=indentation` style).
    let target_indent = if lines[idx].trim().is_empty() {
        // Look nearby for non-empty line indentation.
        lines[idx..]
            .iter()
            .find(|l| !l.trim().is_empty())
            .or_else(|| lines[..idx].iter().rev().find(|l| !l.trim().is_empty()))
            .map(|l| measure_indent(l))
            .unwrap_or(0)
    } else {
        measure_indent(lines[idx])
    };

    if target_indent > 0 {
        // Walk up to find the first less-indented header line.
        let mut start_idx = idx;
        for i in (0..idx).rev() {
            if lines[i].trim().is_empty() {
                continue;
            }
            if measure_indent(lines[i]) < target_indent {
                start_idx = i;
                break;
            }
            start_idx = i;
        }
        let header_indent = measure_indent(lines[start_idx]);
        let mut end_idx = idx;
        for (i, &line) in lines.iter().enumerate().skip(idx + 1) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ind = measure_indent(line);
            if ind <= header_indent {
                if trimmed == "}" || trimmed == "};" || trimmed == "})" || trimmed == "]);" {
                    end_idx = i;
                }
                break;
            }
            end_idx = i;
        }
        return (start_idx + 1, end_idx + 1);
    }

    // 2. Flat top-level region: centered context window capped cleanly.
    let window = max_lines.min(40);
    let half = window / 2;
    let start = target_line.saturating_sub(half).max(1);
    let end = (start + window - 1).min(total);
    let start = end.saturating_sub(window - 1).max(1);
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn make_args(paths: Vec<String>) -> ReadArgs {
        ReadArgs {
            paths,
            lines: Vec::new(),
            hashline: false,
            outline: false,
            around: None,
            max_lines: None,
            max_bytes: None,
            raw: false,
            json: false,
        }
    }

    #[test]
    fn hashline_tag_is_deterministic_and_trim_invariant() {
        let a = compute_hashline_tag("    fn foo() {");
        let b = compute_hashline_tag("fn foo() {   ");
        let c = compute_hashline_tag("\tfn foo() {\t");
        let d = compute_hashline_tag("fn bar() {");

        assert_eq!(a.len(), 2);
        assert!(
            a.chars()
                .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
        );
        assert_eq!(a, b);
        assert_eq!(a, c);
        assert_ne!(a, d);
        // Empty / whitespace-only lines hash identically and deterministically.
        assert_eq!(compute_hashline_tag(""), compute_hashline_tag("   \t  "));
        assert_eq!(compute_hashline_tag(""), "c5");
    }

    #[test]
    fn range_parsing_handles_all_valid_forms_and_rejects_invalid() {
        assert_eq!(
            parse_range_specs("1:10").unwrap(),
            vec![LineRangeSpec::StartEnd(1, 10)]
        );
        assert_eq!(
            parse_range_specs("1-10").unwrap(),
            vec![LineRangeSpec::StartEnd(1, 10)]
        );
        assert_eq!(
            parse_range_specs("5:").unwrap(),
            vec![LineRangeSpec::ToEnd(5)]
        );
        assert_eq!(
            parse_range_specs(":10").unwrap(),
            vec![LineRangeSpec::FromStart(10)]
        );
        assert_eq!(
            parse_range_specs("-20:").unwrap(),
            vec![LineRangeSpec::Tail(20)]
        );
        assert_eq!(
            parse_range_specs("7").unwrap(),
            vec![LineRangeSpec::Single(7)]
        );
        assert_eq!(
            parse_range_specs("1:5,20:25").unwrap(),
            vec![
                LineRangeSpec::StartEnd(1, 5),
                LineRangeSpec::StartEnd(20, 25),
            ]
        );

        // Invalid / inverted ranges fail closed.
        for bad in [
            "0:5", "10:5", "10-5", "0", "abc", "", ":", "-0:", "-5", "1-", "1:2:3",
        ] {
            assert!(
                parse_range_specs(bad).is_err(),
                "expected `{bad}` to fail closed"
            );
        }
    }

    #[test]
    fn inline_range_splitting_respects_existing_files_and_multi_ranges() {
        let dir = TempDir::new().unwrap();
        let normal = dir.path().join("sample.rs");
        fs::write(&normal, "a\nb\nc\nd\ne\n").unwrap();

        let (p, r) =
            split_path_and_inline_range(&format!("{}:1-5,10-12", normal.display())).unwrap();
        assert_eq!(p, normal);
        assert_eq!(
            r,
            vec![
                LineRangeSpec::StartEnd(1, 5),
                LineRangeSpec::StartEnd(10, 12),
            ]
        );

        // Colon range syntax `path.rs:1:40`
        let (p, r) = split_path_and_inline_range(&format!("{}:1:40", normal.display())).unwrap();
        assert_eq!(p, normal);
        assert_eq!(r, vec![LineRangeSpec::StartEnd(1, 40)]);

        // Inverted inline range on an existing file fails closed immediately.
        assert!(split_path_and_inline_range(&format!("{}:10-5", normal.display())).is_err());

        // A file that literally has `:1-5` in its name on disk is NOT split.
        let literal_colon = dir.path().join("weird:1-5");
        fs::write(&literal_colon, "hello\n").unwrap();
        let (p, r) = split_path_and_inline_range(&literal_colon.display().to_string()).unwrap();
        assert_eq!(p, literal_colon);
        assert!(r.is_empty());

        // Non-existent path with colon range splits cleanly for pure parsing.
        let (p, r) = split_path_and_inline_range("path.rs:1-5,10-12").unwrap();
        assert_eq!(p, PathBuf::from("path.rs"));
        assert_eq!(
            r,
            vec![
                LineRangeSpec::StartEnd(1, 5),
                LineRangeSpec::StartEnd(10, 12),
            ]
        );
    }

    #[test]
    fn smart_progressive_default_small_vs_large_file() {
        let dir = TempDir::new().unwrap();

        // Small file prints completely.
        let small = dir.path().join("small.rs");
        fs::write(&small, "fn alpha() {}\nfn beta() {}\n").unwrap();
        let out = execute_read(&make_args(vec![small.display().to_string()])).unwrap();
        assert!(out.contains("1|fn alpha() {}"));
        assert!(out.contains("2|fn beta() {}"));
        assert!(!out.contains("Use: epsilon read"));

        // Large file (>250 lines) emits outline + first 40 lines + footer without dumping everything.
        let large = dir.path().join("large.rs");
        let mut src = String::new();
        for i in 1..=60 {
            src.push_str(&format!("pub fn func_{i}() {{\n"));
            src.push_str("    let a = 1;\n");
            src.push_str("    let b = 2;\n");
            src.push_str("    let _ = a + b;\n");
            src.push_str("}\n");
        }
        fs::write(&large, &src).unwrap(); // 300 lines
        let out = execute_read(&make_args(vec![large.display().to_string()])).unwrap();
        assert!(out.contains("# Outline"));
        assert!(out.contains("pub fn func_1() [L1-L5]"));
        assert!(out.contains("pub fn func_60() [L296-L300]"));
        assert!(out.contains("# Preview (first 40 lines)"));
        assert!(out.contains("40|}"));
        assert!(!out.contains("41|pub fn func_9()"));
        assert!(out.contains("300 lines"));
        assert!(out.contains("Use: epsilon read"));
    }

    #[test]
    fn outline_accuracy_across_rust_python_ts_markdown_and_toml() {
        // 1. Rust
        let rust_src = [
            "pub mod sub {",
            "    pub struct Config {",
            "        pub count: usize,",
            "    }",
            "",
            "    impl Config {",
            "        pub async fn load(",
            "            path: &str,",
            "        ) -> usize {",
            "            let s = \"fake } brace\";",
            "            path.len()",
            "        }",
            "    }",
            "}",
            "pub const LIMIT: usize = 10;",
            "macro_rules! my_mac {",
            "    () => {};",
            "}",
        ];
        let rust_outline = extract_outline(Path::new("demo.rs"), &rust_src);
        let sigs: Vec<(String, usize, usize)> = rust_outline
            .iter()
            .map(|e| (e.signature.clone(), e.start_line, e.end_line))
            .collect();
        assert!(sigs.contains(&("pub mod sub".to_string(), 1, 14)));
        assert!(sigs.contains(&("pub struct Config".to_string(), 2, 4)));
        assert!(sigs.contains(&("impl Config".to_string(), 6, 13)));
        assert!(sigs.contains(&("pub async fn load(".to_string(), 7, 12)));
        assert!(sigs.contains(&("pub const LIMIT: usize = 10;".to_string(), 15, 15)));
        assert!(sigs.contains(&("macro_rules! my_mac".to_string(), 16, 18)));

        // 2. Python
        let py_src = [
            "class Engine:",
            "    \"\"\"",
            "    def fake_inside_docstring():",
            "        pass",
            "    \"\"\"",
            "    def start(self):",
            "        return True",
            "",
            "    async def stop(self):",
            "        return False",
            "",
            "def top_level():",
            "    return 42",
        ];
        let py_outline = extract_outline(Path::new("engine.py"), &py_src);
        assert_eq!(py_outline.len(), 4);
        assert_eq!(py_outline[0].signature, "class Engine:");
        assert_eq!((py_outline[0].start_line, py_outline[0].end_line), (1, 10));
        assert_eq!(py_outline[1].signature, "def start(self):");
        assert_eq!((py_outline[1].start_line, py_outline[1].end_line), (6, 7));
        assert_eq!(py_outline[2].signature, "async def stop(self):");
        assert_eq!((py_outline[2].start_line, py_outline[2].end_line), (9, 10));
        assert_eq!(py_outline[3].signature, "def top_level():");
        assert_eq!((py_outline[3].start_line, py_outline[3].end_line), (12, 13));

        // 3. TypeScript
        let ts_src = [
            "export interface User {",
            "  id: string;",
            "}",
            "export type UserId = string;",
            "export class Store {",
            "  async getUser(id: string) {",
            "    return id;",
            "  }",
            "}",
            "export const makeUser = (id: string) => {",
            "  return { id };",
            "};",
        ];
        let ts_outline = extract_outline(Path::new("store.ts"), &ts_src);
        assert!(
            ts_outline
                .iter()
                .any(|e| e.kind == "interface" && e.start_line == 1 && e.end_line == 3)
        );
        assert!(
            ts_outline
                .iter()
                .any(|e| e.kind == "type" && e.start_line == 4 && e.end_line == 4)
        );
        assert!(
            ts_outline
                .iter()
                .any(|e| e.kind == "class" && e.start_line == 5 && e.end_line == 9)
        );
        assert!(
            ts_outline
                .iter()
                .any(|e| e.kind == "method" && e.start_line == 6 && e.end_line == 8)
        );
        assert!(
            ts_outline
                .iter()
                .any(|e| e.kind == "const" && e.start_line == 10 && e.end_line == 12)
        );

        // 4. Markdown (must ignore `#` inside ``` code fences!)
        let md_src = [
            "# Title",
            "Intro",
            "```bash",
            "# NOT A HEADING",
            "## ALSO NOT A HEADING",
            "```",
            "## Real Section",
            "Body text",
            "### Subsection",
            "Details",
            "## Second Section",
            "End",
        ];
        let md_outline = extract_outline(Path::new("doc.md"), &md_src);
        assert_eq!(md_outline.len(), 4);
        assert_eq!(md_outline[0].signature, "# Title");
        assert_eq!((md_outline[0].start_line, md_outline[0].end_line), (1, 12));
        assert_eq!(md_outline[1].signature, "## Real Section");
        assert_eq!((md_outline[1].start_line, md_outline[1].end_line), (7, 10));
        assert_eq!(md_outline[2].signature, "### Subsection");
        assert_eq!((md_outline[2].start_line, md_outline[2].end_line), (9, 10));
        assert_eq!(md_outline[3].signature, "## Second Section");
        assert_eq!((md_outline[3].start_line, md_outline[3].end_line), (11, 12));

        // 5. TOML
        let toml_src = [
            "[package]",
            "name = \"demo\"",
            "",
            "[dependencies]",
            "serde = \"1\"",
            "",
            "[[bin]]",
            "name = \"demo\"",
        ];
        let toml_outline = extract_outline(Path::new("Cargo.toml"), &toml_src);
        assert_eq!(toml_outline.len(), 3);
        assert_eq!(toml_outline[0].signature, "[package]");
        assert_eq!(
            (toml_outline[0].start_line, toml_outline[0].end_line),
            (1, 2)
        );
        assert_eq!(toml_outline[1].signature, "[dependencies]");
        assert_eq!(
            (toml_outline[1].start_line, toml_outline[1].end_line),
            (4, 5)
        );
        assert_eq!(toml_outline[2].signature, "[[bin]]");
        assert_eq!(
            (toml_outline[2].start_line, toml_outline[2].end_line),
            (7, 8)
        );

        // 6. Rust edge cases: multi-line strings and array return types `[usize; 2]`
        let rust_edge = [
            "const HELP: &str = \"\\",
            "line one",
            "line two\";",
            "fn pair() -> Vec<[usize; 2]> {",
            "    vec![[1, 2]]",
            "}",
        ];
        let edge_outline = extract_outline(Path::new("edge.rs"), &rust_edge);
        assert_eq!(edge_outline.len(), 2);
        assert_eq!(
            (edge_outline[0].start_line, edge_outline[0].end_line),
            (1, 3)
        );
        assert_eq!(
            (edge_outline[1].start_line, edge_outline[1].end_line),
            (4, 6)
        );

        // 7. Go
        let go_src = [
            "type Server struct {",
            "    Addr string",
            "}",
            "type Handler interface {",
            "    Serve()",
            "}",
            "func (s *Server) Start() error {",
            "    return nil",
            "}",
        ];
        let go_outline = extract_outline(Path::new("server.go"), &go_src);
        assert_eq!(go_outline.len(), 3);
        assert_eq!(
            (
                go_outline[0].kind.as_str(),
                go_outline[0].start_line,
                go_outline[0].end_line
            ),
            ("struct", 1, 3)
        );
        assert_eq!(
            (
                go_outline[1].kind.as_str(),
                go_outline[1].start_line,
                go_outline[1].end_line
            ),
            ("interface", 4, 6)
        );
        assert_eq!(
            (
                go_outline[2].kind.as_str(),
                go_outline[2].start_line,
                go_outline[2].end_line
            ),
            ("func", 7, 9)
        );

        // 8. Swift
        let swift_src = [
            "public actor MeshNode {",
            "    public func connect() async {",
            "        print(\"ok\")",
            "    }",
            "}",
            "extension MeshNode {",
            "    func status() -> String { \"up\" }",
            "}",
        ];
        let swift_outline = extract_outline(Path::new("mesh.swift"), &swift_src);
        assert_eq!(swift_outline.len(), 4);
        assert_eq!(
            (
                swift_outline[0].kind.as_str(),
                swift_outline[0].start_line,
                swift_outline[0].end_line
            ),
            ("actor", 1, 5)
        );
        assert_eq!(
            (
                swift_outline[1].kind.as_str(),
                swift_outline[1].start_line,
                swift_outline[1].end_line
            ),
            ("func", 2, 4)
        );
        assert_eq!(
            (
                swift_outline[2].kind.as_str(),
                swift_outline[2].start_line,
                swift_outline[2].end_line
            ),
            ("extension", 6, 8)
        );
        assert_eq!(
            (
                swift_outline[3].kind.as_str(),
                swift_outline[3].start_line,
                swift_outline[3].end_line
            ),
            ("func", 7, 7)
        );
    }

    #[test]
    fn around_extracts_exact_enclosing_rust_and_python_blocks() {
        let dir = TempDir::new().unwrap();

        // Rust impl + method
        let rs_file = dir.path().join("worker.rs");
        fs::write(
            &rs_file,
            "\
pub struct Worker;

impl Worker {
    pub fn first(&self) -> usize {
        1
    }

    /// Computes doubled value.
    pub fn second(&self, x: usize) -> usize {
        let doubled = x * 2;
        doubled
    }
}
",
        )
        .unwrap();

        let mut args = make_args(vec![rs_file.display().to_string()]);
        args.around = Some(10); // `let doubled = x * 2;`
        args.hashline = true;
        let out = execute_read(&args).unwrap();
        // Includes parent `impl Worker {` header + ellipsis + doc comment + full `fn second` block.
        assert!(out.contains("3:"));
        assert!(out.contains("|impl Worker {"));
        assert!(out.contains("8:"));
        assert!(out.contains("|    /// Computes doubled value."));
        assert!(out.contains("9:"));
        assert!(out.contains("|    pub fn second(&self, x: usize) -> usize {"));
        assert!(out.contains("12:"));
        assert!(!out.contains("fn first"));

        // Python class + def
        let py_file = dir.path().join("worker.py");
        fs::write(
            &py_file,
            "\
class Worker:
    def alpha(self):
        return 1

    def beta(self, x):
        y = x + 1
        return y
",
        )
        .unwrap();
        let mut py_args = make_args(vec![py_file.display().to_string()]);
        py_args.around = Some(6); // `y = x + 1`
        let py_out = execute_read(&py_args).unwrap();
        assert!(py_out.contains("1|class Worker:"));
        assert!(py_out.contains("5|    def beta(self, x):"));
        assert!(py_out.contains("6|        y = x + 1"));
        assert!(py_out.contains("7|        return y"));
        assert!(!py_out.contains("def alpha"));
    }

    #[test]
    fn per_line_safety_cap_truncates_minified_json_and_raw_bypasses() {
        let dir = TempDir::new().unwrap();
        let minified = dir.path().join("min.json");
        let payload = format!("{{\"data\":\"{}\"}}", "x".repeat(2_500));
        fs::write(&minified, &payload).unwrap();

        // Explicit --lines 1 triggers per-line 1000-char cap.
        let mut args = make_args(vec![minified.display().to_string()]);
        args.lines = vec!["1".to_string()];
        let out = execute_read(&args).unwrap();
        let omitted = payload.chars().count() - MAX_LINE_CHARS;
        assert!(out.contains(&format!("... [+{omitted} chars omitted; use --raw]")));

        // --raw bypasses per-line truncation completely.
        let mut raw_args = make_args(vec![minified.display().to_string()]);
        raw_args.raw = true;
        let raw_out = execute_read(&raw_args).unwrap();
        assert_eq!(raw_out, payload);
    }

    #[test]
    fn binary_and_image_and_dir_and_missing_fail_closed() {
        let dir = TempDir::new().unwrap();

        // PNG image
        let png = dir.path().join("pic.png");
        fs::write(&png, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").unwrap();
        let err = execute_read(&make_args(vec![png.display().to_string()])).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("view_image"),
            "expected view_image hint: {msg}"
        );
        assert!(msg.contains("PNG"), "expected PNG format: {msg}");
        assert!(msg.contains("16 bytes"), "expected byte size: {msg}");

        // Binary file with NUL bytes
        let bin = dir.path().join("blob.bin");
        fs::write(&bin, b"\x7fELF\x00\x01\x02\x03").unwrap();
        let err = execute_read(&make_args(vec![bin.display().to_string()])).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("binary file (8 bytes); refusing to dump raw bytes"),
            "got: {msg}"
        );

        // Directory
        let err = execute_read(&make_args(vec![dir.path().display().to_string()])).unwrap_err();
        assert!(err.to_string().contains("is a directory"));

        // JPEG and GIF images
        let jpg = dir.path().join("photo.jpg");
        fs::write(&jpg, b"\xff\xd8\xff\xe0\x00\x10JFIF").unwrap();
        let err = execute_read(&make_args(vec![jpg.display().to_string()])).unwrap_err();
        assert!(err.to_string().contains("JPEG") && err.to_string().contains("view_image"));

        let gif = dir.path().join("anim.gif");
        fs::write(&gif, b"GIF89a\x01\x00\x01\x00").unwrap();
        let err = execute_read(&make_args(vec![gif.display().to_string()])).unwrap_err();
        assert!(err.to_string().contains("GIF") && err.to_string().contains("view_image"));

        // Missing file
        let missing = dir.path().join("nope.rs");
        let err = execute_read(&make_args(vec![missing.display().to_string()])).unwrap_err();
        assert!(matches!(err, ReadError::NotFound { .. }));

        // Empty file succeeds cleanly
        let empty = dir.path().join("empty.rs");
        fs::write(&empty, "").unwrap();
        let out = execute_read(&make_args(vec![empty.display().to_string()])).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn json_output_roundtrips_cleanly() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("hello.rs");
        fs::write(&file, "fn main() {\n    println!(\"hi\");\n}\n").unwrap();

        let mut args = make_args(vec![file.display().to_string()]);
        args.lines = vec!["1:2".to_string()];
        args.json = true;
        let out = execute_read(&args).unwrap();
        let parsed: ReadJsonOutput = serde_json::from_str(&out).expect("valid JSON");
        assert_eq!(parsed.files.len(), 1);
        let f = &parsed.files[0];
        assert_eq!(f.total_lines, 3);
        assert_eq!(f.mode, "lines");
        assert!(!f.truncated);
        assert_eq!(f.ranges, vec![[1, 2]]);
        assert_eq!(f.lines.len(), 2);
        assert_eq!(f.lines[0].line, 1);
        assert_eq!(f.lines[0].hash, compute_hashline_tag("fn main() {"));
        assert_eq!(f.lines[0].text, "fn main() {");
        assert_eq!(f.lines[1].line, 2);
        assert_eq!(
            f.lines[1].hash,
            compute_hashline_tag("    println!(\"hi\");")
        );
    }
}
