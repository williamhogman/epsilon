//! Deterministic code reading CLI (`epsilon read`).
//!
//! Stays strictly inside epsilon's 2-tool core (`bash` + `view_image`, `[D17]`, ADR 0003) by
//! providing an ultra-fast, zero-external-dependency subcommand for line slicing, canonical
//! hashline tagging (shared bit-for-bit with `epsilon patch`), bounded progressive previews, and
//! binary/image fail-closed guards.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use clap::Args;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default line threshold before bounded progressive preview activates.
pub const DEFAULT_MAX_LINES: usize = 250;
/// Default byte threshold before bounded progressive preview activates.
pub const DEFAULT_MAX_BYTES: usize = 16_384;
/// Default byte cap when explicit `--lines` / inline ranges are requested.
pub const DEFAULT_EXPLICIT_LINES_MAX_BYTES: usize = 32_768;
/// Number of leading lines emitted in the bounded progressive preview.
pub const PROGRESSIVE_PREVIEW_LINES: usize = 40;
/// Per-line character cap in non-raw modes to protect context against minified files.
pub const MAX_LINE_CHARS: usize = 1_000;
/// Number of leading bytes inspected for image magic headers and NUL bytes.
const BINARY_SNIFF_BYTES: usize = 8_192;

const READ_AFTER_HELP: &str = "\
Examples:
  Small file or bounded progressive preview (first 40 lines for large files):
    epsilon read crates/epsilon-cli/src/read.rs

  Line slices (inline multi-range or --lines / -r):
    epsilon read src/lib.rs:1-40,210-260
    epsilon read src/lib.rs --lines 10:50 --hashline
    epsilon read src/lib.rs -r -20:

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

    /// Maximum lines before bounded progressive preview activates (default 250).
    #[arg(long = "max-lines", value_name = "N")]
    pub max_lines: Option<usize>,

    /// Maximum bytes before bounded progressive preview (default 16384) or explicit `--lines` truncation (default 32768).
    #[arg(long = "max-bytes", value_name = "N")]
    pub max_bytes: Option<usize>,

    /// Print raw unmodified lines (no line numbers, no per-line truncation, no progressive cap).
    #[arg(long = "raw")]
    pub raw: bool,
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
pub fn run_read_command(args: ReadArgs, json_out: bool) -> Result<(), ReadError> {
    let rendered = execute_read_with_json(&args, json_out)?;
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
    execute_read_with_json(args, false)
}

pub fn execute_read_with_json(args: &ReadArgs, json_out: bool) -> Result<String, ReadError> {
    validate_args(args)?;

    let cli_ranges = parse_all_line_specs(&args.lines)?;
    let mut results = Vec::with_capacity(args.paths.len());

    for raw_arg in &args.paths {
        let (path, inline_ranges) = split_path_and_inline_range(raw_arg)?;
        let mut combined_ranges = inline_ranges;
        combined_ranges.extend(cli_ranges.iter().copied());

        let res = read_single_file(&path, &combined_ranges, args)?;
        results.push(res);
    }

    if json_out {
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

    // Mode 1: Explicit `--lines` or inline ranges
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
        let preview_end = total_lines.min(PROGRESSIVE_PREVIEW_LINES);
        let mut text_body = String::new();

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
            "[{display_path}: {total_lines} lines, {total_bytes} bytes. Use: epsilon read {display_path} --lines A:B | --hashline | --raw]"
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
            max_lines: None,
            max_bytes: None,
            raw: false,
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
        assert!(out.contains("# Preview (first 40 lines)"));
        assert!(out.contains("40|}"));
        assert!(!out.contains("41|pub fn func_9()"));
        assert!(out.contains("300 lines"));
        assert!(out.contains("Use: epsilon read"));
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
        let out = execute_read_with_json(&args, true).unwrap();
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
