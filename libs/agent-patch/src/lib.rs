//! Deterministic atomic CLI edit helper (`epsilon patch`, ADR 0003 `[D17]`, PR-03, PR-08).
//!
//! Applies deterministic lossless edits from CLI flags, auto-detected raw multiline blocks on
//! stdin (`FILE: <path>` + `<<<<<<< SEARCH` / `=======` / `>>>>>>> REPLACE` or hashline anchor
//! directives `REPLACE` / `INSERT_AFTER` / `DELETE`), or JSON on stdin.
//!
//! Matching uses a strict 5-tier lossless ladder (`Exact` -> `LineEndingNormalized` ->
//! `TrailingWhitespaceNormalized` -> `UnicodePunctuationNormalized` ->
//! `IndentationFlexibleReindent`) plus zero-transcription `HashlineAnchor` edits, failing closed
//! on ambiguity, missing targets, stale hashes, or unsafe mixed-indent outdents, and persisting
//! atomically via a same-directory temp file (`sync_all` + rename) after two-phase in-memory
//! validation.

#![cfg_attr(not(test), forbid(unsafe_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;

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

/// Deterministic matching tier that resolved a hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchTier {
    Exact,
    LineEndingNormalized,
    TrailingWhitespaceNormalized,
    UnicodePunctuationNormalized,
    IndentationFlexibleReindent,
    HashlineAnchor,
}

impl MatchTier {
    /// Stable snake_case label matching JSON serialization.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::LineEndingNormalized => "line_ending_normalized",
            Self::TrailingWhitespaceNormalized => "trailing_whitespace_normalized",
            Self::UnicodePunctuationNormalized => "unicode_punctuation_normalized",
            Self::IndentationFlexibleReindent => "indentation_flexible_reindent",
            Self::HashlineAnchor => "hashline_anchor",
        }
    }
}

impl fmt::Display for MatchTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One matched span location reported in ambiguity or out-of-scope diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchLocation {
    pub start_line: usize,
    pub end_line: usize,
    pub preview: String,
}

/// Diagnostic-only near-miss report emitted on `PatchError::NotFound` (never auto-applied).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearMissReport {
    pub start_line: usize,
    pub end_line: usize,
    pub similarity_pct: u8,
    pub diff_lines: Vec<String>,
    pub hint: String,
}

/// Errors returned by [`apply_edits`], [`apply_edits_with_options`], and [`apply_single_edit`].
#[derive(Debug, Error)]
pub enum PatchError {
    #[error("invalid patch specification: {0}")]
    InvalidSpec(String),

    #[error(
        "{}",
        format_not_found(
            .path,
            *.hunk_index,
            .outside_scope.as_deref(),
            .near_miss.as_deref(),
            .detail.as_deref()
        )
    )]
    NotFound {
        path: PathBuf,
        hunk_index: usize,
        outside_scope: Option<Vec<MatchLocation>>,
        near_miss: Option<Box<NearMissReport>>,
        detail: Option<String>,
    },

    #[error("{}", format_ambiguous(.path, *.hunk_index, *.count, *.tier, .locations))]
    Ambiguous {
        path: PathBuf,
        hunk_index: usize,
        count: usize,
        tier: MatchTier,
        locations: Vec<MatchLocation>,
    },

    #[error("{}", format_hash_mismatch(.path, *.hunk_index, .reason, .context))]
    HashMismatch {
        path: PathBuf,
        hunk_index: usize,
        reason: String,
        context: String,
    },

    #[error("hunk #{hunk_index} in '{path}': cannot safely re-indent replacement: {reason}")]
    ReindentFailed {
        path: PathBuf,
        hunk_index: usize,
        reason: String,
    },

    #[error("{}", format_batch_failed(.errors))]
    BatchFailed { errors: Vec<PatchError> },

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Convenience result alias for patch operations.
pub type PatchResult<T> = Result<T, PatchError>;

/// Options controlling patch execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PatchOptions {
    /// Restrict matching to Tier 1 (`Exact`) only.
    pub strict: bool,
    /// Validate and stage all hunks in memory without modifying any file on disk.
    pub dry_run: bool,
}

/// Single 1-based line + 2-char hex hashline anchor reference (`<line>:<hash>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashlineAnchorRef {
    pub line: usize,
    pub hash: String,
}

/// Zero-transcription hashline edit operation anchored to exact file line hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HashlineOp {
    Replace {
        start: HashlineAnchorRef,
        end: HashlineAnchorRef,
        lines: Vec<String>,
    },
    InsertAfter {
        anchor: HashlineAnchorRef,
        lines: Vec<String>,
    },
    Delete {
        start: HashlineAnchorRef,
        end: HashlineAnchorRef,
    },
}

/// Single search/replace or hashline edit against one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEdit {
    pub file: PathBuf,
    pub old: String,
    pub new: String,
    #[serde(default)]
    pub replace_all: bool,
    #[serde(default)]
    pub line_range: Option<(usize, usize)>,
    #[serde(default)]
    pub strict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hashline: Option<HashlineOp>,
}

/// One search/replace step inside a [`FilePatchBatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditStep {
    pub old: String,
    pub new: String,
    #[serde(default)]
    pub replace_all: bool,
    #[serde(default)]
    pub line_range: Option<(usize, usize)>,
    #[serde(default)]
    pub strict: bool,
}

/// Multiple sequential edits targeting a single file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePatchBatch {
    pub file: PathBuf,
    pub edits: Vec<EditStep>,
}

/// Supported JSON stdin patch payloads (strict `#[serde(deny_unknown_fields)]`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum JsonPatchSpec {
    Single(FileEdit),
    SingleFileBatch(FilePatchBatch),
    Many(Vec<FileEdit>),
}

const RAW_SEARCH_MARKER: &str = "<<<<<<< SEARCH";
const RAW_DIVIDER_MARKER: &str = "=======";
const RAW_REPLACE_MARKER: &str = ">>>>>>> REPLACE";
const HASHLINE_END_MARKER: &str = "END";
const HASHLINE_ALT_END_MARKER: &str = ">>>>>>> END";

const JSON_STDIN_HINT: &str = r#"JSON stdin accepts one of these forms
  Single edit        {"file":"a.rs","old":"x\ny","new":"z"}
  Single-file batch  {"file":"a.rs","edits":[{"old":"x","new":"y"},{"old":"a","new":"b"}]}
  Flat array         [{"file":"a.rs","old":"x","new":"y"},{"file":"b.rs","old":"a","new":"b"}]
For multiple files, put `file`, `old` and `new` on each array item. Do not nest `edits` batches.
Use JSON for literal conflict or patch markers. Escape line breaks as `\n`."#;

const RAW_CONFLICT_MARKER_HINT: &str = "use JSON stdin (`{\"file\":\"<path>\",\"edits\":[{\"old\":\"...\",\"new\":\"...\"}]}`) or `--file <path> --old <old> --new <new>` when editing files containing literal conflict or patch markers (`<<<<<<<`, `=======`, `>>>>>>>`)";

/// Returns `true` for column-0 git merge-conflict opening markers (`<<<<<<<` or
/// `<<<<<<< <label>`, including nested `<<<<<<< SEARCH` variants).
fn is_conflict_start_marker(line: &str) -> bool {
    line.strip_prefix("<<<<<<<")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
}

/// Returns `true` for column-0 git merge-conflict closing markers (`>>>>>>>` or
/// `>>>>>>> <label>`, including nested `>>>>>>> REPLACE` variants).
fn is_conflict_end_marker(line: &str) -> bool {
    line.strip_prefix(">>>>>>>")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
}

const MAX_NEAR_MISS_FILE_LINES: usize = 20_000;
const MAX_NEAR_MISS_OLD_LINES: usize = 200;
const MAX_NEAR_MISS_DIFF_LINES: usize = 24;
const MAX_LEVENSHTEIN_LINE_CHARS: usize = 256;
const NEAR_MISS_THRESHOLD: f64 = 0.55;
const TIER5_SINGLE_LINE_MIN_NON_WS_CHARS: usize = 12;

impl JsonPatchSpec {
    /// Parse a stdin patch specification fail-closed, auto-detecting JSON (when trimmed input
    /// starts with `{` or `[`) vs raw multiline `FILE:` / `<<<<<<< SEARCH` / hashline blocks (`PR-08`).
    pub fn parse_json(raw: &str) -> PatchResult<Vec<FileEdit>> {
        parse_stdin_spec(raw)
    }

    fn parse_strict_json(trimmed: &str) -> PatchResult<Vec<FileEdit>> {
        let parsed: Self = serde_json::from_str(trimmed).map_err(|err| {
            // Serde data errors can quote input or name the internal untagged enum.
            if err.is_data() {
                return PatchError::InvalidSpec(format!(
                    "malformed patch JSON (unsupported edit format)\n{JSON_STDIN_HINT}"
                ));
            }
            PatchError::InvalidSpec(format!(
                "malformed patch JSON at line {} column {}\n{JSON_STDIN_HINT}\n\
                 Raw FILE:/<<<<<<< SEARCH/=======/>>>>>>> REPLACE blocks work only without marker lines.",
                err.line(),
                err.column()
            ))
        })?;
        let edits = match parsed {
            Self::Single(edit) => vec![edit],
            Self::SingleFileBatch(batch) => batch
                .edits
                .into_iter()
                .map(|step| FileEdit {
                    file: batch.file.clone(),
                    old: step.old,
                    new: step.new,
                    replace_all: step.replace_all,
                    line_range: step.line_range,
                    strict: step.strict,
                    hashline: None,
                })
                .collect(),
            Self::Many(list) => list,
        };
        if edits.is_empty() {
            return Err(PatchError::InvalidSpec(
                "patch specification contains zero edits".to_owned(),
            ));
        }
        Ok(edits)
    }
}

/// Auto-detect and parse stdin patch input: JSON when leading non-whitespace starts with `{` or
/// `[`, otherwise raw multiline delimited SEARCH/REPLACE or hashline anchor blocks (`PR-08`).
pub fn parse_stdin_spec(raw: &str) -> PatchResult<Vec<FileEdit>> {
    let trimmed_start = raw.trim_start();
    if trimmed_start.is_empty() {
        return Err(PatchError::InvalidSpec(
            "patch input on stdin is empty".to_owned(),
        ));
    }
    if trimmed_start.starts_with('{') || trimmed_start.starts_with('[') {
        JsonPatchSpec::parse_strict_json(trimmed_start.trim_end())
    } else {
        parse_raw_block_spec(raw)
    }
}

/// Parse one or more raw multiline delimited SEARCH/REPLACE and/or hashline blocks fail-closed (`PR-08`).
///
/// Structural fail-closed invariants for raw `SEARCH/REPLACE` blocks:
/// - Every block between `<<<<<<< SEARCH` and `>>>>>>> REPLACE` must contain strictly one
///   `=======` divider line (`0` or `>= 2` fails closed, matching `trim_end_matches([' ', '\t'])`
///   consistently so trailing spaces/tabs cannot bypass delimiter checks).
/// - Neither `SEARCH` nor `REPLACE` payloads may contain nested `<<<<<<< SEARCH` /
///   `>>>>>>> REPLACE` delimiters or column-0 git merge-conflict markers (`<<<<<<<`,
///   `<<<<<<< <ref>`, `>>>>>>>`, `>>>>>>> <ref>`).
/// - All blocks in the input are parsed and validated before any [`FileEdit`] is returned or any
///   file is written on disk.
pub fn parse_raw_block_spec(raw: &str) -> PatchResult<Vec<FileEdit>> {
    enum State<'a> {
        Header,
        Search {
            file: PathBuf,
            replace_all: bool,
            line_range: Option<(usize, usize)>,
            strict: bool,
            start_line: usize,
            search_lines: Vec<(&'a str, &'a str)>,
        },
        Replace {
            file: PathBuf,
            replace_all: bool,
            line_range: Option<(usize, usize)>,
            strict: bool,
            start_line: usize,
            divider_line: usize,
            old: String,
            replace_lines: Vec<(&'a str, &'a str)>,
        },
        HashlineReplace {
            file: PathBuf,
            start: HashlineAnchorRef,
            end: HashlineAnchorRef,
            start_line: usize,
            lines: Vec<String>,
        },
        HashlineInsertAfter {
            file: PathBuf,
            anchor: HashlineAnchorRef,
            start_line: usize,
            lines: Vec<String>,
        },
    }

    let mut state = State::Header;
    let mut current_file: Option<PathBuf> = None;
    let mut pending_replace_all: Option<bool> = None;
    let mut pending_line_range: Option<(usize, usize)> = None;
    let mut pending_strict: Option<bool> = None;
    let mut has_unconsumed_header = false;
    let mut edits = Vec::new();

    for (idx, raw_line) in raw.split_inclusive('\n').enumerate() {
        let line_no = idx + 1;
        let (body, ending) = if let Some(stripped) = raw_line.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = raw_line.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (raw_line, "")
        };

        let trimmed_end = body.trim_end_matches([' ', '\t']);

        state = match state {
            State::Header => {
                if body.trim().is_empty() {
                    State::Header
                } else if trimmed_end == RAW_SEARCH_MARKER {
                    let Some(file) = current_file.clone() else {
                        return Err(PatchError::InvalidSpec(format!(
                            "line {line_no}: missing 'FILE: <path>' header before '{RAW_SEARCH_MARKER}'"
                        )));
                    };
                    let replace_all = pending_replace_all.take().unwrap_or(false);
                    let line_range = pending_line_range.take();
                    let strict = pending_strict.take().unwrap_or(false);
                    has_unconsumed_header = false;
                    State::Search {
                        file,
                        replace_all,
                        line_range,
                        strict,
                        start_line: line_no,
                        search_lines: Vec::new(),
                    }
                } else if trimmed_end == RAW_DIVIDER_MARKER
                    || trimmed_end == RAW_REPLACE_MARKER
                    || is_conflict_start_marker(trimmed_end)
                    || is_conflict_end_marker(trimmed_end)
                {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: unexpected delimiter/conflict marker '{trimmed_end}' outside SEARCH/REPLACE block (expected 'FILE: <path>', 'LINES: A-B', 'STRICT: true|false', 'replace_all: true|false', '{RAW_SEARCH_MARKER}', or hashline directive); {RAW_CONFLICT_MARKER_HINT}"
                    )));
                } else if let Some(directive) = try_parse_hashline_directive(trimmed_end, line_no)?
                {
                    let Some(file) = current_file.clone() else {
                        return Err(PatchError::InvalidSpec(format!(
                            "line {line_no}: missing 'FILE: <path>' header before hashline directive '{trimmed_end}'"
                        )));
                    };
                    if pending_replace_all.is_some()
                        || pending_line_range.is_some()
                        || pending_strict.is_some()
                    {
                        return Err(PatchError::InvalidSpec(format!(
                            "line {line_no}: 'LINES:', 'STRICT:', and 'replace_all:' headers apply only to '{RAW_SEARCH_MARKER}' blocks, not hashline directives"
                        )));
                    }
                    has_unconsumed_header = false;
                    match directive {
                        ParsedHashlineDirective::Replace { start, end } => State::HashlineReplace {
                            file,
                            start,
                            end,
                            start_line: line_no,
                            lines: Vec::new(),
                        },
                        ParsedHashlineDirective::InsertAfter { anchor } => {
                            State::HashlineInsertAfter {
                                file,
                                anchor,
                                start_line: line_no,
                                lines: Vec::new(),
                            }
                        }
                        ParsedHashlineDirective::Delete { start, end } => {
                            edits.push(FileEdit {
                                file,
                                old: String::new(),
                                new: String::new(),
                                replace_all: false,
                                line_range: None,
                                strict: false,
                                hashline: Some(HashlineOp::Delete { start, end }),
                            });
                            State::Header
                        }
                    }
                } else if let Some((key, val)) = body.split_once(':') {
                    match key.trim().to_ascii_lowercase().as_str() {
                        "file" => {
                            let path_str = val.trim();
                            if path_str.is_empty() {
                                return Err(PatchError::InvalidSpec(format!(
                                    "line {line_no}: empty path in 'FILE:' header"
                                )));
                            }
                            current_file = Some(PathBuf::from(path_str));
                            has_unconsumed_header = true;
                            State::Header
                        }
                        "replace_all" | "replace-all" => {
                            let parsed_bool = parse_bool_header(val, "replace_all", line_no)?;
                            pending_replace_all = Some(parsed_bool);
                            has_unconsumed_header = true;
                            State::Header
                        }
                        "lines" => {
                            let range = parse_lines_header(val, line_no)?;
                            pending_line_range = Some(range);
                            has_unconsumed_header = true;
                            State::Header
                        }
                        "strict" => {
                            let parsed_bool = parse_bool_header(val, "STRICT", line_no)?;
                            pending_strict = Some(parsed_bool);
                            has_unconsumed_header = true;
                            State::Header
                        }
                        _ => {
                            return Err(PatchError::InvalidSpec(format!(
                                "line {line_no}: unexpected header '{body}' (expected 'FILE: <path>', 'LINES: A-B', 'STRICT: true|false', 'replace_all: true|false', '{RAW_SEARCH_MARKER}', or hashline directive)"
                            )));
                        }
                    }
                } else {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: unexpected line '{body}' outside SEARCH/REPLACE block (expected 'FILE: <path>', 'LINES: A-B', 'STRICT: true|false', 'replace_all: true|false', '{RAW_SEARCH_MARKER}', or hashline directive)"
                    )));
                }
            }
            State::Search {
                file,
                replace_all,
                line_range,
                strict,
                start_line,
                mut search_lines,
            } => {
                if trimmed_end == RAW_DIVIDER_MARKER {
                    let old = join_block_lines(&search_lines);
                    State::Replace {
                        file,
                        replace_all,
                        line_range,
                        strict,
                        start_line,
                        divider_line: line_no,
                        old,
                        replace_lines: Vec::new(),
                    }
                } else if trimmed_end == RAW_SEARCH_MARKER {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: nested '{RAW_SEARCH_MARKER}' delimiter inside raw SEARCH block starting at line {start_line}; {RAW_CONFLICT_MARKER_HINT}"
                    )));
                } else if trimmed_end == RAW_REPLACE_MARKER {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: unexpected '{RAW_REPLACE_MARKER}' inside raw SEARCH block starting at line {start_line} before any '{RAW_DIVIDER_MARKER}' divider (missing '{RAW_DIVIDER_MARKER}' or nested marker); {RAW_CONFLICT_MARKER_HINT}"
                    )));
                } else if is_conflict_start_marker(trimmed_end)
                    || is_conflict_end_marker(trimmed_end)
                {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: conflict marker '{trimmed_end}' is not allowed inside raw SEARCH block starting at line {start_line}; {RAW_CONFLICT_MARKER_HINT}"
                    )));
                } else {
                    search_lines.push((body, ending));
                    State::Search {
                        file,
                        replace_all,
                        line_range,
                        strict,
                        start_line,
                        search_lines,
                    }
                }
            }
            State::Replace {
                file,
                replace_all,
                line_range,
                strict,
                start_line,
                divider_line,
                old,
                mut replace_lines,
            } => {
                if trimmed_end == RAW_REPLACE_MARKER {
                    if old.is_empty() {
                        return Err(PatchError::InvalidSpec(format!(
                            "line {start_line}: empty SEARCH block for '{}'",
                            file.display()
                        )));
                    }
                    let new = join_block_lines(&replace_lines);
                    edits.push(FileEdit {
                        file,
                        old,
                        new,
                        replace_all,
                        line_range,
                        strict,
                        hashline: None,
                    });
                    State::Header
                } else if trimmed_end == RAW_DIVIDER_MARKER {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: ambiguous extra '{RAW_DIVIDER_MARKER}' delimiter inside raw SEARCH/REPLACE block starting at line {start_line} (first '{RAW_DIVIDER_MARKER}' at line {divider_line}); raw SEARCH/REPLACE blocks must contain strictly one '{RAW_DIVIDER_MARKER}' divider — {RAW_CONFLICT_MARKER_HINT}"
                    )));
                } else if trimmed_end == RAW_SEARCH_MARKER {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: nested '{RAW_SEARCH_MARKER}' delimiter inside raw REPLACE block starting at line {start_line}; {RAW_CONFLICT_MARKER_HINT}"
                    )));
                } else if is_conflict_start_marker(trimmed_end)
                    || is_conflict_end_marker(trimmed_end)
                {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: conflict marker '{trimmed_end}' is not allowed inside raw REPLACE block starting at line {start_line}; {RAW_CONFLICT_MARKER_HINT}"
                    )));
                } else {
                    replace_lines.push((body, ending));
                    State::Replace {
                        file,
                        replace_all,
                        line_range,
                        strict,
                        start_line,
                        divider_line,
                        old,
                        replace_lines,
                    }
                }
            }
            State::HashlineReplace {
                file,
                start,
                end,
                start_line,
                mut lines,
            } => {
                let marker = body.trim_end_matches([' ', '\t']);
                if marker == HASHLINE_END_MARKER || marker == HASHLINE_ALT_END_MARKER {
                    edits.push(FileEdit {
                        file,
                        old: String::new(),
                        new: String::new(),
                        replace_all: false,
                        line_range: None,
                        strict: false,
                        hashline: Some(HashlineOp::Replace { start, end, lines }),
                    });
                    State::Header
                } else {
                    lines.push(body.to_owned());
                    State::HashlineReplace {
                        file,
                        start,
                        end,
                        start_line,
                        lines,
                    }
                }
            }
            State::HashlineInsertAfter {
                file,
                anchor,
                start_line,
                mut lines,
            } => {
                let marker = body.trim_end_matches([' ', '\t']);
                if marker == HASHLINE_END_MARKER || marker == HASHLINE_ALT_END_MARKER {
                    if lines.is_empty() {
                        return Err(PatchError::InvalidSpec(format!(
                            "line {start_line}: empty INSERT_AFTER block for '{}'",
                            file.display()
                        )));
                    }
                    edits.push(FileEdit {
                        file,
                        old: String::new(),
                        new: String::new(),
                        replace_all: false,
                        line_range: None,
                        strict: false,
                        hashline: Some(HashlineOp::InsertAfter { anchor, lines }),
                    });
                    State::Header
                } else {
                    lines.push(body.to_owned());
                    State::HashlineInsertAfter {
                        file,
                        anchor,
                        start_line,
                        lines,
                    }
                }
            }
        };
    }

    match state {
        State::Header => {}
        State::Search { start_line, .. } => {
            return Err(PatchError::InvalidSpec(format!(
                "unterminated SEARCH block starting at line {start_line}: missing '{RAW_DIVIDER_MARKER}' delimiter"
            )));
        }
        State::Replace { start_line, .. } => {
            return Err(PatchError::InvalidSpec(format!(
                "unterminated REPLACE block starting at line {start_line}: missing '{RAW_REPLACE_MARKER}' delimiter"
            )));
        }
        State::HashlineReplace { start_line, .. } => {
            return Err(PatchError::InvalidSpec(format!(
                "unterminated hashline REPLACE block starting at line {start_line}: missing '{HASHLINE_END_MARKER}' delimiter"
            )));
        }
        State::HashlineInsertAfter { start_line, .. } => {
            return Err(PatchError::InvalidSpec(format!(
                "unterminated hashline INSERT_AFTER block starting at line {start_line}: missing '{HASHLINE_END_MARKER}' delimiter"
            )));
        }
    }

    if has_unconsumed_header {
        return Err(PatchError::InvalidSpec(format!(
            "dangling header at end of patch input with no following '{RAW_SEARCH_MARKER}' or hashline block"
        )));
    }
    if edits.is_empty() {
        return Err(PatchError::InvalidSpec(
            "patch specification contains zero edits".to_owned(),
        ));
    }

    Ok(edits)
}

enum ParsedHashlineDirective {
    Replace {
        start: HashlineAnchorRef,
        end: HashlineAnchorRef,
    },
    InsertAfter {
        anchor: HashlineAnchorRef,
    },
    Delete {
        start: HashlineAnchorRef,
        end: HashlineAnchorRef,
    },
}

fn try_parse_hashline_directive(
    line: &str,
    line_no: usize,
) -> PatchResult<Option<ParsedHashlineDirective>> {
    let trimmed = line.trim();
    let mut parts = trimmed.split_whitespace();
    let Some(cmd) = parts.next() else {
        return Ok(None);
    };
    let upper = cmd.to_ascii_uppercase();
    if !matches!(upper.as_str(), "REPLACE" | "INSERT_AFTER" | "DELETE") {
        return Ok(None);
    }
    let Some(spec) = parts.next() else {
        return Err(PatchError::InvalidSpec(format!(
            "line {line_no}: hashline directive '{upper}' requires an anchor (<line>:<hash>)"
        )));
    };
    if let Some(extra) = parts.next() {
        return Err(PatchError::InvalidSpec(format!(
            "line {line_no}: unexpected trailing token '{extra}' in hashline directive '{trimmed}'"
        )));
    }

    match upper.as_str() {
        "REPLACE" => {
            let (start, end) = parse_hashline_range(spec, line_no)?;
            Ok(Some(ParsedHashlineDirective::Replace { start, end }))
        }
        "INSERT_AFTER" => {
            if spec.contains("..") {
                return Err(PatchError::InvalidSpec(format!(
                    "line {line_no}: 'INSERT_AFTER' expects a single anchor '<line>:<hash>', not a range '{spec}'"
                )));
            }
            let anchor = parse_hashline_anchor(spec, line_no)?;
            Ok(Some(ParsedHashlineDirective::InsertAfter { anchor }))
        }
        "DELETE" => {
            let (start, end) = parse_hashline_range(spec, line_no)?;
            Ok(Some(ParsedHashlineDirective::Delete { start, end }))
        }
        _ => Ok(None),
    }
}

fn parse_hashline_range(
    spec: &str,
    line_no: usize,
) -> PatchResult<(HashlineAnchorRef, HashlineAnchorRef)> {
    if let Some((left, right)) = spec.split_once("..") {
        let start = parse_hashline_anchor(left, line_no)?;
        let end = parse_hashline_anchor(right, line_no)?;
        if start.line > end.line {
            return Err(PatchError::InvalidSpec(format!(
                "line {line_no}: invalid hashline range '{spec}' (start line {} > end line {})",
                start.line, end.line
            )));
        }
        Ok((start, end))
    } else {
        let anchor = parse_hashline_anchor(spec, line_no)?;
        Ok((anchor.clone(), anchor))
    }
}

fn parse_hashline_anchor(token: &str, line_no: usize) -> PatchResult<HashlineAnchorRef> {
    let Some((line_str, hash_str)) = token.split_once(':') else {
        return Err(PatchError::InvalidSpec(format!(
            "line {line_no}: invalid hashline anchor '{token}' (expected '<line>:<2-hex-hash>')"
        )));
    };
    let line: usize = line_str.parse().map_err(|_| {
        PatchError::InvalidSpec(format!(
            "line {line_no}: invalid line number '{line_str}' in hashline anchor '{token}'"
        ))
    })?;
    if line == 0 {
        return Err(PatchError::InvalidSpec(format!(
            "line {line_no}: hashline anchor line number must be >= 1 (got '{token}')"
        )));
    }
    if hash_str.len() != 2 || !hash_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PatchError::InvalidSpec(format!(
            "line {line_no}: invalid 2-char hex hashline tag '{hash_str}' in '{token}'"
        )));
    }
    Ok(HashlineAnchorRef {
        line,
        hash: hash_str.to_ascii_lowercase(),
    })
}

fn parse_bool_header(val: &str, name: &str, line_no: usize) -> PatchResult<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(PatchError::InvalidSpec(format!(
            "line {line_no}: invalid '{name}' value '{other}' (expected 'true' or 'false')"
        ))),
    }
}

fn parse_lines_header(val: &str, line_no: usize) -> PatchResult<(usize, usize)> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(PatchError::InvalidSpec(format!(
            "line {line_no}: empty 'LINES:' header (expected 'A-B', 'A:B', or 'A')"
        )));
    }
    let parsed = if let Some((a, b)) = trimmed.split_once('-') {
        (a.trim(), b.trim())
    } else if let Some((a, b)) = trimmed.split_once(':') {
        (a.trim(), b.trim())
    } else {
        (trimmed, trimmed)
    };
    let start: usize = parsed.0.parse().map_err(|_| {
        PatchError::InvalidSpec(format!(
            "line {line_no}: invalid start line '{}' in 'LINES: {trimmed}'",
            parsed.0
        ))
    })?;
    let end: usize = parsed.1.parse().map_err(|_| {
        PatchError::InvalidSpec(format!(
            "line {line_no}: invalid end line '{}' in 'LINES: {trimmed}'",
            parsed.1
        ))
    })?;
    if start == 0 || start > end {
        return Err(PatchError::InvalidSpec(format!(
            "line {line_no}: invalid 'LINES: {trimmed}' range (must satisfy 1 <= start <= end)"
        )));
    }
    Ok((start, end))
}

fn join_block_lines(lines: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (body, ending)) in lines.iter().enumerate() {
        out.push_str(body);
        if idx + 1 < lines.len() {
            out.push_str(ending);
        }
    }
    out
}

/// Per-file summary emitted after atomic persistence (or dry-run validation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchedFileReport {
    pub file: PathBuf,
    pub replacements: usize,
    pub bytes_written: usize,
    #[serde(default)]
    pub match_tiers: Vec<MatchTier>,
}

/// Apply one search/replace or hashline edit atomically with default options (`PR-08`).
pub fn apply_single_edit(edit: &FileEdit) -> PatchResult<PatchedFileReport> {
    apply_single_edit_with_options(edit, PatchOptions::default())
}

/// Apply one search/replace or hashline edit atomically with explicit [`PatchOptions`] (`PR-08`).
pub fn apply_single_edit_with_options(
    edit: &FileEdit,
    options: PatchOptions,
) -> PatchResult<PatchedFileReport> {
    let mut reports = apply_edits_with_options(std::slice::from_ref(edit), options)?;
    Ok(reports.remove(0))
}

/// Validate and apply one or more edits across one or more files with default options (`PR-08`).
pub fn apply_edits(edits: &[FileEdit]) -> PatchResult<Vec<PatchedFileReport>> {
    apply_edits_with_options(edits, PatchOptions::default())
}

/// Validate and apply one or more edits across one or more files with explicit [`PatchOptions`].
///
/// All files are read, validated, and transformed in memory BEFORE any file is atomically persisted
/// via temp-file (`sync_all`) + rename in the target file's directory (`PR-08`). If ANY hunk fails,
/// ZERO files are modified on disk.
pub fn apply_edits_with_options(
    edits: &[FileEdit],
    options: PatchOptions,
) -> PatchResult<Vec<PatchedFileReport>> {
    if edits.is_empty() {
        return Err(PatchError::InvalidSpec(
            "patch requires at least one edit".to_owned(),
        ));
    }

    // Resolve every target path via `fs::canonicalize` fail-closed before grouping so symlinks
    // are preserved (writes hit the canonical target in its own parent directory) and aliased
    // paths (e.g. `a.txt` + `./a.txt` or symlink + target) coalesce sequentially onto one buffer.
    let mut per_file: BTreeMap<PathBuf, Vec<(usize, &FileEdit)>> = BTreeMap::new();
    for (idx, edit) in edits.iter().enumerate() {
        let hunk_index = idx + 1;
        if edit.file.as_os_str().is_empty() {
            return Err(PatchError::InvalidSpec(format!(
                "hunk #{hunk_index}: edit target 'file' path must not be empty"
            )));
        }
        if let Some((start, end)) = edit.line_range
            && (start == 0 || start > end)
        {
            return Err(PatchError::InvalidSpec(format!(
                "hunk #{hunk_index} in '{}': invalid line_range ({start}, {end}) (must satisfy 1 <= start <= end)",
                edit.file.display()
            )));
        }
        if let Some(op) = &edit.hashline {
            validate_hashline_op_shape(op, &edit.file, hunk_index)?;
        } else if edit.old.is_empty() {
            return Err(PatchError::InvalidSpec(format!(
                "hunk #{hunk_index}: edit 'old' text for '{}' must not be empty",
                edit.file.display()
            )));
        }
        let canonical = fs::canonicalize(&edit.file).map_err(|source| PatchError::Io {
            path: edit.file.clone(),
            source,
        })?;
        per_file
            .entry(canonical)
            .or_default()
            .push((hunk_index, edit));
    }

    // Phase 1: acquire advisory per-file locks in canonical sorted `BTreeMap` order (preventing
    // AB/BA deadlocks across multi-file batches and serializing concurrent read-modify-write
    // callers across threads and processes), then load and apply every edit in memory (fail closed
    // before creating temp files or touching disk).
    struct StagedFile {
        path: PathBuf,
        content: String,
        original_bytes: Option<Vec<u8>>,
        permissions: fs::Permissions,
        replacements: usize,
        match_tiers: Vec<MatchTier>,
    }

    let multi_file = per_file.len() > 1;
    let mut held_locks: Vec<fs::File> = Vec::with_capacity(per_file.len());
    let mut locked_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut staged: Vec<StagedFile> = Vec::with_capacity(per_file.len());
    let mut collected_errors: Vec<PatchError> = Vec::new();

    for (path, file_edits) in per_file {
        let (mut locked_file, metadata) =
            open_and_lock_target(&path, !options.dry_run, &mut locked_inodes)?;
        let permissions = metadata.permissions();
        let mut content = String::new();
        locked_file
            .read_to_string(&mut content)
            .map_err(|source| PatchError::Io {
                path: path.clone(),
                source,
            })?;
        let original_bytes = (multi_file && !options.dry_run).then(|| content.as_bytes().to_vec());
        held_locks.push(locked_file);

        let mut total_replacements = 0usize;
        let mut match_tiers = Vec::with_capacity(file_edits.len());
        let mut idx = 0usize;

        while idx < file_edits.len() {
            if file_edits[idx].1.hashline.is_some() {
                // Coalesce contiguous hashline edits for this file into a snapshot-anchored batch
                // (validated against the same snapshot, non-overlapping, applied bottom-up).
                let start_idx = idx;
                while idx < file_edits.len() && file_edits[idx].1.hashline.is_some() {
                    idx += 1;
                }
                let group: Vec<(usize, &HashlineOp)> = file_edits[start_idx..idx]
                    .iter()
                    .filter_map(|(hunk_idx, edit)| edit.hashline.as_ref().map(|op| (*hunk_idx, op)))
                    .collect();
                match apply_hashline_batch(&path, &content, &group) {
                    Ok((updated, count)) => {
                        content = updated;
                        total_replacements += count;
                        for _ in 0..count {
                            match_tiers.push(MatchTier::HashlineAnchor);
                        }
                    }
                    Err(mut errs) => {
                        collected_errors.append(&mut errs);
                    }
                }
            } else {
                let (hunk_index, edit) = file_edits[idx];
                idx += 1;
                let effective_strict = options.strict || edit.strict;
                match apply_tiered_replace(
                    &path,
                    hunk_index,
                    &content,
                    &edit.old,
                    &edit.new,
                    edit.replace_all,
                    edit.line_range,
                    effective_strict,
                ) {
                    Ok((updated, count, tier)) => {
                        content = updated;
                        total_replacements += count;
                        match_tiers.push(tier);
                    }
                    Err(err) => {
                        collected_errors.push(err);
                    }
                }
            }
        }

        staged.push(StagedFile {
            path,
            content,
            original_bytes,
            permissions,
            replacements: total_replacements,
            match_tiers,
        });
    }

    if !collected_errors.is_empty() {
        return Err(if collected_errors.len() == 1 {
            collected_errors.remove(0)
        } else {
            PatchError::BatchFailed {
                errors: collected_errors,
            }
        });
    }

    if options.dry_run {
        let reports = staged
            .into_iter()
            .map(|s| PatchedFileReport {
                file: s.path,
                replacements: s.replacements,
                bytes_written: 0,
                match_tiers: s.match_tiers,
            })
            .collect();
        drop(held_locks);
        return Ok(reports);
    }

    // Phase 2a: prepare, lock, write, fsync, and chmod EVERY same-directory temp file BEFORE
    // renaming any target file so permission/filesystem errors leave the entire batch untouched.
    let mut prepared: Vec<PreparedWrite> = Vec::with_capacity(staged.len());
    for s in staged {
        let tmp = prepare_atomic_write(&s.path, s.content.as_bytes(), s.permissions.clone())?;
        prepared.push(PreparedWrite {
            path: s.path,
            tmp,
            bytes_written: s.content.len(),
            original_bytes: s.original_bytes,
            permissions: s.permissions,
            replacements: s.replacements,
            match_tiers: s.match_tiers,
        });
    }

    // Phase 2b: commit all prepared temp files with rollback on mid-commit failure while keeping
    // both the old target inode locks (`held_locks`) and new persisted inode locks (`persisted_locks`)
    // held until the entire batch completes.
    let (reports, persisted_locks) = commit_prepared_writes(prepared)?;
    drop(persisted_locks);
    drop(held_locks);

    Ok(reports)
}

fn validate_hashline_op_shape(op: &HashlineOp, file: &Path, hunk_index: usize) -> PatchResult<()> {
    let check_anchor = |a: &HashlineAnchorRef| -> PatchResult<()> {
        if a.line == 0 {
            return Err(PatchError::InvalidSpec(format!(
                "hunk #{hunk_index} in '{}': hashline line number must be >= 1",
                file.display()
            )));
        }
        if a.hash.len() != 2 || !a.hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PatchError::InvalidSpec(format!(
                "hunk #{hunk_index} in '{}': invalid 2-char hex hashline tag '{}'",
                file.display(),
                a.hash
            )));
        }
        Ok(())
    };
    match op {
        HashlineOp::Replace { start, end, .. } | HashlineOp::Delete { start, end } => {
            check_anchor(start)?;
            check_anchor(end)?;
            if start.line > end.line {
                return Err(PatchError::InvalidSpec(format!(
                    "hunk #{hunk_index} in '{}': invalid hashline range {}..{} (start > end)",
                    file.display(),
                    start.line,
                    end.line
                )));
            }
        }
        HashlineOp::InsertAfter { anchor, lines } => {
            check_anchor(anchor)?;
            if lines.is_empty() {
                return Err(PatchError::InvalidSpec(format!(
                    "hunk #{hunk_index} in '{}': empty INSERT_AFTER block",
                    file.display()
                )));
            }
        }
    }
    Ok(())
}

// =============================================================================
// Line Indexing, Dominant EOL, and Scope Calculation
// =============================================================================

#[derive(Debug, Clone, Copy)]
struct LineSpan {
    line_no: usize, // 1-based
    start: usize,
    body_end: usize,
    end: usize,
}

#[derive(Debug, Clone, Copy)]
struct ScopeWindow {
    byte_start: usize,
    byte_end: usize,
    line_start: usize, // 0-based inclusive
    line_end: usize,   // 0-based exclusive
}

fn compute_line_spans(content: &str) -> Vec<LineSpan> {
    let mut spans = Vec::new();
    let mut offset = 0usize;
    for (idx, chunk) in content.split_inclusive('\n').enumerate() {
        let start = offset;
        let end = offset + chunk.len();
        let body_end = if chunk.ends_with("\r\n") {
            end - 2
        } else if chunk.ends_with('\n') {
            end - 1
        } else {
            end
        };
        spans.push(LineSpan {
            line_no: idx + 1,
            start,
            body_end,
            end,
        });
        offset = end;
    }
    spans
}

fn detect_dominant_eol(content: &str) -> &'static str {
    let bytes = content.as_bytes();
    let mut crlf = 0usize;
    let mut lf_only = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            if i > 0 && bytes[i - 1] == b'\r' {
                crlf += 1;
            } else {
                lf_only += 1;
            }
        }
    }
    if crlf > lf_only { "\r\n" } else { "\n" }
}

fn normalize_eol_to(text: &str, eol: &str) -> String {
    let lf = text.replace("\r\n", "\n");
    if eol == "\r\n" {
        lf.replace('\n', "\r\n")
    } else {
        lf
    }
}

fn resolve_scope(
    content: &str,
    line_spans: &[LineSpan],
    line_range: Option<(usize, usize)>,
) -> Option<ScopeWindow> {
    let total = line_spans.len();
    match line_range {
        None => Some(ScopeWindow {
            byte_start: 0,
            byte_end: content.len(),
            line_start: 0,
            line_end: total,
        }),
        Some((start_line, end_line)) => {
            if total == 0 || start_line > total {
                return None;
            }
            let effective_end = end_line.min(total);
            let line_start = start_line - 1;
            let line_end = effective_end;
            Some(ScopeWindow {
                byte_start: line_spans[line_start].start,
                byte_end: line_spans[line_end - 1].end,
                line_start,
                line_end,
            })
        }
    }
}

fn line_range_for_bytes(
    line_spans: &[LineSpan],
    byte_start: usize,
    byte_end: usize,
) -> (usize, usize) {
    if line_spans.is_empty() {
        return (1, 1);
    }
    let start_idx = line_spans
        .partition_point(|s| s.end <= byte_start)
        .min(line_spans.len() - 1);
    let last_byte = byte_end.saturating_sub(1).max(byte_start);
    let end_idx = line_spans
        .partition_point(|s| s.end <= last_byte)
        .min(line_spans.len() - 1);
    (line_spans[start_idx].line_no, line_spans[end_idx].line_no)
}

fn preview_line(content: &str, line_spans: &[LineSpan], line_no: usize) -> String {
    let Some(span) = line_spans.get(line_no.saturating_sub(1)) else {
        return String::new();
    };
    let body = content[span.start..span.body_end].trim();
    const MAX_PREVIEW_CHARS: usize = 80;
    if body.chars().count() <= MAX_PREVIEW_CHARS {
        body.to_owned()
    } else {
        let mut s: String = body.chars().take(MAX_PREVIEW_CHARS - 3).collect();
        s.push_str("...");
        s
    }
}

// =============================================================================
// 5-Tier Deterministic Lossless Matching Ladder
// =============================================================================

#[derive(Debug, Clone)]
struct MatchedSpan {
    byte_start: usize,
    byte_end: usize,
    replacement: String,
    start_line: usize,
    end_line: usize,
}

#[allow(clippy::too_many_arguments)]
fn apply_tiered_replace(
    path: &Path,
    hunk_index: usize,
    content: &str,
    old: &str,
    new: &str,
    replace_all: bool,
    line_range: Option<(usize, usize)>,
    strict: bool,
) -> PatchResult<(String, usize, MatchTier)> {
    let line_spans = compute_line_spans(content);
    let dominant_eol = detect_dominant_eol(content);

    let Some(scope) = resolve_scope(content, &line_spans, line_range) else {
        let detail = line_range.map(|(s, e)| {
            format!(
                "supplied LINES range {s}-{e} starts past end of file ({} lines)",
                line_spans.len()
            )
        });
        let outside_scope =
            find_matches_outside_scope(content, &line_spans, old, new, dominant_eol, strict, None);
        return Err(PatchError::NotFound {
            path: path.to_path_buf(),
            hunk_index,
            outside_scope,
            near_miss: None,
            detail,
        });
    };

    let tiers: &[MatchTier] = if strict {
        &[MatchTier::Exact]
    } else {
        &[
            MatchTier::Exact,
            MatchTier::LineEndingNormalized,
            MatchTier::TrailingWhitespaceNormalized,
            MatchTier::UnicodePunctuationNormalized,
            MatchTier::IndentationFlexibleReindent,
        ]
    };

    for &tier in tiers {
        let matches = run_tier(
            tier,
            path,
            hunk_index,
            content,
            &line_spans,
            scope,
            old,
            new,
            replace_all,
            dominant_eol,
        )?;
        if !matches.is_empty() {
            if matches.len() > 1 && !replace_all {
                let locations = matches
                    .iter()
                    .map(|m| MatchLocation {
                        start_line: m.start_line,
                        end_line: m.end_line,
                        preview: preview_line(content, &line_spans, m.start_line),
                    })
                    .collect();
                return Err(PatchError::Ambiguous {
                    path: path.to_path_buf(),
                    hunk_index,
                    count: matches.len(),
                    tier,
                    locations,
                });
            }
            let updated = apply_matched_spans(content, &matches);
            return Ok((updated, matches.len(), tier));
        }
    }

    // All eligible tiers returned 0 matches -> run Diagnostic-Only Near-Miss Engine & fail closed.
    let outside_scope = if line_range.is_some() {
        find_matches_outside_scope(
            content,
            &line_spans,
            old,
            new,
            dominant_eol,
            strict,
            Some(scope),
        )
    } else {
        None
    };

    let near_miss = if outside_scope.is_none() {
        find_near_miss(content, &line_spans, scope, old, dominant_eol, strict).map(Box::new)
    } else {
        None
    };

    Err(PatchError::NotFound {
        path: path.to_path_buf(),
        hunk_index,
        outside_scope,
        near_miss,
        detail: None,
    })
}

fn find_matches_outside_scope(
    content: &str,
    line_spans: &[LineSpan],
    old: &str,
    new: &str,
    dominant_eol: &str,
    strict: bool,
    excluded_scope: Option<ScopeWindow>,
) -> Option<Vec<MatchLocation>> {
    let full_scope = ScopeWindow {
        byte_start: 0,
        byte_end: content.len(),
        line_start: 0,
        line_end: line_spans.len(),
    };
    let tiers: &[MatchTier] = if strict {
        &[MatchTier::Exact]
    } else {
        &[
            MatchTier::Exact,
            MatchTier::LineEndingNormalized,
            MatchTier::TrailingWhitespaceNormalized,
            MatchTier::UnicodePunctuationNormalized,
            MatchTier::IndentationFlexibleReindent,
        ]
    };
    for &tier in tiers {
        if let Ok(matches) = run_tier(
            tier,
            Path::new(""),
            0,
            content,
            line_spans,
            full_scope,
            old,
            new,
            false,
            dominant_eol,
        ) {
            let outside: Vec<MatchLocation> = matches
                .into_iter()
                .filter(|m| match excluded_scope {
                    None => true,
                    Some(sc) => m.byte_start < sc.byte_start || m.byte_end > sc.byte_end,
                })
                .map(|m| MatchLocation {
                    start_line: m.start_line,
                    end_line: m.end_line,
                    preview: preview_line(content, line_spans, m.start_line),
                })
                .collect();
            if !outside.is_empty() {
                return Some(outside);
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn run_tier(
    tier: MatchTier,
    path: &Path,
    hunk_index: usize,
    content: &str,
    line_spans: &[LineSpan],
    scope: ScopeWindow,
    old: &str,
    new: &str,
    replace_all: bool,
    dominant_eol: &str,
) -> PatchResult<Vec<MatchedSpan>> {
    match tier {
        MatchTier::Exact => Ok(match_tier1_exact(
            content,
            line_spans,
            scope,
            old,
            new,
            replace_all,
        )),
        MatchTier::LineEndingNormalized => Ok(match_tier2_line_ending(
            content,
            line_spans,
            scope,
            old,
            new,
            replace_all,
            dominant_eol,
        )),
        MatchTier::TrailingWhitespaceNormalized => Ok(match_tier3_trailing_ws(
            content,
            line_spans,
            scope,
            old,
            new,
            replace_all,
            dominant_eol,
        )),
        MatchTier::UnicodePunctuationNormalized => Ok(match_tier4_unicode_punct(
            content,
            line_spans,
            scope,
            old,
            new,
            replace_all,
            dominant_eol,
        )),
        MatchTier::IndentationFlexibleReindent => match_tier5_indent_reindent(
            path,
            hunk_index,
            content,
            line_spans,
            scope,
            old,
            new,
            replace_all,
            dominant_eol,
        ),
        MatchTier::HashlineAnchor => Ok(Vec::new()),
    }
}

fn apply_matched_spans(content: &str, matches: &[MatchedSpan]) -> String {
    let mut out = String::with_capacity(content.len());
    let mut cursor = 0usize;
    for m in matches {
        debug_assert!(m.byte_start >= cursor);
        debug_assert!(m.byte_end <= content.len());
        out.push_str(&content[cursor..m.byte_start]);
        out.push_str(&m.replacement);
        cursor = m.byte_end;
    }
    out.push_str(&content[cursor..]);
    out
}

/// Find byte start offsets of `needle` inside `haystack`.
///
/// When `replace_all` is `true`, returns disjoint left-to-right matches (safe for simultaneous
/// span replacement). When `replace_all` is `false`, advances by one UTF-8 character after each
/// match so overlapping occurrences (e.g. `"a\na"` inside `"a\na\na\n"`) are detected and fail
/// closed as `PatchError::Ambiguous`.
fn find_match_starts(haystack: &str, needle: &str, replace_all: bool) -> Vec<usize> {
    if needle.is_empty() {
        return Vec::new();
    }
    if replace_all {
        return haystack.match_indices(needle).map(|(i, _)| i).collect();
    }
    let mut starts = Vec::new();
    let mut cursor = 0usize;
    while cursor <= haystack.len() {
        let Some(rel) = haystack[cursor..].find(needle) else {
            break;
        };
        let pos = cursor + rel;
        starts.push(pos);
        let step = haystack[pos..].chars().next().map_or(1, char::len_utf8);
        cursor = pos + step;
    }
    starts
}

/// Tier 1: Byte-exact matching (detects overlapping occurrences when `!replace_all`).
fn match_tier1_exact(
    content: &str,
    line_spans: &[LineSpan],
    scope: ScopeWindow,
    old: &str,
    new: &str,
    replace_all: bool,
) -> Vec<MatchedSpan> {
    let slice = &content[scope.byte_start..scope.byte_end];
    find_match_starts(slice, old, replace_all)
        .into_iter()
        .map(|rel_start| {
            let byte_start = scope.byte_start + rel_start;
            let byte_end = byte_start + old.len();
            let (start_line, end_line) = line_range_for_bytes(line_spans, byte_start, byte_end);
            MatchedSpan {
                byte_start,
                byte_end,
                replacement: new.to_owned(),
                start_line,
                end_line,
            }
        })
        .collect()
}

/// Tier 2: Line-ending normalization (`\r\n` -> `\n`) with exact byte-offset mapping back to
/// original content, converting `new` to the file's dominant EOL.
fn match_tier2_line_ending(
    content: &str,
    line_spans: &[LineSpan],
    scope: ScopeWindow,
    old: &str,
    new: &str,
    replace_all: bool,
    dominant_eol: &str,
) -> Vec<MatchedSpan> {
    let slice = &content[scope.byte_start..scope.byte_end];
    if !slice.contains("\r\n") && !old.contains("\r\n") {
        return Vec::new();
    }

    let (norm_scope, norm_to_orig) = normalize_crlf_with_map(slice);
    let norm_old = old.replace("\r\n", "\n");
    if norm_old.is_empty() {
        return Vec::new();
    }

    let replacement = normalize_eol_to(new, dominant_eol);
    find_match_starts(&norm_scope, &norm_old, replace_all)
        .into_iter()
        .map(|ns| {
            let byte_start = scope.byte_start + norm_to_orig[ns];
            let byte_end = scope.byte_start + norm_to_orig[ns + norm_old.len()];
            let (start_line, end_line) = line_range_for_bytes(line_spans, byte_start, byte_end);
            MatchedSpan {
                byte_start,
                byte_end,
                replacement: replacement.clone(),
                start_line,
                end_line,
            }
        })
        .collect()
}

fn normalize_crlf_with_map(slice: &str) -> (String, Vec<usize>) {
    let bytes = slice.as_bytes();
    let mut norm = String::with_capacity(slice.len());
    let mut map = Vec::with_capacity(slice.len() + 1);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            norm.push('\n');
            map.push(i);
            i += 2;
        } else {
            let ch = slice[i..].chars().next().expect("valid UTF-8 boundary");
            let ch_len = ch.len_utf8();
            norm.push(ch);
            for offset in 0..ch_len {
                map.push(i + offset);
            }
            i += ch_len;
        }
    }
    map.push(slice.len());
    (norm, map)
}

/// Split a search/replace pattern into lines, returning `(lines, had_trailing_newline)`.
fn split_pattern_lines(text: &str) -> (Vec<String>, bool) {
    let norm = text.replace("\r\n", "\n");
    if let Some(stripped) = norm.strip_suffix('\n') {
        let lines = stripped.split('\n').map(str::to_owned).collect();
        (lines, true)
    } else {
        let lines = norm.split('\n').map(str::to_owned).collect();
        (lines, false)
    }
}

/// Tier 3: Line-oriented trailing whitespace normalization (`trim_end_matches([' ', '\t'])`).
fn match_tier3_trailing_ws(
    content: &str,
    line_spans: &[LineSpan],
    scope: ScopeWindow,
    old: &str,
    new: &str,
    replace_all: bool,
    dominant_eol: &str,
) -> Vec<MatchedSpan> {
    let (old_lines, old_has_trailing_nl) = split_pattern_lines(old);
    let k = old_lines.len();
    let scope_len = scope.line_end.saturating_sub(scope.line_start);
    if k == 0 || k > scope_len {
        return Vec::new();
    }

    let old_trimmed: Vec<&str> = old_lines
        .iter()
        .map(|l| l.trim_end_matches([' ', '\t']))
        .collect();
    let replacement = normalize_eol_to(new, dominant_eol);

    let mut matches = Vec::new();
    let mut i = scope.line_start;
    let last_start = scope.line_end - k;
    while i <= last_start {
        let window_matches = (0..k).all(|j| {
            let span = &line_spans[i + j];
            let file_line = &content[span.start..span.body_end];
            file_line.trim_end_matches([' ', '\t']) == old_trimmed[j]
        });
        let last_span = &line_spans[i + k - 1];
        let trailing_ok = !old_has_trailing_nl || last_span.end > last_span.body_end;

        if window_matches && trailing_ok {
            let first_span = &line_spans[i];
            let byte_start = first_span.start;
            let byte_end = if old_has_trailing_nl {
                last_span.end
            } else {
                last_span.body_end
            };
            matches.push(MatchedSpan {
                byte_start,
                byte_end,
                replacement: replacement.clone(),
                start_line: first_span.line_no,
                end_line: last_span.line_no,
            });
            if replace_all {
                i += k;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    matches
}

/// Deterministic Unicode typographic punctuation & space map (Tier 4).
fn map_unicode_punct(c: char) -> Option<char> {
    match c {
        '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => Some('\''),
        '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' => Some('"'),
        '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}'
        | '\u{2212}' => Some('-'),
        '\u{00A0}' | '\u{2002}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => Some(' '),
        _ => None,
    }
}

fn contains_mapped_unicode(s: &str) -> bool {
    s.chars().any(|c| map_unicode_punct(c).is_some())
}

fn normalize_unicode_punct_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        out.push(map_unicode_punct(c).unwrap_or(c));
    }
    out
}

fn normalize_unicode_and_crlf_with_map(slice: &str) -> (String, Vec<usize>) {
    let mut norm = String::with_capacity(slice.len());
    let mut map = Vec::with_capacity(slice.len() + 1);
    let mut chars = slice.char_indices().peekable();
    while let Some((orig_idx, ch)) = chars.next() {
        if ch == '\r'
            && let Some(&(_, '\n')) = chars.peek()
        {
            chars.next();
            norm.push('\n');
            map.push(orig_idx);
            continue;
        }
        if let Some(mapped) = map_unicode_punct(ch) {
            norm.push(mapped);
            map.push(orig_idx);
        } else {
            let len = ch.len_utf8();
            norm.push(ch);
            for offset in 0..len {
                map.push(orig_idx + offset);
            }
        }
    }
    map.push(slice.len());
    (norm, map)
}

/// Tier 4: Deterministic Unicode punctuation/space normalization.
/// Engages ONLY when `old` or `scope` actually contains at least one mapped non-ASCII character.
fn match_tier4_unicode_punct(
    content: &str,
    line_spans: &[LineSpan],
    scope: ScopeWindow,
    old: &str,
    new: &str,
    replace_all: bool,
    dominant_eol: &str,
) -> Vec<MatchedSpan> {
    let slice = &content[scope.byte_start..scope.byte_end];
    if !contains_mapped_unicode(old) && !contains_mapped_unicode(slice) {
        return Vec::new();
    }

    let (norm_scope, norm_to_orig) = normalize_unicode_and_crlf_with_map(slice);
    let norm_old = normalize_unicode_punct_str(&old.replace("\r\n", "\n"));
    if norm_old.is_empty() {
        return Vec::new();
    }

    find_match_starts(&norm_scope, &norm_old, replace_all)
        .into_iter()
        .map(|ns| {
            let byte_start = scope.byte_start + norm_to_orig[ns];
            let byte_end = scope.byte_start + norm_to_orig[ns + norm_old.len()];
            let matched_orig = &content[byte_start..byte_end];
            let raw_rep = if !contains_mapped_unicode(matched_orig) && contains_mapped_unicode(new)
            {
                normalize_unicode_punct_str(new)
            } else {
                new.to_owned()
            };
            let replacement = normalize_eol_to(&raw_rep, dominant_eol);
            let (start_line, end_line) = line_range_for_bytes(line_spans, byte_start, byte_end);
            MatchedSpan {
                byte_start,
                byte_end,
                replacement,
                start_line,
                end_line,
            }
        })
        .collect()
}

// =============================================================================
// Tier 5: Indentation-Flexible Matching & Safe Re-Indentation
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndentMode {
    Direct,
    SpacesToTabs(usize),
    TabsToSpaces(usize),
}

#[derive(Debug, Clone)]
struct Tier5Candidate<'a> {
    start_line_idx: usize,
    old_base: &'a str,
    file_base: &'a str,
    mode: IndentMode,
}

fn split_leading_ws(line: &str) -> (&str, &str) {
    let ws_len = line
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    (&line[..ws_len], &line[ws_len..])
}

fn common_base_indent<'a>(lines: &[&'a str]) -> Option<&'a str> {
    let mut base: Option<&'a str> = None;
    for &line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let (indent, _) = split_leading_ws(line);
        base = Some(match base {
            None => indent,
            Some(prev) if indent.len() < prev.len() => indent,
            Some(prev) => prev,
        });
    }
    let base = base?;
    for &line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let (indent, _) = split_leading_ws(line);
        if !indent.starts_with(base) {
            return None;
        }
    }
    Some(base)
}

fn is_pure_spaces(s: &str) -> bool {
    s.bytes().all(|b| b == b' ')
}

fn is_pure_tabs(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t')
}

fn classify_single_indent_char(s: &str) -> Option<Option<char>> {
    if s.is_empty() {
        return Some(None);
    }
    if is_pure_spaces(s) {
        return Some(Some(' '));
    }
    if is_pure_tabs(s) {
        return Some(Some('\t'));
    }
    None
}

fn match_relative_indents(
    old_lines: &[&str],
    file_lines: &[&str],
    old_base: &str,
    file_base: &str,
) -> Option<IndentMode> {
    let mut direct_ok = true;
    let mut any_non_empty_rel = false;
    for (&ol, &fl) in old_lines.iter().zip(file_lines.iter()) {
        if ol.trim().is_empty() {
            continue;
        }
        let (oi, _) = split_leading_ws(ol);
        let (fi, _) = split_leading_ws(fl);
        let o_rel = oi.strip_prefix(old_base)?;
        let f_rel = fi.strip_prefix(file_base)?;
        if !o_rel.is_empty() || !f_rel.is_empty() {
            any_non_empty_rel = true;
        }
        if o_rel != f_rel {
            direct_ok = false;
            break;
        }
    }
    if direct_ok {
        if !any_non_empty_rel {
            if !old_base.is_empty()
                && !file_base.is_empty()
                && is_pure_spaces(old_base)
                && is_pure_tabs(file_base)
            {
                for tw in [4usize, 2usize] {
                    if old_base.len() == file_base.len() * tw {
                        return Some(IndentMode::SpacesToTabs(tw));
                    }
                }
            } else if !old_base.is_empty()
                && !file_base.is_empty()
                && is_pure_tabs(old_base)
                && is_pure_spaces(file_base)
            {
                for tw in [4usize, 2usize] {
                    if file_base.len() == old_base.len() * tw {
                        return Some(IndentMode::TabsToSpaces(tw));
                    }
                }
            }
        }
        return Some(IndentMode::Direct);
    }

    if is_pure_spaces(old_base) && is_pure_tabs(file_base) {
        for tw in [4usize, 2usize] {
            let ok = old_lines.iter().zip(file_lines.iter()).all(|(&ol, &fl)| {
                if ol.trim().is_empty() {
                    return true;
                }
                let (oi, _) = split_leading_ws(ol);
                let (fi, _) = split_leading_ws(fl);
                let Some(o_rel) = oi.strip_prefix(old_base) else {
                    return false;
                };
                let Some(f_rel) = fi.strip_prefix(file_base) else {
                    return false;
                };
                is_pure_spaces(o_rel) && is_pure_tabs(f_rel) && o_rel.len() == f_rel.len() * tw
            });
            if ok {
                return Some(IndentMode::SpacesToTabs(tw));
            }
        }
    }

    if is_pure_tabs(old_base) && is_pure_spaces(file_base) {
        for tw in [4usize, 2usize] {
            let ok = old_lines.iter().zip(file_lines.iter()).all(|(&ol, &fl)| {
                if ol.trim().is_empty() {
                    return true;
                }
                let (oi, _) = split_leading_ws(ol);
                let (fi, _) = split_leading_ws(fl);
                let Some(o_rel) = oi.strip_prefix(old_base) else {
                    return false;
                };
                let Some(f_rel) = fi.strip_prefix(file_base) else {
                    return false;
                };
                is_pure_tabs(o_rel) && is_pure_spaces(f_rel) && f_rel.len() == o_rel.len() * tw
            });
            if ok {
                return Some(IndentMode::TabsToSpaces(tw));
            }
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn match_tier5_indent_reindent(
    path: &Path,
    hunk_index: usize,
    content: &str,
    line_spans: &[LineSpan],
    scope: ScopeWindow,
    old: &str,
    new: &str,
    replace_all: bool,
    dominant_eol: &str,
) -> PatchResult<Vec<MatchedSpan>> {
    let (old_lines_owned, old_has_trailing_nl) = split_pattern_lines(old);
    let old_lines: Vec<&str> = old_lines_owned.iter().map(String::as_str).collect();
    let k = old_lines.len();
    let scope_len = scope.line_end.saturating_sub(scope.line_start);
    if k == 0 || k > scope_len {
        return Ok(Vec::new());
    }

    let non_blank_count = old_lines.iter().filter(|l| !l.trim().is_empty()).count();
    if non_blank_count == 0 {
        return Ok(Vec::new());
    }
    if k == 1 {
        let non_ws_chars = old_lines[0].chars().filter(|c| !c.is_whitespace()).count();
        if non_ws_chars < TIER5_SINGLE_LINE_MIN_NON_WS_CHARS {
            return Ok(Vec::new());
        }
    }

    let Some(old_base) = common_base_indent(&old_lines) else {
        return Ok(Vec::new());
    };
    let old_contents: Vec<Option<&str>> = old_lines
        .iter()
        .map(|l| {
            if l.trim().is_empty() {
                None
            } else {
                let (_, rest) = split_leading_ws(l);
                Some(rest.trim_end_matches([' ', '\t']))
            }
        })
        .collect();

    let mut candidates: Vec<Tier5Candidate<'_>> = Vec::new();
    let mut i = scope.line_start;
    let last_start = scope.line_end - k;
    let mut window_buf: Vec<&str> = Vec::with_capacity(k);

    while i <= last_start {
        window_buf.clear();
        let mut content_match = true;
        for (j, expected) in old_contents.iter().enumerate() {
            let span = &line_spans[i + j];
            let file_line = &content[span.start..span.body_end];
            match expected {
                None => {
                    if !file_line.trim().is_empty() {
                        content_match = false;
                        break;
                    }
                }
                Some(exp_text) => {
                    if file_line.trim().is_empty() {
                        content_match = false;
                        break;
                    }
                    let (_, rest) = split_leading_ws(file_line);
                    if rest.trim_end_matches([' ', '\t']) != *exp_text {
                        content_match = false;
                        break;
                    }
                }
            }
            window_buf.push(file_line);
        }

        let last_span = &line_spans[i + k - 1];
        let trailing_ok = !old_has_trailing_nl || last_span.end > last_span.body_end;

        if content_match
            && trailing_ok
            && let Some(file_base) = common_base_indent(&window_buf)
            && let Some(mode) = match_relative_indents(&old_lines, &window_buf, old_base, file_base)
        {
            candidates.push(Tier5Candidate {
                start_line_idx: i,
                old_base,
                file_base,
                mode,
            });
            if replace_all {
                i += k;
                continue;
            }
        }
        i += 1;
    }

    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    if candidates.len() > 1 && !replace_all {
        return Ok(candidates
            .into_iter()
            .map(|c| {
                let first = &line_spans[c.start_line_idx];
                let last = &line_spans[c.start_line_idx + k - 1];
                MatchedSpan {
                    byte_start: first.start,
                    byte_end: if old_has_trailing_nl {
                        last.end
                    } else {
                        last.body_end
                    },
                    replacement: String::new(),
                    start_line: first.line_no,
                    end_line: last.line_no,
                }
            })
            .collect());
    }

    let mut matches = Vec::with_capacity(candidates.len());
    for c in candidates {
        let first = &line_spans[c.start_line_idx];
        let last = &line_spans[c.start_line_idx + k - 1];
        let reindented = reindent_replacement(
            path,
            hunk_index,
            new,
            c.old_base,
            c.file_base,
            c.mode,
            dominant_eol,
        )?;
        matches.push(MatchedSpan {
            byte_start: first.start,
            byte_end: if old_has_trailing_nl {
                last.end
            } else {
                last.body_end
            },
            replacement: reindented,
            start_line: first.line_no,
            end_line: last.line_no,
        });
    }

    Ok(matches)
}

fn reindent_replacement(
    path: &Path,
    hunk_index: usize,
    new: &str,
    old_base: &str,
    file_base: &str,
    mode: IndentMode,
    dominant_eol: &str,
) -> PatchResult<String> {
    if new.is_empty() {
        return Ok(String::new());
    }

    let (new_lines, new_has_trailing_nl) = split_pattern_lines(new);
    let mut out_lines = Vec::with_capacity(new_lines.len());

    for (line_idx, line) in new_lines.iter().enumerate() {
        if line.trim().is_empty() {
            out_lines.push(String::new());
            continue;
        }
        let (nl_indent, nl_rest) = split_leading_ws(line);

        if let Some(rel) = nl_indent.strip_prefix(old_base) {
            let mapped_rel = match mode {
                IndentMode::Direct => rel.to_owned(),
                IndentMode::SpacesToTabs(tw) => {
                    if rel.is_empty() {
                        String::new()
                    } else if is_pure_spaces(rel) {
                        let tabs = rel.len() / tw;
                        let rem = rel.len() % tw;
                        format!("{}{}", "\t".repeat(tabs), " ".repeat(rem))
                    } else {
                        return Err(PatchError::ReindentFailed {
                            path: path.to_path_buf(),
                            hunk_index,
                            reason: format!(
                                "replacement line {} mixes indentation characters while re-indenting spaces to tabs",
                                line_idx + 1
                            ),
                        });
                    }
                }
                IndentMode::TabsToSpaces(tw) => {
                    if rel.is_empty() {
                        String::new()
                    } else if is_pure_tabs(rel) {
                        " ".repeat(rel.len() * tw)
                    } else {
                        return Err(PatchError::ReindentFailed {
                            path: path.to_path_buf(),
                            hunk_index,
                            reason: format!(
                                "replacement line {} mixes indentation characters while re-indenting tabs to spaces",
                                line_idx + 1
                            ),
                        });
                    }
                }
            };
            out_lines.push(format!("{file_base}{mapped_rel}{nl_rest}"));
        } else {
            let old_kind = classify_single_indent_char(old_base);
            let file_kind = classify_single_indent_char(file_base);
            let nl_kind = classify_single_indent_char(nl_indent);

            let unified_char = match (old_kind, file_kind, nl_kind) {
                (Some(oc), Some(fc), Some(nc)) => {
                    let chars: Vec<char> = [oc, fc, nc].into_iter().flatten().collect();
                    if let Some(&first) = chars.first() {
                        if chars.iter().all(|&c| c == first) {
                            Some(first)
                        } else {
                            None
                        }
                    } else {
                        Some(' ')
                    }
                }
                _ => None,
            };

            let Some(indent_char) = unified_char else {
                return Err(PatchError::ReindentFailed {
                    path: path.to_path_buf(),
                    hunk_index,
                    reason: format!(
                        "replacement line {} outdents past SEARCH base indent with mixed indentation characters",
                        line_idx + 1
                    ),
                });
            };

            let delta = file_base.len() as isize - old_base.len() as isize;
            let new_len = nl_indent.len() as isize + delta;
            if new_len < 0 {
                return Err(PatchError::ReindentFailed {
                    path: path.to_path_buf(),
                    hunk_index,
                    reason: format!(
                        "replacement line {} outdents past column 0 (indent {} + delta {} = {})",
                        line_idx + 1,
                        nl_indent.len(),
                        delta,
                        new_len
                    ),
                });
            }
            let prefix: String = std::iter::repeat_n(indent_char, new_len as usize).collect();
            out_lines.push(format!("{prefix}{nl_rest}"));
        }
    }

    let mut result = out_lines.join(dominant_eol);
    if new_has_trailing_nl {
        result.push_str(dominant_eol);
    }
    Ok(result)
}

// =============================================================================
// Hashline Anchor Batch Validation & Application (Descending Order)
// =============================================================================

fn apply_hashline_batch(
    path: &Path,
    content: &str,
    ops: &[(usize, &HashlineOp)],
) -> Result<(String, usize), Vec<PatchError>> {
    let dominant_eol = detect_dominant_eol(content);
    let had_trailing_newline = content.ends_with('\n');
    let line_spans = compute_line_spans(content);
    let orig_bodies: Vec<&str> = line_spans
        .iter()
        .map(|s| &content[s.start..s.body_end])
        .collect();

    let mut errors = Vec::new();
    for &(hunk_index, op) in ops {
        if let Err(err) = verify_hashline_op(path, hunk_index, op, &orig_bodies) {
            errors.push(err);
        }
    }

    if errors.is_empty()
        && let Err(err) = check_hashline_overlaps(path, ops)
    {
        errors.push(err);
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut ordered: Vec<(usize, usize, &HashlineOp)> = ops
        .iter()
        .map(|&(hunk_idx, op)| {
            let sort_line = match op {
                HashlineOp::Replace { start, .. } | HashlineOp::Delete { start, .. } => start.line,
                HashlineOp::InsertAfter { anchor, .. } => anchor.line,
            };
            (sort_line, hunk_idx, op)
        })
        .collect();
    ordered.sort_by_key(|a| std::cmp::Reverse(a.0));

    let mut lines: Vec<(String, Option<&str>)> = line_spans
        .iter()
        .map(|s| {
            let body = content[s.start..s.body_end].to_owned();
            let ending = if s.end > s.body_end {
                Some(&content[s.body_end..s.end])
            } else {
                None
            };
            (body, ending)
        })
        .collect();

    for &(_, _, op) in &ordered {
        match op {
            HashlineOp::Replace {
                start,
                end,
                lines: rep_lines,
            } => {
                let start_idx = start.line - 1;
                let end_idx = end.line;
                let replacement: Vec<(String, Option<&str>)> = rep_lines
                    .iter()
                    .map(|l| (l.clone(), Some(dominant_eol)))
                    .collect();
                lines.splice(start_idx..end_idx, replacement);
            }
            HashlineOp::InsertAfter {
                anchor,
                lines: ins_lines,
            } => {
                let insert_pos = anchor.line;
                let inserted: Vec<(String, Option<&str>)> = ins_lines
                    .iter()
                    .map(|l| (l.clone(), Some(dominant_eol)))
                    .collect();
                lines.splice(insert_pos..insert_pos, inserted);
            }
            HashlineOp::Delete { start, end } => {
                let start_idx = start.line - 1;
                let end_idx = end.line;
                lines.drain(start_idx..end_idx);
            }
        }
    }

    let mut out = String::with_capacity(content.len());
    let final_len = lines.len();
    for (idx, (body, orig_ending)) in lines.into_iter().enumerate() {
        out.push_str(&body);
        if idx + 1 < final_len || had_trailing_newline {
            out.push_str(orig_ending.unwrap_or(dominant_eol));
        }
    }

    Ok((out, ordered.len()))
}

fn verify_hashline_op(
    path: &Path,
    hunk_index: usize,
    op: &HashlineOp,
    orig_bodies: &[&str],
) -> PatchResult<()> {
    let total_lines = orig_bodies.len();
    let anchors: Vec<&HashlineAnchorRef> = match op {
        HashlineOp::Replace { start, end, .. } | HashlineOp::Delete { start, end } => {
            if start.line == end.line && start.hash == end.hash {
                vec![start]
            } else {
                vec![start, end]
            }
        }
        HashlineOp::InsertAfter { anchor, .. } => vec![anchor],
    };

    let mut mismatched_lines: BTreeSet<usize> = BTreeSet::new();
    let mut reasons: Vec<String> = Vec::new();

    for anchor in &anchors {
        if anchor.line == 0 || anchor.line > total_lines {
            reasons.push(format!(
                "anchor {}:{} out of bounds (file has {} line{})",
                anchor.line,
                anchor.hash,
                total_lines,
                if total_lines == 1 { "" } else { "s" }
            ));
            if total_lines > 0 {
                mismatched_lines.insert(total_lines);
            }
            continue;
        }
        let actual_hash = compute_hashline_tag(orig_bodies[anchor.line - 1]);
        if actual_hash != anchor.hash.to_ascii_lowercase() {
            reasons.push(format!(
                "line {} expected hash '{}' but actual is '{}'",
                anchor.line, anchor.hash, actual_hash
            ));
            mismatched_lines.insert(anchor.line);
        }
    }

    if reasons.is_empty() {
        return Ok(());
    }

    let context = format_hashline_context(orig_bodies, &mismatched_lines);
    Err(PatchError::HashMismatch {
        path: path.to_path_buf(),
        hunk_index,
        reason: reasons.join("; "),
        context,
    })
}

fn format_hashline_context(orig_bodies: &[&str], mismatched_lines: &BTreeSet<usize>) -> String {
    let total = orig_bodies.len();
    if total == 0 {
        return "  (file is empty)".to_owned();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for &target in mismatched_lines {
        let lo = target.saturating_sub(3).max(1);
        let hi = (target + 3).min(total);
        if let Some(last) = ranges.last_mut()
            && lo <= last.1 + 1
        {
            last.1 = last.1.max(hi);
        } else {
            ranges.push((lo, hi));
        }
    }

    let mut out = String::new();
    for (range_idx, (lo, hi)) in ranges.into_iter().enumerate() {
        if range_idx > 0 {
            out.push_str("    ...\n");
        }
        for line_no in lo..=hi {
            let body = orig_bodies[line_no - 1];
            let hash = compute_hashline_tag(body);
            let marker = if mismatched_lines.contains(&line_no) {
                ">>> "
            } else {
                "    "
            };
            let _ = writeln!(out, "{marker}{line_no}:{hash}|{body}");
        }
    }
    out.trim_end_matches('\n').to_owned()
}

fn check_hashline_overlaps(path: &Path, ops: &[(usize, &HashlineOp)]) -> PatchResult<()> {
    for i in 0..ops.len() {
        for j in (i + 1)..ops.len() {
            let (hunk_a, op_a) = ops[i];
            let (hunk_b, op_b) = ops[j];
            if hashline_ops_conflict(op_a, op_b) {
                return Err(PatchError::InvalidSpec(format!(
                    "overlapping hashline edits in '{}' between hunk #{hunk_a} ({}) and hunk #{hunk_b} ({})",
                    path.display(),
                    describe_hashline_op(op_a),
                    describe_hashline_op(op_b),
                )));
            }
        }
    }
    Ok(())
}

fn hashline_ops_conflict(a: &HashlineOp, b: &HashlineOp) -> bool {
    match (a, b) {
        (
            HashlineOp::Replace {
                start: s1, end: e1, ..
            }
            | HashlineOp::Delete { start: s1, end: e1 },
            HashlineOp::Replace {
                start: s2, end: e2, ..
            }
            | HashlineOp::Delete { start: s2, end: e2 },
        ) => s1.line <= e2.line && s2.line <= e1.line,
        (
            HashlineOp::InsertAfter { anchor: a1, .. },
            HashlineOp::InsertAfter { anchor: a2, .. },
        ) => a1.line == a2.line,
        (
            HashlineOp::InsertAfter { anchor, .. },
            HashlineOp::Replace { start, end, .. } | HashlineOp::Delete { start, end },
        )
        | (
            HashlineOp::Replace { start, end, .. } | HashlineOp::Delete { start, end },
            HashlineOp::InsertAfter { anchor, .. },
        ) => start.line <= anchor.line && anchor.line <= end.line,
    }
}

fn describe_hashline_op(op: &HashlineOp) -> String {
    match op {
        HashlineOp::Replace { start, end, .. } => {
            if start.line == end.line {
                format!("REPLACE {}:{}", start.line, start.hash)
            } else {
                format!(
                    "REPLACE {}:{}..{}:{}",
                    start.line, start.hash, end.line, end.hash
                )
            }
        }
        HashlineOp::InsertAfter { anchor, .. } => {
            format!("INSERT_AFTER {}:{}", anchor.line, anchor.hash)
        }
        HashlineOp::Delete { start, end } => {
            if start.line == end.line {
                format!("DELETE {}:{}", start.line, start.hash)
            } else {
                format!(
                    "DELETE {}:{}..{}:{}",
                    start.line, start.hash, end.line, end.hash
                )
            }
        }
    }
}

// =============================================================================
// Diagnostic-Only Near-Miss Engine (Pure Rust, Bounded, Never Auto-Applied)
// =============================================================================

fn find_near_miss(
    content: &str,
    line_spans: &[LineSpan],
    scope: ScopeWindow,
    old: &str,
    dominant_eol: &str,
    strict: bool,
) -> Option<NearMissReport> {
    let scope_line_count = scope.line_end.saturating_sub(scope.line_start);
    if scope_line_count == 0 || scope_line_count > MAX_NEAR_MISS_FILE_LINES {
        return None;
    }

    let (old_lines_owned, _) = split_pattern_lines(old);
    let k = old_lines_owned.len();
    if k == 0 || k > MAX_NEAR_MISS_OLD_LINES || k > scope_line_count {
        return None;
    }

    let file_lines: Vec<&str> = line_spans[scope.line_start..scope.line_end]
        .iter()
        .map(|s| &content[s.start..s.body_end])
        .collect();
    let old_lines: Vec<&str> = old_lines_owned.iter().map(String::as_str).collect();

    let anchors = select_near_miss_anchors(&old_lines);
    let max_start = file_lines.len() - k;

    let mut scored_starts: Vec<(usize, u32)> = Vec::new();
    if file_lines.len() <= 512 {
        for start in 0..=max_start {
            let quick = quick_window_score(&anchors, &file_lines, start);
            if quick >= 35 {
                scored_starts.push((start, quick));
            }
        }
    } else {
        let mut best_by_start: BTreeMap<usize, u32> = BTreeMap::new();
        for &(rel_idx, anchor_trimmed, ref anchor_hist) in &anchors {
            for (line_idx, &fl) in file_lines.iter().enumerate() {
                if line_idx < rel_idx {
                    continue;
                }
                let start = line_idx - rel_idx;
                if start > max_start {
                    continue;
                }
                let fl_trimmed = fl.trim();
                let score = quick_line_score(anchor_trimmed, anchor_hist, fl_trimmed);
                if score >= 40 {
                    let entry = best_by_start.entry(start).or_insert(0);
                    *entry = (*entry).max(score);
                }
            }
        }
        scored_starts.extend(best_by_start);
    }

    scored_starts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    scored_starts.truncate(64);

    let mut best: Option<(usize, f64)> = None;
    for (start, _) in scored_starts {
        let sim = window_levenshtein_similarity(&old_lines, &file_lines[start..start + k]);
        let is_better = match best {
            None => true,
            Some((best_start, best_sim)) => {
                sim > best_sim + 1e-9 || ((sim - best_sim).abs() <= 1e-9 && start < best_start)
            }
        };
        if is_better {
            best = Some((start, sim));
        }
    }

    let (best_rel_start, best_sim) = best?;
    if best_sim < NEAR_MISS_THRESHOLD {
        return None;
    }

    let abs_start_idx = scope.line_start + best_rel_start;
    let start_line = line_spans[abs_start_idx].line_no;
    let end_line = line_spans[abs_start_idx + k - 1].line_no;
    let similarity_pct = (best_sim * 100.0).round().clamp(0.0, 100.0) as u8;

    let candidate_slice = &file_lines[best_rel_start..best_rel_start + k];
    let diff_lines = build_near_miss_diff(&old_lines, candidate_slice, start_line);
    let hint = build_near_miss_hint(&old_lines, candidate_slice, old, dominant_eol, strict);

    Some(NearMissReport {
        start_line,
        end_line,
        similarity_pct,
        diff_lines,
        hint,
    })
}

fn select_near_miss_anchors<'a>(old_lines: &[&'a str]) -> Vec<(usize, &'a str, [u16; 96])> {
    let non_blank: Vec<(usize, &'a str)> = old_lines
        .iter()
        .enumerate()
        .filter_map(|(i, &l)| {
            let t = l.trim();
            (!t.is_empty()).then_some((i, t))
        })
        .collect();
    if non_blank.is_empty() {
        return vec![(0, old_lines[0], ascii_hist(old_lines[0]))];
    }
    let mut picked_indices = BTreeSet::new();
    picked_indices.insert(non_blank[0].0);
    picked_indices.insert(non_blank[non_blank.len() - 1].0);
    if let Some(&(longest_idx, _)) = non_blank.iter().max_by_key(|&(_, s)| s.len()) {
        picked_indices.insert(longest_idx);
    }
    picked_indices
        .into_iter()
        .map(|i| {
            let t = old_lines[i].trim();
            (i, t, ascii_hist(t))
        })
        .collect()
}

fn ascii_hist(s: &str) -> [u16; 96] {
    let mut h = [0u16; 96];
    for &b in s.as_bytes() {
        if (0x20..0x80).contains(&b) {
            let slot = &mut h[(b - 0x20) as usize];
            *slot = slot.saturating_add(1);
        }
    }
    h
}

fn quick_line_score(anchor_trimmed: &str, anchor_hist: &[u16; 96], file_trimmed: &str) -> u32 {
    if anchor_trimmed.is_empty() && file_trimmed.is_empty() {
        return 100;
    }
    let a_len = anchor_trimmed.len();
    let f_len = file_trimmed.len();
    let max_len = a_len.max(f_len);
    let min_len = a_len.min(f_len);
    if max_len == 0 || min_len * 100 < max_len * 35 {
        return 0;
    }
    let f_hist = ascii_hist(file_trimmed);
    let mut overlap = 0u32;
    let mut total_max = 0u32;
    for i in 0..96 {
        let a = u32::from(anchor_hist[i]);
        let f = u32::from(f_hist[i]);
        overlap += a.min(f);
        total_max += a.max(f);
    }
    if total_max == 0 {
        return ((min_len * 100) / max_len) as u32;
    }
    (overlap * 100) / total_max
}

fn quick_window_score(
    anchors: &[(usize, &str, [u16; 96])],
    file_lines: &[&str],
    start: usize,
) -> u32 {
    let mut sum = 0u32;
    for &(rel_idx, anchor_trimmed, ref hist) in anchors {
        let fl_trimmed = file_lines[start + rel_idx].trim();
        sum += quick_line_score(anchor_trimmed, hist, fl_trimmed);
    }
    sum / (anchors.len().max(1) as u32)
}

fn window_levenshtein_similarity(old_lines: &[&str], file_lines: &[&str]) -> f64 {
    let mut total_dist = 0usize;
    let mut total_max = 0usize;
    for (&ol, &fl) in old_lines.iter().zip(file_lines.iter()) {
        let a: Vec<char> = ol.chars().take(MAX_LEVENSHTEIN_LINE_CHARS).collect();
        let b: Vec<char> = fl.chars().take(MAX_LEVENSHTEIN_LINE_CHARS).collect();
        let max_len = a.len().max(b.len());
        total_max += max_len;
        if a != b {
            total_dist += levenshtein_chars(&a, &b);
        }
    }
    if total_max == 0 {
        return 1.0;
    }
    1.0 - (total_dist as f64 / total_max as f64)
}

fn levenshtein_chars(a: &[char], b: &[char]) -> usize {
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn build_near_miss_diff(old_lines: &[&str], file_lines: &[&str], start_line: usize) -> Vec<String> {
    let mut diff = Vec::new();
    for (idx, (&ol, &fl)) in old_lines.iter().zip(file_lines.iter()).enumerate() {
        let line_no = start_line + idx;
        if ol == fl {
            if diff.len() >= MAX_NEAR_MISS_DIFF_LINES {
                diff.push("  ... (diff truncated)".to_owned());
                break;
            }
            diff.push(format!("  L{line_no}: {fl}"));
        } else {
            if diff.len() + 2 > MAX_NEAR_MISS_DIFF_LINES {
                diff.push("  ... (diff truncated)".to_owned());
                break;
            }
            diff.push(format!("- search: {ol}"));
            diff.push(format!("+ L{line_no}: {fl}"));
        }
    }
    diff
}

fn build_near_miss_hint(
    old_lines: &[&str],
    file_lines: &[&str],
    raw_old: &str,
    dominant_eol: &str,
    strict: bool,
) -> String {
    let mut hints = Vec::new();
    let exact_bodies_equal = old_lines == file_lines;

    if dominant_eol == "\r\n" && !raw_old.contains("\r\n") && exact_bodies_equal {
        if strict {
            return "file uses CRLF line endings (retry without --strict or match CRLF)".to_owned();
        }
        return "file uses CRLF line endings".to_owned();
    }

    let file_uses_tabs = file_lines.iter().any(|l| l.starts_with('\t'));
    let file_uses_spaces = file_lines.iter().any(|l| l.starts_with(' '));
    let old_uses_tabs = old_lines.iter().any(|l| l.starts_with('\t'));
    let old_uses_spaces = old_lines.iter().any(|l| l.starts_with(' '));

    if file_uses_tabs && !file_uses_spaces && old_uses_spaces && !old_uses_tabs {
        hints.push("file uses tabs while SEARCH uses spaces".to_owned());
    } else if file_uses_spaces && !file_uses_tabs && old_uses_tabs && !old_uses_spaces {
        hints.push("file uses spaces while SEARCH uses tabs".to_owned());
    }

    let trailing_ws_only = !exact_bodies_equal
        && old_lines
            .iter()
            .zip(file_lines.iter())
            .all(|(o, f)| o.trim_end_matches([' ', '\t']) == f.trim_end_matches([' ', '\t']));
    if trailing_ws_only {
        if strict {
            hints.push("trailing whitespace differs (retry without --strict)".to_owned());
        } else {
            hints.push("trailing whitespace differs".to_owned());
        }
    }

    let diff_count = old_lines
        .iter()
        .zip(file_lines.iter())
        .filter(|(o, f)| o != f)
        .count();
    if diff_count > 0 {
        hints.push(format!("{diff_count} differing line(s)"));
    } else if dominant_eol == "\r\n" && !raw_old.contains("\r\n") {
        hints.push("file uses CRLF line endings".to_owned());
    }

    if hints.is_empty() {
        "search block does not match file content".to_owned()
    } else {
        hints.join("; ")
    }
}

// =============================================================================
// Error Formatting Helpers
// =============================================================================

fn format_line_span(start: usize, end: usize) -> String {
    if start == end {
        format!("line {start}")
    } else {
        format!("lines {start}..{end}")
    }
}

fn format_not_found(
    path: &Path,
    hunk_index: usize,
    outside_scope: Option<&[MatchLocation]>,
    near_miss: Option<&NearMissReport>,
    detail: Option<&str>,
) -> String {
    let mut msg = format!(
        "hunk #{hunk_index} in '{}': target text not found",
        path.display()
    );
    if let Some(d) = detail {
        let _ = write!(msg, " ({d})");
    }
    if let Some(locs) = outside_scope
        && !locs.is_empty()
    {
        let ranges: Vec<String> = locs
            .iter()
            .map(|l| format_line_span(l.start_line, l.end_line))
            .collect();
        let _ = write!(
            msg,
            "\n  hint: SEARCH block matches outside supplied LINES range (found at {})",
            ranges.join(", ")
        );
    }
    if let Some(nm) = near_miss {
        let _ = write!(
            msg,
            "\n  nearest match: {} (similarity: {}%)\n  hint: {}",
            format_line_span(nm.start_line, nm.end_line),
            nm.similarity_pct,
            nm.hint
        );
        for line in &nm.diff_lines {
            let _ = write!(msg, "\n  {line}");
        }
    }
    msg
}

fn format_ambiguous(
    path: &Path,
    hunk_index: usize,
    count: usize,
    tier: MatchTier,
    locations: &[MatchLocation],
) -> String {
    let mut msg = format!(
        "hunk #{hunk_index} in '{}': target text matched {count} times via {tier} (ambiguous; provide LINES: A-B, more surrounding context, or --replace-all):",
        path.display()
    );
    for loc in locations {
        let _ = write!(
            msg,
            "\n  - {}: '{}'",
            format_line_span(loc.start_line, loc.end_line),
            loc.preview
        );
    }
    msg
}

fn format_hash_mismatch(path: &Path, hunk_index: usize, reason: &str, context: &str) -> String {
    format!(
        "hunk #{hunk_index} in '{}': hashline anchor mismatch ({reason})\nactual surrounding lines (<line>:<hash>|<content>):\n{context}",
        path.display()
    )
}

fn format_batch_failed(errors: &[PatchError]) -> String {
    let mut msg = format!(
        "patch aborted atomically ({} hunk failure{}; zero files modified on disk):",
        errors.len(),
        if errors.len() == 1 { "" } else { "s" }
    );
    for err in errors {
        let _ = write!(msg, "\n\n{err}");
    }
    msg
}

// =============================================================================
// Per-File Advisory Locking & Two-Phase Atomic Persistence
// =============================================================================

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    match (file_identity(a), file_identity(b)) {
        (Some(id_a), Some(id_b)) => id_a == id_b,
        _ => true,
    }
}

/// Open `path` and acquire an advisory per-open-file-description lock (`flock` on Unix), retrying
/// if a concurrent writer atomically renamed a new inode over `path` while we waited.
///
/// Tracks `(dev, ino)` identities already exclusively locked by the current batch in
/// `locked_inodes` so distinct hardlinked paths sharing an inode do not self-deadlock on a second
/// `flock(LOCK_EX)` over a fresh open file description.
fn open_and_lock_target(
    path: &Path,
    exclusive: bool,
    locked_inodes: &mut BTreeSet<(u64, u64)>,
) -> PatchResult<(fs::File, fs::Metadata)> {
    loop {
        let file = fs::File::open(path).map_err(|source| PatchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut fd_meta = file.metadata().map_err(|source| PatchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let identity = file_identity(&fd_meta);
        let already_locked = exclusive && identity.is_some_and(|id| locked_inodes.contains(&id));
        if !already_locked {
            let lock_res = if exclusive {
                file.lock()
            } else {
                file.lock_shared()
            };
            lock_res.map_err(|source| PatchError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            fd_meta = file.metadata().map_err(|source| PatchError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        }
        let path_meta = fs::metadata(path).map_err(|source| PatchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if same_file_identity(&fd_meta, &path_meta) {
            if exclusive && let Some(id) = identity {
                locked_inodes.insert(id);
            }
            return Ok((file, fd_meta));
        }
        // `path` was replaced by atomic rename while waiting for the lock; drop the stale fd and
        // re-acquire on the current inode.
    }
}

struct PreparedWrite {
    path: PathBuf,
    tmp: NamedTempFile,
    bytes_written: usize,
    original_bytes: Option<Vec<u8>>,
    permissions: fs::Permissions,
    replacements: usize,
    match_tiers: Vec<MatchTier>,
}

struct CommittedFile {
    path: PathBuf,
    original_bytes: Option<Vec<u8>>,
    permissions: fs::Permissions,
    _lock: fs::File,
}

fn prepare_atomic_write(
    path: &Path,
    bytes: &[u8],
    permissions: fs::Permissions,
) -> PatchResult<NamedTempFile> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut tmp = NamedTempFile::new_in(parent).map_err(|source| PatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    tmp.as_file().lock().map_err(|source| PatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    tmp.write_all(bytes).map_err(|source| PatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    tmp.as_file().sync_all().map_err(|source| PatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    fs::set_permissions(tmp.path(), permissions).map_err(|source| PatchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(tmp)
}

fn write_atomic(path: &Path, bytes: &[u8], permissions: fs::Permissions) -> PatchResult<()> {
    let tmp = prepare_atomic_write(path, bytes, permissions)?;
    tmp.persist(path).map_err(|err| PatchError::Io {
        path: path.to_path_buf(),
        source: err.error,
    })?;
    Ok(())
}

fn commit_prepared_writes(
    prepared: Vec<PreparedWrite>,
) -> PatchResult<(Vec<PatchedFileReport>, Vec<fs::File>)> {
    let mut reports = Vec::with_capacity(prepared.len());
    let mut committed: Vec<CommittedFile> = Vec::with_capacity(prepared.len());

    for prep in prepared {
        match prep.tmp.persist(&prep.path) {
            Ok(persisted_file) => {
                committed.push(CommittedFile {
                    path: prep.path.clone(),
                    original_bytes: prep.original_bytes,
                    permissions: prep.permissions,
                    _lock: persisted_file,
                });
                reports.push(PatchedFileReport {
                    file: prep.path,
                    replacements: prep.replacements,
                    bytes_written: prep.bytes_written,
                    match_tiers: prep.match_tiers,
                });
            }
            Err(persist_err) => {
                let mut unreverted: Vec<String> = Vec::new();
                for prev in committed.into_iter().rev() {
                    if let Some(orig_bytes) = prev.original_bytes {
                        if write_atomic(&prev.path, &orig_bytes, prev.permissions).is_err() {
                            unreverted.push(prev.path.display().to_string());
                        }
                    } else {
                        unreverted.push(prev.path.display().to_string());
                    }
                }
                if unreverted.is_empty() {
                    return Err(PatchError::Io {
                        path: prep.path,
                        source: persist_err.error,
                    });
                }
                unreverted.reverse();
                let kind = persist_err.error.kind();
                let detail = format!(
                    "{}; partial batch commit could not roll back already-updated file(s): {}",
                    persist_err.error,
                    unreverted.join(", ")
                );
                return Err(PatchError::Io {
                    path: prep.path,
                    source: io::Error::new(kind, detail),
                });
            }
        }
    }

    let persisted_locks = committed.into_iter().map(|c| c._lock).collect();
    Ok((reports, persisted_locks))
}

// =============================================================================
// Unit & Regression Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn simple_edit(file: PathBuf, old: &str, new: &str) -> FileEdit {
        FileEdit {
            file,
            old: old.to_owned(),
            new: new.to_owned(),
            replace_all: false,
            line_range: None,
            strict: false,
            hashline: None,
        }
    }

    #[test]
    fn canonical_hashline_tag_is_deterministic_and_trims_whitespace() {
        let tag_a = compute_hashline_tag("    fn main() {  ");
        let tag_b = compute_hashline_tag("fn main() {\r\n");
        assert_eq!(tag_a, tag_b);
        assert_eq!(tag_a.len(), 2);
        assert!(
            tag_a
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );

        // Exact FNV-1a 32-bit XOR-fold on empty string: 0x81 ^ 0x1c ^ 0x9d ^ 0xc5 = 0xc5.
        assert_eq!(compute_hashline_tag(""), "c5");
        assert_eq!(compute_hashline_tag("   \t\r\n"), "c5");
    }

    #[test]
    fn exact_replace_and_fail_closed_validation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.txt");
        fs::write(&file, "alpha\nbeta\nalpha\n").expect("write");

        // Ambiguous without replace_all -> fail closed, file untouched, locations reported.
        let amb = apply_single_edit(&simple_edit(file.clone(), "alpha", "ALPHA"));
        match amb {
            Err(PatchError::Ambiguous {
                count: 2,
                hunk_index: 1,
                tier: MatchTier::Exact,
                locations,
                ..
            }) => {
                assert_eq!(locations.len(), 2);
                assert_eq!((locations[0].start_line, locations[0].end_line), (1, 1));
                assert_eq!((locations[1].start_line, locations[1].end_line), (3, 3));
            }
            other => panic!("expected Ambiguous with 2 locations, got {other:?}"),
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), "alpha\nbeta\nalpha\n");

        // Missing -> fail closed, file untouched.
        let missing = apply_single_edit(&simple_edit(file.clone(), "gamma", "GAMMA"));
        assert!(matches!(
            missing,
            Err(PatchError::NotFound { hunk_index: 1, .. })
        ));
        assert_eq!(fs::read_to_string(&file).unwrap(), "alpha\nbeta\nalpha\n");

        // Exact single match -> succeeds atomically with MatchTier::Exact.
        let report = apply_single_edit(&simple_edit(file.clone(), "alpha\nbeta", "alpha\nBETA"))
            .expect("single edit");
        assert_eq!(report.replacements, 1);
        assert_eq!(report.match_tiers, vec![MatchTier::Exact]);
        assert_eq!(fs::read_to_string(&file).unwrap(), "alpha\nBETA\nalpha\n");

        // Explicit replace_all -> replaces both occurrences.
        let mut all_edit = simple_edit(file.clone(), "alpha", "OMEGA");
        all_edit.replace_all = true;
        let all_report = apply_single_edit(&all_edit).expect("replace all");
        assert_eq!(all_report.replacements, 2);
        assert_eq!(all_report.match_tiers, vec![MatchTier::Exact]);
        assert_eq!(fs::read_to_string(&file).unwrap(), "OMEGA\nBETA\nOMEGA\n");
    }

    #[test]
    fn tier2_line_ending_normalized_preserves_crlf() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("crlf.rs");
        fs::write(&file, "fn one() {\r\n    let x = 1;\r\n}\r\n").expect("write");

        let report = apply_single_edit(&simple_edit(
            file.clone(),
            "fn one() {\n    let x = 1;\n}",
            "fn one() {\n    let x = 2;\n    let y = 3;\n}",
        ))
        .expect("tier 2 CRLF edit");

        assert_eq!(report.match_tiers, vec![MatchTier::LineEndingNormalized]);
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "fn one() {\r\n    let x = 2;\r\n    let y = 3;\r\n}\r\n"
        );
    }

    #[test]
    fn tier3_trailing_whitespace_normalized_preserves_boundary_newlines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("ws.rs");
        fs::write(&file, "fn a() {   \n    work();\t \n}\nfn b() {}\n").expect("write");

        let report = apply_single_edit(&simple_edit(
            file.clone(),
            "fn a() {\n    work();\n}",
            "fn a() {\n    better_work();\n}",
        ))
        .expect("tier 3 trailing ws");

        assert_eq!(
            report.match_tiers,
            vec![MatchTier::TrailingWhitespaceNormalized]
        );
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "fn a() {\n    better_work();\n}\nfn b() {}\n"
        );
    }

    #[test]
    fn tier4_unicode_punctuation_normalized_and_ascii_file_sanitizes_new() {
        let dir = tempfile::tempdir().expect("tempdir");
        let code_file = dir.path().join("quotes.rs");
        fs::write(&code_file, "let msg = \"hello - world\";\n").expect("write");

        // Smart quotes + em-dash + NBSP against ASCII Rust file -> matches Tier 4 and normalizes
        // replacement to valid ASCII punctuation.
        let report = apply_single_edit(&simple_edit(
            code_file.clone(),
            "let msg = \u{201C}hello\u{00A0}\u{2014} world\u{201D};",
            "let msg = \u{201C}fixed \u{2013} ok\u{201D};",
        ))
        .expect("tier 4 unicode punct");

        assert_eq!(
            report.match_tiers,
            vec![MatchTier::UnicodePunctuationNormalized]
        );
        assert_eq!(
            fs::read_to_string(&code_file).unwrap(),
            "let msg = \"fixed - ok\";\n"
        );

        // Prose file containing em-dash matched by ASCII dash keeps intentional Unicode in `new`.
        let doc_file = dir.path().join("notes.md");
        fs::write(&doc_file, "Alpha \u{2014} Beta\n").expect("write md");
        let r_doc = apply_single_edit(&simple_edit(
            doc_file.clone(),
            "Alpha - Beta",
            "Alpha \u{2014} Gamma",
        ))
        .expect("tier 4 prose");
        assert_eq!(
            r_doc.match_tiers,
            vec![MatchTier::UnicodePunctuationNormalized]
        );
        assert_eq!(
            fs::read_to_string(&doc_file).unwrap(),
            "Alpha \u{2014} Gamma\n"
        );
    }

    #[test]
    fn tier5_safe_reindentation_matrix_python_yaml_rust_and_mixed_outdent_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. 2 -> 4 spaces base shift with nested relative indentation + blank line kept empty.
        let py_file = dir.path().join("mod.py");
        fs::write(
            &py_file,
            "def run():\n    if ready:\n        step_one()\n\n        step_two()\n",
        )
        .expect("write py");
        let r1 = apply_single_edit(&simple_edit(
            py_file.clone(),
            "  if ready:\n      step_one()\n\n      step_two()",
            "  if ready:\n      step_one()\n    \n      step_three()",
        ))
        .expect("2->4 spaces");
        assert_eq!(r1.match_tiers, vec![MatchTier::IndentationFlexibleReindent]);
        assert_eq!(
            fs::read_to_string(&py_file).unwrap(),
            "def run():\n    if ready:\n        step_one()\n\n        step_three()\n"
        );

        // 2. 4 -> 2 spaces base shift (YAML).
        let yaml_file = dir.path().join("cfg.yaml");
        fs::write(&yaml_file, "root:\n  service:\n    port: 8080\n").expect("write yaml");
        let r2 = apply_single_edit(&simple_edit(
            yaml_file.clone(),
            "    service:\n      port: 8080",
            "    service:\n      port: 9090",
        ))
        .expect("4->2 spaces");
        assert_eq!(r2.match_tiers, vec![MatchTier::IndentationFlexibleReindent]);
        assert_eq!(
            fs::read_to_string(&yaml_file).unwrap(),
            "root:\n  service:\n    port: 9090\n"
        );

        // 3. 0 -> 8 spaces base shift (Rust).
        let rs_file = dir.path().join("deep.rs");
        fs::write(
            &rs_file,
            "fn f() {\n    if ok {\n        let value = compute(1);\n        use_val(value);\n    }\n}\n",
        )
        .expect("write rs");
        let r3 = apply_single_edit(&simple_edit(
            rs_file.clone(),
            "let value = compute(1);\nuse_val(value);",
            "let value = compute(2);\n    // nested comment\nuse_val(value);",
        ))
        .expect("0->8 spaces");
        assert_eq!(r3.match_tiers, vec![MatchTier::IndentationFlexibleReindent]);
        assert_eq!(
            fs::read_to_string(&rs_file).unwrap(),
            "fn f() {\n    if ok {\n        let value = compute(2);\n            // nested comment\n        use_val(value);\n    }\n}\n"
        );

        // 4. Spaces -> tabs (tab width 4 and tab width 2) preserving nested indentation.
        let tab4_file = dir.path().join("tabs4.py");
        fs::write(&tab4_file, "def f():\n\tif ok:\n\t\tdo_work()\n").expect("write tabs4");
        let r4 = apply_single_edit(&simple_edit(
            tab4_file.clone(),
            "    if ok:\n        do_work()",
            "    if ok:\n        prepare()\n        do_work()",
        ))
        .expect("spaces->tabs tw=4");
        assert_eq!(r4.match_tiers, vec![MatchTier::IndentationFlexibleReindent]);
        assert_eq!(
            fs::read_to_string(&tab4_file).unwrap(),
            "def f():\n\tif ok:\n\t\tprepare()\n\t\tdo_work()\n"
        );

        let tab2_file = dir.path().join("tabs2.py");
        fs::write(&tab2_file, "def f():\n\tif ok:\n\t\tdo_work()\n").expect("write tabs2");
        let r4b = apply_single_edit(&simple_edit(
            tab2_file.clone(),
            "  if ok:\n    do_work()",
            "  if ok:\n    prepare()\n    do_work()",
        ))
        .expect("spaces->tabs tw=2");
        assert_eq!(
            r4b.match_tiers,
            vec![MatchTier::IndentationFlexibleReindent]
        );
        assert_eq!(
            fs::read_to_string(&tab2_file).unwrap(),
            "def f():\n\tif ok:\n\t\tprepare()\n\t\tdo_work()\n"
        );

        // 5. Intentional outdent when indent chars match (spaces -> spaces) works via signed delta.
        let outdent_ok = dir.path().join("outdent_ok.py");
        fs::write(
            &outdent_ok,
            "class C:\n    def m(self):\n        x = 1\n        y = 2\n",
        )
        .expect("write outdent ok");
        apply_single_edit(&simple_edit(
            outdent_ok.clone(),
            "    x = 1\n    y = 2",
            "    x = 1\n  # outdented by 2\n    y = 3",
        ))
        .expect("signed delta outdent");
        assert_eq!(
            fs::read_to_string(&outdent_ok).unwrap(),
            "class C:\n    def m(self):\n        x = 1\n      # outdented by 2\n        y = 3\n"
        );

        // 6. Mixed-indent outdent (file uses tabs, SEARCH uses spaces, NEW outdents past base) -> FAIL CLOSED!
        let mixed_file = dir.path().join("mixed.py");
        let mixed_orig = "def f():\n\tif ok:\n\t\tdo_work()\n";
        fs::write(&mixed_file, mixed_orig).expect("write mixed");
        let err = apply_single_edit(&simple_edit(
            mixed_file.clone(),
            "    if ok:\n        do_work()",
            "  outdented_bad()\n    if ok:\n        do_work()",
        ))
        .unwrap_err();
        assert!(
            matches!(err, PatchError::ReindentFailed { .. }),
            "expected ReindentFailed, got {err:?}"
        );
        assert_eq!(fs::read_to_string(&mixed_file).unwrap(), mixed_orig);

        // 7. Outdent past column 0 fails closed.
        let neg_file = dir.path().join("neg.py");
        let neg_orig = "  x = 1\n  y = 2\n";
        fs::write(&neg_file, neg_orig).expect("write neg");
        let neg_err = apply_single_edit(&simple_edit(
            neg_file.clone(),
            "      x = 1\n      y = 2",
            "x = 0\n      x = 1\n      y = 2",
        ))
        .unwrap_err();
        assert!(matches!(neg_err, PatchError::ReindentFailed { .. }));
        assert_eq!(fs::read_to_string(&neg_file).unwrap(), neg_orig);

        // 8. Single-line Tier 5 eligibility guard rejects short tokens like `}` or `Ok(())`.
        let short_file = dir.path().join("short.rs");
        fs::write(&short_file, "fn f() -> Result<(), ()> {\n    Ok(())\n}\n").expect("write");
        let short_err = apply_single_edit(&simple_edit(
            short_file.clone(),
            "        Ok(())",
            "Err(())",
        ))
        .unwrap_err();
        assert!(matches!(short_err, PatchError::NotFound { .. }));
    }

    #[test]
    fn ambiguity_fails_closed_across_tiers_1_3_and_5_with_exact_line_numbers() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Tier 1 ambiguity
        let f1 = dir.path().join("t1.rs");
        fs::write(&f1, "fn a() {\n    x();\n}\nfn b() {\n    x();\n}\n").expect("write");
        let e1 = apply_single_edit(&simple_edit(f1, "    x();", "    y();")).unwrap_err();
        match e1 {
            PatchError::Ambiguous {
                tier: MatchTier::Exact,
                count: 2,
                locations,
                ..
            } => {
                assert_eq!(locations[0].start_line, 2);
                assert_eq!(locations[1].start_line, 5);
            }
            other => panic!("expected Tier 1 Ambiguous, got {other:?}"),
        }

        // Tier 3 ambiguity (trailing spaces on both occurrences)
        let f3 = dir.path().join("t3.rs");
        fs::write(
            &f3,
            "fn a() {  \n    x(); \n}\nfn b() {   \n    x();\t\n}\n",
        )
        .expect("write");
        let e3 = apply_single_edit(&simple_edit(f3, "    x();\n}", "    y();\n}")).unwrap_err();
        match e3 {
            PatchError::Ambiguous {
                tier: MatchTier::TrailingWhitespaceNormalized,
                count: 2,
                locations,
                ..
            } => {
                assert_eq!((locations[0].start_line, locations[0].end_line), (2, 3));
                assert_eq!((locations[1].start_line, locations[1].end_line), (5, 6));
            }
            other => panic!("expected Tier 3 Ambiguous, got {other:?}"),
        }

        // Tier 5 ambiguity (same block at two different indentation depths)
        let f5 = dir.path().join("t5.rs");
        fs::write(
            &f5,
            "fn a() {\n    let val = compute_thing();\n    finish(val);\n}\nfn b() {\n        let val = compute_thing();\n        finish(val);\n}\n",
        )
        .expect("write");
        let e5 = apply_single_edit(&simple_edit(
            f5,
            "let val = compute_thing();\nfinish(val);",
            "let val = compute_new();\nfinish(val);",
        ))
        .unwrap_err();
        match e5 {
            PatchError::Ambiguous {
                tier: MatchTier::IndentationFlexibleReindent,
                count: 2,
                locations,
                ..
            } => {
                assert_eq!((locations[0].start_line, locations[0].end_line), (2, 3));
                assert_eq!((locations[1].start_line, locations[1].end_line), (6, 7));
            }
            other => panic!("expected Tier 5 Ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn semantic_typo_never_silently_applies_and_emits_near_miss_diff() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("typo.rs");
        let orig = "fn calc(x: i32) -> i32 {\n    let foo = x + 1;\n    foo * 2\n}\n";
        fs::write(&file, orig).expect("write");

        let err = apply_single_edit(&simple_edit(
            file.clone(),
            "fn calc(x: i32) -> i32 {\n    let fob = x + 1;\n    foo * 2\n}",
            "fn calc(x: i32) -> i32 {\n    let foo = x + 2;\n    foo * 2\n}",
        ))
        .unwrap_err();

        match &err {
            PatchError::NotFound {
                hunk_index: 1,
                near_miss: Some(nm),
                ..
            } => {
                assert_eq!((nm.start_line, nm.end_line), (1, 4));
                assert!(nm.similarity_pct >= 90);
                assert!(nm.hint.contains("1 differing line(s)"));
                let rendered = err.to_string();
                assert!(rendered.contains("- search:     let fob = x + 1;"));
                assert!(rendered.contains("+ L2:     let foo = x + 1;"));
            }
            other => panic!("expected NotFound with NearMiss, got {other:?}"),
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), orig);
    }

    #[test]
    fn lines_scoping_resolves_duplicates_and_reports_out_of_range_hint() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("dup.rs");
        fs::write(
            &file,
            "fn first() {\n    call();\n}\nfn second() {\n    call();\n}\n",
        )
        .expect("write");

        // LINES: 4-6 resolves duplicate `call()` cleanly.
        let raw_ok = format!(
            "FILE: {}\nLINES: 4-6\n<<<<<<< SEARCH\n    call();\n=======\n    second_call();\n>>>>>>> REPLACE\n",
            file.display()
        );
        let edits = parse_stdin_spec(&raw_ok).expect("parse LINES");
        assert_eq!(edits[0].line_range, Some((4, 6)));
        apply_edits(&edits).expect("scoped apply");
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "fn first() {\n    call();\n}\nfn second() {\n    second_call();\n}\n"
        );

        // Single-line LINES: 2 also works.
        let raw_single = format!(
            "FILE: {}\nLINES: 2\n<<<<<<< SEARCH\n    call();\n=======\n    first_call();\n>>>>>>> REPLACE\n",
            file.display()
        );
        let single_edits = parse_stdin_spec(&raw_single).expect("parse single LINES");
        assert_eq!(single_edits[0].line_range, Some((2, 2)));
        apply_edits(&single_edits).expect("apply single LINES");
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "fn first() {\n    first_call();\n}\nfn second() {\n    second_call();\n}\n"
        );

        // Out-of-range LINES: 1:3 for `second_call()` fails closed with hint pointing to line 5!
        let raw_miss = format!(
            "FILE: {}\nLINES: 1:3\n<<<<<<< SEARCH\n    second_call();\n=======\n    other();\n>>>>>>> REPLACE\n",
            file.display()
        );
        let miss_edits = parse_stdin_spec(&raw_miss).expect("parse miss");
        let err = apply_edits(&miss_edits).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("outside supplied LINES range") && msg.contains("line 5"),
            "expected out-of-range hint pointing to line 5, got:\n{msg}"
        );
    }

    #[test]
    fn hashline_replace_insert_delete_batch_descending_order_crlf_and_stale_hash_diagnostic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("hash.rs");
        let lines = [
            "fn a() {",
            "    let x = 1;",
            "}",
            "fn b() {",
            "    let y = 2;",
            "    let z = 3;",
            "}",
        ];
        fs::write(&file, format!("{}\n", lines.join("\n"))).expect("write");

        let h1 = compute_hashline_tag(lines[0]);
        let h2 = compute_hashline_tag(lines[1]);
        let h3 = compute_hashline_tag(lines[2]);
        let h5 = compute_hashline_tag(lines[4]);
        let h6 = compute_hashline_tag(lines[5]);

        // Multi-hunk batch in ascending input order against one snapshot:
        // - REPLACE single line 2 (expanding to 2 lines) using `>>>>>>> END`
        // - INSERT_AFTER line 3 using `END`
        // - DELETE multi-line range 5..6
        // Descending-order application guarantees line numbers 3, 5, 6 never shift!
        let raw = format!(
            "FILE: {}\nREPLACE 2:{h2}\n    let x = 10;\n    let x2 = 20;\n>>>>>>> END\nINSERT_AFTER 3:{h3}\n// separator\nEND\nDELETE 5:{h5}..6:{h6}\n",
            file.display()
        );
        let edits = parse_stdin_spec(&raw).expect("parse hashline batch");
        let reports = apply_edits(&edits).expect("apply hashline batch");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].replacements, 3);
        assert_eq!(
            reports[0].match_tiers,
            vec![
                MatchTier::HashlineAnchor,
                MatchTier::HashlineAnchor,
                MatchTier::HashlineAnchor
            ]
        );
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "fn a() {\n    let x = 10;\n    let x2 = 20;\n}\n// separator\nfn b() {\n}\n"
        );

        // Multi-line REPLACE range (`start..end`) on CRLF file preserves CRLF & trailing newline.
        let crlf_file = dir.path().join("hash_crlf.txt");
        fs::write(&crlf_file, "one\r\ntwo\r\nthree\r\nfour\r\n").expect("write crlf");
        let c2 = compute_hashline_tag("two");
        let c3 = compute_hashline_tag("three");
        let crlf_raw = format!(
            "FILE: {}\nREPLACE 2:{c2}..3:{c3}\nTWO_AND_THREE\nEND\n",
            crlf_file.display()
        );
        apply_edits(&parse_stdin_spec(&crlf_raw).unwrap()).expect("crlf hashline replace");
        assert_eq!(
            fs::read_to_string(&crlf_file).unwrap(),
            "one\r\nTWO_AND_THREE\r\nfour\r\n"
        );

        // Stale hash fails closed atomically with `>>>` + actual `<line>:<hash>|<content>`.
        let bad_hash = if h1 == "00" { "ff" } else { "00" };
        let stale_raw = format!(
            "FILE: {}\nREPLACE 1:{bad_hash}\nfn renamed() {{\nEND\n",
            file.display()
        );
        let stale_edits = parse_stdin_spec(&stale_raw).expect("parse stale");
        let err = apply_edits(&stale_edits).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(
            err,
            PatchError::HashMismatch { hunk_index: 1, .. }
        ));
        assert!(
            msg.contains(&format!(">>> 1:{h1}|fn a() {{")),
            "expected highlighted fresh hashline context, got:\n{msg}"
        );

        // Overlapping ranges in one batch fail closed.
        let curr_content = fs::read_to_string(&file).unwrap();
        let curr_lines: Vec<&str> = curr_content.lines().collect();
        let k2 = compute_hashline_tag(curr_lines[1]);
        let k3 = compute_hashline_tag(curr_lines[2]);
        let overlap_raw = format!(
            "FILE: {}\nDELETE 2:{k2}..3:{k3}\nINSERT_AFTER 2:{k2}\n// oops\nEND\n",
            file.display()
        );
        let overlap_edits = parse_stdin_spec(&overlap_raw).expect("parse overlap");
        let overlap_err = apply_edits(&overlap_edits).unwrap_err();
        assert!(
            matches!(overlap_err, PatchError::InvalidSpec(ref s) if s.contains("overlapping")),
            "expected overlapping InvalidSpec, got {overlap_err:?}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), curr_content);
    }

    #[test]
    fn strict_rejects_tiers_2_to_5_and_dry_run_never_mutates_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("strict.rs");
        let orig = "fn a() {   \r\n    let x = 1;\r\n}\r\n";
        fs::write(&file, orig).expect("write");

        let edit = simple_edit(file.clone(), "fn a() {\n    let x = 1;\n}", "fn b() {}");

        // Strict rejects CRLF/trailing-ws drift.
        let strict_err = apply_single_edit_with_options(
            &edit,
            PatchOptions {
                strict: true,
                dry_run: false,
            },
        )
        .unwrap_err();
        assert!(matches!(strict_err, PatchError::NotFound { .. }));
        assert_eq!(fs::read_to_string(&file).unwrap(), orig);

        // Dry-run succeeds on non-strict Tier 3 without touching file on disk!
        let dry_report = apply_single_edit_with_options(
            &edit,
            PatchOptions {
                strict: false,
                dry_run: true,
            },
        )
        .expect("dry run");
        assert_eq!(dry_report.replacements, 1);
        assert_eq!(dry_report.bytes_written, 0);
        assert_eq!(
            dry_report.match_tiers,
            vec![MatchTier::TrailingWhitespaceNormalized]
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), orig);
    }

    #[test]
    fn atomic_all_or_nothing_across_multi_file_batch_on_hunk_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_a = dir.path().join("a.rs");
        let file_b = dir.path().join("b.rs");
        fs::write(&file_a, "let a = 1;\n").expect("write a");
        fs::write(&file_b, "let b = 2;\n").expect("write b");

        let edits = vec![
            simple_edit(file_a.clone(), "let a = 1;", "let a = 99;"),
            simple_edit(file_b.clone(), "let missing = 0;", "let b = 99;"),
        ];
        let err = apply_edits(&edits).unwrap_err();
        assert!(matches!(err, PatchError::NotFound { hunk_index: 2, .. }));
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "let a = 1;\n");
        assert_eq!(fs::read_to_string(&file_b).unwrap(), "let b = 2;\n");

        // Two failing hunks -> BatchFailed reporting both hunks while still touching zero files!
        let two_bad = vec![
            simple_edit(file_a.clone(), "missing_a", "x"),
            simple_edit(file_b.clone(), "missing_b", "y"),
        ];
        let batch_err = apply_edits(&two_bad).unwrap_err();
        assert!(matches!(
            batch_err,
            PatchError::BatchFailed { ref errors } if errors.len() == 2
        ));
        let rendered = batch_err.to_string();
        assert!(rendered.contains("hunk #1") && rendered.contains("hunk #2"));
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "let a = 1;\n");
        assert_eq!(fs::read_to_string(&file_b).unwrap(), "let b = 2;\n");
    }

    #[test]
    fn json_patch_spec_parses_single_batch_and_rejects_unknown_fields() {
        let single = JsonPatchSpec::parse_json(r#"{"file":"a.rs","old":"foo","new":"bar"}"#)
            .expect("single");
        assert_eq!(single.len(), 1);
        assert!(!single[0].replace_all);
        assert_eq!(single[0].line_range, None);
        assert!(!single[0].strict);

        let with_opts = JsonPatchSpec::parse_json(
            r#"{"file":"a.rs","old":"foo","new":"bar","line_range":[10,20],"strict":true}"#,
        )
        .expect("single with opts");
        assert_eq!(with_opts[0].line_range, Some((10, 20)));
        assert!(with_opts[0].strict);

        let batch = JsonPatchSpec::parse_json(
            r#"{"file":"a.rs","edits":[{"old":"a","new":"b"},{"old":"c","new":"d","replace_all":true,"line_range":[1,5],"strict":true}]}"#,
        )
        .expect("batch");
        assert_eq!(batch.len(), 2);
        assert!(batch[1].replace_all);
        assert_eq!(batch[1].line_range, Some((1, 5)));
        assert!(batch[1].strict);

        let bad = JsonPatchSpec::parse_json(r#"{"file":"a.rs","old":"a","new":"b","extra":1}"#);
        assert!(bad.is_err());
    }

    #[test]
    fn json_stdin_rejects_nested_batches_and_shows_parseable_examples() {
        let nested = r#"[{"file":"PRIVATE_PATH","edits":[{"old":"PRIVATE_OLD\n=======\n","new":"PRIVATE_NEW"}]}]"#;
        let err = parse_stdin_spec(nested).unwrap_err();
        assert!(matches!(err, PatchError::InvalidSpec(_)));
        let msg = err.to_string();
        assert!(!msg.contains("PRIVATE_"));
        assert!(!msg.contains("untagged enum"));
        assert!(!msg.contains("<<<<<<< SEARCH"));
        assert!(msg.contains("Do not nest `edits` batches"));
        assert!(msg.contains("Use JSON for literal conflict or patch markers"));

        let examples: Vec<JsonPatchSpec> = msg
            .lines()
            .filter_map(|line| line.find(['{', '[']).map(|start| &line[start..]))
            .map(|example| serde_json::from_str(example).expect("valid patch JSON example"))
            .collect();
        let [
            JsonPatchSpec::Single(edit),
            JsonPatchSpec::SingleFileBatch(batch),
            JsonPatchSpec::Many(array),
        ] = examples.as_slice()
        else {
            panic!("expected examples of all three JSON forms in {msg}");
        };
        assert_eq!(edit.old, "x\ny");
        assert_eq!(batch.edits.len(), 2);
        assert_eq!(array.len(), 2);
        assert_ne!(array[0].file, array[1].file);
    }

    #[test]
    fn json_stdin_syntax_error_keeps_location_and_qualifies_raw_guidance() {
        let bad = "{\n\"file\":\"PRIVATE_PATH\",\"PRIVATE_KEY\":\"PRIVATE_TEXT\",\"new\":\n}";
        let msg = parse_stdin_spec(bad).unwrap_err().to_string();
        assert!(
            msg.contains("malformed patch JSON at line 3 column 1"),
            "{msg}"
        );
        assert!(!msg.contains("PRIVATE_"));
        assert!(msg.contains(JSON_STDIN_HINT));
        assert!(msg.contains("<<<<<<< SEARCH"));
        assert!(msg.contains("only without marker lines"));
    }

    #[cfg(unix)]
    #[test]
    fn apply_edits_preserves_symlinks_and_updates_target_atomically() {
        use std::os::unix::fs::symlink;

        let target_dir = tempfile::tempdir().expect("target dir");
        let link_dir = tempfile::tempdir().expect("link dir");
        let real_file = target_dir.path().join("real.txt");
        let link_file = link_dir.path().join("link.txt");

        fs::write(&real_file, "hello world\n").expect("write target");
        symlink(&real_file, &link_file).expect("create symlink");

        let report = apply_single_edit(&simple_edit(link_file.clone(), "world", "epsilon"))
            .expect("edit through symlink");

        assert_eq!(report.replacements, 1);
        assert_eq!(report.file, fs::canonicalize(&real_file).unwrap());
        assert!(
            fs::symlink_metadata(&link_file)
                .expect("symlink metadata")
                .file_type()
                .is_symlink(),
            "symlink must be preserved, not replaced with a regular file"
        );
        assert_eq!(fs::read_to_string(&real_file).unwrap(), "hello epsilon\n");
        assert_eq!(fs::read_to_string(&link_file).unwrap(), "hello epsilon\n");

        // Broken symlink must fail closed.
        let broken_link = link_dir.path().join("broken.txt");
        symlink(target_dir.path().join("does-not-exist.txt"), &broken_link)
            .expect("create broken symlink");
        let broken_res = apply_single_edit(&simple_edit(broken_link, "a", "b"));
        assert!(matches!(broken_res, Err(PatchError::Io { .. })));
    }

    #[test]
    fn apply_edits_coalesces_aliased_paths_sequentially() {
        let dir = tempfile::tempdir().expect("tempdir");
        let direct = dir.path().join("a.txt");
        let aliased = dir.path().join(".").join("a.txt");
        fs::write(&direct, "first\nsecond\n").expect("write a.txt");

        let reports = apply_edits(&[
            simple_edit(direct.clone(), "first", "FIRST"),
            simple_edit(aliased, "second", "SECOND"),
        ])
        .expect("coalesced aliased edits");

        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].replacements, 2);
        assert_eq!(fs::read_to_string(&direct).unwrap(), "FIRST\nSECOND\n");
    }

    #[test]
    fn raw_stdin_single_and_multi_block_roundtrip_with_rust_lifetimes_quotes_tabs_and_newlines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_a = dir.path().join("lib.rs");
        let file_b = dir.path().join("util.rs");

        let original_a = concat!(
            "pub fn greet<'a>(name: &'a str) -> &'a str {\n",
            "\tlet raw = r#\"hello \"world\" 'x'\"#;\n",
            "\tlet _ = raw;\n",
            "\tname\n",
            "}\n",
            "\n",
            "pub const TAG: &'static str = \"v1\";\n",
        );
        let original_b = "fn a() { foo(); foo(); }\n";
        fs::write(&file_a, original_a).expect("write a");
        fs::write(&file_b, original_b).expect("write b");

        // Tolerate trailing spaces/tabs on marker lines too!
        let raw_spec = format!(
            concat!(
                "FILE: {}\n",
                "<<<<<<< SEARCH   \n",
                "pub fn greet<'a>(name: &'a str) -> &'a str {{\n",
                "\tlet raw = r#\"hello \"world\" 'x'\"#;\n",
                "\tlet _ = raw;\n",
                "\tname\n",
                "}}\n",
                "=======\t\n",
                "pub fn greet<'a>(name: &'a str) -> &'a str {{\n",
                "\tlet raw = r#\"hi \"epsilon\" 'y'\"#;\n",
                "\tlet _ = raw;\n",
                "\tname.trim()\n",
                "}}\n",
                ">>>>>>> REPLACE  \n",
                "\n",
                "<<<<<<< SEARCH\n",
                "pub const TAG: &'static str = \"v1\";\n",
                "=======\n",
                "pub const TAG: &'static str = \"v2\";\n",
                ">>>>>>> REPLACE\n",
                "\n",
                "FILE: {}\n",
                "replace_all: true\n",
                "<<<<<<< SEARCH\n",
                "foo()\n",
                "=======\n",
                "bar()\n",
                ">>>>>>> REPLACE\n",
            ),
            file_a.display(),
            file_b.display()
        );

        let edits = JsonPatchSpec::parse_json(&raw_spec).expect("parse raw multi-block spec");
        assert_eq!(edits.len(), 3);
        assert!(!edits[0].replace_all);
        assert!(!edits[1].replace_all);
        assert!(edits[2].replace_all);

        let reports = apply_edits(&edits).expect("apply raw edits");
        assert_eq!(reports.len(), 2);

        let expected_a = concat!(
            "pub fn greet<'a>(name: &'a str) -> &'a str {\n",
            "\tlet raw = r#\"hi \"epsilon\" 'y'\"#;\n",
            "\tlet _ = raw;\n",
            "\tname.trim()\n",
            "}\n",
            "\n",
            "pub const TAG: &'static str = \"v2\";\n",
        );
        assert_eq!(fs::read_to_string(&file_a).unwrap(), expected_a);
        assert_eq!(
            fs::read_to_string(&file_b).unwrap(),
            "fn a() { bar(); bar(); }\n"
        );
    }

    #[test]
    fn raw_stdin_empty_replace_deletes_exact_text_and_headers_do_not_leak() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.rs");
        fs::write(&file, "dup\ndup\nkeep\nremove_me\n").expect("write");

        let spec_ok = format!(
            concat!(
                "FILE: {}\n",
                "<<<<<<< SEARCH\n",
                "remove_me\n",
                "\n",
                "=======\n",
                ">>>>>>> REPLACE\n",
                "replace_all: true\n",
                "<<<<<<< SEARCH\n",
                "dup\n",
                "=======\n",
                "DUP\n",
                ">>>>>>> REPLACE\n",
            ),
            file.display()
        );
        let edits = parse_stdin_spec(&spec_ok).expect("parse ok");
        apply_edits(&edits).expect("apply ok");
        assert_eq!(fs::read_to_string(&file).unwrap(), "DUP\nDUP\nkeep\n");

        // Verify `replace_all: true`, `LINES:`, `STRICT:` on block 1 do NOT leak to block 2.
        let spec_no_leak = format!(
            concat!(
                "FILE: {}\n",
                "LINES: 1-3\n",
                "STRICT: true\n",
                "replace_all: true\n",
                "<<<<<<< SEARCH\n",
                "keep\n",
                "=======\n",
                "KEEP\n",
                ">>>>>>> REPLACE\n",
                "<<<<<<< SEARCH\n",
                "DUP\n",
                "=======\n",
                "dup\n",
                ">>>>>>> REPLACE\n",
            ),
            file.display()
        );
        let edits_no_leak = parse_stdin_spec(&spec_no_leak).expect("parse no leak");
        assert!(edits_no_leak[0].replace_all);
        assert_eq!(edits_no_leak[0].line_range, Some((1, 3)));
        assert!(edits_no_leak[0].strict);
        assert!(!edits_no_leak[1].replace_all);
        assert_eq!(edits_no_leak[1].line_range, None);
        assert!(!edits_no_leak[1].strict);

        let err = apply_edits(&edits_no_leak).unwrap_err();
        assert!(matches!(err, PatchError::Ambiguous { count: 2, .. }));
        assert_eq!(fs::read_to_string(&file).unwrap(), "DUP\nDUP\nkeep\n");
    }

    #[test]
    fn raw_stdin_fail_closed_on_malformed_blocks_and_preserves_json_compat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("target.rs");
        fs::write(&file, "hello world\n").expect("write");

        let mismatch = format!(
            "FILE: {}\n<<<<<<< SEARCH\nnot present\n=======\nreplacement\n>>>>>>> REPLACE\n",
            file.display()
        );
        let mismatch_edits = parse_stdin_spec(&mismatch).expect("parse mismatch");
        assert!(matches!(
            apply_edits(&mismatch_edits),
            Err(PatchError::NotFound { .. })
        ));
        assert_eq!(fs::read_to_string(&file).unwrap(), "hello world\n");

        for bad in [
            "",
            "   \n\t\n",
            "<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE:\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\n<<<<<<< SEARCH\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\n<<<<<<< SEARCH\na\n",
            "FILE: a.rs\n<<<<<<< SEARCH\na\n=======\nb\n",
            "FILE: a.rs\nreplace_all: maybe\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\nLINES: 5-2\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\nLINES: 0-2\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\nSTRICT: nope\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\nunknown_header: 1\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\n",
            "FILE: a.rs\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\nFILE: b.rs\n",
            "REPLACE 1:aa\nhi\nEND\n",
            "FILE: a.rs\nREPLACE 1:zz\nhi\nEND\n",
            "FILE: a.rs\nREPLACE 5:aa..2:bb\nhi\nEND\n",
            "FILE: a.rs\nREPLACE 1:aa\nhi\n",
            "FILE: a.rs\nINSERT_AFTER 1:aa\nEND\n",
            "FILE: a.rs\nINSERT_AFTER 1:aa..2:bb\nhi\nEND\n",
            "FILE: a.rs\nDELETE 1:aa extra\n",
            "FILE: a.rs\nLINES: 1-2\nDELETE 1:aa\n",
        ] {
            assert!(
                matches!(parse_stdin_spec(bad), Err(PatchError::InvalidSpec(_))),
                "expected InvalidSpec for malformed raw input: {bad:?}"
            );
        }

        let arr = parse_stdin_spec(
            r#"  [{"file":"a.rs","old":"x","new":"y"},{"file":"b.rs","old":"m","new":"n"}]"#,
        )
        .expect("json array with leading whitespace");
        assert_eq!(arr.len(), 2);

        let bad_json =
            parse_stdin_spec("{\"file\":\"a.rs\",\"old\":\"line1\nline2\",\"new\":\"x\"}")
                .unwrap_err();
        let msg = bad_json.to_string();
        assert!(
            msg.contains("malformed patch JSON") && msg.contains("<<<<<<< SEARCH"),
            "expected helpful raw-block hint on malformed JSON: {msg}"
        );
    }

    #[test]
    fn near_miss_large_file_prefilter_truncation_and_root_cause_hints() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Large file (> 512 lines) exercises fast anchor pre-filter accurately.
        let large_file = dir.path().join("large.rs");
        let mut content = String::new();
        for i in 1..=2_000 {
            if i == 1_234 {
                content.push_str("fn unique_target_handler(alpha: usize) -> usize {\n");
                content.push_str("    let computed_value = alpha + 42;\n");
                content.push_str("    computed_value * 3\n");
                content.push_str("}\n");
            } else {
                let _ = writeln!(content, "fn filler_{i}() {{ let _ = {i}; }}");
            }
        }
        fs::write(&large_file, &content).expect("write large");

        let err = apply_single_edit(&simple_edit(
            large_file,
            "fn unique_target_handler(alpha: usize) -> usize {\n    let computed_val = alpha + 42;\n    computed_value * 3\n}",
            "fn replaced() {}",
        ))
        .unwrap_err();
        match err {
            PatchError::NotFound {
                near_miss: Some(nm),
                ..
            } => {
                assert_eq!((nm.start_line, nm.end_line), (1234, 1237));
                assert!(nm.similarity_pct >= 85);
            }
            other => panic!("expected large-file NearMiss at lines 1234..1237, got {other:?}"),
        }

        // 2. CRLF hint under --strict.
        let crlf_file = dir.path().join("crlf_hint.rs");
        fs::write(&crlf_file, "fn a() {\r\n    let x = 1;\r\n}\r\n").expect("write");
        let strict_err = apply_single_edit_with_options(
            &simple_edit(crlf_file, "fn a() {\n    let x = 1;\n}", "fn b() {}"),
            PatchOptions {
                strict: true,
                dry_run: false,
            },
        )
        .unwrap_err();
        assert!(
            strict_err.to_string().contains("CRLF"),
            "expected CRLF hint, got: {strict_err}"
        );

        // 3. Tabs vs spaces hint on near-miss with semantic diff.
        let tab_file = dir.path().join("tab_hint.py");
        fs::write(&tab_file, "def f():\n\tlet_a = 1\n\tlet_b = 2\n").expect("write");
        let tab_err = apply_single_edit(&simple_edit(
            tab_file,
            "def f():\n    let_a = 1\n    let_c = 2",
            "pass",
        ))
        .unwrap_err();
        assert!(
            tab_err
                .to_string()
                .contains("file uses tabs while SEARCH uses spaces"),
            "expected tabs-vs-spaces hint, got: {tab_err}"
        );

        // 4. Diff snippet capped at 24 lines (+ truncation footer).
        let big_block_file = dir.path().join("big_block.txt");
        let mut orig_lines = Vec::new();
        let mut search_lines = Vec::new();
        for i in 1..=35 {
            orig_lines.push(format!("line_{i:02}_original_payload_value"));
            if i == 1 {
                search_lines.push(format!("line_{i:02}_TYPO_payload_value"));
            } else {
                search_lines.push(format!("line_{i:02}_original_payload_value"));
            }
        }
        fs::write(&big_block_file, format!("{}\n", orig_lines.join("\n"))).expect("write");
        let big_err =
            apply_single_edit(&simple_edit(big_block_file, &search_lines.join("\n"), "x"))
                .unwrap_err();
        match big_err {
            PatchError::NotFound {
                near_miss: Some(nm),
                ..
            } => {
                assert!(
                    nm.diff_lines.len() <= MAX_NEAR_MISS_DIFF_LINES + 1,
                    "diff_lines len {} exceeded cap",
                    nm.diff_lines.len()
                );
                assert!(nm.diff_lines.last().unwrap().contains("truncated"));
            }
            other => panic!("expected capped NearMiss, got {other:?}"),
        }
    }

    #[test]
    fn hashline_preserves_no_trailing_newline_and_mixes_with_search_replace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("notrail.txt");
        fs::write(&file, "first\nsecond").expect("write without trailing newline");

        let h2 = compute_hashline_tag("second");
        let raw = format!(
            "FILE: {}\nINSERT_AFTER 2:{h2}\nthird\nEND\n<<<<<<< SEARCH\nfirst\n=======\nFIRST\n>>>>>>> REPLACE\n",
            file.display()
        );
        let edits = parse_stdin_spec(&raw).expect("parse mixed");
        let reports = apply_edits(&edits).expect("apply mixed");
        assert_eq!(
            reports[0].match_tiers,
            vec![MatchTier::HashlineAnchor, MatchTier::Exact]
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "FIRST\nsecond\nthird");
    }

    #[test]
    fn raw_stdin_rejects_git_merge_conflict_markers_in_search_and_replace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("conflict.rs");
        let original = concat!(
            "fn before() {}\n",
            "<<<<<<< HEAD\n",
            "let x = 1;\n",
            "=======\n",
            "let x = 2;\n",
            ">>>>>>> main\n",
            "fn after() {}\n",
        );
        fs::write(&file, original).expect("write conflict file");

        // 1. Classic self-host #336 repro: git conflict inside SEARCH + real ======= divider.
        let conflict_in_search = format!(
            concat!(
                "FILE: {}\n",
                "<<<<<<< SEARCH\n",
                "<<<<<<< HEAD\n",
                "let x = 1;\n",
                "=======\n",
                "let x = 2;\n",
                ">>>>>>> main\n",
                "=======\n",
                "let x = 3;\n",
                ">>>>>>> REPLACE\n",
            ),
            file.display()
        );
        let err = parse_stdin_spec(&conflict_in_search).unwrap_err();
        assert!(matches!(err, PatchError::InvalidSpec(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("JSON stdin") && msg.contains("--old"),
            "expected JSON / --old hint in error: {msg}"
        );

        // 2. CRLF variant of git conflict inside SEARCH.
        let crlf_conflict = conflict_in_search.replace('\n', "\r\n");
        assert!(matches!(
            parse_stdin_spec(&crlf_conflict),
            Err(PatchError::InvalidSpec(_))
        ));

        // 3. Malformed raw patch: pasted git conflict with ONLY ONE `=======` total (missing real divider).
        let conflict_single_divider = format!(
            concat!(
                "FILE: {}\n",
                "<<<<<<< SEARCH\n",
                "<<<<<<< HEAD\n",
                "let x = 1;\n",
                "=======\n",
                "let x = 2;\n",
                ">>>>>>> main\n",
                ">>>>>>> REPLACE\n",
            ),
            file.display()
        );
        let err = parse_stdin_spec(&conflict_single_divider).unwrap_err();
        assert!(matches!(err, PatchError::InvalidSpec(_)));

        // 4. Git conflict markers inside REPLACE (with or without extra `=======`).
        let conflict_in_replace = format!(
            concat!(
                "FILE: {}\n",
                "<<<<<<< SEARCH\n",
                "fn after() {{}}\n",
                "=======\n",
                "<<<<<<< HEAD\n",
                "fn after() {{ 1 }}\n",
                "=======\n",
                "fn after() {{ 2 }}\n",
                ">>>>>>> feature\n",
                ">>>>>>> REPLACE\n",
            ),
            file.display()
        );
        assert!(matches!(
            parse_stdin_spec(&conflict_in_replace),
            Err(PatchError::InvalidSpec(_))
        ));

        // 5. Bare `<<<<<<<` / `>>>>>>>`, lone `>>>>>>> main` in REPLACE, and extra token on `>>>>>>> REPLACE extra`.
        for bad in [
            format!(
                "FILE: {}\n<<<<<<< SEARCH\n<<<<<<<\nlet x = 1;\n=======\nlet x = 3;\n>>>>>>> REPLACE\n",
                file.display()
            ),
            format!(
                "FILE: {}\n<<<<<<< SEARCH\nfn after() {{}}\n=======\nlet x = 2;\n>>>>>>> main\n>>>>>>> REPLACE\n",
                file.display()
            ),
            format!(
                "FILE: {}\n<<<<<<< SEARCH\nfn after() {{}}\n=======\n>>>>>>>\n>>>>>>> REPLACE\n",
                file.display()
            ),
            format!(
                "FILE: {}\n<<<<<<< SEARCH\nfn before() {{}}\n=======\nfn before() {{ 1 }}\n>>>>>>> REPLACE extra\n>>>>>>> REPLACE\n",
                file.display()
            ),
        ] {
            let err = parse_stdin_spec(&bad).unwrap_err();
            assert!(
                matches!(err, PatchError::InvalidSpec(_)),
                "expected InvalidSpec for: {bad:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("JSON stdin") && msg.contains("--old"),
                "expected JSON / --old hint for {bad:?}, got: {msg}"
            );
        }

        // File on disk must remain byte-for-byte untouched.
        assert_eq!(fs::read_to_string(&file).unwrap(), original);
    }

    #[test]
    fn raw_stdin_rejects_extra_dividers_and_nested_search_replace_markers() {
        for (label, bad) in [
            (
                "extra ======= in SEARCH",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "Heading\n",
                    "=======\n",
                    "old body\n",
                    "=======\n",
                    "new body\n",
                    ">>>>>>> REPLACE\n",
                ),
            ),
            (
                "extra ======= in REPLACE",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "old body\n",
                    "=======\n",
                    "Heading\n",
                    "=======\n",
                    "new body\n",
                    ">>>>>>> REPLACE\n",
                ),
            ),
            (
                "extra ======= with trailing spaces/tabs in REPLACE",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "old body\n",
                    "=======\n",
                    "Heading\n",
                    "=======  \t\n",
                    "new body\n",
                    ">>>>>>> REPLACE\n",
                ),
            ),
            (
                "SEARCH starts with ======= plus real =======",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "=======\n",
                    "old body\n",
                    "=======\n",
                    "new body\n",
                    ">>>>>>> REPLACE\n",
                ),
            ),
            (
                "nested <<<<<<< SEARCH inside SEARCH",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "<<<<<<< SEARCH\n",
                    "a\n",
                    "=======\n",
                    "b\n",
                    ">>>>>>> REPLACE\n",
                    "=======\n",
                    "c\n",
                    ">>>>>>> REPLACE\n",
                ),
            ),
            (
                "nested <<<<<<< SEARCH with trailing spaces inside REPLACE",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "old\n",
                    "=======\n",
                    "<<<<<<< SEARCH  \t\n",
                    "new\n",
                    ">>>>>>> REPLACE\n",
                ),
            ),
            (
                "unexpected >>>>>>> REPLACE with trailing spaces inside SEARCH before =======",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "old\n",
                    ">>>>>>> REPLACE  \n",
                ),
            ),
            (
                "missing ======= smuggled across two blocks",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "old1\n",
                    ">>>>>>> REPLACE\n",
                    "\n",
                    "<<<<<<< SEARCH\n",
                    "old2\n",
                    "=======\n",
                    "new2\n",
                    ">>>>>>> REPLACE\n",
                ),
            ),
            (
                "nested >>>>>>> REPLACE inside REPLACE",
                concat!(
                    "FILE: doc.md\n",
                    "<<<<<<< SEARCH\n",
                    "old\n",
                    "=======\n",
                    "inner\n",
                    ">>>>>>> REPLACE\n",
                    ">>>>>>> REPLACE\n",
                ),
            ),
        ] {
            let err = parse_stdin_spec(bad).unwrap_err();
            assert!(
                matches!(err, PatchError::InvalidSpec(_)),
                "case '{label}' must fail closed with InvalidSpec"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("JSON stdin") && msg.contains("--old"),
                "case '{label}' error must include JSON / --old hint, got: {msg}"
            );
        }
    }

    #[test]
    fn raw_stdin_multi_file_parse_error_leaves_all_files_untouched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_a = dir.path().join("a.txt");
        let file_b = dir.path().join("b.txt");
        fs::write(&file_a, "alpha\n").expect("write a");
        fs::write(&file_b, "beta\n=======\ngamma\n").expect("write b");

        // Block 1 is completely valid for file_a, Block 2 has ambiguous `=======` for file_b.
        let spec = format!(
            concat!(
                "FILE: {}\n",
                "<<<<<<< SEARCH\n",
                "alpha\n",
                "=======\n",
                "ALPHA\n",
                ">>>>>>> REPLACE\n",
                "\n",
                "FILE: {}\n",
                "<<<<<<< SEARCH\n",
                "beta\n",
                "=======\n",
                "gamma\n",
                "=======\n",
                "BETA_GAMMA\n",
                ">>>>>>> REPLACE\n",
            ),
            file_a.display(),
            file_b.display()
        );
        let err = parse_stdin_spec(&spec).unwrap_err();
        assert!(matches!(err, PatchError::InvalidSpec(_)));

        // Neither file could have been written.
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "alpha\n");
        assert_eq!(
            fs::read_to_string(&file_b).unwrap(),
            "beta\n=======\ngamma\n"
        );
    }

    #[test]
    fn raw_stdin_allows_non_conflict_banners_and_json_or_single_edit_resolves_conflicts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("mixed.rs");
        let original = concat!(
            "// ======== banner ========\n",
            "const BANNER: &str = \"<<<<<<< HEAD\";\n",
            "fn unrelated() -> i32 { 1 }\n",
            "<<<<<<< HEAD\n",
            "let v = 10;\n",
            "=======\n",
            "let v = 20;\n",
            ">>>>>>> branch\n",
        );
        fs::write(&file, original).expect("write mixed");

        // 1. Raw SEARCH/REPLACE still handles 8+ `=`, quoted markers, and edits outside the conflict.
        let raw_ok = format!(
            concat!(
                "FILE: {}\n",
                "<<<<<<< SEARCH\n",
                "// ======== banner ========\n",
                "const BANNER: &str = \"<<<<<<< HEAD\";\n",
                "fn unrelated() -> i32 {{ 1 }}\n",
                "=======\n",
                "// ======== banner v2 ========\n",
                "const BANNER: &str = \"<<<<<<< HEAD\";\n",
                "fn unrelated() -> i32 {{ 2 }}\n",
                ">>>>>>> REPLACE\n",
            ),
            file.display()
        );
        let edits = parse_stdin_spec(&raw_ok).expect("parse safe raw block");
        apply_edits(&edits).expect("apply safe raw block");

        // 2. JSON stdin cleanly resolves the git merge conflict block.
        let json_spec = serde_json::json!({
            "file": file,
            "edits": [{
                "old": "<<<<<<< HEAD\nlet v = 10;\n=======\nlet v = 20;\n>>>>>>> branch",
                "new": "let v = 30;"
            }]
        })
        .to_string();
        let json_edits = parse_stdin_spec(&json_spec).expect("parse json conflict edit");
        apply_edits(&json_edits).expect("apply json conflict edit");

        let expected = concat!(
            "// ======== banner v2 ========\n",
            "const BANNER: &str = \"<<<<<<< HEAD\";\n",
            "fn unrelated() -> i32 { 2 }\n",
            "let v = 30;\n",
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), expected);

        // 3. Single edit (--old / --new path) can also insert and remove conflict markers cleanly.
        apply_single_edit(&simple_edit(
            file.clone(),
            "let v = 30;",
            "<<<<<<< HEAD\nlet v = 30;\n=======\nlet v = 40;\n>>>>>>> topic",
        ))
        .expect("insert conflict via apply_single_edit");
        apply_single_edit(&simple_edit(
            file.clone(),
            "<<<<<<< HEAD\nlet v = 30;\n=======\nlet v = 40;\n>>>>>>> topic",
            "let v = 40;",
        ))
        .expect("resolve conflict via apply_single_edit");
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            expected.replace("let v = 30;", "let v = 40;")
        );
    }

    #[test]
    fn edit01_concurrent_patches_on_large_file_preserve_all_edits_and_avoid_deadlock() {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("shared");

        // Widen the read-modify-write window with a large file (matching the EDIT-01 repro shape).
        let mut initial = String::from("BLUE\nGREEN\nRED\nYELLOW\n");
        for _ in 0..200_000 {
            initial.push_str("abc def\n");
        }
        fs::write(&shared, &initial).unwrap();

        let pairs = [
            ("BLUE", "blue"),
            ("GREEN", "green"),
            ("RED", "red"),
            ("YELLOW", "yellow"),
        ];
        let barrier = Arc::new(Barrier::new(pairs.len()));
        let mut handles = Vec::with_capacity(pairs.len());
        for (old, new) in pairs {
            let path = shared.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                apply_single_edit(&simple_edit(path, old, new))
            }));
        }

        for handle in handles {
            let report = handle
                .join()
                .expect("worker thread panicked")
                .expect("concurrent patch must succeed without lost update");
            assert_eq!(report.replacements, 1);
        }

        let after = fs::read_to_string(&shared).unwrap();
        assert!(
            after.starts_with("blue\ngreen\nred\nyellow\n"),
            "all concurrent edits must survive, got header: {:?}",
            &after[..after.len().min(64)]
        );

        // Multi-file concurrent batches submitted in opposite path orders MUST serialize without
        // AB/BA deadlock and preserve both edits in both files.
        let file_a = tmp.path().join("a.txt");
        let file_b = tmp.path().join("b.txt");
        fs::write(&file_a, "A1\nA2\n").unwrap();
        fs::write(&file_b, "B1\nB2\n").unwrap();

        let barrier2 = Arc::new(Barrier::new(2));
        let fa1 = file_a.clone();
        let fb1 = file_b.clone();
        let b1 = Arc::clone(&barrier2);
        let t1 = std::thread::spawn(move || {
            b1.wait();
            apply_edits(&[simple_edit(fa1, "A1", "a1"), simple_edit(fb1, "B1", "b1")])
        });
        let fa2 = file_a.clone();
        let fb2 = file_b.clone();
        let b2 = Arc::clone(&barrier2);
        let t2 = std::thread::spawn(move || {
            b2.wait();
            apply_edits(&[simple_edit(fb2, "B2", "b2"), simple_edit(fa2, "A2", "a2")])
        });

        t1.join().unwrap().expect("batch 1 must succeed");
        t2.join().unwrap().expect("batch 2 must succeed");
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "a1\na2\n");
        assert_eq!(fs::read_to_string(&file_b).unwrap(), "b1\nb2\n");
    }

    #[cfg(unix)]
    #[test]
    fn edit01_hardlinked_paths_in_single_batch_do_not_self_deadlock() {
        let tmp = tempfile::tempdir().unwrap();
        let file_a = tmp.path().join("a.txt");
        let file_b = tmp.path().join("b.txt");
        fs::write(&file_a, "A1\nB1\n").unwrap();
        fs::hard_link(&file_a, &file_b).unwrap();
        assert!(
            same_file_identity(
                &fs::metadata(&file_a).unwrap(),
                &fs::metadata(&file_b).unwrap()
            ),
            "test precondition: a.txt and b.txt must share an inode"
        );

        let edits = [
            simple_edit(file_a.clone(), "A1", "a1"),
            simple_edit(file_b.clone(), "B1", "b1"),
        ];

        // Dry-run (shared locks) must also succeed without modifying either path.
        let dry_reports = apply_edits_with_options(
            &edits,
            PatchOptions {
                strict: false,
                dry_run: true,
            },
        )
        .expect("dry-run batch over hardlinked paths must succeed");
        assert_eq!(dry_reports.len(), 2);
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "A1\nB1\n");
        assert_eq!(fs::read_to_string(&file_b).unwrap(), "A1\nB1\n");

        // Exclusive batch edit must skip re-locking the already-held inode rather than
        // self-deadlocking on a second open file description for the same `(dev, ino)`.
        let reports =
            apply_edits(&edits).expect("multi-file batch over hardlinked paths must not deadlock");
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|r| r.replacements == 1));
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "a1\nB1\n");
        assert_eq!(fs::read_to_string(&file_b).unwrap(), "A1\nb1\n");
    }

    #[cfg(unix)]
    #[test]
    fn edit02_batch_write_failure_in_readonly_dir_leaves_earlier_files_untouched() {
        use std::os::unix::fs::PermissionsExt;

        // Root ignores POSIX 0555 directory permissions; still test Phase 2b rollback below.
        // SAFETY: `libc::geteuid` is thread-safe with no preconditions.
        let is_root = unsafe { libc::geteuid() == 0 };

        let tmp = tempfile::tempdir().unwrap();
        let file_a = tmp.path().join("a.txt");
        let dir_z = tmp.path().join("z");
        fs::create_dir_all(&dir_z).unwrap();
        let file_b = dir_z.join("b.txt");
        fs::write(&file_a, "old\n").unwrap();
        fs::write(&file_b, "old\n").unwrap();

        if !is_root {
            struct RestoreDirMode(PathBuf);
            impl Drop for RestoreDirMode {
                fn drop(&mut self) {
                    let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
                }
            }
            fs::set_permissions(&dir_z, fs::Permissions::from_mode(0o555)).unwrap();
            let _guard = RestoreDirMode(dir_z.clone());

            let err = apply_edits(&[
                simple_edit(file_a.clone(), "old", "new"),
                simple_edit(file_b.clone(), "old", "new"),
            ])
            .expect_err("batch targeting non-writable directory must fail");
            assert!(
                matches!(err, PatchError::Io { .. }),
                "expected Io error, got {err:?}"
            );

            // Earlier file `a.txt` MUST remain completely untouched, and zero stray temp files.
            assert_eq!(fs::read_to_string(&file_a).unwrap(), "old\n");
            assert_eq!(fs::read_to_string(&file_b).unwrap(), "old\n");
            let root_entries: Vec<String> = fs::read_dir(tmp.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(
                root_entries.len(),
                2,
                "no stray temp files: {root_entries:?}"
            );
        }

        // Also directly verify Phase 2b rollback when a later `persist` fails after an earlier
        // file has already been persisted (e.g., second target path is a directory -> EISDIR).
        let perms = fs::metadata(&file_a).unwrap().permissions();
        let tmp1 = prepare_atomic_write(&file_a, b"new\n", perms.clone()).unwrap();
        let tmp2 = prepare_atomic_write(&file_a, b"bad\n", perms.clone()).unwrap();
        let bad_target = tmp.path().join("target_is_dir");
        fs::create_dir_all(&bad_target).unwrap();

        let err = commit_prepared_writes(vec![
            PreparedWrite {
                path: file_a.clone(),
                tmp: tmp1,
                bytes_written: 4,
                original_bytes: Some(b"old\n".to_vec()),
                permissions: perms.clone(),
                replacements: 1,
                match_tiers: vec![MatchTier::Exact],
            },
            PreparedWrite {
                path: bad_target,
                tmp: tmp2,
                bytes_written: 4,
                original_bytes: None,
                permissions: perms,
                replacements: 1,
                match_tiers: vec![MatchTier::Exact],
            },
        ])
        .expect_err("persisting over a directory must fail");
        assert!(matches!(err, PatchError::Io { .. }));
        assert_eq!(
            fs::read_to_string(&file_a).unwrap(),
            "old\n",
            "Phase 2b rollback must restore earlier committed file to original bytes"
        );
    }

    #[test]
    fn edit03_overlapping_matches_fail_closed_as_ambiguous_unless_replace_all() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("overlap.txt");
        fs::write(&file, "a\na\na\n").unwrap();

        // 1. `--strict` without `--replace-all` MUST detect both overlapping matches (lines 1-2 & 2-3).
        let strict_err = apply_single_edit_with_options(
            &simple_edit(file.clone(), "a\na", "z"),
            PatchOptions {
                strict: true,
                dry_run: false,
            },
        )
        .expect_err("strict overlapping search without replace_all must be ambiguous");
        match strict_err {
            PatchError::Ambiguous {
                count,
                tier,
                locations,
                ..
            } => {
                assert_eq!(count, 2);
                assert_eq!(tier, MatchTier::Exact);
                assert_eq!(locations.len(), 2);
                assert_eq!((locations[0].start_line, locations[0].end_line), (1, 2));
                assert_eq!((locations[1].start_line, locations[1].end_line), (2, 3));
            }
            other => panic!("expected Ambiguous {{ count: 2 }}, got {other:?}"),
        }
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "a\na\na\n",
            "ambiguous strict edit must not write to disk"
        );

        // 2. Default (non-strict) without `--replace-all` MUST also detect the overlap.
        let default_err = apply_single_edit(&simple_edit(file.clone(), "a\na", "z"))
            .expect_err("non-strict overlapping search without replace_all must be ambiguous");
        assert!(matches!(
            default_err,
            PatchError::Ambiguous {
                count: 2,
                tier: MatchTier::Exact,
                ..
            }
        ));
        assert_eq!(fs::read_to_string(&file).unwrap(), "a\na\na\n");

        // 3. With `replace_all: true`, disjoint left-to-right replacement still succeeds cleanly.
        let mut replace_all_edit = simple_edit(file.clone(), "a\na", "z");
        replace_all_edit.replace_all = true;
        let rep = apply_single_edit_with_options(
            &replace_all_edit,
            PatchOptions {
                strict: true,
                dry_run: false,
            },
        )
        .expect("replace_all disjoint match must succeed");
        assert_eq!(rep.replacements, 1);
        assert_eq!(fs::read_to_string(&file).unwrap(), "z\na\n");

        // 4. Tier 2 (CRLF normalization) overlapping match without replace_all MUST be ambiguous.
        let crlf_file = tmp.path().join("overlap_crlf.txt");
        fs::write(&crlf_file, "a\r\na\r\na\r\n").unwrap();
        let crlf_err = apply_single_edit(&simple_edit(crlf_file.clone(), "a\na", "z"))
            .expect_err("CRLF overlapping search without replace_all must be ambiguous");
        assert!(matches!(
            crlf_err,
            PatchError::Ambiguous {
                count: 2,
                tier: MatchTier::LineEndingNormalized,
                ..
            }
        ));
        assert_eq!(fs::read_to_string(&crlf_file).unwrap(), "a\r\na\r\na\r\n");

        // 5. Multi-byte UTF-8 overlapping match advances cleanly on UTF-8 char boundaries.
        let utf8_file = tmp.path().join("overlap_utf8.txt");
        fs::write(&utf8_file, "ééé\n").unwrap();
        let utf8_err = apply_single_edit_with_options(
            &simple_edit(utf8_file.clone(), "éé", "x"),
            PatchOptions {
                strict: true,
                dry_run: false,
            },
        )
        .expect_err("UTF-8 overlapping match must be ambiguous");
        assert!(matches!(
            utf8_err,
            PatchError::Ambiguous {
                count: 2,
                tier: MatchTier::Exact,
                ..
            }
        ));

        // 6. Tier 4 (Unicode punctuation normalization) overlapping match without replace_all.
        let punct_file = tmp.path().join("overlap_punct.txt");
        fs::write(&punct_file, "\u{2018}\n\u{2018}\n\u{2018}\n").unwrap();
        let punct_err = apply_single_edit(&simple_edit(punct_file.clone(), "'\n'", "x"))
            .expect_err("Tier 4 overlapping match must be ambiguous");
        assert!(matches!(
            punct_err,
            PatchError::Ambiguous {
                count: 2,
                tier: MatchTier::UnicodePunctuationNormalized,
                ..
            }
        ));
        assert_eq!(
            fs::read_to_string(&punct_file).unwrap(),
            "\u{2018}\n\u{2018}\n\u{2018}\n"
        );
    }
}
