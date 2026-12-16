//! Deterministic atomic CLI edit helper (`epsilon patch`, ADR 0003 `[D17]`, PR-03, PR-08).
//!
//! Applies exact search/replace edits from CLI flags, auto-detected raw multiline SEARCH/REPLACE
//! blocks on stdin (`FILE: <path>` + `<<<<<<< SEARCH` / `=======` / `>>>>>>> REPLACE`), or JSON on
//! stdin, failing closed on missing or ambiguous matches and writing atomically via a
//! same-directory temp file + rename so partial writes can never corrupt target files.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;

/// Errors returned by [`apply_patch_spec`] and [`apply_single_edit`].
#[derive(Debug, Error)]
pub enum PatchError {
    #[error("invalid patch specification: {0}")]
    InvalidSpec(String),

    #[error("target text not found in '{path}'")]
    NotFound { path: PathBuf },

    #[error(
        "target text matched {count} times in '{path}' (ambiguous; pass --replace-all or provide more surrounding context)"
    )]
    Ambiguous { path: PathBuf, count: usize },

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Convenience result alias for patch operations.
pub type PatchResult<T> = Result<T, PatchError>;

/// Single exact search/replace edit against one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEdit {
    pub file: PathBuf,
    pub old: String,
    pub new: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// One search/replace step inside a [`FilePatchBatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditStep {
    pub old: String,
    pub new: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// Multiple sequential exact edits targeting a single file.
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

impl JsonPatchSpec {
    /// Parse a stdin patch specification fail-closed, auto-detecting JSON (when trimmed input
    /// starts with `{` or `[`) vs raw multiline `FILE:` / `<<<<<<< SEARCH` / `=======` /
    /// `>>>>>>> REPLACE` blocks (`PR-08`).
    pub fn parse_json(raw: &str) -> PatchResult<Vec<FileEdit>> {
        parse_stdin_spec(raw)
    }

    fn parse_strict_json(trimmed: &str) -> PatchResult<Vec<FileEdit>> {
        let parsed: Self = serde_json::from_str(trimmed).map_err(|err| {
            PatchError::InvalidSpec(format!(
                "malformed patch JSON: {err} (hint: for multi-line edits without JSON escaping, use raw FILE:/<<<<<<< SEARCH/=======/>>>>>>> REPLACE blocks)"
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
/// `[`, otherwise raw multiline delimited SEARCH/REPLACE blocks (`PR-08`).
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

/// Parse one or more raw multiline delimited SEARCH/REPLACE blocks fail-closed (`PR-08`).
///
/// Format:
/// ```text
/// FILE: path/to/file.rs
/// replace_all: true
/// <<<<<<< SEARCH
/// exact old lines
/// =======
/// exact new lines
/// >>>>>>> REPLACE
/// ```
///
/// Multiple blocks may either repeat `FILE: <path>` or omit `FILE:` to reuse the previous
/// file header. `replace_all: true|false` applies only to the immediately following block
/// (default `false`).
pub fn parse_raw_block_spec(raw: &str) -> PatchResult<Vec<FileEdit>> {
    enum State<'a> {
        Header,
        Search {
            file: PathBuf,
            replace_all: bool,
            start_line: usize,
            search_lines: Vec<(&'a str, &'a str)>,
        },
        Replace {
            file: PathBuf,
            replace_all: bool,
            start_line: usize,
            old: String,
            replace_lines: Vec<(&'a str, &'a str)>,
        },
    }

    let mut state = State::Header;
    let mut current_file: Option<PathBuf> = None;
    let mut pending_replace_all: Option<bool> = None;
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

        state = match state {
            State::Header => {
                if body.trim().is_empty() {
                    State::Header
                } else if body == RAW_SEARCH_MARKER {
                    let Some(file) = current_file.clone() else {
                        return Err(PatchError::InvalidSpec(format!(
                            "line {line_no}: missing 'FILE: <path>' header before '{RAW_SEARCH_MARKER}'"
                        )));
                    };
                    let replace_all = pending_replace_all.take().unwrap_or(false);
                    has_unconsumed_header = false;
                    State::Search {
                        file,
                        replace_all,
                        start_line: line_no,
                        search_lines: Vec::new(),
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
                            let parsed_bool = match val.trim().to_ascii_lowercase().as_str() {
                                "true" => true,
                                "false" => false,
                                other => {
                                    return Err(PatchError::InvalidSpec(format!(
                                        "line {line_no}: invalid 'replace_all' value '{other}' (expected 'true' or 'false')"
                                    )));
                                }
                            };
                            pending_replace_all = Some(parsed_bool);
                            has_unconsumed_header = true;
                            State::Header
                        }
                        _ => {
                            return Err(PatchError::InvalidSpec(format!(
                                "line {line_no}: unexpected header '{body}' (expected 'FILE: <path>', 'replace_all: true|false', or '{RAW_SEARCH_MARKER}')"
                            )));
                        }
                    }
                } else {
                    return Err(PatchError::InvalidSpec(format!(
                        "line {line_no}: unexpected line '{body}' outside SEARCH/REPLACE block (expected 'FILE: <path>', 'replace_all: true|false', or '{RAW_SEARCH_MARKER}')"
                    )));
                }
            }
            State::Search {
                file,
                replace_all,
                start_line,
                mut search_lines,
            } => {
                if body == RAW_DIVIDER_MARKER {
                    let old = join_block_lines(&search_lines);
                    if old.is_empty() {
                        return Err(PatchError::InvalidSpec(format!(
                            "line {start_line}: empty SEARCH block for '{}'",
                            file.display()
                        )));
                    }
                    State::Replace {
                        file,
                        replace_all,
                        start_line,
                        old,
                        replace_lines: Vec::new(),
                    }
                } else {
                    search_lines.push((body, ending));
                    State::Search {
                        file,
                        replace_all,
                        start_line,
                        search_lines,
                    }
                }
            }
            State::Replace {
                file,
                replace_all,
                start_line,
                old,
                mut replace_lines,
            } => {
                if body == RAW_REPLACE_MARKER {
                    let new = join_block_lines(&replace_lines);
                    edits.push(FileEdit {
                        file,
                        old,
                        new,
                        replace_all,
                    });
                    State::Header
                } else {
                    replace_lines.push((body, ending));
                    State::Replace {
                        file,
                        replace_all,
                        start_line,
                        old,
                        replace_lines,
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
    }

    if has_unconsumed_header {
        return Err(PatchError::InvalidSpec(format!(
            "dangling header at end of patch input with no following '{RAW_SEARCH_MARKER}' block"
        )));
    }
    if edits.is_empty() {
        return Err(PatchError::InvalidSpec(
            "patch specification contains zero edits".to_owned(),
        ));
    }

    Ok(edits)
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

/// Per-file summary emitted after atomic persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchedFileReport {
    pub file: PathBuf,
    pub replacements: usize,
    pub bytes_written: usize,
}

/// Apply one exact search/replace edit atomically (`PR-08`).
pub fn apply_single_edit(edit: &FileEdit) -> PatchResult<PatchedFileReport> {
    let mut reports = apply_edits(std::slice::from_ref(edit))?;
    Ok(reports.remove(0))
}

/// Validate and apply one or more exact edits across one or more files.
///
/// All files are read, validated, and transformed in memory BEFORE any file is atomically persisted
/// via temp-file + rename in the target file's directory (`PR-08`).
pub fn apply_edits(edits: &[FileEdit]) -> PatchResult<Vec<PatchedFileReport>> {
    if edits.is_empty() {
        return Err(PatchError::InvalidSpec(
            "patch requires at least one edit".to_owned(),
        ));
    }

    // Resolve every target path via `fs::canonicalize` fail-closed before grouping so symlinks
    // are preserved (writes hit the canonical target in its own parent directory) and aliased
    // paths (e.g. `a.txt` + `./a.txt` or symlink + target) coalesce sequentially onto one buffer.
    let mut per_file: BTreeMap<PathBuf, Vec<&FileEdit>> = BTreeMap::new();
    for edit in edits {
        if edit.file.as_os_str().is_empty() {
            return Err(PatchError::InvalidSpec(
                "edit target 'file' path must not be empty".to_owned(),
            ));
        }
        if edit.old.is_empty() {
            return Err(PatchError::InvalidSpec(format!(
                "edit 'old' text for '{}' must not be empty",
                edit.file.display()
            )));
        }
        let canonical = fs::canonicalize(&edit.file).map_err(|source| PatchError::Io {
            path: edit.file.clone(),
            source,
        })?;
        per_file.entry(canonical).or_default().push(edit);
    }

    // Phase 1: load and apply every edit in memory (fail closed before touching disk).
    let mut staged: Vec<(PathBuf, String, fs::Permissions, usize)> =
        Vec::with_capacity(per_file.len());
    for (path, file_edits) in per_file {
        let metadata = fs::metadata(&path).map_err(|source| PatchError::Io {
            path: path.clone(),
            source,
        })?;
        let permissions = metadata.permissions();
        let mut content = fs::read_to_string(&path).map_err(|source| PatchError::Io {
            path: path.clone(),
            source,
        })?;

        let mut total_replacements = 0usize;
        for edit in file_edits {
            let (updated, count) =
                replace_exact(&path, &content, &edit.old, &edit.new, edit.replace_all)?;
            content = updated;
            total_replacements += count;
        }
        staged.push((path, content, permissions, total_replacements));
    }

    // Phase 2: persist every modified file atomically via same-directory temp file + rename.
    let mut reports = Vec::with_capacity(staged.len());
    for (path, content, permissions, replacements) in staged {
        let bytes_written = content.len();
        write_atomic(&path, content.as_bytes(), permissions)?;
        reports.push(PatchedFileReport {
            file: path,
            replacements,
            bytes_written,
        });
    }

    Ok(reports)
}

fn replace_exact(
    path: &Path,
    content: &str,
    old: &str,
    new: &str,
    replace_all: bool,
) -> PatchResult<(String, usize)> {
    let matches: Vec<(usize, &str)> = content.match_indices(old).collect();
    let count = matches.len();
    if count == 0 {
        return Err(PatchError::NotFound {
            path: path.to_path_buf(),
        });
    }
    if count > 1 && !replace_all {
        return Err(PatchError::Ambiguous {
            path: path.to_path_buf(),
            count,
        });
    }

    let updated = if replace_all {
        content.replace(old, new)
    } else {
        let (start, _) = matches[0];
        let mut out = String::with_capacity(content.len() - old.len() + new.len());
        out.push_str(&content[..start]);
        out.push_str(new);
        out.push_str(&content[start + old.len()..]);
        out
    };
    Ok((updated, count))
}

fn write_atomic(path: &Path, bytes: &[u8], permissions: fs::Permissions) -> PatchResult<()> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut tmp = NamedTempFile::new_in(parent).map_err(|source| PatchError::Io {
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
    tmp.persist(path).map_err(|err| PatchError::Io {
        path: path.to_path_buf(),
        source: err.error,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_replace_and_fail_closed_validation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.txt");
        fs::write(&file, "alpha\nbeta\nalpha\n").expect("write");

        // Ambiguous without replace_all -> fail closed, file untouched.
        let amb = apply_single_edit(&FileEdit {
            file: file.clone(),
            old: "alpha".to_owned(),
            new: "ALPHA".to_owned(),
            replace_all: false,
        });
        assert!(matches!(amb, Err(PatchError::Ambiguous { count: 2, .. })));
        assert_eq!(fs::read_to_string(&file).unwrap(), "alpha\nbeta\nalpha\n");

        // Missing -> fail closed, file untouched.
        let missing = apply_single_edit(&FileEdit {
            file: file.clone(),
            old: "gamma".to_owned(),
            new: "GAMMA".to_owned(),
            replace_all: false,
        });
        assert!(matches!(missing, Err(PatchError::NotFound { .. })));
        assert_eq!(fs::read_to_string(&file).unwrap(), "alpha\nbeta\nalpha\n");

        // Exact single match -> succeeds atomically.
        let report = apply_single_edit(&FileEdit {
            file: file.clone(),
            old: "alpha\nbeta".to_owned(),
            new: "alpha\nBETA".to_owned(),
            replace_all: false,
        })
        .expect("single edit");
        assert_eq!(report.replacements, 1);
        assert_eq!(fs::read_to_string(&file).unwrap(), "alpha\nBETA\nalpha\n");

        // Explicit replace_all -> replaces both occurrences.
        let all_report = apply_single_edit(&FileEdit {
            file: file.clone(),
            old: "alpha".to_owned(),
            new: "OMEGA".to_owned(),
            replace_all: true,
        })
        .expect("replace all");
        assert_eq!(all_report.replacements, 2);
        assert_eq!(fs::read_to_string(&file).unwrap(), "OMEGA\nBETA\nOMEGA\n");
    }

    #[test]
    fn json_patch_spec_parses_single_batch_and_rejects_unknown_fields() {
        let single = JsonPatchSpec::parse_json(r#"{"file":"a.rs","old":"foo","new":"bar"}"#)
            .expect("single");
        assert_eq!(single.len(), 1);
        assert!(!single[0].replace_all);

        let batch = JsonPatchSpec::parse_json(
            r#"{"file":"a.rs","edits":[{"old":"a","new":"b"},{"old":"c","new":"d","replace_all":true}]}"#,
        )
        .expect("batch");
        assert_eq!(batch.len(), 2);
        assert!(batch[1].replace_all);

        let bad = JsonPatchSpec::parse_json(r#"{"file":"a.rs","old":"a","new":"b","extra":1}"#);
        assert!(bad.is_err());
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

        let report = apply_single_edit(&FileEdit {
            file: link_file.clone(),
            old: "world".to_owned(),
            new: "epsilon".to_owned(),
            replace_all: false,
        })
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
        let broken_res = apply_single_edit(&FileEdit {
            file: broken_link,
            old: "a".to_owned(),
            new: "b".to_owned(),
            replace_all: false,
        });
        assert!(matches!(broken_res, Err(PatchError::Io { .. })));
    }

    #[test]
    fn apply_edits_coalesces_aliased_paths_sequentially() {
        let dir = tempfile::tempdir().expect("tempdir");
        let direct = dir.path().join("a.txt");
        let aliased = dir.path().join(".").join("a.txt");
        fs::write(&direct, "first\nsecond\n").expect("write a.txt");

        let reports = apply_edits(&[
            FileEdit {
                file: direct.clone(),
                old: "first".to_owned(),
                new: "FIRST".to_owned(),
                replace_all: false,
            },
            FileEdit {
                file: aliased,
                old: "second".to_owned(),
                new: "SECOND".to_owned(),
                replace_all: false,
            },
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

        // Multi-block raw patch: two blocks under one FILE: header + a second FILE: with replace_all: true.
        let raw_spec = format!(
            concat!(
                "FILE: {}\n",
                "<<<<<<< SEARCH\n",
                "pub fn greet<'a>(name: &'a str) -> &'a str {{\n",
                "\tlet raw = r#\"hello \"world\" 'x'\"#;\n",
                "\tlet _ = raw;\n",
                "\tname\n",
                "}}\n",
                "=======\n",
                "pub fn greet<'a>(name: &'a str) -> &'a str {{\n",
                "\tlet raw = r#\"hi \"epsilon\" 'y'\"#;\n",
                "\tlet _ = raw;\n",
                "\tname.trim()\n",
                "}}\n",
                ">>>>>>> REPLACE\n",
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
    fn raw_stdin_empty_replace_deletes_exact_text_and_replace_all_does_not_leak() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.rs");
        fs::write(&file, "dup\ndup\nkeep\nremove_me\n").expect("write");

        // Block 1 deletes `remove_me` + trailing newline (empty replace), Block 2 uses replace_all: true on `dup`.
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

        // Verify `replace_all: true` on block 1 does NOT leak to block 2 (block 2 fails closed on ambiguity).
        let spec_no_leak = format!(
            concat!(
                "FILE: {}\n",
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
        assert!(!edits_no_leak[1].replace_all);
        let err = apply_edits(&edits_no_leak).unwrap_err();
        assert!(matches!(err, PatchError::Ambiguous { count: 2, .. }));
        // Atomic phase-1 validation leaves file completely untouched on failure!
        assert_eq!(fs::read_to_string(&file).unwrap(), "DUP\nDUP\nkeep\n");
    }

    #[test]
    fn raw_stdin_fail_closed_on_malformed_blocks_and_preserves_json_compat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("target.rs");
        fs::write(&file, "hello world\n").expect("write");

        // Missing SEARCH match fails closed without touching file.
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

        // Malformed raw specs fail closed.
        for bad in [
            "",
            "   \n\t\n",
            "<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE:\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\n<<<<<<< SEARCH\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\n<<<<<<< SEARCH\na\n",
            "FILE: a.rs\n<<<<<<< SEARCH\na\n=======\nb\n",
            "FILE: a.rs\nreplace_all: maybe\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\nunknown_header: 1\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "FILE: a.rs\n",
            "FILE: a.rs\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\nFILE: b.rs\n",
        ] {
            assert!(
                matches!(parse_stdin_spec(bad), Err(PatchError::InvalidSpec(_))),
                "expected InvalidSpec for malformed raw input: {bad:?}"
            );
        }

        // JSON auto-detection compatibility: object, batch, array, leading whitespace, and control-char error hint.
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
}
