//! Deterministic atomic CLI edit helper (`epsilon patch`, ADR 0003 `[D17]`, PR-03, PR-08).
//!
//! Applies exact search/replace edits from CLI flags or JSON on stdin, failing closed on missing
//! or ambiguous matches and writing atomically via a same-directory temp file + rename so partial
//! writes can never corrupt target files.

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

impl JsonPatchSpec {
    /// Parse a strict JSON patch specification string fail-closed.
    pub fn parse_json(raw: &str) -> PatchResult<Vec<FileEdit>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PatchError::InvalidSpec(
                "patch JSON input on stdin is empty".to_owned(),
            ));
        }
        let parsed: Self = serde_json::from_str(trimmed)
            .map_err(|err| PatchError::InvalidSpec(format!("malformed patch JSON: {err}")))?;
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
}
