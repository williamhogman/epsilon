//! End-to-end CLI regression tests for `epsilon patch` handling of git merge-conflict markers
//! and ambiguous/nested raw `SEARCH/REPLACE` delimiters (`self-host #336`, `PR-08`).

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::json;

fn epsilon_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_epsilon"));
    for (key, _) in std::env::vars() {
        if key.starts_with("EPSILON_") {
            cmd.env_remove(&key);
        }
    }
    cmd
}

fn run_patch_stdin(input: &str) -> Output {
    let mut child = epsilon_cmd()
        .args(["patch", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn epsilon patch --stdin");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(input.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait epsilon patch")
}

#[test]
fn patch_raw_stdin_git_conflict_in_search_fails_closed_without_modifying_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("conflict.txt");
    let original = concat!(
        "before\n",
        "<<<<<<< HEAD\n",
        "ours\n",
        "=======\n",
        "theirs\n",
        ">>>>>>> main\n",
        "after\n",
    );
    fs::write(&file, original).expect("write conflict file");

    let raw_patch = format!(
        concat!(
            "FILE: {}\n",
            "<<<<<<< SEARCH\n",
            "<<<<<<< HEAD\n",
            "ours\n",
            "=======\n",
            "theirs\n",
            ">>>>>>> main\n",
            "=======\n",
            "resolved\n",
            ">>>>>>> REPLACE\n",
        ),
        file.display()
    );

    let out = run_patch_stdin(&raw_patch);
    assert!(
        !out.status.success(),
        "raw patch with git merge conflict markers must exit non-zero, stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("JSON stdin") && stderr.contains("--old"),
        "stderr must instruct caller to use JSON stdin or --old/--new, got: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        original,
        "target file must remain byte-for-byte untouched on fail-closed rejection"
    );
}

#[test]
fn patch_raw_stdin_extra_divider_in_replace_and_nested_markers_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("doc.md");
    let original = "hello\nworld\n";
    fs::write(&file, original).expect("write doc");

    let cases = [
        (
            "extra ======= in REPLACE",
            format!(
                concat!(
                    "FILE: {}\n",
                    "<<<<<<< SEARCH\n",
                    "hello\n",
                    "=======\n",
                    "Title\n",
                    "=======\n",
                    "hello\n",
                    ">>>>>>> REPLACE\n",
                ),
                file.display()
            ),
        ),
        (
            "nested <<<<<<< SEARCH",
            format!(
                concat!(
                    "FILE: {}\n",
                    "<<<<<<< SEARCH\n",
                    "hello\n",
                    "=======\n",
                    "<<<<<<< SEARCH\n",
                    "hello\n",
                    ">>>>>>> REPLACE\n",
                ),
                file.display()
            ),
        ),
        (
            "nested >>>>>>> REPLACE",
            format!(
                concat!(
                    "FILE: {}\n",
                    "<<<<<<< SEARCH\n",
                    "hello\n",
                    "=======\n",
                    "hello\n",
                    ">>>>>>> REPLACE\n",
                    ">>>>>>> REPLACE\n",
                ),
                file.display()
            ),
        ),
    ];

    for (label, raw_patch) in cases {
        let out = run_patch_stdin(&raw_patch);
        assert!(
            !out.status.success(),
            "case '{label}' must exit non-zero, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("JSON stdin") && stderr.contains("--old"),
            "case '{label}' stderr must mention JSON stdin and --old, got: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            original,
            "case '{label}' must leave file untouched"
        );
    }
}

#[test]
fn patch_raw_stdin_multi_file_is_atomic_when_later_block_has_ambiguous_divider() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file_a = dir.path().join("a.txt");
    let file_b = dir.path().join("b.txt");
    fs::write(&file_a, "first_original\n").expect("write a");
    fs::write(&file_b, "second\n=======\nthird\n").expect("write b");

    let raw_patch = format!(
        concat!(
            "FILE: {}\n",
            "<<<<<<< SEARCH\n",
            "first_original\n",
            "=======\n",
            "first_patched\n",
            ">>>>>>> REPLACE\n",
            "\n",
            "FILE: {}\n",
            "<<<<<<< SEARCH\n",
            "second\n",
            "=======\n",
            "third\n",
            "=======\n",
            "second_and_third\n",
            ">>>>>>> REPLACE\n",
        ),
        file_a.display(),
        file_b.display()
    );

    let out = run_patch_stdin(&raw_patch);
    assert!(
        !out.status.success(),
        "multi-file patch with ambiguous second block must fail closed"
    );
    assert_eq!(
        fs::read_to_string(&file_a).unwrap(),
        "first_original\n",
        "block 1 file must not be modified when block 2 fails validation"
    );
    assert_eq!(
        fs::read_to_string(&file_b).unwrap(),
        "second\n=======\nthird\n",
        "block 2 file must remain untouched"
    );

    // Ensure no stray temp files were created.
    let mut entries: Vec<PathBuf> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    let mut expected = vec![file_a, file_b];
    expected.sort();
    assert_eq!(entries, expected);
}

#[test]
fn patch_json_stdin_and_old_new_flags_cleanly_resolve_git_conflict_markers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file_json = dir.path().join("via_json.txt");
    let file_flags = dir.path().join("via_flags.txt");
    let conflict = concat!(
        "before\n",
        "<<<<<<< HEAD\n",
        "ours\n",
        "=======\n",
        "theirs\n",
        ">>>>>>> main\n",
        "after\n",
    );
    let expected = "before\nresolved\nafter\n";
    fs::write(&file_json, conflict).expect("write via_json");
    fs::write(&file_flags, conflict).expect("write via_flags");

    // 1. JSON stdin (`{"file":...,"edits":[...]}`) succeeds cleanly.
    let json_payload = json!({
        "file": file_json,
        "edits": [{
            "old": "<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> main",
            "new": "resolved"
        }]
    })
    .to_string();
    let json_out = run_patch_stdin(&json_payload);
    assert!(
        json_out.status.success(),
        "JSON stdin conflict patch must succeed, stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    assert_eq!(fs::read_to_string(&file_json).unwrap(), expected);

    // 2. CLI `--file` + `--old` + `--new` succeeds cleanly.
    let flag_out = epsilon_cmd()
        .args([
            "patch",
            "--file",
            file_flags.to_str().unwrap(),
            "--old",
            "<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> main",
            "--new",
            "resolved",
        ])
        .output()
        .expect("run patch --file --old --new");
    assert!(
        flag_out.status.success(),
        "--old/--new conflict patch must succeed, stderr={}",
        String::from_utf8_lossy(&flag_out.stderr)
    );
    assert_eq!(fs::read_to_string(&file_flags).unwrap(), expected);
}
