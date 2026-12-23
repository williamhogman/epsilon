//! End-to-end CLI integration tests for `epsilon patch` 5-tier matching, `LINES:` scoping,
//! hashline anchors, `--strict`, `--dry-run`, match-tier JSON observability, and near-miss
//! diagnostics (Slice 3).

use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

use epsilon_cli::patch::compute_hashline_tag;
use serde_json::{Value, json};

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

fn run_patch_stdin(args: &[&str], stdin_data: &str) -> Output {
    let mut cmd = Command::new(epsilon_bin());
    cmd.arg("patch");
    cmd.args(args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn epsilon patch");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(stdin_data.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait epsilon patch")
}

#[test]
fn cli_five_tier_matching_reports_exact_match_tiers_in_json() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Tier 1: Exact
    let f1 = dir.path().join("t1.rs");
    fs::write(&f1, "fn alpha() {\n    let x = 1;\n}\n").expect("write t1");
    let out1 = run_patch_stdin(
        &["--stdin", "--json"],
        &format!(
            "FILE: {}\n<<<<<<< SEARCH\nlet x = 1;\n=======\nlet x = 2;\n>>>>>>> REPLACE\n",
            f1.display()
        ),
    );
    assert!(
        out1.status.success(),
        "tier 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1: Value = serde_json::from_slice(&out1.stdout).expect("json 1");
    assert_eq!(j1["patched"][0]["match_tiers"], json!(["exact"]));

    // Tier 2: LineEndingNormalized (CRLF file patched with LF heredoc preserves CRLF)
    let f2 = dir.path().join("t2.rs");
    fs::write(&f2, "fn crlf() {\r\n    let a = 1;\r\n}\r\n").expect("write t2");
    let out2 = run_patch_stdin(
        &["--stdin", "--json"],
        &format!(
            "FILE: {}\n<<<<<<< SEARCH\nfn crlf() {{\n    let a = 1;\n}}\n=======\nfn crlf() {{\n    let a = 9;\n}}\n>>>>>>> REPLACE\n",
            f2.display()
        ),
    );
    assert!(out2.status.success());
    let j2: Value = serde_json::from_slice(&out2.stdout).expect("json 2");
    assert_eq!(
        j2["patched"][0]["match_tiers"],
        json!(["line_ending_normalized"])
    );
    assert_eq!(
        fs::read_to_string(&f2).unwrap(),
        "fn crlf() {\r\n    let a = 9;\r\n}\r\n"
    );

    // Tier 3: TrailingWhitespaceNormalized
    let f3 = dir.path().join("t3.rs");
    fs::write(&f3, "fn ws() {   \n    step();\t\n}\n").expect("write t3");
    let out3 = run_patch_stdin(
        &["--stdin", "--json"],
        &format!(
            "FILE: {}\n<<<<<<< SEARCH\nfn ws() {{\n    step();\n}}\n=======\nfn ws() {{\n    next_step();\n}}\n>>>>>>> REPLACE\n",
            f3.display()
        ),
    );
    assert!(out3.status.success());
    let j3: Value = serde_json::from_slice(&out3.stdout).expect("json 3");
    assert_eq!(
        j3["patched"][0]["match_tiers"],
        json!(["trailing_whitespace_normalized"])
    );
    assert_eq!(
        fs::read_to_string(&f3).unwrap(),
        "fn ws() {\n    next_step();\n}\n"
    );

    // Tier 4: UnicodePunctuationNormalized
    let f4 = dir.path().join("t4.rs");
    fs::write(&f4, "let greeting = \"hi - there\";\n").expect("write t4");
    let out4 = run_patch_stdin(
        &["--stdin", "--json"],
        &format!(
            "FILE: {}\n<<<<<<< SEARCH\nlet greeting = \u{201C}hi \u{2014} there\u{201D};\n=======\nlet greeting = \u{201C}hello \u{2013} epsilon\u{201D};\n>>>>>>> REPLACE\n",
            f4.display()
        ),
    );
    assert!(out4.status.success());
    let j4: Value = serde_json::from_slice(&out4.stdout).expect("json 4");
    assert_eq!(
        j4["patched"][0]["match_tiers"],
        json!(["unicode_punctuation_normalized"])
    );
    assert_eq!(
        fs::read_to_string(&f4).unwrap(),
        "let greeting = \"hello - epsilon\";\n"
    );

    // Tier 5: IndentationFlexibleReindent
    let f5 = dir.path().join("t5.py");
    fs::write(&f5, "def outer():\n    if enabled:\n        run_job()\n").expect("write t5");
    let out5 = run_patch_stdin(
        &["--stdin", "--json"],
        &format!(
            "FILE: {}\n<<<<<<< SEARCH\nif enabled:\n    run_job()\n=======\nif enabled:\n    prepare_job()\n    run_job()\n>>>>>>> REPLACE\n",
            f5.display()
        ),
    );
    assert!(out5.status.success());
    let j5: Value = serde_json::from_slice(&out5.stdout).expect("json 5");
    assert_eq!(
        j5["patched"][0]["match_tiers"],
        json!(["indentation_flexible_reindent"])
    );
    assert_eq!(
        fs::read_to_string(&f5).unwrap(),
        "def outer():\n    if enabled:\n        prepare_job()\n        run_job()\n"
    );
}

#[test]
fn cli_hashline_batch_and_stale_hash_diagnostic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("app.rs");
    let lines = [
        "fn main() {",
        "    let a = 1;",
        "    let b = 2;",
        "    let c = 3;",
        "}",
    ];
    fs::write(&file, format!("{}\n", lines.join("\n"))).expect("write app");

    let h2 = compute_hashline_tag(lines[1]);
    let h3 = compute_hashline_tag(lines[2]);
    let h4 = compute_hashline_tag(lines[3]);

    // Descending-order multi-hunk batch in a single stdin call.
    let spec = format!(
        "FILE: {}\nREPLACE 2:{h2}\n    let a = 100;\nEND\nINSERT_AFTER 3:{h3}\n    let mid = 250;\nEND\nDELETE 4:{h4}\n",
        file.display()
    );
    let out = run_patch_stdin(&["--stdin", "--json"], &spec);
    assert!(
        out.status.success(),
        "hashline batch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(parsed["patched"][0]["replacements"], json!(3));
    assert_eq!(
        parsed["patched"][0]["match_tiers"],
        json!(["hashline_anchor", "hashline_anchor", "hashline_anchor"])
    );
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "fn main() {\n    let a = 100;\n    let b = 2;\n    let mid = 250;\n}\n"
    );

    // Stale hash fails closed with exit code != 0 and prints `>>> <line>:<actual_hash>|` context.
    let actual_h2 = compute_hashline_tag("    let a = 100;");
    let stale_spec = format!(
        "FILE: {}\nREPLACE 2:{h2}\n    let a = 999;\nEND\n",
        file.display()
    );
    assert_ne!(h2, actual_h2);
    let stale_out = run_patch_stdin(&["--stdin"], &stale_spec);
    assert!(!stale_out.status.success());
    let stderr = String::from_utf8_lossy(&stale_out.stderr);
    assert!(
        stderr.contains(&format!(">>> 2:{actual_h2}|    let a = 100;")),
        "expected fresh hashline diagnostic in stderr, got:\n{stderr}"
    );
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "fn main() {\n    let a = 100;\n    let b = 2;\n    let mid = 250;\n}\n"
    );
}

#[test]
fn cli_strict_dry_run_lines_scope_and_near_miss_diagnostics() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("service.rs");
    let original = "fn one() {   \n    do_thing();\n}\nfn two() {\n    do_thing();\n}\n";
    fs::write(&file, original).expect("write");

    // 1. `--strict` rejects trailing whitespace drift and prints diagnostic hint.
    let strict_out = run_patch_stdin(
        &["--stdin", "--strict"],
        &format!(
            "FILE: {}\n<<<<<<< SEARCH\nfn one() {{\n    do_thing();\n}}\n=======\nfn one() {{\n    new_thing();\n}}\n>>>>>>> REPLACE\n",
            file.display()
        ),
    );
    assert!(!strict_out.status.success());
    let strict_err = String::from_utf8_lossy(&strict_out.stderr);
    assert!(strict_err.contains("hunk #1"));
    assert!(strict_err.contains("trailing whitespace"));
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    // 2. `--dry-run` validates and reports match tier without mutating disk!
    let dry_out = run_patch_stdin(
        &["--stdin", "--dry-run", "--json"],
        &format!(
            "FILE: {}\nLINES: 4-6\n<<<<<<< SEARCH\n    do_thing();\n=======\n    updated_two();\n>>>>>>> REPLACE\n",
            file.display()
        ),
    );
    assert!(
        dry_out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).expect("dry json");
    assert_eq!(dry_json["dry_run"], json!(true));
    assert_eq!(dry_json["patched"][0]["bytes_written"], json!(0));
    assert_eq!(dry_json["patched"][0]["match_tiers"], json!(["exact"]));
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        original,
        "dry-run must never mutate disk"
    );

    // 3. Semantic typo fails closed with near-miss diff preview.
    let typo_out = run_patch_stdin(
        &["--stdin"],
        &format!(
            "FILE: {}\n<<<<<<< SEARCH\nfn two() {{\n    do_thang();\n}}\n=======\nfn two() {{\n    done();\n}}\n>>>>>>> REPLACE\n",
            file.display()
        ),
    );
    assert!(!typo_out.status.success());
    let typo_err = String::from_utf8_lossy(&typo_out.stderr);
    assert!(typo_err.contains("nearest match: lines 4..6"), "{typo_err}");
    assert!(typo_err.contains("- search:     do_thang();"), "{typo_err}");
    assert!(typo_err.contains("+ L5:     do_thing();"), "{typo_err}");
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    // 4. Ambiguous match prints ALL line locations + LINES suggestion.
    let amb_out = run_patch_stdin(
        &["--stdin"],
        &format!(
            "FILE: {}\n<<<<<<< SEARCH\n    do_thing();\n=======\n    x();\n>>>>>>> REPLACE\n",
            file.display()
        ),
    );
    assert!(!amb_out.status.success());
    let amb_err = String::from_utf8_lossy(&amb_out.stderr);
    assert!(amb_err.contains("ambiguous"), "{amb_err}");
    assert!(amb_err.contains("line 2"), "{amb_err}");
    assert!(amb_err.contains("line 5"), "{amb_err}");
    assert!(amb_err.contains("LINES: A-B"), "{amb_err}");
    assert_eq!(fs::read_to_string(&file).unwrap(), original);
}

#[test]
fn edit01_cli_concurrent_processes_preserve_both_edits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = dir.path().join("shared");

    let mut initial = String::from("BLUE\nGREEN\n");
    for _ in 0..400_000 {
        initial.push_str("abc def\n");
    }
    fs::write(&shared, &initial).expect("write shared");

    let child1 = Command::new(epsilon_bin())
        .args([
            "patch",
            "--file",
            shared.to_str().unwrap(),
            "--old",
            "BLUE",
            "--new",
            "blue",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child1");

    let child2 = Command::new(epsilon_bin())
        .args([
            "patch",
            "--file",
            shared.to_str().unwrap(),
            "--old",
            "GREEN",
            "--new",
            "green",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child2");

    let out1 = child1.wait_with_output().expect("wait child1");
    let out2 = child2.wait_with_output().expect("wait child2");
    assert!(
        out1.status.success(),
        "child1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        out2.status.success(),
        "child2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let after = fs::read_to_string(&shared).expect("read shared");
    assert!(
        after.starts_with("blue\ngreen\n"),
        "both concurrent CLI process edits must survive, got header: {:?}",
        &after[..after.len().min(32)]
    );
}
