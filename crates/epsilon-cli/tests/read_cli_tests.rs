//! End-to-end binary integration tests for `epsilon read`.
//!
//! Runs the compiled `epsilon` binary hermetically with no daemon running to verify every
//! `epsilon read` mode, range syntax, hashline contract, structural outline, `--around` block
//! extractor, progressive auto-outline default, per-line truncation cap, JSON schema, and
//! fail-closed error behavior.

use std::fs;
use std::process::{Command, Output};

use epsilon_cli::read::{ReadJsonOutput, compute_hashline_tag};
use tempfile::TempDir;

const HERMETIC_STRIP_ENV_VARS: &[&str] = &[
    "EPSILON_SOCK",
    "EPSILON_HOME",
    "EPSILON_SWARM",
    "EPSILON_AGENT",
    "EPSILON_SESSION",
    "EPSILON_MODEL",
    "EPSILON_SSH_BIN",
    "EPSILON_CALLER_TOKEN",
];

fn run_epsilon_read(args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_epsilon"));
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.arg("read")
        .args(args)
        .output()
        .expect("spawn epsilon read")
}

#[test]
fn e2e_read_default_hashline_and_multi_file_headers() {
    let dir = TempDir::new().unwrap();
    let file_a = dir.path().join("a.rs");
    let file_b = dir.path().join("b.rs");
    fs::write(&file_a, "fn alpha() {\n    let x = 1;\n}\n").unwrap();
    fs::write(&file_b, "fn beta() {}\n").unwrap();

    // Default single file: `<line>|<content>`
    let out = run_epsilon_read(&[file_a.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout, "1|fn alpha() {\n2|    let x = 1;\n3|}\n");

    // Hashline mode: `<line>:<2-char-hash>|<content>`
    let out = run_epsilon_read(&["-H", file_a.to_str().unwrap()]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let expected = format!(
        "1:{}|fn alpha() {{\n2:{}|    let x = 1;\n3:{}|}}\n",
        compute_hashline_tag("fn alpha() {"),
        compute_hashline_tag("    let x = 1;"),
        compute_hashline_tag("}"),
    );
    assert_eq!(stdout, expected);

    // Multi-file crisp headers
    let out = run_epsilon_read(&[file_a.to_str().unwrap(), file_b.to_str().unwrap()]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains(&format!("==> {} (3 lines) <==", file_a.display())));
    assert!(stdout.contains(&format!("==> {} (1 lines) <==", file_b.display())));
    assert!(stdout.contains("1|fn beta() {}"));
}

#[test]
fn e2e_read_inline_multi_range_tail_and_byte_cap_continuation() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("lines.txt");
    let content: String = (1..=30)
        .map(|i| format!("line number {i:02} payload_value\n"))
        .collect();
    fs::write(&file, &content).unwrap();

    // Inline multi-range shorthand `path:1-3,28-30`
    let arg = format!("{}:1-3,28-30", file.display());
    let out = run_epsilon_read(&[&arg]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("1|line number 01 payload_value"));
    assert!(stdout.contains("3|line number 03 payload_value"));
    assert!(stdout.contains("..."));
    assert!(stdout.contains("28|line number 28 payload_value"));
    assert!(stdout.contains("30|line number 30 payload_value"));
    assert!(!stdout.contains("15|line number 15"));

    // Tail range `-r -5:`
    let out = run_epsilon_read(&["-r", "-5:", file.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("26|line number 26 payload_value"));
    assert!(stdout.contains("30|line number 30 payload_value"));
    assert!(!stdout.contains("25|line number 25"));

    // Explicit `--lines` hitting `--max-bytes` emits continuation footer
    let out = run_epsilon_read(&[
        "--lines",
        "1:30",
        "--max-bytes",
        "120",
        file.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("[truncated at line "));
    assert!(stdout.contains("continue with: epsilon read "));
    assert!(stdout.contains(":30]"));
}

#[test]
fn e2e_read_smart_progressive_default_and_outline_and_around() {
    let dir = TempDir::new().unwrap();
    let rs = dir.path().join("big.rs");
    let mut src = String::new();
    for i in 1..=65 {
        src.push_str(&format!("pub fn handler_{i}(v: usize) -> usize {{\n"));
        src.push_str("    let a = v + 1;\n");
        src.push_str("    let b = a * 2;\n");
        src.push_str("    b\n");
        src.push_str("}\n");
    }
    fs::write(&rs, &src).unwrap(); // 325 lines (> 250 default)

    // Progressive default: outline + 40-line preview + actionable footer
    let out = run_epsilon_read(&[rs.to_str().unwrap()]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("# Outline"));
    assert!(stdout.contains("pub fn handler_1(v: usize) -> usize [L1-L5]"));
    assert!(stdout.contains("# Preview (first 40 lines)"));
    assert!(stdout.contains("40|}"));
    assert!(!stdout.contains("41|pub fn handler_9"));
    assert!(stdout.contains("325 lines"));
    assert!(stdout.contains("Use: epsilon read"));

    // Explicit `--outline`
    let out = run_epsilon_read(&["--outline", rs.to_str().unwrap()]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("pub fn handler_65(v: usize) -> usize [L321-L325]"));
    assert!(!stdout.contains("1|pub fn"));

    // `--around` extracts exact enclosing function block
    let out = run_epsilon_read(&["--around", "323", "-H", rs.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("321:"));
    assert!(stdout.contains("|pub fn handler_65(v: usize) -> usize {"));
    assert!(stdout.contains("325:"));
    assert!(!stdout.contains("handler_64"));
}

#[test]
fn e2e_read_minified_cap_raw_and_json_roundtrip() {
    let dir = TempDir::new().unwrap();
    let json_file = dir.path().join("minified.json");
    let huge = format!("{{\"k\":\"{}\"}}", "z".repeat(1_800));
    fs::write(&json_file, &huge).unwrap();

    // Non-raw caps line at 1,000 chars
    let out = run_epsilon_read(&["--lines", "1", json_file.to_str().unwrap()]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("chars omitted; use --raw]"));

    // `--raw` outputs exact unmodified content
    let out = run_epsilon_read(&["--raw", json_file.to_str().unwrap()]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout, huge);

    // `--json` outputs valid structured ReadJsonOutput
    let out = run_epsilon_read(&["--lines", "1", "--json", json_file.to_str().unwrap()]);
    assert!(out.status.success());
    let parsed: ReadJsonOutput =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid ReadJsonOutput JSON");
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].total_lines, 1);
    assert_eq!(parsed.files[0].mode, "lines");
    assert_eq!(parsed.files[0].lines[0].line, 1);
    assert_eq!(parsed.files[0].lines[0].hash, compute_hashline_tag(&huge));
    assert!(
        parsed.files[0].lines[0]
            .text
            .contains("chars omitted; use --raw]")
    );
}

#[test]
fn e2e_read_fail_closed_on_images_binaries_dirs_missing_and_bad_ranges() {
    let dir = TempDir::new().unwrap();

    // 1. PNG image -> view_image hint
    let png = dir.path().join("shot.png");
    fs::write(&png, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").unwrap();
    let out = run_epsilon_read(&[png.to_str().unwrap()]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("view_image"), "stderr: {stderr}");
    assert!(stderr.contains("PNG"), "stderr: {stderr}");

    // 2. WebP image -> view_image hint
    let webp = dir.path().join("shot.webp");
    fs::write(&webp, b"RIFF\x24\x00\x00\x00WEBPVP8 ").unwrap();
    let out = run_epsilon_read(&[webp.to_str().unwrap()]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("view_image"), "stderr: {stderr}");
    assert!(stderr.contains("WebP"), "stderr: {stderr}");

    // 3. Binary file with NUL bytes
    let bin = dir.path().join("data.bin");
    fs::write(&bin, b"abc\x00def").unwrap();
    let out = run_epsilon_read(&[bin.to_str().unwrap()]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("binary file (7 bytes); refusing to dump raw bytes"),
        "stderr: {stderr}"
    );

    // 4. Directory
    let out = run_epsilon_read(&[dir.path().to_str().unwrap()]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("is a directory"), "stderr: {stderr}");

    // 5. Missing file
    let missing = dir.path().join("does_not_exist.rs");
    let out = run_epsilon_read(&[missing.to_str().unwrap()]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("file not found"), "stderr: {stderr}");

    // 6. Invalid / inverted line range
    let txt = dir.path().join("ok.txt");
    fs::write(&txt, "a\nb\nc\n").unwrap();
    for bad in ["0:2", "3:1", "abc"] {
        let out = run_epsilon_read(&["--lines", bad, txt.to_str().unwrap()]);
        assert!(!out.status.success(), "expected `{bad}` to fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid line range"),
            "stderr for {bad}: {stderr}"
        );
    }

    // 7. Conflicting flags fail closed
    let out = run_epsilon_read(&["--raw", "--hashline", txt.to_str().unwrap()]);
    assert!(!out.status.success());
    let out = run_epsilon_read(&["--outline", "--around", "1", txt.to_str().unwrap()]);
    assert!(!out.status.success());
    let out = run_epsilon_read(&["--around", "0", txt.to_str().unwrap()]);
    assert!(!out.status.success());
}

#[test]
fn cli_read_hashline_output_feeds_directly_into_epsilon_patch_stdin() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("demo.rs");
    fs::write(&file, "fn greet() -> &'static str {\n    \"hello\"\n}\n").expect("write demo.rs");

    // 1. Read with `epsilon read --hashline`
    let read_out = run_epsilon_read(&["--hashline", file.to_str().unwrap()]);
    assert!(
        read_out.status.success(),
        "read stderr: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );
    let stdout = String::from_utf8(read_out.stdout).expect("utf8");
    let line2 = stdout.lines().nth(1).expect("line 2 present");
    let anchor2 = line2.split('|').next().expect("line:hash anchor");
    assert!(anchor2.starts_with("2:"), "unexpected anchor: {anchor2}");

    // 2. Feed emitted anchor straight into `epsilon patch --stdin --json`
    let patch_spec = format!(
        "FILE: {}\nREPLACE {anchor2}\n    \"world\"\nEND\n",
        file.display()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_epsilon"))
        .args(["patch", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn epsilon patch");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(patch_spec.as_bytes())
        .expect("write patch stdin");
    let patch_out = child.wait_with_output().expect("wait epsilon patch");
    assert!(
        patch_out.status.success(),
        "patch failed: {}",
        String::from_utf8_lossy(&patch_out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&patch_out.stdout).expect("json report");
    assert_eq!(report["patched"][0]["match_tiers"][0], "hashline_anchor");
    let updated = fs::read_to_string(&file).expect("read updated demo.rs");
    assert_eq!(updated, "fn greet() -> &'static str {\n    \"world\"\n}\n");
}
