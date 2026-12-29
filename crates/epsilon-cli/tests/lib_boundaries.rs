//! Integration test enforcing workspace `libs/` boundary invariants via
//! `tools/check_lib_boundaries.py` (both `--selftest` and live workspace check).

use std::path::PathBuf;
use std::process::Command;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ directory")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn run_boundary_check(args: &[&str]) -> String {
    let root = workspace_root();
    let script = root.join("tools").join("check_lib_boundaries.py");
    assert!(
        script.is_file(),
        "boundary guard script missing at {}",
        script.display()
    );

    let output = Command::new("python3")
        .arg(&script)
        .args(args)
        .current_dir(&root)
        .output()
        .expect("failed to execute python3 tools/check_lib_boundaries.py");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "check_lib_boundaries.py {args:?} failed (status={:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("lib-boundaries: PASS"),
        "expected 'lib-boundaries: PASS' in stdout, got:\n{stdout}\nstderr:\n{stderr}"
    );
    stdout
}

#[test]
fn lib_boundaries_selftest_passes() {
    run_boundary_check(&["--selftest"]);
}

#[test]
fn lib_boundaries_workspace_passes() {
    let root = workspace_root();
    let root_str = root
        .to_str()
        .expect("workspace root path must be valid UTF-8");
    let stdout = run_boundary_check(&[root_str]);
    assert!(
        !stdout.contains("(0 lib crate(s) checked"),
        "expected at least one libs/* crate to be checked, got:\n{stdout}"
    );
}
