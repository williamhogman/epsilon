use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use epsilon_eval::schema::CaseStatus::{Error, Fail, Pass};
use epsilon_eval::schema::{CaseStatus, EvalReport, compute_summary};

const VISUAL: &str = "visual-webui-markdown-escaped-pipe";

fn run(dir: &Path, trials: usize, ids: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_epsilon-eval"))
        .env("EPSILON_REPO_ROOT", dir)
        .arg("--evals-dir")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../evals"))
        // Visual cases run in-process without spawning `epsilon`; pass an existing file path.
        .args(["--epsilon-bin", env!("CARGO_BIN_EXE_epsilon-eval")])
        .args(["run", "--trials", &trials.to_string(), "--out"])
        .arg(dir.join("reports/out.json"))
        .args(ids)
        .output()
        .unwrap()
}

// Keep the CLI's actual trial keys and supply controlled outcomes.
fn report(statuses: &[CaseStatus]) -> EvalReport {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), statuses.len(), &[VISUAL]);
    assert!(out.status.success(), "{out:?}");
    let bytes = fs::read(dir.path().join("reports/out.json")).unwrap();
    let mut report: EvalReport = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report.cases.len(), statuses.len());
    for (row, &status) in report.cases.iter_mut().zip(statuses) {
        row.status = status;
    }
    report.summary = compute_summary(&report.cases);
    report.summary.trials = report.trials;
    report
}

fn compare(base: &EvalReport, cand: &EvalReport, flags: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    for (name, report) in [("base", base), ("cand", cand)] {
        fs::write(dir.path().join(name), serde_json::to_vec(report).unwrap()).unwrap();
    }
    Command::new(env!("CARGO_BIN_EXE_epsilon-eval"))
        .current_dir(dir.path())
        .args(["compare", "base", "cand"])
        .args(flags)
        .output()
        .unwrap()
}

#[test]
fn impossible_trial_capacity_or_count_fails_before_running_cases() {
    let dir = tempfile::tempdir().unwrap();
    let ids = [VISUAL, "visual-tui-wide-char-caret"];
    for selection in [&ids[..1], &ids[..]] {
        let out = run(dir.path(), usize::MAX, selection);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--trials"));
        assert!(!dir.path().join("reports").exists());
    }
}

#[test]
fn unindexed_pass_and_repeated_failures_warn_only_on_stderr_when_checking() {
    let base = report(&[Pass]);
    let cand = report(&[Fail, Fail]);

    let plain = compare(&base, &cand, &["--json"]);
    let checked = compare(&base, &cand, &["--json", "--fail-on-regression"]);
    assert!(
        plain.status.success() && plain.stderr.is_empty(),
        "{plain:?}"
    );
    assert!(checked.status.success(), "{checked:?}");
    assert_eq!(checked.stdout, plain.stdout);
    let diff: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(diff["regressions"], serde_json::json!([]));
    assert_eq!(diff["added"].as_array().unwrap().len(), 2);
    assert_eq!(diff["removed"].as_array().unwrap().len(), 1);
    let warning = String::from_utf8(checked.stderr).unwrap();
    assert!(warning.contains("Paired 0 of 1"), "{warning}");
    assert!(warning.contains("case selection") && warning.contains("--trials"));
    assert!(!warning.contains(VISUAL));
}

#[test]
fn partial_coverage_preserves_paired_regressions_and_ignores_removed_failures() {
    let base = report(&[Pass, Fail, Pass]);
    let cand = report(&[Error, Pass]);

    let checked = compare(&base, &cand, &["--fail-on-regression"]);
    assert_eq!(checked.status.code(), Some(1), "{checked:?}");
    assert_eq!(checked.stdout, compare(&base, &cand, &[]).stdout);
    let warning = String::from_utf8(checked.stderr).unwrap();
    assert!(
        warning.contains("checked 1 of 2 passing baseline rows"),
        "{warning}"
    );
    assert!(warning.contains("Paired 2 of 3"), "{warning}");

    let covered = compare(
        &report(&[Pass, Fail, Fail]),
        &cand,
        &["--fail-on-regression"],
    );
    assert_eq!(covered.status.code(), Some(1), "{covered:?}");
    assert!(covered.stderr.is_empty(), "{covered:?}");
}
