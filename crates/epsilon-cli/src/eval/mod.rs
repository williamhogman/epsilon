//! Self-contained Epsilon Harness Eval driver (`epsilon-eval`, invoked via `./tools/eval`).

pub mod compare;
pub mod contract_runner;
pub mod mock_server;
pub mod sandbox;
pub mod schema;
pub mod toml_lite;
pub mod trajectory_runner;
pub mod visual_runner;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};

use self::compare::{render_compare_markdown, try_compare_reports};
use self::contract_runner::run_contract_case;
use self::schema::{
    CaseReport, CaseStatus, EvalReport, EvalSuite, LoadedCase, RunMode, discover_cases,
    eval_model_pricing,
};
use self::trajectory_runner::{TrajectoryRunOptions, run_trajectory_case};
use self::visual_runner::run_visual_case;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SuiteArg {
    Contract,
    Visual,
    Trajectory,
}

impl From<SuiteArg> for EvalSuite {
    fn from(arg: SuiteArg) -> Self {
        match arg {
            SuiteArg::Contract => EvalSuite::Contract,
            SuiteArg::Visual => EvalSuite::Visual,
            SuiteArg::Trajectory => EvalSuite::Trajectory,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "epsilon-eval",
    version,
    about = "Self-contained runnable Harness Eval suite for epsilon"
)]
pub struct EvalCli {
    /// Path to the `evals/` directory (defaults to `<repo>/evals`).
    #[arg(long, global = true, value_name = "DIR")]
    pub evals_dir: Option<PathBuf>,

    /// Path to the compiled `epsilon` binary (defaults to sibling `epsilon` binary).
    #[arg(long, global = true, value_name = "PATH")]
    pub epsilon_bin: Option<PathBuf>,

    #[command(subcommand)]
    pub command: EvalCommands,
}

#[derive(Debug, Subcommand)]
pub enum EvalCommands {
    /// List all discovered eval suites and cases.
    List(ListArgs),
    /// Run eval suites or specific case IDs and write a timestamped `eval-report.json`.
    Run(RunArgs),
    /// Compare two `eval-report.json` scorecards (Markdown + optional JSON diff).
    Compare(CompareArgs),
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Filter by suite (`contract`, `visual`, or `trajectory`).
    #[arg(long, value_enum)]
    pub suite: Option<SuiteArg>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Unique case IDs to run (all selected suite cases when empty). Use --trials to repeat.
    #[arg(value_name = "CASE_ID")]
    pub case_ids: Vec<String>,

    /// Filter to a single suite (`contract`, `visual`, or `trajectory`).
    #[arg(long, value_enum)]
    pub suite: Option<SuiteArg>,

    /// Run trajectory cases against the built-in loopback deterministic mock server (default).
    #[arg(long, conflicts_with = "live")]
    pub mock: bool,

    /// Opt-in live LLM execution for trajectory cases (strictly requires --model and --max-tokens).
    #[arg(long, conflicts_with = "mock")]
    pub live: bool,

    /// Live model identifier (required with --live).
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,

    /// Hard per-case token budget cap enforced fail-closed by the daemon (required with --live).
    #[arg(long, value_name = "CAP")]
    pub max_tokens: Option<u64>,

    /// Eval-side per-case USD accounting/post-turn ceiling (NOT a daemon-enforced mid-stream
    /// hard dollar cutoff; requires --max-tokens <cap> for hard runtime enforcement and fails
    /// closed if spend exceeds USD or estimated_usd is unknown).
    #[arg(long, value_name = "USD")]
    pub max_usd: Option<f64>,

    /// Run each selected case K times. A single trial omits trial_index.
    /// Repeated trials use indices 1 through K. Use the same K for both reports.
    #[arg(long, default_value_t = 1, value_name = "K")]
    pub trials: usize,

    /// Explicit output path for `eval-report.json` (defaults to `.epsilon-evals/eval-report-<ts>.json`).
    #[arg(long, short = 'o', value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Preserve diagnostic notice of sandbox root paths.
    #[arg(long)]
    pub keep_temp: bool,
}

#[derive(Debug, Args)]
pub struct CompareArgs {
    /// Baseline `eval-report.json` file path.
    pub baseline: PathBuf,

    /// Candidate `eval-report.json` file path.
    pub candidate: PathBuf,

    /// Emit machine-readable JSON diff instead of Markdown.
    #[arg(long)]
    pub json: bool,

    /// Exit 1 if a baseline pass becomes a failure or error for the same case ID
    /// and optional trial_index. Unmatched baseline passes trigger a warning only.
    #[arg(long)]
    pub fail_on_regression: bool,
}

pub async fn run_eval_cli() -> ExitCode {
    let cli = EvalCli::parse();
    match dispatch(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

async fn dispatch(cli: EvalCli) -> Result<ExitCode, String> {
    let repo_root = resolve_repo_root()?;
    let evals_dir = cli.evals_dir.unwrap_or_else(|| repo_root.join("evals"));

    match cli.command {
        EvalCommands::List(args) => cmd_list(&evals_dir, args),
        EvalCommands::Run(args) => {
            let epsilon_bin = resolve_epsilon_bin(cli.epsilon_bin)?;
            cmd_run(&repo_root, &evals_dir, &epsilon_bin, args).await
        }
        EvalCommands::Compare(args) => cmd_compare(args),
    }
}

fn cmd_list(evals_dir: &Path, args: ListArgs) -> Result<ExitCode, String> {
    let mut cases = discover_cases(evals_dir)?;
    if let Some(suite_arg) = args.suite {
        let suite: EvalSuite = suite_arg.into();
        cases.retain(|c| c.spec.suite == suite);
    }

    if args.json {
        let items: Vec<serde_json::Value> = cases
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.spec.id,
                    "suite": c.spec.suite.as_str(),
                    "layer": c.spec.suite.layer_label(),
                    "category": c.spec.category,
                    "cost": c.spec.cost.as_str(),
                    "description": c.spec.description,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&items).map_err(|e| format!("serialize list: {e}"))?
        );
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<42} {:<14} {:<18} {:<10} DESCRIPTION",
        "ID", "LAYER", "CATEGORY", "COST"
    );
    println!("{}", "-".repeat(118));
    for c in &cases {
        println!(
            "{:<42} {:<14} {:<18} {:<10} {}",
            c.spec.id,
            c.spec.suite.layer_label(),
            c.spec.category,
            c.spec.cost.as_str(),
            c.spec.description
        );
    }
    println!("\nTotal: {} eval case(s)", cases.len());
    Ok(ExitCode::SUCCESS)
}

fn validate_run_args(args: &RunArgs) -> Result<(), String> {
    // Fail-closed live LLM guard: NEVER call a live API unless explicitly opted in with
    // both `--model <model>` AND `--max-tokens <cap>` (> 0)!
    if args.live {
        let model = args
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if model.is_none() {
            return Err("--live requires --model <model>".to_owned());
        }
        match args.max_tokens {
            Some(cap) if cap > 0 => {}
            _ => {
                return Err(
                    "--live requires --max-tokens <cap> (> 0) as a hard daemon-enforced budget ceiling (--max-usd alone is only an eval-side accounting/post-turn ceiling)".to_owned(),
                );
            }
        }
    }

    if args.trials == 0 {
        return Err("--trials must be >= 1".to_owned());
    }
    let mut seen_ids = BTreeSet::new();
    for id in &args.case_ids {
        if !seen_ids.insert(id) {
            return Err(format!(
                "duplicate case id {id:?}. Use --trials <K> to repeat each selected case"
            ));
        }
    }
    if let Some(usd) = args.max_usd {
        if !usd.is_finite() || usd <= 0.0 {
            return Err("--max-usd must be a finite positive number".to_owned());
        }
        match args.max_tokens {
            Some(cap) if cap > 0 => {}
            _ => {
                return Err(
                    "--max-usd is an eval-side accounting/post-turn ceiling (not a daemon mid-stream hard dollar cutoff) and requires --max-tokens <cap> (> 0) for hard runtime enforcement".to_owned(),
                );
            }
        }
        if args.live
            && let Some(model) = args.model.as_deref().map(str::trim)
            && eval_model_pricing(model).is_none()
        {
            return Err(format!(
                "--max-usd cannot be evaluated for unpriced model '{model}' (not in eval-only locked pricing table); failing closed instead of allowing an unverified USD ceiling"
            ));
        }
    }

    Ok(())
}

async fn cmd_run(
    repo_root: &Path,
    evals_dir: &Path,
    epsilon_bin: &Path,
    args: RunArgs,
) -> Result<ExitCode, String> {
    validate_run_args(&args)?;

    let all_cases = discover_cases(evals_dir)?;
    let selected = select_cases(&all_cases, args.suite.map(Into::into), &args.case_ids)?;
    if selected.is_empty() {
        return Err("no eval cases matched the requested filter".to_owned());
    }

    let result_count = selected
        .len()
        .checked_mul(args.trials)
        .ok_or("--trials is too large for the number of selected cases")?;
    let mut results: Vec<CaseReport> = Vec::new();
    results
        .try_reserve_exact(result_count)
        .map_err(|e| format!("cannot reserve {result_count} results ({e}). Reduce --trials"))?;

    let run_mode = if args.live {
        RunMode::Live
    } else if args.mock
        || selected
            .iter()
            .any(|c| c.spec.suite == EvalSuite::Trajectory)
    {
        RunMode::Mock
    } else {
        RunMode::Deterministic
    };

    let traj_opts = TrajectoryRunOptions {
        mode: run_mode,
        live_model: args.model.clone(),
        max_tokens_cap: args.max_tokens,
        usd_cap: args.max_usd,
        keep_temp: args.keep_temp,
    };

    if args.trials > 1 {
        println!(
            "Running {} epsilon harness eval case(s) x {} trial(s) [mode={}]...",
            selected.len(),
            args.trials,
            run_mode.as_str()
        );
    } else {
        println!(
            "Running {} epsilon harness eval case(s) [mode={}]...",
            selected.len(),
            run_mode.as_str()
        );
    }

    for trial in 1..=args.trials {
        for case in &selected {
            let mut res = match case.spec.suite {
                EvalSuite::Contract => CaseReport::from_result(
                    run_contract_case(case, epsilon_bin, args.keep_temp).await,
                ),
                EvalSuite::Visual => CaseReport::from_result(run_visual_case(case).await),
                EvalSuite::Trajectory => run_trajectory_case(case, epsilon_bin, &traj_opts).await,
            };
            if args.trials > 1 {
                res.accounting.trial_index = Some(trial);
            }
            let badge = match res.status {
                CaseStatus::Pass => "PASS",
                CaseStatus::Fail => "FAIL",
                CaseStatus::Error => "ERR ",
            };
            let tok_str = match res.effective_actual_tokens() {
                Some(a) => format!("{a:<6}"),
                None => format!("unk({})", res.effective_observed_tokens()),
            };
            let trial_tag = if args.trials > 1 {
                format!(" [t{trial}/{}]", args.trials)
            } else {
                String::new()
            };
            println!(
                "  [{badge}] {:<42} {:<10} {:>6}ms  tokens={:<10} turns={:<2} friction={:.1}%{}",
                res.id,
                res.suite.as_str(),
                res.duration_ms,
                tok_str,
                res.turns,
                res.harness_friction_rate * 100.0,
                trial_tag
            );
            if let Some(ref reason) = res.failure_reason {
                eprintln!("         reason: {reason}");
            }
            results.push(res);
        }
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let git_commit = resolve_git_commit(repo_root);
    let report = EvalReport::from_cases_with_options(
        now_ms,
        git_commit,
        run_mode,
        args.model.clone(),
        args.max_tokens,
        args.max_usd,
        (args.trials > 1).then_some(args.trials),
        results,
    );

    let report_path = match args.out {
        Some(path) => path,
        None => {
            let out_dir = repo_root.join(".epsilon-evals");
            fs::create_dir_all(&out_dir)
                .map_err(|e| format!("create {}: {e}", out_dir.display()))?;
            out_dir.join(format!("eval-report-{now_ms}.json"))
        }
    };
    if let Some(parent) = report_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let json_text =
        serde_json::to_string_pretty(&report).map_err(|e| format!("serialize eval report: {e}"))?;
    fs::write(&report_path, json_text)
        .map_err(|e| format!("write {}: {e}", report_path.display()))?;

    print_terminal_summary(&report, &report_path);

    if report.summary.failed == 0 && report.summary.errored == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn cmd_compare(args: CompareArgs) -> Result<ExitCode, String> {
    let base_raw = fs::read_to_string(&args.baseline)
        .map_err(|e| format!("read baseline {}: {e}", args.baseline.display()))?;
    let cand_raw = fs::read_to_string(&args.candidate)
        .map_err(|e| format!("read candidate {}: {e}", args.candidate.display()))?;
    let base: EvalReport = serde_json::from_str(&base_raw)
        .map_err(|e| format!("parse baseline {}: {e}", args.baseline.display()))?;
    let cand: EvalReport = serde_json::from_str(&cand_raw)
        .map_err(|e| format!("parse candidate {}: {e}", args.candidate.display()))?;

    let diff = try_compare_reports(&base, &cand)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&diff)
                .map_err(|e| format!("serialize compare report: {e}"))?
        );
    } else {
        print!("{}", render_compare_markdown(&diff));
    }

    if args.fail_on_regression {
        let unpaired_passes = diff
            .removed
            .iter()
            .filter(|row| row.baseline_status == Some(CaseStatus::Pass))
            .count();
        if unpaired_passes > 0 {
            let passed = base.summary.passed;
            let checked = passed - unpaired_passes;
            let total = base.summary.total;
            let paired = total - diff.removed.len();
            // A closed stderr pipe must not change the comparison's exit status.
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "warning: --fail-on-regression checked {checked} of {passed} passing baseline rows. \
                 Paired {paired} of {total} baseline rows by case ID and trial_index. \
                 Use the same case selection and --trials value in both runs."
            );
        }
        if !diff.regressions.is_empty() {
            return Ok(ExitCode::from(1));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn select_cases<'a>(
    all: &'a [LoadedCase],
    suite_filter: Option<EvalSuite>,
    case_ids: &[String],
) -> Result<Vec<&'a LoadedCase>, String> {
    if !case_ids.is_empty() {
        let mut chosen = Vec::new();
        for id in case_ids {
            let found = all
                .iter()
                .find(|c| &c.spec.id == id)
                .ok_or_else(|| format!("unknown eval case id '{id}' (run `./tools/eval list`)"))?;
            if let Some(s) = suite_filter
                && found.spec.suite != s
            {
                return Err(format!(
                    "case '{}' belongs to suite '{}', not '{}'",
                    id, found.spec.suite, s
                ));
            }
            chosen.push(found);
        }
        return Ok(chosen);
    }

    Ok(all
        .iter()
        .filter(|c| suite_filter.is_none_or(|s| c.spec.suite == s))
        .collect())
}

fn print_terminal_summary(report: &EvalReport, report_path: &Path) {
    let s = &report.summary;
    println!("\n{}", "=".repeat(96));
    println!(
        "EPSILON HARNESS EVAL SCORECARD  (commit={}  mode={})",
        report.git_commit,
        report.mode.as_str()
    );
    println!("{}", "=".repeat(96));
    println!(
        "  pass@1:                {:.1}%  ({}/{} passed, {} failed, {} errored)",
        s.pass_at_1 * 100.0,
        s.passed,
        s.total,
        s.failed,
        s.errored
    );
    println!(
        "  harness_friction_rate: {:.1}%",
        s.harness_friction_rate * 100.0
    );
    println!(
        "  tokens:                total={}  median={:.1}  p95={:.1}",
        s.total_tokens, s.median_tokens, s.p95_tokens
    );
    println!(
        "  wall_time_ms:          total={}  median={:.1}  p95={:.1}",
        s.total_duration_ms, s.median_duration_ms, s.p95_duration_ms
    );
    if let Some(cr) = s.compaction_retention {
        println!("  compaction_retention:  {:.1}%", cr * 100.0);
    }
    if let Some(so) = s.swarm_overhead {
        println!("  swarm_overhead:        {:.1}%", so * 100.0);
    }
    let actual_str = s
        .actual_tokens
        .map_or_else(|| "unknown".to_owned(), |v| v.to_string());
    let capped_str = s
        .capped_tokens
        .map_or_else(|| "unknown".to_owned(), |v| v.to_string());
    let usd_str = s
        .estimated_usd
        .map_or_else(|| "unknown".to_owned(), |v| format!("${v:.6}"));
    println!(
        "  accounting:            usage={} (missing={})  actual={}  capped={}  observed={}  cap_exceeded={} (usd_exceeded={}, usd_unknown={})  retries={}  est_usd={}",
        s.usage_status.as_str(),
        s.missing_usage_count,
        actual_str,
        capped_str,
        s.observed_tokens,
        s.cap_exceeded_count,
        s.usd_cap_exceeded_count,
        s.usd_cap_unknown_count,
        s.retry_count,
        usd_str,
    );
    if let Some(chr) = s.cache_hit_ratio {
        println!("  cache_hit_ratio:       {:.1}%", chr * 100.0);
    }
    if let Some(cpu) = s.container_cpu_secs {
        println!("  container_cpu_secs:    {cpu:.2}s");
    }
    if !s.role_accounting.is_empty() {
        println!("\n  By role:");
        for (role_name, ra) in &s.role_accounting {
            let role_actual = ra
                .actual_tokens
                .map_or_else(|| "unknown".to_owned(), |v| v.to_string());
            let role_usd = ra
                .estimated_usd
                .map_or_else(|| "unknown".to_owned(), |v| format!("${v:.6}"));
            println!(
                "    - {:<12} turns={:<3} actual={:<8} observed={:<8} retries={:<2} missing_usage={:<2} status={:<8} est_usd={}",
                role_name,
                ra.turns,
                role_actual,
                ra.observed_tokens,
                ra.retry_count,
                ra.missing_usage_count,
                ra.usage_status.as_str(),
                role_usd,
            );
        }
    }
    println!("\n  By suite:");
    for (suite_name, ss) in &s.by_suite {
        println!(
            "    - {:<12} {}/{} passed ({:.1}%)",
            suite_name,
            ss.passed,
            ss.total,
            ss.pass_at_1 * 100.0
        );
    }
    println!("\n  Report written: {}", report_path.display());
    println!("{}", "=".repeat(96));
}

fn resolve_repo_root() -> Result<PathBuf, String> {
    if let Ok(env_root) = std::env::var("EPSILON_REPO_ROOT")
        && !env_root.trim().is_empty()
    {
        return Ok(PathBuf::from(env_root));
    }
    let cwd = std::env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    let mut cur = cwd.as_path();
    loop {
        if cur.join("evals").is_dir() && cur.join("Cargo.toml").is_file() {
            return Ok(cur.to_path_buf());
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    Ok(cwd)
}

fn resolve_epsilon_bin(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!("--epsilon-bin '{}' does not exist", p.display()));
    }
    if let Ok(env_bin) = std::env::var("EPSILON_BIN")
        && !env_bin.trim().is_empty()
    {
        let p = PathBuf::from(env_bin);
        if p.is_file() {
            return Ok(p);
        }
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    if let Some(dir) = exe.parent() {
        let sibling = dir.join("epsilon");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    Err(
        "could not locate compiled `epsilon` binary; run via `./tools/eval` or pass `--epsilon-bin`"
            .to_owned(),
    )
}

fn resolve_git_commit(repo_root: &Path) -> String {
    Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_evals_directory_discovers_all_three_suites_cleanly() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let evals_dir = repo_root.join("evals");
        let cases = discover_cases(&evals_dir).expect("all repo case.toml files must validate");
        let contracts = cases
            .iter()
            .filter(|c| c.spec.suite == EvalSuite::Contract)
            .count();
        let visuals = cases
            .iter()
            .filter(|c| c.spec.suite == EvalSuite::Visual)
            .count();
        let trajectories = cases
            .iter()
            .filter(|c| c.spec.suite == EvalSuite::Trajectory)
            .count();
        assert!(
            contracts >= 10,
            "expected >=10 contract cases, got {contracts}"
        );
        assert!(visuals >= 5, "expected >=5 visual cases, got {visuals}");
        assert!(
            trajectories >= 10,
            "expected >=10 trajectory cases, got {trajectories}"
        );
        assert!(
            cases
                .iter()
                .any(|c| c.spec.id == "traj-09-causal-board-peer-dialogue"),
            "expected traj-09-causal-board-peer-dialogue to be discovered"
        );
        assert!(
            cases
                .iter()
                .any(|c| c.spec.id == "traj-10-strict-equal-spend-accounting"),
            "expected traj-10-strict-equal-spend-accounting to be discovered"
        );
    }

    #[test]
    fn cli_run_rejects_repeated_case_ids_and_recommends_trials() {
        let cli = EvalCli::try_parse_from([
            "epsilon-eval",
            "run",
            "--trials",
            "2",
            "case\n1",
            "case-2",
            "case\n1",
        ])
        .expect("parse");
        let EvalCommands::Run(mut args) = cli.command else {
            panic!("expected Run");
        };
        let err = validate_run_args(&args).expect_err("repeated selector");
        assert!(err.contains(r#"duplicate case id "case\n1""#), "{err}");
        assert!(err.contains("--trials"), "{err}");

        args.case_ids.pop();
        validate_run_args(&args).expect("distinct selectors with multiple trials");
    }

    #[test]
    fn cli_run_parses_trials_and_max_usd_without_breaking_existing_flags() {
        let cli = EvalCli::try_parse_from([
            "epsilon-eval",
            "run",
            "--suite",
            "trajectory",
            "--mock",
            "--trials",
            "3",
            "--max-tokens",
            "5000",
            "--max-usd",
            "1.25",
        ])
        .expect("run args with --trials, --max-tokens, and --max-usd must parse");
        match cli.command {
            EvalCommands::Run(args) => {
                assert_eq!(args.trials, 3);
                assert_eq!(args.max_tokens, Some(5000));
                assert_eq!(args.max_usd, Some(1.25));
                assert!(args.mock);
                validate_run_args(&args).expect("paired --max-tokens + --max-usd must validate");
            }
            _ => panic!("expected Run subcommand"),
        }
    }

    #[test]
    fn cli_max_usd_fails_closed_without_max_tokens_and_documents_eval_side_scope() {
        use clap::CommandFactory as _;

        // 1. CLI help for `run --max-usd` must explicitly document eval-side scope.
        let mut cmd = EvalCli::command();
        let run_sub = cmd
            .find_subcommand_mut("run")
            .expect("run subcommand must exist");
        let help = run_sub.render_long_help().to_string();
        assert!(
            help.contains("eval-side") || help.contains("Eval-side"),
            "help must state eval-side scope: {help}"
        );
        assert!(
            help.contains("NOT a daemon-enforced mid-stream"),
            "help must disclaim mid-stream daemon dollar cutoff: {help}"
        );

        // 2. `--max-usd` without `--max-tokens` fails closed in mock mode.
        let mock_no_tok =
            EvalCli::try_parse_from(["epsilon-eval", "run", "--mock", "--max-usd", "0.5"])
                .expect("parse");
        let EvalCommands::Run(args) = mock_no_tok.command else {
            panic!("expected Run");
        };
        let err = validate_run_args(&args).expect_err("must fail closed without --max-tokens");
        assert!(err.contains("--max-tokens"), "unexpected err: {err}");

        // 3. `--live` + `--max-usd` without `--max-tokens` fails closed.
        let live_no_tok = EvalCli::try_parse_from([
            "epsilon-eval",
            "run",
            "--live",
            "--model",
            "gpt-5",
            "--max-usd",
            "0.5",
        ])
        .expect("parse");
        let EvalCommands::Run(args) = live_no_tok.command else {
            panic!("expected Run");
        };
        let err = validate_run_args(&args).expect_err("live without --max-tokens must fail closed");
        assert!(err.contains("--max-tokens"), "unexpected err: {err}");

        // 4. `--live` + `--max-usd` with an unpriced model fails closed before any API call.
        let live_unpriced = EvalCli::try_parse_from([
            "epsilon-eval",
            "run",
            "--live",
            "--model",
            "unpriced-custom-model",
            "--max-tokens",
            "5000",
            "--max-usd",
            "0.5",
        ])
        .expect("parse");
        let EvalCommands::Run(args) = live_unpriced.command else {
            panic!("expected Run");
        };
        let err = validate_run_args(&args)
            .expect_err("live unpriced model with --max-usd must fail closed");
        assert!(err.contains("unpriced model"), "unexpected err: {err}");

        // 5. `--live` + priced model + `--max-tokens` + `--max-usd` validates cleanly.
        let live_ok = EvalCli::try_parse_from([
            "epsilon-eval",
            "run",
            "--live",
            "--model",
            "gpt-5",
            "--max-tokens",
            "5000",
            "--max-usd",
            "0.5",
        ])
        .expect("parse");
        let EvalCommands::Run(args) = live_ok.command else {
            panic!("expected Run");
        };
        validate_run_args(&args).expect("live priced model with both caps must validate");
    }
}
