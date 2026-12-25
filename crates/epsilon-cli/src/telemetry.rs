//! `epsilon telemetry` CLI subcommands for `[D79]` Two-Speed Self-Reflection:
//! zero-token `sessions`, `reflections`, `record`, and deterministic cross-session `synthesize`.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::str::FromStr;

use clap::{Args, Subcommand};
use epsilon_core::contrast::{
    ContrastDecision, ContrastReport, ContrastTrial, evaluate_contrast,
    format_contrast_review_markdown,
};
use epsilon_core::reflection::TelemetryCalibrationReport;
use epsilon_daemon::RpcClient;
use epsilon_proto::reflection::{FlywheelHealthStatus, OutcomeVerificationReport};
use epsilon_proto::{
    ReflectionFinding, ReflectionRecord, ReflectionStatus, ScheduleInfo, SessionMetrics,
    SynthesisDigest,
};
use serde_json::{Value, json};

use crate::commands::{CliError, CliResult, ENV_EPSILON_SESSION, non_empty_env_string, print_json};

/// Maximum UTF-8 JSON bytes accepted by offline `epsilon telemetry contrast` (`PR-08`).
pub const MAX_CONTRAST_TRIAL_BYTES: usize = 4 * 1024 * 1024;

/// Arguments for offline `epsilon telemetry contrast`.
#[derive(Debug, Args)]
pub struct TelemetryContrastArgs {
    /// Path to a `ContrastTrial` JSON file, or `-` to read from stdin.
    #[arg(value_name = "FILE|-")]
    pub file: String,
    /// Emit a deterministic advisory Markdown handoff report including active budget policy and provenance note (non-authoritative; not a review verdict).
    #[arg(long)]
    pub markdown: bool,
    /// Exit non-zero unless the decision is `adopt` (1 on `keep_base`, 2 on `invalid_evidence`).
    #[arg(long)]
    pub strict_exit: bool,
}

/// Arguments for `epsilon telemetry`.
#[derive(Debug, Args)]
pub struct TelemetryArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: TelemetryCommands,
}

#[derive(Debug, Subcommand)]
pub enum TelemetryCommands {
    /// List recent zero-token `SessionMetrics` from `<home>/telemetry/sessions.jsonl`.
    Sessions {
        /// Filter by registered project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Filter by exact session ID.
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        /// Maximum number of recent records to return (1..=1000; default 100).
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
    /// List recent `ReflectionRecord`s from `<home>/telemetry/reflections.jsonl`.
    Reflections {
        /// Filter by registered project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Filter by source session ID.
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        /// Filter by status (`nothing-notable` | `nothing_notable` | `defects-found` | `defects_found`).
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
        /// Maximum number of recent records to return (1..=1000; default 100).
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
    /// Record a post-session reflection outcome (`nothing_notable` emits zero Cards; `defects_found` routes Cards).
    Record {
        /// Source session ID being reflected upon.
        #[arg(long, value_name = "ID")]
        session: String,
        /// Outcome status (`nothing-notable` | `nothing_notable` | `defects-found` | `defects_found`).
        #[arg(long, value_name = "STATUS")]
        status: String,
        /// Concise reflection summary.
        #[arg(long, value_name = "TEXT")]
        summary: String,
        /// Structured `ReflectionFinding` JSON object (repeatable; required when `--status defects-found`).
        #[arg(long = "finding-json", value_name = "JSON")]
        findings_json: Vec<String>,
        /// Target swarm ID for Card emission on `defects_found`.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Project slug associated with the reflected session.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Reflector session ID (defaults to `$EPSILON_SESSION` when set).
        #[arg(long, value_name = "ID")]
        reflector_session: Option<String>,
    },
    /// Compute a deterministic cross-session `SynthesisDigest` over accumulated telemetry & reflections.
    Synthesize {
        /// Filter by registered project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Only include records with `recorded_at_ms >= MS`.
        #[arg(long, value_name = "MS")]
        since_ms: Option<u64>,
        /// Maximum number of recent sessions and reflections analyzed (1..=1000; default 100).
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
    /// Show self-reflection improvement flywheel health summary.
    Status {
        /// Filter metrics and policies by registered project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
    },
    /// Mark matching reflection finding(s) resolved by a fix commit for post-fix verification.
    MarkResolved {
        /// Match findings belonging to this reflection ID.
        #[arg(long, value_name = "ID")]
        reflection_id: Option<String>,
        /// Match findings with this normalized defect key.
        #[arg(long, value_name = "KEY")]
        defect_key: Option<String>,
        /// Commit SHA or reference that resolved the defect.
        #[arg(long, value_name = "REF")]
        commit: String,
        /// Optional resolution timestamp in epoch milliseconds (defaults to daemon clock).
        #[arg(long, value_name = "MS")]
        resolved_at_ms: Option<u64>,
    },
    /// Verify post-fix non-recurrence or recurrence outcomes across resolved reflection defects.
    VerifyOutcomes {
        /// Filter by registered project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Compute report without persisting updated `recurrence_count` values to `reflections.jsonl`.
        #[arg(long)]
        no_persist: bool,
    },
    /// Configure or disable recurring zero-token-gated scheduled cross-session synthesis.
    ScheduleSynthesis {
        /// 5-field UTC cron expression (default `0 */6 * * *`, TBD, measure first).
        #[arg(long, value_name = "CRON")]
        expression: Option<String>,
        /// Scope scheduled synthesis to one registered project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Optional target swarm ID for batched synthesis Cards.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Optional maximum run cap (`>= 1`).
        #[arg(long, value_name = "N")]
        max_runs: Option<u32>,
        /// Disable and cancel any active scheduled synthesis cron job.
        #[arg(long)]
        disable: bool,
    },
    /// Compute pure zero-token quantile calibration tables from recorded `SessionMetrics`.
    Calibrate {
        /// Filter recorded sessions by registered project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Only include sessions with `recorded_at_ms >= MS`.
        #[arg(long, value_name = "MS")]
        since_ms: Option<u64>,
        /// Minimum unique sessions required before deriving calibrated recommendations (default 10, TBD, measure first).
        #[arg(long, value_name = "N")]
        min_samples: Option<usize>,
    },
    /// Offline zero-daemon grounded contrastive evaluation gate over a `ContrastTrial` JSON file or stdin (`-`).
    /// Note: `provenance_ref` is caller-declared metadata (not cryptographic auth), and omitting `budgets`
    /// fields leaves request/token/cost budgets unconstrained unless `require_matched_requests` or `max_*` is set.
    Contrast(TelemetryContrastArgs),
}

/// Execute `epsilon telemetry contrast` strictly offline with zero daemon connection (`PR-01`, `PR-08`).
pub fn run_telemetry_contrast_offline(
    args: TelemetryContrastArgs,
    json_out: bool,
) -> CliResult<()> {
    if json_out && args.markdown {
        return Err(CliError::Usage(
            "`--json` and `--markdown` cannot be combined for `telemetry contrast`".to_owned(),
        ));
    }
    let output_res = if args.file == "-" {
        let stdin = io::stdin();
        evaluate_contrast_reader(stdin.lock(), json_out, args.markdown, args.strict_exit)
    } else {
        let file = File::open(&args.file)?;
        evaluate_contrast_reader(file, json_out, args.markdown, args.strict_exit)
    };
    match output_res {
        Ok((rendered, exit_err)) => {
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
            if let Some(err) = exit_err {
                Err(err)
            } else {
                Ok(())
            }
        }
        Err(err) => Err(err),
    }
}

// Serde also accepts positional arrays for structs and {"pass": null} for
// unit variants. Check the JSON shapes without retaining a second trial.
struct ContrastJsonRecord;

impl<'de> serde::Deserialize<'de> for ContrastJsonRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Self)
    }
}

impl<'de> serde::de::Visitor<'de> for ContrastJsonRecord {
    type Value = Self;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a contrast trial record with named fields")
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Self, M::Error> {
        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "baseline" | "budgets" => {
                    map.next_value::<Self>()?;
                }
                "controls_spec" | "candidates" | "primary" | "controls" => {
                    map.next_value::<Vec<Self>>()?;
                }
                "evidence_kind" | "outcome" => {
                    map.next_value::<String>()?;
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(self)
    }
}

/// Pure testable offline evaluator for `epsilon telemetry contrast`.
///
/// Returns `(rendered_stdout, optional_exit_error)` so callers always receive the rendered report
/// before surfacing a fail-closed non-zero exit code on `InvalidEvidence` or `--strict-exit`.
pub(crate) fn evaluate_contrast_reader<R: Read>(
    reader: R,
    json_out: bool,
    markdown: bool,
    strict_exit: bool,
) -> CliResult<(String, Option<CliError>)> {
    if json_out && markdown {
        return Err(CliError::Usage(
            "`--json` and `--markdown` cannot be combined for `telemetry contrast`".to_owned(),
        ));
    }

    let mut raw = Vec::new();
    reader
        .take((MAX_CONTRAST_TRIAL_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_CONTRAST_TRIAL_BYTES {
        return Err(CliError::Usage(format!(
            "contrast trial input exceeds maximum allowed size ({MAX_CONTRAST_TRIAL_BYTES} bytes)"
        )));
    }
    if raw.is_empty() {
        return Err(CliError::Usage(
            "contrast trial input is empty (expected ContrastTrial JSON)".to_owned(),
        ));
    }

    // Decode the original bytes directly so duplicate keys (including null
    // optionals) fail before the shape check. A Value would collapse them.
    let trial: ContrastTrial = serde_json::from_slice(&raw)?;
    serde_json::from_slice::<ContrastJsonRecord>(&raw)?;
    let report = evaluate_contrast(&trial);
    let rendered = if json_out {
        serde_json::to_string_pretty(&report)?
    } else if markdown {
        format_contrast_review_markdown(&report)
    } else {
        format_contrast_human_summary(&report)
    };

    let exit_err = match &report.decision {
        ContrastDecision::InvalidEvidence { reasons } => Some(CliError::ExitCode {
            code: 2,
            message: format!(
                "invalid contrast evidence ({} error(s)): {}",
                reasons.len(),
                reasons.join("; ")
            ),
        }),
        ContrastDecision::KeepBase { reason } if strict_exit => Some(CliError::ExitCode {
            code: 1,
            message: format!("contrastive gate kept baseline ({reason})"),
        }),
        ContrastDecision::KeepBase { .. } | ContrastDecision::Adopt { .. } => None,
    };

    Ok((rendered, exit_err))
}

fn format_contrast_human_summary(report: &ContrastReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "trial_id={}", report.trial_id);
    match &report.decision {
        ContrastDecision::Adopt {
            winner_arm_id,
            primary_gain,
            mandatory_controls_passed,
        } => {
            let _ = writeln!(
                out,
                "decision=adopt winner={winner_arm_id} primary_gain=+{primary_gain} mandatory_controls={mandatory_controls_passed}/{}",
                report.baseline.mandatory_controls_total
            );
        }
        ContrastDecision::KeepBase { reason } => {
            let _ = writeln!(out, "decision=keep_base reason={reason}");
        }
        ContrastDecision::InvalidEvidence { reasons } => {
            let _ = writeln!(out, "decision=invalid_evidence errors={}", reasons.len());
            for r in reasons {
                let _ = writeln!(out, "  error: {r}");
            }
        }
    }

    let b = &report.baseline;
    let _ = writeln!(
        out,
        "baseline={} evidence={} isolated={} primary={}/{} mandatory_controls={}/{} optional_controls={}/{} requests={}",
        b.arm_id,
        b.evidence_kind,
        b.source_isolated,
        b.primary_passed,
        b.primary_total,
        b.mandatory_controls_passed,
        b.mandatory_controls_total,
        b.optional_controls_passed,
        b.optional_controls_total,
        b.requests
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_owned()),
    );

    for cand in &report.candidates {
        let s = &cand.score;
        let _ = writeln!(
            out,
            "candidate={} eligible={} evidence={} isolated={} primary={}/{} mandatory_controls={}/{} optional_controls={}/{} requests={}",
            s.arm_id,
            cand.eligible,
            s.evidence_kind,
            s.source_isolated,
            s.primary_passed,
            s.primary_total,
            s.mandatory_controls_passed,
            s.mandatory_controls_total,
            s.optional_controls_passed,
            s.optional_controls_total,
            s.requests
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_owned()),
        );
        for reason in &cand.rejections {
            let _ = writeln!(out, "  reject: {reason}");
        }
    }

    out
}

pub(crate) async fn run_telemetry_command(
    client: &RpcClient,
    args: TelemetryArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        TelemetryCommands::Sessions {
            project,
            session,
            limit,
        } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(p) = project {
                    obj.insert("project".to_owned(), Value::String(p));
                }
                if let Some(s) = session {
                    obj.insert("session_id".to_owned(), Value::String(s));
                }
                if let Some(n) = limit {
                    obj.insert("limit".to_owned(), json!(n));
                }
            }
            let val = client.call("telemetry.sessions", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let sessions: Vec<SessionMetrics> = val
                    .get("sessions")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if sessions.is_empty() {
                    println!("no session telemetry recorded");
                } else {
                    for s in sessions {
                        let proj = s.project.as_ref().map(|p| p.as_str()).unwrap_or("-");
                        println!(
                            "{}\tproj={}\toutcome={}\tturns={}\ttools={}\terrors={}\trepeated={}\tsleep={}\tcache={:.2}",
                            s.session_id,
                            proj,
                            s.outcome,
                            s.turns,
                            s.tool_calls,
                            s.tool_errors,
                            s.repeated_failed_cmds,
                            s.sleep_calls,
                            s.cache_hit_ratio
                        );
                    }
                }
            }
        }
        TelemetryCommands::Reflections {
            project,
            session,
            status,
            limit,
        } => {
            let parsed_status = status
                .as_deref()
                .map(|raw| ReflectionStatus::from_str(raw).map_err(CliError::Usage))
                .transpose()?;
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(p) = project {
                    obj.insert("project".to_owned(), Value::String(p));
                }
                if let Some(s) = session {
                    obj.insert("session_id".to_owned(), Value::String(s));
                }
                if let Some(st) = parsed_status {
                    obj.insert("status".to_owned(), json!(st));
                }
                if let Some(n) = limit {
                    obj.insert("limit".to_owned(), json!(n));
                }
            }
            let val = client.call("telemetry.reflections", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let reflections: Vec<ReflectionRecord> = val
                    .get("reflections")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if reflections.is_empty() {
                    println!("no reflections recorded");
                } else {
                    for r in reflections {
                        println!(
                            "{}\tsession={}\tstatus={}\tfindings={}\tcards={}\t{}",
                            r.reflection_id,
                            r.source_session_id,
                            r.status,
                            r.findings.len(),
                            r.emitted_card_ids.len(),
                            r.summary
                        );
                    }
                }
            }
        }
        TelemetryCommands::Record {
            session,
            status,
            summary,
            findings_json,
            swarm,
            project,
            reflector_session,
        } => {
            let parsed_status = ReflectionStatus::from_str(&status).map_err(CliError::Usage)?;
            let mut findings = Vec::with_capacity(findings_json.len());
            for (idx, raw) in findings_json.iter().enumerate() {
                let f: ReflectionFinding = serde_json::from_str(raw).map_err(|err| {
                    CliError::Usage(format!("invalid --finding-json[{idx}]: {err}"))
                })?;
                f.validate()
                    .map_err(|msg| CliError::Usage(format!("--finding-json[{idx}]: {msg}")))?;
                findings.push(f);
            }
            let refl_sid = reflector_session.or_else(|| non_empty_env_string(ENV_EPSILON_SESSION));
            let mut params = json!({
                "source_session_id": session,
                "status": parsed_status,
                "summary": summary,
                "findings": findings,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(rsid) = refl_sid {
                    obj.insert("reflector_session_id".to_owned(), Value::String(rsid));
                }
                if let Some(sw) = swarm {
                    obj.insert("swarm_id".to_owned(), Value::String(sw));
                }
                if let Some(p) = project {
                    obj.insert("project".to_owned(), Value::String(p));
                }
            }
            let val = client.call("telemetry.record_reflection", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(rec) = val
                .get("reflection")
                .cloned()
                .and_then(|v| serde_json::from_value::<ReflectionRecord>(v).ok())
            {
                println!(
                    "recorded {} status={} session={} cards={}",
                    rec.reflection_id,
                    rec.status,
                    rec.source_session_id,
                    rec.emitted_card_ids.len()
                );
            } else {
                print_json(&val)?;
            }
        }
        TelemetryCommands::Synthesize {
            project,
            since_ms,
            limit,
        } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(p) = project {
                    obj.insert("project".to_owned(), Value::String(p));
                }
                if let Some(since) = since_ms {
                    obj.insert("since_ms".to_owned(), json!(since));
                }
                if let Some(n) = limit {
                    obj.insert("limit".to_owned(), json!(n));
                }
            }
            let val = client.call("telemetry.synthesize", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(digest) = val
                .get("digest")
                .cloned()
                .and_then(|v| serde_json::from_value::<SynthesisDigest>(v).ok())
            {
                println!(
                    "sessions={} anomalous={} reflections={} nothing_notable={} defects_found={}",
                    digest.total_sessions,
                    digest.anomalous_sessions,
                    digest.total_reflections,
                    digest.nothing_notable_count,
                    digest.defects_found_count
                );
                println!(
                    "tool_errors={} repeated_failed_cmds={} sleep_calls={} avg_cache_hit_ratio={:.3}",
                    digest.total_tool_errors,
                    digest.total_repeated_failed_cmds,
                    digest.total_sleep_calls,
                    digest.avg_cache_hit_ratio
                );
                if !digest.recurring_categories.is_empty() {
                    println!("recurring_categories:");
                    for (cat, count) in &digest.recurring_categories {
                        println!("  {cat}: {count}");
                    }
                }
                if !digest.suggested_focus.is_empty() {
                    println!("suggested_focus:");
                    for item in &digest.suggested_focus {
                        println!("  - {item}");
                    }
                }
            } else {
                print_json(&val)?;
            }
        }
        TelemetryCommands::Status { project } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut()
                && let Some(p) = project
            {
                obj.insert("project".to_owned(), Value::String(p));
            }
            let val = client.call("telemetry.status", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(st) = val
                .get("status")
                .cloned()
                .and_then(|v| serde_json::from_value::<FlywheelHealthStatus>(v).ok())
            {
                println!(
                    "sessions={} anomalous={} reflections={} nothing_notable={} ({:.1}%) defects_found={}",
                    st.total_unique_sessions_audited,
                    st.anomalous_sessions,
                    st.total_reflections,
                    st.nothing_notable_count,
                    st.nothing_notable_rate * 100.0,
                    st.defects_found_count,
                );
                println!(
                    "cards_emitted={} dedup_suppressed={} resolved={} verified_non_recurring={} recurred={} awaiting_verification={}",
                    st.defects_emitted,
                    st.defects_suppressed_dedup,
                    st.defects_resolved,
                    st.defects_verified_non_recurring,
                    st.defects_recurred,
                    st.defects_awaiting_verification,
                );
                println!(
                    "auto_reflection={} in_flight_reflectors={} synthesis_cron={} next_synthesis_at_ms={} last_synthesis_watermark_ms={} last_synthesis_outcome={}",
                    st.auto_reflection_enabled,
                    st.in_flight_reflectors,
                    st.synthesis_cron_expression.as_deref().unwrap_or("-"),
                    st.next_synthesis_at_ms
                        .map(|ms| ms.to_string())
                        .unwrap_or_else(|| "-".to_owned()),
                    st.last_synthesis_watermark_ms,
                    st.last_synthesis_outcome
                        .map(|o| o.to_string())
                        .unwrap_or_else(|| "-".to_owned()),
                );
                if !st.project_policies.is_empty() {
                    println!("project_policies:");
                    for (slug, policy) in &st.project_policies {
                        println!("  {slug}: {policy}");
                    }
                }
            } else {
                print_json(&val)?;
            }
        }
        TelemetryCommands::MarkResolved {
            reflection_id,
            defect_key,
            commit,
            resolved_at_ms,
        } => {
            if reflection_id.is_none() && defect_key.is_none() {
                return Err(CliError::Usage(
                    "mark-resolved requires --reflection-id and/or --defect-key".to_owned(),
                ));
            }
            let mut params = json!({
                "resolved_by_commit": commit,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(rid) = reflection_id {
                    obj.insert("reflection_id".to_owned(), Value::String(rid));
                }
                if let Some(dk) = defect_key {
                    obj.insert("defect_key".to_owned(), Value::String(dk));
                }
                if let Some(ts) = resolved_at_ms {
                    obj.insert("resolved_at_ms".to_owned(), json!(ts));
                }
            }
            let val = client.call("telemetry.mark_resolved", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!(
                    "marked resolved: records={} findings={} resolved_at_ms={}",
                    val.get("updated_records")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    val.get("updated_findings")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    val.get("resolved_at_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
            }
        }
        TelemetryCommands::VerifyOutcomes {
            project,
            no_persist,
        } => {
            let mut params = json!({ "persist": !no_persist });
            if let Some(obj) = params.as_object_mut()
                && let Some(p) = project
            {
                obj.insert("project".to_owned(), Value::String(p));
            }
            let val = client.call("telemetry.verify_outcomes", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(report) = val
                .get("report")
                .cloned()
                .and_then(|v| serde_json::from_value::<OutcomeVerificationReport>(v).ok())
            {
                println!(
                    "total_defects={} unresolved={} resolved={} verified_non_recurring={} recurred={} awaiting={}",
                    report.total_defects,
                    report.unresolved_defects,
                    report.resolved_defects,
                    report.verified_non_recurring,
                    report.recurred_defects,
                    report.awaiting_verification,
                );
                for o in &report.outcomes {
                    println!(
                        "  {}	status={}	commit={}	post_fix_sessions={}	recurrences={}",
                        o.defect_key,
                        o.status,
                        o.resolved_by_commit.as_deref().unwrap_or("-"),
                        o.post_fix_sessions,
                        o.recurrence_count,
                    );
                }
            } else {
                print_json(&val)?;
            }
        }
        TelemetryCommands::ScheduleSynthesis {
            expression,
            project,
            swarm,
            max_runs,
            disable,
        } => {
            let mut params = json!({ "enabled": !disable });
            if let Some(obj) = params.as_object_mut() {
                if let Some(expr) = expression {
                    obj.insert("expression".to_owned(), Value::String(expr));
                }
                if let Some(p) = project {
                    obj.insert("project".to_owned(), Value::String(p));
                }
                if let Some(sw) = swarm {
                    obj.insert("swarm_id".to_owned(), Value::String(sw));
                }
                if let Some(n) = max_runs {
                    obj.insert("max_runs".to_owned(), json!(n));
                }
            }
            let val = client.call("telemetry.schedule_synthesis", params).await?;
            if json_out {
                print_json(&val)?;
            } else if disable {
                println!("scheduled synthesis disabled");
            } else if let Some(sched) = val
                .get("schedule")
                .cloned()
                .and_then(|v| serde_json::from_value::<ScheduleInfo>(v).ok())
            {
                println!(
                    "scheduled synthesis id={} next_fire_at_ms={}",
                    sched.id,
                    sched
                        .next_fire_at_ms
                        .map(|ms| ms.to_string())
                        .unwrap_or_else(|| "-".to_owned()),
                );
            } else {
                print_json(&val)?;
            }
        }
        TelemetryCommands::Calibrate {
            project,
            since_ms,
            min_samples,
        } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(p) = project {
                    obj.insert("project".to_owned(), Value::String(p));
                }
                if let Some(since) = since_ms {
                    obj.insert("since_ms".to_owned(), json!(since));
                }
                if let Some(n) = min_samples {
                    obj.insert("min_samples".to_owned(), json!(n));
                }
            }
            let val = client.call("telemetry.calibrate", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(report) = val
                .get("calibration")
                .cloned()
                .and_then(|v| serde_json::from_value::<TelemetryCalibrationReport>(v).ok())
            {
                print_calibration_report(&report);
            } else {
                print_json(&val)?;
            }
        }
        TelemetryCommands::Contrast(contrast_args) => {
            return run_telemetry_contrast_offline(contrast_args, json_out);
        }
    }
    Ok(())
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    v.map(|n| format!("{n}ms"))
        .unwrap_or_else(|| "TBD, measure first".to_owned())
}

fn fmt_opt_ratio(v: Option<f64>) -> String {
    v.map(|n| format!("{n:.3}"))
        .unwrap_or_else(|| "TBD, measure first".to_owned())
}

fn print_calibration_report(report: &TelemetryCalibrationReport) {
    println!(
        "sessions={} min_samples_required={} sufficient_samples={}",
        report.total_unique_sessions, report.min_samples_required, report.sufficient_samples,
    );
    println!(
        "turn_duration_ms (n={}): p50={} p90={} p95={} p99={}",
        report.turn_duration_ms.sample_count,
        fmt_opt_u64(report.turn_duration_ms.p50_ms),
        fmt_opt_u64(report.turn_duration_ms.p90_ms),
        fmt_opt_u64(report.turn_duration_ms.p95_ms),
        fmt_opt_u64(report.turn_duration_ms.p99_ms),
    );
    println!(
        "session_wall_ms (n={}): p50={} p90={} p95={} p99={}",
        report.session_wall_ms.sample_count,
        fmt_opt_u64(report.session_wall_ms.p50_ms),
        fmt_opt_u64(report.session_wall_ms.p90_ms),
        fmt_opt_u64(report.session_wall_ms.p95_ms),
        fmt_opt_u64(report.session_wall_ms.p99_ms),
    );
    println!("bash_duration_ms: {}", report.bash_duration_status);
    println!(
        "cache_hit_ratio (n={}): p50={} p10={} p90={} mean={}",
        report.cache_hit_ratio.sample_count,
        fmt_opt_ratio(report.cache_hit_ratio.p50),
        fmt_opt_ratio(report.cache_hit_ratio.p10),
        fmt_opt_ratio(report.cache_hit_ratio.p90),
        fmt_opt_ratio(report.cache_hit_ratio.mean),
    );
    println!(
        "tool_error_rate (sessions={} calls={} errors={}): overall={} p50={} p90={} p95={} p99={}",
        report.tool_error_rate.sessions_with_tool_calls,
        report.tool_error_rate.total_tool_calls,
        report.tool_error_rate.total_tool_errors,
        fmt_opt_ratio(report.tool_error_rate.overall_error_rate),
        fmt_opt_ratio(report.tool_error_rate.p50),
        fmt_opt_ratio(report.tool_error_rate.p90),
        fmt_opt_ratio(report.tool_error_rate.p95),
        fmt_opt_ratio(report.tool_error_rate.p99),
    );
    if !report.recommendations.is_empty() {
        println!("recommendations:");
        for rec in &report.recommendations {
            let val_str = rec
                .recommended_value
                .map(|v| {
                    if rec.unit == "ratio" {
                        format!("{v:.3}")
                    } else {
                        format!("{v:.0}{}", rec.unit)
                    }
                })
                .unwrap_or_else(|| rec.status.clone());
            println!(
                "  {}\tvalue={}\tstatus={}\trationale={}",
                rec.metric, val_str, rec.status, rec.rationale
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct WrapperCli {
        #[command(flatten)]
        telemetry: TelemetryArgs,
    }

    #[test]
    fn telemetry_calibrate_cli_parses_flags_and_global_json() {
        let parsed = WrapperCli::try_parse_from([
            "telemetry",
            "calibrate",
            "--project",
            "epsilon",
            "--since-ms",
            "1000",
            "--min-samples",
            "12",
            "--json",
        ])
        .expect("parse calibrate args");
        assert!(parsed.telemetry.json);
        match parsed.telemetry.command {
            TelemetryCommands::Calibrate {
                project,
                since_ms,
                min_samples,
            } => {
                assert_eq!(project.as_deref(), Some("epsilon"));
                assert_eq!(since_ms, Some(1000));
                assert_eq!(min_samples, Some(12));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let bare = WrapperCli::try_parse_from(["telemetry", "calibrate"])
            .expect("parse bare calibrate args");
        assert!(!bare.telemetry.json);
        assert!(matches!(
            bare.telemetry.command,
            TelemetryCommands::Calibrate {
                project: None,
                since_ms: None,
                min_samples: None
            }
        ));
    }
}

#[cfg(test)]
mod contrast_tests {
    use super::*;

    const TRIAL: &str = r#"{
        "schema_version":1, "trial_id":"paired", "description":null,
        "budgets":{"max_cost_micros":null},
        "baseline":{
            "arm_id":"base", "evidence_kind":"source_isolated", "source_isolated":true,
            "provenance_ref":"git:base", "requests":null, "cost_micros":0,
            "primary":[{"case_id":"probe","outcome":"fail"}],
            "controls":[{"case_id":"safety","outcome":"pass"}]
        },
        "candidates":[{
            "arm_id":"fix", "evidence_kind":"source_isolated", "source_isolated":true,
            "provenance_ref":"git:fix", "tokens":null, "cost_micros":1,
            "primary":[{"case_id":"probe","outcome":"pass"}],
            "controls":[{"case_id":"safety","outcome":"pass","detail":null}]
        }]
    }"#;

    #[test]
    fn contrast_preserves_defaults_and_optional_nulls() {
        let (rendered, err) =
            evaluate_contrast_reader(TRIAL.as_bytes(), true, false, true).unwrap();
        assert!(err.is_none());
        let report: ContrastReport = serde_json::from_str(&rendered).unwrap();
        assert!(matches!(
            report.decision,
            ContrastDecision::Adopt {
                mandatory_controls_passed: 1,
                ..
            }
        ));
    }

    #[test]
    fn contrast_rejects_positional_records_and_object_variants() {
        let mut trial: Value = serde_json::from_str(TRIAL).unwrap();
        trial["controls_spec"] = json!([]);
        let base = &trial["baseline"];
        let fix = &trial["candidates"][0];
        let positional_arm = |arm: &Value| {
            json!([
                arm["arm_id"],
                arm["evidence_kind"],
                arm["source_isolated"],
                arm["provenance_ref"],
                arm["requests"],
                arm["tokens"],
                arm["cost_micros"],
                false,
                arm["primary"],
                arm["controls"]
            ])
        };
        for (path, replacement) in [
            ("", json!([1, "paired", null, [], {}, base, [fix]])),
            ("/budgets", json!([])),
            ("/controls_spec", json!([["safety", true]])),
            ("/baseline", positional_arm(base)),
            ("/candidates/0", positional_arm(fix)),
            ("/baseline/primary/0", json!(["probe", "fail"])),
            ("/candidates/0/controls/0", json!(["safety", "pass"])),
            ("/baseline/evidence_kind", json!({"source_isolated":null})),
            (
                "/candidates/0/evidence_kind",
                json!({"source_isolated":null}),
            ),
            ("/baseline/primary/0/outcome", json!({"fail":null})),
            ("/candidates/0/primary/0/outcome", json!({"pass":null})),
            ("/candidates/0/controls/0/outcome", json!({"pass":null})),
        ] {
            let mut input = trial.clone();
            *input.pointer_mut(path).unwrap() = replacement;
            let raw = serde_json::to_vec(&input).unwrap();
            assert!(
                evaluate_contrast_reader(raw.as_slice(), true, false, true).is_err(),
                "{input}"
            );
        }
    }

    #[test]
    fn contrast_rejects_duplicate_fields_before_projection() {
        for (field, duplicate) in [
            (
                r#""max_cost_micros":null"#,
                r#""max_cost_micros":0,"max_cost_micros":null"#,
            ),
            (r#""tokens":null"#, r#""tokens":null,"toke\u006es":1"#),
            (r#""detail":null"#, r#""detail":null,"detail":"ok""#),
            (
                r#""outcome":"pass""#,
                r#""outcome":"fail","outcome":"pass""#,
            ),
        ] {
            let raw = TRIAL.replacen(field, duplicate, 1);
            assert_ne!(raw, TRIAL);
            assert!(
                evaluate_contrast_reader(raw.as_bytes(), true, false, true).is_err(),
                "{field}"
            );
        }
    }
}
