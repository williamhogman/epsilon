//! `epsilon telemetry` CLI subcommands for `[D79]` Two-Speed Self-Reflection:
//! zero-token `sessions`, `reflections`, `record`, and deterministic cross-session `synthesize`.

use std::str::FromStr;

use clap::{Args, Subcommand};
use epsilon_daemon::RpcClient;
use epsilon_proto::{
    ReflectionFinding, ReflectionRecord, ReflectionStatus, SessionMetrics, SynthesisDigest,
};
use serde_json::{Value, json};

use crate::commands::{CliError, CliResult, ENV_EPSILON_SESSION, non_empty_env_string, print_json};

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
    /// Record a post-session reflection outcome (`nothing_notable` emits zero Cards; `defects_found` routes `[D78]` Cards).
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
        /// Target swarm ID for `[D78]` Card emission on `defects_found`.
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
    }
    Ok(())
}
