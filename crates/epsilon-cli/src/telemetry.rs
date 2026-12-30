//! `epsilon telemetry` CLI subcommands for `[D79]` / `[D82]` Two-Speed Self-Reflection:
//! zero-token `sessions` and `status`.

use clap::{Args, Subcommand};
use epsilon_daemon::RpcClient;
use epsilon_proto::SessionMetrics;
use epsilon_proto::reflection::TelemetryStatus;
use serde_json::json;

use crate::commands::{CliResult, print_json};

/// Arguments for `epsilon telemetry`.
#[derive(Debug, Args)]
pub struct TelemetryArgs {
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
        /// Filter by swarm id.
        #[arg(long, value_name = "SWARM_ID")]
        swarm: Option<String>,
        /// Filter by exact session id.
        #[arg(long, value_name = "SESSION_ID")]
        session: Option<String>,
        /// Show only anomalous sessions.
        #[arg(long)]
        anomalous: bool,
        /// Maximum number of recent records to return (1..=1000).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Show zero-token telemetry & reflection health status.
    Status {
        /// Filter by registered project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
    },
}

/// Dispatch `epsilon telemetry <subcommand>` over daemon JSON-RPC.
pub async fn run_telemetry_command(
    client: &RpcClient,
    args: TelemetryArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.command {
        TelemetryCommands::Sessions {
            project,
            swarm,
            session,
            anomalous,
            limit,
        } => {
            let mut params = json!({});
            if let Some(p) = project {
                params["project"] = json!(p);
            }
            if let Some(sw) = swarm {
                params["swarm_id"] = json!(sw);
            }
            if let Some(sid) = session {
                params["session_id"] = json!(sid);
            }
            if anomalous {
                params["anomalous_only"] = json!(true);
            }
            if let Some(n) = limit {
                params["limit"] = json!(n);
            }
            let res = client.call("telemetry.sessions", params).await?;
            if json_out {
                print_json(&res)?;
                return Ok(());
            }
            let sessions: Vec<SessionMetrics> = serde_json::from_value(res["sessions"].clone())?;
            if sessions.is_empty() {
                println!("No session telemetry records found.");
                return Ok(());
            }
            for m in &sessions {
                let proj = m.project.as_ref().map(|p| p.as_str()).unwrap_or("-");
                println!(
                    "{}  proj={}  outcome={}  turns={}  tools={}  errs={}  rep_fail={}  sleep={}  cache={:.0}%  tokens={}  wall={}ms",
                    m.session_id,
                    proj,
                    m.outcome.as_str(),
                    m.turns,
                    m.tool_calls,
                    m.tool_errors,
                    m.repeated_failed_cmds,
                    m.sleep_calls,
                    m.cache_hit_ratio * 100.0,
                    m.total_tokens,
                    m.wall_ms,
                );
            }
        }
        TelemetryCommands::Status { project } => {
            let params = match project {
                Some(p) => json!({ "project": p }),
                None => json!({}),
            };
            let res = client.call("telemetry.status", params).await?;
            if json_out {
                print_json(&res)?;
                return Ok(());
            }
            let status: TelemetryStatus = serde_json::from_value(res["status"].clone())?;
            println!("Telemetry & reflection status:");
            println!(
                "  Auto-reflection:     {} (in-flight reflectors: {})",
                if status.auto_reflection_enabled {
                    "enabled"
                } else {
                    "disabled"
                },
                status.in_flight_reflectors
            );
            println!(
                "  Sessions audited:    {} ({} anomalous)",
                status.total_unique_sessions_audited, status.anomalous_sessions
            );
            println!(
                "  Totals:              tool_errors={} repeated_failed_cmds={} sleep_calls={}",
                status.total_tool_errors,
                status.total_repeated_failed_cmds,
                status.total_sleep_calls
            );
            if let Some(ratio) = status.avg_cache_hit_ratio {
                println!("  Avg cache hit ratio: {:.1}%", ratio * 100.0);
            }
            if !status.project_policies.is_empty() {
                println!("  Project policies:");
                for (slug, policy) in &status.project_policies {
                    println!("    {slug}: {policy}");
                }
            }
        }
    }
    Ok(())
}
