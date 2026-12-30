//! Full CLI argument parser and command dispatcher for `epsilon` (ADRs 0003..0010, 0014, 0016, 0017).

mod args;
mod board_routing;
mod board_v2;
mod compute;
pub mod coord;
mod daemon;
mod models;
pub mod pair;
mod patch;
mod release;
pub mod service;
mod session;
mod setup;
pub mod show;
mod swarm;
mod transfer;
mod tui_web;

#[cfg(test)]
mod tests_cli;
#[cfg(test)]
mod tests_runtime;

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use epsilon_proto::{DirenvMode, SessionId, SwarmId};
use epsilon_web::WebServerError;
use serde_json::{Value, json};
use thiserror::Error;

pub use self::args::*;
pub use self::swarm::{
    DEFAULT_SWARM_WAIT_TIMEOUT_MS, SwarmWaitMemberStatus, SwarmWaitResult, await_swarm_members,
    format_swarm_tree, format_swarm_wait_result,
};
pub use crate::connect::{
    ENV_EPSILON_AGENT, ENV_EPSILON_DIRENV, ENV_EPSILON_IROH_PORT, ENV_EPSILON_IROH_RELAY,
    ENV_EPSILON_NODE, ENV_EPSILON_SESSION, ENV_EPSILON_SWARM,
};

use self::board_v2::run_board_v2_command;
use self::compute::run_compute_command;
use self::coord::run_coord_command;
use self::daemon::run_daemon_command;
use self::models::run_models_command;
use self::pair::run_pair_command;
use self::patch::run_patch_command;
use self::release::run_release_command;
use self::session::{run_mcp_command, run_schedule_command, run_session_command, run_task_command};
use self::setup::{run_doctor_command, run_init_command, run_setup_command};
use self::show::{run_artifact_command, run_show_command};
use self::swarm::{run_project_command, run_swarm_command, run_user_agent_command};
use self::transfer::{run_cp_command, run_git_sync_command};
use self::tui_web::{
    run_attach_command, run_prompt_command, run_ssh_tui_command, run_tui_command, run_web_command,
};
use crate::connect::{ConnectError, DaemonEndpoints};
use crate::patch::PatchError;
use crate::read::ReadError;
use crate::ssh::SshError;
use crate::transport::{DaemonTransport, format_rpc_client_error};

/// Environment variable overriding the default Gemini model for `epsilon daemon` (`[D37]`).
pub const ENV_EPSILON_MODEL: &str = "EPSILON_MODEL";

/// Top-level CLI error surfaced with a deterministic non-zero exit code (`PR-08`).
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),

    /// The command already emitted the complete failure result as JSON on stdout.
    #[error("{0}")]
    ReportedJson(String),

    /// A headless prompt was explicitly cancelled before completing (`CLI-02`).
    #[error("{0}")]
    Cancelled(String),

    #[error("{0}")]
    Mesh(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("{0}")]
    Connect(#[from] ConnectError),

    #[error("{0}")]
    Ssh(#[from] SshError),

    #[error("{0}")]
    Daemon(#[from] epsilon_daemon::DaemonError),

    #[error("{}", format_rpc_client_error(.0))]
    Rpc(#[from] epsilon_daemon::RpcClientError),

    #[error("{0}")]
    Transport(#[from] epsilon_tui::TransportError),

    #[error("{0}")]
    Runner(#[from] epsilon_tui::RunnerError),

    #[error("{0}")]
    Web(#[from] WebServerError),

    #[error("{0}")]
    Patch(#[from] PatchError),

    #[error("{0}")]
    Read(#[from] ReadError),

    #[error("{0}")]
    Core(#[from] epsilon_core::CoreError),

    #[error("{0}")]
    Bus(#[from] epsilon_bus::BusError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{message}")]
    ExitCode { code: u8, message: String },
}

impl CliError {
    /// Deterministic process exit code (`1` by default, or exact `2`/`3`/`4` for `epsilon show`).
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::ExitCode { code, .. } => *code,
            _ => 1,
        }
    }
}

/// Convenience result alias for CLI execution.
pub type CliResult<T> = Result<T, CliError>;

/// Parse arguments and execute the requested `epsilon` command over the unified [`DaemonTransport`].
pub async fn run_cli(cli: Cli) -> CliResult<()> {
    let endpoints = DaemonEndpoints::resolve(cli.home.as_deref(), cli.sock.as_deref());
    let autostart = !cli.no_autostart;
    let json_out = cli.json;
    let ssh_key = cli.ssh_key.clone();
    let transport = DaemonTransport::resolve(&cli, endpoints.clone(), autostart)?;

    if cli.swarm.is_some() && cli.command.is_some() {
        return Err(CliError::Usage(
            "top-level `--swarm` attaches the interactive TUI to a swarm; pass `--swarm <id>` after the subcommand instead (or run `epsilon --swarm <id>`)"
                .to_owned(),
        ));
    }

    match cli.command {
        None => {
            let offer_inline_setup = cli.swarm.is_none();
            run_tui_command(
                transport,
                TuiArgs {
                    swarm: cli.swarm,
                    ..TuiArgs::default()
                },
                offer_inline_setup,
            )
            .await
        }
        Some(Commands::Setup(args)) => {
            transport.require_local("setup")?;
            run_setup_command(&endpoints, args, json_out).await
        }
        Some(Commands::Doctor(args)) => {
            transport.require_local("doctor")?;
            run_doctor_command(&endpoints, args, json_out).await
        }
        Some(Commands::Init(args)) => {
            transport.require_local("init")?;
            run_init_command(&endpoints, autostart, args, json_out).await
        }
        Some(Commands::Status(args)) if args.doctor => {
            transport.require_local("status --doctor")?;
            run_doctor_command(&endpoints, DoctorArgs {}, json_out).await
        }
        Some(Commands::Status(args)) if args.digest => {
            let conn = transport.connect().await?;
            crate::agent::run_digest_command(
                conn.client(),
                crate::agent::DigestArgs::default(),
                json_out,
            )
            .await
        }
        Some(Commands::Status(args)) => {
            let conn = transport.connect().await?;
            crate::status::run_status_command(&conn, args, json_out).await
        }
        Some(Commands::Tui(args)) => {
            let res = run_tui_command(transport, args, false).await;
            if res.is_ok() {
                emit_deprecated_alias_note("tui", "epsilon", json_out);
            }
            res
        }
        Some(Commands::Web(args)) => run_web_command(&transport, args, json_out).await,
        Some(Commands::Daemon(mut args)) => {
            match args.action.take() {
                Some(DaemonAction::Models(models_args)) => {
                    daemon::reject_daemon_serve_flags(&args, "epsilon daemon models")?;
                    let conn = transport.connect().await?;
                    return run_models_command(conn.client(), models_args, json_out).await;
                }
                Some(DaemonAction::Gc(gc_args)) => {
                    daemon::reject_daemon_serve_flags(&args, "epsilon daemon gc")?;
                    let conn = transport
                        .connect()
                        .await
                        .map_err(|err| show::show_exit_4(err.to_string()))?;
                    return run_artifact_command(
                        conn.client(),
                        show::ArtifactArgs {
                            command: show::ArtifactCommands::Gc {
                                dry_run: gc_args.dry_run,
                            },
                        },
                        json_out,
                    )
                    .await;
                }
                Some(DaemonAction::Attach(attach_args)) => {
                    daemon::reject_daemon_serve_flags(&args, "epsilon daemon _attach")?;
                    transport.require_local("daemon _attach")?;
                    return run_attach_command(&endpoints, attach_args).await;
                }
                Some(DaemonAction::Status(_)) if transport.is_remote_target() => {
                    daemon::reject_daemon_serve_flags(&args, "epsilon daemon status")?;
                    let conn = transport.connect().await?;
                    let info = conn.client().call("daemon.info", json!({})).await?;
                    if json_out {
                        print_json(&info)?;
                    } else {
                        let summary = crate::status::DaemonInfoSummary::from_value(&info);
                        let target_tag = conn
                            .remote_label()
                            .map(|l| format!(" [node={l}]"))
                            .unwrap_or_default();
                        println!(
                            "daemon{target_tag} pid={} model={} relay={} turns={} tasks={} sessions={} swarms={}",
                            summary.pid,
                            summary.default_model,
                            summary.iroh_relay_mode,
                            summary.active_turns,
                            summary.running_tasks,
                            summary.sessions_count,
                            summary.swarms_count,
                        );
                    }
                    return Ok(());
                }
                other => {
                    args.action = other;
                }
            }
            if !matches!(args.action, Some(DaemonAction::Status(_))) {
                transport.require_local("daemon")?;
            }
            run_daemon_command(&endpoints, cli.sock.as_deref(), args, json_out).await
        }
        Some(Commands::Attach(args)) => {
            transport.require_local("attach")?;
            run_attach_command(&endpoints, args).await
        }
        Some(Commands::Ssh(args)) => {
            transport.require_local("ssh")?;
            run_ssh_tui_command(args, ssh_key.as_deref()).await
        }
        Some(Commands::Run(args)) => {
            let res = run_prompt_command(&transport, args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note("run", "epsilon send", json_out);
            }
            res
        }
        Some(Commands::Node(node_args)) => {
            run_node_command(
                &transport,
                &endpoints,
                autostart,
                ssh_key.as_deref(),
                node_args,
                json_out,
            )
            .await
        }
        Some(Commands::Send(args)) => {
            let conn = transport.connect().await?;
            crate::agent::run_send_command(conn.client(), args, json_out).await
        }
        Some(Commands::Tree(args)) => {
            let conn = transport.connect().await?;
            crate::agent::run_tree_command(conn.client(), args, json_out).await
        }
        Some(Commands::Spawn(args)) => {
            let conn = transport.connect().await?;
            crate::agent::run_spawn_command(conn.client(), conn.is_remote(), args, json_out).await
        }
        Some(Commands::Digest(args)) => {
            let conn = transport.connect().await?;
            crate::agent::run_digest_command(conn.client(), args, json_out).await
        }
        Some(Commands::Agent(args)) => {
            let conn = transport.connect().await?;
            crate::agent::run_agent_command(conn.client(), conn.is_remote(), args, json_out).await
        }
        Some(Commands::Session(args)) => {
            let conn = transport.connect().await?;
            let res = run_session_command(conn.client(), args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note(
                    "session",
                    "epsilon agent {list,get,branches,compact}",
                    json_out,
                );
            }
            res
        }
        Some(Commands::Project(ProjectArgs {
            command: ProjectCommands::Init(init_args),
        })) => run_init_command(&endpoints, autostart, init_args, json_out).await,
        Some(Commands::Project(args)) => {
            let conn = transport.connect().await?;
            run_project_command(conn.client(), conn.is_remote(), args, json_out).await
        }
        Some(Commands::Swarm(args)) => {
            if transport.is_remote_target()
                && matches!(
                    args.command,
                    SwarmCommands::Create {
                        repo: None,
                        project: None,
                        ..
                    }
                )
            {
                return Err(CliError::Usage(
                    "remote `swarm create` requires an explicit remote `--repo <path>` (or `--project <slug>`)"
                        .to_owned(),
                ));
            }
            let conn = transport.connect().await?;
            let res = run_swarm_command(conn.client(), conn.is_remote(), args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note(
                    "swarm",
                    "epsilon tree | epsilon spawn --parent | epsilon send",
                    json_out,
                );
            }
            res
        }
        Some(Commands::UserAgent(args)) => {
            let conn = transport.connect().await?;
            let res = run_user_agent_command(conn.client(), args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note(
                    "cos",
                    "epsilon send / | epsilon digest | epsilon agent",
                    json_out,
                );
            }
            res
        }
        Some(Commands::Board(args)) => {
            let conn = transport.connect().await?;
            run_board_v2_command(conn.client(), args, json_out).await
        }
        Some(Commands::Card(args)) => {
            let conn = transport.connect().await?;
            crate::card::run_card_command(conn.client(), conn.remote_label(), args, json_out).await
        }
        Some(Commands::Task(args)) => {
            let conn = transport.connect().await?;
            run_task_command(conn.client(), conn.is_remote(), args, json_out).await
        }
        Some(Commands::Schedule(args)) => {
            let conn = transport.connect().await?;
            run_schedule_command(conn.client(), args, json_out).await
        }
        Some(Commands::Mcp(args)) => {
            let conn = transport.connect().await?;
            run_mcp_command(conn.client(), conn.is_remote(), args, json_out).await
        }
        Some(Commands::Compute(args)) => {
            let res = run_compute_dispatch(&transport, &endpoints, args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note("compute", "epsilon node compute", json_out);
            }
            res
        }
        Some(Commands::Models(args)) => {
            let conn = transport.connect().await?;
            let res = run_models_command(conn.client(), args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note("models", "epsilon daemon models", json_out);
            }
            res
        }
        Some(Commands::Show(args)) => {
            let conn = transport
                .connect()
                .await
                .map_err(|err| show::show_exit_4(err.to_string()))?;
            run_show_command(conn.client(), args, json_out).await
        }
        Some(Commands::Artifact(args)) => {
            let replacement = if matches!(args.command, show::ArtifactCommands::Gc { .. }) {
                "epsilon daemon gc"
            } else {
                "epsilon show"
            };
            let conn = transport
                .connect()
                .await
                .map_err(|err| show::show_exit_4(err.to_string()))?;
            let res = run_artifact_command(conn.client(), args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note("artifact", replacement, json_out);
            }
            res
        }
        Some(Commands::Patch(args)) => {
            transport.require_local("patch")?;
            run_patch_command(args, json_out)
        }
        Some(Commands::Read(args)) => {
            transport.require_local("read")?;
            crate::read::run_read_command(args, json_out)?;
            Ok(())
        }
        Some(Commands::Cp(args)) => {
            let res = run_cp_command(&transport, args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note("cp", "epsilon node cp", json_out);
            }
            res
        }
        Some(Commands::GitSync(args)) => {
            let res = run_git_sync_command(&transport, args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note("git-sync", "epsilon node sync", json_out);
            }
            res
        }
        Some(Commands::Bootstrap(args)) => {
            crate::mesh::run_bootstrap(
                &transport,
                &endpoints,
                autostart,
                ssh_key.as_deref(),
                args,
                json_out,
            )
            .await
        }
        Some(Commands::Pair(args)) => {
            transport.require_local("pair")?;
            run_pair_command(&endpoints, autostart, ssh_key.as_deref(), args, json_out).await
        }
        Some(Commands::Coord(args)) => {
            let res = run_coord_command(args).await;
            if res.is_ok() {
                emit_deprecated_alias_note("coord", "epsilon node coord", json_out);
            }
            res
        }
        Some(Commands::Mesh(args)) => {
            let res = crate::mesh::run_mesh(
                &transport,
                &endpoints,
                autostart,
                ssh_key.as_deref(),
                args,
                json_out,
            )
            .await;
            if res.is_ok() {
                emit_deprecated_alias_note(
                    "mesh",
                    "epsilon node {list,status,init,invite,join,revoke,relay,bootstrap}",
                    json_out,
                );
            }
            res
        }
        Some(Commands::Policy(args)) => {
            let res = crate::policy_inbox::run_policy_command(&transport, args, json_out).await;
            if res.is_ok() {
                emit_deprecated_alias_note("policy", "epsilon node policy", json_out);
            }
            res
        }
        Some(Commands::Inbox(args)) => {
            crate::policy_inbox::run_inbox_command(&transport, args, json_out).await
        }
        Some(Commands::Telemetry(args)) => {
            let conn = transport.connect().await?;
            crate::telemetry::run_telemetry_command(conn.client(), args, json_out).await
        }
        Some(Commands::Release(args)) => {
            transport.require_local("release")?;
            run_release_command(args, json_out)
        }
    }
}

async fn run_compute_dispatch(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    args: ComputeArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.command {
        ComputeCommands::Init { path, force } => {
            transport.require_local("compute init")?;
            compute::run_compute_init_command(endpoints, path, force, json_out)
        }
        _ => {
            let conn = transport.connect().await?;
            run_compute_command(conn.client(), endpoints, args, json_out).await
        }
    }
}

async fn run_node_command(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    ssh_key: Option<&Path>,
    args: NodeArgs,
    json_out: bool,
) -> CliResult<()> {
    use crate::mesh::{MeshArgs, MeshCommands};
    let command = match args.command {
        NodeCommands::List(cmd) => MeshCommands::List(cmd),
        NodeCommands::Status(cmd) => MeshCommands::Status(cmd),
        NodeCommands::Init(cmd) => MeshCommands::Init(cmd),
        NodeCommands::Invite(cmd) => MeshCommands::Invite(cmd),
        NodeCommands::Join(cmd) => MeshCommands::Join(cmd),
        NodeCommands::Pair(cmd) => MeshCommands::Pair(cmd),
        NodeCommands::Revoke(cmd) => MeshCommands::Revoke(cmd),
        NodeCommands::Relay(cmd) => MeshCommands::Relay(cmd),
        NodeCommands::Bootstrap(cmd) => {
            return crate::mesh::run_bootstrap(
                transport, endpoints, autostart, ssh_key, cmd, json_out,
            )
            .await;
        }
        NodeCommands::Policy(cmd) => {
            return crate::policy_inbox::run_policy_command(transport, cmd, json_out).await;
        }
        NodeCommands::Cp(cmd) => return run_cp_command(transport, cmd, json_out).await,
        NodeCommands::Sync(cmd) => return run_git_sync_command(transport, cmd, json_out).await,
        NodeCommands::Compute(cmd) => {
            return run_compute_dispatch(transport, endpoints, cmd, json_out).await;
        }
        NodeCommands::Coord(cmd) => return run_coord_command(cmd).await,
    };
    crate::mesh::run_mesh(
        transport,
        endpoints,
        autostart,
        ssh_key,
        MeshArgs { command },
        json_out,
    )
    .await
}

/// Parse a positive duration in integer milliseconds (`"5000"`) or humantime (`"500ms"`, `"10s"`,
/// `"5m"`, `"2h"`, `"1d"`, or compound `"1m30s"`), failing closed on invalid or zero input (`PR-08`).
pub fn parse_duration_ms(raw: &str) -> CliResult<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage("duration must not be empty".to_owned()));
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let ms: u64 = trimmed
            .parse()
            .map_err(|_| CliError::Usage(format!("duration '{raw}' overflows u64 milliseconds")))?;
        if ms == 0 {
            return Err(CliError::Usage(
                "duration must be greater than 0ms".to_owned(),
            ));
        }
        return Ok(ms);
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut total_ms: u64 = 0;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(CliError::Usage(format!(
                "invalid duration '{raw}' (expected integer ms or humantime such as 500ms, 10s, 5m, 1h30m)"
            )));
        }
        let value: u64 = trimmed[num_start..i]
            .parse()
            .map_err(|_| CliError::Usage(format!("duration '{raw}' overflows u64")))?;

        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &trimmed[unit_start..i];
        let multiplier: u64 = match unit {
            "ms" => 1,
            "s" | "sec" | "secs" => 1_000,
            "m" | "min" | "mins" => 60_000,
            "h" | "hr" | "hrs" => 3_600_000,
            "d" | "day" | "days" => 86_400_000,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown duration unit '{other}' in '{raw}' (expected ms, s, m, h, d)"
                )));
            }
        };

        let part = value
            .checked_mul(multiplier)
            .ok_or_else(|| CliError::Usage(format!("duration '{raw}' overflows u64")))?;
        total_ms = total_ms
            .checked_add(part)
            .ok_or_else(|| CliError::Usage(format!("duration '{raw}' overflows u64")))?;
    }

    if total_ms == 0 {
        return Err(CliError::Usage(
            "duration must be greater than 0ms".to_owned(),
        ));
    }
    Ok(total_ms)
}

fn bool_toggle_pair(enable: bool, disable: bool) -> Option<bool> {
    if enable {
        Some(true)
    } else if disable {
        Some(false)
    } else {
        None
    }
}

// -----------------------------------------------------------------------------
// Shared CLI helpers
// -----------------------------------------------------------------------------

fn resolve_local_workspace(path: Option<&Path>) -> CliResult<String> {
    let candidate = match path {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => std::env::current_dir()?.join(p),
        None => std::env::current_dir()?,
    };
    let resolved = fs::canonicalize(&candidate).unwrap_or(candidate);
    Ok(resolved.to_string_lossy().into_owned())
}

fn resolve_mcp_workspace_path(is_remote: bool, cwd: Option<&Path>) -> CliResult<Option<String>> {
    if is_remote {
        return Ok(cwd.map(|p| p.to_string_lossy().into_owned()));
    }
    Ok(cwd
        .map(|p| resolve_local_workspace(Some(p)))
        .transpose()?
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        }))
}

pub(crate) fn resolve_swarm_id(cli_swarm: Option<String>) -> CliResult<SwarmId> {
    cli_swarm
        .or_else(|| non_empty_env_string(ENV_EPSILON_SWARM))
        .map(SwarmId::from)
        .ok_or_else(|| {
            CliError::Usage(
                "missing swarm ID: pass `--swarm <id>` or set `$EPSILON_SWARM`".to_owned(),
            )
        })
}

fn resolve_session_id(cli_session: Option<String>) -> CliResult<SessionId> {
    cli_session
        .or_else(|| non_empty_env_string(ENV_EPSILON_SESSION))
        .map(SessionId::from)
        .ok_or_else(|| {
            CliError::Usage(
                "missing session ID: pass `--session <id>` or set `$EPSILON_SESSION`".to_owned(),
            )
        })
}

pub(crate) fn resolve_requester_for_swarm(
    cli_requester: Option<String>,
    target_swarm: &SwarmId,
    env_swarm: Option<&str>,
    env_agent: Option<&str>,
) -> String {
    if let Some(explicit) = cli_requester {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    let same_swarm = env_swarm
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|s| s == target_swarm.as_str());
    if same_swarm && let Some(agent) = env_agent.map(str::trim).filter(|s| !s.is_empty()) {
        return agent.to_owned();
    }
    epsilon_core::COORDINATOR_NAME.to_owned()
}

fn resolve_requester(cli_requester: Option<String>, target_swarm: &SwarmId) -> String {
    resolve_requester_for_swarm(
        cli_requester,
        target_swarm,
        non_empty_env_string(ENV_EPSILON_SWARM).as_deref(),
        non_empty_env_string(ENV_EPSILON_AGENT).as_deref(),
    )
}

fn resolve_daemon_model_from(
    cli_model: Option<String>,
    env_model: Option<String>,
) -> Option<String> {
    cli_model.or(env_model)
}

fn resolve_daemon_model(cli_model: Option<String>) -> Option<String> {
    resolve_daemon_model_from(cli_model, non_empty_env_string(ENV_EPSILON_MODEL))
}

/// Parse an explicit `--iroh-relay` / `$EPSILON_IROH_RELAY` value fail-closed (`[D39]`, `[D8]`).
pub fn parse_iroh_relay_arg(raw: &str) -> CliResult<epsilon_bus::RelayConfig> {
    epsilon_bus::RelayConfig::from_cli_str(raw).map_err(|err| CliError::Usage(err.to_string()))
}

/// Pure deterministic resolution for live `epsilon daemon` relay mode:
/// explicit `--iroh-relay` > non-empty `$EPSILON_IROH_RELAY` > `RelayConfig::PublicDefault` (`[D39]`).
pub(crate) fn resolve_daemon_iroh_relay_from(
    cli_relay: Option<&str>,
    env_relay: Option<&str>,
) -> CliResult<epsilon_bus::RelayConfig> {
    if let Some(raw) = cli_relay {
        return parse_iroh_relay_arg(raw);
    }
    if let Some(raw) = env_relay.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_iroh_relay_arg(raw);
    }
    Ok(epsilon_bus::RelayConfig::PublicDefault)
}

fn resolve_daemon_iroh_relay(cli_relay: Option<&str>) -> CliResult<epsilon_bus::RelayConfig> {
    let env_relay = non_empty_env_string(ENV_EPSILON_IROH_RELAY);
    resolve_daemon_iroh_relay_from(cli_relay, env_relay.as_deref())
}

/// Pure deterministic resolution for `epsilon daemon upgrade` relay mode:
/// explicit `--iroh-relay` > non-empty `$EPSILON_IROH_RELAY` > running daemon `iroh_relay_mode` > `"public"`.
pub(crate) fn resolve_upgrade_iroh_relay_from(
    cli_relay: Option<&str>,
    env_relay: Option<&str>,
    running_daemon_mode: Option<&str>,
) -> CliResult<epsilon_bus::RelayConfig> {
    if let Some(raw) = cli_relay {
        return parse_iroh_relay_arg(raw);
    }
    if let Some(raw) = env_relay.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_iroh_relay_arg(raw);
    }
    if let Some(raw) = running_daemon_mode.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_iroh_relay_arg(raw);
    }
    Ok(epsilon_bus::RelayConfig::PublicDefault)
}

/// Pure deterministic resolution for live `epsilon daemon` `direnv` mode:
/// explicit `--direnv` > non-empty `$EPSILON_DIRENV` > `DirenvMode::Auto`.
pub(crate) fn resolve_daemon_direnv_mode_from(
    cli_mode: Option<DirenvMode>,
    env_mode: Option<&str>,
) -> CliResult<DirenvMode> {
    if let Some(mode) = cli_mode {
        return Ok(mode);
    }
    if let Some(raw) = env_mode.map(str::trim).filter(|s| !s.is_empty()) {
        return DirenvMode::parse(raw).map_err(CliError::Usage);
    }
    Ok(DirenvMode::Auto)
}

fn resolve_daemon_direnv_mode(cli_mode: Option<DirenvMode>) -> CliResult<DirenvMode> {
    let env_mode = non_empty_env_string(ENV_EPSILON_DIRENV);
    resolve_daemon_direnv_mode_from(cli_mode, env_mode.as_deref())
}

/// Pure deterministic resolution for `epsilon daemon upgrade` `direnv` mode:
/// explicit `--direnv` > non-empty `$EPSILON_DIRENV` > running daemon `direnv_mode` > `DirenvMode::Auto`.
pub(crate) fn resolve_upgrade_direnv_mode_from(
    cli_mode: Option<DirenvMode>,
    env_mode: Option<&str>,
    running_daemon_mode: Option<&str>,
) -> CliResult<DirenvMode> {
    if let Some(mode) = cli_mode {
        return Ok(mode);
    }
    if let Some(raw) = env_mode.map(str::trim).filter(|s| !s.is_empty()) {
        return DirenvMode::parse(raw).map_err(CliError::Usage);
    }
    if let Some(raw) = running_daemon_mode.map(str::trim).filter(|s| !s.is_empty()) {
        return DirenvMode::parse(raw).map_err(CliError::Usage);
    }
    Ok(DirenvMode::Auto)
}

/// Pure deterministic resolution for live `epsilon daemon` `iroh` UDP bind port:
/// explicit `--iroh-port` > non-empty `$EPSILON_IROH_PORT` > `None`.
pub(crate) fn resolve_daemon_iroh_port_from(
    cli_port: Option<u16>,
    env_port: Option<&str>,
) -> CliResult<Option<u16>> {
    if let Some(port) = cli_port {
        if port == 0 {
            return Err(CliError::Usage(
                "iroh port must be in 1..=65535 (0 is not allowed)".to_owned(),
            ));
        }
        return Ok(Some(port));
    }
    if let Some(raw) = env_port.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_nonzero_port_arg(raw)
            .map(Some)
            .map_err(CliError::Usage);
    }
    Ok(None)
}

fn resolve_daemon_iroh_port(cli_port: Option<u16>) -> CliResult<Option<u16>> {
    let env_port = non_empty_env_string(ENV_EPSILON_IROH_PORT);
    resolve_daemon_iroh_port_from(cli_port, env_port.as_deref())
}

/// Pure deterministic resolution for `epsilon daemon upgrade` `iroh` UDP bind port:
/// explicit `--iroh-port` > non-empty `$EPSILON_IROH_PORT` > running daemon `iroh_bind_port` > `None`.
pub(crate) fn resolve_upgrade_iroh_port_from(
    cli_port: Option<u16>,
    env_port: Option<&str>,
    running_daemon_port: Option<u16>,
) -> CliResult<Option<u16>> {
    if let Some(port) = cli_port {
        if port == 0 {
            return Err(CliError::Usage(
                "iroh port must be in 1..=65535 (0 is not allowed)".to_owned(),
            ));
        }
        return Ok(Some(port));
    }
    if let Some(raw) = env_port.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_nonzero_port_arg(raw)
            .map(Some)
            .map_err(CliError::Usage);
    }
    if let Some(port) = running_daemon_port {
        if port == 0 {
            return Err(CliError::Usage(
                "running daemon reported invalid iroh_bind_port 0 (expected 1..=65535)".to_owned(),
            ));
        }
        return Ok(Some(port));
    }
    Ok(None)
}

pub(crate) fn non_empty_env_string(var: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Environment variable suppressing deprecation notices for compatibility aliases (`cos`, `swarm`,
/// `session`).
pub const ENV_EPSILON_SUPPRESS_DEPRECATION: &str = "EPSILON_SUPPRESS_DEPRECATION";

/// Format a bounded deprecation notice for compatibility aliases (`[D88]`, ADR 0028).
pub(crate) fn format_deprecated_alias_note(old_cmd: &str, replacement: &str) -> String {
    format!(
        "note: `epsilon {old_cmd}` is a compatibility alias; prefer `{replacement}` (set {ENV_EPSILON_SUPPRESS_DEPRECATION}=1 to silence)"
    )
}

/// Emit a single concise deprecation line to `stderr` when running a compatibility alias in human
/// mode (suppressed under `--json` or when `EPSILON_SUPPRESS_DEPRECATION` is set).
pub(crate) fn emit_deprecated_alias_note(old_cmd: &str, replacement: &str, json_out: bool) {
    if json_out || std::env::var_os(ENV_EPSILON_SUPPRESS_DEPRECATION).is_some() {
        return;
    }
    let _ = writeln!(
        io::stderr(),
        "{}",
        format_deprecated_alias_note(old_cmd, replacement)
    );
}

pub(crate) fn read_optional_text_or_file(
    inline: Option<String>,
    file: Option<&str>,
) -> CliResult<Option<String>> {
    if let Some(path) = file {
        if path == "-" {
            return Ok(Some(read_stdin_to_string()?));
        }
        return Ok(Some(fs::read_to_string(path)?));
    }
    Ok(inline)
}

fn read_stdin_to_string() -> io::Result<String> {
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

pub(crate) fn print_json(value: &Value) -> CliResult<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
