//! Full CLI argument parser and command dispatcher for `epsilon` (ADRs 0003..0010, 0014, 0016, 0017).

mod args;
mod board_v2;
mod daemon;
mod gemini;
pub mod service;
mod session;
mod swarm;
mod transfer;
mod tui_web;

#[cfg(test)]
mod tests_cli;
#[cfg(test)]
mod tests_runtime;

use std::fs;
use std::io::{self, Read};
use std::path::Path;

use epsilon_proto::reflection::FlywheelHealthStatus;
use epsilon_proto::{
    ApprovalRecord, DirenvMode, InboxProjectionSnapshot, ModelConfig, ReadOnlyProxyMethod,
    SessionId, SwarmId, TaskInfo,
};
use epsilon_web::WebServerError;
use serde_json::{Value, json};
use thiserror::Error;

pub use self::args::*;
pub use self::swarm::format_swarm_tree;
pub use crate::connect::{
    ENV_EPSILON_AGENT, ENV_EPSILON_DIRENV, ENV_EPSILON_IROH_PORT, ENV_EPSILON_IROH_RELAY,
    ENV_EPSILON_SESSION, ENV_EPSILON_SWARM,
};

use self::board_v2::run_board_v2_command;
use self::daemon::run_daemon_command;
use self::gemini::{run_cache_command, run_file_command, run_models_command, run_patch_command};
use self::session::{run_mcp_command, run_schedule_command, run_session_command, run_task_command};
use self::swarm::{run_project_command, run_swarm_command, run_user_agent_command};
use self::transfer::{run_cp_command, run_git_sync_command};
use self::tui_web::{
    run_attach_command, run_prompt_command, run_ssh_tui_command, run_tui_command, run_web_command,
};
use crate::connect::{ConnectError, DaemonEndpoints, connect_local_daemon};
use crate::patch::PatchError;
use crate::ssh::{ConnectedClient, SshError, connect_ssh_client_with_key};

/// Environment variable overriding the default Gemini model for `epsilon daemon` (`[D37]`).
pub const ENV_EPSILON_MODEL: &str = "EPSILON_MODEL";

/// Top-level CLI error surfaced with a deterministic non-zero exit code (`PR-08`).
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("{0}")]
    Connect(#[from] ConnectError),

    #[error("{0}")]
    Ssh(#[from] SshError),

    #[error("{0}")]
    Daemon(#[from] epsilon_daemon::DaemonError),

    #[error("{0}")]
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
    Core(#[from] epsilon_core::CoreError),

    #[error("{0}")]
    Bus(#[from] epsilon_bus::BusError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("MCP tool '{server}/{tool}' returned an error: {message}")]
    McpToolError {
        server: String,
        tool: String,
        message: String,
    },
}

/// Convenience result alias for CLI execution.
pub type CliResult<T> = Result<T, CliError>;

/// Parse arguments and execute the requested `epsilon` command.
pub async fn run_cli(cli: Cli) -> CliResult<()> {
    let endpoints = DaemonEndpoints::resolve(cli.home.as_deref(), cli.sock.as_deref());
    let autostart = !cli.no_autostart;
    let ssh_host = cli.ssh.as_deref();
    let ssh_key = cli.ssh_key.as_deref();
    let is_remote = ssh_host.is_some();

    if ssh_key.is_some() && ssh_host.is_none() && !matches!(cli.command, Some(Commands::Ssh(_))) {
        return Err(CliError::Usage(
            "`--ssh-key` requires `--ssh <host>` or `epsilon ssh <host>`".to_owned(),
        ));
    }
    crate::status::validate_global_node_usage(&cli)?;
    let node_target = cli.node.as_deref();

    match cli.command {
        None => run_tui_command(ssh_host, ssh_key, &endpoints, autostart, TuiArgs::default()).await,
        Some(Commands::Status(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            crate::status::run_status_command(conn.client(), node_target, args).await
        }
        Some(Commands::Tui(args)) => {
            run_tui_command(ssh_host, ssh_key, &endpoints, autostart, args).await
        }
        Some(Commands::Web(args)) => {
            reject_ssh_for_local_command(ssh_host, "web")?;
            run_web_command(&endpoints, autostart, args).await
        }
        Some(Commands::Daemon(args)) => {
            if let Some(target) = node_target
                && let Some(DaemonAction::Status(status_args)) = args.action
            {
                let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
                let info = crate::status::call_read_rpc_with_node(
                    conn.client(),
                    Some(target),
                    None,
                    ReadOnlyProxyMethod::DaemonInfo.as_method_name(),
                    json!({}),
                )
                .await?;
                if status_args.json {
                    print_json(&info)?;
                } else {
                    let summary = crate::status::DaemonInfoSummary::from_value(&info);
                    println!(
                        "daemon [node={target}] pid={} model={} relay={} turns={} tasks={} sessions={} swarms={}",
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
            reject_ssh_for_local_command(ssh_host, "daemon")?;
            run_daemon_command(&endpoints, cli.sock.as_deref(), args).await
        }
        Some(Commands::Attach(args)) => {
            reject_ssh_for_local_command(ssh_host, "attach")?;
            run_attach_command(&endpoints, args).await
        }
        Some(Commands::Ssh(args)) => {
            reject_ssh_for_local_command(ssh_host, "ssh")?;
            run_ssh_tui_command(args, ssh_key).await
        }
        Some(Commands::Run(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_prompt_command(conn.client(), is_remote, args).await
        }
        Some(Commands::Agent(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            crate::agent::run_agent_command(conn.client(), node_target, args).await
        }
        Some(Commands::Session(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_session_cli_command(conn.client(), node_target, args).await
        }
        Some(Commands::Project(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_project_command(conn.client(), is_remote, node_target, args).await
        }
        Some(Commands::Swarm(args)) => {
            if is_remote && matches!(args.command, SwarmCommands::Create { repo: None, .. }) {
                return Err(CliError::Usage(
                    "`epsilon --ssh <host> swarm create` requires an explicit remote `--repo <path>`"
                        .to_owned(),
                ));
            }
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_swarm_command(conn.client(), is_remote, node_target, args).await
        }
        Some(Commands::UserAgent(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_user_agent_command(conn.client(), args).await
        }
        Some(Commands::Board(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_board_v2_command(conn.client(), node_target, args).await
        }
        Some(Commands::Card(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            crate::card::run_card_command(conn.client(), node_target, args).await
        }
        Some(Commands::Task(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            if node_target.is_some() {
                return run_task_read_with_node(conn.client(), node_target, args).await;
            }
            run_task_command(conn.client(), is_remote, args).await
        }
        Some(Commands::Schedule(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_schedule_command(conn.client(), args).await
        }
        Some(Commands::Mcp(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_mcp_command(conn.client(), is_remote, args).await
        }
        Some(Commands::Cache(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_cache_command(conn.client(), args).await
        }
        Some(Commands::File(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_file_command(conn.client(), is_remote, args).await
        }
        Some(Commands::Models(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_models_command(conn.client(), args).await
        }
        Some(Commands::Patch(args)) => {
            reject_ssh_for_local_command(ssh_host, "patch")?;
            run_patch_command(args)
        }
        Some(Commands::Cp(args)) => {
            run_cp_command(ssh_host, ssh_key, &endpoints, autostart, args).await
        }
        Some(Commands::GitSync(args)) => {
            run_git_sync_command(ssh_host, ssh_key, &endpoints, autostart, args).await
        }
        Some(Commands::Bus(args)) => {
            crate::bus::run_bus(ssh_host, ssh_key, &endpoints, autostart, args).await
        }
        Some(Commands::Mesh(args)) => {
            crate::mesh::run_mesh(ssh_host, ssh_key, &endpoints, autostart, args).await
        }
        Some(Commands::Policy(args)) => {
            crate::policy_inbox::run_policy_command(ssh_host, ssh_key, &endpoints, autostart, args)
                .await
        }
        Some(Commands::Inbox(args)) => {
            if node_target.is_some() {
                let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
                return run_inbox_list_with_node(conn.client(), node_target, args).await;
            }
            crate::policy_inbox::run_inbox_command(ssh_host, ssh_key, &endpoints, autostart, args)
                .await
        }
        Some(Commands::Telemetry(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            if node_target.is_some() {
                return run_telemetry_status_with_node(conn.client(), node_target, args).await;
            }
            crate::telemetry::run_telemetry_command(conn.client(), args).await
        }
    }
}

pub(crate) fn reject_ssh_for_local_command(
    ssh_host: Option<&str>,
    subcommand: &str,
) -> CliResult<()> {
    if ssh_host.is_some() {
        return Err(CliError::Usage(format!(
            "`--ssh` cannot be combined with local-only subcommand `{subcommand}`"
        )));
    }
    Ok(())
}

pub(crate) async fn connect_rpc(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
) -> CliResult<ConnectedClient> {
    if let Some(host) = ssh_host {
        Ok(connect_ssh_client_with_key(host, ssh_key).await?)
    } else {
        let client = connect_local_daemon(endpoints, autostart).await?;
        Ok(ConnectedClient::new(client))
    }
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

fn resolve_requester(cli_requester: Option<String>) -> String {
    cli_requester
        .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
        .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned())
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

async fn run_session_cli_command(
    client: &epsilon_daemon::RpcClient,
    node_target: Option<&str>,
    args: SessionCliArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        SessionCliCommands::List { include_system } => {
            let mut params = serde_json::Map::new();
            if include_system {
                params.insert("include_system".to_owned(), json!(true));
            }
            let val = crate::status::call_read_rpc_with_node(
                client,
                node_target,
                None,
                ReadOnlyProxyMethod::SessionList.as_method_name(),
                Value::Object(params),
            )
            .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let sessions = val
                    .get("sessions")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if sessions.is_empty() {
                    println!("no sessions");
                } else {
                    for item in sessions {
                        let meta = item.get("meta").unwrap_or(item);
                        let sid = meta
                            .get("session_id")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let model = meta
                            .get("model")
                            .and_then(|m| m.get("model"))
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let state = item.get("state").and_then(Value::as_str).unwrap_or("idle");
                        let title = meta
                            .get("title")
                            .or_else(|| meta.get("agent_name"))
                            .or_else(|| meta.get("project_key"))
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        println!("{sid}\t{state}\tmodel={model}\t{title}");
                    }
                }
            }
            Ok(())
        }
        SessionCliCommands::Open { session_id } => {
            let sid = resolve_session_id(session_id)?;
            let val = crate::status::call_read_rpc_with_node(
                client,
                node_target,
                None,
                ReadOnlyProxyMethod::SessionOpen.as_method_name(),
                json!({ "session_id": sid }),
            )
            .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let meta = val
                    .get("meta")
                    .or_else(|| val.get("session"))
                    .unwrap_or(&val);
                let model = meta
                    .get("model")
                    .and_then(|m| m.get("model"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let state = val.get("state").and_then(Value::as_str).unwrap_or("idle");
                let entries_count = val
                    .get("entries")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                println!("session {sid} state={state} model={model} entries={entries_count}");
            }
            Ok(())
        }
        SessionCliCommands::Tree { session_id } => {
            let sid = resolve_session_id(session_id)?;
            let val = crate::status::call_read_rpc_with_node(
                client,
                node_target,
                None,
                ReadOnlyProxyMethod::SessionTree.as_method_name(),
                json!({ "session_id": sid }),
            )
            .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let entries = val
                    .get("entries")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if entries.is_empty() {
                    println!("session {sid}: no tree entries");
                } else {
                    println!("session {sid}: {} tree entry/entries", entries.len());
                    for entry in entries {
                        let id = entry.get("id").and_then(Value::as_str).unwrap_or("-");
                        let parent = entry
                            .get("parent_id")
                            .and_then(Value::as_str)
                            .unwrap_or("root");
                        println!("  {id} (parent={parent})");
                    }
                }
            }
            Ok(())
        }
        SessionCliCommands::Tools {
            session,
            google_search,
            no_google_search,
            url_context,
            no_url_context,
            code_execution,
            no_code_execution,
            cached_content,
            clear_cached_content,
            persistent,
            no_persistent,
        } => {
            if node_target.is_some() {
                let sid = resolve_session_id(session)?;
                let opened = crate::status::call_read_rpc_with_node(
                    client,
                    node_target,
                    None,
                    ReadOnlyProxyMethod::SessionOpen.as_method_name(),
                    json!({ "session_id": sid }),
                )
                .await?;
                if json_out {
                    print_json(&json!({
                        "session_id": sid,
                        "model": opened.get("session").or_else(|| opened.get("meta")).and_then(|s| s.get("model")).cloned().unwrap_or(Value::Null),
                    }))?;
                } else if let Some(model) = opened
                    .get("session")
                    .or_else(|| opened.get("meta"))
                    .and_then(|s| s.get("model"))
                    .cloned()
                    .and_then(|v| serde_json::from_value::<ModelConfig>(v).ok())
                {
                    println!(
                        "session {} model={} search={} url_context={} code_exec={} cache={}",
                        sid,
                        model.model,
                        model.google_search,
                        model.url_context,
                        model.code_execution,
                        model.cached_content.as_deref().unwrap_or("-"),
                    );
                } else {
                    print_json(&opened)?;
                }
                return Ok(());
            }
            run_session_command(
                client,
                SessionArgs {
                    json: json_out,
                    command: SessionCommands::Tools {
                        session,
                        google_search,
                        no_google_search,
                        url_context,
                        no_url_context,
                        code_execution,
                        no_code_execution,
                        cached_content,
                        clear_cached_content,
                        persistent,
                        no_persistent,
                    },
                },
            )
            .await
        }
        SessionCliCommands::Compact {
            session,
            keep_recent,
            summary,
            focus,
        } => {
            run_session_command(
                client,
                SessionArgs {
                    json: json_out,
                    command: SessionCommands::Compact {
                        session,
                        keep_recent,
                        summary,
                        focus,
                    },
                },
            )
            .await
        }
        SessionCliCommands::Promote {
            session_id,
            swarm,
            title,
            project,
        } => {
            run_session_command(
                client,
                SessionArgs {
                    json: json_out,
                    command: SessionCommands::Promote {
                        session_id,
                        swarm,
                        title,
                        project,
                    },
                },
            )
            .await
        }
    }
}

async fn run_task_read_with_node(
    client: &epsilon_daemon::RpcClient,
    node_target: Option<&str>,
    args: TaskArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        TaskCommands::List { session, running } => {
            let params = match session {
                Some(sid) => json!({ "session_id": sid }),
                None => json!({}),
            };
            let mut val = crate::status::call_read_rpc_with_node(
                client,
                node_target,
                None,
                ReadOnlyProxyMethod::TaskList.as_method_name(),
                params,
            )
            .await?;
            if running && let Some(arr) = val.get_mut("tasks").and_then(Value::as_array_mut) {
                arr.retain(|item| {
                    item.get("state")
                        .and_then(|s| s.get("state"))
                        .and_then(Value::as_str)
                        == Some("running")
                });
            }
            if json_out {
                print_json(&val)?;
            } else {
                let tasks: Vec<TaskInfo> = val
                    .get("tasks")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if tasks.is_empty() {
                    println!("no tasks");
                } else {
                    for task in tasks {
                        println!(
                            "{}\t{:?}\tsession={}\t{}",
                            task.id, task.state, task.session_id, task.command
                        );
                    }
                }
            }
            Ok(())
        }
        TaskCommands::Status { id, .. } => {
            let val = crate::status::call_read_rpc_with_node(
                client,
                node_target,
                None,
                ReadOnlyProxyMethod::TaskStatus.as_method_name(),
                json!({ "task_id": id }),
            )
            .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(task) = val
                .get("task")
                .and_then(|v| serde_json::from_value::<TaskInfo>(v.clone()).ok())
            {
                println!(
                    "task {} state={:?} session={} cmd={}",
                    task.id, task.state, task.session_id, task.command
                );
            } else {
                print_json(&val)?;
            }
            Ok(())
        }
        _ => Err(CliError::Usage(
            "global `--node` is only allowed on read-only task commands (`list`, `status`)"
                .to_owned(),
        )),
    }
}

async fn run_inbox_list_with_node(
    client: &epsilon_daemon::RpcClient,
    node_target: Option<&str>,
    args: crate::policy_inbox::InboxArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        crate::policy_inbox::InboxCommands::List { all } => {
            let val = crate::status::call_read_rpc_with_node(
                client,
                node_target,
                None,
                ReadOnlyProxyMethod::InboxList.as_method_name(),
                json!({
                    "pending_only": !all,
                    "include_snoozed": true,
                    "include_resolved": all,
                }),
            )
            .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("projection")
                .cloned()
                .and_then(|v| serde_json::from_value::<InboxProjectionSnapshot>(v).ok())
            {
                if proj.items.is_empty() {
                    println!("no inbox items");
                } else {
                    for item in &proj.items {
                        let node_tag = item
                            .node_label
                            .as_deref()
                            .or(node_target)
                            .map(|l| format!("[{l}] "))
                            .unwrap_or_default();
                        let delegated = item
                            .delegated_by
                            .as_deref()
                            .map(|d| format!(" (delegated by {d})"))
                            .unwrap_or_default();
                        println!(
                            "{node_tag}{}\t[{}]\t{}{delegated}\t{}",
                            item.id,
                            item.tier,
                            item.from.as_deref().unwrap_or("-"),
                            item.title,
                        );
                    }
                }
            } else {
                let approvals: Vec<ApprovalRecord> = val
                    .get("approvals")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if approvals.is_empty() {
                    println!("no approval requests");
                } else {
                    for rec in approvals {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            rec.approval_id,
                            rec.status,
                            rec.requester_label,
                            rec.project,
                            rec.swarm_id,
                            rec.op_summary
                        );
                    }
                }
            }
            Ok(())
        }
        _ => Err(CliError::Usage(
            "global `--node` is only allowed on read-only inbox command (`inbox list`)".to_owned(),
        )),
    }
}

async fn run_telemetry_status_with_node(
    client: &epsilon_daemon::RpcClient,
    node_target: Option<&str>,
    args: crate::telemetry::TelemetryArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        crate::telemetry::TelemetryCommands::Status { project } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut()
                && let Some(p) = project
            {
                obj.insert("project".to_owned(), Value::String(p));
            }
            let val = crate::status::call_read_rpc_with_node(
                client,
                node_target,
                None,
                ReadOnlyProxyMethod::TelemetryStatus.as_method_name(),
                params,
            )
            .await?;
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
            } else {
                print_json(&val)?;
            }
            Ok(())
        }
        _ => Err(CliError::Usage(
            "global `--node` is only allowed on read-only telemetry command (`telemetry status`)"
                .to_owned(),
        )),
    }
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
