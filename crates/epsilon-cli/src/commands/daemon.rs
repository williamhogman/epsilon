//! Local daemon lifecycle subcommands (`epsilon daemon`, `status`, `stop`, `upgrade`, and detached
//! upgrade worker, ADR 0003, ADR 0010).

use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{DirenvMode, ModelConfig, PromptMode};
use serde_json::{Value, json};

use epsilon_bus::RelayConfig;

use super::{
    CliError, CliResult, DaemonAction, DaemonArgs, DaemonStatusArgs, DaemonStopArgs,
    DaemonUpgradeArgs, DaemonUpgradeWorkerArgs, non_empty_env_string, parse_duration_ms,
    parse_iroh_relay_arg, parse_nonzero_port_arg, print_json, resolve_daemon_direnv_mode,
    resolve_daemon_iroh_port, resolve_daemon_iroh_relay, resolve_daemon_model,
    resolve_upgrade_direnv_mode_from, resolve_upgrade_iroh_port_from,
    resolve_upgrade_iroh_relay_from,
};
use crate::connect::{
    DETACHED_CHILD_STRIP_ENV_VARS, DaemonEndpoints, DaemonLaunchOptions, ENV_EPSILON_DIRENV,
    ENV_EPSILON_HOME, ENV_EPSILON_IROH_PORT, ENV_EPSILON_IROH_RELAY, ENV_EPSILON_SESSION,
    ENV_EPSILON_SOCK, connect_local_daemon, connect_local_daemon_with_launch_options,
    open_private_log_file, spawn_detached_helper,
};

pub(super) async fn run_daemon_command(
    endpoints: &DaemonEndpoints,
    explicit_sock: Option<&Path>,
    args: DaemonArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.action {
        Some(DaemonAction::Status(status_args)) => {
            if args.model.is_some() {
                return Err(CliError::Usage(
                    "`--model` cannot be combined with `epsilon daemon status`".to_owned(),
                ));
            }
            if args.iroh_relay.is_some() {
                return Err(CliError::Usage(
                    "`--iroh-relay` cannot be combined with `epsilon daemon status`".to_owned(),
                ));
            }
            if args.iroh_port.is_some() {
                return Err(CliError::Usage(
                    "`--iroh-port` cannot be combined with `epsilon daemon status`".to_owned(),
                ));
            }
            if args.direnv.is_some() {
                return Err(CliError::Usage(
                    "`--direnv` cannot be combined with `epsilon daemon status`".to_owned(),
                ));
            }
            return run_daemon_status(endpoints, status_args, json_out).await;
        }
        Some(DaemonAction::Stop(stop_args)) => {
            if args.model.is_some() {
                return Err(CliError::Usage(
                    "`--model` cannot be combined with `epsilon daemon stop`".to_owned(),
                ));
            }
            if args.iroh_relay.is_some() {
                return Err(CliError::Usage(
                    "`--iroh-relay` cannot be combined with `epsilon daemon stop`".to_owned(),
                ));
            }
            if args.iroh_port.is_some() {
                return Err(CliError::Usage(
                    "`--iroh-port` cannot be combined with `epsilon daemon stop`".to_owned(),
                ));
            }
            if args.direnv.is_some() {
                return Err(CliError::Usage(
                    "`--direnv` cannot be combined with `epsilon daemon stop`".to_owned(),
                ));
            }
            return run_daemon_stop(endpoints, stop_args).await;
        }
        Some(DaemonAction::Upgrade(mut upgrade_args)) => {
            if let Some(top_model) = args.model {
                if upgrade_args.model.is_some() {
                    return Err(CliError::Usage(
                        "`--model` was specified both before and after `upgrade`".to_owned(),
                    ));
                }
                upgrade_args.model = Some(top_model);
            }
            if let Some(top_relay) = args.iroh_relay {
                if upgrade_args.iroh_relay.is_some() {
                    return Err(CliError::Usage(
                        "`--iroh-relay` was specified both before and after `upgrade`".to_owned(),
                    ));
                }
                upgrade_args.iroh_relay = Some(top_relay);
            }
            if let Some(top_port) = args.iroh_port {
                if upgrade_args.iroh_port.is_some() {
                    return Err(CliError::Usage(
                        "`--iroh-port` was specified both before and after `upgrade`".to_owned(),
                    ));
                }
                upgrade_args.iroh_port = Some(top_port);
            }
            if let Some(top_direnv) = args.direnv {
                if upgrade_args.direnv.is_some() {
                    return Err(CliError::Usage(
                        "`--direnv` was specified both before and after `upgrade`".to_owned(),
                    ));
                }
                upgrade_args.direnv = Some(top_direnv);
            }
            return run_daemon_upgrade(endpoints, upgrade_args, json_out).await;
        }
        Some(DaemonAction::UpgradeWorker(worker_args)) => {
            if args.model.is_some() {
                return Err(CliError::Usage(
                    "`--model` cannot be passed before `upgrade-worker`".to_owned(),
                ));
            }
            if args.iroh_relay.is_some() {
                return Err(CliError::Usage(
                    "`--iroh-relay` cannot be passed before `upgrade-worker`".to_owned(),
                ));
            }
            if args.iroh_port.is_some() {
                return Err(CliError::Usage(
                    "`--iroh-port` cannot be passed before `upgrade-worker`".to_owned(),
                ));
            }
            if args.direnv.is_some() {
                return Err(CliError::Usage(
                    "`--direnv` cannot be passed before `upgrade-worker`".to_owned(),
                ));
            }
            return run_daemon_upgrade_worker(endpoints, worker_args).await;
        }
        Some(DaemonAction::Install(mut install_args)) => {
            if let Some(top_model) = args.model {
                if install_args.model.is_some() {
                    return Err(CliError::Usage(
                        "`--model` was specified both before and after `install`".to_owned(),
                    ));
                }
                install_args.model = Some(top_model);
            }
            if let Some(top_relay) = args.iroh_relay {
                if install_args.iroh_relay.is_some() {
                    return Err(CliError::Usage(
                        "`--iroh-relay` was specified both before and after `install`".to_owned(),
                    ));
                }
                install_args.iroh_relay = Some(top_relay);
            }
            if let Some(top_port) = args.iroh_port {
                if install_args.iroh_port.is_some() {
                    return Err(CliError::Usage(
                        "`--iroh-port` was specified both before and after `install`".to_owned(),
                    ));
                }
                install_args.iroh_port = Some(top_port);
            }
            if let Some(top_direnv) = args.direnv {
                if install_args.direnv.is_some() {
                    return Err(CliError::Usage(
                        "`--direnv` was specified both before and after `install`".to_owned(),
                    ));
                }
                install_args.direnv = Some(top_direnv);
            }
            return super::service::run_daemon_install(
                endpoints,
                explicit_sock,
                install_args,
                json_out,
            )
            .await;
        }
        Some(DaemonAction::Uninstall(uninstall_args)) => {
            if args.model.is_some() {
                return Err(CliError::Usage(
                    "`--model` cannot be combined with `epsilon daemon uninstall`".to_owned(),
                ));
            }
            if args.iroh_relay.is_some() {
                return Err(CliError::Usage(
                    "`--iroh-relay` cannot be combined with `epsilon daemon uninstall`".to_owned(),
                ));
            }
            if args.iroh_port.is_some() {
                return Err(CliError::Usage(
                    "`--iroh-port` cannot be combined with `epsilon daemon uninstall`".to_owned(),
                ));
            }
            if args.direnv.is_some() {
                return Err(CliError::Usage(
                    "`--direnv` cannot be combined with `epsilon daemon uninstall`".to_owned(),
                ));
            }
            return super::service::run_daemon_uninstall(endpoints, uninstall_args, json_out).await;
        }
        None => {}
    }

    let relay_cfg = resolve_daemon_iroh_relay(args.iroh_relay.as_deref())?;
    let iroh_bind_port = resolve_daemon_iroh_port(args.iroh_port)?;
    let direnv_mode = resolve_daemon_direnv_mode(args.direnv)?;
    let enable_listener = matches!(
        relay_cfg,
        RelayConfig::PublicDefault | RelayConfig::Custom(_)
    );

    init_daemon_tracing();

    let auto_reflect = non_empty_env_string("EPSILON_AUTO_REFLECT")
        .map(|v| {
            !matches!(
                v.to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
        })
        .unwrap_or(true);

    let mut cfg = endpoints
        .to_daemon_config()
        .with_iroh_relay_config(relay_cfg)
        .with_direnv_mode(direnv_mode)
        .with_enable_iroh_listener(enable_listener)
        .with_enable_auto_reflection(auto_reflect);
    match args.loopback_ws_port {
        Some(0) => {
            cfg = cfg.with_enable_loopback_ws(false);
        }
        Some(port) => {
            cfg = cfg
                .with_enable_loopback_ws(true)
                .with_loopback_ws_port(Some(port), false);
        }
        None => {
            cfg = cfg.with_enable_loopback_ws(true);
        }
    }
    if let Some(port) = iroh_bind_port {
        cfg = cfg.with_iroh_bind_port(Some(port), true);
    }
    if let Some(model) = resolve_daemon_model(args.model) {
        cfg = cfg.with_default_model(ModelConfig::new(model));
    }

    // Install OS shutdown signal handlers synchronously before binding the socket or printing
    // readiness so SIGTERM/SIGINT arriving immediately after startup is always caught cleanly.
    let shutdown_signals = install_shutdown_signals();
    let server = DaemonServer::bind(cfg.clone()).await?;
    let shutdown = server.shutdown_handle();

    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal(shutdown_signals).await;
        shutdown.shutdown();
    });

    tracing::info!(
        socket = %server.socket_path().display(),
        home = %cfg.home_dir.display(),
        model_configured = server.state().model_auth_error().is_none(),
        "epsilon daemon listening"
    );

    println!(
        "epsilon daemon listening on {} (home: {})",
        server.socket_path().display(),
        cfg.home_dir.display()
    );
    let _ = io::stdout().flush();

    let result = server.serve().await;
    signal_task.abort();
    result?;
    Ok(())
}

pub(super) fn daemon_tracing_use_ansi(stderr_is_terminal: bool) -> bool {
    stderr_is_terminal
}

fn init_daemon_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(daemon_tracing_use_ansi(io::stderr().is_terminal()))
        .with_writer(io::stderr)
        .try_init();
}

#[derive(Debug)]
pub(super) struct DrainOutcome {
    pub(super) drained: bool,
    pub(super) revive_count: u64,
}

const SYNC_SELF_UPGRADE_ERROR: &str = "refusing synchronous 'epsilon daemon upgrade' from inside an active daemon-hosted session (would deadlock daemon.drain); re-run with '--detached' and immediately end your turn without further tool calls";

fn normalize_socket_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(file_name)) = (path.parent(), path.file_name()) {
        let resolved_parent = if parent.as_os_str().is_empty() {
            std::env::current_dir().ok()
        } else {
            fs::canonicalize(parent).ok()
        };
        if let Some(canon_parent) = resolved_parent {
            return canon_parent.join(file_name);
        }
    }
    if path.is_relative()
        && let Ok(cwd) = std::env::current_dir()
    {
        return cwd.join(path);
    }
    path.to_path_buf()
}

pub(super) fn is_synchronous_self_daemon_target_from(
    target_sock: &Path,
    env_session: Option<&str>,
    env_sock: Option<&Path>,
    env_home: Option<&Path>,
    default_sock: &Path,
) -> bool {
    let in_session = env_session
        .map(str::trim)
        .is_some_and(|session| !session.is_empty());
    if !in_session {
        return false;
    }
    let caller_sock = match env_sock.filter(|p| !p.as_os_str().is_empty()) {
        Some(sock) => sock.to_path_buf(),
        None => match env_home.filter(|p| !p.as_os_str().is_empty()) {
            Some(home) => home.join("daemon.sock"),
            None => default_sock.to_path_buf(),
        },
    };
    normalize_socket_path(target_sock) == normalize_socket_path(&caller_sock)
}

fn ensure_not_synchronous_self_upgrade(endpoints: &DaemonEndpoints) -> CliResult<()> {
    let env_session = non_empty_env_string(ENV_EPSILON_SESSION);
    let env_sock = std::env::var_os(ENV_EPSILON_SOCK)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from);
    let env_home = std::env::var_os(ENV_EPSILON_HOME)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from);
    let default_sock = DaemonConfig::default_paths().socket_path;
    if is_synchronous_self_daemon_target_from(
        &endpoints.socket_path,
        env_session.as_deref(),
        env_sock.as_deref(),
        env_home.as_deref(),
        &default_sock,
    ) {
        return Err(CliError::Usage(SYNC_SELF_UPGRADE_ERROR.to_owned()));
    }
    Ok(())
}

pub(super) fn resolve_revive_session_from(
    cli_revive_session: Option<String>,
    no_revive: bool,
    revive_message: Option<&str>,
    default_from_env: bool,
    env_session: Option<String>,
) -> CliResult<Option<String>> {
    if no_revive {
        if cli_revive_session.is_some() || revive_message.is_some() {
            return Err(CliError::Usage(
                "`--no-revive` cannot be combined with `--revive-session` or `--revive-message`"
                    .to_owned(),
            ));
        }
        return Ok(None);
    }
    if let Some(raw) = cli_revive_session {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CliError::Usage(
                "`--revive-session` must not be empty".to_owned(),
            ));
        }
        return Ok(Some(trimmed.to_owned()));
    }
    if default_from_env {
        return Ok(env_session
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()));
    }
    Ok(None)
}

fn resolve_revive_session(
    cli_revive_session: Option<String>,
    no_revive: bool,
    revive_message: Option<&str>,
    default_from_env: bool,
) -> CliResult<Option<String>> {
    resolve_revive_session_from(
        cli_revive_session,
        no_revive,
        revive_message,
        default_from_env,
        non_empty_env_string(ENV_EPSILON_SESSION),
    )
}

fn validate_upgrade_binary(path: &Path) -> CliResult<PathBuf> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::Usage(format!(
                "upgrade binary '{}' does not exist",
                path.display()
            )));
        }
        Err(err) => return Err(CliError::Io(err)),
    };
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "upgrade binary '{}' is not a regular file",
            path.display()
        )));
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let c_path = CString::new(canonical.as_os_str().as_bytes()).map_err(|_| {
            CliError::Usage(format!(
                "upgrade binary '{}' contains an interior NUL byte",
                path.display()
            ))
        })?;
        // SAFETY: `c_path` is a valid NUL-terminated path buffer.
        let access_ok = unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 };
        if (meta.permissions().mode() & 0o111) == 0 || !access_ok {
            return Err(CliError::Usage(format!(
                "upgrade binary '{}' is not executable",
                path.display()
            )));
        }
    }
    Ok(canonical)
}

pub(super) fn format_utc_timestamp(now: SystemTime) -> String {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil-from-days algorithm (UTC Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

pub(super) fn append_upgrade_log(log_path: &Path, stage: &str, details: &str) {
    let Ok(mut file) = open_private_log_file(log_path) else {
        return;
    };
    let ts = format_utc_timestamp(SystemTime::now());
    let pid = std::process::id();
    let sanitized = details.replace('\r', "\\r").replace('\n', "\\n");
    let line = format!("{ts} [upgrade-worker pid={pid}] stage={stage} {sanitized}\n");
    let _ = file.write_all(line.as_bytes());
}

pub(super) fn format_revive_prompt(
    old_pid: Option<u64>,
    new_pid: u64,
    binary: &Path,
    log_path: &Path,
    revive_message: Option<&str>,
) -> String {
    let pid_part = match old_pid {
        Some(old) => format!("old_pid={old} -> new_pid={new_pid}"),
        None => format!("old_pid=none -> new_pid={new_pid}"),
    };
    let mut text = format!(
        "[daemon self-upgrade complete] {pid_part} binary={} (log: {})",
        binary.display(),
        log_path.display()
    );
    if let Some(extra) = revive_message.map(str::trim).filter(|s| !s.is_empty()) {
        text.push('\n');
        text.push_str(extra);
    }
    text
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_upgrade_worker_args(
    endpoints: &DaemonEndpoints,
    binary: &Path,
    drain_timeout: &str,
    force: bool,
    model: Option<&str>,
    iroh_relay: Option<&str>,
    iroh_port: Option<u16>,
    direnv_mode: Option<DirenvMode>,
    revive_session: Option<&str>,
    revive_message: Option<&str>,
    log_path: &Path,
) -> Vec<OsString> {
    let mut args = Vec::new();
    if endpoints.explicit_home {
        args.push(OsString::from("--home"));
        args.push(endpoints.home_dir.as_os_str().to_os_string());
    }
    args.push(OsString::from("--socket"));
    args.push(endpoints.socket_path.as_os_str().to_os_string());
    args.push(OsString::from("daemon"));
    args.push(OsString::from("upgrade-worker"));
    args.push(OsString::from("--binary"));
    args.push(binary.as_os_str().to_os_string());
    args.push(OsString::from("--drain-timeout"));
    args.push(OsString::from(drain_timeout));
    if force {
        args.push(OsString::from("--force"));
    }
    if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(OsString::from(format!("--model={m}")));
    }
    if let Some(r) = iroh_relay.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(OsString::from(format!("--iroh-relay={r}")));
    }
    if let Some(port) = iroh_port {
        args.push(OsString::from(format!("--iroh-port={port}")));
    }
    if let Some(mode) = direnv_mode {
        args.push(OsString::from(format!("--direnv={}", mode.as_str())));
    }
    if let Some(sid) = revive_session.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(OsString::from(format!("--revive-session={sid}")));
    }
    if let Some(msg) = revive_message.filter(|s| !s.trim().is_empty()) {
        args.push(OsString::from(format!("--revive-message={msg}")));
    }
    args.push(OsString::from("--log-path"));
    args.push(log_path.as_os_str().to_os_string());
    args
}

fn extract_default_model_name(info: &Value) -> Option<String> {
    info.get("default_model")
        .and_then(|v| {
            v.get("model")
                .and_then(Value::as_str)
                .or_else(|| v.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_iroh_relay_mode(info: &Value) -> Option<String> {
    info.get("iroh_relay_mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_direnv_mode(info: &Value) -> Option<String> {
    info.get("direnv_mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_iroh_bind_port(info: &Value) -> CliResult<Option<u16>> {
    match info.get("iroh_bind_port") {
        None | Some(Value::Null) => Ok(None),
        Some(val) => {
            let raw = val.as_u64().ok_or_else(|| {
                CliError::Usage(format!(
                    "running daemon reported non-numeric iroh_bind_port '{val}'"
                ))
            })?;
            if raw == 0 || raw > u64::from(u16::MAX) {
                return Err(CliError::Usage(format!(
                    "running daemon reported invalid iroh_bind_port {raw} (expected 1..=65535)"
                )));
            }
            Ok(Some(raw as u16))
        }
    }
}

pub(super) async fn drain_running_daemon(
    socket_path: &Path,
    drain_timeout_ms: u64,
    force: bool,
) -> CliResult<DrainOutcome> {
    let client = RpcClient::connect_unix(socket_path).await?;
    let resp = client
        .call("daemon.drain", json!({ "timeout_ms": drain_timeout_ms }))
        .await?;
    let drained = resp
        .get("drained")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let timed_out = resp
        .get("timed_out")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cancelled = resp
        .get("cancelled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let active_turns = resp
        .get("active_turns")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let running_tasks = resp
        .get("running_tasks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let revive_count = resp
        .get("revive_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    if cancelled {
        drop(client);
        return Err(CliError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            format!(
                "daemon drain was cancelled concurrently (active_turns={active_turns}, running_tasks={running_tasks}); refusing to stop daemon"
            ),
        )));
    }

    if !drained && !force {
        let cancel_params = match resp.get("drain_id").and_then(Value::as_u64) {
            Some(drain_id) => json!({ "cancel_drain": true, "drain_id": drain_id }),
            None => json!({ "cancel_drain": true }),
        };
        let _ = client.call("daemon.drain", cancel_params).await;
        drop(client);
        if timed_out {
            return Err(CliError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "daemon drain timed out after {drain_timeout_ms}ms (active_turns={active_turns}, running_tasks={running_tasks}); drain cancelled (pass --force to stop anyway)"
                ),
            )));
        }
        return Err(CliError::Io(io::Error::other(format!(
            "daemon did not finish draining (active_turns={active_turns}, running_tasks={running_tasks}); drain cancelled (pass --force to stop anyway)"
        ))));
    }
    drop(client);
    Ok(DrainOutcome {
        drained,
        revive_count,
    })
}

/// Extract the daemon's active default model string from `daemon.info` / `daemon.reload_config`,
/// preferring Track 1's canonical `default_model_name` field and falling back to `default_model`
/// (string or `{ "model": "..." }` object).
pub(super) fn extract_daemon_default_model(info: &Value) -> Option<String> {
    if let Some(name) = info
        .get("default_model_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(name.to_owned());
    }
    info.get("default_model").and_then(|v| {
        v.as_str()
            .or_else(|| v.get("model").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    })
}

pub(super) fn format_daemon_status_human(info: &Value) -> String {
    let pid = info
        .get("pid")
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), |v| v.to_string());
    let socket = info
        .get("socket_path")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let home = info.get("home_dir").and_then(Value::as_str).unwrap_or("-");
    let default_model = extract_daemon_default_model(info).unwrap_or_else(|| "-".to_owned());
    let default_provider_line = info
        .get("default_provider")
        .and_then(Value::as_str)
        .map(|p| format!("  default_provider: {p}\n"))
        .unwrap_or_default();
    let model_configured_line = info
        .get("model_configured")
        .and_then(Value::as_bool)
        .map(|v| format!("  model_configured: {v}\n"))
        .unwrap_or_default();
    let model_auth_error_line = info
        .get("model_auth_error")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|err| format!("  model_auth_error: {err}\n"))
        .unwrap_or_default();
    let iroh_relay_mode = info
        .get("iroh_relay_mode")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let iroh_bind_port_line = info
        .get("iroh_bind_port")
        .and_then(Value::as_u64)
        .map(|port| format!("  iroh_bind_port:  {port}\n"))
        .unwrap_or_default();
    let direnv_mode = info
        .get("direnv_mode")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let direnv_available = info
        .get("direnv_available")
        .and_then(Value::as_bool)
        .map_or("-", |v| if v { "true" } else { "false" });
    let draining = info
        .get("draining")
        .and_then(Value::as_bool)
        .map_or("-", |v| if v { "true" } else { "false" });
    let sessions = info
        .get("sessions_count")
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), |v| v.to_string());
    let swarms = info
        .get("swarms_count")
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), |v| v.to_string());
    let active_turns = info
        .get("active_turns")
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), |v| v.to_string());
    let running_tasks = info
        .get("running_tasks")
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), |v| v.to_string());

    format!(
        "epsilon daemon running\n\
         \x20 pid:             {pid}\n\
         \x20 socket:          {socket}\n\
         \x20 home:            {home}\n\
         \x20 default_model:   {default_model}\n\
         {default_provider_line}\
         {model_configured_line}\
         {model_auth_error_line}\
         \x20 iroh_relay_mode: {iroh_relay_mode}\n\
         {iroh_bind_port_line}\
         \x20 direnv_mode:     {direnv_mode}\n\
         \x20 direnv_available: {direnv_available}\n\
         \x20 draining:        {draining}\n\
         \x20 sessions:        {sessions}\n\
         \x20 swarms:          {swarms}\n\
         \x20 active_turns:    {active_turns}\n\
         \x20 running_tasks:   {running_tasks}"
    )
}

pub(super) fn format_daemon_stopped_message(socket_path: &Path) -> String {
    format!(
        "local daemon is not running at '{}' (run `epsilon setup` or `epsilon daemon` to start it)",
        socket_path.display()
    )
}

async fn run_daemon_status(
    endpoints: &DaemonEndpoints,
    _args: DaemonStatusArgs,
    json_out: bool,
) -> CliResult<()> {
    let client = match connect_local_daemon(endpoints, false).await {
        Ok(client) => client,
        Err(crate::connect::ConnectError::DaemonNotRunning { socket_path }) => {
            return Err(CliError::ExitCode {
                code: 1,
                message: format_daemon_stopped_message(&socket_path),
            });
        }
        Err(err) => return Err(CliError::Connect(err)),
    };
    let info = client.call("daemon.info", json!({})).await?;
    if json_out {
        print_json(&info)?;
    } else {
        println!("{}", format_daemon_status_human(&info));
    }
    Ok(())
}

async fn run_daemon_stop(endpoints: &DaemonEndpoints, args: DaemonStopArgs) -> CliResult<()> {
    let drain_timeout_ms = parse_duration_ms(&args.drain_timeout)?;

    #[cfg(not(unix))]
    {
        let _ = (endpoints, drain_timeout_ms, args);
        Err(CliError::Usage(
            "`epsilon daemon stop` is only supported on Unix platforms".to_owned(),
        ))
    }

    #[cfg(unix)]
    {
        let daemon_cfg = endpoints.to_daemon_config();
        let pid_path = &daemon_cfg.lock_path;

        let lock_file = match fs::OpenOptions::new().read(true).open(pid_path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                println!(
                    "epsilon daemon is not running (no PID file at {})",
                    pid_path.display()
                );
                return Ok(());
            }
            Err(err) => return Err(CliError::Io(err)),
        };

        if !probe_fd_lock_held(&lock_file)? {
            drop(lock_file);
            println!(
                "epsilon daemon is not running (stale PID file at {})",
                pid_path.display()
            );
            return Ok(());
        }
        drop(lock_file);

        if args.drain {
            let _ =
                drain_running_daemon(&daemon_cfg.socket_path, drain_timeout_ms, args.force).await?;
        }

        match stop_running_daemon_pid(endpoints, None).await? {
            Some(pid) => println!("stopped epsilon daemon (pid {pid})"),
            None => println!("epsilon daemon is not running"),
        }
        Ok(())
    }
}

#[cfg(unix)]
#[derive(Debug)]
struct UpgradeOutcome {
    old_pid: Option<u64>,
    new_pid: u64,
    drain_outcome: DrainOutcome,
    new_default_model: Option<String>,
    new_iroh_relay_mode: Option<String>,
    new_iroh_bind_port: Option<u16>,
    new_direnv_mode: Option<String>,
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn perform_daemon_upgrade(
    endpoints: &DaemonEndpoints,
    target_binary: &Path,
    drain_timeout_ms: u64,
    force: bool,
    model_override: Option<String>,
    iroh_relay_override: Option<String>,
    iroh_port_override: Option<u16>,
    direnv_override: Option<DirenvMode>,
    revive_session: Option<&str>,
    revive_message: Option<&str>,
    log_path: Option<&Path>,
) -> CliResult<UpgradeOutcome> {
    let daemon_cfg = endpoints.to_daemon_config();
    let effective_log_path = log_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| endpoints.home_dir.join("logs").join("upgrade.log"));

    if let Some(lp) = log_path {
        append_upgrade_log(
            lp,
            "preflight",
            &format!(
                "ok binary={} socket={}",
                target_binary.display(),
                daemon_cfg.socket_path.display()
            ),
        );
    }

    let env_iroh_relay = non_empty_env_string(ENV_EPSILON_IROH_RELAY);
    let env_iroh_port = non_empty_env_string(ENV_EPSILON_IROH_PORT);
    let env_direnv = non_empty_env_string(ENV_EPSILON_DIRENV);
    // Validate explicit or env overrides fail-closed BEFORE touching any running daemon.
    if let Some(ref raw) = iroh_relay_override {
        let _ = parse_iroh_relay_arg(raw)?;
    } else if let Some(ref raw) = env_iroh_relay {
        let _ = parse_iroh_relay_arg(raw)?;
    }
    if iroh_port_override == Some(0) {
        return Err(CliError::Usage(
            "iroh port must be in 1..=65535 (0 is not allowed)".to_owned(),
        ));
    } else if iroh_port_override.is_none()
        && let Some(ref raw) = env_iroh_port
    {
        let _ = parse_nonzero_port_arg(raw).map_err(CliError::Usage)?;
    }
    if direnv_override.is_none()
        && let Some(ref raw) = env_direnv
    {
        let _ = DirenvMode::parse(raw).map_err(CliError::Usage)?;
    }

    // 2. Query running daemon.info (or detect cleanly that no daemon is currently running).
    let (
        old_pid,
        target_model,
        target_iroh_relay,
        target_iroh_port,
        target_direnv_mode,
        drain_outcome,
    ) = match query_daemon_info(&daemon_cfg.socket_path).await {
        Ok(info) => {
            let old_pid = info.get("pid").and_then(Value::as_u64).ok_or_else(|| {
                CliError::Usage("running daemon.info response missing numeric 'pid'".to_owned())
            })?;
            let preserved_model = extract_default_model_name(&info);
            let target_model = model_override.or(preserved_model);
            let preserved_relay = extract_iroh_relay_mode(&info);
            let target_iroh_relay = resolve_upgrade_iroh_relay_from(
                iroh_relay_override.as_deref(),
                env_iroh_relay.as_deref(),
                preserved_relay.as_deref(),
            )?
            .mode_str();
            let preserved_port = extract_iroh_bind_port(&info)?;
            let target_iroh_port = resolve_upgrade_iroh_port_from(
                iroh_port_override,
                env_iroh_port.as_deref(),
                preserved_port,
            )?;
            let preserved_direnv = extract_direnv_mode(&info);
            let target_direnv_mode = resolve_upgrade_direnv_mode_from(
                direnv_override,
                env_direnv.as_deref(),
                preserved_direnv.as_deref(),
            )?;

            if let Some(lp) = log_path {
                append_upgrade_log(
                    lp,
                    "drain_start",
                    &format!("old_pid={old_pid} timeout_ms={drain_timeout_ms} force={force}"),
                );
            }

            // 3. Drain in-flight turns & tasks before stopping.
            let outcome =
                drain_running_daemon(&daemon_cfg.socket_path, drain_timeout_ms, force).await?;

            if let Some(lp) = log_path {
                append_upgrade_log(
                    lp,
                    "drain_done",
                    &format!(
                        "old_pid={old_pid} drained={} revive_count={}",
                        outcome.drained, outcome.revive_count
                    ),
                );
            }

            // 4. Stop old daemon cleanly (SIGTERM + wait for exit & flock release).
            let stopped_pid = stop_running_daemon_pid(endpoints, Some(old_pid)).await?;
            if let Some(lp) = log_path {
                append_upgrade_log(
                    lp,
                    "stop_old_done",
                    &format!("old_pid={old_pid} stopped_pid={stopped_pid:?}"),
                );
            }

            (
                Some(old_pid),
                target_model,
                target_iroh_relay,
                target_iroh_port,
                target_direnv_mode,
                outcome,
            )
        }
        Err(err) if is_rpc_not_running(&err) => {
            // Confirm no live daemon still holds the lockfile before starting a fresh one.
            if let Ok(lock_file) = fs::OpenOptions::new()
                .read(true)
                .open(&daemon_cfg.lock_path)
                && probe_fd_lock_held(&lock_file)?
            {
                return Err(CliError::Usage(format!(
                    "daemon lockfile '{}' is held by a live process but socket '{}' is unreachable ({err}); stop it explicitly before upgrading",
                    daemon_cfg.lock_path.display(),
                    daemon_cfg.socket_path.display()
                )));
            }
            if let Some(lp) = log_path {
                append_upgrade_log(lp, "cold_start", "no running daemon detected");
            }
            let target_iroh_relay = resolve_upgrade_iroh_relay_from(
                iroh_relay_override.as_deref(),
                env_iroh_relay.as_deref(),
                None,
            )?
            .mode_str();
            let target_iroh_port =
                resolve_upgrade_iroh_port_from(iroh_port_override, env_iroh_port.as_deref(), None)?;
            let target_direnv_mode =
                resolve_upgrade_direnv_mode_from(direnv_override, env_direnv.as_deref(), None)?;
            (
                None,
                model_override,
                target_iroh_relay,
                target_iroh_port,
                target_direnv_mode,
                DrainOutcome {
                    drained: true,
                    revive_count: 0,
                },
            )
        }
        Err(err) => return Err(CliError::Rpc(err)),
    };

    if let Some(lp) = log_path {
        append_upgrade_log(
            lp,
            "spawn_new",
            &format!(
                "binary={} model={}",
                target_binary.display(),
                target_model.as_deref().unwrap_or("default")
            ),
        );
    }

    // 5. Spawn the replacement detached daemon binary and verify readiness.
    let client = connect_local_daemon_with_launch_options(
        endpoints,
        true,
        Some(target_binary),
        DaemonLaunchOptions {
            model: target_model.as_deref(),
            iroh_relay: Some(target_iroh_relay.as_str()),
            iroh_port: target_iroh_port,
            direnv_mode: Some(target_direnv_mode),
        },
        std::time::Duration::from_secs(15),
    )
    .await?;

    let new_info = client.call("daemon.info", json!({})).await?;
    let new_pid = new_info.get("pid").and_then(Value::as_u64).ok_or_else(|| {
        CliError::Usage("upgraded daemon.info response missing numeric 'pid'".to_owned())
    })?;
    if let Some(old) = old_pid
        && new_pid == old
    {
        return Err(CliError::Usage(format!(
            "daemon upgrade verification failed: restarted daemon reported unchanged pid {new_pid}"
        )));
    }
    let new_default_model = extract_default_model_name(&new_info);
    let new_iroh_relay_mode = extract_iroh_relay_mode(&new_info);
    let new_iroh_bind_port = extract_iroh_bind_port(&new_info)?;
    let new_direnv_mode = extract_direnv_mode(&new_info);

    if let Some(lp) = log_path {
        let old_label = old_pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "none".to_owned());
        append_upgrade_log(
            lp,
            "ready",
            &format!(
                "old_pid={old_label} new_pid={new_pid} default_model={}",
                new_default_model.as_deref().unwrap_or("unknown")
            ),
        );
    }

    // 6. Wake the requested session on the upgraded daemon (if configured).
    if let Some(sid) = revive_session.map(str::trim).filter(|s| !s.is_empty()) {
        let wake_text = format_revive_prompt(
            old_pid,
            new_pid,
            target_binary,
            &effective_log_path,
            revive_message,
        );
        match client
            .call(
                "session.prompt",
                json!({
                    "session_id": sid,
                    "text": wake_text,
                    "mode": PromptMode::FollowUp,
                    "wait": false,
                }),
            )
            .await
        {
            Ok(resp) => {
                if let Some(lp) = log_path {
                    let accepted = resp
                        .get("accepted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    append_upgrade_log(
                        lp,
                        "revive_ok",
                        &format!("session_id={sid} accepted={accepted}"),
                    );
                }
            }
            Err(err) => {
                if let Some(lp) = log_path {
                    append_upgrade_log(
                        lp,
                        "revive_error",
                        &format!("session_id={sid} error={err}"),
                    );
                }
                return Err(CliError::Rpc(err));
            }
        }
    }

    Ok(UpgradeOutcome {
        old_pid,
        new_pid,
        drain_outcome,
        new_default_model,
        new_iroh_relay_mode,
        new_iroh_bind_port,
        new_direnv_mode,
    })
}

async fn run_daemon_upgrade(
    endpoints: &DaemonEndpoints,
    args: DaemonUpgradeArgs,
    json_out: bool,
) -> CliResult<()> {
    // Fail closed immediately when called synchronously from inside an active daemon-hosted
    // session targeting the caller's own local daemon (would deadlock `daemon.drain`).
    if !args.detached {
        ensure_not_synchronous_self_upgrade(endpoints)?;
    }

    let drain_timeout_ms = parse_duration_ms(&args.drain_timeout)?;
    let validated_cli_relay = args
        .iroh_relay
        .as_deref()
        .map(parse_iroh_relay_arg)
        .transpose()?
        .map(|cfg| cfg.mode_str());
    let validated_env_relay = if validated_cli_relay.is_none() {
        non_empty_env_string(ENV_EPSILON_IROH_RELAY)
            .as_deref()
            .map(parse_iroh_relay_arg)
            .transpose()?
            .map(|cfg| cfg.mode_str())
    } else {
        None
    };
    let explicit_or_env_relay = validated_cli_relay.or(validated_env_relay);
    let explicit_or_env_port = match args.iroh_port {
        Some(0) => {
            return Err(CliError::Usage(
                "iroh port must be in 1..=65535 (0 is not allowed)".to_owned(),
            ));
        }
        Some(port) => Some(port),
        None => non_empty_env_string(ENV_EPSILON_IROH_PORT)
            .as_deref()
            .map(|raw| parse_nonzero_port_arg(raw).map_err(CliError::Usage))
            .transpose()?,
    };
    let explicit_or_env_direnv = match args.direnv {
        Some(mode) => Some(mode),
        None => non_empty_env_string(ENV_EPSILON_DIRENV)
            .as_deref()
            .map(|raw| DirenvMode::parse(raw).map_err(CliError::Usage))
            .transpose()?,
    };
    let revive_session = resolve_revive_session(
        args.revive_session,
        args.no_revive,
        args.revive_message.as_deref(),
        args.detached,
    )?;

    #[cfg(not(unix))]
    {
        let _ = (
            endpoints,
            drain_timeout_ms,
            explicit_or_env_port,
            explicit_or_env_direnv,
            revive_session,
            args,
        );
        Err(CliError::Usage(
            "`epsilon daemon upgrade` is only supported on Unix platforms".to_owned(),
        ))
    }

    #[cfg(unix)]
    {
        // 1. Validate target binary strictly BEFORE spawning a detached worker or touching any
        //    running daemon ([D63]).
        let raw_binary = match args.binary {
            Some(path) => path,
            None => std::env::current_exe()?,
        };
        let target_binary = validate_upgrade_binary(&raw_binary)?;

        if args.detached {
            let current_exe = std::env::current_exe()?;
            let log_path = endpoints.home_dir.join("logs").join("upgrade.log");
            let worker_args = build_upgrade_worker_args(
                endpoints,
                &target_binary,
                &args.drain_timeout,
                args.force,
                args.model.as_deref(),
                explicit_or_env_relay.as_deref(),
                explicit_or_env_port,
                explicit_or_env_direnv,
                revive_session.as_deref(),
                args.revive_message.as_deref(),
                &log_path,
            );
            spawn_detached_helper(
                &current_exe,
                &worker_args,
                &log_path,
                DETACHED_CHILD_STRIP_ENV_VARS,
            )?;

            if json_out {
                let summary = json!({
                    "scheduled": true,
                    "binary": target_binary.to_string_lossy(),
                    "log_path": log_path.to_string_lossy(),
                    "revive_session": revive_session,
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "scheduled detached epsilon daemon upgrade (binary={}, log_path={}, revive_session={})",
                    target_binary.display(),
                    log_path.display(),
                    revive_session.as_deref().unwrap_or("none"),
                );
            }
            let _ = io::stdout().flush();
            return Ok(());
        }

        let outcome = perform_daemon_upgrade(
            endpoints,
            &target_binary,
            drain_timeout_ms,
            args.force,
            args.model,
            explicit_or_env_relay,
            explicit_or_env_port,
            explicit_or_env_direnv,
            revive_session.as_deref(),
            args.revive_message.as_deref(),
            None,
        )
        .await?;

        if json_out {
            let summary = json!({
                "old_pid": outcome.old_pid,
                "new_pid": outcome.new_pid,
                "binary": target_binary.to_string_lossy(),
                "revive_count": outcome.drain_outcome.revive_count,
                "drained": outcome.drain_outcome.drained,
                "default_model": outcome.new_default_model,
                "iroh_relay_mode": outcome.new_iroh_relay_mode,
                "iroh_bind_port": outcome.new_iroh_bind_port,
                "direnv_mode": outcome.new_direnv_mode,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else if let Some(old) = outcome.old_pid {
            println!(
                "upgraded epsilon daemon (old_pid={old}, new_pid={}, binary={}, drained={}, revive_count={})",
                outcome.new_pid,
                target_binary.display(),
                outcome.drain_outcome.drained,
                outcome.drain_outcome.revive_count
            );
        } else {
            println!(
                "started epsilon daemon (new_pid={}, binary={}, drained={}, revive_count={})",
                outcome.new_pid,
                target_binary.display(),
                outcome.drain_outcome.drained,
                outcome.drain_outcome.revive_count
            );
        }

        Ok(())
    }
}

async fn run_daemon_upgrade_worker(
    endpoints: &DaemonEndpoints,
    args: DaemonUpgradeWorkerArgs,
) -> CliResult<()> {
    let log_path = args
        .log_path
        .unwrap_or_else(|| endpoints.home_dir.join("logs").join("upgrade.log"));

    #[cfg(not(unix))]
    {
        let _ = (endpoints, args);
        let msg = "`epsilon daemon upgrade-worker` is only supported on Unix platforms";
        append_upgrade_log(&log_path, "error", msg);
        Err(CliError::Usage(msg.to_owned()))
    }

    #[cfg(unix)]
    {
        // SAFETY: `getpgrp()` and `getsid(0)` are pure POSIX process-identity queries.
        let (worker_pgid, worker_sid) = unsafe { (libc::getpgrp(), libc::getsid(0)) };
        append_upgrade_log(
            &log_path,
            "start",
            &format!(
                "worker_pgid={worker_pgid} worker_sid={worker_sid} binary={} socket={} drain_timeout={} force={} revive_session={}",
                args.binary.display(),
                endpoints.socket_path.display(),
                args.drain_timeout,
                args.force,
                args.revive_session.as_deref().unwrap_or("none"),
            ),
        );

        let result: CliResult<UpgradeOutcome> = async {
            let drain_timeout_ms = parse_duration_ms(&args.drain_timeout)?;
            let target_binary = validate_upgrade_binary(&args.binary)?;
            perform_daemon_upgrade(
                endpoints,
                &target_binary,
                drain_timeout_ms,
                args.force,
                args.model,
                args.iroh_relay,
                args.iroh_port,
                args.direnv,
                args.revive_session.as_deref(),
                args.revive_message.as_deref(),
                Some(&log_path),
            )
            .await
        }
        .await;

        match result {
            Ok(outcome) => {
                let old_label = outcome
                    .old_pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "none".to_owned());
                append_upgrade_log(
                    &log_path,
                    "complete",
                    &format!("old_pid={old_label} new_pid={}", outcome.new_pid),
                );
                Ok(())
            }
            Err(err) => {
                append_upgrade_log(&log_path, "error", &format!("error={err}"));
                Err(err)
            }
        }
    }
}

#[cfg(unix)]
fn is_rpc_not_running(err: &epsilon_daemon::RpcClientError) -> bool {
    match err {
        epsilon_daemon::RpcClientError::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::NotFound
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
        ),
        epsilon_daemon::RpcClientError::Disconnected(_) => true,
        epsilon_daemon::RpcClientError::Rpc { .. }
        | epsilon_daemon::RpcClientError::Protocol(_) => false,
    }
}

#[cfg(unix)]
async fn stop_running_daemon_pid(
    endpoints: &DaemonEndpoints,
    expected_pid: Option<u64>,
) -> CliResult<Option<u32>> {
    let daemon_cfg = endpoints.to_daemon_config();
    let pid_path = daemon_cfg.lock_path;

    // Open `pid_path` ONCE and probe `flock` on that exact fd FIRST so we can never race
    // between reading a stale PID and checking a recreated lockfile inode.
    let mut lock_file = match fs::OpenOptions::new().read(true).open(&pid_path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CliError::Io(err)),
    };

    if !probe_fd_lock_held(&lock_file)? {
        drop(lock_file);
        return Ok(None);
    }

    // Only on `EWOULDBLOCK`, read and validate the PID from that exact same open fd.
    let mut raw = String::new();
    lock_file.read_to_string(&mut raw)?;
    let raw_pid = raw.trim();
    let pid: u32 = raw_pid.parse().map_err(|_| {
        CliError::Usage(format!(
            "invalid PID '{}' in '{}'",
            raw_pid,
            pid_path.display()
        ))
    })?;
    if pid <= 1 || pid > i32::MAX as u32 || pid == std::process::id() {
        return Err(CliError::Usage(format!(
            "refusing to signal unsafe PID {pid} from '{}'",
            pid_path.display()
        )));
    }

    if let Some(exp) = expected_pid
        && u64::from(pid) != exp
    {
        return Err(CliError::Usage(format!(
            "refusing to signal mismatched daemon PID (lockfile reports {pid}, daemon.info reports {exp})"
        )));
    }

    // Best-effort cross-check against `daemon.info` over the local socket with a short
    // timeout so a wedged daemon can still be stopped, while a PID mismatch fails closed.
    if expected_pid.is_none()
        && let Ok(Ok(info_pid)) = tokio::time::timeout(
            std::time::Duration::from_millis(2000),
            query_daemon_info_pid(&daemon_cfg.socket_path),
        )
        .await
        && let Some(info_pid) = info_pid
        && info_pid != u64::from(pid)
    {
        return Err(CliError::Usage(format!(
            "refusing to signal mismatched daemon PID (lockfile reports {pid}, daemon.info on '{}' reports {info_pid})",
            daemon_cfg.socket_path.display()
        )));
    }

    // SAFETY: `pid` has been validated to be in `2..=i32::MAX`, distinct from our own PID,
    // read from the exact `flock`-held fd, and (when reachable) cross-checked against
    // `daemon.info`.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            drop(lock_file);
            return Ok(None);
        }
        return Err(CliError::Io(err));
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if !process_is_alive(pid) || !probe_fd_lock_held(&lock_file)? {
            drop(lock_file);
            return Ok(Some(pid));
        }
        if std::time::Instant::now() >= deadline {
            return Err(CliError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "timed out after 5s waiting for epsilon daemon (pid {pid}) to exit after SIGTERM"
                ),
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

#[cfg(unix)]
async fn query_daemon_info(socket_path: &Path) -> Result<Value, epsilon_daemon::RpcClientError> {
    let client = RpcClient::connect_unix(socket_path).await?;
    client.call("daemon.info", json!({})).await
}

#[cfg(unix)]
async fn query_daemon_info_pid(
    socket_path: &Path,
) -> Result<Option<u64>, epsilon_daemon::RpcClientError> {
    let info = query_daemon_info(socket_path).await?;
    Ok(info.get("pid").and_then(Value::as_u64))
}

#[cfg(unix)]
pub(super) fn probe_fd_lock_held(file: &fs::File) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;

    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        // Release immediately so this probe never holds an exclusive lock on the lockfile.
        unsafe {
            let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        Ok(false)
    } else {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            Ok(true)
        } else {
            Err(err)
        }
    }
}

#[cfg(unix)]
pub(super) fn process_is_alive(pid: u32) -> bool {
    // SAFETY: `kill(pid, 0)` probes process existence without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(unix)]
struct ShutdownSignals {
    sigterm: Option<tokio::signal::unix::Signal>,
    sigint: Option<tokio::signal::unix::Signal>,
}

#[cfg(not(unix))]
struct ShutdownSignals;

fn install_shutdown_signals() -> ShutdownSignals {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        ShutdownSignals {
            sigterm: signal(SignalKind::terminate()).ok(),
            sigint: signal(SignalKind::interrupt()).ok(),
        }
    }
    #[cfg(not(unix))]
    {
        ShutdownSignals
    }
}

async fn wait_for_shutdown_signal(signals: ShutdownSignals) {
    #[cfg(unix)]
    {
        let ShutdownSignals {
            mut sigterm,
            mut sigint,
        } = signals;
        match (sigterm.as_mut(), sigint.as_mut()) {
            (Some(term), Some(int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            (Some(term), None) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            (None, Some(int)) => {
                let _ = int.recv().await;
            }
            (None, None) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = signals;
        let _ = tokio::signal::ctrl_c().await;
    }
}
