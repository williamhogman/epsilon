//! Local per-user daemon path resolution, detached `setsid` auto-start, and transparent
//! `epsilon attach --stdio` NDJSON Unix socket bridging (ADR 0005, PR-05, PR-08).

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

pub use epsilon_core::ENV_EPSILON_NODE;
use epsilon_daemon::{DaemonConfig, RpcClient, RpcClientError};
use epsilon_proto::DirenvMode;
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::UnixStream;

/// Environment variable overriding the epsilon state home directory (`~/.epsilon`).
pub const ENV_EPSILON_HOME: &str = "EPSILON_HOME";

/// Environment variable overriding the daemon Unix domain socket path.
pub const ENV_EPSILON_SOCK: &str = "EPSILON_SOCK";

/// Environment variable supplying the default swarm ID inside agent `bash` invocations.
pub const ENV_EPSILON_SWARM: &str = "EPSILON_SWARM";

/// Environment variable supplying the default agent name inside agent `bash` invocations.
pub const ENV_EPSILON_AGENT: &str = "EPSILON_AGENT";

/// Environment variable supplying the default session ID inside agent `bash` invocations.
pub const ENV_EPSILON_SESSION: &str = "EPSILON_SESSION";

/// Environment variable overriding the `iroh` relay mode (`public`, `local`, or `http(s)://...`)
/// for `epsilon daemon`, detached autostart, and `epsilon daemon upgrade` (`[D39]`, `[D8]`).
pub const ENV_EPSILON_IROH_RELAY: &str = "EPSILON_IROH_RELAY";

/// Environment variable overriding the strict local `iroh` UDP bind port (`1..=65535`) for
/// `epsilon daemon`, detached autostart, and `epsilon daemon upgrade` (`--iroh-port`, ADR 0024).
pub const ENV_EPSILON_IROH_PORT: &str = "EPSILON_IROH_PORT";

/// Environment variable overriding the daemon-wide `direnv` mode (`auto`, `on`, or `off`) for
/// `epsilon daemon`, detached autostart, and `epsilon daemon upgrade`.
pub const ENV_EPSILON_DIRENV: &str = "EPSILON_DIRENV";
pub const ENV_EPSILON_PROC_TAG: &str = "EPSILON_PROC_TAG";

/// Optional launch overrides forwarded when spawning a detached local `epsilon daemon`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DaemonLaunchOptions<'a> {
    pub model: Option<&'a str>,
    pub iroh_relay: Option<&'a str>,
    pub iroh_port: Option<u16>,
    pub direnv_mode: Option<DirenvMode>,
}

/// Environment variables stripped from every detached child process (autostarted/upgraded daemon
/// and detached upgrade worker) so stale caller session/swarm/socket/home/node bindings never leak.
pub const DETACHED_CHILD_STRIP_ENV_VARS: &[&str] = &[
    ENV_EPSILON_SESSION,
    ENV_EPSILON_AGENT,
    ENV_EPSILON_SWARM,
    ENV_EPSILON_SOCK,
    ENV_EPSILON_HOME,
    ENV_EPSILON_NODE,
    ENV_EPSILON_PROC_TAG,
];

/// Proposed default initial readiness poll backoff after spawning a detached local daemon.
pub const DEFAULT_AUTOSTART_INITIAL_POLL: Duration = Duration::from_millis(15);

/// Proposed default maximum readiness poll backoff after spawning a detached local daemon.
pub const DEFAULT_AUTOSTART_MAX_POLL: Duration = Duration::from_millis(150);

/// Proposed default overall readiness timeout after spawning a detached local daemon.
pub const DEFAULT_AUTOSTART_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors returned while resolving, starting, connecting to, or bridging the local daemon.
#[derive(Debug, Error)]
pub enum ConnectError {
    #[error("daemon connection I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("daemon RPC error: {0}")]
    Rpc(#[from] RpcClientError),

    #[error("local daemon is not running at '{}' (run `epsilon daemon`, or omit `--no-autostart`)", socket_path.display())]
    DaemonNotRunning { socket_path: PathBuf },

    #[error("failed to auto-start local daemon at '{}': {reason}", socket_path.display())]
    AutostartFailed {
        socket_path: PathBuf,
        reason: String,
    },
}

/// Convenience result alias for connection operations.
pub type ConnectResult<T> = Result<T, ConnectError>;

/// Resolved local daemon home directory and Unix domain socket endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonEndpoints {
    pub home_dir: PathBuf,
    pub socket_path: PathBuf,
    /// True when `--home` or `$EPSILON_HOME` was explicitly provided, isolating `global_config_dir`
    /// under `home_dir/config` instead of `~/.config/epsilon`.
    pub explicit_home: bool,
}

impl DaemonEndpoints {
    /// Resolve daemon endpoints from explicit CLI flags, environment variables (`$EPSILON_HOME`,
    /// `$EPSILON_SOCK`), and `~/.epsilon/daemon.sock` defaults.
    pub fn resolve(cli_home: Option<&Path>, cli_sock: Option<&Path>) -> Self {
        let env_home = non_empty_env_path(ENV_EPSILON_HOME);
        let env_sock = non_empty_env_path(ENV_EPSILON_SOCK);
        Self::resolve_from(cli_home, env_home.as_deref(), cli_sock, env_sock.as_deref())
    }

    /// Pure deterministic resolution helper suitable for unit testing without mutating process env.
    pub fn resolve_from(
        cli_home: Option<&Path>,
        env_home: Option<&Path>,
        cli_sock: Option<&Path>,
        env_sock: Option<&Path>,
    ) -> Self {
        let default_cfg = DaemonConfig::default_paths();
        let (home_dir, explicit_home) = match cli_home.or(env_home) {
            Some(dir) => (dir.to_path_buf(), true),
            None => (default_cfg.home_dir, false),
        };
        let socket_path = match cli_sock.or(env_sock) {
            Some(sock) => sock.to_path_buf(),
            None => home_dir.join("daemon.sock"),
        };
        Self {
            home_dir,
            socket_path,
            explicit_home,
        }
    }

    /// Build a [`DaemonConfig`] matching these resolved endpoints.
    pub fn to_daemon_config(&self) -> DaemonConfig {
        let cfg = if self.explicit_home {
            DaemonConfig::for_home_dir(&self.home_dir)
        } else {
            DaemonConfig::default_paths()
        };
        cfg.with_socket_path(&self.socket_path)
    }
}

fn non_empty_env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
}

fn non_empty_env_str(var: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Open a raw local daemon [`UnixStream`], auto-starting a detached daemon process if the socket
/// is absent or refused and `autostart` is enabled (ADR 0005, ADR 0024).
pub async fn connect_local_unix_stream(
    endpoints: &DaemonEndpoints,
    autostart: bool,
) -> ConnectResult<UnixStream> {
    match UnixStream::connect(&endpoints.socket_path).await {
        Ok(stream) => Ok(stream),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
            ) =>
        {
            if !autostart {
                return Err(ConnectError::DaemonNotRunning {
                    socket_path: endpoints.socket_path.clone(),
                });
            }
            let probe = connect_local_daemon(endpoints, true).await?;
            drop(probe);
            UnixStream::connect(&endpoints.socket_path)
                .await
                .map_err(ConnectError::Io)
        }
        Err(err) => Err(ConnectError::Io(err)),
    }
}

/// Connect to the local daemon over its Unix domain socket, auto-starting a detached daemon
/// process (`setsid`) if the socket is absent or refused and `autostart` is enabled (ADR 0005).
pub async fn connect_local_daemon(
    endpoints: &DaemonEndpoints,
    autostart: bool,
) -> ConnectResult<RpcClient> {
    connect_local_daemon_with_exe(endpoints, autostart, None).await
}

/// Same as [`connect_local_daemon`], allowing callers/tests to specify an explicit `epsilon`
/// executable path when spawning the detached daemon.
pub async fn connect_local_daemon_with_exe(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    exe_override: Option<&Path>,
) -> ConnectResult<RpcClient> {
    connect_local_daemon_with_options(
        endpoints,
        autostart,
        exe_override,
        None,
        None,
        DEFAULT_AUTOSTART_TIMEOUT,
    )
    .await
}

/// Connect to the local daemon (or spawn a detached daemon with optional executable path,
/// `--model` override, `--iroh-relay` override, and custom readiness timeout; used by
/// `epsilon daemon upgrade`, `[D63]`, `[D39]`).
pub async fn connect_local_daemon_with_options(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    exe_override: Option<&Path>,
    model_override: Option<&str>,
    iroh_relay_override: Option<&str>,
    readiness_timeout: Duration,
) -> ConnectResult<RpcClient> {
    connect_local_daemon_with_launch_options(
        endpoints,
        autostart,
        exe_override,
        DaemonLaunchOptions {
            model: model_override,
            iroh_relay: iroh_relay_override,
            iroh_port: None,
            direnv_mode: None,
        },
        readiness_timeout,
    )
    .await
}

/// Connect to the local daemon (or spawn a detached daemon with optional executable path,
/// [`DaemonLaunchOptions`], and custom readiness timeout; used by `epsilon daemon upgrade`).
pub async fn connect_local_daemon_with_launch_options(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    exe_override: Option<&Path>,
    launch_opts: DaemonLaunchOptions<'_>,
    readiness_timeout: Duration,
) -> ConnectResult<RpcClient> {
    match try_connect_and_ping(&endpoints.socket_path).await {
        Ok(client) => return Ok(client),
        Err(err) if is_not_running_error(&err) => {
            if !autostart {
                return Err(ConnectError::DaemonNotRunning {
                    socket_path: endpoints.socket_path.clone(),
                });
            }
        }
        Err(err) => return Err(ConnectError::Rpc(err)),
    }

    let exe = match exe_override {
        Some(path) => path.to_path_buf(),
        None => std::env::current_exe()?,
    };

    let spawn_endpoints = endpoints.clone();
    let spawn_model = launch_opts.model.map(str::to_owned);
    let spawn_iroh_relay = match launch_opts
        .iroh_relay
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| non_empty_env_str(ENV_EPSILON_IROH_RELAY))
    {
        Some(raw) => {
            let parsed = epsilon_bus::RelayConfig::from_cli_str(&raw).map_err(|err| {
                ConnectError::AutostartFailed {
                    socket_path: endpoints.socket_path.clone(),
                    reason: err.to_string(),
                }
            })?;
            Some(parsed.mode_str())
        }
        None => None,
    };
    let spawn_iroh_port = match launch_opts.iroh_port {
        Some(0) => {
            return Err(ConnectError::AutostartFailed {
                socket_path: endpoints.socket_path.clone(),
                reason: "iroh port must be in 1..=65535 (0 is not allowed)".to_owned(),
            });
        }
        Some(port) => Some(port),
        None => match non_empty_env_str(ENV_EPSILON_IROH_PORT) {
            Some(raw) => {
                let port: u16 = raw.parse().map_err(|_| ConnectError::AutostartFailed {
                    socket_path: endpoints.socket_path.clone(),
                    reason: format!(
                        "invalid {ENV_EPSILON_IROH_PORT} value '{raw}': expected an integer in 1..=65535"
                    ),
                })?;
                if port == 0 {
                    return Err(ConnectError::AutostartFailed {
                        socket_path: endpoints.socket_path.clone(),
                        reason: format!(
                            "invalid {ENV_EPSILON_IROH_PORT} value '{raw}': port must be in 1..=65535 (0 is not allowed)"
                        ),
                    });
                }
                Some(port)
            }
            None => None,
        },
    };
    let spawn_direnv_mode = match launch_opts.direnv_mode {
        Some(mode) => Some(mode),
        None => match non_empty_env_str(ENV_EPSILON_DIRENV) {
            Some(raw) => {
                let mode =
                    DirenvMode::parse(&raw).map_err(|reason| ConnectError::AutostartFailed {
                        socket_path: endpoints.socket_path.clone(),
                        reason: format!("invalid {ENV_EPSILON_DIRENV} value: {reason}"),
                    })?;
                Some(mode)
            }
            None => None,
        },
    };
    tokio::task::spawn_blocking(move || {
        spawn_detached_daemon_with_launch_options(
            &exe,
            &spawn_endpoints,
            &DaemonLaunchOptions {
                model: spawn_model.as_deref(),
                iroh_relay: spawn_iroh_relay.as_deref(),
                iroh_port: spawn_iroh_port,
                direnv_mode: spawn_direnv_mode,
            },
        )
    })
    .await
    .map_err(|err| ConnectError::AutostartFailed {
        socket_path: endpoints.socket_path.clone(),
        reason: format!("detached daemon launcher task failed: {err}"),
    })??;

    let deadline = Instant::now() + readiness_timeout;
    let mut poll_delay = DEFAULT_AUTOSTART_INITIAL_POLL;

    loop {
        let last_error = match try_connect_and_ping(&endpoints.socket_path).await {
            Ok(client) => return Ok(client),
            Err(err) => err.to_string(),
        };

        let now = Instant::now();
        if now >= deadline {
            return Err(ConnectError::AutostartFailed {
                socket_path: endpoints.socket_path.clone(),
                reason: format!(
                    "timed out after {}ms waiting for daemon.ping (last error: {last_error})",
                    readiness_timeout.as_millis()
                ),
            });
        }

        let sleep_for = poll_delay.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_for).await;
        poll_delay = (poll_delay * 2).min(DEFAULT_AUTOSTART_MAX_POLL);
    }
}

async fn try_connect_and_ping(socket_path: &Path) -> Result<RpcClient, RpcClientError> {
    let client = RpcClient::connect_unix(socket_path)
        .await?
        .with_default_caller_token(
            std::env::var(epsilon_daemon::state::ENV_EPSILON_CALLER_TOKEN).ok(),
        );
    client.call("daemon.ping", json!({})).await?;
    Ok(client)
}

fn is_not_running_error(err: &RpcClientError) -> bool {
    match err {
        RpcClientError::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::NotFound
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
        ),
        RpcClientError::Disconnected(_) => true,
        RpcClientError::Rpc { .. } | RpcClientError::Protocol(_) => false,
    }
}

/// Build the CLI arguments passed to `epsilon` when auto-starting a detached local daemon.
///
/// Omits `--home` when `endpoints.explicit_home` is `false` so the auto-started daemon resolves
/// `DaemonConfig::default_paths()` and preserves `~/.config/epsilon` (ADR 0006).
pub fn daemon_autostart_args(endpoints: &DaemonEndpoints) -> Vec<OsString> {
    daemon_autostart_args_with_model(endpoints, None)
}

/// Build the CLI arguments passed to `epsilon` when spawning a detached local daemon with an
/// optional explicit `--model` override (`[D63]`).
pub fn daemon_autostart_args_with_model(
    endpoints: &DaemonEndpoints,
    model: Option<&str>,
) -> Vec<OsString> {
    daemon_autostart_args_with_options(endpoints, model, None)
}

/// Build the CLI arguments passed to `epsilon` when spawning a detached local daemon with optional
/// `--model` and `--iroh-relay` overrides (`[D63]`, `[D39]`).
pub fn daemon_autostart_args_with_options(
    endpoints: &DaemonEndpoints,
    model: Option<&str>,
    iroh_relay: Option<&str>,
) -> Vec<OsString> {
    daemon_autostart_args_with_launch_options(
        endpoints,
        &DaemonLaunchOptions {
            model,
            iroh_relay,
            iroh_port: None,
            direnv_mode: None,
        },
    )
}

/// Build the CLI arguments passed to `epsilon` when spawning a detached local daemon with full
/// [`DaemonLaunchOptions`] (`--model`, `--iroh-relay`, `--iroh-port`, `--direnv`).
pub fn daemon_autostart_args_with_launch_options(
    endpoints: &DaemonEndpoints,
    opts: &DaemonLaunchOptions<'_>,
) -> Vec<OsString> {
    let mut args = vec![OsString::from("daemon")];
    if endpoints.explicit_home {
        args.push(OsString::from("--home"));
        args.push(endpoints.home_dir.as_os_str().to_os_string());
    }
    args.push(OsString::from("--socket"));
    args.push(endpoints.socket_path.as_os_str().to_os_string());
    if let Some(m) = opts.model.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(OsString::from("--model"));
        args.push(OsString::from(m));
    }
    if let Some(r) = opts.iroh_relay.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(OsString::from(format!("--iroh-relay={r}")));
    }
    if let Some(port) = opts.iroh_port {
        args.push(OsString::from(format!("--iroh-port={port}")));
    }
    if let Some(mode) = opts.direnv_mode {
        args.push(OsString::from(format!("--direnv={}", mode.as_str())));
    }
    args
}

/// Spawn `epsilon daemon` fully detached via double-fork (`setsid` + background `exec` inside a
/// short-lived `/bin/sh` child that is immediately reaped) so the daemon survives parent exit and
/// SSH disconnects while leaving zero `<defunct>` zombie children in long-lived callers (ADR 0005).
///
/// Creates `<home>/logs` (`0700` on Unix) and redirects daemon stdout/stderr to
/// `<home>/logs/daemon.log` without shell interpolation of any paths.
pub fn spawn_detached_daemon(exe: &Path, endpoints: &DaemonEndpoints) -> io::Result<()> {
    spawn_detached_daemon_with_model(exe, endpoints, None)
}

/// Ensure the parent directory of `log_path` is a real (non-symlink) directory (`0700` on Unix)
/// and open `log_path` in append mode (`0600` via FD-based `fchmod` on Unix), failing closed on
/// symlinks, FIFOs, or any non-regular file.
pub fn open_private_log_file(log_path: &Path) -> io::Result<std::fs::File> {
    if let Some(logs_dir) = log_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match std::fs::symlink_metadata(logs_dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "refusing to use symlink or non-directory log directory '{}'",
                                logs_dir.display()
                            ),
                        ));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    std::fs::create_dir_all(logs_dir)?;
                    let meta = std::fs::symlink_metadata(logs_dir)?;
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "refusing to use symlink or non-directory log directory '{}'",
                                logs_dir.display()
                            ),
                        ));
                    }
                }
                Err(err) => return Err(err),
            }
            std::fs::set_permissions(logs_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(logs_dir)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(log_path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to use non-regular log file '{}'",
                    log_path.display()
                ),
            ));
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
    }
}

/// Ensure the parent directory of `log_path` exists as a non-symlink directory (`0700` on Unix)
/// and pre-create `log_path` as a regular file in append mode (`0600` via FD-based `fchmod` on
/// Unix), failing closed on symlinks or non-regular files.
pub fn ensure_private_log_file(log_path: &Path) -> io::Result<()> {
    open_private_log_file(log_path).map(|_| ())
}

#[cfg(unix)]
fn build_detached_helper_command(
    exe: &Path,
    args: &[OsString],
    log_path: &Path,
    strip_env_vars: &[&str],
) -> std::process::Command {
    let mut cmd = std::process::Command::new("/bin/sh");
    // Pass `exe` as `$0`, `log_path` as `$1`, and `args` as `$2..`; `shift` pops
    // `$1` so `"$@"` forwards only `args` with zero shell interpolation.
    cmd.arg("-c")
        .arg("log=$1; shift; exec \"$0\" \"$@\" </dev/null >>\"$log\" 2>&1 &")
        .arg(exe)
        .arg(log_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    for var in strip_env_vars {
        cmd.env_remove(var);
    }
    cmd
}

/// Spawn a detached background helper process fully isolated in a fresh Unix session via
/// double-fork (`setsid` + background `exec` inside a short-lived `/bin/sh` child that is
/// immediately reaped), with stdin on `/dev/null`, stdout/stderr redirected to `log_path` (`0600`
/// inside a `0700` directory on Unix), zero inherited parent pipe FDs, and `strip_env_vars`
/// removed from the child environment.
pub fn spawn_detached_helper(
    exe: &Path,
    args: &[OsString],
    log_path: &Path,
    strip_env_vars: &[&str],
) -> io::Result<()> {
    // Fail fast if the target executable is absent before launching the detached wrapper.
    let _ = std::fs::metadata(exe)?;

    ensure_private_log_file(log_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        let mut cmd = build_detached_helper_command(exe, args, log_path, strip_env_vars);

        // F1-C3: If invoked from inside a supervised `epsilon-cmd-*` cgroup, pre-build a NUL-terminated
        // path to `<parent>/daemon/cgroup.procs` so the detached helper & replacement daemon migrate
        // out of `epsilon-cmd-*` using strictly async-signal-safe `open`/`write`/`close` in `pre_exec`.
        #[cfg(target_os = "linux")]
        let daemon_cgroup_procs_cstr: Option<std::ffi::CString> =
            detect_parent_daemon_cgroup_procs_cstr();
        #[cfg(target_os = "linux")]
        let daemon_cgroup_procs_ptr: usize = daemon_cgroup_procs_cstr
            .as_ref()
            .map_or(0, |c| c.as_ptr() as usize);

        // SAFETY: `libc::setsid()` and raw `open`/`write`/`close` are async-signal-safe and run
        // between `fork` and `exec` in the intermediate `/bin/sh` child. `daemon_cgroup_procs_cstr`
        // remains alive across `cmd.status()`.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                #[cfg(target_os = "linux")]
                if daemon_cgroup_procs_ptr != 0 {
                    let ptr = daemon_cgroup_procs_ptr as *const libc::c_char;
                    let fd = libc::open(ptr, libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
                    if fd >= 0 {
                        let _ = libc::write(fd, b"0\n".as_ptr().cast::<libc::c_void>(), 2);
                        libc::close(fd);
                    }
                }
                Ok(())
            });
        }
        #[cfg(target_os = "linux")]
        let _keep_cgroup_cstr_alive = daemon_cgroup_procs_cstr;

        let status = cmd.status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "detached launcher exited with {status}"
            )));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let stdout_log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;
        let stderr_log = stdout_log.try_clone()?;
        let mut cmd = std::process::Command::new(exe);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_log))
            .stderr(Stdio::from(stderr_log));
        for var in strip_env_vars {
            cmd.env_remove(var);
        }
        let _child = cmd.spawn()?;
        Ok(())
    }
}

/// If the current Linux process runs inside an `<delegate_root>/epsilon-cmd-*` cgroup, return a
/// pre-built NUL-terminated `CString` for `<delegate_root>/daemon/cgroup.procs` (`F1-C3`).
#[cfg(target_os = "linux")]
pub(crate) fn detect_parent_daemon_cgroup_procs_cstr() -> Option<std::ffi::CString> {
    let raw = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = raw.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    let cur = PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    let leaf = cur.file_name()?.to_str()?;
    if !leaf.starts_with("epsilon-cmd-") {
        return None;
    }
    let procs = cur.parent()?.join("daemon").join("cgroup.procs");
    if !procs.exists() {
        return None;
    }
    std::ffi::CString::new(procs.to_str()?).ok()
}

fn detached_daemon_spawn_spec(
    endpoints: &DaemonEndpoints,
    model: Option<&str>,
    iroh_relay: Option<&str>,
) -> (Vec<OsString>, PathBuf, &'static [&'static str]) {
    detached_daemon_spawn_spec_with_launch_options(
        endpoints,
        &DaemonLaunchOptions {
            model,
            iroh_relay,
            iroh_port: None,
            direnv_mode: None,
        },
    )
}

fn detached_daemon_spawn_spec_with_launch_options(
    endpoints: &DaemonEndpoints,
    opts: &DaemonLaunchOptions<'_>,
) -> (Vec<OsString>, PathBuf, &'static [&'static str]) {
    let log_path = endpoints.home_dir.join("logs").join("daemon.log");
    let daemon_args = daemon_autostart_args_with_launch_options(endpoints, opts);
    (daemon_args, log_path, DETACHED_CHILD_STRIP_ENV_VARS)
}

/// Same as [`spawn_detached_daemon`], passing an optional `--model` override to the spawned daemon
/// (`[D63]`).
pub fn spawn_detached_daemon_with_model(
    exe: &Path,
    endpoints: &DaemonEndpoints,
    model: Option<&str>,
) -> io::Result<()> {
    spawn_detached_daemon_with_options(exe, endpoints, model, None)
}

/// Same as [`spawn_detached_daemon`], passing optional `--model` and `--iroh-relay` overrides to
/// the spawned detached daemon (`[D63]`, `[D39]`).
pub fn spawn_detached_daemon_with_options(
    exe: &Path,
    endpoints: &DaemonEndpoints,
    model: Option<&str>,
    iroh_relay: Option<&str>,
) -> io::Result<()> {
    let (daemon_args, log_path, strip_env) =
        detached_daemon_spawn_spec(endpoints, model, iroh_relay);
    spawn_detached_helper(exe, &daemon_args, &log_path, strip_env)
}

/// Same as [`spawn_detached_daemon`], forwarding full [`DaemonLaunchOptions`] to the spawned
/// detached daemon.
pub fn spawn_detached_daemon_with_launch_options(
    exe: &Path,
    endpoints: &DaemonEndpoints,
    opts: &DaemonLaunchOptions<'_>,
) -> io::Result<()> {
    let (daemon_args, log_path, strip_env) =
        detached_daemon_spawn_spec_with_launch_options(endpoints, opts);
    spawn_detached_helper(exe, &daemon_args, &log_path, strip_env)
}

/// Ensure the local daemon is reachable (auto-starting if `autostart` is true) and transparently
/// bridge NDJSON frames between process `stdin`/`stdout` and the daemon's Unix domain socket
/// (`epsilon attach --stdio [--autostart]`, ADR 0005, PR-05).
pub async fn attach_stdio(endpoints: &DaemonEndpoints, autostart: bool) -> ConnectResult<()> {
    // Verify readiness (and auto-start if needed), then drop the probe client and bridge a raw
    // UnixStream directly so framing is zero-overhead and preserves exact NDJSON bytes.
    let probe = connect_local_daemon(endpoints, autostart).await?;
    drop(probe);

    let stream = UnixStream::connect(&endpoints.socket_path).await?;
    let stdin = open_async_stdin()?;
    let stdout = tokio::io::stdout();
    bridge_streams(stdin, stdout, stream).await?;
    Ok(())
}

#[cfg(unix)]
struct NonBlockingStdinFd {
    fd: std::os::fd::OwnedFd,
    orig_flags: libc::c_int,
}

#[cfg(unix)]
impl std::os::fd::AsFd for NonBlockingStdinFd {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for NonBlockingStdinFd {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(unix)]
impl Drop for NonBlockingStdinFd {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        if (self.orig_flags & libc::O_NONBLOCK) == 0 {
            // SAFETY: restoring the saved `F_GETFL` status flags on our still-open dup'd fd
            // ensures we never leave the caller's tty stdin in non-blocking mode after exit.
            unsafe {
                let _ = libc::fcntl(self.fd.as_raw_fd(), libc::F_SETFL, self.orig_flags);
            }
        }
    }
}

/// Non-blocking Unix `AsyncRead` wrapper around a dup'd `STDIN_FILENO` registered with Tokio's
/// `AsyncFd` reactor so aborting the stdin reader task on daemon EOF cancels immediately without
/// parking an uncancellable `spawn_blocking` thread on Tokio runtime shutdown.
#[cfg(unix)]
enum AsyncStdin {
    Async(tokio::io::unix::AsyncFd<NonBlockingStdinFd>),
    Immediate(std::fs::File),
}

#[cfg(unix)]
impl AsyncRead for AsyncStdin {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use std::os::fd::AsRawFd;

        match self.get_mut() {
            Self::Async(async_fd) => loop {
                let mut guard = ready!(async_fd.poll_read_ready(cx))?;
                let unfilled = buf.initialize_unfilled();
                match guard.try_io(|inner| read_raw_fd(inner.get_ref().as_raw_fd(), unfilled)) {
                    Ok(Ok(n)) => {
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Ok(Err(err)) => return Poll::Ready(Err(err)),
                    Err(_would_block) => continue,
                }
            },
            Self::Immediate(file) => {
                use std::io::Read;
                let unfilled = buf.initialize_unfilled();
                match file.read(unfilled) {
                    Ok(n) => {
                        buf.advance(n);
                        Poll::Ready(Ok(()))
                    }
                    Err(err) => Poll::Ready(Err(err)),
                }
            }
        }
    }
}

#[cfg(unix)]
fn read_raw_fd(fd: std::os::fd::RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `fd` is a valid open file descriptor and `buf` is a valid writable slice.
        let res = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if res >= 0 {
            return Ok(res as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
fn dup_stdin_cloexec() -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};

    // SAFETY: `F_DUPFD_CLOEXEC` duplicates `STDIN_FILENO` with `FD_CLOEXEC` set so we hold an
    // independent descriptor without ever closing fd 0 when our wrapper drops.
    let raw = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly allocated valid file descriptor returned by `fcntl`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(unix)]
fn is_regular_file(fd: std::os::fd::RawFd) -> io::Result<bool> {
    // SAFETY: zero-initialized `libc::stat` passed to `fstat` on a valid open fd.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFREG)
}

#[cfg(unix)]
fn open_async_stdin() -> io::Result<AsyncStdin> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    let owned = dup_stdin_cloexec()?;
    if is_regular_file(owned.as_raw_fd())? {
        return Ok(AsyncStdin::Immediate(std::fs::File::from(owned)));
    }

    // SAFETY: `F_GETFL` on a valid open descriptor is safe.
    let orig_flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
    if orig_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (orig_flags & libc::O_NONBLOCK) == 0 {
        // SAFETY: enables `O_NONBLOCK` on the dup'd descriptor; `NonBlockingStdinFd::drop`
        // restores `orig_flags` when the bridge finishes or aborts.
        let res = unsafe {
            libc::fcntl(
                owned.as_raw_fd(),
                libc::F_SETFL,
                orig_flags | libc::O_NONBLOCK,
            )
        };
        if res < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let wrapped = NonBlockingStdinFd {
        fd: owned,
        orig_flags,
    };
    // SAFETY: `wrapped` owns an `OwnedFd` that remains open and valid for the entire lifetime of
    // the returned `AsyncFd`; `AsyncFd` deregisters before dropping `wrapped`.
    match unsafe { AsyncFd::register_with_interest(wrapped, Interest::READABLE) } {
        Ok(async_fd) => Ok(AsyncStdin::Async(async_fd)),
        Err(err) => {
            // Converting to `io::Error` drops the returned `NonBlockingStdinFd`, restoring
            // `orig_flags` before re-duping non-pollable descriptors such as `/dev/null` on Linux.
            let io_err: io::Error = err.into();
            if io_err.raw_os_error() == Some(libc::EPERM) {
                let fallback = dup_stdin_cloexec()?;
                Ok(AsyncStdin::Immediate(std::fs::File::from(fallback)))
            } else {
                Err(io_err)
            }
        }
    }
}

#[cfg(not(unix))]
fn open_async_stdin() -> io::Result<tokio::io::Stdin> {
    Ok(tokio::io::stdin())
}

/// Bidirectionally bridge an arbitrary client `(reader, writer)` pair to a daemon stream with
/// immediate flush on every chunk and half-close propagation on client EOF so in-flight RPC
/// responses drain cleanly before exit (`PR-05`).
pub async fn bridge_streams<R, W, S>(
    mut client_in: R,
    mut client_out: W,
    daemon: S,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut daemon_read, mut daemon_write) = tokio::io::split(daemon);

    let in_to_daemon = tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        let res = loop {
            match client_in.read(&mut buf).await {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    if let Err(err) = daemon_write.write_all(&buf[..n]).await {
                        break Err(err);
                    }
                    if let Err(err) = daemon_write.flush().await {
                        break Err(err);
                    }
                }
                Err(err) => break Err(err),
            }
        };
        let _ = daemon_write.shutdown().await;
        res
    });

    let daemon_to_out = tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = daemon_read.read(&mut buf).await?;
            if n == 0 {
                let _ = client_out.flush().await;
                break;
            }
            client_out.write_all(&buf[..n]).await?;
            client_out.flush().await?;
        }
        Ok::<(), io::Error>(())
    });

    let mut in_handle = in_to_daemon;
    let mut out_handle = daemon_to_out;

    tokio::select! {
        out_res = &mut out_handle => {
            // Daemon closed connection: stop waiting on stdin immediately so attach exits cleanly.
            in_handle.abort();
            match out_res {
                Ok(res) => res,
                Err(err) if err.is_cancelled() => Ok(()),
                Err(err) => Err(io::Error::other(format!("stdio bridge writer task failed: {err}"))),
            }
        }
        in_res = &mut in_handle => {
            match in_res {
                Ok(Ok(())) => {
                    // Client closed stdin cleanly (EOF): we half-closed daemon_write, so drain
                    // all remaining daemon responses to stdout until daemon closes cleanly.
                    match out_handle.await {
                        Ok(res) => res,
                        Err(err) if err.is_cancelled() => Ok(()),
                        Err(err) => Err(io::Error::other(format!("stdio bridge writer task failed: {err}"))),
                    }
                }
                Ok(Err(err)) => {
                    // Client input or daemon write errored: abort `out_handle` immediately so we
                    // never hang waiting on a daemon stream that does not close on its own.
                    out_handle.abort();
                    Err(err)
                }
                Err(err) if err.is_cancelled() => {
                    out_handle.abort();
                    Ok(())
                }
                Err(err) => {
                    out_handle.abort();
                    Err(io::Error::other(format!("stdio bridge reader task failed: {err}")))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingReader {
        kind: io::ErrorKind,
        message: &'static str,
    }

    impl AsyncRead for FailingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(self.kind, self.message)))
        }
    }

    #[test]
    fn endpoints_precedence_cli_over_env_over_default() {
        let ep = DaemonEndpoints::resolve_from(
            Some(Path::new("/cli/home")),
            Some(Path::new("/env/home")),
            Some(Path::new("/cli/custom.sock")),
            Some(Path::new("/env/custom.sock")),
        );
        assert_eq!(ep.home_dir, PathBuf::from("/cli/home"));
        assert_eq!(ep.socket_path, PathBuf::from("/cli/custom.sock"));
        assert!(ep.explicit_home);

        let ep_env = DaemonEndpoints::resolve_from(
            None,
            Some(Path::new("/env/home")),
            None,
            Some(Path::new("/env/custom.sock")),
        );
        assert_eq!(ep_env.home_dir, PathBuf::from("/env/home"));
        assert_eq!(ep_env.socket_path, PathBuf::from("/env/custom.sock"));
        assert!(ep_env.explicit_home);

        let ep_home_only =
            DaemonEndpoints::resolve_from(Some(Path::new("/isolated/home")), None, None, None);
        assert_eq!(ep_home_only.home_dir, PathBuf::from("/isolated/home"));
        assert_eq!(
            ep_home_only.socket_path,
            PathBuf::from("/isolated/home/daemon.sock")
        );
        assert!(ep_home_only.explicit_home);
        let cfg = ep_home_only.to_daemon_config();
        assert_eq!(
            cfg.global_config_dir,
            PathBuf::from("/isolated/home/config")
        );
    }

    #[test]
    fn autostart_args_omit_home_unless_explicit() {
        let default_ep = DaemonEndpoints::resolve_from(None, None, None, None);
        assert!(!default_ep.explicit_home);
        let default_args = daemon_autostart_args(&default_ep);
        assert_eq!(default_args[0], OsString::from("daemon"));
        assert!(
            !default_args.contains(&OsString::from("--home")),
            "default autostart must omit --home to preserve ~/.config/epsilon: {default_args:?}"
        );
        assert_eq!(
            default_args,
            vec![
                OsString::from("daemon"),
                OsString::from("--socket"),
                default_ep.socket_path.as_os_str().to_os_string(),
            ]
        );

        let custom_sock_only =
            DaemonEndpoints::resolve_from(None, None, Some(Path::new("/tmp/custom.sock")), None);
        assert!(!custom_sock_only.explicit_home);
        let custom_sock_args = daemon_autostart_args(&custom_sock_only);
        assert!(!custom_sock_args.contains(&OsString::from("--home")));
        assert_eq!(
            custom_sock_args,
            vec![
                OsString::from("daemon"),
                OsString::from("--socket"),
                OsString::from("/tmp/custom.sock"),
            ]
        );

        let explicit_ep =
            DaemonEndpoints::resolve_from(Some(Path::new("/isolated/home")), None, None, None);
        assert!(explicit_ep.explicit_home);
        let explicit_args = daemon_autostart_args(&explicit_ep);
        assert_eq!(
            explicit_args,
            vec![
                OsString::from("daemon"),
                OsString::from("--home"),
                OsString::from("/isolated/home"),
                OsString::from("--socket"),
                OsString::from("/isolated/home/daemon.sock"),
            ]
        );
    }

    #[tokio::test]
    async fn bridge_streams_returns_promptly_on_client_in_io_error() {
        let failing_in = FailingReader {
            kind: io::ErrorKind::BrokenPipe,
            message: "injected stdin read failure",
        };
        let (client_out, _client_out_reader) = tokio::io::duplex(1024);
        let (daemon_client_end, mut daemon_server_end) = tokio::io::duplex(1024);

        // Keep `daemon_server_end` completely open (never writing or closing) to ensure
        // `bridge_streams` aborts `out_handle` immediately instead of hanging forever.
        let bridge_res = tokio::time::timeout(
            Duration::from_secs(2),
            bridge_streams(failing_in, client_out, daemon_client_end),
        )
        .await
        .expect("bridge_streams must not hang when client_in errors");

        let err = bridge_res.expect_err("client_in error must propagate");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // Verify `in_to_daemon` also half-closed `daemon_write` on error exit.
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(1), daemon_server_end.read(&mut buf))
            .await
            .expect("daemon side should observe EOF promptly")
            .expect("read daemon side");
        assert_eq!(n, 0, "daemon_write should be shut down on client_in error");
    }

    #[test]
    fn detached_daemon_strips_all_stale_env_vars_unconditionally() {
        let explicit_ep =
            DaemonEndpoints::resolve_from(Some(Path::new("/isolated/home")), None, None, None);
        assert!(explicit_ep.explicit_home);

        let default_ep =
            DaemonEndpoints::resolve_from(None, None, Some(Path::new("/tmp/custom.sock")), None);
        assert!(!default_ep.explicit_home);

        for ep in [&explicit_ep, &default_ep] {
            let (args, log_path, strip_env) =
                detached_daemon_spawn_spec(ep, Some("gpt-5.4"), Some("local"));
            assert_eq!(strip_env, DETACHED_CHILD_STRIP_ENV_VARS);
            assert_eq!(ep.explicit_home, args.contains(&OsString::from("--home")));
            assert!(args.contains(&OsString::from("--socket")));

            #[cfg(unix)]
            {
                let cmd = build_detached_helper_command(
                    Path::new("/bin/true"),
                    &args,
                    &log_path,
                    strip_env,
                );
                let removed: Vec<&std::ffi::OsStr> = cmd
                    .get_envs()
                    .filter_map(|(k, v)| v.is_none().then_some(k))
                    .collect();
                for expected in [
                    ENV_EPSILON_SESSION,
                    ENV_EPSILON_AGENT,
                    ENV_EPSILON_SWARM,
                    ENV_EPSILON_SOCK,
                    ENV_EPSILON_HOME,
                    ENV_EPSILON_NODE,
                ] {
                    assert!(
                        removed.contains(&std::ffi::OsStr::new(expected)),
                        "explicit_home={} must strip {expected}, got removed={removed:?}",
                        ep.explicit_home
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_log_file_rejects_symlinks_and_fifo_without_chmodding_targets() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

        let temp = tempfile::TempDir::new().expect("tempdir");
        let victim_dir = temp.path().join("victim-dir");
        std::fs::create_dir(&victim_dir).expect("create victim dir");
        std::fs::set_permissions(&victim_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod victim dir 0755");
        let victim_file = temp.path().join("victim-file.txt");
        std::fs::write(&victim_file, b"untouched").expect("write victim file");
        std::fs::set_permissions(&victim_file, std::fs::Permissions::from_mode(0o644))
            .expect("chmod victim file 0644");

        // 1. Symlink at `<home>/logs` pointing to an existing directory must fail closed without chmodding target.
        let home_dir_link = temp.path().join("home-dir-link");
        std::fs::create_dir(&home_dir_link).expect("create home_dir_link");
        symlink(&victim_dir, home_dir_link.join("logs")).expect("symlink logs -> victim_dir");
        let err = ensure_private_log_file(&home_dir_link.join("logs").join("upgrade.log"))
            .expect_err("symlinked logs dir must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::metadata(&victim_dir).unwrap().permissions().mode() & 0o777,
            0o755,
            "victim_dir permissions must remain untouched"
        );
        assert!(
            !victim_dir.join("upgrade.log").exists(),
            "must not create log file inside symlinked logs dir target"
        );

        // 2. Dangling symlink at `<home>/logs` must fail closed without creating target.
        let home_dangling = temp.path().join("home-dangling");
        std::fs::create_dir(&home_dangling).expect("create home_dangling");
        let dangling_target = temp.path().join("must-not-exist-dir");
        symlink(&dangling_target, home_dangling.join("logs")).expect("dangling logs symlink");
        let err = ensure_private_log_file(&home_dangling.join("logs").join("upgrade.log"))
            .expect_err("dangling symlinked logs dir must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!dangling_target.exists());

        // 3. Symlink at `<home>/logs/upgrade.log` must fail closed without following or chmodding target.
        let home_file_link = temp.path().join("home-file-link");
        let logs_dir = home_file_link.join("logs");
        std::fs::create_dir_all(&logs_dir).expect("create logs_dir");
        symlink(&victim_file, logs_dir.join("upgrade.log"))
            .expect("symlink upgrade.log -> victim_file");
        assert!(
            ensure_private_log_file(&logs_dir.join("upgrade.log")).is_err(),
            "symlinked upgrade.log must fail closed"
        );
        assert_eq!(
            std::fs::metadata(&victim_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644,
            "victim_file permissions must remain untouched"
        );
        assert_eq!(std::fs::read(&victim_file).unwrap(), b"untouched");

        // 4. FIFO at `<home>/logs/upgrade.log` must fail closed without blocking or chmodding (both without and with a reader).
        let fifo_path = logs_dir.join("fifo.log");
        let fifo_cstr =
            std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).expect("fifo CString");
        // SAFETY: `fifo_cstr` is a valid NUL-terminated path for POSIX `mkfifo`.
        assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o644) }, 0);
        std::fs::set_permissions(&fifo_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod fifo 0644");
        assert!(
            ensure_private_log_file(&fifo_path).is_err(),
            "FIFO without reader must fail closed without blocking"
        );
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo_path)
            .expect("open FIFO reader non-blocking");
        let err = ensure_private_log_file(&fifo_path)
            .expect_err("FIFO with reader must fail closed on non-regular file check");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::metadata(&fifo_path).unwrap().permissions().mode() & 0o777,
            0o644,
            "FIFO permissions must remain untouched"
        );

        // 5. Positive control: regular file in real directory tightens to 0700/0600.
        let ok_home = temp.path().join("home-ok");
        let ok_logs = ok_home.join("logs");
        std::fs::create_dir_all(&ok_logs).expect("create ok_logs");
        std::fs::set_permissions(&ok_logs, std::fs::Permissions::from_mode(0o755))
            .expect("chmod ok_logs 0755");
        let ok_log = ok_logs.join("upgrade.log");
        std::fs::write(&ok_log, b"prior\n").expect("write ok_log");
        std::fs::set_permissions(&ok_log, std::fs::Permissions::from_mode(0o644))
            .expect("chmod ok_log 0644");
        ensure_private_log_file(&ok_log).expect("regular log file must succeed");
        assert_eq!(
            std::fs::metadata(&ok_logs).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&ok_log).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
