//! Local per-user daemon path resolution, detached `setsid` auto-start, and transparent
//! `epsilon attach --stdio` NDJSON Unix socket bridging (ADR 0005, PR-05, PR-08).

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use epsilon_daemon::{DaemonConfig, RpcClient, RpcClientError};
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Environment variable overriding the epsilon state home directory (`~/.epsilon`).
pub const ENV_EPSILON_HOME: &str = "EPSILON_HOME";

/// Environment variable overriding the daemon Unix domain socket path.
pub const ENV_EPSILON_SOCK: &str = "EPSILON_SOCK";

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

    #[error("local daemon is not running at '{}' (pass --autostart or run `epsilon daemon`)", socket_path.display())]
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

    let mut child = spawn_detached_daemon(&exe, endpoints)?;
    let deadline = Instant::now() + DEFAULT_AUTOSTART_TIMEOUT;
    let mut poll_delay = DEFAULT_AUTOSTART_INITIAL_POLL;

    loop {
        let last_error = match try_connect_and_ping(&endpoints.socket_path).await {
            Ok(client) => return Ok(client),
            Err(err) => err.to_string(),
        };

        if let Some(status) = child.try_wait()? {
            // Another concurrent client may have won the lock race and started the daemon.
            if let Ok(client) = try_connect_and_ping(&endpoints.socket_path).await {
                return Ok(client);
            }
            return Err(ConnectError::AutostartFailed {
                socket_path: endpoints.socket_path.clone(),
                reason: format!(
                    "daemon exited prematurely with {status} (last probe error: {last_error})"
                ),
            });
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(ConnectError::AutostartFailed {
                socket_path: endpoints.socket_path.clone(),
                reason: format!(
                    "timed out after {}ms waiting for daemon.ping (last error: {last_error})",
                    DEFAULT_AUTOSTART_TIMEOUT.as_millis()
                ),
            });
        }

        let sleep_for = poll_delay.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_for).await;
        poll_delay = (poll_delay * 2).min(DEFAULT_AUTOSTART_MAX_POLL);
    }
}

async fn try_connect_and_ping(socket_path: &Path) -> Result<RpcClient, RpcClientError> {
    let client = RpcClient::connect_unix(socket_path).await?;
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

/// Spawn `epsilon daemon --home <home> --socket <sock>` fully detached in its own session
/// (`setsid`) so it survives parent exit and SSH disconnects (ADR 0005).
pub fn spawn_detached_daemon(
    exe: &Path,
    endpoints: &DaemonEndpoints,
) -> io::Result<std::process::Child> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("daemon")
        .arg("--home")
        .arg(&endpoints.home_dir)
        .arg("--socket")
        .arg(&endpoints.socket_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        // SAFETY: `libc::setsid()` is async-signal-safe and runs between `fork` and `exec` in the
        // child process to create a fresh session with no controlling terminal so the daemon
        // survives parent exit and SSH SIGHUP.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    cmd.spawn()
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
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    bridge_streams(stdin, stdout, stream).await?;
    Ok(())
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
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut daemon_read, mut daemon_write) = tokio::io::split(daemon);

    let in_to_daemon = tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = client_in.read(&mut buf).await?;
            if n == 0 {
                let _ = daemon_write.shutdown().await;
                break;
            }
            daemon_write.write_all(&buf[..n]).await?;
            daemon_write.flush().await?;
        }
        Ok::<(), io::Error>(())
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
            // Client closed stdin (EOF): we half-closed daemon_write, so drain all remaining
            // daemon responses to stdout until daemon closes cleanly.
            let in_err = match in_res {
                Ok(Ok(())) => None,
                Ok(Err(err)) => Some(err),
                Err(err) if err.is_cancelled() => None,
                Err(err) => Some(io::Error::other(format!("stdio bridge reader task failed: {err}"))),
            };
            let out_res = match out_handle.await {
                Ok(res) => res,
                Err(err) if err.is_cancelled() => Ok(()),
                Err(err) => Err(io::Error::other(format!("stdio bridge writer task failed: {err}"))),
            };
            match (out_res, in_err) {
                (Err(err), _) => Err(err),
                (Ok(()), Some(err)) => Err(err),
                (Ok(()), None) => Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
