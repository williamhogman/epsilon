//! SSH remote VM transport, fail-closed host validation (`PR-08`), and auto-reconnecting
//! TUI RPC transport adapter (`PR-05`, ADR 0005, ADR 0010).

use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use epsilon_daemon::{RpcClient, RpcClientError};
use epsilon_proto::{
    DaemonEvent, EventEnvelope, EventScope, SessionEntry, SessionMeta, SessionState, SwarmRoster,
};
use epsilon_tui::{
    ChannelTransport, ChannelTransportHandle, ConnectionStatus, ConnectionTarget, PendingRpcCall,
    SessionSnapshot, SessionSummary as TuiSessionSummary, SwarmSnapshot, TransportError,
    TuiSnapshot,
};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::connect::{ConnectError, DaemonEndpoints, connect_local_daemon};

/// Environment variable allowing tests or users to override the system `ssh` binary.
pub const ENV_EPSILON_SSH_BIN: &str = "EPSILON_SSH_BIN";

/// Environment variable supplying an explicit SSH private identity key path (ADR 0018, `PR-08`).
pub const ENV_EPSILON_SSH_KEY: &str = "EPSILON_SSH_KEY";

/// Proposed default initial SSH reconnect backoff (`"TBD, measure first"` in north-star docs).
pub const DEFAULT_RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);

/// Proposed default maximum SSH reconnect backoff.
pub const DEFAULT_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Maximum captured SSH stderr bytes retained for diagnostic reconnect messages.
const MAX_STDERR_CAPTURE_BYTES: usize = 4096;

/// Fixed constant remote attach fallback command used strictly once when non-interactive SSH
/// exits with status `127` (`epsilon` not on the minimal login `$PATH`, e.g. Nix profile installs).
pub const SSH_ATTACH_NIX_PATH_FALLBACK_CMD: &str = r#"PATH="$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/run/current-system/sw/bin:$HOME/.local/bin:$PATH" exec epsilon attach --stdio --autostart"#;

/// Return `true` iff a failed initial `ssh ... epsilon attach --stdio --autostart` attempt exited
/// with status `127` (`command not found`) and should retry once with
/// [`SSH_ATTACH_NIX_PATH_FALLBACK_CMD`].
pub fn should_retry_ssh_attach_with_nix_path(exit_code: Option<i32>) -> bool {
    exit_code == Some(127)
}

/// Boxed `Send` future returned by [`TransportConnector::connect`].
pub type ConnectFuture<'a> = Pin<Box<dyn Future<Output = SshResult<ConnectedClient>> + Send + 'a>>;

/// Errors returned by SSH host validation, subprocess spawning, or reconnecting transports.
#[derive(Debug, Error)]
pub enum SshError {
    #[error("invalid SSH host '{host}': {reason}")]
    InvalidHost { host: String, reason: String },

    #[error("invalid SSH identity key '{}': {reason}", path.display())]
    InvalidKey { path: PathBuf, reason: String },

    #[error("invalid SSH port '{port}': {reason}")]
    InvalidPort { port: u16, reason: String },

    #[error("invalid SSH user '{user}': {reason}")]
    InvalidUser { user: String, reason: String },

    #[error("failed to spawn SSH binary '{binary}': {source}")]
    Spawn {
        binary: String,
        #[source]
        source: io::Error,
    },

    #[error("SSH connection to '{host}' failed: {reason}")]
    ConnectionFailed { host: String, reason: String },

    #[error("local daemon connection failed: {0}")]
    Local(#[from] ConnectError),

    #[error("{0}")]
    Mesh(String),

    #[error("RPC error: {0}")]
    Rpc(#[from] RpcClientError),
}

/// Convenience result alias for SSH transport operations.
pub type SshResult<T> = Result<T, SshError>;

/// Strictly validate an SSH destination string fail-closed (`PR-08`).
///
/// Rejects empty hosts, leading `-` (preventing SSH option injection such as `-oProxyCommand=...`),
/// whitespace, ASCII control characters, NUL bytes, and shell metacharacters.
pub fn validate_ssh_host(host: &str) -> SshResult<()> {
    if host.is_empty() {
        return Err(SshError::InvalidHost {
            host: host.to_owned(),
            reason: "host must not be empty".to_owned(),
        });
    }
    if host.starts_with('-') {
        return Err(SshError::InvalidHost {
            host: host.to_owned(),
            reason: "host must not start with '-' (option injection rejected)".to_owned(),
        });
    }
    for ch in host.chars() {
        if ch == '\0' || ch.is_control() || ch.is_whitespace() {
            return Err(SshError::InvalidHost {
                host: host.to_owned(),
                reason: "host must not contain whitespace or control characters".to_owned(),
            });
        }
        let allowed =
            ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '@' | ':' | '[' | ']');
        if !allowed {
            return Err(SshError::InvalidHost {
                host: host.to_owned(),
                reason: format!("host contains disallowed character '{ch}'"),
            });
        }
    }
    let at_count = host.bytes().filter(|&b| b == b'@').count();
    if at_count > 1 {
        return Err(SshError::InvalidHost {
            host: host.to_owned(),
            reason: "host must contain at most one '@' separator".to_owned(),
        });
    }
    if let Some((user, hostname)) = host.split_once('@') {
        if user.is_empty() {
            return Err(SshError::InvalidHost {
                host: host.to_owned(),
                reason: "SSH username before '@' must not be empty".to_owned(),
            });
        }
        if hostname.is_empty() {
            return Err(SshError::InvalidHost {
                host: host.to_owned(),
                reason: "SSH hostname after '@' must not be empty".to_owned(),
            });
        }
        if hostname.starts_with('-') {
            return Err(SshError::InvalidHost {
                host: host.to_owned(),
                reason:
                    "SSH hostname after '@' must not start with '-' (option injection rejected)"
                        .to_owned(),
            });
        }
    }
    Ok(())
}

/// Return the configured SSH executable (`$EPSILON_SSH_BIN` if non-empty, else `"ssh"`).
pub fn ssh_binary() -> String {
    std::env::var(ENV_EPSILON_SSH_BIN)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "ssh".to_owned())
}

/// Resolve an optional SSH identity key from explicit CLI `--ssh-key` or `$EPSILON_SSH_KEY`.
pub fn resolve_ssh_key(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    std::env::var_os(ENV_EPSILON_SSH_KEY)
        .filter(|v| !v.is_empty() && v.to_str().is_none_or(|s| !s.trim().is_empty()))
        .map(PathBuf::from)
}

/// Strictly validate an explicit SSH identity key file fail-closed (`PR-08`, ADR 0018).
///
/// Rejects empty/control/leading-`-` paths, non-existent paths, non-regular files (directories,
/// FIFOs, sockets, devices), and on Unix any key readable/writable/executable by group or others
/// or executable by owner (must be `0600` or `0400`).
pub fn validate_ssh_key_path(path: &Path) -> SshResult<()> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(SshError::InvalidKey {
            path: path.to_path_buf(),
            reason: "identity key path must not be empty".to_owned(),
        });
    }
    if raw_bytes.starts_with(b"-") {
        return Err(SshError::InvalidKey {
            path: path.to_path_buf(),
            reason: "identity key path must not start with '-' (option injection rejected)"
                .to_owned(),
        });
    }
    if raw_bytes.iter().any(|&b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(SshError::InvalidKey {
            path: path.to_path_buf(),
            reason: "identity key path must not contain NUL or control characters".to_owned(),
        });
    }

    let meta = fs::metadata(path).map_err(|err| SshError::InvalidKey {
        path: path.to_path_buf(),
        reason: format!("failed to stat identity key: {err}"),
    })?;
    if !meta.is_file() {
        return Err(SshError::InvalidKey {
            path: path.to_path_buf(),
            reason: "identity key must be a regular file".to_owned(),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(SshError::InvalidKey {
                path: path.to_path_buf(),
                reason: format!(
                    "permissions {mode:04o} are too open; group/other access must be disabled (require 0600 or 0400)"
                ),
            });
        }
        if (mode & 0o100) != 0 {
            return Err(SshError::InvalidKey {
                path: path.to_path_buf(),
                reason: format!(
                    "permissions {mode:04o} must not be executable (require 0600 or 0400)"
                ),
            });
        }
        if (mode & 0o400) == 0 {
            return Err(SshError::InvalidKey {
                path: path.to_path_buf(),
                reason: format!(
                    "permissions {mode:04o} are not owner-readable (require 0600 or 0400)"
                ),
            });
        }
    }

    Ok(())
}

/// Strictly validate an explicit SSH TCP port fail-closed (`PR-08`).
pub fn validate_ssh_port(port: u16) -> SshResult<()> {
    if port == 0 {
        return Err(SshError::InvalidPort {
            port,
            reason: "port must be in 1..=65535".to_owned(),
        });
    }
    Ok(())
}

/// Strictly validate an explicit SSH username (`-l <user>`) fail-closed (`PR-08`).
///
/// Rejects empty strings, leading `'-'` (option injection), `@`, whitespace, control/NUL chars,
/// excessive length, and shell metacharacters.
pub fn validate_ssh_user(user: &str) -> SshResult<()> {
    if user.is_empty() {
        return Err(SshError::InvalidUser {
            user: user.to_owned(),
            reason: "username must not be empty".to_owned(),
        });
    }
    if user.len() > 128 {
        return Err(SshError::InvalidUser {
            user: user.to_owned(),
            reason: "username exceeds 128 bytes".to_owned(),
        });
    }
    if user.starts_with('-') {
        return Err(SshError::InvalidUser {
            user: user.to_owned(),
            reason: "username must not start with '-' (option injection rejected)".to_owned(),
        });
    }
    for ch in user.chars() {
        if ch == '\0' || ch.is_control() || ch.is_whitespace() {
            return Err(SshError::InvalidUser {
                user: user.to_owned(),
                reason: "username must not contain whitespace or control characters".to_owned(),
            });
        }
        let allowed = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_');
        if !allowed {
            return Err(SshError::InvalidUser {
                user: user.to_owned(),
                reason: format!("username contains disallowed character '{ch}'"),
            });
        }
    }
    Ok(())
}

/// Fail-closed SSH driver invocation options (ADR 0018, `PR-08`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshConnectOptions {
    pub identity_key: Option<PathBuf>,
    pub batch_mode: bool,
    pub port: Option<u16>,
    pub user: Option<String>,
    /// Opt-in first-contact SSH host key acceptance (`-o StrictHostKeyChecking=accept-new`).
    /// Never emits `StrictHostKeyChecking=no`; changed/MITM host keys always fail closed.
    pub accept_host_key: bool,
}

/// Return `true` when OpenSSH output indicates an unknown first-contact host key rather than a
/// changed/MITM host key (`REMOTE HOST IDENTIFICATION HAS CHANGED`).
pub fn is_ssh_host_key_verification_failure(stderr_or_msg: &str) -> bool {
    let lower = stderr_or_msg.to_ascii_lowercase();
    if lower.contains("remote host identification has changed")
        || lower.contains("offending")
        || lower.contains("possible dns spoofing")
    {
        return false;
    }
    lower.contains("host key verification failed")
        || lower.contains("authenticity of host")
        || lower.contains("are you sure you want to continue connecting")
}

/// Build an actionable error hint when SSH host-key verification fails without `--accept-host-key`.
pub fn format_ssh_host_key_hint(host: &str) -> String {
    format!(
        "SSH host key for '{host}' is not yet in known_hosts. Either connect once with `ssh {host}` to verify the host fingerprint, or re-run with `--accept-host-key` (uses `StrictHostKeyChecking=accept-new`; changed keys still fail closed)."
    )
}

fn is_real_ssh_binary(binary: &str) -> bool {
    Path::new(binary)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "ssh" || name == "ssh.exe")
}

/// Validate host & optional identity key/port/user and build fail-closed `ssh` option prefix
/// terminating in `-- <host>` (`PR-08`, ADR 0018).
pub fn build_ssh_prefix_args(host: &str, opts: &SshConnectOptions) -> SshResult<Vec<OsString>> {
    validate_ssh_host(host)?;
    if let Some(ref key) = opts.identity_key {
        validate_ssh_key_path(key)?;
    }
    if let Some(port) = opts.port {
        validate_ssh_port(port)?;
    }
    if let Some(ref user) = opts.user {
        validate_ssh_user(user)?;
        if host.contains('@') {
            return Err(SshError::InvalidUser {
                user: user.clone(),
                reason: "cannot specify both 'user@host' in --ssh and explicit --ssh-user"
                    .to_owned(),
            });
        }
    }

    let mut args: Vec<OsString> = Vec::with_capacity(16);
    args.push(OsString::from("-T"));
    if opts.batch_mode || opts.identity_key.is_some() {
        args.push(OsString::from("-o"));
        args.push(OsString::from("BatchMode=yes"));
    }
    if opts.accept_host_key {
        args.push(OsString::from("-o"));
        args.push(OsString::from("StrictHostKeyChecking=accept-new"));
    }
    if let Some(ref key) = opts.identity_key {
        args.push(OsString::from("-o"));
        args.push(OsString::from("IdentitiesOnly=yes"));
        args.push(OsString::from("-i"));
        args.push(key.as_os_str().to_os_string());
    }
    if let Some(port) = opts.port {
        args.push(OsString::from("-p"));
        args.push(OsString::from(port.to_string()));
    }
    if let Some(ref user) = opts.user {
        args.push(OsString::from("-l"));
        args.push(OsString::from(user));
    }
    args.push(OsString::from("--"));
    args.push(OsString::from(host));
    Ok(args)
}

/// Validate host & optional identity key/port/user and build fail-closed shell-free `ssh` argv
/// (`PR-08`, ADR 0018).
pub fn build_ssh_args(host: &str, opts: &SshConnectOptions) -> SshResult<Vec<OsString>> {
    let mut args = build_ssh_prefix_args(host, opts)?;
    args.push(OsString::from("epsilon"));
    args.push(OsString::from("attach"));
    args.push(OsString::from("--stdio"));
    args.push(OsString::from("--autostart"));
    Ok(args)
}

/// Build fail-closed `ssh` argv for a one-shot non-interactive remote command (always enforces
/// `BatchMode=yes`, plus `IdentitiesOnly=yes` when a key is supplied).
pub fn build_ssh_command_args(
    host: &str,
    opts: &SshConnectOptions,
    remote_args: &[OsString],
) -> SshResult<Vec<OsString>> {
    if remote_args.is_empty() {
        return Err(SshError::ConnectionFailed {
            host: host.to_owned(),
            reason: "remote SSH command must not be empty".to_owned(),
        });
    }
    for arg in remote_args {
        if arg.as_encoded_bytes().contains(&0) {
            return Err(SshError::ConnectionFailed {
                host: host.to_owned(),
                reason: "remote SSH command argument must not contain NUL bytes".to_owned(),
            });
        }
    }
    let mut hardened = opts.clone();
    hardened.batch_mode = true;
    let mut args = build_ssh_prefix_args(host, &hardened)?;
    args.extend(remote_args.iter().cloned());
    Ok(args)
}

/// Guard holding a live `ssh -T -- <host> epsilon attach --stdio --autostart` subprocess and its
/// captured stderr buffer alongside an [`RpcClient`].
pub struct SshProcessHandle {
    host: String,
    child: Child,
    stderr_buf: Arc<Mutex<String>>,
    stderr_task: Option<JoinHandle<()>>,
}

impl SshProcessHandle {
    /// Return a concise diagnostic summary of the SSH subprocess state and stderr tail.
    pub fn diagnose_disconnect(&mut self) -> String {
        let status_note = match self.child.try_wait() {
            Ok(Some(status)) => format!("ssh exited ({status})"),
            Ok(None) => "ssh stream closed".to_owned(),
            Err(err) => format!("ssh wait error: {err}"),
        };
        let stderr = self
            .stderr_buf
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .trim()
            .to_owned();
        if stderr.is_empty() {
            format!("{status_note} (host: {})", self.host)
        } else {
            format!("{status_note}: {stderr}")
        }
    }
}

impl Drop for SshProcessHandle {
    fn drop(&mut self) {
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
        let _ = self.child.start_kill();
    }
}

/// Live RPC client paired with an optional transport handle (such as an SSH child process).
pub struct ConnectedClient {
    pub client: RpcClient,
    ssh_handle: Option<SshProcessHandle>,
    custom_guard: Option<Box<dyn Send + Sync>>,
    resolved_target: Option<ConnectionTarget>,
}

impl ConnectedClient {
    /// Wrap a plain `RpcClient` with no external child process.
    pub fn new(client: RpcClient) -> Self {
        Self {
            client,
            ssh_handle: None,
            custom_guard: None,
            resolved_target: None,
        }
    }

    /// Wrap an `RpcClient` alongside an opaque lifecycle guard (useful in tests).
    pub fn with_guard<G: Send + Sync + 'static>(client: RpcClient, guard: G) -> Self {
        Self {
            client,
            ssh_handle: None,
            custom_guard: Some(Box::new(guard)),
            resolved_target: None,
        }
    }

    /// Attach a live resolved [`ConnectionTarget`] (e.g. mesh path + RTT from `mesh.tunnel.open`).
    pub fn with_target(mut self, target: ConnectionTarget) -> Self {
        self.resolved_target = Some(target);
        self
    }

    /// Return the live resolved [`ConnectionTarget`] if populated during connect.
    pub fn resolved_target(&self) -> Option<&ConnectionTarget> {
        self.resolved_target.as_ref()
    }

    /// Borrow the underlying multiplexed [`RpcClient`].
    pub fn client(&self) -> &RpcClient {
        &self.client
    }

    /// Describe why this connection dropped, incorporating SSH exit status/stderr when available.
    pub fn diagnose_disconnect(&mut self) -> String {
        if let Some(handle) = &mut self.ssh_handle {
            handle.diagnose_disconnect()
        } else {
            "connection closed".to_owned()
        }
    }

    /// Drop any attached custom lifecycle guard explicitly.
    pub fn close(mut self) {
        self.custom_guard.take();
        self.ssh_handle.take();
    }
}

/// Spawn `ssh` attached to remote `epsilon attach --stdio --autostart` and verify readiness via
/// `daemon.ping` (ADR 0005, ADR 0018, PR-05, PR-08).
pub async fn connect_ssh_client(host: &str) -> SshResult<ConnectedClient> {
    connect_ssh_client_with_key(host, None).await
}

/// Spawn fail-closed `ssh` with an optional explicit identity key (`--ssh-key` or
/// `$EPSILON_SSH_KEY`), enforcing strict `0600`/`0400` permissions, `BatchMode=yes`, and
/// `IdentitiesOnly=yes` (ADR 0005, ADR 0018, PR-08).
pub async fn connect_ssh_client_with_key(
    host: &str,
    explicit_key: Option<&Path>,
) -> SshResult<ConnectedClient> {
    connect_ssh_client_with_options(host, explicit_key, None, None).await
}

async fn spawn_ssh_stdio_stream_args(
    binary: &str,
    host: &str,
    args: &[OsString],
) -> SshResult<(
    tokio::process::ChildStdout,
    tokio::process::ChildStdin,
    SshProcessHandle,
)> {
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|source| SshError::Spawn {
        binary: binary.to_owned(),
        source,
    })?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| SshError::ConnectionFailed {
            host: host.to_owned(),
            reason: "failed to capture ssh stdin pipe".to_owned(),
        })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SshError::ConnectionFailed {
            host: host.to_owned(),
            reason: "failed to capture ssh stdout pipe".to_owned(),
        })?;
    let stderr = child.stderr.take();

    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let stderr_task = stderr.map(|mut err_pipe| {
        let buf_ref = Arc::clone(&stderr_buf);
        tokio::spawn(async move {
            let mut chunk = [0u8; 1024];
            loop {
                match err_pipe.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let text = String::from_utf8_lossy(&chunk[..n]);
                        let mut guard = buf_ref
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.push_str(&text);
                        if guard.len() > MAX_STDERR_CAPTURE_BYTES {
                            let trim_at = guard.len() - MAX_STDERR_CAPTURE_BYTES;
                            let safe_idx = guard
                                .char_indices()
                                .find(|(idx, _)| *idx >= trim_at)
                                .map_or(guard.len(), |(idx, _)| idx);
                            guard.drain(..safe_idx);
                        }
                    }
                }
            }
        })
    });

    Ok((
        stdout,
        stdin,
        SshProcessHandle {
            host: host.to_owned(),
            child,
            stderr_buf,
            stderr_task,
        },
    ))
}

/// Spawn fail-closed `ssh` attached to remote `epsilon attach --stdio --autostart` and return raw
/// `(stdout, stdin, SshProcessHandle)` pipes for transport-agnostic bridging (ADR 0005, ADR 0024).
pub async fn open_ssh_stdio_stream(
    host: &str,
    explicit_key: Option<&Path>,
    port: Option<u16>,
    user: Option<&str>,
) -> SshResult<(
    tokio::process::ChildStdout,
    tokio::process::ChildStdin,
    SshProcessHandle,
)> {
    let binary = ssh_binary();
    let identity_key = resolve_ssh_key(explicit_key);
    let batch_mode = identity_key.is_some() || is_real_ssh_binary(&binary);
    let args = build_ssh_args(
        host,
        &SshConnectOptions {
            identity_key,
            batch_mode,
            port,
            user: user.map(str::to_owned),
            accept_host_key: false,
        },
    )?;

    spawn_ssh_stdio_stream_args(&binary, host, &args).await
}

async fn spawn_and_ping_ssh_attach(
    binary: &str,
    host: &str,
    args: &[OsString],
) -> Result<ConnectedClient, (SshError, Option<i32>)> {
    let (stdout, stdin, ssh_handle) = spawn_ssh_stdio_stream_args(binary, host, args)
        .await
        .map_err(|err| (err, None))?;
    let client = RpcClient::connect_io(stdout, stdin);
    let mut connected = ConnectedClient {
        client,
        ssh_handle: Some(ssh_handle),
        custom_guard: None,
        resolved_target: Some(ConnectionTarget::Ssh(host.to_owned())),
    };

    // Confirm remote daemon attachment is live before returning so invalid hosts or missing
    // remote binaries fail closed immediately with captured stderr.
    if let Err(err) = connected.client.call("daemon.ping", json!({})).await {
        let exit_code = if let Some(ref mut handle) = connected.ssh_handle {
            match tokio::time::timeout(Duration::from_millis(100), handle.child.wait()).await {
                Ok(Ok(status)) => status.code(),
                _ => handle
                    .child
                    .try_wait()
                    .ok()
                    .flatten()
                    .and_then(|status| status.code()),
            }
        } else {
            None
        };
        // Give the stderr reader a brief tick to capture any final exit message from ssh.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let detail = connected.diagnose_disconnect();
        return Err((
            SshError::ConnectionFailed {
                host: host.to_owned(),
                reason: format!("{err} ({detail})"),
            },
            exit_code,
        ));
    }

    Ok(connected)
}

/// Spawn fail-closed `ssh` with optional explicit identity key, TCP port (`-p`), and remote user
/// (`-l`), emitting all options strictly before `-- <host>` (ADR 0005, ADR 0018, ADR 0019, PR-08).
///
/// If the initial shell-free `epsilon attach --stdio --autostart` exits with status `127`
/// (`command not found` on minimal non-interactive SSH `$PATH`), retries once using the fixed
/// constant Nix-profile PATH fallback command ([`SSH_ATTACH_NIX_PATH_FALLBACK_CMD`]).
pub async fn connect_ssh_client_with_options(
    host: &str,
    explicit_key: Option<&Path>,
    port: Option<u16>,
    user: Option<&str>,
) -> SshResult<ConnectedClient> {
    connect_ssh_client_with_policy(host, explicit_key, port, user, false).await
}

/// Spawn fail-closed `ssh` with optional explicit identity key, TCP port (`-p`), remote user
/// (`-l`), and opt-in first-contact host-key policy (`StrictHostKeyChecking=accept-new`).
pub async fn connect_ssh_client_with_policy(
    host: &str,
    explicit_key: Option<&Path>,
    port: Option<u16>,
    user: Option<&str>,
    accept_host_key: bool,
) -> SshResult<ConnectedClient> {
    let binary = ssh_binary();
    let identity_key = resolve_ssh_key(explicit_key);
    let batch_mode = identity_key.is_some() || is_real_ssh_binary(&binary);
    let opts = SshConnectOptions {
        identity_key,
        batch_mode,
        port,
        user: user.map(str::to_owned),
        accept_host_key,
    };
    let args = build_ssh_args(host, &opts)?;

    match spawn_and_ping_ssh_attach(&binary, host, &args).await {
        Ok(connected) => Ok(connected),
        Err((first_err, exit_code)) => {
            if !should_retry_ssh_attach_with_nix_path(exit_code) {
                return Err(first_err);
            }
            debug!(
                host = %host,
                "remote `epsilon attach` exited 127; retrying once with Nix-profile PATH fallback"
            );
            let mut fallback_args = build_ssh_prefix_args(host, &opts)?;
            fallback_args.push(OsString::from(SSH_ATTACH_NIX_PATH_FALLBACK_CMD));
            spawn_and_ping_ssh_attach(&binary, host, &fallback_args)
                .await
                .map_err(|(err, _)| err)
        }
    }
}

/// Captured output of a fail-closed one-shot SSH subprocess execution.
#[derive(Debug, Clone)]
pub struct SshCommandOutput {
    pub status_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Execute a one-shot non-interactive SSH command with optional stdin bytes streamed directly to
/// the remote process pipe without ever logging stdin contents (`PR-08`, ADR 0018).
pub async fn run_ssh_command_with_stdin(
    host: &str,
    explicit_key: Option<&Path>,
    port: Option<u16>,
    user: Option<&str>,
    remote_args: &[OsString],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> SshResult<SshCommandOutput> {
    run_ssh_command_with_policy(
        host,
        explicit_key,
        port,
        user,
        false,
        remote_args,
        stdin_bytes,
        timeout,
    )
    .await
}

/// Execute a one-shot non-interactive SSH command with explicit opt-in first-contact host-key
/// policy (`StrictHostKeyChecking=accept-new`) and optional stdin streaming (`PR-08`, ADR 0018).
#[allow(clippy::too_many_arguments)]
pub async fn run_ssh_command_with_policy(
    host: &str,
    explicit_key: Option<&Path>,
    port: Option<u16>,
    user: Option<&str>,
    accept_host_key: bool,
    remote_args: &[OsString],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> SshResult<SshCommandOutput> {
    let binary = ssh_binary();
    let identity_key = resolve_ssh_key(explicit_key);
    let opts = SshConnectOptions {
        identity_key,
        batch_mode: true,
        port,
        user: user.map(str::to_owned),
        accept_host_key,
    };
    let args = build_ssh_command_args(host, &opts, remote_args)?;

    let mut cmd = Command::new(&binary);
    cmd.args(&args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|source| SshError::Spawn {
        binary: binary.clone(),
        source,
    })?;

    let mut child_stdin = child.stdin.take();
    let mut child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| SshError::ConnectionFailed {
            host: host.to_owned(),
            reason: "failed to capture ssh stdout pipe".to_owned(),
        })?;
    let mut child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| SshError::ConnectionFailed {
            host: host.to_owned(),
            reason: "failed to capture ssh stderr pipe".to_owned(),
        })?;

    let stdin_payload = stdin_bytes.map(|b| b.to_vec());
    let io_future = async move {
        let write_fut = async move {
            if let (Some(mut pipe), Some(bytes)) = (child_stdin.take(), stdin_payload) {
                pipe.write_all(&bytes).await?;
                pipe.shutdown().await?;
            }
            io::Result::Ok(())
        };
        let stdout_fut = async move {
            let mut buf = Vec::new();
            child_stdout.read_to_end(&mut buf).await?;
            io::Result::Ok(buf)
        };
        let stderr_fut = async move {
            let mut buf = Vec::new();
            child_stderr.read_to_end(&mut buf).await?;
            io::Result::Ok(buf)
        };

        let (write_res, stdout_res, stderr_res) = tokio::join!(write_fut, stdout_fut, stderr_fut);
        let status = child.wait().await?;
        // Ignore BrokenPipe on stdin when remote exited early so callers see the real remote stderr.
        if let Err(err) = write_res
            && err.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(err);
        }
        let stdout = String::from_utf8_lossy(&stdout_res?).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_res?).into_owned();
        Ok(SshCommandOutput {
            status_code: status.code(),
            success: status.success(),
            stdout,
            stderr,
        })
    };

    match tokio::time::timeout(timeout, io_future).await {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(err)) => Err(SshError::ConnectionFailed {
            host: host.to_owned(),
            reason: format!("SSH command I/O failed: {err}"),
        }),
        Err(_) => Err(SshError::ConnectionFailed {
            host: host.to_owned(),
            reason: format!("SSH command timed out after {}s", timeout.as_secs()),
        }),
    }
}

/// Pluggable async connector seam used by [`ReconnectingTransport`].
pub trait TransportConnector: Send + Sync + 'static {
    fn target(&self) -> ConnectionTarget;
    fn connect(&self) -> ConnectFuture<'_>;
}

/// Local Unix socket connector with optional detached daemon auto-start.
#[derive(Debug, Clone)]
pub struct LocalConnector {
    pub endpoints: DaemonEndpoints,
    pub autostart: bool,
}

impl TransportConnector for LocalConnector {
    fn target(&self) -> ConnectionTarget {
        ConnectionTarget::Local
    }

    fn connect(&self) -> ConnectFuture<'_> {
        Box::pin(async move {
            let client = connect_local_daemon(&self.endpoints, self.autostart).await?;
            Ok(ConnectedClient::new(client))
        })
    }
}

/// Remote SSH connector invoking fail-closed `ssh` attached to `epsilon attach --stdio --autostart`.
#[derive(Debug, Clone)]
pub struct SshConnector {
    pub host: String,
    pub identity_key: Option<PathBuf>,
}

impl SshConnector {
    pub fn new(host: impl Into<String>) -> SshResult<Self> {
        Self::with_key(host, None)
    }

    pub fn with_key(host: impl Into<String>, identity_key: Option<PathBuf>) -> SshResult<Self> {
        let host = host.into();
        validate_ssh_host(&host)?;
        let effective_key = resolve_ssh_key(identity_key.as_deref());
        if let Some(ref key) = effective_key {
            validate_ssh_key_path(key)?;
        }
        Ok(Self {
            host,
            identity_key: effective_key,
        })
    }
}

impl TransportConnector for SshConnector {
    fn target(&self) -> ConnectionTarget {
        ConnectionTarget::Ssh(self.host.clone())
    }

    fn connect(&self) -> ConnectFuture<'_> {
        Box::pin(async move {
            connect_ssh_client_with_key(&self.host, self.identity_key.as_deref()).await
        })
    }
}

/// Exponential backoff policy for [`ReconnectingTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_attempts: Option<u32>,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff: DEFAULT_RECONNECT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_RECONNECT_MAX_BACKOFF,
            max_attempts: None,
        }
    }
}

/// Background bridge connecting a local or SSH [`TransportConnector`] to
/// `epsilon_tui::ChannelTransport` with automatic exponential-backoff reconnection and
/// daemon<->TUI schema normalization (`PR-05`, ADR 0005, ADR 0010).
pub struct ReconnectingTransport {
    bridge_task: JoinHandle<()>,
}

impl ReconnectingTransport {
    /// Establish the initial connection and spawn the auto-reconnecting background bridge,
    /// returning `(ChannelTransport, ReconnectingTransport)`.
    pub async fn connect<C: TransportConnector>(
        connector: C,
        policy: ReconnectPolicy,
    ) -> SshResult<(ChannelTransport, Self)> {
        let initial = connector.connect().await?;
        let target = initial
            .resolved_target()
            .cloned()
            .unwrap_or_else(|| connector.target());
        let (transport, handle) =
            ChannelTransport::pair(ConnectionStatus::connected(target.clone()));

        let bridge_task = tokio::spawn(run_reconnecting_bridge(
            Arc::new(connector),
            target,
            policy,
            initial,
            handle,
        ));

        Ok((transport, Self { bridge_task }))
    }

    /// Connect to a local daemon via Unix socket and return a TUI [`ChannelTransport`].
    pub async fn connect_local(
        endpoints: DaemonEndpoints,
        autostart: bool,
    ) -> SshResult<(ChannelTransport, Self)> {
        Self::connect(
            LocalConnector {
                endpoints,
                autostart,
            },
            ReconnectPolicy::default(),
        )
        .await
    }

    /// Connect to a remote VM over SSH and return an auto-reconnecting TUI [`ChannelTransport`].
    pub async fn connect_ssh(host: impl Into<String>) -> SshResult<(ChannelTransport, Self)> {
        Self::connect_ssh_with_key(host, None).await
    }

    /// Connect to a remote VM over SSH with an optional explicit identity key.
    pub async fn connect_ssh_with_key(
        host: impl Into<String>,
        identity_key: Option<PathBuf>,
    ) -> SshResult<(ChannelTransport, Self)> {
        let connector = SshConnector::with_key(host, identity_key)?;
        Self::connect(connector, ReconnectPolicy::default()).await
    }

    /// Abort the background bridge task cleanly.
    pub fn shutdown(self) {
        self.bridge_task.abort();
    }
}

impl Drop for ReconnectingTransport {
    fn drop(&mut self) {
        self.bridge_task.abort();
    }
}

async fn run_reconnecting_bridge<C: TransportConnector>(
    connector: Arc<C>,
    mut target: ConnectionTarget,
    policy: ReconnectPolicy,
    initial: ConnectedClient,
    mut handle: ChannelTransportHandle,
) {
    let initial_event_rx = initial.client.subscribe_events();
    let mut last_error = String::new();
    if !run_connected_phase(initial, initial_event_rx, &mut handle, &mut last_error).await {
        return;
    }

    warn!(target = %target, error = %last_error, "RPC transport disconnected; entering reconnect loop");

    // Reconnect phase with exponential backoff while keeping `rpc_rx` responsive so
    // the TUI never hangs if the user quits or presses keys during reconnect.
    let mut attempt: u32 = 1;
    let mut backoff = policy.initial_backoff.max(Duration::from_millis(1));
    let max_backoff = policy.max_backoff.max(backoff);

    loop {
        handle.set_status(ConnectionStatus::reconnecting(
            target.clone(),
            attempt,
            Some(last_error.clone()),
        ));

        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        let mut tui_exited = false;
        loop {
            tokio::select! {
                _ = &mut sleep => break,
                maybe_call = handle.rpc_rx.recv() => {
                    match maybe_call {
                        Some(pending) => {
                            let _ = pending.reply.send(Err(TransportError::Disconnected(
                                format!("reconnecting to {target} (attempt {attempt})"),
                            )));
                        }
                        None => {
                            tui_exited = true;
                            break;
                        }
                    }
                }
            }
        }
        if tui_exited {
            return;
        }

        let connect_fut = connector.connect();
        tokio::pin!(connect_fut);
        let connect_res = loop {
            tokio::select! {
                res = &mut connect_fut => break Some(res),
                maybe_call = handle.rpc_rx.recv() => {
                    match maybe_call {
                        Some(pending) => {
                            let _ = pending.reply.send(Err(TransportError::Disconnected(
                                format!("reconnecting to {target} (attempt {attempt})"),
                            )));
                        }
                        None => break None,
                    }
                }
            }
        };

        let Some(res) = connect_res else {
            return;
        };

        match res {
            Ok(new_conn) => {
                if let Some(resolved) = new_conn.resolved_target().cloned() {
                    target = resolved;
                }
                debug!(target = %target, attempt, "RPC transport reconnected");
                // Register event stream BEFORE signaling `Connected` so the TUI's automatic
                // `events.subscribe(after_seq)` replay never races past `event_rx` (`PR-05`).
                let new_event_rx = new_conn.client.subscribe_events();
                handle.set_status(ConnectionStatus::connected(target.clone()));
                if !run_connected_phase(new_conn, new_event_rx, &mut handle, &mut last_error).await
                {
                    return;
                }
                warn!(target = %target, error = %last_error, "RPC transport dropped again; retrying reconnect");
                attempt = 1;
                backoff = policy.initial_backoff.max(Duration::from_millis(1));
            }
            Err(err) => {
                last_error = err.to_string();
                if policy.max_attempts.is_some_and(|max| attempt >= max) {
                    handle.set_status(ConnectionStatus::disconnected(
                        target.clone(),
                        Some(last_error),
                    ));
                    return;
                }
                attempt = attempt.saturating_add(1);
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
        }
    }
}

/// Run the connected phase on an already-subscribed `(ConnectedClient, event_rx)`.
/// Returns `true` if the connection dropped unexpectedly (caller should reconnect), or `false` if
/// the TUI closed cleanly.
async fn run_connected_phase(
    mut active: ConnectedClient,
    mut event_rx: tokio::sync::mpsc::UnboundedReceiver<EventEnvelope>,
    handle: &mut ChannelTransportHandle,
    last_error_out: &mut String,
) -> bool {
    let mut in_flight_calls: Vec<JoinHandle<()>> = Vec::new();
    let mut client_closed = false;

    loop {
        tokio::select! {
            biased;
            maybe_env = event_rx.recv() => {
                match maybe_env {
                    Some(env) => {
                        let adapted = adapt_event_for_tui(env);
                        if handle.send_event(adapted).is_err() {
                            client_closed = true;
                            break;
                        }
                    }
                    None => break,
                }
            }
            maybe_call = handle.rpc_rx.recv() => {
                match maybe_call {
                    Some(pending) => {
                        let rpc = active.client.clone();
                        let call_task = tokio::spawn(async move {
                            let res = dispatch_tui_rpc(&rpc, pending.method, pending.params).await;
                            let _ = pending.reply.send(res);
                        });
                        in_flight_calls.retain(|h| !h.is_finished());
                        in_flight_calls.push(call_task);
                    }
                    None => {
                        client_closed = true;
                        break;
                    }
                }
            }
        }
    }

    for task in in_flight_calls {
        task.abort();
    }

    if client_closed {
        active.close();
        false
    } else {
        *last_error_out = active.diagnose_disconnect();
        active.close();
        true
    }
}

/// Dispatch one TUI JSON-RPC request against `epsilon-daemon`, adapting parameter and response
/// shapes seamlessly between `epsilon-tui` and `epsilon-daemon`.
async fn dispatch_tui_rpc(
    client: &RpcClient,
    method: String,
    params: Value,
) -> Result<Value, TransportError> {
    match method.as_str() {
        "session.open" => {
            let raw = client
                .call("session.open", params)
                .await
                .map_err(map_rpc_err)?;
            let snap = daemon_open_to_tui_snapshot(&raw)?;
            serde_json::to_value(snap)
                .map_err(|err| TransportError::InvalidPayload(err.to_string()))
        }
        "session.list" => {
            let raw = client
                .call("session.list", params)
                .await
                .map_err(map_rpc_err)?;
            let summaries = daemon_list_to_tui_summaries(&raw);
            Ok(json!({ "sessions": summaries }))
        }
        "session.switch_branch" => {
            let mut adapted = params.clone();
            if let Some(obj) = adapted.as_object_mut()
                && let Some(target) = obj.remove("target_entry_id")
            {
                obj.insert("target_id".to_owned(), target);
            }
            let raw = client
                .call("session.switch_branch", adapted)
                .await
                .map_err(map_rpc_err)?;
            // Refresh full SessionSnapshot so `epsilon-tui` rebuilds transcript + tree cleanly.
            if let Some(session_id) = raw.get("session_id").cloned()
                && let Ok(opened) = client
                    .call("session.open", json!({ "session_id": session_id }))
                    .await
                && let Ok(snap) = daemon_open_to_tui_snapshot(&opened)
                && let Ok(val) = serde_json::to_value(snap)
            {
                return Ok(val);
            }
            Ok(raw)
        }
        "session.set_model" => {
            let raw = client
                .call("session.set_model", params)
                .await
                .map_err(map_rpc_err)?;
            if let Some(session_id) = raw.get("session_id").cloned()
                && let Ok(opened) = client
                    .call("session.open", json!({ "session_id": session_id }))
                    .await
                && let Ok(snap) = daemon_open_to_tui_snapshot(&opened)
                && let Ok(val) = serde_json::to_value(snap)
            {
                return Ok(val);
            }
            Ok(raw)
        }
        "swarm.status" => {
            let swarm_id_val = params.get("swarm_id").cloned().unwrap_or(Value::Null);
            let effective_params = if swarm_id_val.is_null() {
                let list_val = client
                    .call("swarm.list", json!({}))
                    .await
                    .map_err(map_rpc_err)?;
                let first_id = list_val
                    .get("swarms")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|s| s.get("swarm_id"))
                    .cloned();
                match first_id {
                    Some(id) => json!({ "swarm_id": id }),
                    None => {
                        return Err(TransportError::Rpc {
                            code: epsilon_daemon::error_codes::NOT_FOUND,
                            message: "no active swarms on daemon".to_owned(),
                            data: None,
                        });
                    }
                }
            } else {
                params
            };
            client
                .call("swarm.status", effective_params)
                .await
                .map_err(map_rpc_err)
        }
        "board.post" => {
            let mut adapted = params;
            if let Some(obj) = adapted.as_object_mut()
                && !obj.contains_key("from")
            {
                let sender = std::env::var("EPSILON_AGENT")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "user".to_owned());
                obj.insert("from".to_owned(), Value::String(sender));
            }
            client
                .call("board.post", adapted)
                .await
                .map_err(map_rpc_err)
        }
        _ => client.call(method, params).await.map_err(map_rpc_err),
    }
}

/// Normalize daemon `SnapshotCatchUp` payloads into `epsilon-tui` snapshot structs so
/// `AppState::apply_event` hydrates seamlessly across reconnects (`PR-05`).
pub fn adapt_event_for_tui(mut env: EventEnvelope) -> EventEnvelope {
    if let DaemonEvent::SnapshotCatchUp {
        ref scope,
        latest_seq,
        ref mut snapshot,
    } = env.event
    {
        match scope {
            EventScope::Session(_) => {
                if let Ok(snap) = daemon_catchup_to_tui_session_snapshot(snapshot, latest_seq)
                    && let Ok(val) = serde_json::to_value(snap)
                {
                    *snapshot = val;
                }
            }
            EventScope::Swarm(_) => {
                if let Some(roster_val) = snapshot.get("roster").cloned()
                    && let Ok(roster) = serde_json::from_value::<SwarmRoster>(roster_val)
                {
                    let board = snapshot
                        .get("board")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .unwrap_or_default();
                    let swarm_snap = SwarmSnapshot {
                        roster,
                        board,
                        last_seq: latest_seq,
                    };
                    if let Ok(val) = serde_json::to_value(swarm_snap) {
                        *snapshot = val;
                    }
                }
            }
            EventScope::Scope(_) => {}
            EventScope::Global => {
                let sessions = daemon_list_to_tui_summaries(snapshot);
                let tui_snap = TuiSnapshot {
                    session: None,
                    swarm: None,
                    sessions,
                    prompt_templates: Vec::new(),
                };
                if let Ok(val) = serde_json::to_value(tui_snap) {
                    *snapshot = val;
                }
            }
        }
    }
    env
}

/// Convert `epsilon-daemon`'s `session.open` response into `epsilon_tui::SessionSnapshot`.
pub fn daemon_open_to_tui_snapshot(raw: &Value) -> Result<SessionSnapshot, TransportError> {
    let summary_val = raw.get("session").ok_or_else(|| {
        TransportError::InvalidPayload("session.open missing 'session'".to_owned())
    })?;
    let summary: epsilon_daemon::SessionSummary = serde_json::from_value(summary_val.clone())
        .map_err(|err| TransportError::InvalidPayload(format!("invalid session summary: {err}")))?;

    let mut meta: SessionMeta = raw
        .get("meta")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| daemon_summary_to_meta(&summary));

    // Keep live head_id, model, swarm_id, and agent_name authoritative from the daemon summary.
    meta.head_id = summary.head_id.clone().or(meta.head_id);
    meta.model = summary.model.clone();
    if meta.swarm_id.is_none() {
        meta.swarm_id = summary.swarm_id.clone();
    }
    if meta.agent_name.is_none() {
        meta.agent_name = summary.agent_name.clone();
    }

    let tree_entries: Vec<SessionEntry> = raw
        .get("entries")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let active_branch: Vec<SessionEntry> = raw
        .get("active_branch")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_else(|| tree_entries.clone());
    let last_seq = raw.get("latest_seq").and_then(Value::as_u64).unwrap_or(0);

    Ok(SessionSnapshot {
        meta,
        state: summary.state,
        entries: active_branch,
        tree_entries,
        running_tasks: Vec::new(),
        last_seq,
        prompt_templates: Vec::new(),
    })
}

fn daemon_catchup_to_tui_session_snapshot(
    raw: &Value,
    latest_seq: u64,
) -> Result<SessionSnapshot, TransportError> {
    let summary_val = raw
        .get("session")
        .ok_or_else(|| TransportError::InvalidPayload("catch-up missing 'session'".to_owned()))?;
    let summary: epsilon_daemon::SessionSummary = serde_json::from_value(summary_val.clone())
        .map_err(|err| TransportError::InvalidPayload(format!("invalid session summary: {err}")))?;
    let meta = daemon_summary_to_meta(&summary);
    let entries: Vec<SessionEntry> = raw
        .get("entries")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    Ok(SessionSnapshot {
        meta,
        state: summary.state,
        entries: entries.clone(),
        tree_entries: entries,
        running_tasks: Vec::new(),
        last_seq: latest_seq,
        prompt_templates: Vec::new(),
    })
}

fn daemon_list_to_tui_summaries(raw: &Value) -> Vec<TuiSessionSummary> {
    let Some(list) = raw.get("sessions").and_then(Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|item| {
            if let Ok(tui_sum) = serde_json::from_value::<TuiSessionSummary>(item.clone()) {
                return Some(tui_sum);
            }
            let daemon_sum =
                serde_json::from_value::<epsilon_daemon::SessionSummary>(item.clone()).ok()?;
            let state: SessionState = daemon_sum.state;
            Some(TuiSessionSummary {
                meta: daemon_summary_to_meta(&daemon_sum),
                state,
            })
        })
        .collect()
}

fn daemon_summary_to_meta(summary: &epsilon_daemon::SessionSummary) -> SessionMeta {
    SessionMeta {
        session_id: summary.session_id.clone(),
        project_key: summary.project_key.clone(),
        workspace_path: summary.workspace_path.clone(),
        title: summary.title.clone(),
        model: summary.model.clone(),
        created_at_ms: summary.created_at_ms,
        head_id: summary.head_id.clone(),
        swarm_id: summary.swarm_id.clone(),
        agent_name: summary.agent_name.clone(),
        is_reflector: false,
        direnv_mode: summary.direnv_mode,
    }
}

fn map_rpc_err(err: RpcClientError) -> TransportError {
    match err {
        RpcClientError::Rpc {
            code,
            message,
            data,
        } => TransportError::Rpc {
            code,
            message,
            data,
        },
        RpcClientError::Disconnected(msg) => TransportError::Disconnected(msg),
        RpcClientError::Protocol(msg) => TransportError::InvalidPayload(msg),
        RpcClientError::Io(io_err) => TransportError::Io(io_err.to_string()),
    }
}

/// Helper keeping `PendingRpcCall` import active and explicitly documenting bridge dispatch.
#[allow(dead_code)]
fn _assert_pending_rpc_call_type(_call: &PendingRpcCall) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_ssh_host_accepts_valid_hosts_and_rejects_injection() {
        for valid in [
            "mock-vm",
            "dev.example.com",
            "ubuntu@10.0.0.42",
            "my_vm-01:2222",
            "[::1]",
            "user@[2001:db8::1]",
        ] {
            assert!(
                validate_ssh_host(valid).is_ok(),
                "expected '{valid}' to be accepted"
            );
        }

        for invalid in [
            "",
            "-oProxyCommand=id",
            "--version",
            "-T",
            "user@-host",
            "@host",
            "user@",
            "a@b@c",
            "@",
            "-user@host",
            "host with spaces",
            "host\nid",
            "host\0null",
            "host;rm",
            "host|cat",
            "host$(id)",
            "host`id`",
            "host/path",
        ] {
            assert!(
                validate_ssh_host(invalid).is_err(),
                "expected '{invalid}' to be rejected fail-closed"
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn validate_ssh_key_path_enforces_strict_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("id_ed25519");
        fs::write(&key_path, "dummy-private-key").expect("write key");

        // 0600 and 0400 are accepted.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        assert!(validate_ssh_key_path(&key_path).is_ok());

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).expect("chmod 0400");
        assert!(validate_ssh_key_path(&key_path).is_ok());

        // Group/other readable/writable/executable and owner-executable keys MUST fail closed.
        for bad_mode in [
            0o644, 0o640, 0o604, 0o660, 0o620, 0o602, 0o700, 0o755, 0o000, 0o200,
        ] {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode))
                .expect("chmod bad");
            assert!(
                validate_ssh_key_path(&key_path).is_err(),
                "expected mode {bad_mode:04o} to be rejected fail-closed"
            );
        }

        // Restore 0600 so tempdir cleanup succeeds cleanly.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");

        // Directories, missing files, and leading-hyphen paths MUST fail closed.
        assert!(validate_ssh_key_path(dir.path()).is_err());
        assert!(validate_ssh_key_path(&dir.path().join("missing")).is_err());
        assert!(validate_ssh_key_path(Path::new("-injected-key")).is_err());
        assert!(validate_ssh_key_path(Path::new("")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn build_ssh_args_enforces_batch_mode_and_identities_only_with_key() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("id_ed25519");
        fs::write(&key_path, "dummy-private-key").expect("write key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

        let args_real = build_ssh_args(
            "dev.example.com",
            &SshConnectOptions {
                identity_key: None,
                batch_mode: true,
                port: None,
                user: None,
                accept_host_key: false,
            },
        )
        .expect("real ssh args");
        assert_eq!(
            args_real,
            vec![
                OsString::from("-T"),
                OsString::from("-o"),
                OsString::from("BatchMode=yes"),
                OsString::from("--"),
                OsString::from("dev.example.com"),
                OsString::from("epsilon"),
                OsString::from("attach"),
                OsString::from("--stdio"),
                OsString::from("--autostart"),
            ]
        );

        let args_with_key = build_ssh_args(
            "ubuntu@dev.example.com",
            &SshConnectOptions {
                identity_key: Some(key_path.clone()),
                batch_mode: false,
                port: None,
                user: None,
                accept_host_key: false,
            },
        )
        .expect("keyed ssh args");
        assert_eq!(
            args_with_key,
            vec![
                OsString::from("-T"),
                OsString::from("-o"),
                OsString::from("BatchMode=yes"),
                OsString::from("-o"),
                OsString::from("IdentitiesOnly=yes"),
                OsString::from("-i"),
                key_path.as_os_str().to_os_string(),
                OsString::from("--"),
                OsString::from("ubuntu@dev.example.com"),
                OsString::from("epsilon"),
                OsString::from("attach"),
                OsString::from("--stdio"),
                OsString::from("--autostart"),
            ]
        );

        let args_port_user = build_ssh_args(
            "dev.example.com",
            &SshConnectOptions {
                identity_key: Some(key_path.clone()),
                batch_mode: true,
                port: Some(2222),
                user: Some("ops_user-1".to_owned()),
                accept_host_key: false,
            },
        )
        .expect("port and user ssh args");
        assert_eq!(
            args_port_user,
            vec![
                OsString::from("-T"),
                OsString::from("-o"),
                OsString::from("BatchMode=yes"),
                OsString::from("-o"),
                OsString::from("IdentitiesOnly=yes"),
                OsString::from("-i"),
                key_path.as_os_str().to_os_string(),
                OsString::from("-p"),
                OsString::from("2222"),
                OsString::from("-l"),
                OsString::from("ops_user-1"),
                OsString::from("--"),
                OsString::from("dev.example.com"),
                OsString::from("epsilon"),
                OsString::from("attach"),
                OsString::from("--stdio"),
                OsString::from("--autostart"),
            ]
        );
    }

    #[test]
    fn validate_ssh_port_and_user_reject_zero_injection_and_ambiguous_user_at_host() {
        assert!(validate_ssh_port(22).is_ok());
        assert!(validate_ssh_port(2222).is_ok());
        assert!(validate_ssh_port(0).is_err());

        for valid in ["ops", "ubuntu", "deploy_01", "svc.user-2"] {
            assert!(
                validate_ssh_user(valid).is_ok(),
                "expected ssh user '{valid}' to be valid"
            );
        }

        for invalid in [
            "",
            "-oProxyCommand=id",
            "-root",
            "user@host",
            "bad user",
            "bad\tuser",
            "bad\nuser",
            "bad\0user",
            "user;id",
            "user$(id)",
            "user`id`",
            "user/path",
        ] {
            assert!(
                validate_ssh_user(invalid).is_err(),
                "expected ssh user '{invalid}' to be rejected fail-closed"
            );
        }

        // Reject port=0 via build_ssh_args.
        assert!(
            build_ssh_args(
                "dev.example.com",
                &SshConnectOptions {
                    port: Some(0),
                    ..SshConnectOptions::default()
                }
            )
            .is_err()
        );

        // Reject combining `user@host` with explicit `--ssh-user`.
        assert!(
            build_ssh_args(
                "ubuntu@dev.example.com",
                &SshConnectOptions {
                    user: Some("ops".to_owned()),
                    ..SshConnectOptions::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn exit_127_retry_predicate_only_triggers_on_status_127() {
        assert!(should_retry_ssh_attach_with_nix_path(Some(127)));
        assert!(!should_retry_ssh_attach_with_nix_path(Some(0)));
        assert!(!should_retry_ssh_attach_with_nix_path(Some(1)));
        assert!(!should_retry_ssh_attach_with_nix_path(Some(255)));
        assert!(!should_retry_ssh_attach_with_nix_path(None));
        assert!(SSH_ATTACH_NIX_PATH_FALLBACK_CMD.contains("$HOME/.nix-profile/bin"));
        assert!(SSH_ATTACH_NIX_PATH_FALLBACK_CMD.contains("/nix/var/nix/profiles/default/bin"));
        assert!(SSH_ATTACH_NIX_PATH_FALLBACK_CMD.contains("/run/current-system/sw/bin"));
        assert!(
            SSH_ATTACH_NIX_PATH_FALLBACK_CMD.contains("exec epsilon attach --stdio --autostart")
        );
    }

    #[cfg(unix)]
    #[test]
    fn build_ssh_command_args_enforces_batch_mode_and_identities_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("id_test");
        fs::write(&key_path, "dummy-key").expect("write key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod");

        let args = build_ssh_command_args(
            "vm.example.com",
            &SshConnectOptions {
                identity_key: Some(key_path.clone()),
                batch_mode: false,
                port: Some(2222),
                user: Some("ops".to_owned()),
                accept_host_key: false,
            },
            &[
                OsString::from("sh"),
                OsString::from("-s"),
                OsString::from("--"),
                OsString::from("github:example/epsilon"),
            ],
        )
        .expect("build one-shot ssh args");

        assert_eq!(
            args,
            vec![
                OsString::from("-T"),
                OsString::from("-o"),
                OsString::from("BatchMode=yes"),
                OsString::from("-o"),
                OsString::from("IdentitiesOnly=yes"),
                OsString::from("-i"),
                key_path.as_os_str().to_os_string(),
                OsString::from("-p"),
                OsString::from("2222"),
                OsString::from("-l"),
                OsString::from("ops"),
                OsString::from("--"),
                OsString::from("vm.example.com"),
                OsString::from("sh"),
                OsString::from("-s"),
                OsString::from("--"),
                OsString::from("github:example/epsilon"),
            ]
        );

        // Empty remote args and NUL bytes fail closed.
        assert!(
            build_ssh_command_args("vm.example.com", &SshConnectOptions::default(), &[]).is_err()
        );
        assert!(
            build_ssh_command_args(
                "vm.example.com",
                &SshConnectOptions::default(),
                &[OsString::from("bad\0arg")]
            )
            .is_err()
        );
    }

    #[test]
    fn accept_host_key_emits_accept_new_strictly_before_dashdash_and_never_no() {
        let default_args = build_ssh_prefix_args("vm.example.com", &SshConnectOptions::default())
            .expect("default prefix args");
        assert!(
            !default_args
                .iter()
                .any(|a| a.to_string_lossy().contains("StrictHostKeyChecking")),
            "default SSH options must stay fail-closed without StrictHostKeyChecking override: {default_args:?}"
        );

        let args = build_ssh_command_args(
            "vm.example.com",
            &SshConnectOptions {
                batch_mode: true,
                accept_host_key: true,
                ..SshConnectOptions::default()
            },
            &[OsString::from("sh -s")],
        )
        .expect("accept_host_key args");
        let dashdash_pos = args
            .iter()
            .position(|a| a == "--")
            .expect("must contain --");
        let opt_pos = args
            .iter()
            .position(|a| a == "StrictHostKeyChecking=accept-new")
            .expect("must contain StrictHostKeyChecking=accept-new");
        assert!(opt_pos < dashdash_pos, "option must precede `--`");
        assert_eq!(args[opt_pos - 1], OsString::from("-o"));
        assert!(
            !args
                .iter()
                .any(|a| a.to_string_lossy().contains("StrictHostKeyChecking=no")),
            "must NEVER emit StrictHostKeyChecking=no: {args:?}"
        );
    }

    #[test]
    fn host_key_verification_classifier_distinguishes_first_contact_from_mitm() {
        assert!(is_ssh_host_key_verification_failure(
            "Host key verification failed.\r\n"
        ));
        assert!(is_ssh_host_key_verification_failure(
            "The authenticity of host 'vm.example.com (192.0.2.10)' can't be established."
        ));
        // Changed / MITM host key MUST NOT suggest `--accept-host-key`.
        assert!(!is_ssh_host_key_verification_failure(
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nHost key verification failed."
        ));
        assert!(!is_ssh_host_key_verification_failure(
            "Offending ED25519 key in ~/.ssh/known_hosts:12\nHost key verification failed."
        ));
        assert!(!is_ssh_host_key_verification_failure(
            "Permission denied (publickey)."
        ));

        let hint = format_ssh_host_key_hint("ops@vm.example.com");
        assert!(hint.contains("ssh ops@vm.example.com"));
        assert!(hint.contains("--accept-host-key"));
        assert!(hint.contains("accept-new"));
    }
}
