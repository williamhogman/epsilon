//! Standalone Linux `systemd` and macOS `launchd` daemon service installer and uninstaller
//! (`epsilon daemon install|uninstall`).
//!
//! Works across Linux (Debian, Ubuntu, Fedora, Arch, NixOS) and macOS (`launchd` LaunchAgent /
//! LaunchDaemon) without personal defaults, enforcing fail-closed runtime path validation,
//! `0700` state directories, `0600`/`0400` secret files, `O_NOFOLLOW` non-symlink checks,
//! and `/nix/store` rejection.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::{Duration, Instant};

use epsilon_daemon::RpcClient;
use epsilon_proto::DirenvMode;
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::Serialize;
use serde_json::{Value, json};

use super::{
    CliError, CliResult, DaemonInstallArgs, DaemonServiceScope, DaemonUninstallArgs,
    parse_iroh_relay_arg, print_json,
};
use crate::connect::DaemonEndpoints;

/// Systemd unit filename installed for the local daemon (Linux).
pub const SYSTEMD_UNIT_NAME: &str = "epsilon.service";

/// macOS `launchd` service label installed for the local daemon.
pub const LAUNCHD_LABEL: &str = "io.epsilon.daemon";

/// macOS `launchd` property list filename.
pub const LAUNCHD_PLIST_FILENAME: &str = "io.epsilon.daemon.plist";

/// Default macOS system-wide LaunchDaemon plist path (`--service system`).
pub const DEFAULT_MACOS_SYSTEM_PLIST_PATH: &str = "/Library/LaunchDaemons/io.epsilon.daemon.plist";

/// Supported host service managers for `epsilon daemon install|uninstall`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceManagerKind {
    Systemd,
    Launchd,
}

impl ServiceManagerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Launchd => "launchd",
        }
    }
}

/// Pure OS-to-service-manager resolver checked BEFORE touching disk.
pub fn detect_service_manager(os: &str) -> CliResult<ServiceManagerKind> {
    match os {
        "linux" => Ok(ServiceManagerKind::Systemd),
        "macos" => Ok(ServiceManagerKind::Launchd),
        other => Err(CliError::Usage(format!(
            "`epsilon daemon install|uninstall` is only supported on Linux (systemd) and macOS (launchd); unsupported OS '{other}'"
        ))),
    }
}

/// Detect the active host platform's service manager.
pub fn current_service_manager() -> CliResult<ServiceManagerKind> {
    detect_service_manager(std::env::consts::OS)
}

/// Pure specification rendered by [`render_launchd_plist`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchdPlistSpec {
    pub scope: DaemonServiceScope,
    pub binary: PathBuf,
    pub home_dir: PathBuf,
    pub socket_path: Option<PathBuf>,
    pub model: Option<String>,
    pub iroh_relay: Option<String>,
    pub iroh_port: Option<u16>,
    pub direnv_mode: Option<DirenvMode>,
    pub env_file: PathBuf,
    pub stdout_log: PathBuf,
    pub stderr_log: PathBuf,
    pub service_user: Option<String>,
}

/// Ordered `systemctl` steps executed during `epsilon daemon install`.
///
/// Uses `enable` followed by `restart` (rather than `enable --now`) so re-installs, binary
/// upgrades, flag changes, and `--force-env` secret rotations always reload the running daemon.
pub const SYSTEMCTL_INSTALL_STEPS: &[&[&str]] = &[
    &["daemon-reload"],
    &["enable", SYSTEMD_UNIT_NAME],
    &["restart", SYSTEMD_UNIT_NAME],
];

/// Default runtime state directory for `--service system`.
pub const DEFAULT_SYSTEM_HOME_DIR: &str = "/var/lib/epsilon";

/// Default managed environment file for `--service system`.
pub const DEFAULT_SYSTEM_ENV_FILE: &str = "/etc/epsilon/epsilon.env";

/// Default systemd unit path for `--service system`.
pub const DEFAULT_SYSTEM_UNIT_PATH: &str = "/etc/systemd/system/epsilon.service";

/// Default service account name for `--service system`.
pub const DEFAULT_SYSTEM_USER: &str = "epsilon";

/// Default service group name for `--service system`.
pub const DEFAULT_SYSTEM_GROUP: &str = "epsilon";

/// Strict upper bound when reading runtime environment files or `--env-stdin` (`PR-08`).
pub const MAX_ENV_FILE_BYTES: usize = 256 * 1024;

/// Maximum wait for the systemd-started daemon Unix socket to answer `daemon.ping`.
const SERVICE_HEALTH_TIMEOUT: Duration = Duration::from_secs(12);

/// Poll interval while waiting for the newly started daemon socket.
const SERVICE_HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Default mode-`0600` commented template written when no managed env file exists yet.
const DEFAULT_ENV_TEMPLATE: &str = "\
# epsilon daemon runtime environment (mode 0600)\n\
# Never store secrets in /nix/store or commit this file to version control.\n\
#\n\
# GEMINI_API_KEY=\n\
# OPENAI_API_KEY=\n\
# EPSILON_MODEL=gemini-4-neon\n\
# EPSILON_IROH_RELAY=public\n";

/// Pure specification rendered by [`render_systemd_unit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnitSpec {
    pub scope: DaemonServiceScope,
    pub binary: PathBuf,
    pub home_dir: PathBuf,
    pub socket_path: Option<PathBuf>,
    pub model: Option<String>,
    pub iroh_relay: Option<String>,
    pub iroh_port: Option<u16>,
    pub direnv_mode: Option<DirenvMode>,
    pub env_file: PathBuf,
    pub service_user: Option<String>,
    pub service_group: Option<String>,
    pub user_home_dir: Option<PathBuf>,
}

/// Outcome of managing the `0600` daemon environment file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvFileAction {
    PreservedExisting,
    CreatedTemplate,
    InstalledFromInput,
    Planned,
}

/// Structured summary returned by [`install_daemon_service`].
#[derive(Debug, Clone, Serialize)]
pub struct DaemonInstallReport {
    pub dry_run: bool,
    pub service_scope: String,
    pub unit_name: String,
    pub unit_path: String,
    pub binary_path: String,
    pub home_dir: String,
    pub socket_path: String,
    pub env_file: String,
    pub env_action: EnvFileAction,
    pub linger_requested: bool,
    pub linger_enabled: bool,
    pub service_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_pid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_stopped_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iroh_relay_mode: Option<String>,
    pub iroh_listening: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub bound_addrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_content: Option<String>,
}

/// Structured summary returned by [`uninstall_daemon_service`].
#[derive(Debug, Clone, Serialize)]
pub struct DaemonUninstallReport {
    pub dry_run: bool,
    pub service_scope: String,
    pub unit_name: String,
    pub unit_path: String,
    pub unit_removed: bool,
    pub env_file: String,
    pub env_removed: bool,
}

// -----------------------------------------------------------------------------
// Fail-Closed Validators & Pure Systemd Unit Rendering
// -----------------------------------------------------------------------------

/// Strictly validate a canonical single-line absolute runtime path outside `/nix/store`,
/// matching `flake.nix`'s `isRuntimeAbsPath` assertion (`PR-08`).
pub fn validate_runtime_abs_path(path: &Path, label: &str) -> CliResult<String> {
    let text = validate_canonical_abs_path_common(path, label)?;
    if text == "/nix/store" || text.starts_with("/nix/store/") {
        return Err(CliError::Usage(format!(
            "{label} must be a runtime path outside /nix/store (got '{text}')"
        )));
    }
    Ok(text)
}

/// Validate a canonical single-line absolute binary path (allows `/nix/store` binaries while still
/// rejecting relative paths, `..`, trailing `/`, empty segments, NUL, and control/newline chars).
pub fn validate_binary_abs_path(path: &Path) -> CliResult<String> {
    validate_canonical_abs_path_common(path, "daemon binary path")
}

fn validate_canonical_abs_path_common(path: &Path, label: &str) -> CliResult<String> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() {
        return Err(CliError::Usage(format!("{label} must not be empty")));
    }
    if raw_bytes.iter().any(|&b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(CliError::Usage(format!(
            "{label} must not contain NUL, newline, or control characters"
        )));
    }
    let text = path
        .to_str()
        .ok_or_else(|| CliError::Usage(format!("{label} must be valid UTF-8")))?;
    if !text.starts_with('/') {
        return Err(CliError::Usage(format!(
            "{label} must be an absolute path starting with '/' (got '{text}')"
        )));
    }
    if text == "/" || text.ends_with('/') {
        return Err(CliError::Usage(format!(
            "{label} must not be '/' or have a trailing '/' (got '{text}')"
        )));
    }
    if text.contains("//") {
        return Err(CliError::Usage(format!(
            "{label} must not contain empty path segments '//' (got '{text}')"
        )));
    }
    let segments: Vec<&str> = text[1..].split('/').collect();
    if segments.is_empty()
        || segments
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(CliError::Usage(format!(
            "{label} must be canonical without '.' or '..' segments (got '{text}')"
        )));
    }
    Ok(text.to_owned())
}

/// Validate a POSIX user or group name for `--service system` (`PR-08`).
pub fn validate_posix_account_name(name: &str, flag: &str) -> CliResult<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(CliError::Usage(format!(
            "`{flag}` must be non-empty and at most 64 bytes"
        )));
    }
    if name.starts_with('-') {
        return Err(CliError::Usage(format!("`{flag}` must not start with '-'")));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(CliError::Usage(format!(
            "`{flag}` '{name}' contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validate a model identifier for systemd unit rendering (`PR-08`).
pub fn validate_unit_model(model: &str) -> CliResult<()> {
    if model.is_empty() || model.trim().is_empty() || model.len() > 256 {
        return Err(CliError::Usage(
            "`--model` must be non-empty and at most 256 bytes".to_owned(),
        ));
    }
    if model.starts_with('-') {
        return Err(CliError::Usage(
            "`--model` must not start with '-' (option injection rejected)".to_owned(),
        ));
    }
    if model
        .chars()
        .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(CliError::Usage(
            "`--model` must not contain whitespace, NUL, or control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Escape a single argument for a systemd `ExecStart=` command line (`systemd.syntax(7)`).
pub fn escape_systemd_exec_arg(arg: &str) -> CliResult<String> {
    if arg
        .chars()
        .any(|c| c == '\0' || c == '\n' || c == '\r' || c.is_control())
    {
        return Err(CliError::Usage(
            "systemd ExecStart argument must not contain NUL or control characters".to_owned(),
        ));
    }
    if arg.is_empty() {
        return Ok("\"\"".to_owned());
    }
    let is_plain_safe = arg.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '@' | '=' | '+' | '-')
    });
    if is_plain_safe {
        return Ok(arg.to_owned());
    }

    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("$$"),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

fn escape_systemd_assignment_value(val: &str, label: &str) -> CliResult<String> {
    if val
        .chars()
        .any(|c| c == '\0' || c == '\n' || c == '\r' || c.is_control())
    {
        return Err(CliError::Usage(format!(
            "systemd {label} value must not contain NUL or control characters"
        )));
    }
    let mut escaped = String::with_capacity(val.len() + 4);
    for ch in val.chars() {
        match ch {
            '%' => escaped.push_str("%%"),
            _ => escaped.push(ch),
        }
    }
    let needs_quotes = escaped
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));
    if !needs_quotes {
        return Ok(escaped);
    }
    let mut quoted = String::with_capacity(escaped.len() + 4);
    quoted.push('"');
    for ch in escaped.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

fn format_systemd_env_file_path(path: &str) -> CliResult<String> {
    if path
        .chars()
        .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err(CliError::Usage(format!(
            "managed daemon environment file path '{path}' must not contain whitespace, quotes, backslashes, or control characters (unsupported by systemd EnvironmentFile=)"
        )));
    }
    Ok(path.replace('%', "%%"))
}

fn state_directory_for_system_home(home_str: &str) -> Option<&str> {
    let rel = home_str.strip_prefix("/var/lib/")?;
    if !rel.is_empty()
        && rel
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
    {
        Some(rel)
    } else {
        None
    }
}

/// Escape an XML 1.0 text node for macOS `launchd` property list rendering, rejecting NUL/control chars.
pub fn xml_escape(input: &str) -> CliResult<String> {
    if input
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')))
    {
        return Err(CliError::Usage(
            "launchd plist value must not contain NUL or control characters".to_owned(),
        ));
    }
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

/// Resolve the macOS `launchd` plist path for user (`~/Library/LaunchAgents`) or system
/// (`/Library/LaunchDaemons`) scope.
pub fn resolve_launchd_plist_path(
    scope: DaemonServiceScope,
    user_home: Option<&Path>,
) -> CliResult<PathBuf> {
    match scope {
        DaemonServiceScope::User => {
            let home = user_home.ok_or_else(|| {
                CliError::Usage(
                    "unable to determine user home directory for macOS LaunchAgent".to_owned(),
                )
            })?;
            validate_runtime_abs_path(home, "user home directory")?;
            Ok(home
                .join("Library")
                .join("LaunchAgents")
                .join(LAUNCHD_PLIST_FILENAME))
        }
        DaemonServiceScope::System => Ok(PathBuf::from(DEFAULT_MACOS_SYSTEM_PLIST_PATH)),
    }
}

/// Compute the `launchctl` domain target (`gui/<uid>` for user LaunchAgent, `system` for LaunchDaemon).
pub fn launchd_domain_target(scope: DaemonServiceScope, uid: u32) -> String {
    match scope {
        DaemonServiceScope::User => format!("gui/{uid}"),
        DaemonServiceScope::System => "system".to_owned(),
    }
}

/// Pure fail-closed renderer for macOS `launchd` `io.epsilon.daemon.plist` files.
///
/// Secrets are never embedded in the plist; runtime credentials remain in the mode-`0600`
/// `daemon.env` file loaded directly by `epsilon daemon` on startup.
pub fn render_launchd_plist(spec: &LaunchdPlistSpec) -> CliResult<String> {
    let bin = validate_binary_abs_path(&spec.binary)?;
    let home = validate_runtime_abs_path(&spec.home_dir, "daemon home directory")?;
    let sock = match spec.socket_path.as_deref() {
        Some(path) => Some(validate_runtime_abs_path(path, "daemon socket path")?),
        None => None,
    };
    let _env_file = validate_runtime_abs_path(&spec.env_file, "managed daemon environment file")?;
    let stdout_log = validate_runtime_abs_path(&spec.stdout_log, "launchd stdout log path")?;
    let stderr_log = validate_runtime_abs_path(&spec.stderr_log, "launchd stderr log path")?;

    let mut program_args = vec![bin, "--home".to_owned(), home.clone()];
    if let Some(ref s) = sock {
        program_args.push("--sock".to_owned());
        program_args.push(s.clone());
    }
    program_args.push("daemon".to_owned());
    if let Some(ref model) = spec.model {
        validate_unit_model(model)?;
        program_args.push("--model".to_owned());
        program_args.push(model.clone());
    }
    if let Some(ref relay) = spec.iroh_relay {
        parse_iroh_relay_arg(relay)?;
        program_args.push("--iroh-relay".to_owned());
        program_args.push(relay.clone());
    }
    if let Some(port) = spec.iroh_port {
        if port == 0 {
            return Err(CliError::Usage(
                "`--iroh-port` must be in 1..=65535 (0 is not allowed)".to_owned(),
            ));
        }
        program_args.push("--iroh-port".to_owned());
        program_args.push(port.to_string());
    }
    if let Some(direnv) = spec.direnv_mode {
        program_args.push("--direnv".to_owned());
        program_args.push(direnv.as_str().to_owned());
    }

    if let Some(ref user) = spec.service_user {
        validate_posix_account_name(user, "--user")?;
    }

    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    out.push_str("<plist version=\"1.0\">\n");
    out.push_str("<dict>\n");
    out.push_str("  <key>Label</key>\n");
    out.push_str(&format!(
        "  <string>{}</string>\n",
        xml_escape(LAUNCHD_LABEL)?
    ));

    out.push_str("  <key>ProgramArguments</key>\n");
    out.push_str("  <array>\n");
    for arg in &program_args {
        out.push_str(&format!("    <string>{}</string>\n", xml_escape(arg)?));
    }
    out.push_str("  </array>\n");

    out.push_str("  <key>EnvironmentVariables</key>\n");
    out.push_str("  <dict>\n");
    out.push_str("    <key>EPSILON_HOME</key>\n");
    out.push_str(&format!("    <string>{}</string>\n", xml_escape(&home)?));
    if let Some(ref s) = sock {
        out.push_str("    <key>EPSILON_SOCK</key>\n");
        out.push_str(&format!("    <string>{}</string>\n", xml_escape(s)?));
    }
    out.push_str("    <key>PATH</key>\n");
    out.push_str("    <string>/opt/homebrew/bin:/usr/local/bin:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>\n");
    out.push_str("  </dict>\n");

    if spec.scope == DaemonServiceScope::System
        && let Some(ref user) = spec.service_user
    {
        out.push_str("  <key>UserName</key>\n");
        out.push_str(&format!("  <string>{}</string>\n", xml_escape(user)?));
    }

    out.push_str("  <key>RunAtLoad</key>\n");
    out.push_str("  <true/>\n");
    out.push_str("  <key>KeepAlive</key>\n");
    out.push_str("  <true/>\n");
    // 0o077 = 63 decimal: restrict daemon-created files to owner-only permissions.
    out.push_str("  <key>Umask</key>\n");
    out.push_str("  <integer>63</integer>\n");
    out.push_str("  <key>StandardOutPath</key>\n");
    out.push_str(&format!(
        "  <string>{}</string>\n",
        xml_escape(&stdout_log)?
    ));
    out.push_str("  <key>StandardErrorPath</key>\n");
    out.push_str(&format!(
        "  <string>{}</string>\n",
        xml_escape(&stderr_log)?
    ));
    out.push_str("</dict>\n");
    out.push_str("</plist>\n");
    Ok(out)
}

#[cfg(target_os = "macos")]
fn run_launchctl(args: &[&str]) -> CliResult<(bool, String, String)> {
    let output = StdCommand::new("launchctl")
        .args(args)
        .output()
        .map_err(|err| {
            CliError::Usage(format!(
                "failed to invoke `launchctl {}`: {err}",
                args.join(" ")
            ))
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Ok((output.status.success(), stdout, stderr))
}

/// Query macOS `launchd` service active status (`launchctl print <domain>/<label>`).
#[cfg(target_os = "macos")]
pub fn query_launchd_service_active(scope: DaemonServiceScope) -> CliResult<bool> {
    // SAFETY: `geteuid()` is a pure POSIX syscall.
    let uid = unsafe { libc::geteuid() };
    let target = format!("{}/{}", launchd_domain_target(scope, uid), LAUNCHD_LABEL);
    let (ok, _, _) = run_launchctl(&["print", &target])?;
    Ok(ok)
}

/// Query macOS `launchd` managed PID for `io.epsilon.daemon`, returning `None` when inactive.
#[cfg(target_os = "macos")]
fn query_launchd_service_pid(scope: DaemonServiceScope) -> Option<u32> {
    // SAFETY: `geteuid()` is a pure POSIX syscall.
    let uid = unsafe { libc::geteuid() };
    let target = format!("{}/{}", launchd_domain_target(scope, uid), LAUNCHD_LABEL);
    if let Ok((true, out, _)) = run_launchctl(&["print", &target])
        && let Some(pid) = parse_launchd_print_pid(&out)
    {
        return Some(pid);
    }
    if let Ok((true, out, _)) = run_launchctl(&["list"]) {
        return parse_launchd_list_pid(&out, LAUNCHD_LABEL);
    }
    None
}

/// Pure deterministic systemd unit renderer (`epsilon.service`) for both `--service user` and
/// `--service system`.
pub fn render_systemd_unit(spec: &SystemdUnitSpec) -> CliResult<String> {
    let binary = validate_binary_abs_path(&spec.binary)?;
    let home_dir = validate_runtime_abs_path(&spec.home_dir, "daemon home directory")?;
    let env_file = validate_runtime_abs_path(&spec.env_file, "managed daemon environment file")?;
    let socket_path = match &spec.socket_path {
        Some(sock) => Some(validate_runtime_abs_path(sock, "daemon socket path")?),
        None => None,
    };
    if let Some(ref model) = spec.model {
        validate_unit_model(model)?;
    }
    if let Some(ref relay) = spec.iroh_relay {
        parse_iroh_relay_arg(relay)?;
    }
    if spec.iroh_port == Some(0) {
        return Err(CliError::Usage(
            "iroh port must be in 1..=65535 (0 is not allowed)".to_owned(),
        ));
    }

    let mut exec_parts: Vec<String> = vec![
        escape_systemd_exec_arg(&binary)?,
        escape_systemd_exec_arg("--home")?,
        escape_systemd_exec_arg(&home_dir)?,
    ];
    if let Some(ref sock) = socket_path {
        exec_parts.push(escape_systemd_exec_arg("--sock")?);
        exec_parts.push(escape_systemd_exec_arg(sock)?);
    }
    exec_parts.push(escape_systemd_exec_arg("daemon")?);
    if let Some(ref model) = spec.model {
        exec_parts.push(escape_systemd_exec_arg("--model")?);
        exec_parts.push(escape_systemd_exec_arg(model)?);
    }
    if let Some(ref relay) = spec.iroh_relay {
        exec_parts.push(escape_systemd_exec_arg("--iroh-relay")?);
        exec_parts.push(escape_systemd_exec_arg(relay)?);
    }
    if let Some(port) = spec.iroh_port {
        exec_parts.push(escape_systemd_exec_arg("--iroh-port")?);
        exec_parts.push(escape_systemd_exec_arg(&port.to_string())?);
    }
    if let Some(mode) = spec.direnv_mode {
        exec_parts.push(escape_systemd_exec_arg("--direnv")?);
        exec_parts.push(escape_systemd_exec_arg(mode.as_str())?);
    }
    let exec_start = exec_parts.join(" ");

    let env_home_line = {
        let assignment = format!("EPSILON_HOME={home_dir}");
        format!(
            "Environment={}",
            escape_systemd_assignment_value(&assignment, "Environment")?
        )
    };
    let env_file_line = format!(
        "EnvironmentFile={}",
        format_systemd_env_file_path(&env_file)?
    );

    let mut lines: Vec<String> = vec![
        "[Unit]".to_owned(),
        "Description=epsilon persistent coding-agent daemon".to_owned(),
        "After=network-online.target".to_owned(),
        "Wants=network-online.target".to_owned(),
        String::new(),
        "[Service]".to_owned(),
        "Type=simple".to_owned(),
    ];

    match spec.scope {
        DaemonServiceScope::User => {
            let user_home = match &spec.user_home_dir {
                Some(dir) => validate_runtime_abs_path(dir, "user home directory")?,
                None => home_dir.clone(),
            };
            let path_val = format!(
                "PATH={user_home}/.nix-profile/bin:/nix/var/nix/profiles/default/bin:{user_home}/.local/bin:/usr/local/bin:/usr/bin:/bin"
            );
            let escaped_path = path_val
                .replace('%', "%%")
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            lines.push(format!("ExecStart={exec_start}"));
            lines.push("Restart=on-failure".to_owned());
            lines.push("RestartSec=5s".to_owned());
            lines.push("TimeoutStopSec=35s".to_owned());
            lines.push("UMask=0077".to_owned());
            lines.push(env_home_line);
            lines.push(format!("Environment=\"{escaped_path}\""));
            lines.push(env_file_line);
            lines.push(String::new());
            lines.push("[Install]".to_owned());
            lines.push("WantedBy=default.target".to_owned());
        }
        DaemonServiceScope::System => {
            let user = spec.service_user.as_deref().unwrap_or(DEFAULT_SYSTEM_USER);
            let group = spec
                .service_group
                .as_deref()
                .unwrap_or(DEFAULT_SYSTEM_GROUP);
            validate_posix_account_name(user, "--user")?;
            validate_posix_account_name(group, "--group")?;

            lines.push(format!("User={user}"));
            lines.push(format!("Group={group}"));
            lines.push(format!("ExecStart={exec_start}"));
            lines.push("Restart=on-failure".to_owned());
            lines.push("RestartSec=5s".to_owned());
            lines.push("TimeoutStopSec=35s".to_owned());
            lines.push("UMask=0077".to_owned());
            if let Some(state_dir) = state_directory_for_system_home(&home_dir) {
                lines.push(format!("StateDirectory={state_dir}"));
                lines.push("StateDirectoryMode=0700".to_owned());
            }
            lines.push(env_home_line);
            lines.push(
                "Environment=\"PATH=/nix/var/nix/profiles/default/bin:/usr/local/bin:/usr/bin:/bin\""
                    .to_owned(),
            );
            lines.push(env_file_line);
            lines.push(String::new());
            lines.push("[Install]".to_owned());
            lines.push("WantedBy=multi-user.target".to_owned());
        }
    }

    lines.push(String::new());
    Ok(lines.join("\n"))
}

// -----------------------------------------------------------------------------
// Hardened Filesystem & Secret Env File Helpers (`PR-08`)
// -----------------------------------------------------------------------------

fn ensure_canonical_outside_nix_store(path: &Path, label: &str) -> CliResult<()> {
    let canon = fs::canonicalize(path)?;
    let canon_str = canon.to_string_lossy();
    if canon_str == "/nix/store" || canon_str.starts_with("/nix/store/") {
        return Err(CliError::Usage(format!(
            "{label} resolves inside /nix/store ('{canon_str}'); refusing runtime state or secrets in /nix/store"
        )));
    }
    Ok(())
}

/// Strictly validate and read a local `--env-file` secret file fail-closed (`PR-08`).
///
/// Rejects symlinks (`O_NOFOLLOW`), non-regular files, paths resolving inside `/nix/store`,
/// group/other-accessible permissions (`mode & 0o077 != 0`), oversized files, NUL bytes, and
/// non-UTF-8 content.
pub fn read_validated_secret_env_file(path: &Path) -> CliResult<Vec<u8>> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CliError::Usage("`--env-file` must not be empty".to_owned()));
    }
    if raw_bytes.iter().any(|&b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(CliError::Usage(
            "`--env-file` path must not contain NUL or control characters".to_owned(),
        ));
    }

    let lmeta = fs::symlink_metadata(path).map_err(|err| {
        CliError::Usage(format!(
            "failed to inspect `--env-file` '{}': {err}",
            path.display()
        ))
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(CliError::Usage(format!(
            "refusing symlink '{}' for `--env-file`",
            path.display()
        )));
    }
    if !lmeta.file_type().is_file() {
        return Err(CliError::Usage(format!(
            "refusing non-regular file '{}' for `--env-file`",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|err| {
        CliError::Usage(format!(
            "failed to open `--env-file` '{}': {err}",
            path.display()
        ))
    })?;

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "refusing non-regular file '{}' for `--env-file`",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CliError::Usage(format!(
                "`--env-file` '{}' has permissive mode {:04o}; group/other access must be disabled (require 0600 or 0400)",
                path.display(),
                mode
            )));
        }
        if (mode & 0o400) == 0 {
            return Err(CliError::Usage(format!(
                "`--env-file` '{}' has mode {:04o} and is not owner-readable (require 0600 or 0400)",
                path.display(),
                mode
            )));
        }
    }

    ensure_canonical_outside_nix_store(path, "`--env-file`")?;

    if meta.len() > MAX_ENV_FILE_BYTES as u64 {
        return Err(CliError::Usage(format!(
            "`--env-file` '{}' exceeds maximum size of {MAX_ENV_FILE_BYTES} bytes",
            path.display()
        )));
    }

    let mut buf = Vec::new();
    file.take((MAX_ENV_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    validate_env_bytes(&buf, "`--env-file`")?;
    Ok(buf)
}

fn read_env_from_stdin() -> CliResult<Vec<u8>> {
    let mut buf = Vec::new();
    io::stdin()
        .take((MAX_ENV_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    validate_env_bytes(&buf, "`--env-stdin`")?;
    Ok(buf)
}

fn validate_env_bytes(bytes: &[u8], label: &str) -> CliResult<()> {
    if bytes.len() > MAX_ENV_FILE_BYTES {
        return Err(CliError::Usage(format!(
            "{label} exceeds maximum size of {MAX_ENV_FILE_BYTES} bytes"
        )));
    }
    if bytes.contains(&0) {
        return Err(CliError::Usage(format!(
            "{label} must not contain NUL bytes"
        )));
    }
    std::str::from_utf8(bytes)
        .map_err(|_| CliError::Usage(format!("{label} must be valid UTF-8")))?;
    Ok(())
}

/// Ensure a private runtime directory exists with mode `0700`, refusing symlinks and `/nix/store`.
pub fn ensure_private_dir(path: &Path, label: &str) -> CliResult<()> {
    validate_runtime_abs_path(path, label)?;

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing symlink '{}' for {label}",
                    path.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(CliError::Usage(format!(
                    "refusing non-directory '{}' for {label}",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // Walk parent chain checking existing components are not symlinks into /nix/store.
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(path)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(path)?;
            }
        }
        Err(err) => return Err(CliError::Io(err)),
    }

    // Re-check symlink_metadata after creation to eliminate symlink races.
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CliError::Usage(format!(
            "refusing symlink or non-directory '{}' for {label}",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }

    ensure_canonical_outside_nix_store(path, label)?;
    Ok(())
}

/// Validate an existing private runtime file (`daemon.env`, `bus.key`, `inbound-policy.json`).
///
/// Returns `Ok(false)` if absent, `Ok(true)` if present and valid (`0600`/`0400`, regular file,
/// non-symlink, outside `/nix/store`), or fails closed on any violation (`PR-08`).
pub fn validate_existing_private_file(path: &Path, label: &str) -> CliResult<bool> {
    validate_runtime_abs_path(path, label)?;

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };

    if meta.file_type().is_symlink() {
        return Err(CliError::Usage(format!(
            "refusing symlink '{}' for {label}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(CliError::Usage(format!(
            "refusing non-regular file '{}' for {label}",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CliError::Usage(format!(
                "{label} '{}' has permissive mode {:04o}; group/other access must be disabled (require 0600 or 0400)",
                path.display(),
                mode
            )));
        }
    }

    ensure_canonical_outside_nix_store(path, label)?;
    Ok(true)
}

/// Atomically write a file in the same directory using `O_CREAT | O_EXCL | O_NOFOLLOW` + explicit
/// mode + `sync_all` + atomic `rename`, refusing if the destination is already a symlink.
pub(crate) fn write_file_atomic_mode(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    label: &str,
) -> CliResult<()> {
    validate_runtime_abs_path(path, label)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CliError::Usage(format!(
                "refusing to overwrite symlink '{}' for {label}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(CliError::Usage(format!(
                "refusing to overwrite non-regular file '{}' for {label}",
                path.display()
            )));
        }
    }

    let parent = path.parent().ok_or_else(|| {
        CliError::Usage(format!(
            "{label} '{}' has no parent directory",
            path.display()
        ))
    })?;
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }
    ensure_canonical_outside_nix_store(parent, label)?;

    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");

    let mut suffix = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut suffix)
        .map_err(|err| CliError::Io(io::Error::other(format!("OS RNG failure: {err}"))))?;
    let suffix_hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix_hex}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }

    Ok(())
}

/// Manage the `0600` daemon environment file without clobbering existing secrets unless
/// `force_env` is explicitly true (`PR-08`).
pub fn write_managed_env_file(
    env_path: &Path,
    incoming: Option<&[u8]>,
    force_env: bool,
) -> CliResult<EnvFileAction> {
    let existed = validate_existing_private_file(env_path, "managed daemon environment file")?;

    if let Some(parent) = env_path.parent() {
        ensure_private_dir(parent, "managed daemon environment directory")?;
    }

    match incoming {
        Some(bytes) => {
            validate_env_bytes(bytes, "managed daemon environment input")?;
            if existed && !force_env {
                return Err(CliError::Usage(format!(
                    "managed daemon environment file '{}' already exists; refusing to overwrite without `--force-env`",
                    env_path.display()
                )));
            }
            write_file_atomic_mode(env_path, bytes, 0o600, "managed daemon environment file")?;
            Ok(EnvFileAction::InstalledFromInput)
        }
        None => {
            if existed {
                Ok(EnvFileAction::PreservedExisting)
            } else {
                write_file_atomic_mode(
                    env_path,
                    DEFAULT_ENV_TEMPLATE.as_bytes(),
                    0o600,
                    "managed daemon environment file",
                )?;
                Ok(EnvFileAction::CreatedTemplate)
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Systemd Environment, Lingering, & Execution Helpers
// -----------------------------------------------------------------------------

/// Compute fallback `XDG_RUNTIME_DIR` / `DBUS_SESSION_BUS_ADDRESS` entries for `systemctl --user`
/// when running inside non-interactive SSH sessions where PAM did not export them.
pub fn resolve_user_systemd_env(
    current_xdg: Option<&str>,
    current_dbus: Option<&str>,
    uid: u32,
    runtime_bus_exists: bool,
) -> Vec<(String, String)> {
    let xdg_missing = current_xdg.map(str::trim).is_none_or(str::is_empty);
    let dbus_missing = current_dbus.map(str::trim).is_none_or(str::is_empty);
    let mut overrides = Vec::new();
    if xdg_missing && runtime_bus_exists {
        overrides.push(("XDG_RUNTIME_DIR".to_owned(), format!("/run/user/{uid}")));
        if dbus_missing {
            overrides.push((
                "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                format!("unix:path=/run/user/{uid}/bus"),
            ));
        }
    }
    overrides
}

fn user_systemd_env_overrides() -> Vec<(String, String)> {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid()` is a standard POSIX syscall with no preconditions.
        let uid = unsafe { libc::geteuid() };
        let current_xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        let current_dbus = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
        let bus_path = PathBuf::from(format!("/run/user/{uid}/bus"));
        resolve_user_systemd_env(
            current_xdg.as_deref(),
            current_dbus.as_deref(),
            uid,
            bus_path.exists(),
        )
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// Resolve a Unix user name to numeric `uid` via reentrant `getpwnam_r`, failing closed if the
/// account does not exist (`PR-08`).
#[cfg(unix)]
pub fn resolve_unix_user_uid(user: &str) -> CliResult<libc::uid_t> {
    use std::ffi::CString;

    validate_posix_account_name(user, "--user")?;

    let c_user = CString::new(user)
        .map_err(|_| CliError::Usage("`--user` must not contain NUL bytes".to_owned()))?;

    let mut buf_len = 1024usize;
    loop {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut buf = vec![0u8; buf_len];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `c_user` is a valid NUL-terminated C string; `pwd`, `buf`, and `result` are
        // valid pointers for the duration of `getpwnam_r`.
        let rc = unsafe {
            libc::getpwnam_r(
                c_user.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < 1024 * 1024 {
            buf_len *= 2;
            continue;
        }
        if rc != 0 {
            return Err(CliError::Usage(format!(
                "failed to look up system user '{user}': {}",
                io::Error::from_raw_os_error(rc)
            )));
        }
        if result.is_null() {
            return Err(CliError::Usage(format!(
                "system user '{user}' does not exist; create it before running `epsilon daemon install --service system`"
            )));
        }
        // SAFETY: `result` is non-null, so `getpwnam_r` initialized `pwd`.
        return Ok(unsafe { pwd.assume_init().pw_uid });
    }
}

/// Resolve a Unix user and group name to numeric `(uid, gid)` via reentrant `getpwnam_r` and
/// `getgrnam_r`, failing closed if either account does not exist (`PR-08`).
#[cfg(unix)]
pub fn resolve_unix_user_group(user: &str, group: &str) -> CliResult<(libc::uid_t, libc::gid_t)> {
    use std::ffi::CString;

    let uid = resolve_unix_user_uid(user)?;
    validate_posix_account_name(group, "--group")?;

    let c_group = CString::new(group)
        .map_err(|_| CliError::Usage("`--group` must not contain NUL bytes".to_owned()))?;

    let gid = {
        let mut buf_len = 1024usize;
        loop {
            let mut grp = std::mem::MaybeUninit::<libc::group>::zeroed();
            let mut buf = vec![0u8; buf_len];
            let mut result: *mut libc::group = std::ptr::null_mut();
            // SAFETY: `c_group` is a valid NUL-terminated C string; `grp`, `buf`, and `result` are
            // valid pointers for the duration of `getgrnam_r`.
            let rc = unsafe {
                libc::getgrnam_r(
                    c_group.as_ptr(),
                    grp.as_mut_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf_len < 1024 * 1024 {
                buf_len *= 2;
                continue;
            }
            if rc != 0 {
                return Err(CliError::Usage(format!(
                    "failed to look up system group '{group}': {}",
                    io::Error::from_raw_os_error(rc)
                )));
            }
            if result.is_null() {
                return Err(CliError::Usage(format!(
                    "system group '{group}' does not exist; create it before running `epsilon daemon install --service system`"
                )));
            }
            // SAFETY: `result` is non-null, so `getgrnam_r` initialized `grp`.
            break unsafe { grp.assume_init().gr_gid };
        }
    };

    Ok((uid, gid))
}

/// Set ownership on `path` without following symlinks (`lchown`), failing closed on symlinks.
#[cfg(unix)]
pub fn chown_no_follow(
    path: &Path,
    uid: libc::uid_t,
    gid: libc::gid_t,
    label: &str,
) -> CliResult<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(CliError::Usage(format!(
            "refusing to chown symlink '{}' for {label}",
            path.display()
        )));
    }
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        CliError::Usage(format!(
            "{label} path '{}' contains NUL byte",
            path.display()
        ))
    })?;
    // SAFETY: `c_path` is a valid NUL-terminated C string; `lchown` never follows symlinks.
    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(CliError::Usage(format!(
            "failed to set ownership ({uid}:{gid}) on {label} '{}': {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn current_username() -> Option<String> {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` and `getpwuid` return a static passwd struct pointer or null;
        // we copy the username string immediately before any other passwd call.
        unsafe {
            let uid = libc::geteuid();
            let pw = libc::getpwuid(uid);
            if !pw.is_null()
                && !(*pw).pw_name.is_null()
                && let Ok(name) = std::ffi::CStr::from_ptr((*pw).pw_name).to_str()
            {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    std::env::var("USER")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn run_systemctl(scope: DaemonServiceScope, args: &[&str]) -> CliResult<(bool, String, String)> {
    let mut cmd = StdCommand::new("systemctl");
    if scope == DaemonServiceScope::User {
        cmd.arg("--user");
        for (k, v) in user_systemd_env_overrides() {
            cmd.env(k, v);
        }
    }
    cmd.args(args);
    let output = cmd.output().map_err(|err| {
        CliError::Usage(format!(
            "failed to invoke `systemctl {}`: {err}",
            args.join(" ")
        ))
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Ok((output.status.success(), stdout, stderr))
}

fn format_systemctl_error(scope: DaemonServiceScope, action: &str, stderr: &str) -> String {
    if scope == DaemonServiceScope::User
        && (stderr.contains("Failed to connect to bus")
            || stderr.contains("No medium found")
            || stderr.contains("XDG_RUNTIME_DIR")
            || stderr.contains("User manager"))
    {
        return format!(
            "`systemctl --user {action}` failed because the systemd user manager is unavailable ({stderr}). \
Remediation: ensure systemd-logind lingering is enabled (`sudo loginctl enable-linger $USER`), \
export `XDG_RUNTIME_DIR=/run/user/$(id -u)` and `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus`, \
or use `--service system` as root."
        );
    }
    if stderr.is_empty() {
        format!("`systemctl {action}` failed")
    } else {
        format!("`systemctl {action}` failed: {stderr}")
    }
}

fn check_linger_enabled(username: &str) -> bool {
    StdCommand::new("loginctl")
        .args(["show-user", username, "-p", "Linger", "--value"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .is_some_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "yes")
}

fn ensure_user_linger(strict_linger: bool) -> CliResult<bool> {
    let Some(username) = current_username() else {
        if strict_linger {
            return Err(CliError::Usage(
                "unable to determine current username for `--strict-linger`".to_owned(),
            ));
        }
        return Ok(false);
    };
    if validate_posix_account_name(&username, "user").is_err() {
        if strict_linger {
            return Err(CliError::Usage(format!(
                "refusing invalid current username '{username}' for `--strict-linger`"
            )));
        }
        return Ok(false);
    }

    if check_linger_enabled(&username) {
        return Ok(true);
    }

    let direct_ok = StdCommand::new("loginctl")
        .args(["enable-linger", &username])
        .output()
        .ok()
        .is_some_and(|out| out.status.success());

    if !direct_ok {
        let _ = StdCommand::new("sudo")
            .args(["-n", "loginctl", "enable-linger", &username])
            .output();
    }

    let enabled = check_linger_enabled(&username);
    if !enabled && strict_linger {
        return Err(CliError::Usage(format!(
            "failed to enable systemd-logind lingering for user '{username}' (`--strict-linger` set); run `sudo loginctl enable-linger {username}`"
        )));
    }
    Ok(enabled)
}

fn resolve_user_unit_path(user_home: &Path) -> CliResult<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let base = PathBuf::from(trimmed);
            validate_runtime_abs_path(&base, "XDG_CONFIG_HOME")?;
            return Ok(base.join("systemd").join("user").join(SYSTEMD_UNIT_NAME));
        }
    }
    Ok(user_home
        .join(".config")
        .join("systemd")
        .join("user")
        .join(SYSTEMD_UNIT_NAME))
}

struct ResolvedInstallPaths {
    home_dir: PathBuf,
    sock_opt: Option<PathBuf>,
    env_file: PathBuf,
    unit_path: PathBuf,
    user_home_dir: Option<PathBuf>,
}

fn resolve_install_paths(
    scope: DaemonServiceScope,
    endpoints: &DaemonEndpoints,
    explicit_sock: Option<&Path>,
) -> CliResult<ResolvedInstallPaths> {
    let user_home = dirs::home_dir();
    match scope {
        DaemonServiceScope::User => {
            let user_home = user_home.ok_or_else(|| {
                CliError::Usage(
                    "unable to determine user home directory for `--service user`".to_owned(),
                )
            })?;
            let home_dir = endpoints.home_dir.clone();
            let sock_opt = explicit_sock.map(Path::to_path_buf).or_else(|| {
                if endpoints.socket_path != home_dir.join("daemon.sock") {
                    Some(endpoints.socket_path.clone())
                } else {
                    None
                }
            });
            let env_file = home_dir.join("daemon.env");
            let unit_path = resolve_user_unit_path(&user_home)?;
            Ok(ResolvedInstallPaths {
                home_dir,
                sock_opt,
                env_file,
                unit_path,
                user_home_dir: Some(user_home),
            })
        }
        DaemonServiceScope::System => {
            let home_dir = if endpoints.explicit_home {
                endpoints.home_dir.clone()
            } else {
                PathBuf::from(DEFAULT_SYSTEM_HOME_DIR)
            };
            let sock_opt = explicit_sock.map(Path::to_path_buf).or_else(|| {
                if endpoints.socket_path != endpoints.home_dir.join("daemon.sock") {
                    Some(endpoints.socket_path.clone())
                } else {
                    None
                }
            });
            let env_file = PathBuf::from(DEFAULT_SYSTEM_ENV_FILE);
            let unit_path = PathBuf::from(DEFAULT_SYSTEM_UNIT_PATH);
            Ok(ResolvedInstallPaths {
                home_dir,
                sock_opt,
                env_file,
                unit_path,
                user_home_dir: None,
            })
        }
    }
}

// -----------------------------------------------------------------------------
// Detached-Daemon -> OS Service Handoff (`systemd` / `launchd`)
// -----------------------------------------------------------------------------

/// Bounded wait after sending `SIGTERM` to a detached daemon before `SIGKILL` fallback.
const DETACHED_SIGTERM_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded wait after `SIGKILL` fallback for kernel process & flock cleanup.
const DETACHED_SIGKILL_TIMEOUT: Duration = Duration::from_secs(2);

/// Pure classification of whether a daemon listening on `daemon.sock` must be stopped before
/// starting the OS-managed service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffDecision {
    NoExistingDaemon,
    ManagedByService { pid: u32 },
    StopDetached { pid: u32 },
}

/// Outcome of [`handoff_detached_daemon`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffOutcome {
    SkippedDryRun,
    NoExistingDaemon,
    AlreadyManagedByService { pid: u32 },
    StoppedDetached { pid: u32 },
}

impl HandoffOutcome {
    pub const fn stopped_pid(self) -> Option<u32> {
        match self {
            Self::StoppedDetached { pid } => Some(pid),
            _ => None,
        }
    }
}

/// Classify an existing daemon listening on `socket_path` against the OS service's `MainPID`.
pub fn classify_existing_daemon_for_handoff(
    socket_daemon_pid: Option<u32>,
    service_main_pid: Option<u32>,
) -> HandoffDecision {
    match socket_daemon_pid {
        None => HandoffDecision::NoExistingDaemon,
        Some(sock_pid) => match service_main_pid {
            Some(svc_pid) if svc_pid > 1 && svc_pid == sock_pid => {
                HandoffDecision::ManagedByService { pid: sock_pid }
            }
            _ => HandoffDecision::StopDetached { pid: sock_pid },
        },
    }
}

/// Parse `systemctl show -p MainPID --value epsilon.service` output (`"0"` -> `None`).
pub fn parse_systemd_main_pid(raw: &str) -> Option<u32> {
    raw.trim().parse::<u32>().ok().filter(|&pid| pid > 1)
}

/// Parse PID for `label` from `launchctl list` tabular output (`<PID>\t<Status>\t<Label>`).
pub fn parse_launchd_list_pid(stdout: &str, label: &str) -> Option<u32> {
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(pid_col) = parts.next() else {
            continue;
        };
        let Some(_status_col) = parts.next() else {
            continue;
        };
        let Some(label_col) = parts.next() else {
            continue;
        };
        if label_col == label {
            return pid_col.parse::<u32>().ok().filter(|&pid| pid > 1);
        }
    }
    None
}

/// Parse `pid = <N>` from `launchctl print <domain>/<label>` output.
pub fn parse_launchd_print_pid(stdout: &str) -> Option<u32> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pid =") {
            return rest.trim().parse::<u32>().ok().filter(|&pid| pid > 1);
        }
    }
    None
}

fn query_systemd_main_pid(scope: DaemonServiceScope) -> Option<u32> {
    run_systemctl(
        scope,
        &["show", "-p", "MainPID", "--value", SYSTEMD_UNIT_NAME],
    )
    .ok()
    .filter(|(ok, _, _)| *ok)
    .and_then(|(_, out, _)| parse_systemd_main_pid(&out))
}

/// Confirm the daemon responding on `daemon.sock` matches the OS service's `MainPID` when known
/// so `epsilon daemon install` never reports healthy against a stale detached daemon.
pub fn verify_service_daemon_pid(
    socket_daemon_pid: Option<u64>,
    service_main_pid: Option<u32>,
    manager_label: &str,
) -> CliResult<()> {
    let Some(svc_pid) = service_main_pid.filter(|&pid| pid > 1) else {
        return Ok(());
    };
    if socket_daemon_pid != Some(u64::from(svc_pid)) {
        return Err(CliError::Usage(format!(
            "{manager_label} service reports MainPID {svc_pid}, but daemon responding on socket reported pid {} (possible stale detached daemon)",
            socket_daemon_pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "none".to_owned())
        )));
    }
    Ok(())
}

/// Hard upper bound on `daemon.pid` bytes read during detached-daemon handoff (`PR-08`).
const MAX_LOCKFILE_PID_BYTES: u64 = 64;

/// Kernel-verified Unix domain socket peer identity (`SO_PEERCRED` on Linux; `getpeereid` +
/// `LOCAL_PEERPID` on macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixPeerIdentity {
    pub pid: Option<u32>,
    pub uid: u32,
}

/// Pure fail-closed validator checking kernel-verified Unix socket peer credentials against the
/// PID reported by `daemon.info` and the allowed owner UID(s).
pub fn verify_handoff_peer_identity(
    peer: Option<UnixPeerIdentity>,
    reported_pid: u32,
    allowed_uids: &[u32],
    socket_path: &Path,
) -> CliResult<()> {
    let peer = peer.ok_or_else(|| {
        CliError::Usage(format!(
            "cannot verify kernel peer credentials for '{}'; refusing unsafe detached daemon handoff",
            socket_path.display()
        ))
    })?;
    let peer_pid = peer.pid.ok_or_else(|| {
        CliError::Usage(format!(
            "kernel peer PID unavailable for '{}'; refusing unsafe detached daemon handoff",
            socket_path.display()
        ))
    })?;
    if peer_pid != reported_pid {
        return Err(CliError::Usage(format!(
            "refusing to signal detached daemon on '{}': kernel peer PID {peer_pid} does not match daemon.info PID {reported_pid}",
            socket_path.display()
        )));
    }
    if !allowed_uids.contains(&peer.uid) {
        return Err(CliError::Usage(format!(
            "refusing to signal detached daemon on '{}': kernel peer UID {} is not in allowed UIDs {:?}",
            socket_path.display(),
            peer.uid,
            allowed_uids
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn extract_unix_peer_identity(stream: &tokio::net::UnixStream) -> Option<UnixPeerIdentity> {
    let cred = stream.peer_cred().ok()?;
    let uid = cred.uid();

    #[cfg(target_os = "macos")]
    let pid = {
        use std::os::unix::io::AsRawFd;
        let mut pid_val: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: `stream.as_raw_fd()` is a live Unix socket fd; `pid_val` and `len` are valid
        // out pointers for `getsockopt(SOL_LOCAL, LOCAL_PEERPID)`.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid_val as *mut libc::pid_t).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc == 0 && len as usize == std::mem::size_of::<libc::pid_t>() {
            u32::try_from(pid_val).ok().filter(|&p| p > 1)
        } else {
            None
        }
    };

    #[cfg(not(target_os = "macos"))]
    let pid = cred
        .pid()
        .and_then(|p| u32::try_from(p).ok())
        .filter(|&p| p > 1);

    Some(UnixPeerIdentity { pid, uid })
}

/// Hardened open + `fstat` regular-file check + `flock` verification + bounded 64-byte read for
/// `daemon.pid`, refusing symlinks (`O_NOFOLLOW`) and FIFOs/non-regular files (`O_NONBLOCK` +
/// `fstat`).
#[cfg(unix)]
pub(crate) fn open_verified_daemon_lockfile(lock_path: &Path) -> CliResult<(fs::File, u32)> {
    use std::os::unix::fs::OpenOptionsExt;

    let lock_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)
        .map_err(|err| {
            CliError::Usage(format!(
                "cannot verify detached daemon PID before handoff: failed to open lockfile '{}': {err}",
                lock_path.display()
            ))
        })?;
    let meta = lock_file.metadata()?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "refusing non-regular lockfile '{}' during detached daemon handoff",
            lock_path.display()
        )));
    }
    if !super::daemon::probe_fd_lock_held(&lock_file)? {
        return Err(CliError::Usage(format!(
            "refusing to signal detached daemon: lockfile '{}' is not actively locked",
            lock_path.display()
        )));
    }
    let mut raw_lock = String::new();
    (&lock_file)
        .take(MAX_LOCKFILE_PID_BYTES)
        .read_to_string(&mut raw_lock)?;
    let lock_pid: u32 = raw_lock.trim().parse().map_err(|_| {
        CliError::Usage(format!(
            "invalid PID '{}' in lockfile '{}'; refusing unsafe handoff",
            raw_lock.trim(),
            lock_path.display()
        ))
    })?;
    if lock_pid <= 1 || lock_pid > i32::MAX as u32 || lock_pid == std::process::id() {
        return Err(CliError::Usage(format!(
            "refusing unsafe PID {lock_pid} in lockfile '{}'",
            lock_path.display()
        )));
    }
    Ok((lock_file, lock_pid))
}

/// Safely drain and stop a detached (non-service-managed) local daemon holding `socket_path` and
/// `daemon.pid` before starting the OS service.
///
/// Safety invariants:
/// - In `dry_run` mode, never connects, drains, or signals any process.
/// - Requires kernel-verified Unix socket peer credentials (`SO_PEERCRED` / `LOCAL_PEERPID`)
///   matching BOTH `daemon.info` PID AND allowed owner UID(s) (`geteuid()` and optional resolved
///   `--service system` account UID) BEFORE draining or signaling.
/// - Opens `daemon.pid` with `O_NOFOLLOW | O_NONBLOCK`, verifies `fstat().is_file()` and active
///   `flock`, performs a bounded 64-byte read, and verifies `lock_pid == peer_pid == info_pid`.
/// - Re-checks active `flock` on that exact fd immediately before `SIGTERM` (closing any drain
///   TOCTOU window) and again before `SIGKILL` fallback.
pub async fn handoff_detached_daemon(
    home_dir: &Path,
    socket_path: &Path,
    service_main_pid: Option<u32>,
    allowed_service_uid: Option<u32>,
    dry_run: bool,
) -> CliResult<HandoffOutcome> {
    if dry_run {
        return Ok(HandoffOutcome::SkippedDryRun);
    }

    #[cfg(not(unix))]
    {
        let _ = (home_dir, socket_path, service_main_pid, allowed_service_uid);
        return Err(CliError::Usage(
            "detached daemon handoff is only supported on Unix platforms".to_owned(),
        ));
    }

    #[cfg(unix)]
    {
        let probed = tokio::time::timeout(Duration::from_secs(2), async {
            let stream = tokio::net::UnixStream::connect(socket_path).await?;
            let peer_identity = extract_unix_peer_identity(&stream);
            let (reader, writer) = stream.into_split();
            let client = RpcClient::connect_io(reader, writer);
            let info = client.call("daemon.info", json!({})).await?;
            Ok::<_, epsilon_daemon::RpcClientError>((client, info, peer_identity))
        })
        .await;

        let (client, info, peer_identity) = match probed {
            Ok(Ok(triple)) => triple,
            _ => return Ok(HandoffOutcome::NoExistingDaemon),
        };

        let info_pid = info.get("pid").and_then(Value::as_u64).ok_or_else(|| {
            CliError::Usage(format!(
                "live daemon at '{}' did not report a valid numeric pid in daemon.info; refusing unsafe handoff",
                socket_path.display()
            ))
        })?;
        if info_pid <= 1 || info_pid > i32::MAX as u64 || info_pid == u64::from(std::process::id())
        {
            return Err(CliError::Usage(format!(
                "refusing to signal unsafe daemon pid {info_pid} reported by '{}'",
                socket_path.display()
            )));
        }
        let sock_pid = info_pid as u32;

        match classify_existing_daemon_for_handoff(Some(sock_pid), service_main_pid) {
            HandoffDecision::NoExistingDaemon => Ok(HandoffOutcome::NoExistingDaemon),
            HandoffDecision::ManagedByService { pid } => {
                Ok(HandoffOutcome::AlreadyManagedByService { pid })
            }
            HandoffDecision::StopDetached { pid } => {
                // 1. Verify kernel peer PID + UID BEFORE touching lockfile, draining, or signaling.
                // SAFETY: `geteuid()` is a pure POSIX syscall.
                let caller_uid = unsafe { libc::geteuid() };
                let mut allowed_uids = vec![caller_uid];
                if let Some(svc_uid) = allowed_service_uid
                    && !allowed_uids.contains(&svc_uid)
                {
                    allowed_uids.push(svc_uid);
                }
                verify_handoff_peer_identity(peer_identity, pid, &allowed_uids, socket_path)?;

                // 2. Hardened lockfile open (O_NOFOLLOW | O_NONBLOCK + fstat is_file + flock +
                //    bounded 64-byte read) and strict PID match.
                let endpoints = DaemonEndpoints {
                    home_dir: home_dir.to_path_buf(),
                    socket_path: socket_path.to_path_buf(),
                    explicit_home: true,
                };
                let lock_path = endpoints.to_daemon_config().lock_path;
                let (lock_file, lock_pid) = open_verified_daemon_lockfile(&lock_path)?;
                if lock_pid != pid {
                    return Err(CliError::Usage(format!(
                        "refusing to signal mismatched detached daemon PID (lockfile '{}' reports {lock_pid}, daemon.info on '{}' reports {pid})",
                        lock_path.display(),
                        socket_path.display()
                    )));
                }

                // 3. Best-effort graceful drain before SIGTERM.
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    client.call("daemon.drain", json!({ "timeout_ms": 4_000 })),
                )
                .await;
                drop(client);

                // 4. Close the drain -> SIGTERM TOCTOU window: re-verify that the exact same
                //    `flock`-held fd is STILL locked before sending SIGTERM.
                if !super::daemon::probe_fd_lock_held(&lock_file)? {
                    return Ok(HandoffOutcome::StoppedDetached { pid });
                }

                // SAFETY: `pid` is in `2..=i32::MAX`, distinct from our PID, verified by kernel
                // peer credentials (PID + allowed UID), matched against `daemon.info` and the
                // regular `O_NOFOLLOW` lockfile, and `lock_file` is STILL `flock`-held right now.
                let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ESRCH) {
                        return Ok(HandoffOutcome::StoppedDetached { pid });
                    }
                    return Err(CliError::Io(err));
                }

                let term_deadline = Instant::now() + DETACHED_SIGTERM_TIMEOUT;
                loop {
                    let lock_held = super::daemon::probe_fd_lock_held(&lock_file)?;
                    let alive = super::daemon::process_is_alive(pid);
                    if !lock_held && !alive {
                        return Ok(HandoffOutcome::StoppedDetached { pid });
                    }
                    if Instant::now() >= term_deadline {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }

                // 5. Escalate to SIGKILL ONLY if the exact same lockfile fd is STILL held.
                if super::daemon::probe_fd_lock_held(&lock_file)? {
                    // SAFETY: `lock_file` is still actively `flock`-held by `pid`.
                    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                    if rc != 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() != Some(libc::ESRCH) {
                            return Err(CliError::Io(err));
                        }
                    }
                    let kill_deadline = Instant::now() + DETACHED_SIGKILL_TIMEOUT;
                    loop {
                        let lock_held = super::daemon::probe_fd_lock_held(&lock_file)?;
                        let alive = super::daemon::process_is_alive(pid);
                        if !lock_held && !alive {
                            return Ok(HandoffOutcome::StoppedDetached { pid });
                        }
                        if Instant::now() >= kill_deadline {
                            return Err(CliError::Io(io::Error::new(
                                ErrorKind::TimedOut,
                                format!(
                                    "timed out waiting for detached daemon (pid {pid}) to exit and release '{}'",
                                    lock_path.display()
                                ),
                            )));
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }

                Ok(HandoffOutcome::StoppedDetached { pid })
            }
        }
    }
}

async fn wait_for_service_health(
    socket_path: &Path,
    manager_label: &str,
) -> CliResult<(Value, Value)> {
    let deadline = Instant::now() + SERVICE_HEALTH_TIMEOUT;
    loop {
        let last_err = match RpcClient::connect_unix(socket_path).await {
            Ok(client) => match client.call("daemon.ping", json!({})).await {
                Ok(_) => {
                    let info = client.call("daemon.info", json!({})).await?;
                    let mesh_status = client
                        .call("mesh.status", json!({ "ensure_listener": true }))
                        .await?;
                    return Ok((info, mesh_status));
                }
                Err(err) => err.to_string(),
            },
            Err(err) => err.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(CliError::Usage(format!(
                "{manager_label} service started but daemon health probe failed at '{}': {last_err}",
                socket_path.display()
            )));
        }
        tokio::time::sleep(SERVICE_HEALTH_POLL_INTERVAL).await;
    }
}

// -----------------------------------------------------------------------------
// Public Entrypoints (`epsilon daemon install|uninstall` & `mesh bootstrap --local`)
// -----------------------------------------------------------------------------

/// Install, enable, start, and health-probe the host OS daemon service (`systemd` on Linux,
/// `launchd` on macOS). Checks target OS BEFORE creating directories or writing any files.
pub async fn install_daemon_service(
    endpoints: &DaemonEndpoints,
    explicit_sock: Option<&Path>,
    args: DaemonInstallArgs,
) -> CliResult<DaemonInstallReport> {
    match current_service_manager()? {
        ServiceManagerKind::Systemd => {
            install_systemd_service(endpoints, explicit_sock, args).await
        }
        ServiceManagerKind::Launchd => {
            install_launchd_service(endpoints, explicit_sock, args).await
        }
    }
}

async fn install_launchd_service(
    endpoints: &DaemonEndpoints,
    explicit_sock: Option<&Path>,
    args: DaemonInstallArgs,
) -> CliResult<DaemonInstallReport> {
    if args.scope_is_user_with_system_flags() {
        return Err(CliError::Usage(
            "`--user` and `--group` are only valid with `--service system`".to_owned(),
        ));
    }

    let binary = match args.binary {
        Some(path) => path,
        None => std::env::current_exe().map_err(|err| {
            CliError::Usage(format!(
                "failed to determine current epsilon binary path: {err}"
            ))
        })?,
    };
    validate_binary_abs_path(&binary)?;
    if !args.dry_run {
        let bin_meta = fs::metadata(&binary).map_err(|err| {
            CliError::Usage(format!(
                "daemon binary '{}' is not accessible: {err}",
                binary.display()
            ))
        })?;
        if !bin_meta.is_file() {
            return Err(CliError::Usage(format!(
                "daemon binary '{}' is not a regular executable file",
                binary.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (bin_meta.permissions().mode() & 0o111) == 0 {
                return Err(CliError::Usage(format!(
                    "daemon binary '{}' is not executable",
                    binary.display()
                )));
            }
        }
    }

    let user_home = dirs::home_dir();
    let home_dir = match args.service {
        DaemonServiceScope::User => endpoints.home_dir.clone(),
        DaemonServiceScope::System => {
            if endpoints.explicit_home {
                endpoints.home_dir.clone()
            } else {
                PathBuf::from(DEFAULT_SYSTEM_HOME_DIR)
            }
        }
    };
    let sock_opt = explicit_sock.map(Path::to_path_buf).or_else(|| {
        if endpoints.socket_path != endpoints.home_dir.join("daemon.sock") {
            Some(endpoints.socket_path.clone())
        } else {
            None
        }
    });
    let effective_socket_path = sock_opt
        .clone()
        .unwrap_or_else(|| home_dir.join("daemon.sock"));
    let env_file = match args.service {
        DaemonServiceScope::User => home_dir.join("daemon.env"),
        DaemonServiceScope::System => PathBuf::from(DEFAULT_SYSTEM_ENV_FILE),
    };
    let plist_path = resolve_launchd_plist_path(args.service, user_home.as_deref())?;
    let logs_dir = home_dir.join("logs");
    let stdout_log = logs_dir.join("daemon.stdout.log");
    let stderr_log = logs_dir.join("daemon.stderr.log");

    validate_runtime_abs_path(&home_dir, "daemon home directory")?;
    validate_runtime_abs_path(&effective_socket_path, "daemon socket path")?;
    validate_runtime_abs_path(&env_file, "managed daemon environment file")?;
    validate_runtime_abs_path(&plist_path, "launchd plist path")?;

    let incoming_env = if let Some(ref src) = args.env_file {
        Some(read_validated_secret_env_file(src)?)
    } else if args.env_stdin && !args.dry_run {
        Some(read_env_from_stdin()?)
    } else {
        None
    };

    let spec = LaunchdPlistSpec {
        scope: args.service,
        binary: binary.clone(),
        home_dir: home_dir.clone(),
        socket_path: sock_opt,
        model: args.model.clone(),
        iroh_relay: args.iroh_relay.clone(),
        iroh_port: args.iroh_port,
        direnv_mode: args.direnv,
        env_file: env_file.clone(),
        stdout_log,
        stderr_log,
        service_user: args.user.clone(),
    };
    let rendered_plist = render_launchd_plist(&spec)?;

    if args.dry_run {
        return Ok(DaemonInstallReport {
            dry_run: true,
            service_scope: args.service.as_str().to_owned(),
            unit_name: LAUNCHD_LABEL.to_owned(),
            unit_path: plist_path.display().to_string(),
            binary_path: binary.display().to_string(),
            home_dir: home_dir.display().to_string(),
            socket_path: effective_socket_path.display().to_string(),
            env_file: env_file.display().to_string(),
            env_action: EnvFileAction::Planned,
            linger_requested: false,
            linger_enabled: false,
            service_active: false,
            daemon_pid: None,
            handoff_stopped_pid: None,
            default_model: args.model,
            iroh_relay_mode: args.iroh_relay,
            iroh_listening: false,
            peer_id: None,
            relay_url: None,
            bound_addrs: Vec::new(),
            unit_content: Some(rendered_plist),
        });
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = incoming_env;
        Err(CliError::Usage(
            "launchd service installation can only execute on macOS".to_owned(),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        // Resolve `--user` UID fail-closed BEFORE mutating disk so invalid accounts abort cleanly.
        let allowed_service_uid = if args.service == DaemonServiceScope::System {
            match args.user.as_deref() {
                Some(user) => Some(resolve_unix_user_uid(user)?),
                None => None,
            }
        } else {
            None
        };

        ensure_private_dir(&home_dir, "daemon home directory")?;
        ensure_private_dir(&home_dir.join("mesh"), "daemon mesh directory")?;
        ensure_private_dir(&logs_dir, "daemon logs directory")?;
        validate_existing_private_file(&home_dir.join("bus.key"), "bus.key")?;
        validate_existing_private_file(
            &home_dir.join("inbound-policy.json"),
            "inbound-policy.json",
        )?;

        let env_action =
            write_managed_env_file(&env_file, incoming_env.as_deref(), args.force_env)?;

        write_file_atomic_mode(
            &plist_path,
            rendered_plist.as_bytes(),
            0o644,
            "launchd plist file",
        )?;

        // SAFETY: `geteuid()` is a standard POSIX syscall.
        let uid = unsafe { libc::geteuid() };
        let domain = launchd_domain_target(args.service, uid);
        let service_target = format!("{domain}/{LAUNCHD_LABEL}");
        let plist_str = plist_path.to_string_lossy().into_owned();

        // Hand off any detached daemon holding `daemon.pid`/`daemon.sock` before starting launchd.
        let pre_service_pid = query_launchd_service_pid(args.service);
        let handoff = handoff_detached_daemon(
            &home_dir,
            &effective_socket_path,
            pre_service_pid,
            allowed_service_uid,
            false,
        )
        .await?;

        // Best-effort bootout if an older plist was already loaded.
        let _ = run_launchctl(&["bootout", &domain, &plist_str]);

        let (boot_ok, _, boot_err) = run_launchctl(&["bootstrap", &domain, &plist_str])?;
        if !boot_ok {
            return Err(CliError::Usage(format!(
                "`launchctl bootstrap {domain} {plist_str}` failed: {boot_err}"
            )));
        }
        let _ = run_launchctl(&["kickstart", "-k", &service_target]);

        let (info, mesh_status) =
            wait_for_service_health(&effective_socket_path, "launchd").await?;
        let service_active = query_launchd_service_active(args.service)?;
        let post_service_pid = query_launchd_service_pid(args.service);
        verify_service_daemon_pid(info["pid"].as_u64(), post_service_pid, "launchd")?;
        let bound_addrs = mesh_status["bound_addrs"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        Ok(DaemonInstallReport {
            dry_run: false,
            service_scope: args.service.as_str().to_owned(),
            unit_name: LAUNCHD_LABEL.to_owned(),
            unit_path: plist_path.display().to_string(),
            binary_path: binary.display().to_string(),
            home_dir: home_dir.display().to_string(),
            socket_path: effective_socket_path.display().to_string(),
            env_file: env_file.display().to_string(),
            env_action,
            linger_requested: false,
            linger_enabled: false,
            service_active,
            daemon_pid: info["pid"].as_u64(),
            handoff_stopped_pid: handoff.stopped_pid(),
            default_model: extract_info_default_model(&info),
            iroh_relay_mode: info["iroh_relay_mode"].as_str().map(str::to_owned),
            iroh_listening: mesh_status["iroh_listening"].as_bool().unwrap_or(false),
            peer_id: mesh_status["peer_id"].as_str().map(str::to_owned),
            relay_url: mesh_status["relay_url"].as_str().map(str::to_owned),
            bound_addrs,
            unit_content: None,
        })
    }
}

fn extract_info_default_model(info: &Value) -> Option<String> {
    super::daemon::extract_daemon_default_model(info)
}

async fn install_systemd_service(
    endpoints: &DaemonEndpoints,
    explicit_sock: Option<&Path>,
    args: DaemonInstallArgs,
) -> CliResult<DaemonInstallReport> {
    if args.scope_is_user_with_system_flags() {
        return Err(CliError::Usage(
            "`--user` and `--group` are only valid with `--service system`".to_owned(),
        ));
    }
    if args.service == DaemonServiceScope::System && (args.linger || args.strict_linger) {
        return Err(CliError::Usage(
            "`--linger` and `--strict-linger` are only valid with `--service user`".to_owned(),
        ));
    }

    let binary = match args.binary {
        Some(path) => path,
        None => std::env::current_exe().map_err(|err| {
            CliError::Usage(format!(
                "failed to determine current epsilon binary path: {err}"
            ))
        })?,
    };
    validate_binary_abs_path(&binary)?;
    if !args.dry_run {
        let bin_meta = fs::metadata(&binary).map_err(|err| {
            CliError::Usage(format!(
                "daemon binary '{}' is not accessible: {err}",
                binary.display()
            ))
        })?;
        if !bin_meta.is_file() {
            return Err(CliError::Usage(format!(
                "daemon binary '{}' is not a regular executable file",
                binary.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (bin_meta.permissions().mode() & 0o111) == 0 {
                return Err(CliError::Usage(format!(
                    "daemon binary '{}' is not executable",
                    binary.display()
                )));
            }
        }
    }

    let ResolvedInstallPaths {
        home_dir,
        sock_opt,
        env_file,
        unit_path,
        user_home_dir,
    } = resolve_install_paths(args.service, endpoints, explicit_sock)?;
    let effective_socket_path = sock_opt
        .clone()
        .unwrap_or_else(|| home_dir.join("daemon.sock"));

    // Validate all runtime paths & optional incoming env file BEFORE touching disk or systemctl.
    validate_runtime_abs_path(&home_dir, "daemon home directory")?;
    validate_runtime_abs_path(&effective_socket_path, "daemon socket path")?;
    validate_runtime_abs_path(&env_file, "managed daemon environment file")?;
    validate_runtime_abs_path(&unit_path, "systemd unit path")?;

    let incoming_env = if let Some(ref src) = args.env_file {
        Some(read_validated_secret_env_file(src)?)
    } else if args.env_stdin && !args.dry_run {
        Some(read_env_from_stdin()?)
    } else {
        None
    };

    let spec = SystemdUnitSpec {
        scope: args.service,
        binary: binary.clone(),
        home_dir: home_dir.clone(),
        socket_path: sock_opt,
        model: args.model.clone(),
        iroh_relay: args.iroh_relay.clone(),
        iroh_port: args.iroh_port,
        direnv_mode: args.direnv,
        env_file: env_file.clone(),
        service_user: args.user.clone(),
        service_group: args.group.clone(),
        user_home_dir,
    };
    let rendered_unit = render_systemd_unit(&spec)?;
    let linger_requested = args.service == DaemonServiceScope::User && !args.no_linger;

    if args.dry_run {
        return Ok(DaemonInstallReport {
            dry_run: true,
            service_scope: args.service.as_str().to_owned(),
            unit_name: SYSTEMD_UNIT_NAME.to_owned(),
            unit_path: unit_path.display().to_string(),
            binary_path: binary.display().to_string(),
            home_dir: home_dir.display().to_string(),
            socket_path: effective_socket_path.display().to_string(),
            env_file: env_file.display().to_string(),
            env_action: EnvFileAction::Planned,
            linger_requested,
            linger_enabled: false,
            service_active: false,
            daemon_pid: None,
            handoff_stopped_pid: None,
            default_model: args.model,
            iroh_relay_mode: args.iroh_relay,
            iroh_listening: false,
            peer_id: None,
            relay_url: None,
            bound_addrs: Vec::new(),
            unit_content: Some(rendered_unit),
        });
    }

    // Resolve service user/group BEFORE mutating disk in `--service system` mode so missing
    // accounts fail closed cleanly.
    #[cfg(unix)]
    let system_ids: Option<(libc::uid_t, libc::gid_t)> =
        if args.service == DaemonServiceScope::System {
            let user = args.user.as_deref().unwrap_or(DEFAULT_SYSTEM_USER);
            let group = args.group.as_deref().unwrap_or(DEFAULT_SYSTEM_GROUP);
            Some(resolve_unix_user_group(user, group)?)
        } else {
            None
        };

    // Create private 0700 state directories (refusing symlinks and /nix/store).
    ensure_private_dir(&home_dir, "daemon home directory")?;
    ensure_private_dir(&home_dir.join("mesh"), "daemon mesh directory")?;
    ensure_private_dir(&home_dir.join("logs"), "daemon logs directory")?;

    // Fail closed if existing sensitive state files have permissive permissions or symlinks.
    validate_existing_private_file(&home_dir.join("bus.key"), "bus.key")?;
    validate_existing_private_file(&home_dir.join("inbound-policy.json"), "inbound-policy.json")?;

    // Install or preserve managed 0600 env file.
    let env_action = write_managed_env_file(&env_file, incoming_env.as_deref(), args.force_env)?;

    // In `--service system` mode, chown runtime state directories to `User:Group` so the
    // unprivileged service user can read/write `bus.key`, `daemon.sock`, and logs, while keeping
    // `EnvironmentFile=` root-owned (`0:gid`, mode `0600`) for systemd to load before privilege drop.
    #[cfg(unix)]
    if let Some((uid, gid)) = system_ids {
        chown_no_follow(&home_dir, uid, gid, "daemon home directory")?;
        chown_no_follow(&home_dir.join("mesh"), uid, gid, "daemon mesh directory")?;
        chown_no_follow(&home_dir.join("logs"), uid, gid, "daemon logs directory")?;
        chown_no_follow(&env_file, 0, gid, "managed daemon environment file")?;
    }

    // Atomically write the systemd unit file.
    write_file_atomic_mode(
        &unit_path,
        rendered_unit.as_bytes(),
        0o644,
        "systemd unit file",
    )?;

    // Enable systemd-logind lingering in user mode if requested.
    let linger_enabled = if linger_requested {
        ensure_user_linger(args.strict_linger)?
    } else {
        false
    };

    // Hand off any detached daemon holding `daemon.pid`/`daemon.sock` before starting systemd so
    // the service never collides on the lockfile and health checks never probe a stale process.
    #[cfg(unix)]
    let allowed_service_uid = system_ids.map(|(uid, _)| uid);
    #[cfg(not(unix))]
    let allowed_service_uid: Option<u32> = None;
    let pre_main_pid = query_systemd_main_pid(args.service);
    let handoff = handoff_detached_daemon(
        &home_dir,
        &effective_socket_path,
        pre_main_pid,
        allowed_service_uid,
        false,
    )
    .await?;

    // Reload systemd, enable unit at boot, and restart so upgrades / flag changes / `--force-env`
    // rotations always reload any previously running daemon process.
    for step in SYSTEMCTL_INSTALL_STEPS {
        let (ok, _, stderr) = run_systemctl(args.service, step)?;
        if !ok {
            return Err(CliError::Usage(format_systemctl_error(
                args.service,
                &step.join(" "),
                &stderr,
            )));
        }
    }

    // Probe daemon health + initialize iroh listener (`bus.key` 0600).
    let (info, mesh_status) = wait_for_service_health(&effective_socket_path, "systemd").await?;

    let (active_ok, active_out, active_err) =
        run_systemctl(args.service, &["is-active", SYSTEMD_UNIT_NAME])?;
    let service_active = active_ok && active_out == "active";
    if !service_active {
        return Err(CliError::Usage(format!(
            "systemd unit `{SYSTEMD_UNIT_NAME}` is not active after restart (status='{active_out}', stderr='{active_err}')"
        )));
    }

    let post_main_pid = query_systemd_main_pid(args.service);
    verify_service_daemon_pid(info["pid"].as_u64(), post_main_pid, "systemd")?;

    // Re-validate bus.key permissions if readable by current process.
    let _ = validate_existing_private_file(&home_dir.join("bus.key"), "bus.key")?;

    let bound_addrs = mesh_status["bound_addrs"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Ok(DaemonInstallReport {
        dry_run: false,
        service_scope: args.service.as_str().to_owned(),
        unit_name: SYSTEMD_UNIT_NAME.to_owned(),
        unit_path: unit_path.display().to_string(),
        binary_path: binary.display().to_string(),
        home_dir: home_dir.display().to_string(),
        socket_path: effective_socket_path.display().to_string(),
        env_file: env_file.display().to_string(),
        env_action,
        linger_requested,
        linger_enabled,
        service_active,
        daemon_pid: info["pid"].as_u64(),
        handoff_stopped_pid: handoff.stopped_pid(),
        default_model: extract_info_default_model(&info),
        iroh_relay_mode: info["iroh_relay_mode"].as_str().map(str::to_owned),
        iroh_listening: mesh_status["iroh_listening"].as_bool().unwrap_or(false),
        peer_id: mesh_status["peer_id"].as_str().map(str::to_owned),
        relay_url: mesh_status["relay_url"].as_str().map(str::to_owned),
        bound_addrs,
        unit_content: None,
    })
}

impl DaemonInstallArgs {
    fn scope_is_user_with_system_flags(&self) -> bool {
        self.service == DaemonServiceScope::User && (self.user.is_some() || self.group.is_some())
    }
}

/// CLI entrypoint for `epsilon daemon install`.
pub(super) async fn run_daemon_install(
    endpoints: &DaemonEndpoints,
    explicit_sock: Option<&Path>,
    args: DaemonInstallArgs,
) -> CliResult<()> {
    let json_output = args.json;
    let manager = current_service_manager()?.as_str();
    let report = install_daemon_service(endpoints, explicit_sock, args).await?;
    if json_output {
        return print_json(&serde_json::to_value(&report)?);
    }

    if report.dry_run {
        println!(
            "Dry run: planned {manager} {} service installation\n  unit_path: {}\n  home_dir: {}\n  socket_path: {}\n  env_file: {}\n  linger_requested: {}\n\n{}",
            report.service_scope,
            report.unit_path,
            report.home_dir,
            report.socket_path,
            report.env_file,
            report.linger_requested,
            report.unit_content.as_deref().unwrap_or(""),
        );
        return Ok(());
    }

    println!(
        "Installed and started epsilon {manager} {} service\n  unit_path: {}\n  home_dir: {}\n  socket_path: {}\n  env_file: {}\n  service_active: {}\n  linger_enabled: {}\n  iroh_listening: {}\n  peer_id: {}\n  relay_url: {}\n  bound_addrs: {}",
        report.service_scope,
        report.unit_path,
        report.home_dir,
        report.socket_path,
        report.env_file,
        report.service_active,
        report.linger_enabled,
        report.iroh_listening,
        report.peer_id.as_deref().unwrap_or("none"),
        report.relay_url.as_deref().unwrap_or("none"),
        if report.bound_addrs.is_empty() {
            "none".to_owned()
        } else {
            report.bound_addrs.join(", ")
        },
    );
    if let Some(old_pid) = report.handoff_stopped_pid {
        println!("  handoff_stopped_pid: {old_pid}");
    }
    Ok(())
}

/// Uninstall the host OS daemon service (`systemd` on Linux, `launchd` on macOS), preserving
/// `daemon.env` and state unless `--purge-env`.
pub async fn uninstall_daemon_service(
    endpoints: &DaemonEndpoints,
    args: DaemonUninstallArgs,
) -> CliResult<DaemonUninstallReport> {
    match current_service_manager()? {
        ServiceManagerKind::Systemd => uninstall_systemd_service(endpoints, args).await,
        ServiceManagerKind::Launchd => uninstall_launchd_service(endpoints, args).await,
    }
}

async fn uninstall_launchd_service(
    endpoints: &DaemonEndpoints,
    args: DaemonUninstallArgs,
) -> CliResult<DaemonUninstallReport> {
    let user_home = dirs::home_dir();
    let plist_path = resolve_launchd_plist_path(args.service, user_home.as_deref())?;
    let home_dir = match args.service {
        DaemonServiceScope::User => endpoints.home_dir.clone(),
        DaemonServiceScope::System => {
            if endpoints.explicit_home {
                endpoints.home_dir.clone()
            } else {
                PathBuf::from(DEFAULT_SYSTEM_HOME_DIR)
            }
        }
    };
    let env_file = match args.service {
        DaemonServiceScope::User => home_dir.join("daemon.env"),
        DaemonServiceScope::System => PathBuf::from(DEFAULT_SYSTEM_ENV_FILE),
    };
    validate_runtime_abs_path(&plist_path, "launchd plist path")?;
    validate_runtime_abs_path(&env_file, "managed daemon environment file")?;

    if args.dry_run {
        return Ok(DaemonUninstallReport {
            dry_run: true,
            service_scope: args.service.as_str().to_owned(),
            unit_name: LAUNCHD_LABEL.to_owned(),
            unit_path: plist_path.display().to_string(),
            unit_removed: plist_path.exists(),
            env_file: env_file.display().to_string(),
            env_removed: args.purge_env && env_file.exists(),
        });
    }

    #[cfg(not(target_os = "macos"))]
    {
        Err(CliError::Usage(
            "launchd service uninstallation can only execute on macOS".to_owned(),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        // SAFETY: `geteuid()` is a standard POSIX syscall.
        let uid = unsafe { libc::geteuid() };
        let domain = launchd_domain_target(args.service, uid);
        let plist_str = plist_path.to_string_lossy().into_owned();
        let _ = run_launchctl(&["bootout", &domain, &plist_str]);

        let mut unit_removed = false;
        match fs::symlink_metadata(&plist_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CliError::Usage(format!(
                        "refusing to unlink symlink '{}' for launchd plist file",
                        plist_path.display()
                    )));
                }
                ensure_canonical_outside_nix_store(&plist_path, "launchd plist file")?;
                fs::remove_file(&plist_path)?;
                unit_removed = true;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(CliError::Io(err)),
        }

        let mut env_removed = false;
        if args.purge_env {
            match fs::symlink_metadata(&env_file) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CliError::Usage(format!(
                            "refusing to unlink symlink '{}' for managed daemon environment file",
                            env_file.display()
                        )));
                    }
                    ensure_canonical_outside_nix_store(
                        &env_file,
                        "managed daemon environment file",
                    )?;
                    fs::remove_file(&env_file)?;
                    env_removed = true;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(CliError::Io(err)),
            }
        }

        Ok(DaemonUninstallReport {
            dry_run: false,
            service_scope: args.service.as_str().to_owned(),
            unit_name: LAUNCHD_LABEL.to_owned(),
            unit_path: plist_path.display().to_string(),
            unit_removed,
            env_file: env_file.display().to_string(),
            env_removed,
        })
    }
}

async fn uninstall_systemd_service(
    endpoints: &DaemonEndpoints,
    args: DaemonUninstallArgs,
) -> CliResult<DaemonUninstallReport> {
    let ResolvedInstallPaths {
        env_file,
        unit_path,
        ..
    } = resolve_install_paths(args.service, endpoints, None)?;
    validate_runtime_abs_path(&unit_path, "systemd unit path")?;
    validate_runtime_abs_path(&env_file, "managed daemon environment file")?;

    if args.dry_run {
        return Ok(DaemonUninstallReport {
            dry_run: true,
            service_scope: args.service.as_str().to_owned(),
            unit_name: SYSTEMD_UNIT_NAME.to_owned(),
            unit_path: unit_path.display().to_string(),
            unit_removed: unit_path.exists(),
            env_file: env_file.display().to_string(),
            env_removed: args.purge_env && env_file.exists(),
        });
    }

    let (disable_ok, _, disable_err) =
        run_systemctl(args.service, &["disable", "--now", SYSTEMD_UNIT_NAME])?;
    if !disable_ok
        && !disable_err.contains("not loaded")
        && !disable_err.contains("does not exist")
        && !disable_err.contains("No such file")
    {
        return Err(CliError::Usage(format_systemctl_error(
            args.service,
            "disable --now epsilon.service",
            &disable_err,
        )));
    }

    let mut unit_removed = false;
    match fs::symlink_metadata(&unit_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing to unlink symlink '{}' for systemd unit file",
                    unit_path.display()
                )));
            }
            ensure_canonical_outside_nix_store(&unit_path, "systemd unit file")?;
            fs::remove_file(&unit_path)?;
            unit_removed = true;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let (reload_ok, _, reload_err) = run_systemctl(args.service, &["daemon-reload"])?;
    if !reload_ok {
        return Err(CliError::Usage(format_systemctl_error(
            args.service,
            "daemon-reload",
            &reload_err,
        )));
    }

    let mut env_removed = false;
    if args.purge_env {
        match fs::symlink_metadata(&env_file) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CliError::Usage(format!(
                        "refusing to unlink symlink '{}' for managed daemon environment file",
                        env_file.display()
                    )));
                }
                ensure_canonical_outside_nix_store(&env_file, "managed daemon environment file")?;
                fs::remove_file(&env_file)?;
                env_removed = true;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(CliError::Io(err)),
        }
    }

    Ok(DaemonUninstallReport {
        dry_run: false,
        service_scope: args.service.as_str().to_owned(),
        unit_name: SYSTEMD_UNIT_NAME.to_owned(),
        unit_path: unit_path.display().to_string(),
        unit_removed,
        env_file: env_file.display().to_string(),
        env_removed,
    })
}

/// CLI entrypoint for `epsilon daemon uninstall`.
pub(super) async fn run_daemon_uninstall(
    endpoints: &DaemonEndpoints,
    args: DaemonUninstallArgs,
) -> CliResult<()> {
    let json_output = args.json;
    let manager = current_service_manager()?.as_str();
    let report = uninstall_daemon_service(endpoints, args).await?;
    if json_output {
        return print_json(&serde_json::to_value(&report)?);
    }

    if report.dry_run {
        println!(
            "Dry run: planned {manager} {} service uninstall\n  unit_path: {}\n  would_remove_unit: {}\n  env_file: {}\n  would_remove_env: {}",
            report.service_scope,
            report.unit_path,
            report.unit_removed,
            report.env_file,
            report.env_removed,
        );
        return Ok(());
    }

    println!(
        "Uninstalled epsilon systemd {} service\n  unit_path: {} (removed={})\n  env_file: {} (removed={})",
        report.service_scope,
        report.unit_path,
        report.unit_removed,
        report.env_file,
        report.env_removed,
    );
    Ok(())
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn render_systemd_unit_user_mode_emits_required_directives() {
        let spec = SystemdUnitSpec {
            scope: DaemonServiceScope::User,
            binary: PathBuf::from("/home/ops/.nix-profile/bin/epsilon"),
            home_dir: PathBuf::from("/home/ops/.epsilon"),
            socket_path: Some(PathBuf::from("/home/ops/.epsilon/daemon.sock")),
            model: Some("gemini-4-neon".to_owned()),
            iroh_relay: Some("public".to_owned()),
            iroh_port: None,
            direnv_mode: None,
            env_file: PathBuf::from("/home/ops/.epsilon/daemon.env"),
            service_user: None,
            service_group: None,
            user_home_dir: Some(PathBuf::from("/home/ops")),
        };
        let unit = render_systemd_unit(&spec).expect("render user unit");
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("RestartSec=5s"));
        assert!(unit.contains("TimeoutStopSec=35s"));
        assert!(unit.contains("Environment=EPSILON_HOME=/home/ops/.epsilon"));
        assert!(unit.contains("EnvironmentFile=/home/ops/.epsilon/daemon.env"));
        assert!(unit.contains(
            "Environment=\"PATH=/home/ops/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/home/ops/.local/bin:/usr/local/bin:/usr/bin:/bin\""
        ));
        assert!(unit.contains("WantedBy=default.target"));
        assert!(!unit.contains("User="));
        assert!(!unit.contains("StateDirectory="));
        assert!(unit.contains(
            "ExecStart=/home/ops/.nix-profile/bin/epsilon --home /home/ops/.epsilon --sock /home/ops/.epsilon/daemon.sock daemon --model gemini-4-neon --iroh-relay public"
        ));
    }

    #[test]
    fn render_systemd_unit_system_mode_emits_user_group_state_directory_and_multi_user_target() {
        let spec = SystemdUnitSpec {
            scope: DaemonServiceScope::System,
            binary: PathBuf::from(
                "/nix/store/00000000000000000000000000000000-epsilon/bin/epsilon",
            ),
            home_dir: PathBuf::from("/var/lib/epsilon"),
            socket_path: None,
            model: None,
            iroh_relay: Some("local".to_owned()),
            iroh_port: None,
            direnv_mode: None,
            env_file: PathBuf::from("/etc/epsilon/epsilon.env"),
            service_user: Some("epsilon".to_owned()),
            service_group: Some("epsilon".to_owned()),
            user_home_dir: None,
        };
        let unit = render_systemd_unit(&spec).expect("render system unit");
        assert!(unit.contains("User=epsilon"));
        assert!(unit.contains("Group=epsilon"));
        assert!(unit.contains("StateDirectory=epsilon"));
        assert!(unit.contains("StateDirectoryMode=0700"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("TimeoutStopSec=35s"));
        assert!(unit.contains("Environment=EPSILON_HOME=/var/lib/epsilon"));
        assert!(unit.contains("EnvironmentFile=/etc/epsilon/epsilon.env"));
        assert!(unit.contains(
            "Environment=\"PATH=/nix/var/nix/profiles/default/bin:/usr/local/bin:/usr/bin:/bin\""
        ));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn escape_systemd_exec_arg_quotes_whitespace_and_escapes_metachars() {
        assert_eq!(
            escape_systemd_exec_arg("/usr/bin/epsilon").unwrap(),
            "/usr/bin/epsilon"
        );
        assert_eq!(escape_systemd_exec_arg("").unwrap(), "\"\"");
        assert_eq!(
            escape_systemd_exec_arg("/home/my user/bin").unwrap(),
            "\"/home/my user/bin\""
        );
        assert_eq!(
            escape_systemd_exec_arg(r#"a"b\c$d%e"#).unwrap(),
            r#""a\"b\\c$$d%%e""#
        );
        assert!(escape_systemd_exec_arg("bad\nline").is_err());
        assert!(escape_systemd_exec_arg("bad\0nul").is_err());
    }

    #[test]
    fn validate_runtime_abs_path_rejects_nix_store_relative_dotdot_trailing_slash_and_newlines() {
        for bad in [
            "",
            "relative/path",
            "/",
            "/var/lib/epsilon/",
            "/var/lib//epsilon",
            "/var/lib/./epsilon",
            "/var/lib/../epsilon",
            "/var/lib/epsilon/..",
            "/nix/store",
            "/nix/store/abc-epsilon/env",
            "/var/lib/epsilon\nExecStart=/bin/sh",
            "/var/lib/epsilon\rfoo",
            "/var/lib/epsilon\0bar",
        ] {
            assert!(
                validate_runtime_abs_path(Path::new(bad), "test path").is_err(),
                "expected '{bad}' to be rejected fail-closed"
            );
        }

        assert!(validate_runtime_abs_path(Path::new("/var/lib/epsilon"), "test path").is_ok());
        assert!(
            validate_runtime_abs_path(Path::new("/home/ops/.epsilon/daemon.env"), "test path")
                .is_ok()
        );
    }

    #[test]
    fn render_systemd_unit_rejects_nix_store_runtime_paths_and_invalid_relay() {
        let base = SystemdUnitSpec {
            scope: DaemonServiceScope::User,
            binary: PathBuf::from("/usr/bin/epsilon"),
            home_dir: PathBuf::from("/home/ops/.epsilon"),
            socket_path: None,
            model: None,
            iroh_relay: None,
            iroh_port: None,
            direnv_mode: None,
            env_file: PathBuf::from("/home/ops/.epsilon/daemon.env"),
            service_user: None,
            service_group: None,
            user_home_dir: Some(PathBuf::from("/home/ops")),
        };

        let mut bad_home = base.clone();
        bad_home.home_dir = PathBuf::from("/nix/store/xyz-home");
        assert!(render_systemd_unit(&bad_home).is_err());

        let mut bad_env = base.clone();
        bad_env.env_file = PathBuf::from("/nix/store/xyz-secret.env");
        assert!(render_systemd_unit(&bad_env).is_err());

        let mut bad_relay = base;
        bad_relay.iroh_relay = Some("ftp://bad.example".to_owned());
        assert!(render_systemd_unit(&bad_relay).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn secret_env_file_validation_enforces_0600_rejects_0644_and_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().expect("tempdir");
        let good = tmp.path().join("good.env");
        fs::write(&good, "GEMINI_API_KEY=test-placeholder\n").expect("write good");
        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        assert_eq!(
            read_validated_secret_env_file(&good).expect("0600 accepted"),
            b"GEMINI_API_KEY=test-placeholder\n"
        );

        let ro = tmp.path().join("ro.env");
        fs::write(&ro, "EPSILON_MODEL=gemini-4-neon\n").expect("write ro");
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o400)).expect("chmod 0400");
        assert!(read_validated_secret_env_file(&ro).is_ok());

        let open = tmp.path().join("open.env");
        fs::write(&open, "GEMINI_API_KEY=test-placeholder\n").expect("write open");
        fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let err = read_validated_secret_env_file(&open).expect_err("0644 must fail closed");
        assert!(err.to_string().contains("0644"), "unexpected err: {err}");

        let link = tmp.path().join("link.env");
        symlink(&good, &link).expect("create symlink");
        let err = read_validated_secret_env_file(&link).expect_err("symlink must fail closed");
        assert!(err.to_string().contains("symlink"), "unexpected err: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn managed_env_file_does_not_clobber_without_force_env_and_enforces_0600() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let env_path = home.join("daemon.env");

        // 1. Creates 0600 template when absent and no input.
        let act1 = write_managed_env_file(&env_path, None, false).expect("create template");
        assert_eq!(act1, EnvFileAction::CreatedTemplate);
        let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let template = fs::read_to_string(&env_path).unwrap();
        assert!(template.contains("GEMINI_API_KEY"));
        assert!(template.contains("EPSILON_IROH_RELAY"));

        // 2. Preserves existing file when no input.
        fs::write(&env_path, "EPSILON_MODEL=custom\n").unwrap();
        fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600)).unwrap();
        let act2 = write_managed_env_file(&env_path, None, false).expect("preserve");
        assert_eq!(act2, EnvFileAction::PreservedExisting);
        assert_eq!(
            fs::read_to_string(&env_path).unwrap(),
            "EPSILON_MODEL=custom\n"
        );

        // 3. Refuses to overwrite when input is given without --force-env.
        let err = write_managed_env_file(&env_path, Some(b"EPSILON_MODEL=new\n"), false)
            .expect_err("must refuse overwrite without --force-env");
        assert!(err.to_string().contains("--force-env"));
        assert_eq!(
            fs::read_to_string(&env_path).unwrap(),
            "EPSILON_MODEL=custom\n"
        );

        // 4. Overwrites atomically with 0600 when --force-env is true.
        let act3 = write_managed_env_file(&env_path, Some(b"EPSILON_MODEL=new\n"), true)
            .expect("overwrite with force");
        assert_eq!(act3, EnvFileAction::InstalledFromInput);
        assert_eq!(
            fs::read_to_string(&env_path).unwrap(),
            "EPSILON_MODEL=new\n"
        );
        let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // 5. Fails closed if existing daemon.env has mode 0644.
        fs::set_permissions(&env_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(write_managed_env_file(&env_path, None, false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_rejects_symlinks_and_sets_0700() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().expect("tempdir");
        let real_dir = tmp.path().join("state");
        ensure_private_dir(&real_dir, "state").expect("create 0700 dir");
        let mode = fs::metadata(&real_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let link_dir = tmp.path().join("state-link");
        symlink(&real_dir, &link_dir).expect("symlink dir");
        assert!(ensure_private_dir(&link_dir, "state").is_err());
    }

    #[test]
    fn resolve_user_systemd_env_populates_xdg_and_dbus_when_bus_exists() {
        let envs = resolve_user_systemd_env(None, None, 1000, true);
        assert_eq!(
            envs,
            vec![
                ("XDG_RUNTIME_DIR".to_owned(), "/run/user/1000".to_owned()),
                (
                    "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                    "unix:path=/run/user/1000/bus".to_owned()
                ),
            ]
        );
        assert!(resolve_user_systemd_env(Some("/run/user/1000"), None, 1000, true).is_empty());
        assert!(resolve_user_systemd_env(None, None, 1000, false).is_empty());
    }

    #[tokio::test]
    async fn daemon_install_dry_run_renders_unit_without_creating_files() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("nonexistent-home");
        let sock = home.join("daemon.sock");
        let endpoints = DaemonEndpoints {
            home_dir: home.clone(),
            socket_path: sock.clone(),
            explicit_home: true,
        };
        let report = install_daemon_service(
            &endpoints,
            Some(&sock),
            DaemonInstallArgs {
                service: DaemonServiceScope::User,
                binary: Some(PathBuf::from("/usr/local/bin/epsilon")),
                model: Some("gemini-4-neon".to_owned()),
                iroh_relay: Some("local".to_owned()),
                iroh_port: None,
                direnv: None,
                env_file: None,
                env_stdin: false,
                force_env: false,
                linger: true,
                no_linger: false,
                strict_linger: false,
                user: None,
                group: None,
                dry_run: true,
                json: true,
            },
        )
        .await
        .expect("dry-run install");
        assert!(report.dry_run);
        assert!(!home.exists(), "dry-run must not create home dir on disk");
        let unit = report.unit_content.expect("dry-run unit content");
        #[cfg(target_os = "macos")]
        {
            assert!(unit.contains("<key>Umask</key>"));
            assert!(unit.contains("<integer>63</integer>"));
            assert!(unit.contains("<string>--iroh-relay</string>"));
            assert!(unit.contains("<string>local</string>"));
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(unit.contains("UMask=0077"));
            assert!(unit.contains("--iroh-relay local"));
        }
    }

    #[test]
    fn unit_model_rejects_leading_hyphen_and_whitespace() {
        assert!(validate_unit_model("gemini-4-neon").is_ok());
        assert!(validate_unit_model("gpt-5.2").is_ok());
        for bad in [
            "",
            "   ",
            "-flag",
            "--iroh-relay=local",
            "gemini 4",
            "gemini\t4",
            "gemini\n4",
            "gemini\0",
        ] {
            assert!(
                validate_unit_model(bad).is_err(),
                "expected model '{bad}' to be rejected fail-closed"
            );
        }
    }

    #[test]
    fn env_file_rejects_spaces_and_quotes_and_escapes_percent_without_outer_quotes() {
        let mut spec = SystemdUnitSpec {
            scope: DaemonServiceScope::System,
            binary: PathBuf::from("/usr/bin/epsilon"),
            home_dir: PathBuf::from("/var/lib/epsilon%prod"),
            socket_path: None,
            model: None,
            iroh_relay: None,
            iroh_port: None,
            direnv_mode: None,
            env_file: PathBuf::from("/etc/epsilon/100%safe.env"),
            service_user: Some("epsilon".to_owned()),
            service_group: Some("epsilon".to_owned()),
            user_home_dir: None,
        };
        let unit = render_systemd_unit(&spec).expect("render with percent in env_file");
        assert!(
            unit.contains("EnvironmentFile=/etc/epsilon/100%%safe.env\n"),
            "EnvironmentFile must be unquoted with %% escaped:\n{unit}"
        );
        assert!(
            !unit.contains("EnvironmentFile=\""),
            "EnvironmentFile must never emit outer double quotes:\n{unit}"
        );
        assert!(
            !unit.contains("StateDirectory="),
            "StateDirectory must not emit raw %% specifiers:\n{unit}"
        );

        for bad_env in [
            "/etc/epsilon/my secrets.env",
            "/etc/epsilon/bad\"quote.env",
            "/etc/epsilon/bad'quote.env",
            "/etc/epsilon/bad\\slash.env",
        ] {
            spec.env_file = PathBuf::from(bad_env);
            assert!(
                render_systemd_unit(&spec).is_err(),
                "expected EnvironmentFile '{bad_env}' to fail closed"
            );
        }
    }

    #[test]
    fn systemctl_install_steps_use_enable_then_restart_not_enable_now() {
        assert_eq!(
            SYSTEMCTL_INSTALL_STEPS,
            &[
                &["daemon-reload"][..],
                &["enable", SYSTEMD_UNIT_NAME][..],
                &["restart", SYSTEMD_UNIT_NAME][..],
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_unix_user_group_fails_closed_on_missing_accounts_and_chown_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let err = resolve_unix_user_group("nonexistent_epsilon_user_99999", "root")
            .expect_err("missing user must fail closed");
        assert!(err.to_string().contains("does not exist"));

        let err = resolve_unix_user_group("root", "nonexistent_epsilon_group_99999")
            .expect_err("missing group must fail closed");
        assert!(err.to_string().contains("does not exist"));

        let tmp = TempDir::new().expect("tempdir");
        let real = tmp.path().join("real");
        fs::create_dir(&real).expect("mkdir");
        let link = tmp.path().join("link");
        symlink(&real, &link).expect("symlink");
        // SAFETY: `geteuid`/`getegid` are standard POSIX syscalls.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let err = chown_no_follow(&link, uid, gid, "test dir")
            .expect_err("chown_no_follow must refuse symlinks");
        assert!(err.to_string().contains("symlink"));
        chown_no_follow(&real, uid, gid, "test dir").expect("chown own dir succeeds");
    }

    #[test]
    fn render_systemd_unit_emits_direnv_and_iroh_port_and_rejects_port_zero() {
        let mut spec = SystemdUnitSpec {
            scope: DaemonServiceScope::User,
            binary: PathBuf::from("/home/ops/.nix-profile/bin/epsilon"),
            home_dir: PathBuf::from("/home/ops/.epsilon"),
            socket_path: Some(PathBuf::from("/home/ops/.epsilon/daemon.sock")),
            model: Some("gemini-4-neon".to_owned()),
            iroh_relay: Some("public".to_owned()),
            iroh_port: Some(11204),
            direnv_mode: Some(DirenvMode::On),
            env_file: PathBuf::from("/home/ops/.epsilon/daemon.env"),
            service_user: None,
            service_group: None,
            user_home_dir: Some(PathBuf::from("/home/ops")),
        };
        let unit = render_systemd_unit(&spec).expect("render user unit with direnv and iroh-port");
        assert!(
            unit.contains(
                "ExecStart=/home/ops/.nix-profile/bin/epsilon --home /home/ops/.epsilon --sock /home/ops/.epsilon/daemon.sock daemon --model gemini-4-neon --iroh-relay public --iroh-port 11204 --direnv on"
            ),
            "unexpected ExecStart:\n{unit}"
        );

        spec.direnv_mode = Some(DirenvMode::Off);
        let unit_off = render_systemd_unit(&spec).expect("render with direnv off");
        assert!(unit_off.contains("--iroh-port 11204 --direnv off"));

        spec.iroh_port = Some(0);
        let err = render_systemd_unit(&spec).expect_err("port 0 must fail closed");
        assert!(err.to_string().contains("1..=65535"));
    }

    #[test]
    fn detect_service_manager_guards_os_before_touching_disk() {
        assert_eq!(
            detect_service_manager("linux").unwrap(),
            ServiceManagerKind::Systemd
        );
        assert_eq!(
            detect_service_manager("macos").unwrap(),
            ServiceManagerKind::Launchd
        );
        assert!(detect_service_manager("windows").is_err());
        assert!(detect_service_manager("freebsd").is_err());
    }

    #[test]
    fn launchd_plist_rendering_escapes_xml_validates_paths_and_omits_secrets() {
        assert_eq!(
            resolve_launchd_plist_path(DaemonServiceScope::User, Some(Path::new("/Users/alice")))
                .unwrap(),
            PathBuf::from("/Users/alice/Library/LaunchAgents/io.epsilon.daemon.plist")
        );
        assert_eq!(
            resolve_launchd_plist_path(DaemonServiceScope::System, None).unwrap(),
            PathBuf::from("/Library/LaunchDaemons/io.epsilon.daemon.plist")
        );
        assert_eq!(
            launchd_domain_target(DaemonServiceScope::User, 501),
            "gui/501"
        );
        assert_eq!(
            launchd_domain_target(DaemonServiceScope::System, 0),
            "system"
        );

        let spec = LaunchdPlistSpec {
            scope: DaemonServiceScope::User,
            binary: PathBuf::from("/opt/homebrew/bin/epsilon"),
            home_dir: PathBuf::from("/Users/alice & bob/.epsilon"),
            socket_path: Some(PathBuf::from("/Users/alice & bob/.epsilon/daemon.sock")),
            model: Some("gemini-2.5-pro".to_owned()),
            iroh_relay: Some("public".to_owned()),
            iroh_port: Some(11204),
            direnv_mode: Some(DirenvMode::Auto),
            env_file: PathBuf::from("/Users/alice & bob/.epsilon/daemon.env"),
            stdout_log: PathBuf::from("/Users/alice & bob/.epsilon/logs/daemon.stdout.log"),
            stderr_log: PathBuf::from("/Users/alice & bob/.epsilon/logs/daemon.stderr.log"),
            service_user: None,
        };
        let plist = render_launchd_plist(&spec).expect("render launchd plist");
        assert!(plist.contains("<string>io.epsilon.daemon</string>"));
        assert!(plist.contains("<string>/Users/alice &amp; bob/.epsilon</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(plist.contains("<key>Umask</key>\n  <integer>63</integer>"));
        assert!(plist.contains("<string>--model</string>\n    <string>gemini-2.5-pro</string>"));
        assert!(plist.contains("<string>--iroh-port</string>\n    <string>11204</string>"));
        assert!(plist.contains("daemon.stdout.log"));
        assert!(plist.contains("daemon.stderr.log"));
        assert!(!plist.contains("GEMINI_API_KEY"));
        assert!(!plist.contains("OPENAI_API_KEY"));

        // XML escaping helper covers all 5 entities and rejects control chars.
        assert_eq!(
            xml_escape("a&b<c>d\"e'f").unwrap(),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
        assert!(xml_escape("bad\x00nul").is_err());

        // Reject /nix/store runtime paths and port 0 fail-closed.
        let mut bad = spec.clone();
        bad.home_dir = PathBuf::from("/nix/store/abc-home");
        assert!(render_launchd_plist(&bad).is_err());

        let mut bad_port = spec;
        bad_port.iroh_port = Some(0);
        assert!(render_launchd_plist(&bad_port).is_err());
    }

    #[test]
    fn handoff_classification_pid_parsers_and_post_start_verification_are_exact() {
        // Classification matrix.
        assert_eq!(
            classify_existing_daemon_for_handoff(None, None),
            HandoffDecision::NoExistingDaemon
        );
        assert_eq!(
            classify_existing_daemon_for_handoff(None, Some(4242)),
            HandoffDecision::NoExistingDaemon
        );
        assert_eq!(
            classify_existing_daemon_for_handoff(Some(4242), Some(4242)),
            HandoffDecision::ManagedByService { pid: 4242 }
        );
        assert_eq!(
            classify_existing_daemon_for_handoff(Some(4242), None),
            HandoffDecision::StopDetached { pid: 4242 }
        );
        assert_eq!(
            classify_existing_daemon_for_handoff(Some(4242), Some(9999)),
            HandoffDecision::StopDetached { pid: 4242 }
        );
        assert_eq!(
            classify_existing_daemon_for_handoff(Some(4242), Some(0)),
            HandoffDecision::StopDetached { pid: 4242 }
        );

        // Systemd & launchd PID parsers.
        assert_eq!(parse_systemd_main_pid("0\n"), None);
        assert_eq!(parse_systemd_main_pid("1"), None);
        assert_eq!(parse_systemd_main_pid("4242\n"), Some(4242));
        assert_eq!(parse_systemd_main_pid("not-a-pid"), None);

        let launchctl_list = "\
PID\tStatus\tLabel\n\
-\t0\tcom.apple.Finder\n\
18442\t0\tio.epsilon.daemon\n";
        assert_eq!(
            parse_launchd_list_pid(launchctl_list, LAUNCHD_LABEL),
            Some(18442)
        );
        assert_eq!(
            parse_launchd_list_pid("-\t0\tio.epsilon.daemon\n", LAUNCHD_LABEL),
            None
        );
        let launchctl_print =
            "gui/501/io.epsilon.daemon = {\n    state = running\n    pid = 18442\n}\n";
        assert_eq!(parse_launchd_print_pid(launchctl_print), Some(18442));
        assert_eq!(parse_launchd_print_pid("state = waiting\n"), None);

        // Post-start PID verification.
        verify_service_daemon_pid(Some(4242), Some(4242), "systemd").expect("matching PID passes");
        verify_service_daemon_pid(Some(4242), None, "systemd").expect("unknown service PID passes");
        let mismatch = verify_service_daemon_pid(Some(1111), Some(4242), "systemd")
            .expect_err("stale detached PID must fail closed");
        assert!(
            mismatch.to_string().contains("MainPID 4242") && mismatch.to_string().contains("1111"),
            "unexpected mismatch message: {mismatch}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handoff_detached_daemon_respects_dry_run_managed_service_and_fails_closed_on_unverified_pid()
     {
        use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).expect("mkdir home");
        let sock = home.join("daemon.sock");

        // 1. No daemon listening -> NoExistingDaemon.
        let none_res = handoff_detached_daemon(&home, &sock, None, None, false)
            .await
            .expect("no daemon");
        assert_eq!(none_res, HandoffOutcome::NoExistingDaemon);

        // 2. Dry-run never connects or signals even when a socket exists.
        let listener = UnixListener::bind(&sock).expect("bind mock sock");
        let dry_res = handoff_detached_daemon(&home, &sock, None, None, true)
            .await
            .expect("dry run");
        assert_eq!(dry_res, HandoffOutcome::SkippedDryRun);

        // Helper: spawn a single-request mock daemon responding to daemon.info with `reported_pid`.
        let fake_pid: u32 = 999_991;
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                if let Ok(Some(line)) = lines.next_line().await {
                    let req: RpcRequest = serde_json::from_str(&line).expect("parse req");
                    assert_eq!(req.method, "daemon.info");
                    let resp = RpcResponse::ok(req.id, json!({ "pid": fake_pid }));
                    let mut frame = serde_json::to_vec(&ServerFrame::response(resp)).unwrap();
                    frame.push(b'\n');
                    writer.write_all(&frame).await.unwrap();
                }
            }
        });

        // 3. Managed-by-service (MainPID == socket PID) -> AlreadyManagedByService (no signal).
        let managed_res = handoff_detached_daemon(&home, &sock, Some(fake_pid), None, false)
            .await
            .expect("managed");
        assert_eq!(
            managed_res,
            HandoffOutcome::AlreadyManagedByService { pid: fake_pid }
        );

        // 4. Spoofed daemon.info PID mismatching kernel peer PID -> fails closed without signaling!
        let err = handoff_detached_daemon(&home, &sock, None, None, false)
            .await
            .expect_err("must refuse signaling when kernel peer PID != daemon.info PID");
        assert!(
            err.to_string().contains("kernel peer PID"),
            "expected kernel peer PID mismatch error, got: {err}"
        );

        server_task.await.expect("mock server done");
    }

    #[test]
    fn verify_handoff_peer_identity_enforces_kernel_pid_and_uid_fail_closed() {
        let sock = Path::new("/tmp/daemon.sock");

        // Missing peer credentials fails closed.
        let missing = verify_handoff_peer_identity(None, 4242, &[1000], sock)
            .expect_err("missing peer credentials must fail closed");
        assert!(missing.to_string().contains("kernel peer credentials"));

        // Missing peer PID fails closed.
        let no_pid = verify_handoff_peer_identity(
            Some(UnixPeerIdentity {
                pid: None,
                uid: 1000,
            }),
            4242,
            &[1000],
            sock,
        )
        .expect_err("missing peer PID must fail closed");
        assert!(no_pid.to_string().contains("kernel peer PID unavailable"));

        // Mismatched peer PID fails closed.
        let bad_pid = verify_handoff_peer_identity(
            Some(UnixPeerIdentity {
                pid: Some(7777),
                uid: 1000,
            }),
            4242,
            &[1000],
            sock,
        )
        .expect_err("mismatched peer PID must fail closed");
        assert!(
            bad_pid.to_string().contains("7777") && bad_pid.to_string().contains("4242"),
            "bad_pid={bad_pid}"
        );

        // Disallowed peer UID fails closed (prevents root killing another user's process).
        let bad_uid = verify_handoff_peer_identity(
            Some(UnixPeerIdentity {
                pid: Some(4242),
                uid: 2000,
            }),
            4242,
            &[0, 1000],
            sock,
        )
        .expect_err("disallowed peer UID must fail closed");
        assert!(bad_uid.to_string().contains("kernel peer UID 2000"));

        // Matching peer PID and allowed UID (either caller UID or service UID) passes.
        verify_handoff_peer_identity(
            Some(UnixPeerIdentity {
                pid: Some(4242),
                uid: 1000,
            }),
            4242,
            &[0, 1000],
            sock,
        )
        .expect("matching peer PID + service UID must pass");
    }

    #[cfg(unix)]
    #[test]
    fn open_verified_daemon_lockfile_rejects_symlinks_non_regular_files_and_unlocked_files() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir_in("/tmp").expect("tempdir");

        // 1. Symlinked daemon.pid MUST be rejected via O_NOFOLLOW fail-closed.
        let real_target = tmp.path().join("real.pid");
        fs::write(&real_target, "4242\n").expect("write real");
        let sym_lock = tmp.path().join("daemon.pid");
        symlink(&real_target, &sym_lock).expect("create symlink");
        let sym_err = open_verified_daemon_lockfile(&sym_lock)
            .expect_err("symlinked daemon.pid must be rejected fail-closed");
        assert!(
            sym_err.to_string().contains("failed to open lockfile"),
            "sym_err={sym_err}"
        );

        // 2. Non-regular file (directory) MUST be rejected via fstat is_file().
        let dir_lock = tmp.path().join("dir.pid");
        fs::create_dir(&dir_lock).expect("mkdir");
        let dir_err = open_verified_daemon_lockfile(&dir_lock)
            .expect_err("non-regular daemon.pid must be rejected fail-closed");
        assert!(
            dir_err.to_string().contains("non-regular lockfile"),
            "dir_err={dir_err}"
        );

        // 3. Non-regular FIFO MUST be rejected without blocking via O_NONBLOCK + fstat is_file().
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let fifo_lock = tmp.path().join("fifo.pid");
            let c_fifo = CString::new(fifo_lock.as_os_str().as_bytes()).expect("cstr");
            // SAFETY: `c_fifo` is a valid NUL-terminated path inside our temp directory.
            let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo failed: {}", io::Error::last_os_error());
            let fifo_err = open_verified_daemon_lockfile(&fifo_lock)
                .expect_err("FIFO daemon.pid must be rejected non-blocking fail-closed");
            assert!(
                fifo_err.to_string().contains("non-regular lockfile"),
                "fifo_err={fifo_err}"
            );
        }

        // 4. Unlocked regular file MUST be rejected.
        let unlocked_err = open_verified_daemon_lockfile(&real_target)
            .expect_err("unlocked daemon.pid must be rejected");
        assert!(
            unlocked_err.to_string().contains("not actively locked"),
            "unlocked_err={unlocked_err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_unix_user_uid_resolves_current_user_and_rejects_nonexistent() {
        let username = current_username().expect("current username");
        let resolved = resolve_unix_user_uid(&username).expect("resolve current user uid");
        // SAFETY: `geteuid()` is a standard POSIX syscall.
        let expected = unsafe { libc::geteuid() };
        assert_eq!(resolved, expected);

        let err = resolve_unix_user_uid("definitely-nonexistent-eps-user-99999")
            .expect_err("nonexistent user must fail closed");
        assert!(
            err.to_string().contains("does not exist"),
            "unexpected error: {err}"
        );
    }
}
