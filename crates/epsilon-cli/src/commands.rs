//! Full CLI argument parser and command dispatcher for `epsilon` (ADRs 0003..0010).

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{
    ArgMatches, Args, Command, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};
use epsilon_core::{
    FileTransferReceiver, chunk_file_for_transfer, constant_time_eq, validate_transfer_rel_path,
};
use epsilon_daemon::{
    DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_BYTES, DaemonConfig, DaemonServer,
    GIT_SYNC_STAGING_DIR, MAX_TRANSFER_CHUNK_BYTES, RpcClient, normalize_and_validate_git_branch,
    validate_git_ref,
};
use epsilon_proto::{
    BoardMessage, DaemonEvent, EventScope, FileTransferChunk, FileTransferHeader, McpCallResult,
    McpServerInfo, McpToolInfo, ModelConfig, ProjectRecord, PromptMode, ScheduleInfo, ScheduleKind,
    SessionId, StreamChannel, SwarmId, SwarmMember, SwarmRoster, SwarmTreeNode, TaskInfo,
    UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};
use epsilon_tui::{AppState, ConnectionTarget, SessionSnapshot, TuiTransport, run_tui};
use epsilon_web::{WASM_MAGIC, WasmAssetSource, WebServer, WebServerConfig, WebServerError};
use serde_json::{Value, json};
use thiserror::Error;

use crate::connect::{
    ConnectError, DETACHED_CHILD_STRIP_ENV_VARS, DaemonEndpoints, ENV_EPSILON_HOME,
    ENV_EPSILON_SOCK, attach_stdio, connect_local_daemon, connect_local_daemon_with_options,
    open_private_log_file, spawn_detached_helper,
};
pub use crate::connect::{ENV_EPSILON_AGENT, ENV_EPSILON_SESSION, ENV_EPSILON_SWARM};
use crate::patch::{FileEdit, JsonPatchSpec, PatchError, apply_edits, apply_single_edit};
use crate::ssh::{
    ConnectedClient, ReconnectingTransport, SshError, connect_ssh_client_with_key,
    daemon_open_to_tui_snapshot, validate_ssh_host, validate_ssh_key_path,
};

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

/// Native Rust coding-agent harness (`epsilon`).
#[derive(Debug)]
pub struct Cli {
    /// Target a remote daemon over SSH (`epsilon --ssh <host> <subcommand>`).
    pub ssh: Option<String>,

    /// Explicit SSH private identity key path (mode `0600`/`0400`, overrides `$EPSILON_SSH_KEY`).
    pub ssh_key: Option<PathBuf>,

    /// Explicit daemon Unix socket path (overrides `$EPSILON_SOCK` and `<home>/daemon.sock`).
    pub sock: Option<PathBuf>,

    /// Explicit epsilon state home directory (overrides `$EPSILON_HOME` and `~/.epsilon`).
    pub home: Option<PathBuf>,

    /// Disable automatic local daemon start when the socket is absent.
    pub no_autostart: bool,

    pub command: Option<Commands>,
}

// Internal derived Clap parser backing `Cli` (after `normalize_board_post_args`).
/// epsilon: deterministic coding-agent harness
#[derive(Debug, Parser)]
#[command(
    name = "epsilon",
    version,
    about = "epsilon: deterministic coding-agent harness"
)]
struct RawCli {
    /// Target a remote daemon over SSH (`epsilon --ssh <host> <subcommand>`).
    #[arg(long, global = true, allow_hyphen_values = true, value_name = "HOST")]
    ssh: Option<String>,

    /// Explicit SSH private identity key path (mode `0600`/`0400`, overrides `$EPSILON_SSH_KEY`).
    #[arg(long, global = true, value_name = "PATH")]
    ssh_key: Option<PathBuf>,

    /// Explicit daemon Unix socket path (overrides `$EPSILON_SOCK` and `<home>/daemon.sock`).
    #[arg(long, alias = "socket", global = true, value_name = "PATH")]
    sock: Option<PathBuf>,

    /// Explicit epsilon state home directory (overrides `$EPSILON_HOME` and `~/.epsilon`).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,

    /// Disable automatic local daemon start when the socket is absent.
    #[arg(long, global = true)]
    no_autostart: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

impl From<RawCli> for Cli {
    fn from(raw: RawCli) -> Self {
        Self {
            ssh: raw.ssh,
            ssh_key: raw.ssh_key,
            sock: raw.sock,
            home: raw.home,
            no_autostart: raw.no_autostart,
            command: raw.command,
        }
    }
}

impl Cli {
    fn take_into_raw(&mut self) -> RawCli {
        RawCli {
            ssh: self.ssh.take(),
            ssh_key: self.ssh_key.take(),
            sock: self.sock.take(),
            home: self.home.take(),
            no_autostart: self.no_autostart,
            command: self.command.take(),
        }
    }

    fn restore_from_raw(&mut self, raw: RawCli) {
        self.ssh = raw.ssh;
        self.ssh_key = raw.ssh_key;
        self.sock = raw.sock;
        self.home = raw.home;
        self.no_autostart = raw.no_autostart;
        self.command = raw.command;
    }
}

/// Parse CLI arguments with targeted normalization for `epsilon board post`
/// Markdown/hyphen-prefixed message bodies while keeping unknown flags fail-closed (`PR-08`).
pub fn parse_cli_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let normalized = normalize_board_post_args(args);
    RawCli::try_parse_from(normalized).map(Cli::from)
}

impl CommandFactory for Cli {
    fn command() -> Command {
        RawCli::command()
    }

    fn command_for_update() -> Command {
        RawCli::command_for_update()
    }
}

impl FromArgMatches for Cli {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        RawCli::from_arg_matches(matches).map(Self::from)
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        RawCli::from_arg_matches_mut(matches).map(Self::from)
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        let mut raw = self.take_into_raw();
        let res = raw.update_from_arg_matches(matches);
        self.restore_from_raw(raw);
        res
    }

    fn update_from_arg_matches_mut(&mut self, matches: &mut ArgMatches) -> Result<(), clap::Error> {
        let mut raw = self.take_into_raw();
        let res = raw.update_from_arg_matches_mut(matches);
        self.restore_from_raw(raw);
        res
    }
}

impl Parser for Cli {
    fn parse() -> Self {
        Self::parse_from(std::env::args_os())
    }

    fn try_parse() -> Result<Self, clap::Error> {
        Self::try_parse_from(std::env::args_os())
    }

    fn parse_from<I, T>(itr: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        match Self::try_parse_from(itr) {
            Ok(cli) => cli,
            Err(err) => err.exit(),
        }
    }

    fn try_parse_from<I, T>(itr: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        parse_cli_from(itr)
    }

    fn update_from<I, T>(&mut self, itr: I)
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        if let Err(err) = self.try_update_from(itr) {
            err.exit();
        }
    }

    fn try_update_from<I, T>(&mut self, itr: I) -> Result<(), clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let normalized = normalize_board_post_args(itr);
        let mut raw = self.take_into_raw();
        let res = raw.try_update_from(normalized);
        self.restore_from_raw(raw);
        res
    }
}

fn os_str_eq_ascii(tok: &OsStr, expected: &str) -> bool {
    tok.as_encoded_bytes() == expected.as_bytes()
}

fn os_str_starts_with_ascii(tok: &OsStr, prefix: &str) -> bool {
    tok.as_encoded_bytes().starts_with(prefix.as_bytes())
}

fn is_cli_global_value_flag(tok: &OsStr) -> bool {
    os_str_eq_ascii(tok, "--ssh")
        || os_str_eq_ascii(tok, "--ssh-key")
        || os_str_eq_ascii(tok, "--sock")
        || os_str_eq_ascii(tok, "--socket")
        || os_str_eq_ascii(tok, "--home")
}

fn is_cli_global_inline_flag(tok: &OsStr) -> bool {
    os_str_eq_ascii(tok, "--no-autostart")
        || os_str_starts_with_ascii(tok, "--ssh=")
        || os_str_starts_with_ascii(tok, "--ssh-key=")
        || os_str_starts_with_ascii(tok, "--sock=")
        || os_str_starts_with_ascii(tok, "--socket=")
        || os_str_starts_with_ascii(tok, "--home=")
}

fn is_board_post_value_flag(tok: &OsStr) -> bool {
    is_cli_global_value_flag(tok)
        || os_str_eq_ascii(tok, "--to")
        || os_str_eq_ascii(tok, "--from")
        || os_str_eq_ascii(tok, "--swarm")
        || os_str_eq_ascii(tok, "--file")
}

fn is_board_post_inline_value_flag(tok: &OsStr) -> bool {
    os_str_starts_with_ascii(tok, "--ssh=")
        || os_str_starts_with_ascii(tok, "--ssh-key=")
        || os_str_starts_with_ascii(tok, "--sock=")
        || os_str_starts_with_ascii(tok, "--socket=")
        || os_str_starts_with_ascii(tok, "--home=")
        || os_str_starts_with_ascii(tok, "--to=")
        || os_str_starts_with_ascii(tok, "--from=")
        || os_str_starts_with_ascii(tok, "--swarm=")
        || os_str_starts_with_ascii(tok, "--file=")
}

/// Returns `true` only for hyphen-prefixed tokens that are unambiguously Markdown/prose
/// message bodies (bullets, horizontal rules, multi-line text, or a lone `-`), never
/// matching short or long CLI flags like `-h`, `-z`, `--help`, or `--urget`.
fn is_board_post_prose_hyphen_token(tok: &OsStr) -> bool {
    let bytes = tok.as_encoded_bytes();
    bytes == b"-"
        || bytes.starts_with(b"- ")
        || bytes.starts_with(b"-\n")
        || bytes.starts_with(b"-\r")
        || bytes.starts_with(b"---")
        || bytes.contains(&b'\n')
}

/// Normalizes `epsilon board post` arguments by placing flags before `--` and message
/// body tokens after `--`. Unknown flags remain before `--` so Clap rejects them
/// fail-closed (`PR-08`). Non-`board post` invocations are returned unchanged.
fn normalize_board_post_args<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let tokens: Vec<OsString> = args.into_iter().map(Into::into).collect();
    if tokens.len() < 3 {
        return tokens;
    }

    // 1. Locate top-level `board` subcommand, skipping leading global `Cli` flags.
    let mut i = 1;
    let board_idx = loop {
        let Some(tok) = tokens.get(i) else {
            return tokens;
        };
        if os_str_eq_ascii(tok, "--") {
            return tokens;
        }
        if is_cli_global_value_flag(tok) {
            i = i.saturating_add(2);
            continue;
        }
        if is_cli_global_inline_flag(tok) {
            i += 1;
            continue;
        }
        if os_str_starts_with_ascii(tok, "-") {
            return tokens;
        }
        if os_str_eq_ascii(tok, "board") {
            break i;
        }
        return tokens;
    };

    // 2. Locate `post` subcommand under `board`, skipping global `Cli`/`BoardArgs` flags.
    i = board_idx + 1;
    let post_idx = loop {
        let Some(tok) = tokens.get(i) else {
            return tokens;
        };
        if os_str_eq_ascii(tok, "--") {
            return tokens;
        }
        if is_cli_global_value_flag(tok) {
            i = i.saturating_add(2);
            continue;
        }
        if is_cli_global_inline_flag(tok) || os_str_eq_ascii(tok, "--json") {
            i += 1;
            continue;
        }
        if os_str_starts_with_ascii(tok, "-") {
            return tokens;
        }
        if os_str_eq_ascii(tok, "post") {
            break i;
        }
        return tokens;
    };

    // 3. Partition `board post` arguments into flags (before `--`) and message tokens
    //    (after `--`).
    let post_args_start = post_idx + 1;
    let mut flags: Vec<OsString> = Vec::new();
    let mut messages: Vec<OsString> = Vec::new();
    let mut saw_dashdash = false;

    let mut j = post_args_start;
    while j < tokens.len() {
        let tok = &tokens[j];
        if os_str_eq_ascii(tok, "--") {
            saw_dashdash = true;
            messages.extend(tokens[j + 1..].iter().cloned());
            break;
        }
        if is_board_post_value_flag(tok) {
            flags.push(tok.clone());
            if let Some(val) = tokens.get(j + 1) {
                flags.push(val.clone());
                j += 2;
            } else {
                j += 1;
            }
            continue;
        }
        if is_board_post_inline_value_flag(tok) {
            flags.push(tok.clone());
            j += 1;
            continue;
        }
        if !os_str_starts_with_ascii(tok, "-") || is_board_post_prose_hyphen_token(tok) {
            messages.push(tok.clone());
        } else {
            flags.push(tok.clone());
        }
        j += 1;
    }

    let mut out = Vec::with_capacity(tokens.len() + 1);
    out.extend(tokens[..post_args_start].iter().cloned());
    out.extend(flags);
    if saw_dashdash || !messages.is_empty() {
        out.push(OsString::from("--"));
        out.extend(messages);
    }
    out
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Launch the interactive TUI attached to the local (or `--ssh`) daemon.
    Tui(TuiArgs),
    /// Serve the fail-closed Rust/WASM WebUI thin RPC client on `127.0.0.1` (`[D55]`, ADR 0017).
    Web(WebArgs),
    /// Run the per-user persistent `epsilon` daemon in the foreground until SIGINT/SIGTERM.
    Daemon(DaemonArgs),
    /// Bridge stdio JSON-RPC frames to the local per-user daemon (`epsilon attach --stdio`).
    Attach(AttachArgs),
    /// Attach the interactive TUI to a remote VM over SSH with auto-reconnect.
    Ssh(SshArgs),
    /// Run a headless prompt against a session, streaming output to stdout.
    #[command(alias = "prompt")]
    Run(RunArgs),
    /// Inspect or configure session-level Gemini tools and prefix caching.
    Session(SessionArgs),
    /// Create, inspect, and manage first-class `Project` boundaries (ADR 0014, `[D58]`).
    Project(ProjectArgs),
    /// Create, inspect, and manage multi-agent swarms.
    Swarm(SwarmArgs),
    /// Manage and converse with the pinned persistent User Agent (ADR 0014, `[D56]`, `[D57]`).
    UserAgent(UserAgentArgs),
    /// Post to or tail a swarm's durable message board.
    Board(BoardArgs),
    /// Inspect or control daemon-supervised background bash tasks.
    Task(TaskArgs),
    /// Manage reactive one-shot and cron schedules.
    Schedule(ScheduleArgs),
    /// Inspect or invoke daemon-managed MCP servers and tools.
    Mcp(McpArgs),
    /// Manage explicit Gemini `CachedContent` prefix caches (`[D29]`).
    Cache(CacheArgs),
    /// Upload and manage multimodal files via the Gemini File API (`[D29]`).
    File(FileArgs),
    /// Discover available Gemini models from the configured endpoint (`[D29]`).
    Models(ModelsArgs),
    /// Apply deterministic atomic search/replace edits cleanly from `bash`.
    Patch(PatchArgs),
    /// Copy files to or from a daemon workspace via verified chunked transfer (`[D61]`, ADR 0016).
    Cp(CpArgs),
    /// Sync git commits to or from a daemon workspace via verified git bundles (`[D61]`, ADR 0016).
    GitSync(GitSyncArgs),
    /// Manage layered zero-trust `epsilon-bus` identities, swarm CA certs, and rendezvous (`[D39]` `[D50]` `[D52]`, ADR 0016).
    Bus(crate::bus::BusArgs),
}

/// Native Gemini server-side tool and explicit prefix-cache flags (`[D29]`).
#[derive(Debug, Args, Default, Clone)]
pub struct GeminiToolFlags {
    /// Enable native Gemini Google Search grounding (`[D29]`).
    #[arg(long)]
    pub google_search: bool,
    /// Enable native Gemini URL Context server-side tool (`[D29]`).
    #[arg(long)]
    pub url_context: bool,
    /// Enable native Gemini Code Execution server-side tool (`[D29]`).
    #[arg(long)]
    pub code_execution: bool,
    /// Explicit Gemini `CachedContent` resource name (e.g. `cachedContents/...`) (`[D29]`).
    #[arg(long, value_name = "NAME")]
    pub cached_content: Option<String>,
}

impl GeminiToolFlags {
    fn any_set(&self) -> bool {
        self.google_search
            || self.url_context
            || self.code_execution
            || self.cached_content.is_some()
    }

    fn insert_enabled_into(&self, obj: &mut serde_json::Map<String, Value>, include_cache: bool) {
        if self.google_search {
            obj.insert("google_search".to_owned(), json!(true));
        }
        if self.url_context {
            obj.insert("url_context".to_owned(), json!(true));
        }
        if self.code_execution {
            obj.insert("code_execution".to_owned(), json!(true));
        }
        if include_cache && let Some(ref name) = self.cached_content {
            obj.insert("cached_content".to_owned(), Value::String(name.clone()));
        }
    }
}

/// Default loopback TCP port for `epsilon web` (proposed, ADR 0017).
pub const DEFAULT_WEB_PORT: u16 = 8787;

#[derive(Debug, Args)]
pub struct WebArgs {
    /// Loopback TCP port to bind on `127.0.0.1` (`0` assigns an ephemeral OS port).
    #[arg(long, default_value_t = DEFAULT_WEB_PORT, value_name = "PORT")]
    pub port: u16,
    /// Explicit path to a compiled `epsilon_web_ui.wasm` asset.
    #[arg(long, value_name = "PATH")]
    pub wasm: Option<PathBuf>,
    /// Open the authenticated launch URL in the default system browser.
    #[arg(long)]
    pub open: bool,
    /// Emit launch metadata as a single JSON object on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args, Default)]
pub struct TuiArgs {
    /// Optional workspace path (defaults to current working directory).
    pub path: Option<PathBuf>,
    /// Resume a specific session ID directly.
    #[arg(long, value_name = "ID")]
    pub session: Option<String>,
    /// Model identifier used if creating a fresh session.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    #[command(flatten)]
    pub gemini_tools: GeminiToolFlags,
    /// Enable persistent mode on this session.
    #[arg(long)]
    pub persistent: bool,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Default Gemini model identifier for newly created sessions (overrides `$EPSILON_MODEL` and `gemini-4-neon`).
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,

    #[command(subcommand)]
    pub action: Option<DaemonAction>,
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Stop the running local per-user daemon gracefully via SIGTERM.
    Stop(DaemonStopArgs),
    /// Gracefully drain, stop, and restart the local daemon with a replacement binary (`[D63]`).
    Upgrade(DaemonUpgradeArgs),
    /// Internal detached worker spawned by `epsilon daemon upgrade --detached`.
    #[command(hide = true)]
    UpgradeWorker(DaemonUpgradeWorkerArgs),
}

#[derive(Debug, Args, Default)]
pub struct DaemonStopArgs {
    /// Gracefully drain in-flight turns and background tasks before stopping (`[D63]`).
    #[arg(long)]
    pub drain: bool,
    /// Maximum duration to wait for graceful drain (e.g. `30s`, `2m`, `5000ms`).
    #[arg(long, value_name = "DURATION", default_value = "30s")]
    pub drain_timeout: String,
    /// Proceed with stopping even if graceful drain times out.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct DaemonUpgradeArgs {
    /// Path to the replacement `epsilon` executable (defaults to the current executable).
    #[arg(long, value_name = "PATH")]
    pub binary: Option<PathBuf>,
    /// Maximum duration to wait for graceful drain (e.g. `30s`, `2m`, `5000ms`).
    #[arg(long, value_name = "DURATION", default_value = "30s")]
    pub drain_timeout: String,
    /// Proceed with stopping the running daemon even if graceful drain times out.
    #[arg(long)]
    pub force: bool,
    /// Override default model for the restarted daemon (otherwise preserves running daemon's `default_model`).
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    /// Spawn a detached upgrader outside the caller's process group and return immediately.
    #[arg(long)]
    pub detached: bool,
    /// Session ID to wake automatically on the new daemon after readiness verification (defaults to `$EPSILON_SESSION` with `--detached`).
    #[arg(long, value_name = "ID", conflicts_with = "no_revive")]
    pub revive_session: Option<String>,
    /// Opt out of automatic session wake-up after a detached upgrade.
    #[arg(long)]
    pub no_revive: bool,
    /// Optional extra message appended to the post-upgrade wake-up prompt.
    #[arg(long, value_name = "TEXT", conflicts_with = "no_revive")]
    pub revive_message: Option<String>,
    /// Emit machine-readable JSON upgrade summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DaemonUpgradeWorkerArgs {
    /// Canonical path to the validated replacement `epsilon` executable.
    #[arg(long, value_name = "PATH")]
    pub binary: PathBuf,
    /// Maximum duration to wait for graceful drain (e.g. `30s`, `2m`, `5000ms`).
    #[arg(long, value_name = "DURATION", default_value = "30s")]
    pub drain_timeout: String,
    /// Proceed with stopping the running daemon even if graceful drain times out.
    #[arg(long)]
    pub force: bool,
    /// Optional default model override for the restarted daemon.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    /// Optional session ID to wake after readiness verification.
    #[arg(long, value_name = "ID")]
    pub revive_session: Option<String>,
    /// Optional extra message appended to the post-upgrade wake-up prompt.
    #[arg(long, value_name = "TEXT")]
    pub revive_message: Option<String>,
    /// Path to the structured upgrade progress log file.
    #[arg(long, value_name = "PATH")]
    pub log_path: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AttachArgs {
    /// Bridge newline-delimited JSON-RPC frames over stdin/stdout (required).
    #[arg(long)]
    pub stdio: bool,
    /// Auto-start a detached local daemon if the Unix socket is absent.
    #[arg(long)]
    pub autostart: bool,
}

#[derive(Debug, Args)]
pub struct SshArgs {
    /// SSH destination host or `~/.ssh/config` alias.
    #[arg(allow_hyphen_values = true)]
    pub host: String,
    /// Optional remote workspace path.
    pub path: Option<String>,
    /// Resume a specific remote session ID directly.
    #[arg(long, value_name = "ID")]
    pub session: Option<String>,
    /// Model identifier used if creating a fresh remote session.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    #[command(flatten)]
    pub gemini_tools: GeminiToolFlags,
    /// Enable persistent mode on this session.
    #[arg(long)]
    pub persistent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliPromptMode {
    Normal,
    Steer,
    #[value(name = "follow-up", alias = "follow_up")]
    FollowUp,
}

impl From<CliPromptMode> for PromptMode {
    fn from(mode: CliPromptMode) -> Self {
        match mode {
            CliPromptMode::Normal => Self::Normal,
            CliPromptMode::Steer => Self::Steer,
            CliPromptMode::FollowUp => Self::FollowUp,
        }
    }
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Prompt text to submit to the session.
    pub prompt: String,
    /// Target an existing session ID (defaults to `$EPSILON_SESSION` or creates a fresh session).
    #[arg(long, value_name = "ID")]
    pub session: Option<String>,
    /// Workspace working directory used when creating a new session (defaults to cwd).
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<PathBuf>,
    /// Model identifier used when creating a new session.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    #[command(flatten)]
    pub gemini_tools: GeminiToolFlags,
    /// Enable persistent mode on this session.
    #[arg(long)]
    pub persistent: bool,
    /// Turn submission mode (`normal`, `steer`, or `follow-up`).
    #[arg(long, value_enum, default_value_t = CliPromptMode::Normal)]
    pub mode: CliPromptMode,
    /// Emit machine-readable JSON frames and summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SessionArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: SessionCommands,
}

#[derive(Debug, Subcommand)]
pub enum SessionCommands {
    /// Inspect or toggle Gemini server-side tools and explicit prefix caching on a session (`[D29]`).
    Tools {
        /// Target session ID (defaults to `$EPSILON_SESSION`).
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        /// Enable Google Search grounding.
        #[arg(long, conflicts_with = "no_google_search")]
        google_search: bool,
        /// Disable Google Search grounding.
        #[arg(long)]
        no_google_search: bool,
        /// Enable URL Context tool.
        #[arg(long, conflicts_with = "no_url_context")]
        url_context: bool,
        /// Disable URL Context tool.
        #[arg(long)]
        no_url_context: bool,
        /// Enable Code Execution tool.
        #[arg(long, conflicts_with = "no_code_execution")]
        code_execution: bool,
        /// Disable Code Execution tool.
        #[arg(long)]
        no_code_execution: bool,
        /// Set explicit `CachedContent` resource name.
        #[arg(long, value_name = "NAME", conflicts_with = "clear_cached_content")]
        cached_content: Option<String>,
        /// Clear explicit `CachedContent` prefix from this session.
        #[arg(long)]
        clear_cached_content: bool,
        /// Enable persistent mode on this session.
        #[arg(long, conflicts_with = "no_persistent")]
        persistent: bool,
        /// Disable persistent mode on this session.
        #[arg(long)]
        no_persistent: bool,
    },
    /// Append a lossless compaction node to a session (safe to self-call during a turn).
    Compact {
        /// Target session ID (defaults to `$EPSILON_SESSION`).
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        /// Number of most recent active-branch entries to keep verbatim after compaction.
        #[arg(long, value_name = "N")]
        keep_recent: Option<usize>,
        /// Explicit compaction summary text (synthesized deterministically if omitted).
        #[arg(long, value_name = "TEXT")]
        summary: Option<String>,
        /// Optional focus hint to highlight in the compaction summary.
        #[arg(long, value_name = "TEXT")]
        focus: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliWorkspaceMode {
    Inherit,
    Worktree,
    Fork,
}

impl From<CliWorkspaceMode> for WorkspaceMode {
    fn from(mode: CliWorkspaceMode) -> Self {
        match mode {
            CliWorkspaceMode::Inherit => Self::Inherit,
            CliWorkspaceMode::Worktree => Self::Worktree,
            CliWorkspaceMode::Fork => Self::Fork,
        }
    }
}

#[derive(Debug, Args)]
pub struct SwarmArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: SwarmCommands,
}

#[derive(Debug, Subcommand)]
pub enum SwarmCommands {
    /// Create a new multi-agent swarm.
    Create {
        /// Human-readable swarm title.
        title: String,
        /// Base repository path (defaults to current working directory).
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        /// Optional owning Project slug (`[D58]`, ADR 0014).
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Optional explicit swarm ID slug.
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Optional coordinator model identifier (inherits Project default_model if omitted).
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        #[command(flatten)]
        gemini_tools: GeminiToolFlags,
        /// Enable persistent mode on the swarm coordinator session.
        #[arg(long)]
        persistent: bool,
        /// Optional stall monitor timeout in milliseconds.
        #[arg(long, value_name = "MS")]
        stall_timeout_ms: Option<u64>,
    },
    /// List all swarms managed by the daemon (optionally filtered by `--project`).
    List {
        /// Filter swarms belonging to a specific Project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
    },
    /// Show roster status for a swarm.
    Status {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
    },
    /// Render the hierarchical parent-child agent tree for a swarm (`[D45]`, ADR 0014).
    Tree {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
    },
    /// Spawn a named worker (or sharded worker group) in a swarm.
    Add {
        /// Worker name slug (lowercase ASCII letters, digits, '-', '_').
        name: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Workspace isolation mode (`inherit`, `worktree`, or `fork`).
        #[arg(long, value_enum, default_value_t = CliWorkspaceMode::Inherit)]
        workspace: CliWorkspaceMode,
        /// Explicit existing workspace directory (allowed only with `--workspace inherit`).
        #[arg(long, value_name = "PATH")]
        workspace_dir: Option<PathBuf>,
        /// Fork session tree (and workspace if `--workspace fork`) from an existing member.
        #[arg(long, value_name = "MEMBER")]
        fork: Option<String>,
        /// Override model identifier for the spawned worker(s).
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        #[command(flatten)]
        gemini_tools: GeminiToolFlags,
        /// Explicitly opt this worker out of inheriting the swarm's shared `CachedContent` prefix.
        #[arg(long, conflicts_with = "cached_content")]
        no_cached_content: bool,
        /// Enable persistent mode on the spawned worker session(s).
        #[arg(long)]
        persistent: bool,
        /// Spawn `<name>-1` .. `<name>-<n>` sharded workers.
        #[arg(long, value_name = "N")]
        shard: Option<u32>,
        /// Inline assignment brief text.
        #[arg(long, value_name = "TEXT", conflicts_with = "brief_file")]
        brief: Option<String>,
        /// Read assignment brief from a file path, or `-` for stdin.
        #[arg(long, value_name = "PATH|-")]
        brief_file: Option<String>,
        /// Do not immediately start the worker turn even if a brief was provided.
        #[arg(long)]
        no_start: bool,
        /// Requester agent name (defaults to `$EPSILON_AGENT`, else `coordinator`).
        #[arg(long, value_name = "NAME")]
        requester: Option<String>,
    },
    /// Switch the model, server-side tools, or `CachedContent` prefix for a swarm member.
    Model {
        /// Target swarm member name.
        name: String,
        /// Optional new Gemini model identifier (preserves current model if omitted when toggling tools/cache).
        model: Option<String>,
        /// Enable Google Search grounding on this member.
        #[arg(long, conflicts_with = "no_google_search")]
        google_search: bool,
        /// Disable Google Search grounding on this member.
        #[arg(long)]
        no_google_search: bool,
        /// Enable URL Context tool on this member.
        #[arg(long, conflicts_with = "no_url_context")]
        url_context: bool,
        /// Disable URL Context tool on this member.
        #[arg(long)]
        no_url_context: bool,
        /// Enable Code Execution tool on this member.
        #[arg(long, conflicts_with = "no_code_execution")]
        code_execution: bool,
        /// Disable Code Execution tool on this member.
        #[arg(long)]
        no_code_execution: bool,
        /// Set explicit `CachedContent` resource name on this member.
        #[arg(long, value_name = "NAME", conflicts_with = "clear_cached_content")]
        cached_content: Option<String>,
        /// Clear explicit `CachedContent` prefix from this member.
        #[arg(long)]
        clear_cached_content: bool,
        /// Enable persistent mode on this member.
        #[arg(long, conflicts_with = "no_persistent")]
        persistent: bool,
        /// Disable persistent mode on this member.
        #[arg(long)]
        no_persistent: bool,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Requester agent name (defaults to `$EPSILON_AGENT`, else `coordinator`).
        #[arg(long, value_name = "NAME")]
        requester: Option<String>,
    },
    /// Terminate a worker (or its full descendant subtree with `--recursive`) and clean up worktrees.
    Kill {
        /// Target swarm worker name.
        name: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Recursively kill the target worker and all its non-killed descendants atomically (`PR-09`).
        #[arg(long, short = 'r')]
        recursive: bool,
        /// Force-remove dirty isolated worktrees (`PR-09`).
        #[arg(long)]
        force: bool,
        /// Requester agent name (defaults to `$EPSILON_AGENT`, else `coordinator`).
        #[arg(long, value_name = "NAME")]
        requester: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct ProjectArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: ProjectCommands,
}

#[derive(Debug, Subcommand)]
pub enum ProjectCommands {
    /// Create a new first-class Project boundary (`<home>/projects/<slug>/project.json`).
    Create {
        /// Lowercase ASCII project slug (`^[a-z0-9][a-z0-9_-]{0,63}$`).
        slug: String,
        /// Repository root path for this project.
        #[arg(long, value_name = "PATH")]
        repo: PathBuf,
        /// Optional human-readable project title (defaults to `<slug>`).
        #[arg(long, value_name = "TITLE")]
        title: Option<String>,
        /// Optional default model identifier inherited by swarms created in this project.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Fail-closed total token budget cap (`[D62]`).
        #[arg(long, value_name = "N")]
        max_tokens: Option<u64>,
        /// Fail-closed prompt token budget cap (`[D62]`).
        #[arg(long, value_name = "N")]
        max_prompt_tokens: Option<u64>,
        /// Fail-closed output token budget cap (`[D62]`).
        #[arg(long, value_name = "N")]
        max_output_tokens: Option<u64>,
        /// Optional project-scoped MCP configuration path.
        #[arg(long, value_name = "PATH")]
        mcp_config: Option<String>,
        /// Optional project-scoped skills search path(s).
        #[arg(long = "skills-path", value_name = "PATH")]
        skills_paths: Vec<String>,
    },
    /// List all persisted projects in deterministic slug order.
    List,
    /// Show full details (including token budget spend) for one project.
    #[command(alias = "get")]
    Show {
        /// Project slug.
        slug: String,
    },
    /// Delete a project record.
    Delete {
        /// Project slug.
        slug: String,
    },
}

#[derive(Debug, Args)]
pub struct UserAgentArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: UserAgentCommands,
}

#[derive(Debug, Subcommand)]
pub enum UserAgentCommands {
    /// Initialize the persistent User Agent pinned to a chosen home server (`[D56]`).
    Init {
        /// Home server identifier to pin the User Agent to.
        #[arg(long, value_name = "ID")]
        server: String,
        /// Optional model identifier for the User Agent.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
    },
    /// Show the current User Agent placement, monotonic epoch, and session ID.
    Status,
    /// Migrate the User Agent to a new pinned home server, bumping `epoch += 1` (`[D56]`).
    Migrate {
        /// New home server identifier.
        #[arg(long, value_name = "ID")]
        server: String,
        /// Required current epoch fence to prevent split-brain migration.
        #[arg(long, value_name = "N")]
        expected_epoch: u64,
    },
    /// Ask the persistent User Agent a question or coordinate across projects/swarms (`[D57]`).
    Ask {
        /// Optional expected epoch fence.
        #[arg(long, value_name = "N")]
        expected_epoch: Option<u64>,
        /// Prompt words joined with spaces.
        #[arg(required = true, num_args = 1.., value_name = "PROMPT")]
        prompt: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct BoardArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: BoardCommands,
}

#[derive(Debug, Subcommand)]
pub enum BoardCommands {
    /// Post a durable message to a swarm's shared board (waking `@mentioned` members).
    Post {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Sender name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Explicit recipient(s) (e.g. `--to @worker` or `--to all`); repeatable.
        #[arg(long, value_name = "@NAME")]
        to: Vec<String>,
        /// Mark wake-up as urgent (`steer` if recipient is currently working).
        #[arg(long)]
        urgent: bool,
        /// Read message body from a file path, or `-` for stdin.
        #[arg(long, value_name = "PATH|-", conflicts_with = "message")]
        file: Option<String>,
        /// Inline message body.
        message: Vec<String>,
    },
    /// Tail messages from a swarm's durable board.
    #[command(alias = "read", alias = "list")]
    Tail {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Only return messages with `seq > since`.
        #[arg(long, value_name = "SEQ")]
        since: Option<u64>,
        /// Return only the last `N` matching messages (must be >= 1).
        #[arg(short = 'n', long, value_name = "N")]
        limit: Option<usize>,
    },
}

#[derive(Debug, Args)]
pub struct TaskArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: TaskCommands,
}

#[derive(Debug, Subcommand)]
pub enum TaskCommands {
    /// List daemon-supervised background bash tasks.
    List {
        /// Filter tasks by session ID.
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        /// Only show currently running tasks.
        #[arg(long)]
        running: bool,
    },
    /// Show detailed status for one background bash task.
    Status {
        /// Task identifier.
        id: String,
        /// Print the last `N` lines of the task's log file if present (must be >= 1).
        #[arg(long, value_name = "N")]
        tail: Option<usize>,
    },
    /// Deliver stdin text to a running background bash task.
    Input {
        /// Task identifier.
        id: String,
        /// Text to write to the task's stdin.
        text: String,
    },
    /// Terminate a running background bash task.
    Kill {
        /// Task identifier.
        id: String,
    },
}

#[derive(Debug, Args)]
pub struct ScheduleArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: ScheduleCommands,
}

#[derive(Debug, Subcommand)]
pub enum ScheduleCommands {
    /// Create a reactive one-shot timer (e.g. `5000`, `500ms`, `30s`, `5m`, `1h30m`).
    Once {
        /// Duration in milliseconds or humantime (`500ms`, `10s`, `5m`, `2h`, `1d`).
        duration: String,
        /// Prompt delivered as a reactive wake-up when the timer fires.
        #[arg(long, value_name = "TEXT")]
        prompt: String,
        /// Target session ID (defaults to `$EPSILON_SESSION`).
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        /// Optional cancellation condition (`any` or a sender name).
        #[arg(long, value_name = "COND")]
        cancel_on: Option<String>,
    },
    /// Create a reactive 5-field UTC cron schedule.
    Cron {
        /// Standard 5-field cron expression (`min hour dom month dow`).
        expr: String,
        /// Prompt delivered as a reactive wake-up on each trigger.
        #[arg(long, value_name = "TEXT")]
        prompt: String,
        /// Target session ID (defaults to `$EPSILON_SESSION`).
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        /// Optional maximum number of runs before deactivating.
        #[arg(long, value_name = "N")]
        max_runs: Option<u64>,
    },
    /// List active and completed schedules.
    List {
        /// Optional session ID filter.
        #[arg(long, value_name = "ID")]
        session: Option<String>,
    },
    /// Cancel a schedule by ID.
    Cancel {
        /// Schedule identifier.
        id: String,
    },
}

#[derive(Debug, Args)]
pub struct McpArgs {
    /// Workspace directory used to resolve project-scoped `.epsilon/mcp.json` (defaults to cwd).
    #[arg(long, global = true, value_name = "DIR")]
    pub cwd: Option<PathBuf>,

    #[command(subcommand)]
    pub command: McpCommands,
}

#[derive(Debug, Subcommand)]
pub enum McpCommands {
    /// List configured MCP servers and their health status.
    Servers {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List tools exposed by a configured MCP server.
    Tools {
        /// Configured MCP server name.
        server: String,
        /// Optional substring filter over tool names/descriptions.
        filter: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Invoke a tool on a persistent daemon-managed MCP server (`PR-04`).
    Call {
        /// Configured MCP server name.
        server: String,
        /// Tool name on the server.
        tool: String,
        /// JSON arguments string, or `-` to read JSON arguments from stdin.
        #[arg(long, value_name = "JSON|-")]
        json: Option<String>,
    },
    /// Restart an unhealthy or stopped MCP server.
    Restart {
        /// Configured MCP server name.
        server: String,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct CacheArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: CacheCommands,
}

#[derive(Debug, Subcommand)]
pub enum CacheCommands {
    /// Create a new explicit Gemini `CachedContent` prefix cache (`[D29]`).
    Create {
        /// Target Gemini model identifier (defaults to the daemon's default model).
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Cache TTL duration in Gemini protobuf format (for example `3600s`).
        #[arg(long, value_name = "DURATION", conflicts_with = "expire_time")]
        ttl: Option<String>,
        /// Explicit RFC3339 expiration timestamp (mutually exclusive with `--ttl`).
        #[arg(long, value_name = "RFC3339")]
        expire_time: Option<String>,
        /// Optional human-readable cache display name.
        #[arg(long, value_name = "NAME")]
        display_name: Option<String>,
        /// Read system instruction text from a file path, or `-` for stdin.
        #[arg(long, value_name = "PATH|-", conflicts_with = "system")]
        system_file: Option<String>,
        /// Inline system instruction text.
        #[arg(long, value_name = "TEXT")]
        system: Option<String>,
        /// Local text file(s) whose contents are added to the cached prefix (repeatable).
        #[arg(long = "file", value_name = "PATH")]
        files: Vec<PathBuf>,
        /// Inline text content block(s) added to the cached prefix (repeatable).
        #[arg(long = "text", value_name = "TEXT")]
        texts: Vec<String>,
    },
    /// Retrieve metadata for an existing `CachedContent` resource.
    Get {
        /// Resource name (for example `cachedContents/abc123`).
        name: String,
    },
    /// List `CachedContent` resources.
    List {
        /// Optional maximum items per page.
        #[arg(long, value_name = "N")]
        page_size: Option<u32>,
        /// Optional pagination token from a previous listing.
        #[arg(long, value_name = "TOKEN")]
        page_token: Option<String>,
    },
    /// Update the TTL of an existing `CachedContent` resource.
    Ttl {
        /// Resource name (for example `cachedContents/abc123`).
        name: String,
        /// New TTL duration (for example `7200s`).
        ttl: String,
    },
    /// Delete an existing `CachedContent` resource.
    Delete {
        /// Resource name (for example `cachedContents/abc123`).
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct FileArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: FileCommands,
}

#[derive(Debug, Subcommand)]
pub enum FileCommands {
    /// Upload a local multimodal file via Gemini's resumable File API (`[D29]`).
    Upload {
        /// Local path to upload (or remote path when invoked with `--ssh`).
        path: PathBuf,
        /// Explicit MIME type (auto-detected by magic bytes / extension if omitted).
        #[arg(long, value_name = "MIME")]
        mime_type: Option<String>,
        /// Optional human-readable display name.
        #[arg(long, value_name = "NAME")]
        display_name: Option<String>,
    },
    /// Retrieve metadata for an uploaded Gemini File API resource.
    Get {
        /// Resource name (for example `files/abc123`).
        name: String,
    },
    /// List uploaded Gemini File API resources.
    List {
        /// Optional maximum items per page.
        #[arg(long, value_name = "N")]
        page_size: Option<u32>,
        /// Optional pagination token from a previous listing.
        #[arg(long, value_name = "TOKEN")]
        page_token: Option<String>,
    },
    /// Delete an uploaded Gemini File API resource.
    Delete {
        /// Resource name (for example `files/abc123`).
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct ModelsArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PatchArgs {
    /// Target file path (omit or pass `--stdin` to read a JSON patch spec from stdin).
    #[arg(long, value_name = "PATH")]
    pub file: Option<PathBuf>,
    /// Exact search text to replace.
    #[arg(long, value_name = "TEXT", conflicts_with = "old_file")]
    pub old: Option<String>,
    /// Read exact search text from a file path.
    #[arg(long, value_name = "PATH")]
    pub old_file: Option<PathBuf>,
    /// Replacement text.
    #[arg(long, value_name = "TEXT", conflicts_with = "new_file")]
    pub new: Option<String>,
    /// Read replacement text from a file path.
    #[arg(long, value_name = "PATH")]
    pub new_file: Option<PathBuf>,
    /// Opt in to replacing every matching occurrence instead of failing closed on ambiguity.
    #[arg(long)]
    pub replace_all: bool,
    /// Read a JSON patch specification from stdin.
    #[arg(long)]
    pub stdin: bool,
    /// Emit machine-readable JSON report.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CpArgs {
    /// Source path (`<local_path>` for upload, or `remote:<rel_path>` for download).
    #[arg(value_name = "SRC")]
    pub src: String,

    /// Destination path (`remote:<rel_path>` for upload, or `<local_path>` for download).
    #[arg(value_name = "DST")]
    pub dst: String,

    /// Target daemon workspace directory (defaults to local cwd locally, or remote daemon home over `--ssh`).
    #[arg(long, value_name = "REMOTE_WS")]
    pub workspace: Option<String>,

    /// Transfer chunk size in bytes (1..=1048576; defaults to 524288).
    #[arg(long, value_name = "BYTES")]
    pub chunk_size: Option<usize>,

    /// Emit machine-readable JSON result.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct GitSyncArgs {
    #[command(subcommand)]
    pub command: GitSyncCommands,
}

#[derive(Debug, Subcommand)]
pub enum GitSyncCommands {
    /// Create a git bundle locally, upload via chunked transfer, verify, and fetch into the target workspace.
    Push {
        /// Local git ref to bundle (e.g. `HEAD`, `main`, `feature/x`).
        #[arg(value_name = "REF")]
        git_ref: String,

        /// Target daemon workspace git repository directory.
        #[arg(long, value_name = "REMOTE_WS")]
        workspace: Option<String>,

        /// Target branch name in the remote workspace (defaults to the local ref's branch name).
        #[arg(long, value_name = "TARGET_BRANCH")]
        branch: Option<String>,

        /// Local source git repository directory (defaults to current working directory).
        #[arg(long, value_name = "DIR")]
        repo: Option<PathBuf>,

        /// Transfer chunk size in bytes (1..=1048576; defaults to 524288).
        #[arg(long, value_name = "BYTES")]
        chunk_size: Option<usize>,

        /// Emit machine-readable JSON report.
        #[arg(long)]
        json: bool,
    },
    /// Create a git bundle on the target daemon workspace, download via chunked transfer, verify, and fetch locally.
    Pull {
        /// Remote git ref to bundle in the target daemon workspace (e.g. `HEAD`, `main`, `feature/x`).
        #[arg(value_name = "REF")]
        git_ref: String,

        /// Target daemon workspace git repository directory.
        #[arg(long, value_name = "REMOTE_WS")]
        workspace: Option<String>,

        /// Local destination branch name to fetch into (defaults to the bundled branch name when unambiguous).
        #[arg(long, value_name = "LOCAL_BRANCH")]
        branch: Option<String>,

        /// Local destination git repository directory (defaults to current working directory).
        #[arg(long, value_name = "DIR")]
        repo: Option<PathBuf>,

        /// Transfer chunk size in bytes (1..=1048576; defaults to 524288).
        #[arg(long, value_name = "BYTES")]
        chunk_size: Option<usize>,

        /// Emit machine-readable JSON report.
        #[arg(long)]
        json: bool,
    },
}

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

    match cli.command {
        None => run_tui_command(ssh_host, ssh_key, &endpoints, autostart, TuiArgs::default()).await,
        Some(Commands::Tui(args)) => {
            run_tui_command(ssh_host, ssh_key, &endpoints, autostart, args).await
        }
        Some(Commands::Web(args)) => {
            reject_ssh_for_local_command(ssh_host, "web")?;
            run_web_command(&endpoints, autostart, args).await
        }
        Some(Commands::Daemon(args)) => {
            reject_ssh_for_local_command(ssh_host, "daemon")?;
            run_daemon_command(&endpoints, args).await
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
        Some(Commands::Session(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_session_command(conn.client(), args).await
        }
        Some(Commands::Project(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_project_command(conn.client(), is_remote, args).await
        }
        Some(Commands::Swarm(args)) => {
            if is_remote && matches!(args.command, SwarmCommands::Create { repo: None, .. }) {
                return Err(CliError::Usage(
                    "`epsilon --ssh <host> swarm create` requires an explicit remote `--repo <path>`"
                        .to_owned(),
                ));
            }
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_swarm_command(conn.client(), is_remote, args).await
        }
        Some(Commands::UserAgent(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_user_agent_command(conn.client(), args).await
        }
        Some(Commands::Board(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
            run_board_command(conn.client(), args).await
        }
        Some(Commands::Task(args)) => {
            let conn = connect_rpc(ssh_host, ssh_key, &endpoints, autostart).await?;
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

// -----------------------------------------------------------------------------
// Daemon & Attach
// -----------------------------------------------------------------------------

async fn run_daemon_command(endpoints: &DaemonEndpoints, args: DaemonArgs) -> CliResult<()> {
    match args.action {
        Some(DaemonAction::Stop(stop_args)) => {
            if args.model.is_some() {
                return Err(CliError::Usage(
                    "`--model` cannot be combined with `epsilon daemon stop`".to_owned(),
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
            return run_daemon_upgrade(endpoints, upgrade_args).await;
        }
        Some(DaemonAction::UpgradeWorker(worker_args)) => {
            if args.model.is_some() {
                return Err(CliError::Usage(
                    "`--model` cannot be passed before `upgrade-worker`".to_owned(),
                ));
            }
            return run_daemon_upgrade_worker(endpoints, worker_args).await;
        }
        None => {}
    }

    init_daemon_tracing();

    let mut cfg = endpoints.to_daemon_config();
    if let Some(model) = resolve_daemon_model(args.model) {
        cfg = cfg.with_default_model(ModelConfig::new(model));
    }

    let server = DaemonServer::bind(cfg.clone()).await?;
    let shutdown = server.shutdown_handle();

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

    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        shutdown.shutdown();
    });

    let result = server.serve().await;
    signal_task.abort();
    result?;
    Ok(())
}

fn daemon_tracing_use_ansi(stderr_is_terminal: bool) -> bool {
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
struct DrainOutcome {
    drained: bool,
    revive_count: u64,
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

fn is_synchronous_self_daemon_target_from(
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

fn resolve_revive_session_from(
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

fn format_utc_timestamp(now: SystemTime) -> String {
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

fn append_upgrade_log(log_path: &Path, stage: &str, details: &str) {
    let Ok(mut file) = open_private_log_file(log_path) else {
        return;
    };
    let ts = format_utc_timestamp(SystemTime::now());
    let pid = std::process::id();
    let sanitized = details.replace('\r', "\\r").replace('\n', "\\n");
    let line = format!("{ts} [upgrade-worker pid={pid}] stage={stage} {sanitized}\n");
    let _ = file.write_all(line.as_bytes());
}

fn format_revive_prompt(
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
fn build_upgrade_worker_args(
    endpoints: &DaemonEndpoints,
    binary: &Path,
    drain_timeout: &str,
    force: bool,
    model: Option<&str>,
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

async fn drain_running_daemon(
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
        let _ = client
            .call("daemon.drain", json!({ "cancel_drain": true }))
            .await;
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
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn perform_daemon_upgrade(
    endpoints: &DaemonEndpoints,
    target_binary: &Path,
    drain_timeout_ms: u64,
    force: bool,
    model_override: Option<String>,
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

    // 2. Query running daemon.info (or detect cleanly that no daemon is currently running).
    let (old_pid, target_model, drain_outcome) = match query_daemon_info(&daemon_cfg.socket_path)
        .await
    {
        Ok(info) => {
            let old_pid = info.get("pid").and_then(Value::as_u64).ok_or_else(|| {
                CliError::Usage("running daemon.info response missing numeric 'pid'".to_owned())
            })?;
            let preserved_model = extract_default_model_name(&info);
            let target_model = model_override.or(preserved_model);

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

            (Some(old_pid), target_model, outcome)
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
            (
                None,
                model_override,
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
    let client = connect_local_daemon_with_options(
        endpoints,
        true,
        Some(target_binary),
        target_model.as_deref(),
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
    })
}

async fn run_daemon_upgrade(endpoints: &DaemonEndpoints, args: DaemonUpgradeArgs) -> CliResult<()> {
    // Fail closed immediately when called synchronously from inside an active daemon-hosted
    // session targeting the caller's own local daemon (would deadlock `daemon.drain`).
    if !args.detached {
        ensure_not_synchronous_self_upgrade(endpoints)?;
    }

    let drain_timeout_ms = parse_duration_ms(&args.drain_timeout)?;
    let revive_session = resolve_revive_session(
        args.revive_session,
        args.no_revive,
        args.revive_message.as_deref(),
        args.detached,
    )?;

    #[cfg(not(unix))]
    {
        let _ = (endpoints, drain_timeout_ms, revive_session, args);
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

            if args.json {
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
            revive_session.as_deref(),
            args.revive_message.as_deref(),
            None,
        )
        .await?;

        if args.json {
            let summary = json!({
                "old_pid": outcome.old_pid,
                "new_pid": outcome.new_pid,
                "binary": target_binary.to_string_lossy(),
                "revive_count": outcome.drain_outcome.revive_count,
                "drained": outcome.drain_outcome.drained,
                "default_model": outcome.new_default_model,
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
            std::time::Duration::from_millis(250),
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
fn probe_fd_lock_held(file: &fs::File) -> io::Result<bool> {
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
fn process_is_alive(pid: u32) -> bool {
    // SAFETY: `kill(pid, 0)` probes process existence without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_attach_command(endpoints: &DaemonEndpoints, args: AttachArgs) -> CliResult<()> {
    if !args.stdio {
        return Err(CliError::Usage(
            "`epsilon attach` requires `--stdio` (stdio NDJSON bridge is the only attach mode)"
                .to_owned(),
        ));
    }
    attach_stdio(endpoints, args.autostart).await?;
    Ok(())
}

// -----------------------------------------------------------------------------
// Local WASM WebUI thin RPC bridge (`epsilon web`, `[D55]`, ADR 0017)
// -----------------------------------------------------------------------------

const WEB_WASM_BUILD_HINT: &str =
    "tools/dev cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release";

fn validate_wasm_file(path: &Path) -> CliResult<()> {
    let meta = fs::metadata(path).map_err(|err| {
        CliError::Usage(format!("invalid `--wasm` path '{}': {err}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "invalid `--wasm` path '{}': not a regular file",
            path.display()
        )));
    }
    let mut file = fs::File::open(path).map_err(|err| {
        CliError::Usage(format!(
            "failed to read `--wasm` file '{}': {err}",
            path.display()
        ))
    })?;
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() || magic != WASM_MAGIC {
        return Err(CliError::Usage(format!(
            "invalid `--wasm` file '{}': missing WebAssembly magic header (\\0asm)",
            path.display()
        )));
    }
    Ok(())
}

fn resolve_web_wasm_source(
    explicit: Option<&Path>,
    exe_dir: Option<&Path>,
) -> CliResult<(WasmAssetSource, bool)> {
    if let Some(path) = explicit {
        validate_wasm_file(path)?;
        return Ok((WasmAssetSource::FilePath(path.to_path_buf()), true));
    }

    if let Some(dir) = exe_dir {
        let mut candidates = Vec::with_capacity(3);
        candidates.push(dir.join("epsilon_web_ui.wasm"));
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("wasm32-unknown-unknown/release/epsilon_web_ui.wasm"));
            if let Some(grandparent) = parent.parent() {
                candidates
                    .push(grandparent.join("wasm32-unknown-unknown/release/epsilon_web_ui.wasm"));
            }
        }
        for candidate in candidates {
            if validate_wasm_file(&candidate).is_ok() {
                return Ok((WasmAssetSource::FilePath(candidate), true));
            }
        }
    }

    Ok((WasmAssetSource::Unavailable, false))
}

fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let launcher = Some("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let launcher = Some("xdg-open");
    #[cfg(not(unix))]
    let launcher: Option<&str> = None;

    let Some(program) = launcher else {
        eprintln!("warning: automatic browser launch (`--open`) is not supported on this platform");
        return;
    };

    if let Err(err) = std::process::Command::new(program)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        eprintln!("warning: failed to launch browser via `{program}`: {err}");
    }
}

async fn run_web_command(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: WebArgs,
) -> CliResult<()> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let (wasm_source, wasm_loaded) =
        resolve_web_wasm_source(args.wasm.as_deref(), exe_dir.as_deref())?;

    // Ensure the local daemon Unix socket is running and reachable before binding HTTP/WS.
    let probe_client = connect_local_daemon(endpoints, autostart).await?;
    drop(probe_client);

    // Install SIGTERM handler before binding / announcing readiness so a rapid SIGTERM
    // immediately after stdout readiness never races with default signal termination.
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let mut config = WebServerConfig::loopback(args.port, &endpoints.socket_path);
    config.wasm_source = wasm_source;
    let handle = WebServer::bind(config).await?;

    let url = handle.launch_url();
    let port = handle.port();

    if !wasm_loaded {
        eprintln!("hint: epsilon_web_ui.wasm not found; build it with: {WEB_WASM_BUILD_HINT}");
    }

    {
        let mut out = io::stdout().lock();
        if args.json {
            let payload = json!({
                "url": url,
                "port": port,
                "daemon_socket": endpoints.socket_path.display().to_string(),
                "wasm_loaded": wasm_loaded,
            });
            writeln!(out, "{payload}")?;
        } else {
            writeln!(out, "{url}")?;
        }
        out.flush()?;
    }

    if args.open {
        open_url_in_browser(&url);
    }

    #[cfg(unix)]
    {
        let ctrl_c = tokio::signal::ctrl_c();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    handle.shutdown().await;
    Ok(())
}

// -----------------------------------------------------------------------------
// Interactive TUI (local and SSH)
// -----------------------------------------------------------------------------

async fn run_tui_command(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: TuiArgs,
) -> CliResult<()> {
    if let Some(host) = ssh_host {
        let ssh_args = SshArgs {
            host: host.to_owned(),
            path: args.path.map(|p| p.to_string_lossy().into_owned()),
            session: args.session,
            model: args.model,
            gemini_tools: args.gemini_tools,
            persistent: args.persistent,
        };
        return run_ssh_tui_command(ssh_args, ssh_key).await;
    }

    let workspace_path = resolve_local_workspace(args.path.as_deref())?;
    let (transport, _bridge) =
        ReconnectingTransport::connect_local(endpoints.clone(), autostart).await?;
    let initial_state = hydrate_tui_state(
        &transport,
        ConnectionTarget::Local,
        Some(workspace_path),
        args.session.as_deref(),
        args.model.as_deref(),
        &args.gemini_tools,
        args.persistent,
    )
    .await?;
    run_tui(transport, initial_state).await?;
    Ok(())
}

async fn run_ssh_tui_command(args: SshArgs, ssh_key: Option<&Path>) -> CliResult<()> {
    validate_ssh_host(&args.host)?;
    if let Some(key) = ssh_key {
        validate_ssh_key_path(key)?;
    }
    let target = ConnectionTarget::Ssh(args.host.clone());
    let (transport, _bridge) =
        ReconnectingTransport::connect_ssh_with_key(&args.host, ssh_key.map(Path::to_path_buf))
            .await?;
    let initial_state = hydrate_tui_state(
        &transport,
        target,
        args.path,
        args.session.as_deref(),
        args.model.as_deref(),
        &args.gemini_tools,
        args.persistent,
    )
    .await?;
    run_tui(transport, initial_state).await?;
    Ok(())
}

async fn hydrate_tui_state<T: TuiTransport>(
    transport: &T,
    target: ConnectionTarget,
    workspace_path: Option<String>,
    explicit_session: Option<&str>,
    model: Option<&str>,
    gemini_tools: &GeminiToolFlags,
    persistent: bool,
) -> CliResult<AppState> {
    let mut state = AppState::new(target);

    // Query daemon.info upfront to surface missing model auth clearly and provide remote home fallback.
    let daemon_info = transport.call("daemon.info", json!({})).await.ok();

    // Fetch existing sessions list for `/sessions` overlay and auto-resume.
    let list_val = transport.call("session.list", json!({})).await?;
    let all_sessions: Vec<epsilon_tui::SessionSummary> = list_val
        .get("sessions")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    if !all_sessions.is_empty() {
        state.apply_sessions_list(all_sessions.clone());
    }

    // Choose target session: explicit `--session`, else latest session matching workspace, else
    // create a new session in the resolved workspace.
    let (chosen_session_id, created_fresh) = if let Some(sid) = explicit_session {
        (SessionId::from(sid), false)
    } else if let Some(ws) = workspace_path.as_deref() {
        let existing = all_sessions
            .iter()
            .filter(|s| s.meta.workspace_path == ws)
            .max_by_key(|s| s.meta.created_at_ms)
            .map(|s| s.meta.session_id.clone());
        match existing {
            Some(id) => (id, false),
            None => (
                create_session_via_transport(transport, ws, model, gemini_tools, persistent)
                    .await?,
                true,
            ),
        }
    } else if let Some(latest) = all_sessions.iter().max_by_key(|s| s.meta.created_at_ms) {
        (latest.meta.session_id.clone(), false)
    } else {
        // Remote SSH without explicit path and zero prior sessions: fall back to remote home_dir.
        let info = match daemon_info.as_ref() {
            Some(info) => info.clone(),
            None => transport.call("daemon.info", json!({})).await?,
        };
        let remote_ws = info
            .get("home_dir")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_owned();
        (
            create_session_via_transport(transport, &remote_ws, model, gemini_tools, persistent)
                .await?,
            true,
        )
    };

    if !created_fresh && (gemini_tools.any_set() || persistent) {
        let mut tool_params = json!({ "session_id": chosen_session_id });
        if let Some(obj) = tool_params.as_object_mut() {
            gemini_tools.insert_enabled_into(obj, true);
            if persistent {
                obj.insert("persistent_mode".to_owned(), json!(true));
            }
        }
        let _ = transport.call("session.set_tools", tool_params).await?;
    }

    let open_val = transport
        .call("session.open", json!({ "session_id": chosen_session_id }))
        .await?;
    let snapshot: SessionSnapshot =
        match serde_json::from_value::<SessionSnapshot>(open_val.clone()) {
            Ok(snap) => snap,
            Err(_) => daemon_open_to_tui_snapshot(&open_val)?,
        };

    let session_id = snapshot.meta.session_id.clone();
    let after_seq = snapshot.last_seq;
    let swarm_id = snapshot.meta.swarm_id.clone();
    state.apply_session_snapshot(snapshot);

    // Subscribe to live sequenced events starting right after the snapshot's `last_seq` (`PR-05`).
    let scope = EventScope::Session(session_id);
    transport
        .call(
            "events.subscribe",
            json!({ "scope": scope, "after_seq": after_seq }),
        )
        .await?;

    if let Some(swid) = swarm_id {
        let swarm_scope = EventScope::Swarm(swid);
        let _ = transport
            .call(
                "events.subscribe",
                json!({ "scope": swarm_scope, "after_seq": 0 }),
            )
            .await;
    }

    if let Some(info) = daemon_info.as_ref()
        && info.get("model_configured").and_then(Value::as_bool) == Some(false)
    {
        let reason = info
            .get("model_auth_error")
            .and_then(Value::as_str)
            .unwrap_or("Gemini authentication is not configured");
        state.set_status_message(format!(
            "Warning: {reason} — set GEMINI_API_KEY and run `epsilon daemon stop` to restart"
        ));
    }

    Ok(state)
}

async fn create_session_via_transport<T: TuiTransport>(
    transport: &T,
    workspace_path: &str,
    model: Option<&str>,
    gemini_tools: &GeminiToolFlags,
    persistent: bool,
) -> CliResult<SessionId> {
    let mut params = json!({ "workspace_path": workspace_path });
    if let Some(obj) = params.as_object_mut() {
        if let Some(m) = model {
            obj.insert("model".to_owned(), Value::String(m.to_owned()));
        }
        gemini_tools.insert_enabled_into(obj, true);
        if persistent {
            obj.insert("persistent_mode".to_owned(), json!(true));
        }
    }
    let created = transport.call("session.create", params).await?;
    let sid_str = created
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CliError::Usage("daemon session.create response missing 'session_id'".to_owned())
        })?;
    Ok(SessionId::from(sid_str))
}

// -----------------------------------------------------------------------------
// Headless `epsilon run`
// -----------------------------------------------------------------------------

async fn run_prompt_command(client: &RpcClient, is_remote: bool, args: RunArgs) -> CliResult<()> {
    if args.prompt.trim().is_empty() {
        return Err(CliError::Usage("prompt must not be empty".to_owned()));
    }

    let session_id = match args
        .session
        .or_else(|| non_empty_env_string(ENV_EPSILON_SESSION))
    {
        Some(sid) => {
            let sid = SessionId::from(sid);
            if args.model.is_some() || args.gemini_tools.any_set() || args.persistent {
                let mut update_params = json!({ "session_id": sid });
                if let Some(obj) = update_params.as_object_mut() {
                    if let Some(ref model) = args.model {
                        obj.insert("model".to_owned(), Value::String(model.clone()));
                    }
                    args.gemini_tools.insert_enabled_into(obj, true);
                    if args.persistent {
                        obj.insert("persistent_mode".to_owned(), json!(true));
                    }
                }
                client.call("session.set_model", update_params).await?;
            }
            sid
        }
        None => {
            let cwd = if is_remote {
                match args.cwd.as_deref() {
                    Some(path) => path.to_string_lossy().into_owned(),
                    None => {
                        let info = client.call("daemon.info", json!({})).await?;
                        info.get("home_dir")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                CliError::Usage(
                                    "remote daemon.info missing 'home_dir'; pass explicit `--cwd <remote-path>`"
                                        .to_owned(),
                                )
                            })?
                            .to_owned()
                    }
                }
            } else {
                resolve_local_workspace(args.cwd.as_deref())?
            };
            let mut create_params = json!({ "workspace_path": cwd });
            if let Some(obj) = create_params.as_object_mut() {
                if let Some(model) = args.model.as_deref() {
                    obj.insert("model".to_owned(), Value::String(model.to_owned()));
                }
                args.gemini_tools.insert_enabled_into(obj, true);
                if args.persistent {
                    obj.insert("persistent_mode".to_owned(), json!(true));
                }
            }
            let created = client.call("session.create", create_params).await?;
            let sid = created
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| CliError::Usage("session.create missing session_id".to_owned()))?;
            SessionId::from(sid)
        }
    };

    let scope = EventScope::Session(session_id.clone());
    let (_ack, mut event_rx) = client.subscribe(scope, None).await?;

    let mode: PromptMode = args.mode.into();
    let prompt_fut = client.call(
        "session.prompt",
        json!({
            "session_id": session_id,
            "text": args.prompt,
            "mode": mode,
            "wait": true,
        }),
    );
    tokio::pin!(prompt_fut);

    let mut printed_text = false;
    let mut ends_with_newline = true;

    let response = loop {
        tokio::select! {
            res = &mut prompt_fut => break res,
            maybe_env = event_rx.recv() => {
                if let Some(env) = maybe_env {
                    render_run_event(&env, args.json, &mut printed_text, &mut ends_with_newline);
                }
            }
        }
    };

    // Drain any buffered events already queued before the prompt response frame arrived.
    while let Ok(env) = event_rx.try_recv() {
        render_run_event(&env, args.json, &mut printed_text, &mut ends_with_newline);
    }

    let result = response?;
    if args.json {
        println!("{}", serde_json::to_string(&result)?);
    } else if printed_text && !ends_with_newline {
        println!();
    }
    let _ = io::stdout().flush();
    Ok(())
}

fn render_run_event(
    env: &epsilon_proto::EventEnvelope,
    json_mode: bool,
    printed_text: &mut bool,
    ends_with_newline: &mut bool,
) {
    if json_mode {
        if let Ok(line) = serde_json::to_string(env) {
            println!("{line}");
            let _ = io::stdout().flush();
        }
        return;
    }

    match &env.event {
        DaemonEvent::TurnTextDelta { delta, .. } => {
            print!("{delta}");
            let _ = io::stdout().flush();
            *printed_text = true;
            *ends_with_newline = delta.ends_with('\n');
        }
        DaemonEvent::BashOutputChunk { channel, chunk, .. } => match channel {
            StreamChannel::Stdout => {
                print!("{chunk}");
                let _ = io::stdout().flush();
                *printed_text = true;
                *ends_with_newline = chunk.ends_with('\n');
            }
            StreamChannel::Stderr => {
                eprint!("{chunk}");
                let _ = io::stderr().flush();
            }
        },
        DaemonEvent::TurnError { message, .. } => {
            eprintln!("turn error: {message}");
            let _ = io::stderr().flush();
        }
        _ => {}
    }
}

// -----------------------------------------------------------------------------
// Swarm commands
// -----------------------------------------------------------------------------

async fn run_swarm_command(client: &RpcClient, is_remote: bool, args: SwarmArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        SwarmCommands::Create {
            title,
            repo,
            project,
            id,
            model,
            gemini_tools,
            persistent,
            stall_timeout_ms,
        } => {
            let base_repo_path = if is_remote {
                let remote_repo = repo.as_deref().ok_or_else(|| {
                    CliError::Usage(
                        "`epsilon --ssh <host> swarm create` requires an explicit remote `--repo <path>`"
                            .to_owned(),
                    )
                })?;
                remote_repo.to_string_lossy().into_owned()
            } else {
                resolve_local_workspace(repo.as_deref())?
            };
            let mut params = json!({
                "title": title,
                "base_repo_path": base_repo_path,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(proj) = project {
                    obj.insert("project".to_owned(), Value::String(proj));
                }
                if let Some(swid) = id {
                    obj.insert("swarm_id".to_owned(), Value::String(swid));
                }
                if let Some(m) = model {
                    obj.insert("coordinator_model".to_owned(), Value::String(m));
                }
                gemini_tools.insert_enabled_into(obj, false);
                if let Some(shared_cache) = gemini_tools.cached_content {
                    obj.insert(
                        "shared_cached_content".to_owned(),
                        Value::String(shared_cache),
                    );
                }
                if persistent {
                    obj.insert("persistent_mode".to_owned(), json!(true));
                }
                if let Some(ms) = stall_timeout_ms {
                    obj.insert("stall_timeout_ms".to_owned(), json!(ms));
                }
            }
            let val = client.call("swarm.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(roster) = val
                .get("roster")
                .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok())
            {
                println!(
                    "created swarm {} ({}) repo={}",
                    roster.swarm_id, roster.title, roster.base_repo_path
                );
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::List { project } => {
            let mut params = serde_json::Map::new();
            if let Some(proj) = project {
                params.insert("project".to_owned(), Value::String(proj));
            }
            let val = client.call("swarm.list", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let swarms: Vec<SwarmRoster> = val
                    .get("swarms")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if swarms.is_empty() {
                    println!("no swarms");
                } else {
                    for roster in swarms {
                        let proj_suffix = roster
                            .project
                            .as_ref()
                            .map(|p| format!("\tproject={p}"))
                            .unwrap_or_default();
                        println!(
                            "{}\t{}\tmembers={}\trepo={}{proj_suffix}",
                            roster.swarm_id,
                            roster.title,
                            roster.members.len(),
                            roster.base_repo_path
                        );
                    }
                }
            }
        }
        SwarmCommands::Tree { swarm } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let val = client
                .call("swarm.tree", json!({ "swarm_id": swarm_id }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(tree) = val
                .get("tree")
                .and_then(|v| serde_json::from_value::<SwarmTreeNode>(v.clone()).ok())
            {
                print!("{}", format_swarm_tree(&tree));
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::Status { swarm } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let val = client
                .call("swarm.status", json!({ "swarm_id": swarm_id }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(roster) = val
                .get("roster")
                .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok())
            {
                let last_seq = val
                    .get("last_board_seq")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let shared_cache_suffix = val
                    .get("shared_cached_content")
                    .and_then(Value::as_str)
                    .map(|c| format!(" shared_cache={c}"))
                    .unwrap_or_default();
                println!(
                    "swarm {} ({}) board_seq={}{shared_cache_suffix}",
                    roster.swarm_id, roster.title, last_seq
                );
                for member in roster.members.values() {
                    let branch = member.branch.as_deref().unwrap_or("-");
                    println!(
                        "  {:<16} {:<8} model={} mode={:?} branch={} session={}",
                        member.name,
                        member_state_str(member.state),
                        member.model.model,
                        member.workspace_mode,
                        branch,
                        member.session_id
                    );
                }
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::Add {
            name,
            swarm,
            workspace,
            workspace_dir,
            fork,
            model,
            gemini_tools,
            no_cached_content,
            persistent,
            shard,
            brief,
            brief_file,
            no_start,
            requester,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let requester_name = resolve_requester(requester);
            let brief_text = read_optional_text_or_file(brief, brief_file.as_deref())?;
            let ws_mode: WorkspaceMode = workspace.into();
            let resolved_workspace_dir = match workspace_dir {
                None => None,
                Some(dir) => {
                    if workspace != CliWorkspaceMode::Inherit {
                        return Err(CliError::Usage(
                            "`--workspace-dir` is only allowed with `--workspace inherit`"
                                .to_owned(),
                        ));
                    }
                    let resolved = if is_remote {
                        dir.to_string_lossy().into_owned()
                    } else {
                        resolve_local_workspace(Some(&dir))?
                    };
                    Some(resolved)
                }
            };
            let mut params = json!({
                "swarm_id": swarm_id,
                "requester": requester_name,
                "name": name,
                "workspace_mode": ws_mode,
                "start": !no_start,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(dir) = resolved_workspace_dir {
                    obj.insert("workspace_dir".to_owned(), Value::String(dir));
                }
                if let Some(src) = fork {
                    obj.insert("fork_from_member".to_owned(), Value::String(src));
                }
                if let Some(m) = model {
                    obj.insert("model".to_owned(), Value::String(m));
                }
                gemini_tools.insert_enabled_into(obj, true);
                if no_cached_content {
                    obj.insert("cached_content".to_owned(), Value::Null);
                }
                if persistent {
                    obj.insert("persistent_mode".to_owned(), json!(true));
                }
                if let Some(n) = shard {
                    obj.insert("shards".to_owned(), json!(n));
                }
                if let Some(b) = brief_text {
                    obj.insert("brief".to_owned(), Value::String(b));
                }
            }
            let val = client.call("swarm.add", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let members: Vec<SwarmMember> = val
                    .get("members")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                for m in members {
                    println!(
                        "added worker {} state={} session={} workspace={}",
                        m.name,
                        member_state_str(m.state),
                        m.session_id,
                        m.workspace_path
                    );
                }
            }
        }
        SwarmCommands::Model {
            name,
            model,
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
            swarm,
            requester,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let requester_name = resolve_requester(requester);
            let gs = bool_toggle_pair(google_search, no_google_search);
            let uc = bool_toggle_pair(url_context, no_url_context);
            let ce = bool_toggle_pair(code_execution, no_code_execution);
            let pm = bool_toggle_pair(persistent, no_persistent);
            if model.is_none()
                && gs.is_none()
                && uc.is_none()
                && ce.is_none()
                && pm.is_none()
                && cached_content.is_none()
                && !clear_cached_content
            {
                return Err(CliError::Usage(
                    "`epsilon swarm model` requires a model identifier or at least one tool/cache/persistent flag"
                        .to_owned(),
                ));
            }
            let mut params = json!({
                "swarm_id": swarm_id,
                "requester": requester_name,
                "member": name,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(m) = model {
                    obj.insert("model".to_owned(), Value::String(m));
                }
                if let Some(v) = gs {
                    obj.insert("google_search".to_owned(), json!(v));
                }
                if let Some(v) = uc {
                    obj.insert("url_context".to_owned(), json!(v));
                }
                if let Some(v) = ce {
                    obj.insert("code_execution".to_owned(), json!(v));
                }
                if let Some(v) = pm {
                    obj.insert("persistent_mode".to_owned(), json!(v));
                }
                if clear_cached_content {
                    obj.insert("cached_content".to_owned(), Value::Null);
                } else if let Some(c) = cached_content {
                    obj.insert("cached_content".to_owned(), Value::String(c));
                }
            }
            let val = client.call("swarm.model", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(member) = val
                .get("member")
                .and_then(|v| serde_json::from_value::<SwarmMember>(v.clone()).ok())
            {
                println!(
                    "updated {} model -> {} (search={} url_context={} code_exec={} cache={})",
                    member.name,
                    member.model.model,
                    member.model.google_search,
                    member.model.url_context,
                    member.model.code_execution,
                    member.model.cached_content.as_deref().unwrap_or("-"),
                );
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::Kill {
            name,
            swarm,
            recursive,
            force,
            requester,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let requester_name = resolve_requester(requester);
            let mut params = json!({
                "swarm_id": swarm_id,
                "requester": requester_name,
                "member": name,
                "force": force,
            });
            if recursive && let Some(obj) = params.as_object_mut() {
                obj.insert("recursive".to_owned(), json!(true));
            }
            let val = client.call("swarm.kill", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(killed_list) = val
                .get("killed_members")
                .and_then(|v| serde_json::from_value::<Vec<SwarmMember>>(v.clone()).ok())
            {
                for member in killed_list {
                    println!(
                        "killed worker {} (session {})",
                        member.name, member.session_id
                    );
                }
            } else if let Some(member) = val
                .get("member")
                .and_then(|v| serde_json::from_value::<SwarmMember>(v.clone()).ok())
            {
                println!(
                    "killed worker {} (session {})",
                    member.name, member.session_id
                );
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

/// Format a [`SwarmTreeNode`] hierarchy as a deterministic ASCII tree showing depth, state,
/// model, workspace mode, branch, and session ID (`[D45]`, ADR 0014).
pub fn format_swarm_tree(root: &SwarmTreeNode) -> String {
    fn render_node(
        node: &SwarmTreeNode,
        prefix: &str,
        is_root: bool,
        is_last: bool,
        out: &mut String,
    ) {
        let connector = if is_root {
            ""
        } else if is_last {
            "`-- "
        } else {
            "|-- "
        };
        let branch = node.branch.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "{prefix}{connector}{} [{}] depth={} model={} mode={:?} branch={} session={}\n",
            node.name,
            member_state_str(node.state),
            node.depth,
            node.model,
            node.workspace_mode,
            branch,
            node.session_id
        ));
        let child_prefix = if is_root {
            String::new()
        } else if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}|   ")
        };
        let len = node.children.len();
        for (idx, child) in node.children.iter().enumerate() {
            render_node(child, &child_prefix, false, idx + 1 == len, out);
        }
    }

    let mut out = String::new();
    render_node(root, "", true, true, &mut out);
    out
}

// -----------------------------------------------------------------------------
// Project commands (ADR 0014, [D58], [D62])
// -----------------------------------------------------------------------------

async fn run_project_command(
    client: &RpcClient,
    is_remote: bool,
    args: ProjectArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        ProjectCommands::Create {
            slug,
            repo,
            title,
            model,
            max_tokens,
            max_prompt_tokens,
            max_output_tokens,
            mcp_config,
            skills_paths,
        } => {
            let repo_path = if is_remote {
                repo.to_string_lossy().into_owned()
            } else {
                resolve_local_workspace(Some(repo.as_path()))?
            };
            let mut params = json!({
                "slug": slug,
                "repo_path": repo_path,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(t) = title {
                    obj.insert("title".to_owned(), Value::String(t));
                }
                if let Some(m) = model {
                    obj.insert("default_model".to_owned(), Value::String(m));
                }
                if let Some(v) = max_tokens {
                    obj.insert("max_total_tokens".to_owned(), json!(v));
                }
                if let Some(v) = max_prompt_tokens {
                    obj.insert("max_prompt_tokens".to_owned(), json!(v));
                }
                if let Some(v) = max_output_tokens {
                    obj.insert("max_output_tokens".to_owned(), json!(v));
                }
                if let Some(mcp) = mcp_config {
                    obj.insert("mcp_config_path".to_owned(), Value::String(mcp));
                }
                if !skills_paths.is_empty() {
                    obj.insert("skills_paths".to_owned(), json!(skills_paths));
                }
            }
            let val = client.call("project.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!(
                    "created project {} ({}) repo={}",
                    proj.slug, proj.title, proj.repo_path
                );
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::List => {
            let val = client.call("project.list", json!({})).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let projects: Vec<ProjectRecord> = val
                    .get("projects")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if projects.is_empty() {
                    println!("no projects");
                } else {
                    for proj in projects {
                        let model = proj
                            .default_model
                            .as_ref()
                            .map(|m| m.model.as_str())
                            .unwrap_or("-");
                        let budget = proj
                            .token_budget
                            .as_ref()
                            .map(|b| {
                                format!(
                                    "{}/{}",
                                    b.spent_total_tokens,
                                    b.max_total_tokens
                                        .map(|m| m.to_string())
                                        .unwrap_or_else(|| "inf".to_owned())
                                )
                            })
                            .unwrap_or_else(|| "-".to_owned());
                        println!(
                            "{}\t{}\tmodel={}\ttokens={}\trepo={}",
                            proj.slug, proj.title, model, budget, proj.repo_path
                        );
                    }
                }
            }
        }
        ProjectCommands::Show { slug } => {
            let val = client.call("project.get", json!({ "slug": slug })).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!("project {} ({})", proj.slug, proj.title);
                println!("  repo:  {}", proj.repo_path);
                if let Some(ref model) = proj.default_model {
                    println!("  model: {}", model.model);
                }
                if let Some(ref budget) = proj.token_budget {
                    println!(
                        "  token_budget: spent_total={} max_total={:?} spent_prompt={} max_prompt={:?} spent_output={} max_output={:?}",
                        budget.spent_total_tokens,
                        budget.max_total_tokens,
                        budget.spent_prompt_tokens,
                        budget.max_prompt_tokens,
                        budget.spent_output_tokens,
                        budget.max_output_tokens
                    );
                }
                if let Some(ref mcp) = proj.mcp_config_path {
                    println!("  mcp_config: {mcp}");
                }
                if !proj.skills_paths.is_empty() {
                    println!("  skills_paths: {}", proj.skills_paths.join(", "));
                }
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::Delete { slug } => {
            let val = client
                .call("project.delete", json!({ "slug": slug }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!("deleted project {}", proj.slug);
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// User Agent commands (ADR 0014, [D56], [D57])
// -----------------------------------------------------------------------------

async fn run_user_agent_command(client: &RpcClient, args: UserAgentArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        UserAgentCommands::Init { server, model } => {
            let mut params = json!({ "server_id": server });
            if let Some(m) = model
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("model".to_owned(), Value::String(m));
            }
            let val = client.call("user_agent.init", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(rec) = val
                .get("user_agent")
                .and_then(|v| serde_json::from_value::<UserAgentRecord>(v.clone()).ok())
            {
                let UserAgentPlacement::Pinned { server_id } = &rec.placement;
                println!(
                    "initialized user-agent session={} server={} epoch={} model={}",
                    rec.session_id, server_id, rec.epoch, rec.model.model
                );
            } else {
                print_json(&val)?;
            }
        }
        UserAgentCommands::Status => {
            let val = client.call("user_agent.status", json!({})).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(rec) = val
                .get("user_agent")
                .and_then(|v| serde_json::from_value::<UserAgentRecord>(v.clone()).ok())
            {
                let UserAgentPlacement::Pinned { server_id } = &rec.placement;
                println!(
                    "user-agent session={} placement=pinned({}) epoch={} model={} home={}",
                    rec.session_id, server_id, rec.epoch, rec.model.model, rec.home_dir
                );
            } else {
                println!("user-agent not initialized");
            }
        }
        UserAgentCommands::Migrate {
            server,
            expected_epoch,
        } => {
            let val = client
                .call(
                    "user_agent.migrate",
                    json!({
                        "server_id": server,
                        "expected_epoch": expected_epoch,
                    }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(rec) = val
                .get("user_agent")
                .and_then(|v| serde_json::from_value::<UserAgentRecord>(v.clone()).ok())
            {
                let UserAgentPlacement::Pinned { server_id } = &rec.placement;
                println!(
                    "migrated user-agent -> server={} epoch={}",
                    server_id, rec.epoch
                );
            } else {
                print_json(&val)?;
            }
        }
        UserAgentCommands::Ask {
            expected_epoch,
            prompt,
        } => {
            let text = prompt.join(" ");
            if text.trim().is_empty() {
                return Err(CliError::Usage("prompt must not be empty".to_owned()));
            }
            let mut params = json!({
                "prompt": text,
                "wait": true,
            });
            if let Some(ep) = expected_epoch
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("expected_epoch".to_owned(), json!(ep));
            }
            let val = client.call("user_agent.prompt", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(reply) = val.get("reply").and_then(Value::as_str) {
                println!("{reply}");
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Board commands
// -----------------------------------------------------------------------------

async fn run_board_command(client: &RpcClient, args: BoardArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        BoardCommands::Post {
            swarm,
            from,
            to,
            urgent,
            file,
            message,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let sender = from
                .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
                .unwrap_or_else(|| "user".to_owned());

            let inline = if message.is_empty() {
                None
            } else {
                Some(message.join(" "))
            };
            let body = match read_optional_text_or_file(inline, file.as_deref())? {
                Some(text) if !text.trim().is_empty() => text,
                _ => {
                    return Err(CliError::Usage(
                        "`epsilon board post` requires a non-empty message or `--file <path|->`"
                            .to_owned(),
                    ));
                }
            };

            let mut params = json!({
                "swarm_id": swarm_id,
                "from": sender,
                "body": body,
                "urgent": urgent,
            });
            if !to.is_empty()
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("to".to_owned(), json!(to));
            }

            let val = client.call("board.post", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(msg) = val
                .get("message")
                .and_then(|v| serde_json::from_value::<BoardMessage>(v.clone()).ok())
            {
                println!("#{} from @{} posted", msg.seq, msg.from);
            } else {
                print_json(&val)?;
            }
        }
        BoardCommands::Tail {
            swarm,
            since,
            limit,
        } => {
            if limit == Some(0) {
                return Err(CliError::Usage(
                    "`--limit` / `-n` must be greater than 0".to_owned(),
                ));
            }
            let swarm_id = resolve_swarm_id(swarm)?;
            let mut params = json!({ "swarm_id": swarm_id });
            if let Some(seq) = since
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("since_seq".to_owned(), json!(seq));
            }
            let mut val = client.call("board.tail", params).await?;
            if let Some(n) = limit
                && let Some(arr) = val.get_mut("messages").and_then(Value::as_array_mut)
                && arr.len() > n
            {
                let drop_count = arr.len() - n;
                arr.drain(..drop_count);
            }
            if json_out {
                print_json(&val)?;
            } else {
                let messages: Vec<BoardMessage> = val
                    .get("messages")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                for msg in messages {
                    println!("#{} [{}] {}", msg.seq, msg.from, msg.body);
                }
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Task commands
// -----------------------------------------------------------------------------

/// Maximum visible character width for `task.command` in `epsilon task list`.
const TASK_LIST_COMMAND_MAX_CHARS: usize = 80;

/// Maximum byte window read from the end of a task log file for `epsilon task status --tail`.
const TASK_STATUS_TAIL_MAX_BYTES: usize = 256 * 1024;

fn format_task_command_preview(command: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut iter = command
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c });
    for c in iter.by_ref().take(max_chars) {
        out.push(c);
    }
    if iter.next().is_some() {
        if max_chars <= 3 {
            return ".".repeat(max_chars);
        }
        let truncated: String = out.chars().take(max_chars - 3).collect();
        format!("{truncated}...")
    } else {
        out
    }
}

fn read_bounded_tail_lines(
    path: &Path,
    num_lines: usize,
    max_bytes: usize,
) -> CliResult<Option<Vec<String>>> {
    if num_lines == 0 || max_bytes == 0 {
        return Ok(Some(Vec::new()));
    }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CliError::Io(err)),
    };
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "task log '{}' must be a regular file",
            path.display()
        )));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CliError::Io(err)),
    };

    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(CliError::Usage(format!(
            "task log '{}' must be a regular file",
            path.display()
        )));
    }

    let file_len = fmeta.len();
    let start_offset = file_len.saturating_sub(max_bytes as u64);
    if start_offset > 0 {
        file.seek(SeekFrom::Start(start_offset))?;
    }

    let mut buf = Vec::with_capacity(
        usize::try_from(file_len.saturating_sub(start_offset))
            .unwrap_or(max_bytes)
            .min(max_bytes),
    );
    file.take(max_bytes as u64).read_to_end(&mut buf)?;

    let text = String::from_utf8_lossy(&buf);
    let slice = if start_offset > 0 {
        match text.find('\n') {
            Some(pos) => &text[pos + 1..],
            None => text.as_ref(),
        }
    } else {
        text.as_ref()
    };

    let mut lines: Vec<String> = slice.lines().map(ToOwned::to_owned).collect();
    if lines.len() > num_lines {
        let drop_count = lines.len() - num_lines;
        lines.drain(..drop_count);
    }
    Ok(Some(lines))
}

async fn run_task_command(client: &RpcClient, is_remote: bool, args: TaskArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        TaskCommands::List { session, running } => {
            let params = match session {
                Some(sid) => json!({ "session_id": sid }),
                None => json!({}),
            };
            let mut val = client.call("task.list", params).await?;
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
                            task.id,
                            task.state,
                            task.session_id,
                            format_task_command_preview(&task.command, TASK_LIST_COMMAND_MAX_CHARS)
                        );
                    }
                }
            }
        }
        TaskCommands::Status { id, tail } => {
            if tail == Some(0) {
                return Err(CliError::Usage(
                    "`--tail` must be greater than 0".to_owned(),
                ));
            }
            if is_remote && tail.is_some() {
                return Err(CliError::Usage(
                    "`epsilon --ssh <host> task status --tail` is not supported for remote log paths"
                        .to_owned(),
                ));
            }
            let mut val = client.call("task.status", json!({ "task_id": id })).await?;
            let parsed_task = val
                .get("task")
                .and_then(|v| serde_json::from_value::<TaskInfo>(v.clone()).ok());
            let tail_lines = match (
                tail,
                parsed_task.as_ref().and_then(|t| t.log_path.as_deref()),
            ) {
                (Some(n), Some(log_path)) => {
                    read_bounded_tail_lines(Path::new(log_path), n, TASK_STATUS_TAIL_MAX_BYTES)?
                }
                _ => None,
            };
            if json_out {
                if tail.is_some()
                    && let Some(obj) = val.as_object_mut()
                {
                    obj.insert(
                        "log_tail".to_owned(),
                        match tail_lines {
                            Some(lines) => json!(lines),
                            None => Value::Null,
                        },
                    );
                }
                print_json(&val)?;
            } else if let Some(task) = parsed_task {
                println!(
                    "{} state={:?} session={} cwd={} log={} cmd={}",
                    task.id,
                    task.state,
                    task.session_id,
                    task.cwd,
                    task.log_path.as_deref().unwrap_or("-"),
                    task.command
                );
                if let Some(lines) = tail_lines {
                    println!("--- log tail ({} lines) ---", lines.len());
                    for line in lines {
                        println!("{line}");
                    }
                }
            } else {
                print_json(&val)?;
            }
        }
        TaskCommands::Input { id, text } => {
            let val = client
                .call("task.input", json!({ "task_id": id, "input": text }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("sent input to task {id}");
            }
        }
        TaskCommands::Kill { id } => {
            let val = client.call("task.kill", json!({ "task_id": id })).await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("killed task {id}");
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Schedule commands
// -----------------------------------------------------------------------------

async fn run_schedule_command(client: &RpcClient, args: ScheduleArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        ScheduleCommands::Once {
            duration,
            prompt,
            session,
            cancel_on,
        } => {
            let duration_ms = parse_duration_ms(&duration)?;
            let session_id = resolve_session_id(session)?;
            let mut params = json!({
                "session_id": session_id,
                "kind": "once",
                "duration_ms": duration_ms,
                "prompt": prompt,
            });
            if let Some(cond) = cancel_on
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("cancel_on".to_owned(), Value::String(cond));
            }
            let val = client.call("schedule.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(info) = val
                .get("schedule")
                .and_then(|v| serde_json::from_value::<ScheduleInfo>(v.clone()).ok())
            {
                println!(
                    "scheduled once {} session={} duration_ms={}",
                    info.id, info.session_id, duration_ms
                );
            } else {
                print_json(&val)?;
            }
        }
        ScheduleCommands::Cron {
            expr,
            prompt,
            session,
            max_runs,
        } => {
            let session_id = resolve_session_id(session)?;
            let mut params = json!({
                "session_id": session_id,
                "kind": "cron",
                "expression": expr,
                "prompt": prompt,
            });
            if let Some(limit) = max_runs
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("max_runs".to_owned(), json!(limit));
            }
            let val = client.call("schedule.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(info) = val
                .get("schedule")
                .and_then(|v| serde_json::from_value::<ScheduleInfo>(v.clone()).ok())
            {
                println!("scheduled cron {} session={}", info.id, info.session_id);
            } else {
                print_json(&val)?;
            }
        }
        ScheduleCommands::List { session } => {
            let params = match session {
                Some(sid) => json!({ "session_id": sid }),
                None => json!({}),
            };
            let val = client.call("schedule.list", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let schedules: Vec<ScheduleInfo> = val
                    .get("schedules")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if schedules.is_empty() {
                    println!("no schedules");
                } else {
                    for s in schedules {
                        let kind_label = match &s.kind {
                            ScheduleKind::Once { fire_at_ms, .. } => {
                                format!("once@{fire_at_ms}")
                            }
                            ScheduleKind::Cron { expression, .. } => {
                                format!("cron({expression})")
                            }
                        };
                        println!(
                            "{}\t{}\tactive={}\truns={}\tsession={}\t{}",
                            s.id, kind_label, s.active, s.runs, s.session_id, s.prompt
                        );
                    }
                }
            }
        }
        ScheduleCommands::Cancel { id } => {
            let val = client
                .call("schedule.cancel", json!({ "schedule_id": id }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("cancelled schedule {id}");
            }
        }
    }
    Ok(())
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

// -----------------------------------------------------------------------------
// MCP commands
// -----------------------------------------------------------------------------

async fn run_mcp_command(client: &RpcClient, is_remote: bool, args: McpArgs) -> CliResult<()> {
    let workspace_path = resolve_mcp_workspace_path(is_remote, args.cwd.as_deref())?;

    match args.command {
        McpCommands::Servers { json: json_out } => {
            let mut params = json!({});
            if let Some(ws) = workspace_path
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("workspace_path".to_owned(), Value::String(ws));
            }
            let val = client.call("mcp.servers", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let servers: Vec<McpServerInfo> = val
                    .get("servers")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if servers.is_empty() {
                    println!("no MCP servers configured");
                } else {
                    for s in servers {
                        println!(
                            "{}\t{:?}\t{:?}\t{}",
                            s.name, s.transport, s.health, s.description
                        );
                    }
                }
            }
        }
        McpCommands::Tools {
            server,
            filter,
            json: json_out,
        } => {
            let mut params = json!({ "server": server });
            if let Some(obj) = params.as_object_mut() {
                if let Some(f) = filter {
                    obj.insert("filter".to_owned(), Value::String(f));
                }
                if let Some(ws) = workspace_path {
                    obj.insert("workspace_path".to_owned(), Value::String(ws));
                }
            }
            let val = client.call("mcp.tools", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let tools: Vec<McpToolInfo> = val
                    .get("tools")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if tools.is_empty() {
                    println!("no tools found");
                } else {
                    for tool in tools {
                        println!("{}\t{}", tool.name, tool.description);
                    }
                }
            }
        }
        McpCommands::Call { server, tool, json } => {
            let arguments = parse_mcp_call_arguments(json.as_deref())?;
            let mut params = json!({
                "server": server,
                "tool": tool,
                "arguments": arguments,
            });
            if let Some(ws) = workspace_path
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("workspace_path".to_owned(), Value::String(ws));
            }
            let val = client.call("mcp.call", params).await?;
            if let Some(call_res) = val
                .get("result")
                .and_then(|v| serde_json::from_value::<McpCallResult>(v.clone()).ok())
            {
                print_json(&serde_json::to_value(&call_res)?)?;
                if call_res.is_error {
                    return Err(CliError::McpToolError {
                        server: call_res.server,
                        tool: call_res.tool,
                        message: call_res.content.to_string(),
                    });
                }
            } else {
                print_json(&val)?;
            }
        }
        McpCommands::Restart {
            server,
            json: json_out,
        } => {
            let mut params = json!({ "server": server });
            if let Some(ws) = workspace_path
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("workspace_path".to_owned(), Value::String(ws));
            }
            let val = client.call("mcp.restart", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(info) = val
                .get("server")
                .and_then(|v| serde_json::from_value::<McpServerInfo>(v.clone()).ok())
            {
                println!(
                    "restarted MCP server {} (health: {:?})",
                    info.name, info.health
                );
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

fn parse_mcp_call_arguments(raw_arg: Option<&str>) -> CliResult<Value> {
    let json_text = match raw_arg {
        Some("-") => read_stdin_to_string()?,
        Some(text) => text.to_owned(),
        None => {
            if !io::stdin().is_terminal() {
                let piped = read_stdin_to_string()?;
                if piped.trim().is_empty() {
                    return Ok(json!({}));
                }
                piped
            } else {
                return Ok(json!({}));
            }
        }
    };
    let parsed: Value = serde_json::from_str(json_text.trim())?;
    Ok(parsed)
}

// -----------------------------------------------------------------------------
// Session tools command (`epsilon session tools`)
// -----------------------------------------------------------------------------

async fn run_session_command(client: &RpcClient, args: SessionArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        SessionCommands::Tools {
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
            let session_id = resolve_session_id(session)?;
            let gs = bool_toggle_pair(google_search, no_google_search);
            let uc = bool_toggle_pair(url_context, no_url_context);
            let ce = bool_toggle_pair(code_execution, no_code_execution);
            let pm = bool_toggle_pair(persistent, no_persistent);

            let has_mutation = gs.is_some()
                || uc.is_some()
                || ce.is_some()
                || pm.is_some()
                || cached_content.is_some()
                || clear_cached_content;

            if !has_mutation {
                let opened = client
                    .call("session.open", json!({ "session_id": session_id }))
                    .await?;
                if json_out {
                    print_json(&json!({
                        "session_id": session_id,
                        "model": opened.get("session").and_then(|s| s.get("model")).cloned().unwrap_or(Value::Null),
                    }))?;
                } else if let Some(model) = opened
                    .get("session")
                    .and_then(|s| s.get("model"))
                    .cloned()
                    .and_then(|v| serde_json::from_value::<ModelConfig>(v).ok())
                {
                    println!(
                        "session {} model={} search={} url_context={} code_exec={} cache={}",
                        session_id,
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

            let mut params = json!({ "session_id": session_id });
            if let Some(obj) = params.as_object_mut() {
                if let Some(v) = gs {
                    obj.insert("google_search".to_owned(), json!(v));
                }
                if let Some(v) = uc {
                    obj.insert("url_context".to_owned(), json!(v));
                }
                if let Some(v) = ce {
                    obj.insert("code_execution".to_owned(), json!(v));
                }
                if let Some(v) = pm {
                    obj.insert("persistent_mode".to_owned(), json!(v));
                }
                if clear_cached_content {
                    obj.insert("cached_content".to_owned(), Value::Null);
                } else if let Some(c) = cached_content {
                    obj.insert("cached_content".to_owned(), Value::String(c));
                }
            }

            let val = client.call("session.set_tools", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(model) = val
                .get("model")
                .cloned()
                .and_then(|v| serde_json::from_value::<ModelConfig>(v).ok())
            {
                println!(
                    "updated session {} model={} search={} url_context={} code_exec={} cache={}",
                    session_id,
                    model.model,
                    model.google_search,
                    model.url_context,
                    model.code_execution,
                    model.cached_content.as_deref().unwrap_or("-"),
                );
            } else {
                print_json(&val)?;
            }
        }
        SessionCommands::Compact {
            session,
            keep_recent,
            summary,
            focus,
        } => {
            let session_id = resolve_session_id(session)?;
            let mut params = json!({
                "session_id": session_id,
                "keep_recent": keep_recent.unwrap_or(epsilon_daemon::DEFAULT_COMPACT_KEEP_RECENT),
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(text) = summary {
                    obj.insert("summary".to_owned(), Value::String(text));
                }
                if let Some(focus_text) = focus {
                    obj.insert("focus".to_owned(), Value::String(focus_text));
                }
            }
            let val = client.call("session.compact", params).await?;
            if json_out {
                print_json(&val)?;
            } else if val.get("deferred").and_then(Value::as_bool) == Some(true) {
                println!(
                    "session {} compaction deferred until current turn yields",
                    session_id
                );
            } else if val.get("noop").and_then(Value::as_bool) == Some(true) {
                println!(
                    "session {} compaction skipped (no additional entries beyond keep-recent)",
                    session_id
                );
            } else if let Some(entry_id) = val
                .get("compaction")
                .or_else(|| val.get("entry"))
                .and_then(|e| e.get("id"))
                .and_then(Value::as_str)
            {
                println!("compacted session {} entry={}", session_id, entry_id);
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Gemini CachedContent commands (`epsilon cache`)
// -----------------------------------------------------------------------------

/// Cumulative inline/file/stdin byte cap for `epsilon cache create` so JSON-escaped RPC frames
/// remain safely below the daemon's 16 MiB `MAX_FRAME_BYTES` limit (`PR-08`).
const MAX_CACHE_CREATE_INLINE_BYTES: usize = 12 * 1024 * 1024;

fn read_bounded_utf8_reader<R: Read>(
    reader: R,
    remaining: usize,
    source_label: &str,
    max_total_bytes: usize,
) -> CliResult<String> {
    let limit = (remaining as u64).saturating_add(1);
    let mut buf = Vec::new();
    reader.take(limit).read_to_end(&mut buf)?;
    if buf.len() > remaining {
        return Err(CliError::Usage(format!(
            "{source_label} exceeded remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)"
        )));
    }
    String::from_utf8(buf)
        .map_err(|err| CliError::Usage(format!("{source_label} is not valid UTF-8: {err}")))
}

fn read_bounded_regular_utf8_file(
    path: &Path,
    remaining: usize,
    flag_name: &str,
    max_total_bytes: usize,
) -> CliResult<String> {
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CliError::Usage(format!(
            "{flag_name} path must not be empty"
        )));
    }

    // 1. Stat before opening (follows symlinks cleanly) so FIFOs, sockets, devices, directories,
    //    and oversized files fail closed without ever invoking `open(2)`.
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() > remaining as u64 {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' ({} bytes) exceeds remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    // 2. Open with O_NONBLOCK on Unix so even a TOCTOU swap to a FIFO/device never blocks `open(2)`.
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;

    // 3. Re-verify via fstat on the opened descriptor before reading.
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' must be a regular file",
            path.display()
        )));
    }
    if fmeta.len() > remaining as u64 {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' ({} bytes) exceeds remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)",
            path.display(),
            fmeta.len()
        )));
    }

    // 4. Read strictly bounded bytes and validate UTF-8.
    let limit = (remaining as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(
        usize::try_from(fmeta.len())
            .unwrap_or(remaining)
            .min(remaining),
    );
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > remaining {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' exceeded remaining cache create payload budget ({remaining} of {max_total_bytes} bytes) while reading",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|err| {
        CliError::Usage(format!(
            "{flag_name} '{}' is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

fn load_cache_create_payloads<R: Read>(
    system: Option<String>,
    system_file: Option<&str>,
    files: &[PathBuf],
    texts: &[String],
    max_total_bytes: usize,
    stdin_reader: R,
) -> CliResult<(Option<String>, Vec<Value>)> {
    let mut remaining = max_total_bytes;

    let system_instruction = if let Some(path) = system_file {
        if path.trim().is_empty() {
            return Err(CliError::Usage(
                "--system-file path must not be empty".to_owned(),
            ));
        }
        let text = if path == "-" {
            read_bounded_utf8_reader(stdin_reader, remaining, "--system-file -", max_total_bytes)?
        } else {
            read_bounded_regular_utf8_file(
                Path::new(path),
                remaining,
                "--system-file",
                max_total_bytes,
            )?
        };
        remaining -= text.len();
        Some(text)
    } else if let Some(text) = system {
        if text.len() > remaining {
            return Err(CliError::Usage(format!(
                "--system ({} bytes) exceeds remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)",
                text.len()
            )));
        }
        remaining -= text.len();
        Some(text)
    } else {
        None
    };

    let mut contents: Vec<Value> = Vec::with_capacity(files.len() + texts.len());
    for path in files {
        let text = read_bounded_regular_utf8_file(path, remaining, "--file", max_total_bytes)?;
        remaining -= text.len();
        contents.push(Value::String(text));
    }
    for text in texts {
        if text.len() > remaining {
            return Err(CliError::Usage(format!(
                "--text ({} bytes) exceeds remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)",
                text.len()
            )));
        }
        remaining -= text.len();
        contents.push(Value::String(text.clone()));
    }

    Ok((system_instruction, contents))
}

async fn run_cache_command(client: &RpcClient, args: CacheArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        CacheCommands::Create {
            model,
            ttl,
            expire_time,
            display_name,
            system_file,
            system,
            files,
            texts,
        } => {
            let (system_instruction, contents) = load_cache_create_payloads(
                system,
                system_file.as_deref(),
                &files,
                &texts,
                MAX_CACHE_CREATE_INLINE_BYTES,
                io::stdin(),
            )?;

            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(m) = model {
                    obj.insert("model".to_owned(), Value::String(m));
                }
                if let Some(t) = ttl {
                    obj.insert("ttl".to_owned(), Value::String(t));
                }
                if let Some(exp) = expire_time {
                    obj.insert("expire_time".to_owned(), Value::String(exp));
                }
                if let Some(name) = display_name {
                    obj.insert("display_name".to_owned(), Value::String(name));
                }
                if let Some(sys) = system_instruction {
                    obj.insert("system_instruction".to_owned(), Value::String(sys));
                }
                if !contents.is_empty() {
                    obj.insert("contents".to_owned(), Value::Array(contents));
                }
            }

            let val = client.call("gemini.cache.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_cached_content_summary("created cache", &val);
            }
        }
        CacheCommands::Get { name } => {
            let val = client
                .call("gemini.cache.get", json!({ "name": name }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_cached_content_summary("cache", &val);
            }
        }
        CacheCommands::List {
            page_size,
            page_token,
        } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(ps) = page_size {
                    obj.insert("page_size".to_owned(), json!(ps));
                }
                if let Some(pt) = page_token {
                    obj.insert("page_token".to_owned(), Value::String(pt));
                }
            }
            let val = client.call("gemini.cache.list", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let items = val
                    .get("cachedContents")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if items.is_empty() {
                    println!("no cached contents");
                } else {
                    for item in &items {
                        let name = item.get("name").and_then(Value::as_str).unwrap_or("-");
                        let display = item
                            .get("displayName")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let model = item.get("model").and_then(Value::as_str).unwrap_or("-");
                        let expire = item
                            .get("expireTime")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let tokens = item
                            .get("usageMetadata")
                            .and_then(|u| u.get("totalTokenCount"))
                            .and_then(Value::as_u64)
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "-".to_owned());
                        println!("{name}	{display}	model={model}	tokens={tokens}	expires={expire}");
                    }
                }
            }
        }
        CacheCommands::Ttl { name, ttl } => {
            let val = client
                .call(
                    "gemini.cache.update_ttl",
                    json!({ "name": name, "ttl": ttl }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_cached_content_summary("updated cache", &val);
            }
        }
        CacheCommands::Delete { name } => {
            let val = client
                .call("gemini.cache.delete", json!({ "name": name }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("deleted cache {name}");
            }
        }
    }
    Ok(())
}

fn print_cached_content_summary(prefix: &str, val: &Value) {
    let name = val.get("name").and_then(Value::as_str).unwrap_or("-");
    let model = val.get("model").and_then(Value::as_str).unwrap_or("-");
    let display = val
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let expire = val.get("expireTime").and_then(Value::as_str).unwrap_or("-");
    let tokens = val
        .get("usageMetadata")
        .and_then(|u| u.get("totalTokenCount"))
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".to_owned());
    println!("{prefix} {name} display={display} model={model} tokens={tokens} expires={expire}");
}

// -----------------------------------------------------------------------------
// Gemini File API commands (`epsilon file`)
// -----------------------------------------------------------------------------

async fn run_file_command(client: &RpcClient, is_remote: bool, args: FileArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        FileCommands::Upload {
            path,
            mime_type,
            display_name,
        } => {
            let resolved_path = if is_remote {
                path.to_string_lossy().into_owned()
            } else {
                let candidate = if path.is_absolute() {
                    path
                } else {
                    std::env::current_dir()?.join(path)
                };
                fs::canonicalize(&candidate)
                    .unwrap_or(candidate)
                    .to_string_lossy()
                    .into_owned()
            };
            let mut params = json!({ "path": resolved_path });
            if let Some(obj) = params.as_object_mut() {
                if let Some(mime) = mime_type {
                    obj.insert("mime_type".to_owned(), Value::String(mime));
                }
                if let Some(name) = display_name {
                    obj.insert("display_name".to_owned(), Value::String(name));
                }
            }
            let val = client.call("gemini.file.upload", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_gemini_file_summary("uploaded file", &val);
            }
        }
        FileCommands::Get { name } => {
            let val = client
                .call("gemini.file.get", json!({ "name": name }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_gemini_file_summary("file", &val);
            }
        }
        FileCommands::List {
            page_size,
            page_token,
        } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(ps) = page_size {
                    obj.insert("page_size".to_owned(), json!(ps));
                }
                if let Some(pt) = page_token {
                    obj.insert("page_token".to_owned(), Value::String(pt));
                }
            }
            let val = client.call("gemini.file.list", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let files = val
                    .get("files")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if files.is_empty() {
                    println!("no uploaded files");
                } else {
                    for file in &files {
                        let name = file.get("name").and_then(Value::as_str).unwrap_or("-");
                        let display = file
                            .get("displayName")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let mime = file.get("mimeType").and_then(Value::as_str).unwrap_or("-");
                        let size = file
                            .get("sizeBytes")
                            .and_then(|v| {
                                v.as_str()
                                    .map(ToOwned::to_owned)
                                    .or_else(|| v.as_u64().map(|n| n.to_string()))
                            })
                            .unwrap_or_else(|| "-".to_owned());
                        let state = file.get("state").and_then(Value::as_str).unwrap_or("-");
                        let uri = file.get("uri").and_then(Value::as_str).unwrap_or("-");
                        println!("{name}	{display}	{mime}	bytes={size}	state={state}	uri={uri}");
                    }
                }
            }
        }
        FileCommands::Delete { name } => {
            let val = client
                .call("gemini.file.delete", json!({ "name": name }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("deleted file {name}");
            }
        }
    }
    Ok(())
}

fn print_gemini_file_summary(prefix: &str, val: &Value) {
    let name = val.get("name").and_then(Value::as_str).unwrap_or("-");
    let display = val
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let mime = val.get("mimeType").and_then(Value::as_str).unwrap_or("-");
    let state = val.get("state").and_then(Value::as_str).unwrap_or("-");
    let uri = val.get("uri").and_then(Value::as_str).unwrap_or("-");
    println!("{prefix} {name} display={display} mime={mime} state={state} uri={uri}");
}

// -----------------------------------------------------------------------------
// Gemini Model Discovery command (`epsilon models`)
// -----------------------------------------------------------------------------

async fn run_models_command(client: &RpcClient, args: ModelsArgs) -> CliResult<()> {
    let val = client.call("models.list", json!({})).await?;
    if args.json {
        print_json(&val)?;
        return Ok(());
    }

    let models = val
        .get("models")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if models.is_empty() {
        println!("no models found");
        return Ok(());
    }

    println!(
        "{:<36} {:<30} {:>10} {:>10} {:<8}",
        "MODEL", "DISPLAY NAME", "INPUT", "OUTPUT", "THINKING"
    );
    for model in &models {
        let raw_name = model.get("name").and_then(Value::as_str).unwrap_or("-");
        let short_id = raw_name.strip_prefix("models/").unwrap_or(raw_name);
        let display = model
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let input_limit = model
            .get("inputTokenLimit")
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let output_limit = model
            .get("outputTokenLimit")
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let thinking = match model.get("thinking").and_then(Value::as_bool) {
            Some(true) => "yes",
            Some(false) => "no",
            None => "-",
        };
        println!(
            "{:<36} {:<30} {:>10} {:>10} {:<8}",
            short_id, display, input_limit, output_limit, thinking
        );
    }
    Ok(())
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
// Deterministic atomic `epsilon patch`
// -----------------------------------------------------------------------------

fn run_patch_command(args: PatchArgs) -> CliResult<()> {
    let reports = match (args.stdin, args.file) {
        (true, _) | (false, None) => {
            let raw = read_stdin_to_string()?;
            let edits = JsonPatchSpec::parse_json(&raw)?;
            apply_edits(&edits)?
        }
        (false, Some(file)) => {
            let old = match (args.old, args.old_file) {
                (Some(text), None) => text,
                (None, Some(path)) => fs::read_to_string(&path)?,
                _ => {
                    return Err(CliError::Usage(
                        "`epsilon patch --file <path>` requires `--old <text>` or `--old-file <path>`"
                            .to_owned(),
                    ));
                }
            };
            let new = match (args.new, args.new_file) {
                (Some(text), None) => text,
                (None, Some(path)) => fs::read_to_string(&path)?,
                _ => {
                    return Err(CliError::Usage(
                        "`epsilon patch --file <path>` requires `--new <text>` or `--new-file <path>`"
                            .to_owned(),
                    ));
                }
            };
            let report = apply_single_edit(&FileEdit {
                file,
                old,
                new,
                replace_all: args.replace_all,
            })?;
            vec![report]
        }
    };

    if args.json {
        print_json(&json!({ "patched": reports }))?;
    } else {
        for r in reports {
            println!(
                "patched {} ({} replacement{})",
                r.file.display(),
                r.replacements,
                if r.replacements == 1 { "" } else { "s" }
            );
        }
    }
    Ok(())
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

fn non_empty_env_string(var: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn read_optional_text_or_file(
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

fn member_state_str(state: epsilon_proto::MemberState) -> &'static str {
    match state {
        epsilon_proto::MemberState::Working => "working",
        epsilon_proto::MemberState::Waiting => "waiting",
        epsilon_proto::MemberState::Stopped => "stopped",
        epsilon_proto::MemberState::Killed => "killed",
    }
}

// -----------------------------------------------------------------------------
// Transport-Layered File Transfer (`epsilon cp`) & Peer Git Sync (`epsilon git-sync`)
// (`[D61]`, `PR-08`, ADR 0016)
// -----------------------------------------------------------------------------

static CLI_TRANSFER_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_cli_transfer_seq() -> u64 {
    CLI_TRANSFER_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn resolve_chunk_size(explicit: Option<usize>) -> CliResult<usize> {
    let size = explicit.unwrap_or(DEFAULT_TRANSFER_CHUNK_BYTES);
    if size == 0 || size > MAX_TRANSFER_CHUNK_BYTES {
        return Err(CliError::Usage(format!(
            "`--chunk-size` must be between 1 and {MAX_TRANSFER_CHUNK_BYTES} bytes, got {size}"
        )));
    }
    Ok(size)
}

/// FIFO-safe, bounded regular-file reader for `epsilon cp` uploads and git bundles (`PR-08`).
fn read_bounded_regular_bytes(path: &Path, max_bytes: u64, label: &str) -> CliResult<Vec<u8>> {
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CliError::Usage(format!("{label} path must not be empty")));
    }

    // 1. Pre-stat before open(2) so FIFOs, directories, sockets, devices, and oversized files fail
    //    closed without blocking on open(2).
    let pre_meta = fs::metadata(path)?;
    if !pre_meta.is_file() {
        return Err(CliError::Usage(format!(
            "{label} '{}' must be a regular file (directories, FIFOs, sockets, and devices are rejected)",
            path.display()
        )));
    }
    if pre_meta.len() > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} '{}' ({} bytes) exceeds maximum transfer size ({max_bytes} bytes)",
            path.display(),
            pre_meta.len()
        )));
    }

    // 2. Open with O_NONBLOCK on Unix so a TOCTOU swap to a FIFO/device never blocks open(2).
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;

    // 3. Re-verify via fstat on the open descriptor.
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(CliError::Usage(format!(
            "{label} '{}' must be a regular file",
            path.display()
        )));
    }
    if fmeta.len() > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} '{}' ({} bytes) exceeds maximum transfer size ({max_bytes} bytes)",
            path.display(),
            fmeta.len()
        )));
    }

    // 4. Read strictly bounded bytes so a concurrently growing file cannot exceed `max_bytes`.
    let cap = usize::try_from(fmeta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap.min(1024 * 1024));
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} '{}' exceeded maximum transfer size ({max_bytes} bytes) while reading",
            path.display()
        )));
    }
    Ok(buf)
}

/// Atomically write verified download bytes to a local destination path via temp file + rename.
fn write_local_file_atomic(dst: &Path, payload: &[u8]) -> CliResult<()> {
    if dst.as_os_str().is_empty() || dst.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CliError::Usage(
            "local destination path must not be empty".to_owned(),
        ));
    }
    if dst.to_str().is_some_and(|s| s.ends_with('/')) {
        return Err(CliError::Usage(format!(
            "local destination '{}' must be a file path, not a directory",
            dst.display()
        )));
    }

    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite symlink destination '{}'",
                    dst.display()
                )));
            }
            if !meta.is_file() {
                return Err(CliError::Usage(format!(
                    "local destination '{}' exists and is not a regular file",
                    dst.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    } else if !parent.is_dir() {
        return Err(CliError::Usage(format!(
            "local destination parent '{}' is not a directory",
            parent.display()
        )));
    }

    let tmp_path = parent.join(format!(
        ".epsilon-cp-{}-{}.tmp",
        std::process::id(),
        next_cli_transfer_seq()
    ));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = open_opts.open(&tmp_path)?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(payload)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    Ok(())
}

async fn resolve_transfer_workspace(
    client: &RpcClient,
    is_remote: bool,
    explicit: Option<&str>,
) -> CliResult<String> {
    if let Some(ws) = explicit {
        if ws.trim().is_empty() || ws.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CliError::Usage(
                "`--workspace` must be non-empty and contain no control characters".to_owned(),
            ));
        }
        if is_remote {
            return Ok(ws.to_owned());
        }
        let path = Path::new(ws);
        if path.is_relative() {
            return Ok(std::env::current_dir()?
                .join(path)
                .to_string_lossy()
                .into_owned());
        }
        return Ok(ws.to_owned());
    }

    if is_remote {
        let info = client.call("daemon.info", json!({})).await?;
        let home_dir = info
            .get("home_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CliError::Usage(
                    "remote daemon.info did not provide home_dir; pass explicit `--workspace <REMOTE_WS>`"
                        .to_owned(),
                )
            })?;
        Ok(home_dir.to_owned())
    } else {
        Ok(std::env::current_dir()?.to_string_lossy().into_owned())
    }
}

struct TransferUploadSummary {
    transfer_id: String,
    total_bytes: u64,
    sha256_hex: String,
    chunks: usize,
}

async fn upload_bytes_chunked(
    client: &RpcClient,
    workspace: &str,
    rel_path: &str,
    bytes: &[u8],
    chunk_size: usize,
) -> CliResult<TransferUploadSummary> {
    let transfer_id = format!(
        "xfer-put-{}-{}",
        std::process::id(),
        next_cli_transfer_seq()
    );
    let (header, chunks) =
        chunk_file_for_transfer(transfer_id.clone(), rel_path, bytes, chunk_size)
            .map_err(|err| CliError::Usage(err.to_string()))?;

    client
        .call(
            "transfer.begin",
            json!({
                "workspace": workspace,
                "header": header,
            }),
        )
        .await?;

    let total_chunks = chunks.len();
    let mut final_resp = Value::Null;
    for chunk in chunks {
        match client
            .call(
                "transfer.chunk",
                json!({
                    "transfer_id": transfer_id,
                    "chunk": chunk,
                }),
            )
            .await
        {
            Ok(resp) => final_resp = resp,
            Err(err) => {
                let _ = client
                    .call("transfer.abort", json!({ "transfer_id": transfer_id }))
                    .await;
                return Err(CliError::Rpc(err));
            }
        }
    }

    let complete = final_resp
        .get("complete")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let remote_sha = final_resp
        .get("sha256_hex")
        .and_then(Value::as_str)
        .unwrap_or("");
    let remote_total = final_resp
        .get("total_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    if !complete
        || remote_total != header.total_bytes
        || !constant_time_eq(remote_sha.as_bytes(), header.sha256_hex.as_bytes())
    {
        return Err(CliError::Usage(format!(
            "daemon transfer '{transfer_id}' completion verification failed"
        )));
    }

    Ok(TransferUploadSummary {
        transfer_id,
        total_bytes: header.total_bytes,
        sha256_hex: header.sha256_hex,
        chunks: total_chunks,
    })
}

struct TransferDownloadSummary {
    payload: Vec<u8>,
    total_bytes: u64,
    sha256_hex: String,
    chunks: usize,
}

async fn download_bytes_chunked(
    client: &RpcClient,
    workspace: &str,
    rel_path: &str,
    chunk_size: usize,
) -> CliResult<TransferDownloadSummary> {
    let transfer_id = format!(
        "xfer-get-{}-{}",
        std::process::id(),
        next_cli_transfer_seq()
    );
    let mut offset: u64 = 0;
    let mut receiver: Option<FileTransferReceiver> = None;
    let mut chunks_received: usize = 0;

    loop {
        let resp = client
            .call(
                "transfer.get",
                json!({
                    "workspace": workspace,
                    "rel_path": rel_path,
                    "offset": offset,
                    "chunk_size": chunk_size,
                    "transfer_id": transfer_id,
                }),
            )
            .await?;

        let header: FileTransferHeader =
            serde_json::from_value(resp.get("header").cloned().ok_or_else(|| {
                CliError::Usage("transfer.get response missing 'header'".to_owned())
            })?)?;
        let chunk: FileTransferChunk =
            serde_json::from_value(resp.get("chunk").cloned().ok_or_else(|| {
                CliError::Usage("transfer.get response missing 'chunk'".to_owned())
            })?)?;

        if header.rel_path != rel_path {
            return Err(CliError::Usage(format!(
                "transfer.get header rel_path '{}' does not match requested '{rel_path}'",
                header.rel_path
            )));
        }

        let rx = match receiver.as_mut() {
            Some(existing) => {
                if existing.header().total_bytes != header.total_bytes
                    || !constant_time_eq(
                        existing.header().sha256_hex.as_bytes(),
                        header.sha256_hex.as_bytes(),
                    )
                {
                    return Err(CliError::Usage(format!(
                        "remote file '{rel_path}' changed during chunked download (header digest/size mismatch)"
                    )));
                }
                existing
            }
            None => {
                let initialized = FileTransferReceiver::new(header, DEFAULT_MAX_TRANSFER_BYTES)
                    .map_err(|err| CliError::Usage(err.to_string()))?;
                receiver.insert(initialized)
            }
        };

        let done = rx
            .push_chunk(&chunk)
            .map_err(|err| CliError::Usage(err.to_string()))?;
        chunks_received += 1;
        if done {
            break;
        }
        offset = rx.received_bytes();
    }

    let rx =
        receiver.ok_or_else(|| CliError::Usage("transfer.get produced no chunks".to_owned()))?;
    let total_bytes = rx.header().total_bytes;
    let sha256_hex = rx.header().sha256_hex.clone();
    let payload = rx
        .finish()
        .map_err(|err| CliError::Usage(err.to_string()))?;

    Ok(TransferDownloadSummary {
        payload,
        total_bytes,
        sha256_hex,
        chunks: chunks_received,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum CpDirection<'a> {
    Upload {
        local_src: &'a Path,
        remote_rel: &'a str,
    },
    Download {
        remote_rel: &'a str,
        local_dst: &'a Path,
    },
}

fn parse_cp_endpoints<'a>(src: &'a str, dst: &'a str) -> CliResult<CpDirection<'a>> {
    match (src.strip_prefix("remote:"), dst.strip_prefix("remote:")) {
        (Some(_), Some(_)) => Err(CliError::Usage(
            "`epsilon cp` requires exactly one `remote:<rel_path>` endpoint (both SRC and DST are remote:)"
                .to_owned(),
        )),
        (None, None) => Err(CliError::Usage(
            "`epsilon cp` requires exactly one `remote:<rel_path>` endpoint (use `remote:<rel_path>` on SRC or DST)"
                .to_owned(),
        )),
        (None, Some(remote_rel)) => {
            validate_transfer_rel_path(remote_rel)
                .map_err(|err| CliError::Usage(err.to_string()))?;
            Ok(CpDirection::Upload {
                local_src: Path::new(src),
                remote_rel,
            })
        }
        (Some(remote_rel), None) => {
            validate_transfer_rel_path(remote_rel)
                .map_err(|err| CliError::Usage(err.to_string()))?;
            Ok(CpDirection::Download {
                remote_rel,
                local_dst: Path::new(dst),
            })
        }
    }
}

async fn run_cp_command(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: CpArgs,
) -> CliResult<()> {
    let chunk_size = resolve_chunk_size(args.chunk_size)?;
    let direction = parse_cp_endpoints(&args.src, &args.dst)?;

    // Fail closed on invalid local input BEFORE connecting to the daemon or spawning SSH.
    let upload_bytes = match direction {
        CpDirection::Upload { local_src, .. } => Some(read_bounded_regular_bytes(
            local_src,
            DEFAULT_MAX_TRANSFER_BYTES,
            "source file",
        )?),
        CpDirection::Download { local_dst, .. } => {
            if local_dst.as_os_str().is_empty()
                || local_dst
                    .to_str()
                    .is_some_and(|s| s.trim().is_empty() || s.ends_with('/'))
            {
                return Err(CliError::Usage(format!(
                    "local destination '{}' must be a regular file path",
                    local_dst.display()
                )));
            }
            if let Ok(meta) = fs::symlink_metadata(local_dst)
                && (meta.file_type().is_symlink() || !meta.is_file())
            {
                return Err(CliError::Usage(format!(
                    "local destination '{}' must not be a symlink, directory, or special file",
                    local_dst.display()
                )));
            }
            None
        }
    };

    let is_remote = ssh_host.is_some();
    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let workspace =
        resolve_transfer_workspace(conn.client(), is_remote, args.workspace.as_deref()).await?;

    match direction {
        CpDirection::Upload {
            local_src,
            remote_rel,
        } => {
            let bytes = upload_bytes.expect("upload bytes pre-validated");
            let summary =
                upload_bytes_chunked(conn.client(), &workspace, remote_rel, &bytes, chunk_size)
                    .await?;
            if args.json {
                print_json(&json!({
                    "direction": "upload",
                    "transfer_id": summary.transfer_id,
                    "workspace": workspace,
                    "local_path": local_src.to_string_lossy(),
                    "rel_path": remote_rel,
                    "total_bytes": summary.total_bytes,
                    "sha256_hex": summary.sha256_hex,
                    "chunks": summary.chunks,
                }))?;
            } else {
                println!(
                    "Uploaded {} -> remote:{remote_rel} ({} bytes, {} chunk(s), sha256={})",
                    local_src.display(),
                    summary.total_bytes,
                    summary.chunks,
                    summary.sha256_hex
                );
            }
        }
        CpDirection::Download {
            remote_rel,
            local_dst,
        } => {
            let summary =
                download_bytes_chunked(conn.client(), &workspace, remote_rel, chunk_size).await?;
            write_local_file_atomic(local_dst, &summary.payload)?;
            if args.json {
                print_json(&json!({
                    "direction": "download",
                    "workspace": workspace,
                    "rel_path": remote_rel,
                    "local_path": local_dst.to_string_lossy(),
                    "total_bytes": summary.total_bytes,
                    "sha256_hex": summary.sha256_hex,
                    "chunks": summary.chunks,
                }))?;
            } else {
                println!(
                    "Downloaded remote:{remote_rel} -> {} ({} bytes, {} chunk(s), sha256={})",
                    local_dst.display(),
                    summary.total_bytes,
                    summary.chunks,
                    summary.sha256_hex
                );
            }
        }
    }

    Ok(())
}

async fn run_local_git(repo_dir: &Path, args: &[&str]) -> CliResult<std::process::Output> {
    tokio::process::Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(CliError::Io)
}

fn parse_single_local_bundle_head(stdout: &[u8]) -> CliResult<(String, String)> {
    let text = std::str::from_utf8(stdout)
        .map_err(|err| CliError::Usage(format!("git bundle list-heads non-UTF-8 output: {err}")))?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 1 {
        return Err(CliError::Usage(format!(
            "git bundle must contain exactly 1 ref head, found {}",
            lines.len()
        )));
    }
    let mut parts = lines[0].split_whitespace();
    let oid = parts
        .next()
        .ok_or_else(|| CliError::Usage("malformed git bundle head (missing OID)".to_owned()))?;
    let refname = parts
        .next()
        .ok_or_else(|| CliError::Usage("malformed git bundle head (missing refname)".to_owned()))?;
    if parts.next().is_some() {
        return Err(CliError::Usage(
            "malformed git bundle head (unexpected extra columns)".to_owned(),
        ));
    }
    if !(oid.len() == 40 || oid.len() == 64)
        || !oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CliError::Usage(format!(
            "invalid commit OID '{oid}' in git bundle"
        )));
    }
    validate_git_ref(refname).map_err(|err| CliError::Usage(err.message))?;
    if refname != "HEAD" && !refname.starts_with("refs/") {
        return Err(CliError::Usage(format!(
            "invalid git bundle head refname '{refname}': must be 'HEAD' or start with 'refs/'"
        )));
    }
    Ok((oid.to_owned(), refname.to_owned()))
}

async fn ensure_local_git_repo(repo_dir: &Path) -> CliResult<()> {
    if !repo_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "local repository '{}' is not an existing directory",
            repo_dir.display()
        )));
    }
    let out = run_local_git(repo_dir, &["rev-parse", "--git-dir"]).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(CliError::Usage(format!(
            "local path '{}' is not a git repository: {stderr}",
            repo_dir.display()
        )));
    }
    Ok(())
}

async fn run_git_sync_command(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: GitSyncArgs,
) -> CliResult<()> {
    let is_remote = ssh_host.is_some();

    match args.command {
        GitSyncCommands::Push {
            git_ref,
            workspace,
            branch,
            repo,
            chunk_size,
            json,
        } => {
            validate_git_ref(&git_ref).map_err(|err| CliError::Usage(err.message))?;
            let chunk_size = resolve_chunk_size(chunk_size)?;
            let local_repo = match repo {
                Some(dir) => dir,
                None => std::env::current_dir()?,
            };
            ensure_local_git_repo(&local_repo).await?;

            let target_branch = match branch {
                Some(explicit) => normalize_and_validate_git_branch(&explicit)
                    .map_err(|err| CliError::Usage(err.message))?,
                None if git_ref == "HEAD" => {
                    let sym = run_local_git(&local_repo, &["symbolic-ref", "--short", "HEAD"]).await?;
                    if !sym.status.success() {
                        return Err(CliError::Usage(
                            "detached HEAD requires explicit `--branch <TARGET_BRANCH>` for `epsilon git-sync push HEAD`"
                                .to_owned(),
                        ));
                    }
                    let branch_str = String::from_utf8_lossy(&sym.stdout).trim().to_owned();
                    normalize_and_validate_git_branch(&branch_str)
                        .map_err(|err| CliError::Usage(err.message))?
                }
                None => normalize_and_validate_git_branch(&git_ref).map_err(|_| {
                    CliError::Usage(format!(
                        "ref '{git_ref}' cannot be mapped to a branch automatically; pass `--branch <TARGET_BRANCH>`"
                    ))
                })?,
            };

            // 1. Create temp git bundle locally.
            let tmp_dir = tempfile::tempdir()?;
            let local_bundle = tmp_dir.path().join("push.bundle");
            let bundle_str = local_bundle
                .to_str()
                .ok_or_else(|| CliError::Usage("temp bundle path is not valid UTF-8".to_owned()))?;
            let create_out =
                run_local_git(&local_repo, &["bundle", "create", bundle_str, &git_ref]).await?;
            if !create_out.status.success() {
                let stderr = String::from_utf8_lossy(&create_out.stderr)
                    .trim()
                    .to_owned();
                return Err(CliError::Usage(format!(
                    "git bundle create failed for '{git_ref}': {stderr}"
                )));
            }
            let bundle_bytes = read_bounded_regular_bytes(
                &local_bundle,
                DEFAULT_MAX_TRANSFER_BYTES,
                "git bundle",
            )?;

            // 2. Connect & upload staging bundle via verified chunked transfer layer.
            let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
            let remote_ws =
                resolve_transfer_workspace(conn.client(), is_remote, workspace.as_deref()).await?;
            let staging_rel = format!(
                "{GIT_SYNC_STAGING_DIR}/push-{}-{}.bundle",
                std::process::id(),
                next_cli_transfer_seq()
            );
            let upload = upload_bytes_chunked(
                conn.client(),
                &remote_ws,
                &staging_rel,
                &bundle_bytes,
                chunk_size,
            )
            .await?;

            // 3. Verify, fetch into target branch, and remove staging bundle on the daemon.
            let apply_resp = conn
                .client()
                .call(
                    "git.bundle_apply",
                    json!({
                        "workspace": remote_ws,
                        "bundle_rel_path": staging_rel,
                        "target_branch": target_branch,
                    }),
                )
                .await?;

            if json {
                print_json(&json!({
                    "direction": "push",
                    "workspace": remote_ws,
                    "git_ref": git_ref,
                    "target_branch": target_branch,
                    "commit": apply_resp.get("commit").cloned().unwrap_or(Value::Null),
                    "bundle_bytes": upload.total_bytes,
                    "sha256_hex": upload.sha256_hex,
                    "chunks": upload.chunks,
                    "cleaned_up": apply_resp.get("cleaned_up").and_then(Value::as_bool).unwrap_or(true),
                }))?;
            } else {
                let commit = apply_resp
                    .get("commit")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                println!(
                    "Synced {git_ref} ({commit}) -> {remote_ws} branch '{target_branch}' ({} bytes, {} chunk(s))",
                    upload.total_bytes, upload.chunks
                );
            }
        }
        GitSyncCommands::Pull {
            git_ref,
            workspace,
            branch,
            repo,
            chunk_size,
            json,
        } => {
            validate_git_ref(&git_ref).map_err(|err| CliError::Usage(err.message))?;
            let explicit_branch = match branch {
                Some(b) => Some(
                    normalize_and_validate_git_branch(&b)
                        .map_err(|err| CliError::Usage(err.message))?,
                ),
                None => None,
            };
            let chunk_size = resolve_chunk_size(chunk_size)?;
            let local_repo = match repo {
                Some(dir) => dir,
                None => std::env::current_dir()?,
            };
            ensure_local_git_repo(&local_repo).await?;

            let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
            let remote_ws =
                resolve_transfer_workspace(conn.client(), is_remote, workspace.as_deref()).await?;

            // 1. Create staging bundle on target daemon workspace.
            let created = conn
                .client()
                .call(
                    "git.bundle_create",
                    json!({
                        "workspace": remote_ws,
                        "git_ref": git_ref,
                    }),
                )
                .await?;
            let bundle_rel_path = created
                .get("bundle_rel_path")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CliError::Usage(
                        "git.bundle_create response missing 'bundle_rel_path'".to_owned(),
                    )
                })?
                .to_owned();
            let expected_sha = created
                .get("sha256_hex")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            // 2. Download via verified chunked transfer, ALWAYS cleaning up the remote staging
            //    bundle afterwards (even if download fails partway).
            let download_res =
                download_bytes_chunked(conn.client(), &remote_ws, &bundle_rel_path, chunk_size)
                    .await;
            let _ = conn
                .client()
                .call(
                    "git.bundle_cleanup",
                    json!({
                        "workspace": remote_ws,
                        "bundle_rel_path": bundle_rel_path,
                    }),
                )
                .await;
            let download = download_res?;

            if !expected_sha.is_empty()
                && !constant_time_eq(download.sha256_hex.as_bytes(), expected_sha.as_bytes())
            {
                return Err(CliError::Usage(
                    "downloaded git bundle SHA-256 does not match daemon git.bundle_create digest"
                        .to_owned(),
                ));
            }

            // 3. Write to local temp file, verify with `git bundle verify`, and fetch locally.
            let tmp_dir = tempfile::tempdir()?;
            let local_bundle = tmp_dir.path().join("pull.bundle");
            write_local_file_atomic(&local_bundle, &download.payload)?;
            let bundle_str = local_bundle
                .to_str()
                .ok_or_else(|| CliError::Usage("temp bundle path is not valid UTF-8".to_owned()))?;

            let verify_out = run_local_git(&local_repo, &["bundle", "verify", bundle_str]).await?;
            if !verify_out.status.success() {
                let stderr = String::from_utf8_lossy(&verify_out.stderr)
                    .trim()
                    .to_owned();
                return Err(CliError::Usage(format!(
                    "local git bundle verify failed: {stderr}"
                )));
            }

            let heads_out =
                run_local_git(&local_repo, &["bundle", "list-heads", bundle_str]).await?;
            if !heads_out.status.success() {
                let stderr = String::from_utf8_lossy(&heads_out.stderr).trim().to_owned();
                return Err(CliError::Usage(format!(
                    "local git bundle list-heads failed: {stderr}"
                )));
            }
            let (commit_oid, source_ref) = parse_single_local_bundle_head(&heads_out.stdout)?;

            let (refspec, target_label) = if let Some(local_branch) = explicit_branch {
                (
                    format!("{source_ref}:refs/heads/{local_branch}"),
                    format!("refs/heads/{local_branch}"),
                )
            } else if let Some(branch_name) = source_ref.strip_prefix("refs/heads/") {
                let validated = normalize_and_validate_git_branch(branch_name)
                    .map_err(|err| CliError::Usage(err.message))?;
                (
                    format!("{source_ref}:refs/heads/{validated}"),
                    format!("refs/heads/{validated}"),
                )
            } else {
                (source_ref.clone(), "FETCH_HEAD".to_owned())
            };

            let fetch_out = run_local_git(
                &local_repo,
                &["fetch", "--no-tags", "--", bundle_str, &refspec],
            )
            .await?;
            if !fetch_out.status.success() {
                let stderr = String::from_utf8_lossy(&fetch_out.stderr).trim().to_owned();
                return Err(CliError::Usage(format!(
                    "local git fetch from bundle failed: {stderr}"
                )));
            }

            if json {
                print_json(&json!({
                    "direction": "pull",
                    "workspace": remote_ws,
                    "git_ref": git_ref,
                    "source_ref": source_ref,
                    "target_ref": target_label,
                    "commit": commit_oid,
                    "bundle_bytes": download.total_bytes,
                    "sha256_hex": download.sha256_hex,
                    "chunks": download.chunks,
                    "cleaned_up": true,
                }))?;
            } else {
                println!(
                    "Pulled {git_ref} ({commit_oid}) from {remote_ws} -> {target_label} ({} bytes, {} chunk(s))",
                    download.total_bytes, download.chunks
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_ms_handles_ms_humantime_and_rejects_invalid() {
        assert_eq!(parse_duration_ms("5000").unwrap(), 5_000);
        assert_eq!(parse_duration_ms("250ms").unwrap(), 250);
        assert_eq!(parse_duration_ms("10s").unwrap(), 10_000);
        assert_eq!(parse_duration_ms("5m").unwrap(), 300_000);
        assert_eq!(parse_duration_ms("2h").unwrap(), 7_200_000);
        assert_eq!(parse_duration_ms("1d").unwrap(), 86_400_000);
        assert_eq!(parse_duration_ms("1m30s").unwrap(), 90_000);
        assert_eq!(parse_duration_ms("1h2m3s4ms").unwrap(), 3_723_004);

        for bad in ["", "0", "0s", "-5s", "10w", "abc", "5m30", "ms"] {
            assert!(
                parse_duration_ms(bad).is_err(),
                "expected duration '{bad}' to fail closed"
            );
        }
    }

    #[test]
    fn remote_mcp_workspace_omits_local_cwd_and_preserves_explicit_remote_path() {
        assert_eq!(resolve_mcp_workspace_path(true, None).unwrap(), None);
        assert_eq!(
            resolve_mcp_workspace_path(true, Some(Path::new("rel/remote/dir"))).unwrap(),
            Some("rel/remote/dir".to_owned())
        );
        assert!(resolve_mcp_workspace_path(false, None).unwrap().is_some());
    }

    #[test]
    fn resolve_daemon_model_prefers_cli_flag_over_env_over_default() {
        assert_eq!(
            resolve_daemon_model_from(
                Some("gemini-4-neon".to_owned()),
                Some("gemini-4-carbon".to_owned()),
            ),
            Some("gemini-4-neon".to_owned())
        );
        assert_eq!(
            resolve_daemon_model_from(None, Some("gemini-4-carbon".to_owned())),
            Some("gemini-4-carbon".to_owned())
        );
        assert_eq!(resolve_daemon_model_from(None, None), None);
    }

    #[test]
    fn daemon_cli_parses_foreground_and_stop_subcommand() {
        let fg = Cli::try_parse_from(["epsilon", "daemon", "--model", "gemini-4-neon"])
            .expect("parse bare daemon");
        match fg.command {
            Some(Commands::Daemon(args)) => {
                assert_eq!(args.model.as_deref(), Some("gemini-4-neon"));
                assert!(args.action.is_none());
            }
            other => panic!("expected Daemon command, got {other:?}"),
        }

        let stop = Cli::try_parse_from(["epsilon", "--home", "/tmp/eps-home", "daemon", "stop"])
            .expect("parse daemon stop");
        assert_eq!(stop.home.as_deref(), Some(Path::new("/tmp/eps-home")));
        match stop.command {
            Some(Commands::Daemon(args)) => match args.action {
                Some(DaemonAction::Stop(stop_args)) => {
                    assert!(!stop_args.drain);
                    assert_eq!(stop_args.drain_timeout, "30s");
                    assert!(!stop_args.force);
                }
                other => panic!("expected DaemonAction::Stop, got {other:?}"),
            },
            other => panic!("expected Daemon Stop command, got {other:?}"),
        }

        let stop_drain = Cli::try_parse_from([
            "epsilon",
            "daemon",
            "stop",
            "--drain",
            "--drain-timeout",
            "15s",
            "--force",
        ])
        .expect("parse daemon stop --drain");
        match stop_drain.command {
            Some(Commands::Daemon(args)) => match args.action {
                Some(DaemonAction::Stop(stop_args)) => {
                    assert!(stop_args.drain);
                    assert_eq!(stop_args.drain_timeout, "15s");
                    assert!(stop_args.force);
                }
                other => panic!("expected DaemonAction::Stop, got {other:?}"),
            },
            other => panic!("expected Daemon Stop command, got {other:?}"),
        }

        let upgrade = Cli::try_parse_from([
            "epsilon",
            "daemon",
            "upgrade",
            "--binary",
            "/tmp/new-epsilon",
            "--drain-timeout",
            "45s",
            "--force",
            "--model",
            "gpt-5.4",
            "--json",
        ])
        .expect("parse daemon upgrade");
        match upgrade.command {
            Some(Commands::Daemon(args)) => match args.action {
                Some(DaemonAction::Upgrade(u)) => {
                    assert_eq!(u.binary.as_deref(), Some(Path::new("/tmp/new-epsilon")));
                    assert_eq!(u.drain_timeout, "45s");
                    assert!(u.force);
                    assert_eq!(u.model.as_deref(), Some("gpt-5.4"));
                    assert!(u.json);
                    assert!(!u.detached);
                    assert!(!u.no_revive);
                    assert!(u.revive_session.is_none());
                    assert!(u.revive_message.is_none());
                }
                other => panic!("expected DaemonAction::Upgrade, got {other:?}"),
            },
            other => panic!("expected Daemon Upgrade command, got {other:?}"),
        }
    }

    #[test]
    fn daemon_upgrade_detached_flags_worker_roundtrip_and_self_guard() {
        // 1. Detached flags parse cleanly and `--no-revive` conflicts fail closed.
        let detached = Cli::try_parse_from([
            "epsilon",
            "daemon",
            "upgrade",
            "--detached",
            "--binary",
            "/tmp/new-epsilon",
            "--revive-session",
            "sess-123",
            "--revive-message",
            "verify-ok",
            "--json",
        ])
        .expect("parse detached upgrade");
        match detached.command {
            Some(Commands::Daemon(args)) => match args.action {
                Some(DaemonAction::Upgrade(u)) => {
                    assert!(u.detached);
                    assert!(!u.no_revive);
                    assert_eq!(u.revive_session.as_deref(), Some("sess-123"));
                    assert_eq!(u.revive_message.as_deref(), Some("verify-ok"));
                }
                other => panic!("expected DaemonAction::Upgrade, got {other:?}"),
            },
            other => panic!("expected Daemon command, got {other:?}"),
        }

        let no_revive =
            Cli::try_parse_from(["epsilon", "daemon", "upgrade", "--detached", "--no-revive"])
                .expect("parse --no-revive");
        match no_revive.command {
            Some(Commands::Daemon(args)) => match args.action {
                Some(DaemonAction::Upgrade(u)) => {
                    assert!(u.detached);
                    assert!(u.no_revive);
                }
                other => panic!("expected DaemonAction::Upgrade, got {other:?}"),
            },
            other => panic!("expected Daemon command, got {other:?}"),
        }

        assert!(
            Cli::try_parse_from([
                "epsilon",
                "daemon",
                "upgrade",
                "--detached",
                "--no-revive",
                "--revive-session",
                "sess-123",
            ])
            .is_err(),
            "--no-revive must conflict with --revive-session"
        );
        assert!(
            Cli::try_parse_from([
                "epsilon",
                "daemon",
                "upgrade",
                "--detached",
                "--no-revive",
                "--revive-message",
                "hi",
            ])
            .is_err(),
            "--no-revive must conflict with --revive-message"
        );

        // Hidden `upgrade-worker` must stay omitted from `epsilon daemon --help`.
        let mut daemon_cmd = Cli::command()
            .find_subcommand_mut("daemon")
            .expect("daemon subcommand")
            .clone();
        let help_text = daemon_cmd.render_help().to_string();
        assert!(
            !help_text.contains("upgrade-worker"),
            "hidden upgrade-worker must not appear in daemon --help: {help_text}"
        );

        // 2. `build_upgrade_worker_args` preserves explicit_home=false (omits --home) AND
        //    round-trips cleanly through `parse_cli_from` even with hyphen-prefixed revive message.
        let default_ep = DaemonEndpoints::resolve_from(None, None, None, None);
        assert!(!default_ep.explicit_home);
        let worker_args_default = build_upgrade_worker_args(
            &default_ep,
            Path::new("/usr/local/bin/epsilon"),
            "30s",
            false,
            None,
            Some("sess-abc"),
            Some("- check ~/.epsilon/logs/upgrade.log"),
            Path::new("/tmp/upgrade.log"),
        );
        assert!(
            !worker_args_default.contains(&OsString::from("--home")),
            "default home worker args must omit --home to preserve ~/.config/epsilon"
        );
        let mut argv_default = vec![OsString::from("epsilon")];
        argv_default.extend(worker_args_default);
        let parsed_default = parse_cli_from(argv_default).expect("round-trip default worker args");
        assert!(parsed_default.home.is_none());
        assert_eq!(
            parsed_default.sock.as_deref(),
            Some(default_ep.socket_path.as_path())
        );
        match parsed_default.command {
            Some(Commands::Daemon(args)) => match args.action {
                Some(DaemonAction::UpgradeWorker(w)) => {
                    assert_eq!(w.binary, PathBuf::from("/usr/local/bin/epsilon"));
                    assert_eq!(w.drain_timeout, "30s");
                    assert!(!w.force);
                    assert_eq!(w.revive_session.as_deref(), Some("sess-abc"));
                    assert_eq!(
                        w.revive_message.as_deref(),
                        Some("- check ~/.epsilon/logs/upgrade.log")
                    );
                    assert_eq!(w.log_path.as_deref(), Some(Path::new("/tmp/upgrade.log")));
                }
                other => panic!("expected DaemonAction::UpgradeWorker, got {other:?}"),
            },
            other => panic!("expected Daemon command, got {other:?}"),
        }

        let explicit_ep = DaemonEndpoints::resolve_from(
            Some(Path::new("/tmp/isolated-home")),
            None,
            Some(Path::new("/tmp/isolated-home/custom.sock")),
            None,
        );
        let worker_args_explicit = build_upgrade_worker_args(
            &explicit_ep,
            Path::new("/tmp/new-epsilon"),
            "15s",
            true,
            Some("gpt-5.4"),
            None,
            None,
            Path::new("/tmp/isolated-home/logs/upgrade.log"),
        );
        let mut argv_explicit = vec![OsString::from("epsilon")];
        argv_explicit.extend(worker_args_explicit);
        let parsed_explicit =
            parse_cli_from(argv_explicit).expect("round-trip explicit worker args");
        assert_eq!(
            parsed_explicit.home.as_deref(),
            Some(Path::new("/tmp/isolated-home"))
        );
        assert_eq!(
            parsed_explicit.sock.as_deref(),
            Some(Path::new("/tmp/isolated-home/custom.sock"))
        );
        match parsed_explicit.command {
            Some(Commands::Daemon(args)) => match args.action {
                Some(DaemonAction::UpgradeWorker(w)) => {
                    assert!(w.force);
                    assert_eq!(w.model.as_deref(), Some("gpt-5.4"));
                    assert!(w.revive_session.is_none());
                }
                other => panic!("expected DaemonAction::UpgradeWorker, got {other:?}"),
            },
            other => panic!("expected Daemon command, got {other:?}"),
        }

        // 3. Synchronous self-call guard checks across env & socket combinations.
        let default_sock = Path::new("/home/user/.epsilon/daemon.sock");
        // No EPSILON_SESSION -> never blocked.
        assert!(!is_synchronous_self_daemon_target_from(
            default_sock,
            None,
            Some(default_sock),
            None,
            default_sock,
        ));
        assert!(!is_synchronous_self_daemon_target_from(
            default_sock,
            Some("   "),
            Some(default_sock),
            None,
            default_sock,
        ));
        // EPSILON_SESSION set + EPSILON_SOCK matches target -> blocked.
        assert!(is_synchronous_self_daemon_target_from(
            Path::new("/tmp/own/daemon.sock"),
            Some("sess-self"),
            Some(Path::new("/tmp/own/daemon.sock")),
            None,
            default_sock,
        ));
        // EPSILON_SESSION set + EPSILON_SOCK points elsewhere -> allowed!
        assert!(!is_synchronous_self_daemon_target_from(
            Path::new("/tmp/other/daemon.sock"),
            Some("sess-self"),
            Some(Path::new("/tmp/own/daemon.sock")),
            None,
            default_sock,
        ));
        // EPSILON_SESSION set + EPSILON_SOCK unset + target is default ~/.epsilon/daemon.sock -> blocked!
        assert!(is_synchronous_self_daemon_target_from(
            default_sock,
            Some("sess-self"),
            None,
            None,
            default_sock,
        ));
        // EPSILON_SESSION set + EPSILON_SOCK unset + target is a different daemon -> allowed!
        assert!(!is_synchronous_self_daemon_target_from(
            Path::new("/tmp/other/daemon.sock"),
            Some("sess-self"),
            None,
            None,
            default_sock,
        ));
        // EPSILON_SESSION set + EPSILON_SOCK unset + EPSILON_HOME set -> matches EPSILON_HOME/daemon.sock.
        assert!(is_synchronous_self_daemon_target_from(
            Path::new("/tmp/custom-home/daemon.sock"),
            Some("sess-self"),
            None,
            Some(Path::new("/tmp/custom-home")),
            default_sock,
        ));

        // 4. Revive session resolution (env default for --detached, --no-revive opt-out, empty reject).
        assert_eq!(
            resolve_revive_session_from(None, false, None, true, Some("sess-env".to_owned()))
                .expect("default from env"),
            Some("sess-env".to_owned())
        );
        assert_eq!(
            resolve_revive_session_from(None, true, None, true, Some("sess-env".to_owned()))
                .expect("no-revive suppresses env default"),
            None
        );
        assert_eq!(
            resolve_revive_session_from(
                Some("sess-cli".to_owned()),
                false,
                None,
                true,
                Some("sess-env".to_owned())
            )
            .expect("cli overrides env"),
            Some("sess-cli".to_owned())
        );
        assert!(
            resolve_revive_session_from(Some("   ".to_owned()), false, None, true, None).is_err(),
            "empty --revive-session must fail closed"
        );
        assert_eq!(
            resolve_revive_session_from(None, false, None, false, Some("sess-env".to_owned()))
                .expect("synchronous does not implicitly default to env"),
            None
        );

        // 5. Timestamp and revive prompt formatting.
        assert_eq!(format_utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let wake = format_revive_prompt(
            Some(101),
            202,
            Path::new("/opt/epsilon"),
            Path::new("/home/user/.epsilon/logs/upgrade.log"),
            Some("verify-ok"),
        );
        assert_eq!(
            wake,
            "[daemon self-upgrade complete] old_pid=101 -> new_pid=202 binary=/opt/epsilon (log: /home/user/.epsilon/logs/upgrade.log)\nverify-ok"
        );
    }

    #[tokio::test]
    async fn hydrate_tui_state_sets_warning_when_model_is_unconfigured() {
        use epsilon_tui::{ChannelTransport, ConnectionStatus, TransportError};

        async fn run_hydration(model_configured: bool, auth_err: Option<&str>) -> AppState {
            let (transport, mut handle) =
                ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
            let info_payload = json!({
                "pid": 1234,
                "home_dir": "/tmp/eps",
                "socket_path": "/tmp/eps/daemon.sock",
                "model_configured": model_configured,
                "model_auth_error": auth_err,
            });
            let responder = tokio::spawn(async move {
                while let Some(call) = handle.rpc_rx.recv().await {
                    let resp = match call.method.as_str() {
                        "daemon.info" => Ok(info_payload.clone()),
                        "session.list" => Ok(json!({ "sessions": [] })),
                        "session.create" => Ok(json!({ "session_id": "sess-hydrate" })),
                        "session.open" => Ok(json!({
                            "meta": {
                                "session_id": "sess-hydrate",
                                "project_key": "proj",
                                "workspace_path": "/tmp/ws",
                                "model": { "model": "gemini-4-neon", "thinking_level": "high" },
                                "created_at_ms": 1
                            },
                            "state": "idle",
                            "entries": [],
                            "tree_entries": [],
                            "running_tasks": [],
                            "last_seq": 0,
                            "prompt_templates": []
                        })),
                        "events.subscribe" => Ok(json!({ "subscribed": true })),
                        other => Err(TransportError::Rpc {
                            code: -32601,
                            message: format!("unexpected method {other}"),
                            data: None,
                        }),
                    };
                    let _ = call.reply.send(resp);
                }
            });

            let state = hydrate_tui_state(
                &transport,
                ConnectionTarget::Local,
                Some("/tmp/ws".to_owned()),
                None,
                None,
                &GeminiToolFlags::default(),
                false,
            )
            .await
            .expect("hydrate_tui_state");
            drop(transport);
            let _ = responder.await;
            state
        }

        let unconfigured =
            run_hydration(false, Some("configuration error: GEMINI_API_KEY missing")).await;
        let msg = unconfigured
            .status_message
            .as_deref()
            .expect("expected startup warning when model_configured is false");
        assert!(msg.contains("Warning:"), "got: {msg}");
        assert!(msg.contains("GEMINI_API_KEY"), "got: {msg}");
        assert!(msg.contains("epsilon daemon stop"), "got: {msg}");

        let configured = run_hydration(true, None).await;
        assert!(
            configured.status_message.is_none(),
            "expected no startup warning when model_configured is true, got: {:?}",
            configured.status_message
        );
    }

    #[test]
    fn gemini_feature_cli_flags_and_subcommands_parse_cleanly() {
        let prompt = Cli::try_parse_from([
            "epsilon",
            "prompt",
            "--google-search",
            "--url-context",
            "--code-execution",
            "--cached-content",
            "cachedContents/c1",
            "hello",
        ])
        .expect("parse prompt alias with tool flags");
        match prompt.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.prompt, "hello");
                assert!(args.gemini_tools.google_search);
                assert!(args.gemini_tools.url_context);
                assert!(args.gemini_tools.code_execution);
                assert_eq!(
                    args.gemini_tools.cached_content.as_deref(),
                    Some("cachedContents/c1")
                );
            }
            other => panic!("expected Run command, got {other:?}"),
        }

        let tui = Cli::try_parse_from([
            "epsilon",
            "tui",
            "--google-search",
            "--cached-content",
            "cachedContents/c2",
        ])
        .expect("parse tui with tool flags");
        match tui.command {
            Some(Commands::Tui(args)) => {
                assert!(args.gemini_tools.google_search);
                assert_eq!(
                    args.gemini_tools.cached_content.as_deref(),
                    Some("cachedContents/c2")
                );
            }
            other => panic!("expected Tui command, got {other:?}"),
        }

        assert!(Cli::try_parse_from(["epsilon", "models", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "epsilon",
                "cache",
                "create",
                "--model",
                "gemini-2.5-pro",
                "--ttl",
                "3600s",
                "--display-name",
                "repo",
                "--file",
                "README.md",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "epsilon",
                "file",
                "upload",
                "diagram.png",
                "--mime-type",
                "image/png",
                "--display-name",
                "diag",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "epsilon",
                "session",
                "tools",
                "--session",
                "sess-1",
                "--google-search",
                "--no-code-execution",
            ])
            .is_ok()
        );
    }

    #[test]
    fn cache_create_payload_loader_enforces_cumulative_bounds_empty_paths_and_regular_files() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let small = tmp.path().join("small.txt");
        fs::write(&small, "123456").expect("write small");
        let sys_file = tmp.path().join("sys.txt");
        fs::write(&sys_file, "abcd").expect("write sys");

        // Exact boundary succeeds (4 + 6 + 6 = 16 bytes)
        let (sys, contents) = load_cache_create_payloads(
            None,
            Some(sys_file.to_str().unwrap()),
            std::slice::from_ref(&small),
            &["uvwxyz".to_owned()],
            16,
            io::empty(),
        )
        .expect("exact budget should succeed");
        assert_eq!(sys.as_deref(), Some("abcd"));
        assert_eq!(contents, vec![json!("123456"), json!("uvwxyz")]);

        // Cumulative over-budget across --system + --file fails closed with CliError::Usage
        let over_err = load_cache_create_payloads(
            Some("12345678901".to_owned()),
            None,
            std::slice::from_ref(&small),
            &[],
            16,
            io::empty(),
        )
        .expect_err("cumulative --system + --file over budget must fail closed");
        assert!(
            matches!(over_err, CliError::Usage(ref msg) if msg.contains("exceeds remaining cache create payload budget")),
            "unexpected err: {over_err:?}"
        );

        // Single oversized --system-file fails closed with CliError::Usage
        let big = tmp.path().join("big.txt");
        fs::write(&big, "0123456789abcdefX").expect("write big");
        let sys_big_err = load_cache_create_payloads(
            None,
            Some(big.to_str().unwrap()),
            &[],
            &[],
            16,
            io::empty(),
        )
        .expect_err("oversized --system-file must fail closed");
        assert!(
            matches!(sys_big_err, CliError::Usage(ref msg) if msg.contains("exceeds remaining cache create payload budget")),
            "unexpected err: {sys_big_err:?}"
        );

        // Bounded stdin (`--system-file -`): even an infinite reader fails closed promptly!
        let stdin_over =
            load_cache_create_payloads(None, Some("-"), &[], &[], 16, io::repeat(b'a'))
                .expect_err("oversized stdin must fail closed without reading unboundedly");
        assert!(
            matches!(stdin_over, CliError::Usage(ref msg) if msg.contains("exceeded remaining cache create payload budget")),
            "unexpected err: {stdin_over:?}"
        );

        // Valid bounded stdin succeeds
        let (stdin_sys, _) = load_cache_create_payloads(
            None,
            Some("-"),
            &[],
            &[],
            16,
            io::Cursor::new(b"hello stdin"),
        )
        .expect("bounded stdin should succeed");
        assert_eq!(stdin_sys.as_deref(), Some("hello stdin"));

        // Empty paths fail closed with CliError::Usage
        for empty in ["", "   "] {
            let err_sys = load_cache_create_payloads(None, Some(empty), &[], &[], 16, io::empty())
                .expect_err("empty --system-file must fail closed");
            assert!(
                matches!(err_sys, CliError::Usage(ref msg) if msg.contains("must not be empty")),
                "unexpected err: {err_sys:?}"
            );

            let err_file = load_cache_create_payloads(
                None,
                None,
                &[PathBuf::from(empty)],
                &[],
                16,
                io::empty(),
            )
            .expect_err("empty --file must fail closed");
            assert!(
                matches!(err_file, CliError::Usage(ref msg) if msg.contains("must not be empty")),
                "unexpected err: {err_file:?}"
            );
        }

        // Directory fails closed with CliError::Usage
        let dir_err = load_cache_create_payloads(
            None,
            None,
            &[tmp.path().to_path_buf()],
            &[],
            16,
            io::empty(),
        )
        .expect_err("directory --file must fail closed");
        assert!(
            matches!(dir_err, CliError::Usage(ref msg) if msg.contains("regular file")),
            "unexpected err: {dir_err:?}"
        );

        // Invalid UTF-8 file fails closed with CliError::Usage
        let non_utf8 = tmp.path().join("bin.dat");
        fs::write(&non_utf8, [0xFF, 0xFE, 0x00]).expect("write non-utf8");
        let utf8_err = load_cache_create_payloads(None, None, &[non_utf8], &[], 16, io::empty())
            .expect_err("non-UTF-8 --file must fail closed");
        assert!(
            matches!(utf8_err, CliError::Usage(ref msg) if msg.contains("not valid UTF-8")),
            "unexpected err: {utf8_err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_create_payload_loader_rejects_fifo_and_symlink_to_fifo_and_accepts_regular_symlink() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let fifo = tmp.path().join("cache.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).expect("CString");
        // SAFETY: c_fifo is a valid NUL-terminated path pointer for mkfifo(2).
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let fifo_link = tmp.path().join("cache-fifo-link");
        symlink(&fifo, &fifo_link).expect("symlink to fifo");

        for bad_path in [&fifo, &fifo_link] {
            let err_file = load_cache_create_payloads(
                None,
                None,
                std::slice::from_ref(bad_path),
                &[],
                1024,
                io::empty(),
            )
            .expect_err("FIFO --file must fail closed without blocking");
            assert!(
                matches!(err_file, CliError::Usage(ref msg) if msg.contains("regular file")),
                "unexpected err: {err_file:?}"
            );

            let err_sys = load_cache_create_payloads(
                None,
                Some(bad_path.to_str().unwrap()),
                &[],
                &[],
                1024,
                io::empty(),
            )
            .expect_err("FIFO --system-file must fail closed without blocking");
            assert!(
                matches!(err_sys, CliError::Usage(ref msg) if msg.contains("regular file")),
                "unexpected err: {err_sys:?}"
            );
        }

        // Symlink to regular file succeeds cleanly
        let regular = tmp.path().join("regular.txt");
        fs::write(&regular, "symlinked prefix").expect("write regular");
        let regular_link = tmp.path().join("regular-link.txt");
        symlink(&regular, &regular_link).expect("symlink to regular");

        let (_, contents) =
            load_cache_create_payloads(None, None, &[regular_link], &[], 1024, io::empty())
                .expect("symlink to regular file should succeed");
        assert_eq!(contents, vec![json!("symlinked prefix")]);
    }

    #[test]
    fn board_cli_ergonomics_tail_limit_aliases_and_hyphen_post() {
        // `board tail -n 5` and `--limit 3`
        let tail_short =
            Cli::try_parse_from(["epsilon", "board", "tail", "-n", "5", "--since", "2"])
                .expect("parse board tail -n");
        match tail_short.command {
            Some(Commands::Board(args)) => match args.command {
                BoardCommands::Tail { since, limit, .. } => {
                    assert_eq!(since, Some(2));
                    assert_eq!(limit, Some(5));
                }
                other => panic!("expected BoardCommands::Tail, got {other:?}"),
            },
            other => panic!("expected Board command, got {other:?}"),
        }

        // Subcommand aliases `read` and `list`
        for alias in ["read", "list"] {
            let parsed = Cli::try_parse_from(["epsilon", "board", alias, "--limit", "3"])
                .unwrap_or_else(|e| panic!("parse board {alias}: {e}"));
            match parsed.command {
                Some(Commands::Board(args)) => match args.command {
                    BoardCommands::Tail { limit, .. } => assert_eq!(limit, Some(3)),
                    other => panic!("expected Tail for alias {alias}, got {other:?}"),
                },
                other => panic!("expected Board command for alias {alias}, got {other:?}"),
            }
        }

        // (a) `board post --to @coordinator "- bullet 1\n- bullet 2"`
        let bullet_post = parse_cli_from([
            "epsilon",
            "board",
            "post",
            "--to",
            "@coordinator",
            "- bullet 1\n- bullet 2",
        ])
        .expect("parse board post starting with '- '");
        match bullet_post.command {
            Some(Commands::Board(args)) => match args.command {
                BoardCommands::Post { to, message, .. } => {
                    assert_eq!(to, vec!["@coordinator"]);
                    assert_eq!(message, vec!["- bullet 1\n- bullet 2"]);
                }
                other => panic!("expected BoardCommands::Post, got {other:?}"),
            },
            other => panic!("expected Board command, got {other:?}"),
        }

        // (b) `board post "- bullet" --to @coordinator --urgent`
        let bullet_then_flags = parse_cli_from([
            "epsilon",
            "board",
            "post",
            "- bullet",
            "--to",
            "@coordinator",
            "--urgent",
        ])
        .expect("parse board post with bullet before flags");
        match bullet_then_flags.command {
            Some(Commands::Board(args)) => match args.command {
                BoardCommands::Post {
                    to,
                    urgent,
                    message,
                    ..
                } => {
                    assert_eq!(to, vec!["@coordinator"]);
                    assert!(urgent);
                    assert_eq!(message, vec!["- bullet"]);
                }
                other => panic!("expected BoardCommands::Post, got {other:?}"),
            },
            other => panic!("expected Board command, got {other:?}"),
        }

        // (c) `board post "Done" --to @coordinator --urgent --from w1 --swarm other --json`
        let post_message_flags = parse_cli_from([
            "epsilon",
            "board",
            "post",
            "Done",
            "--to",
            "@coordinator",
            "--urgent",
            "--from",
            "w1",
            "--swarm",
            "other",
            "--json",
        ])
        .expect("parse all flags placed after message");
        match post_message_flags.command {
            Some(Commands::Board(args)) => {
                assert!(args.json, "--json after message must be parsed");
                match args.command {
                    BoardCommands::Post {
                        swarm,
                        from,
                        to,
                        urgent,
                        file,
                        message,
                    } => {
                        assert_eq!(swarm.as_deref(), Some("other"));
                        assert_eq!(from.as_deref(), Some("w1"));
                        assert_eq!(to, vec!["@coordinator"]);
                        assert!(urgent);
                        assert!(file.is_none());
                        assert_eq!(message, vec!["Done"]);
                    }
                    other => panic!("expected BoardCommands::Post, got {other:?}"),
                }
            }
            other => panic!("expected Board command, got {other:?}"),
        }

        // (d) `board post --urget --to @coordinator "Done"` fails closed on unknown flag
        let unknown_before = parse_cli_from([
            "epsilon",
            "board",
            "post",
            "--urget",
            "--to",
            "@coordinator",
            "Done",
        ])
        .expect_err("unknown flag --urget must fail closed");
        assert_eq!(
            unknown_before.kind(),
            clap::error::ErrorKind::UnknownArgument
        );

        let unknown_after = parse_cli_from(["epsilon", "board", "post", "Done", "--urget"])
            .expect_err("unknown flag after message must fail closed");
        assert_eq!(
            unknown_after.kind(),
            clap::error::ErrorKind::UnknownArgument
        );

        let unknown_short = parse_cli_from(["epsilon", "board", "post", "-z", "Done"])
            .expect_err("unknown short flag -z must fail closed");
        assert_eq!(
            unknown_short.kind(),
            clap::error::ErrorKind::UnknownArgument
        );

        // (e) `board post "Done" --file body.txt` fails closed (`conflicts_with = "message"`)
        let conflict = parse_cli_from(["epsilon", "board", "post", "Done", "--file", "body.txt"])
            .expect_err("message + --file must trigger conflicts_with");
        assert_eq!(conflict.kind(), clap::error::ErrorKind::ArgumentConflict);

        // (f) `board post --to @coordinator -- --literal-flag` preserves literal `--literal-flag`
        let literal_flag = parse_cli_from([
            "epsilon",
            "board",
            "post",
            "--to",
            "@coordinator",
            "--",
            "--literal-flag",
        ])
        .expect("parse literal flag after --");
        match literal_flag.command {
            Some(Commands::Board(args)) => match args.command {
                BoardCommands::Post { to, message, .. } => {
                    assert_eq!(to, vec!["@coordinator"]);
                    assert_eq!(message, vec!["--literal-flag"]);
                }
                other => panic!("expected BoardCommands::Post, got {other:?}"),
            },
            other => panic!("expected Board command, got {other:?}"),
        }

        // `board post "Done" -- "--foo"` preserves both message tokens verbatim
        let mixed_dashdash = parse_cli_from(["epsilon", "board", "post", "Done", "--", "--foo"])
            .expect("parse message before and after --");
        match mixed_dashdash.command {
            Some(Commands::Board(args)) => match args.command {
                BoardCommands::Post { message, .. } => {
                    assert_eq!(message, vec!["Done", "--foo"]);
                }
                other => panic!("expected BoardCommands::Post, got {other:?}"),
            },
            other => panic!("expected Board command, got {other:?}"),
        }

        // `board post "Done" --help` still prints help, and `---` Markdown rule parses cleanly
        let help_err = parse_cli_from(["epsilon", "board", "post", "Done", "--help"])
            .expect_err("board post --help must display help");
        assert_eq!(help_err.kind(), clap::error::ErrorKind::DisplayHelp);

        let hr_post = parse_cli_from([
            "epsilon",
            "--sock",
            "/tmp/eps.sock",
            "board",
            "--json",
            "post",
            "---\nsection\n---",
            "--to",
            "@coordinator",
        ])
        .expect("parse board post starting with ---");
        assert_eq!(hr_post.sock.as_deref(), Some(Path::new("/tmp/eps.sock")));
        match hr_post.command {
            Some(Commands::Board(args)) => {
                assert!(args.json);
                match args.command {
                    BoardCommands::Post { to, message, .. } => {
                        assert_eq!(to, vec!["@coordinator"]);
                        assert_eq!(message, vec!["---\nsection\n---"]);
                    }
                    other => panic!("expected BoardCommands::Post, got {other:?}"),
                }
            }
            other => panic!("expected Board command, got {other:?}"),
        }

        // `--file -` (stdin) still parses cleanly without being treated as inline message
        let stdin_file = parse_cli_from(["epsilon", "board", "post", "--to", "@w", "--file", "-"])
            .expect("parse --file -");
        match stdin_file.command {
            Some(Commands::Board(args)) => match args.command {
                BoardCommands::Post {
                    to, file, message, ..
                } => {
                    assert_eq!(to, vec!["@w"]);
                    assert_eq!(file.as_deref(), Some("-"));
                    assert!(message.is_empty());
                }
                other => panic!("expected BoardCommands::Post, got {other:?}"),
            },
            other => panic!("expected Board command, got {other:?}"),
        }
    }

    #[test]
    fn task_list_preview_truncation_and_cli_flags() {
        // Multi-line script flattens CR/LF to single line and truncates cleanly to 80 chars.
        assert_eq!(
            format_task_command_preview("echo a\necho b\r\necho c", 80),
            "echo a echo b  echo c"
        );
        let exact_80 = "x".repeat(80);
        assert_eq!(format_task_command_preview(&exact_80, 80), exact_80);

        let over_80 = format!("line1\n{}", "y".repeat(200));
        let preview = format_task_command_preview(&over_80, 80);
        assert_eq!(preview.chars().count(), 80);
        assert!(preview.ends_with("..."), "preview={preview:?}");
        assert!(!preview.contains('\n') && !preview.contains('\r'));

        // Multi-byte UTF-8 truncation is char-safe and never panics.
        let unicode_cmd = "😀".repeat(100);
        let unicode_preview = format_task_command_preview(&unicode_cmd, 80);
        assert_eq!(unicode_preview.chars().count(), 80);
        assert!(unicode_preview.ends_with("..."));

        // `task list --running` and `task status <id> --tail <n>` parse cleanly.
        let list_running = Cli::try_parse_from(["epsilon", "task", "list", "--running"])
            .expect("parse task list --running");
        match list_running.command {
            Some(Commands::Task(args)) => match args.command {
                TaskCommands::List { running, .. } => assert!(running),
                other => panic!("expected TaskCommands::List, got {other:?}"),
            },
            other => panic!("expected Task command, got {other:?}"),
        }

        let status_tail =
            Cli::try_parse_from(["epsilon", "task", "status", "task-1", "--tail", "15"])
                .expect("parse task status --tail");
        match status_tail.command {
            Some(Commands::Task(args)) => match args.command {
                TaskCommands::Status { id, tail } => {
                    assert_eq!(id, "task-1");
                    assert_eq!(tail, Some(15));
                }
                other => panic!("expected TaskCommands::Status, got {other:?}"),
            },
            other => panic!("expected Task command, got {other:?}"),
        }
    }

    #[test]
    fn read_bounded_tail_lines_handles_normal_large_missing_and_non_regular_files() {
        let tmp = tempfile::TempDir::new().expect("tempdir");

        // Missing file -> Ok(None)
        let missing = tmp.path().join("does-not-exist.log");
        assert_eq!(
            read_bounded_tail_lines(&missing, 5, 1024).expect("missing file"),
            None
        );

        // Normal multi-line log
        let log = tmp.path().join("task.log");
        let content: String = (1..=10).map(|i| format!("line-{i}\n")).collect();
        fs::write(&log, &content).expect("write log");
        assert_eq!(
            read_bounded_tail_lines(&log, 3, 4096).expect("tail 3"),
            Some(vec![
                "line-8".to_owned(),
                "line-9".to_owned(),
                "line-10".to_owned(),
            ])
        );
        // Requesting more lines than present returns all lines cleanly.
        assert_eq!(
            read_bounded_tail_lines(&log, 50, 4096)
                .expect("tail 50")
                .unwrap()
                .len(),
            10
        );

        // Large file exceeding max_bytes window reads only bounded tail without partial first line.
        let big = tmp.path().join("big.log");
        let big_content: String = (1..=200)
            .map(|i| format!("entry-{i:04}-payload-0123456789\n"))
            .collect();
        fs::write(&big, &big_content).expect("write big log");
        let bounded = read_bounded_tail_lines(&big, 5, 256)
            .expect("bounded tail")
            .expect("some lines");
        assert_eq!(
            bounded,
            vec![
                "entry-0196-payload-0123456789",
                "entry-0197-payload-0123456789",
                "entry-0198-payload-0123456789",
                "entry-0199-payload-0123456789",
                "entry-0200-payload-0123456789",
            ]
        );

        // Directory fails closed with CliError::Usage.
        let dir_err =
            read_bounded_tail_lines(tmp.path(), 5, 1024).expect_err("directory must fail closed");
        assert!(
            matches!(dir_err, CliError::Usage(ref msg) if msg.contains("regular file")),
            "unexpected err: {dir_err:?}"
        );
    }

    #[test]
    fn persistent_flag_parses_across_all_session_and_swarm_commands() {
        let run = Cli::try_parse_from(["epsilon", "run", "--persistent", "hello"])
            .expect("parse run --persistent");
        match run.command {
            Some(Commands::Run(args)) => assert!(args.persistent),
            other => panic!("expected Run, got {other:?}"),
        }

        let tui = Cli::try_parse_from(["epsilon", "tui", "--persistent"])
            .expect("parse tui --persistent");
        match tui.command {
            Some(Commands::Tui(args)) => assert!(args.persistent),
            other => panic!("expected Tui, got {other:?}"),
        }

        let ssh = Cli::try_parse_from(["epsilon", "ssh", "devbox", "--persistent"])
            .expect("parse ssh --persistent");
        match ssh.command {
            Some(Commands::Ssh(args)) => assert!(args.persistent),
            other => panic!("expected Ssh, got {other:?}"),
        }

        let sw_create =
            Cli::try_parse_from(["epsilon", "swarm", "create", "My Swarm", "--persistent"])
                .expect("parse swarm create --persistent");
        match sw_create.command {
            Some(Commands::Swarm(args)) => match args.command {
                SwarmCommands::Create { persistent, .. } => assert!(persistent),
                other => panic!("expected SwarmCommands::Create, got {other:?}"),
            },
            other => panic!("expected Swarm, got {other:?}"),
        }

        let sw_add = Cli::try_parse_from(["epsilon", "swarm", "add", "worker-1", "--persistent"])
            .expect("parse swarm add --persistent");
        match sw_add.command {
            Some(Commands::Swarm(args)) => match args.command {
                SwarmCommands::Add { persistent, .. } => assert!(persistent),
                other => panic!("expected SwarmCommands::Add, got {other:?}"),
            },
            other => panic!("expected Swarm, got {other:?}"),
        }

        let sw_model_on =
            Cli::try_parse_from(["epsilon", "swarm", "model", "worker-1", "--persistent"])
                .expect("parse swarm model --persistent");
        match sw_model_on.command {
            Some(Commands::Swarm(args)) => match args.command {
                SwarmCommands::Model {
                    persistent,
                    no_persistent,
                    ..
                } => {
                    assert!(persistent);
                    assert!(!no_persistent);
                }
                other => panic!("expected SwarmCommands::Model, got {other:?}"),
            },
            other => panic!("expected Swarm, got {other:?}"),
        }

        let sw_model_off =
            Cli::try_parse_from(["epsilon", "swarm", "model", "worker-1", "--no-persistent"])
                .expect("parse swarm model --no-persistent");
        match sw_model_off.command {
            Some(Commands::Swarm(args)) => match args.command {
                SwarmCommands::Model {
                    persistent,
                    no_persistent,
                    ..
                } => {
                    assert!(!persistent);
                    assert!(no_persistent);
                }
                other => panic!("expected SwarmCommands::Model, got {other:?}"),
            },
            other => panic!("expected Swarm, got {other:?}"),
        }

        // Conflicting `--persistent` and `--no-persistent` fail closed.
        assert!(
            Cli::try_parse_from([
                "epsilon",
                "swarm",
                "model",
                "worker-1",
                "--persistent",
                "--no-persistent",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "epsilon",
                "session",
                "tools",
                "--session",
                "sess-1",
                "--persistent",
                "--no-persistent",
            ])
            .is_err()
        );

        let sess_tools = Cli::try_parse_from([
            "epsilon",
            "session",
            "tools",
            "--session",
            "sess-1",
            "--no-persistent",
        ])
        .expect("parse session tools --no-persistent");
        match sess_tools.command {
            Some(Commands::Session(args)) => match args.command {
                SessionCommands::Tools {
                    persistent,
                    no_persistent,
                    ..
                } => {
                    assert!(!persistent);
                    assert!(no_persistent);
                }
                other => panic!("expected SessionCommands::Tools, got {other:?}"),
            },
            other => panic!("expected Session, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn hydrate_tui_state_forwards_persistent_mode_only_when_enabled() {
        use epsilon_tui::{ChannelTransport, ConnectionStatus, TransportError};

        async fn capture_calls(
            explicit_session: Option<&str>,
            persistent: bool,
        ) -> Vec<(String, Value)> {
            let (transport, mut handle) =
                ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
            let responder = tokio::spawn(async move {
                let mut seen = Vec::new();
                while let Some(call) = handle.rpc_rx.recv().await {
                    seen.push((call.method.clone(), call.params.clone()));
                    let resp = match call.method.as_str() {
                        "daemon.info" => Ok(json!({
                            "pid": 1234,
                            "home_dir": "/tmp/eps",
                            "socket_path": "/tmp/eps/daemon.sock",
                            "model_configured": true,
                        })),
                        "session.list" => Ok(json!({ "sessions": [] })),
                        "session.create" => Ok(json!({ "session_id": "sess-fresh" })),
                        "session.set_tools" => Ok(json!({ "ok": true })),
                        "session.open" => Ok(json!({
                            "meta": {
                                "session_id": "sess-fresh",
                                "project_key": "proj",
                                "workspace_path": "/tmp/ws",
                                "model": { "model": "gemini-4-neon", "thinking_level": "high" },
                                "created_at_ms": 1
                            },
                            "state": "idle",
                            "entries": [],
                            "tree_entries": [],
                            "running_tasks": [],
                            "last_seq": 0,
                            "prompt_templates": []
                        })),
                        "events.subscribe" => Ok(json!({ "subscribed": true })),
                        other => Err(TransportError::Rpc {
                            code: -32601,
                            message: format!("unexpected method {other}"),
                            data: None,
                        }),
                    };
                    let _ = call.reply.send(resp);
                }
                seen
            });

            let _ = hydrate_tui_state(
                &transport,
                ConnectionTarget::Local,
                Some("/tmp/ws".to_owned()),
                explicit_session,
                None,
                &GeminiToolFlags::default(),
                persistent,
            )
            .await
            .expect("hydrate_tui_state");
            drop(transport);
            responder.await.expect("responder join")
        }

        // Fresh session with persistent=true sends `"persistent_mode": true` on `session.create`.
        let calls_create_on = capture_calls(None, true).await;
        let create_params = calls_create_on
            .iter()
            .find(|(m, _)| m == "session.create")
            .map(|(_, p)| p)
            .expect("session.create call");
        assert_eq!(create_params["persistent_mode"], json!(true));

        // Fresh session with persistent=false omits `persistent_mode`.
        let calls_create_off = capture_calls(None, false).await;
        let create_params_off = calls_create_off
            .iter()
            .find(|(m, _)| m == "session.create")
            .map(|(_, p)| p)
            .expect("session.create call");
        assert!(create_params_off.get("persistent_mode").is_none());

        // Resumed session with persistent=true sends `"persistent_mode": true` on `session.set_tools`.
        let calls_resume_on = capture_calls(Some("sess-existing"), true).await;
        let tools_params = calls_resume_on
            .iter()
            .find(|(m, _)| m == "session.set_tools")
            .map(|(_, p)| p)
            .expect("session.set_tools call");
        assert_eq!(tools_params["persistent_mode"], json!(true));
    }

    #[test]
    fn daemon_tracing_disables_ansi_when_stderr_is_not_a_tty() {
        assert!(!daemon_tracing_use_ansi(false));
        assert!(daemon_tracing_use_ansi(true));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn drain_running_daemon_fails_closed_on_cancelled_and_non_drained_without_force() {
        use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        async fn run_mock_drain(
            drain_reply: Value,
            force: bool,
        ) -> (CliResult<DrainOutcome>, Vec<(String, Value)>) {
            let dir = tempfile::TempDir::new().expect("tempdir");
            let sock = dir.path().join("mock-daemon.sock");
            let listener = UnixListener::bind(&sock).expect("bind mock unix socket");

            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                let mut calls = Vec::new();
                while let Ok(Some(line)) = lines.next_line().await {
                    let req: RpcRequest = serde_json::from_str(&line).expect("parse RpcRequest");
                    let is_cancel = req
                        .params
                        .get("cancel_drain")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    calls.push((req.method.clone(), req.params.clone()));
                    let payload = if is_cancel {
                        json!({
                            "drained": false,
                            "timed_out": false,
                            "cancelled": true,
                            "draining": false,
                            "active_turns": 0,
                            "running_tasks": 0,
                            "revive_count": 0,
                        })
                    } else {
                        drain_reply.clone()
                    };
                    let frame = ServerFrame::Response(RpcResponse::ok(req.id, payload));
                    let mut encoded = serde_json::to_string(&frame).expect("encode frame");
                    encoded.push('\n');
                    writer.write_all(encoded.as_bytes()).await.expect("write");
                    writer.flush().await.expect("flush");
                }
                calls
            });

            let result = drain_running_daemon(&sock, 250, force).await;
            let calls = server.await.expect("mock server join");
            (result, calls)
        }

        // 1. Concurrent cancel (`cancelled: true`): must fail closed IMMEDIATELY even with
        //    `force = true`, and must NOT send a redundant `cancel_drain` RPC.
        for force in [false, true] {
            let (res, calls) = run_mock_drain(
                json!({
                    "drained": false,
                    "timed_out": false,
                    "cancelled": true,
                    "draining": false,
                    "active_turns": 1,
                    "running_tasks": 0,
                    "revive_count": 0,
                }),
                force,
            )
            .await;
            let err = res.expect_err("cancelled drain must fail closed");
            assert!(
                err.to_string().contains("cancelled"),
                "expected cancelled error message, got: {err}"
            );
            assert_eq!(
                calls.len(),
                1,
                "cancelled drain must not send a second cancel_drain RPC (force={force}): {calls:?}"
            );
        }

        // 2. Unexpected non-drained response (`drained: false, timed_out: false, cancelled: false`)
        //    without `--force`: must send `cancel_drain: true` and fail closed.
        let (res, calls) = run_mock_drain(
            json!({
                "drained": false,
                "timed_out": false,
                "active_turns": 1,
                "running_tasks": 0,
                "revive_count": 0,
            }),
            false,
        )
        .await;
        assert!(res.is_err(), "!drained && !force must fail closed");
        assert_eq!(
            calls.len(),
            2,
            "must call cancel_drain before failing closed"
        );
        assert_eq!(calls[1].0, "daemon.drain");
        assert_eq!(calls[1].1["cancel_drain"], json!(true));

        // 3. Timed-out drain without `--force`: must cancel drain and fail closed.
        let (res, calls) = run_mock_drain(
            json!({
                "drained": false,
                "timed_out": true,
                "active_turns": 0,
                "running_tasks": 1,
                "revive_count": 0,
            }),
            false,
        )
        .await;
        assert!(res.is_err(), "timed_out && !force must fail closed");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].1["cancel_drain"], json!(true));

        // 4. Timed-out drain WITH `--force`: proceeds without cancelling drain.
        let (res, calls) = run_mock_drain(
            json!({
                "drained": false,
                "timed_out": true,
                "active_turns": 0,
                "running_tasks": 1,
                "revive_count": 2,
            }),
            true,
        )
        .await;
        let outcome = res.expect("timed_out with force should succeed");
        assert!(!outcome.drained);
        assert_eq!(outcome.revive_count, 2);
        assert_eq!(calls.len(), 1);
    }

    #[test]
    fn parse_wave2_project_swarm_and_user_agent_cli_commands() {
        let cli = parse_cli_from([
            "epsilon",
            "project",
            "create",
            "my-proj",
            "--repo",
            "/tmp/repo",
            "--title",
            "My Project",
            "--model",
            "gemini-4-neon",
            "--max-tokens",
            "25000",
        ])
        .expect("project create parses");
        assert!(matches!(
            cli.command,
            Some(Commands::Project(ProjectArgs {
                command: ProjectCommands::Create {
                    slug,
                    max_tokens: Some(25000),
                    ..
                },
                ..
            })) if slug == "my-proj"
        ));

        let cli_tree = parse_cli_from(["epsilon", "swarm", "tree", "--swarm", "sw-1", "--json"])
            .expect("swarm tree parses");
        assert!(matches!(
            cli_tree.command,
            Some(Commands::Swarm(SwarmArgs {
                json: true,
                command: SwarmCommands::Tree { swarm: Some(ref s) },
            })) if s == "sw-1"
        ));

        let cli_kill = parse_cli_from([
            "epsilon",
            "swarm",
            "kill",
            "worker-a",
            "--swarm",
            "sw-1",
            "--recursive",
            "--force",
        ])
        .expect("swarm kill --recursive parses");
        assert!(matches!(
            cli_kill.command,
            Some(Commands::Swarm(SwarmArgs {
                command: SwarmCommands::Kill {
                    recursive: true,
                    force: true,
                    ..
                },
                ..
            }))
        ));

        let cli_ua = parse_cli_from([
            "epsilon",
            "user-agent",
            "migrate",
            "--server",
            "box-2",
            "--expected-epoch",
            "3",
        ])
        .expect("user-agent migrate parses");
        assert!(matches!(
            cli_ua.command,
            Some(Commands::UserAgent(UserAgentArgs {
                command: UserAgentCommands::Migrate {
                    ref server,
                    expected_epoch: 3,
                },
                ..
            })) if server == "box-2"
        ));

        let cli_ask = parse_cli_from([
            "epsilon",
            "user-agent",
            "ask",
            "How",
            "are",
            "all",
            "projects?",
        ])
        .expect("user-agent ask parses");
        assert!(matches!(
            cli_ask.command,
            Some(Commands::UserAgent(UserAgentArgs {
                command: UserAgentCommands::Ask { ref prompt, .. },
                ..
            })) if prompt == &["How", "are", "all", "projects?"]
        ));
    }

    #[test]
    fn format_swarm_tree_renders_deterministic_ascii_hierarchy() {
        let tree = SwarmTreeNode {
            name: "coordinator".to_owned(),
            parent: None,
            depth: 0,
            state: epsilon_proto::MemberState::Waiting,
            model: "gemini-4-neon".to_owned(),
            workspace_mode: WorkspaceMode::Inherit,
            branch: None,
            session_id: SessionId::from("sess-coord"),
            children: vec![
                SwarmTreeNode {
                    name: "worker-a".to_owned(),
                    parent: Some("coordinator".to_owned()),
                    depth: 1,
                    state: epsilon_proto::MemberState::Working,
                    model: "gemini-4-neon".to_owned(),
                    workspace_mode: WorkspaceMode::Worktree,
                    branch: Some("epsilon/worker-a".to_owned()),
                    session_id: SessionId::from("sess-a"),
                    children: vec![SwarmTreeNode {
                        name: "helper-1".to_owned(),
                        parent: Some("worker-a".to_owned()),
                        depth: 2,
                        state: epsilon_proto::MemberState::Waiting,
                        model: "gemini-4-neon".to_owned(),
                        workspace_mode: WorkspaceMode::Inherit,
                        branch: None,
                        session_id: SessionId::from("sess-h1"),
                        children: Vec::new(),
                    }],
                },
                SwarmTreeNode {
                    name: "worker-b".to_owned(),
                    parent: Some("coordinator".to_owned()),
                    depth: 1,
                    state: epsilon_proto::MemberState::Stopped,
                    model: "gpt-6.3-astra".to_owned(),
                    workspace_mode: WorkspaceMode::Fork,
                    branch: Some("epsilon/worker-b".to_owned()),
                    session_id: SessionId::from("sess-b"),
                    children: Vec::new(),
                },
            ],
        };
        let rendered = format_swarm_tree(&tree);
        assert_eq!(
            rendered,
            concat!(
                "coordinator [waiting] depth=0 model=gemini-4-neon mode=Inherit branch=- session=sess-coord
",
                "|-- worker-a [working] depth=1 model=gemini-4-neon mode=Worktree branch=epsilon/worker-a session=sess-a
",
                "|   `-- helper-1 [waiting] depth=2 model=gemini-4-neon mode=Inherit branch=- session=sess-h1
",
                "`-- worker-b [stopped] depth=1 model=gpt-6.3-astra mode=Fork branch=epsilon/worker-b session=sess-b
",
            )
        );
    }

    #[test]
    fn web_cli_parses_defaults_and_flags() {
        let cli_default = parse_cli_from(["epsilon", "web"]).expect("web defaults parse");
        assert!(matches!(
            cli_default.command,
            Some(Commands::Web(WebArgs {
                port: DEFAULT_WEB_PORT,
                wasm: None,
                open: false,
                json: false,
            }))
        ));

        let cli_flags = parse_cli_from([
            "epsilon",
            "web",
            "--port",
            "0",
            "--wasm",
            "/tmp/custom.wasm",
            "--open",
            "--json",
        ])
        .expect("web flags parse");
        assert!(matches!(
            cli_flags.command,
            Some(Commands::Web(WebArgs {
                port: 0,
                wasm: Some(ref p),
                open: true,
                json: true,
            })) if p == Path::new("/tmp/custom.wasm")
        ));
    }

    #[test]
    fn resolve_web_wasm_source_enforces_explicit_validation_and_candidate_order() {
        let tmp = tempfile::tempdir().unwrap();
        let valid_bytes = b"\0asm\x01\x00\x00\x00";

        // 1. Explicit missing path fails closed with Usage error.
        let missing = tmp.path().join("nope.wasm");
        assert!(matches!(
            resolve_web_wasm_source(Some(&missing), None),
            Err(CliError::Usage(_))
        ));

        // 2. Explicit invalid magic fails closed with Usage error.
        let bad_wasm = tmp.path().join("bad.wasm");
        fs::write(&bad_wasm, b"not-wasm").unwrap();
        assert!(matches!(
            resolve_web_wasm_source(Some(&bad_wasm), None),
            Err(CliError::Usage(_))
        ));

        // 3. Explicit valid path succeeds.
        let good_wasm = tmp.path().join("good.wasm");
        fs::write(&good_wasm, valid_bytes).unwrap();
        let (src, loaded) = resolve_web_wasm_source(Some(&good_wasm), None).unwrap();
        assert!(loaded);
        assert!(matches!(src, WasmAssetSource::FilePath(p) if p == good_wasm));

        // 4. Auto-discovery checks <exe_dir>, <exe_dir>/../..., <exe_dir>/../../... in order.
        let exe_dir = tmp.path().join("target/debug/deps");
        fs::create_dir_all(&exe_dir).unwrap();

        // None present -> Unavailable, wasm_loaded = false.
        let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
        assert!(!loaded);
        assert!(matches!(src, WasmAssetSource::Unavailable));

        // Grandparent candidate (<exe_dir>/../../wasm32-unknown-unknown/release/epsilon_web_ui.wasm).
        let gp_wasm = tmp
            .path()
            .join("target/wasm32-unknown-unknown/release/epsilon_web_ui.wasm");
        fs::create_dir_all(gp_wasm.parent().unwrap()).unwrap();
        fs::write(&gp_wasm, valid_bytes).unwrap();
        let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
        assert!(loaded);
        assert!(matches!(src, WasmAssetSource::FilePath(p) if p == gp_wasm));

        // Parent candidate overrides grandparent.
        let parent_wasm = tmp
            .path()
            .join("target/debug/wasm32-unknown-unknown/release/epsilon_web_ui.wasm");
        fs::create_dir_all(parent_wasm.parent().unwrap()).unwrap();
        fs::write(&parent_wasm, valid_bytes).unwrap();
        let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
        assert!(loaded);
        assert!(matches!(src, WasmAssetSource::FilePath(p) if p == parent_wasm));

        // Sibling candidate overrides parent.
        let sibling_wasm = exe_dir.join("epsilon_web_ui.wasm");
        fs::write(&sibling_wasm, valid_bytes).unwrap();
        let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
        assert!(loaded);
        assert!(matches!(src, WasmAssetSource::FilePath(p) if p == sibling_wasm));
    }

    #[tokio::test]
    async fn web_command_rejects_ssh_fail_closed() {
        let cli = parse_cli_from(["epsilon", "--ssh", "remote-box", "web"]).unwrap();
        let err = run_cli(cli)
            .await
            .expect_err("--ssh must fail closed for web");
        assert!(
            matches!(err, CliError::Usage(ref msg) if msg.contains("--ssh") && msg.contains("web")),
            "unexpected error: {err:?}"
        );
    }
    #[test]
    fn parse_cp_endpoints_requires_exactly_one_remote_prefix_and_safe_rel_path() {
        assert!(matches!(
            parse_cp_endpoints("local.bin", "remote:dir/file.bin"),
            Ok(CpDirection::Upload {
                remote_rel: "dir/file.bin",
                ..
            })
        ));
        assert!(matches!(
            parse_cp_endpoints("remote:dir/file.bin", "local.bin"),
            Ok(CpDirection::Download {
                remote_rel: "dir/file.bin",
                ..
            })
        ));
        // Neither remote or both remote MUST fail closed.
        assert!(parse_cp_endpoints("a.bin", "b.bin").is_err());
        assert!(parse_cp_endpoints("remote:a.bin", "remote:b.bin").is_err());
        // Traversal and option injection in remote path MUST fail closed.
        assert!(parse_cp_endpoints("a.bin", "remote:../escape.bin").is_err());
        assert!(parse_cp_endpoints("remote:/etc/passwd", "out.bin").is_err());
        assert!(parse_cp_endpoints("a.bin", "remote:-flag").is_err());
    }

    #[tokio::test]
    async fn ssh_key_without_ssh_host_fails_closed() {
        let cli = parse_cli_from(["epsilon", "--ssh-key", "/tmp/id_ed25519", "swarm", "list"])
            .expect("parse cli");
        let err = run_cli(cli)
            .await
            .expect_err("--ssh-key without --ssh must fail closed");
        assert!(
            matches!(err, CliError::Usage(ref msg) if msg.contains("--ssh-key")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn cli_parses_cp_and_git_sync_and_ssh_key_subcommands() {
        let cp = parse_cli_from([
            "epsilon",
            "--ssh",
            "dev.example.com",
            "--ssh-key",
            "/tmp/test.key",
            "cp",
            "local.dat",
            "remote:sub/out.dat",
            "--workspace",
            "/srv/ws",
            "--chunk-size",
            "4096",
            "--json",
        ])
        .expect("parse cp");
        assert_eq!(cp.ssh.as_deref(), Some("dev.example.com"));
        assert_eq!(cp.ssh_key.as_deref(), Some(Path::new("/tmp/test.key")));
        assert!(matches!(cp.command, Some(Commands::Cp(_))));

        let push = parse_cli_from([
            "epsilon",
            "git-sync",
            "push",
            "HEAD",
            "--workspace",
            "/tmp/remote-repo",
            "--branch",
            "incoming",
            "--json",
        ])
        .expect("parse git-sync push");
        assert!(matches!(
            push.command,
            Some(Commands::GitSync(GitSyncArgs {
                command: GitSyncCommands::Push { .. }
            }))
        ));

        let pull = parse_cli_from([
            "epsilon",
            "git-sync",
            "pull",
            "main",
            "--workspace",
            "/tmp/remote-repo",
            "--branch",
            "remote-main",
        ])
        .expect("parse git-sync pull");
        assert!(matches!(
            pull.command,
            Some(Commands::GitSync(GitSyncArgs {
                command: GitSyncCommands::Pull { .. }
            }))
        ));
    }

    #[test]
    fn parse_single_local_bundle_head_rejects_crafted_plus_oid_and_non_refs() {
        let oid = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_single_local_bundle_head(format!("{oid} HEAD\n").as_bytes()).unwrap(),
            (oid.to_owned(), "HEAD".to_owned())
        );
        assert_eq!(
            parse_single_local_bundle_head(format!("{oid} refs/heads/main\n").as_bytes()).unwrap(),
            (oid.to_owned(), "refs/heads/main".to_owned())
        );
        for crafted_ref in [
            format!("+{oid}"),
            "+refs/heads/main".to_owned(),
            oid.to_owned(),
            "main".to_owned(),
            "HEAD~1".to_owned(),
            "^HEAD".to_owned(),
            "@".to_owned(),
            "refs/heads/foo.lock/bar".to_owned(),
        ] {
            let line = format!("{oid} {crafted_ref}\n");
            assert!(
                parse_single_local_bundle_head(line.as_bytes()).is_err(),
                "expected crafted local bundle head '{crafted_ref}' to be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn append_upgrade_log_refuses_symlinks_and_fifo_without_touching_targets() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::TempDir::new().expect("tempdir");
        let victim_dir = temp.path().join("victim-dir");
        fs::create_dir(&victim_dir).expect("create victim_dir");
        fs::set_permissions(&victim_dir, fs::Permissions::from_mode(0o755))
            .expect("chmod victim_dir 0755");
        let victim_file = temp.path().join("victim.txt");
        fs::write(&victim_file, b"untouched").expect("write victim_file");
        fs::set_permissions(&victim_file, fs::Permissions::from_mode(0o644))
            .expect("chmod victim_file 0644");

        // Symlinked `<home>/logs` must not be followed or chmodded.
        let home_a = temp.path().join("home-a");
        fs::create_dir(&home_a).expect("create home_a");
        symlink(&victim_dir, home_a.join("logs")).expect("symlink logs");
        append_upgrade_log(&home_a.join("logs").join("upgrade.log"), "test", "payload");
        assert_eq!(
            fs::metadata(&victim_dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!victim_dir.join("upgrade.log").exists());

        // Symlinked `<home>/logs/upgrade.log` must not be followed, appended, or chmodded.
        let home_b = temp.path().join("home-b");
        let logs_b = home_b.join("logs");
        fs::create_dir_all(&logs_b).expect("create logs_b");
        let log_link = logs_b.join("upgrade.log");
        symlink(&victim_file, &log_link).expect("symlink upgrade.log");
        append_upgrade_log(&log_link, "test", "payload");
        assert_eq!(
            fs::metadata(&victim_file).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(fs::read(&victim_file).unwrap(), b"untouched");

        // FIFO must fail closed immediately without blocking.
        let fifo_path = logs_b.join("fifo.log");
        let fifo_cstr =
            std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).expect("fifo CString");
        // SAFETY: `fifo_cstr` is a valid NUL-terminated path for POSIX `mkfifo`.
        assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o644) }, 0);
        append_upgrade_log(&fifo_path, "test", "payload");

        // Positive control: normal log file is written with 0600 inside 0700 dir.
        let normal_log = temp.path().join("home-c").join("logs").join("upgrade.log");
        append_upgrade_log(&normal_log, "ok", "k=v");
        let content = fs::read_to_string(&normal_log).expect("read normal_log");
        assert!(content.contains("stage=ok k=v"));
        assert_eq!(
            fs::metadata(&normal_log).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(normal_log.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}
