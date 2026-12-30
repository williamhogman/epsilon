//! Clap CLI argument structures, subcommands, and `epsilon board post` prose normalization
//! (ADRs 0003..0010, 0014, 0016, 0017).

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use clap::{
    ArgMatches, Args, Command, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};
use epsilon_proto::{DirenvMode, PromptMode, WorkspaceMode};
use serde_json::{Value, json};

/// Parse `--direnv <auto|on|off>` fail-closed via `epsilon_proto::DirenvMode::parse`.
pub fn parse_direnv_mode_arg(raw: &str) -> Result<DirenvMode, String> {
    DirenvMode::parse(raw)
}

/// Parse `--iroh-port <PORT>` fail-closed (`1..=65535`, rejecting `0`).
pub fn parse_nonzero_port_arg(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    let port: u16 = trimmed
        .parse()
        .map_err(|_| format!("invalid port '{raw}': expected an integer in 1..=65535"))?;
    if port == 0 {
        return Err("port must be in 1..=65535 (0 is not allowed)".to_owned());
    }
    Ok(port)
}

/// Parse a positive duration in milliseconds or humantime (`5000`, `500ms`, `30s`, `5m`, `1h`).
pub fn parse_duration_ms_arg(raw: &str) -> Result<u64, String> {
    super::parse_duration_ms(raw).map_err(|err| err.to_string())
}

/// Parse a positive duration in whole seconds (bare integer seconds like `300`, or humantime like
/// `5m`, `30s`, `2h`), rejecting zero or sub-second durations fail-closed.
pub fn parse_duration_secs_arg(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("duration must not be empty".to_owned());
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = trimmed
            .parse()
            .map_err(|_| format!("duration '{raw}' overflows u64 seconds"))?;
        if secs == 0 {
            return Err("duration must be at least 1s".to_owned());
        }
        return Ok(secs);
    }
    let ms = super::parse_duration_ms(trimmed).map_err(|err| err.to_string())?;
    if ms < 1_000 {
        return Err(format!("duration '{raw}' must be at least 1s"));
    }
    Ok(ms.div_ceil(1_000))
}

/// Native Rust coding-agent harness (`epsilon`).
#[derive(Debug)]
pub struct Cli {
    /// Target a Personal Mesh node over iroh QUIC by label or `PeerId` (Primary Personal Mesh transport; also reads `[env: EPSILON_NODE]`, ADR 0024).
    pub node: Option<String>,

    /// Force targeting the local daemon (escapes an active `$EPSILON_NODE`, ADR 0024).
    pub local: bool,

    /// SSH fallback transport for bootstrap pairing & emergency access (`epsilon --ssh <host> <subcommand>`; overrides `$EPSILON_NODE`, ADR 0024).
    pub ssh: Option<String>,

    /// Explicit SSH private identity key path (mode `0600`/`0400`, overrides `$EPSILON_SSH_KEY`).
    pub ssh_key: Option<PathBuf>,

    /// Explicit daemon Unix socket path (overrides `$EPSILON_SOCK` and `<home>/daemon.sock`).
    pub sock: Option<PathBuf>,

    /// Explicit epsilon state home directory (overrides `$EPSILON_HOME` and `~/.epsilon`).
    pub home: Option<PathBuf>,

    /// Disable automatic local daemon start when the socket is absent.
    pub no_autostart: bool,

    /// Emit machine-readable JSON output.
    pub json: bool,

    /// Attach the interactive TUI directly to a swarm's coordinator session.
    pub swarm: Option<String>,

    pub command: Option<Commands>,
}

// Internal derived Clap parser backing `Cli` (after `normalize_board_post_args`).
/// epsilon: deterministic coding-agent harness
#[derive(Debug, Parser)]
#[command(
    name = "epsilon",
    version,
    about = "epsilon: deterministic coding-agent harness",
    after_help = "\
Command Groups:
  Everyday:                send, spawn, tree, agent, inbox, status
  Launch & Onboarding:     web, setup, pair
  Projects, Mesh & Daemon: project, node, daemon

Agent helpers (1-word CLI): read, patch, show, task, schedule, mcp (run `epsilon <cmd> --help`)
Convenience aliases:        digest, doctor, init, bootstrap, ssh"
)]
struct RawCli {
    /// Target a Personal Mesh node over iroh QUIC by label or `PeerId` (also reads `EPSILON_NODE`).
    #[arg(long, global = true, value_name = "LABEL|PEER")]
    node: Option<String>,

    /// Force targeting the local daemon (overrides `$EPSILON_NODE`).
    #[arg(long, global = true)]
    local: bool,

    /// SSH fallback transport (bootstrap pairing & emergency access; overrides `$EPSILON_NODE`).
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

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Attach the interactive TUI directly to a swarm's coordinator session.
    #[arg(long, value_name = "ID")]
    swarm: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

impl From<RawCli> for Cli {
    fn from(raw: RawCli) -> Self {
        Self {
            node: raw.node,
            local: raw.local,
            ssh: raw.ssh,
            ssh_key: raw.ssh_key,
            sock: raw.sock,
            home: raw.home,
            no_autostart: raw.no_autostart,
            json: raw.json,
            swarm: raw.swarm,
            command: raw.command,
        }
    }
}

impl Cli {
    fn take_into_raw(&mut self) -> RawCli {
        RawCli {
            node: self.node.take(),
            local: self.local,
            ssh: self.ssh.take(),
            ssh_key: self.ssh_key.take(),
            sock: self.sock.take(),
            home: self.home.take(),
            no_autostart: self.no_autostart,
            json: self.json,
            swarm: self.swarm.take(),
            command: self.command.take(),
        }
    }

    fn restore_from_raw(&mut self, raw: RawCli) {
        self.node = raw.node;
        self.local = raw.local;
        self.ssh = raw.ssh;
        self.ssh_key = raw.ssh_key;
        self.sock = raw.sock;
        self.home = raw.home;
        self.no_autostart = raw.no_autostart;
        self.json = raw.json;
        self.swarm = raw.swarm;
        self.command = raw.command;
    }
}

/// Parse CLI arguments with targeted normalization for `epsilon board post`
/// Markdown/hyphen-prefixed message bodies and backwards-compatible `mcp call --json <ARGS>`
/// payload rewriting while keeping unknown flags fail-closed (`PR-08`, ADR 0024).
pub fn parse_cli_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut normalized = normalize_board_post_args(args);
    rewrite_mcp_call_legacy_json_flag(&mut normalized);
    let (saw_global_node, saw_subcommand_node) = classify_subcommand_node_flags(&normalized);
    let mut cli = RawCli::try_parse_from(normalized).map(Cli::from)?;
    match cli.command {
        Some(Commands::Card(crate::card::CardArgs {
            command:
                crate::card::CardCommands::Respond { ref mut node, .. }
                | crate::card::CardCommands::Snooze { ref mut node, .. },
            ..
        })) => {
            if saw_subcommand_node && !saw_global_node {
                cli.node = None;
            } else if saw_global_node && !saw_subcommand_node {
                *node = None;
            }
        }
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Add { ref mut node, .. },
            ..
        })) if saw_global_node && saw_subcommand_node => {
            return Err(RawCli::command().error(
                clap::error::ErrorKind::ArgumentConflict,
                "ambiguous duplicate `--node`; use global `--node <DAEMON>` to target a daemon and `--on <HOST>` for worker placement",
            ));
        }
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Add { ref mut node, .. },
            ..
        })) if saw_subcommand_node && !saw_global_node && node.is_none() => {
            *node = cli.node.take();
        }
        _ => {}
    }
    Ok(cli)
}

/// Rewrite legacy `epsilon mcp call <server> <tool> --json <JSON|->` into `--args <JSON|->`
/// so global boolean `--json` never collides with legacy callers passing tool arguments.
fn rewrite_mcp_call_legacy_json_flag(tokens: &mut [OsString]) {
    let mut i = 1;
    let mcp_idx = loop {
        let Some(tok) = tokens.get(i) else {
            return;
        };
        if os_str_eq_ascii(tok, "--") {
            return;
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
            return;
        }
        if os_str_eq_ascii(tok, "mcp") {
            break i;
        }
        return;
    };

    i = mcp_idx + 1;
    let call_idx = loop {
        let Some(tok) = tokens.get(i) else {
            return;
        };
        if os_str_eq_ascii(tok, "--") {
            return;
        }
        if is_cli_global_value_flag(tok) || os_str_eq_ascii(tok, "--cwd") {
            i = i.saturating_add(2);
            continue;
        }
        if is_cli_global_inline_flag(tok) || os_str_starts_with_ascii(tok, "--cwd=") {
            i += 1;
            continue;
        }
        if os_str_starts_with_ascii(tok, "-") {
            return;
        }
        if os_str_eq_ascii(tok, "call") {
            break i;
        }
        return;
    };

    let mut j = call_idx + 1;
    let mut positionals = 0usize;
    while j < tokens.len() {
        let tok = &tokens[j];
        if os_str_eq_ascii(tok, "--") {
            break;
        }
        if is_cli_global_value_flag(tok)
            || os_str_eq_ascii(tok, "--cwd")
            || os_str_eq_ascii(tok, "--args")
        {
            j = j.saturating_add(2);
            continue;
        }
        if os_str_starts_with_ascii(tok, "--json=") {
            if let Some(s) = tok.to_str() {
                let suffix = &s["--json=".len()..];
                tokens[j] = OsString::from(format!("--args={suffix}"));
            }
            j += 1;
            continue;
        }
        if os_str_eq_ascii(tok, "--json") {
            if let Some(next) = tokens.get(j + 1) {
                let looks_like_payload = os_str_eq_ascii(next, "-")
                    || os_str_starts_with_ascii(next, "{")
                    || os_str_starts_with_ascii(next, "[")
                    || (positionals >= 2 && !os_str_starts_with_ascii(next, "-"));
                if looks_like_payload {
                    tokens[j] = OsString::from("--args");
                    j = j.saturating_add(2);
                    continue;
                }
            }
            j += 1;
            continue;
        }
        if !os_str_starts_with_ascii(tok, "-") {
            positionals += 1;
        }
        j += 1;
    }
}

/// Distinguish global `--node` (before `card respond|snooze`) from explicit subcommand `--node`
/// (after `card respond|snooze`, `[D68]`, ADR 0021) when Clap propagates the shared `node` arg id.
fn classify_subcommand_node_flags(tokens: &[OsString]) -> (bool, bool) {
    let mut i = 1;
    let mut saw_global_node = false;
    let (top_idx, expected_subs): (usize, &[&str]) = loop {
        let Some(tok) = tokens.get(i) else {
            return (false, false);
        };
        if os_str_eq_ascii(tok, "--") {
            return (false, false);
        }
        if os_str_eq_ascii(tok, "--node") {
            saw_global_node = true;
            i = i.saturating_add(2);
            continue;
        }
        if os_str_starts_with_ascii(tok, "--node=") {
            saw_global_node = true;
            i += 1;
            continue;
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
            return (false, false);
        }
        if os_str_eq_ascii(tok, "card") {
            break (i, &["respond", "snooze"]);
        }
        if os_str_eq_ascii(tok, "swarm") {
            break (i, &["add", "spawn"]);
        }
        return (false, false);
    };

    i = top_idx + 1;
    let sub_idx = loop {
        let Some(tok) = tokens.get(i) else {
            return (false, false);
        };
        if os_str_eq_ascii(tok, "--") {
            return (false, false);
        }
        if os_str_eq_ascii(tok, "--node") {
            saw_global_node = true;
            i = i.saturating_add(2);
            continue;
        }
        if os_str_starts_with_ascii(tok, "--node=") {
            saw_global_node = true;
            i += 1;
            continue;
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
            return (false, false);
        }
        if expected_subs.iter().any(|s| os_str_eq_ascii(tok, s)) {
            break i;
        }
        return (false, false);
    };

    let mut saw_subcommand_node = false;
    let mut j = sub_idx + 1;
    while j < tokens.len() {
        let tok = &tokens[j];
        if os_str_eq_ascii(tok, "--") {
            break;
        }
        if os_str_eq_ascii(tok, "--node") {
            saw_subcommand_node = true;
            j = j.saturating_add(2);
            continue;
        }
        if os_str_starts_with_ascii(tok, "--node=") {
            saw_subcommand_node = true;
            j += 1;
            continue;
        }
        j += 1;
    }
    (saw_global_node, saw_subcommand_node)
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
        || os_str_eq_ascii(tok, "--node")
        || os_str_eq_ascii(tok, "--ssh-key")
        || os_str_eq_ascii(tok, "--sock")
        || os_str_eq_ascii(tok, "--socket")
        || os_str_eq_ascii(tok, "--home")
}

fn is_cli_global_inline_flag(tok: &OsStr) -> bool {
    os_str_eq_ascii(tok, "--no-autostart")
        || os_str_eq_ascii(tok, "--local")
        || os_str_eq_ascii(tok, "--json")
        || os_str_starts_with_ascii(tok, "--ssh=")
        || os_str_starts_with_ascii(tok, "--node=")
        || os_str_starts_with_ascii(tok, "--ssh-key=")
        || os_str_starts_with_ascii(tok, "--sock=")
        || os_str_starts_with_ascii(tok, "--socket=")
        || os_str_starts_with_ascii(tok, "--home=")
}

fn is_board_post_value_flag(tok: &OsStr) -> bool {
    is_cli_global_value_flag(tok)
        || os_str_eq_ascii(tok, "--to")
        || os_str_eq_ascii(tok, "--from")
        || os_str_eq_ascii(tok, "--delegated-by")
        || os_str_eq_ascii(tok, "--swarm")
        || os_str_eq_ascii(tok, "--file")
        || os_str_eq_ascii(tok, "--kind")
        || os_str_eq_ascii(tok, "--thread")
        || os_str_eq_ascii(tok, "--reply-to")
        || os_str_eq_ascii(tok, "--payload-json")
}

fn is_board_post_inline_value_flag(tok: &OsStr) -> bool {
    os_str_starts_with_ascii(tok, "--ssh=")
        || os_str_starts_with_ascii(tok, "--node=")
        || os_str_starts_with_ascii(tok, "--ssh-key=")
        || os_str_starts_with_ascii(tok, "--sock=")
        || os_str_starts_with_ascii(tok, "--socket=")
        || os_str_starts_with_ascii(tok, "--home=")
        || os_str_starts_with_ascii(tok, "--to=")
        || os_str_starts_with_ascii(tok, "--from=")
        || os_str_starts_with_ascii(tok, "--delegated-by=")
        || os_str_starts_with_ascii(tok, "--swarm=")
        || os_str_starts_with_ascii(tok, "--file=")
        || os_str_starts_with_ascii(tok, "--kind=")
        || os_str_starts_with_ascii(tok, "--thread=")
        || os_str_starts_with_ascii(tok, "--reply-to=")
        || os_str_starts_with_ascii(tok, "--payload-json=")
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
    // --- Everyday (6 visible commands) ---
    /// Send a message to any agent in the tree (`/`, `/<project>`, `..`, `@<sibling>`, or ID).
    Send(crate::agent::SendArgs),
    /// Spawn a new agent under a parent node, swarm, or standalone workspace.
    Spawn(crate::agent::AgentSpawnArgs),
    /// Render the unified agent tree (optionally rooted at a target path, project, or swarm).
    Tree(crate::agent::TreeArgs),
    /// Manage agents across the unified tree (list, get, tree, spawn, send, digest, kill, archive, migrate, model, branches, compact).
    Agent(crate::agent::AgentArgs),
    /// Inspect, approve, or deny items in the unified 5-tier Attention Inbox.
    Inbox(crate::policy_inbox::InboxArgs),
    /// Bird's-eye overview of local daemon, mesh nodes, agents, swarms, and inbox (`--digest`, `--doctor`).
    Status(crate::status::StatusArgs),

    // --- Launch & Onboarding (3 visible commands) ---
    /// Serve the local Rust/WASM WebUI thin RPC client on `127.0.0.1`.
    Web(WebArgs),
    /// Configure model credentials, hot-reload the daemon, and verify connectivity.
    Setup(SetupArgs),
    /// Pair browsers, SSH servers, and devices into your Personal Mesh (`web`, `ssh`, `device`, `join`).
    Pair(super::pair::PairArgs),

    // --- Projects, Mesh & Daemon (3 visible commands) ---
    /// Create, register, inspect, and manage project boundaries.
    Project(ProjectArgs),
    /// Manage Personal Mesh nodes, bootstrap, policy, file/git sync, compute sandboxes, and coordinators.
    Node(NodeArgs),
    /// Run, inspect, upgrade, install, or maintain the per-user persistent `epsilon` daemon.
    Daemon(DaemonArgs),

    // --- Hidden zero-warning convenience aliases ---
    /// Summarize status, attention items, and memory across the agent tree or a subtree (alias for `status --digest`).
    #[command(hide = true)]
    Digest(crate::agent::DigestArgs),
    /// Run read-only diagnostics across daemon, credentials, git worktrees, mesh, and WebUI (alias for `status --doctor`).
    #[command(hide = true)]
    Doctor(DoctorArgs),
    /// Create a canonical checked-in `epsilon.toml` in the target repository (alias for `project init`).
    #[command(hide = true)]
    Init(InitArgs),
    /// Bootstrap a remote host over SSH (or `--local`) with epsilon daemon and Personal Mesh pairing (alias for `node bootstrap`).
    #[command(hide = true)]
    Bootstrap(crate::mesh::MeshBootstrapArgs),
    /// Attach the interactive TUI to a remote VM over SSH with auto-reconnect.
    #[command(hide = true)]
    Ssh(SshArgs),
    /// Bridge stdio JSON-RPC frames to the local per-user daemon (mixed-version SSH compatibility; canonical: `daemon _attach`).
    #[command(hide = true)]
    Attach(AttachArgs),

    // --- Hidden 1-word agent helpers & plumbing ---
    /// Inspect code and text files with line ranges, hashlines, structural outlines, and enclosing blocks.
    #[command(hide = true)]
    Read(crate::read::ReadArgs),
    /// Apply deterministic atomic search/replace edits cleanly from `bash`.
    #[command(hide = true)]
    Patch(PatchArgs),
    /// Present deliverables (reports, images, code ranges, stdin streams) as CAS-backed artifact cards.
    #[command(hide = true)]
    Show(crate::commands::show::ShowArgs),
    /// Inspect or control daemon-supervised background bash tasks.
    #[command(hide = true)]
    Task(TaskArgs),
    /// Manage reactive one-shot and cron schedules.
    #[command(hide = true)]
    Schedule(ScheduleArgs),
    /// Inspect or invoke daemon-managed MCP servers and tools.
    #[command(hide = true)]
    Mcp(McpArgs),
    /// Post to or inspect a durable message board.
    #[command(hide = true)]
    Board(BoardArgs),
    /// Submit, respond to, list, show, or await causal Board Cards.
    #[command(hide = true)]
    Card(crate::card::CardArgs),
    /// Inspect zero-token session telemetry, record post-session reflections, and run synthesis.
    #[command(hide = true)]
    Telemetry(crate::telemetry::TelemetryArgs),
    /// Sign and verify Ed25519 PWA release manifests (`sign-pwa`, `verify-pwa`).
    #[command(hide = true)]
    Release(ReleaseArgs),

    // --- Hidden bounded deprecation-warning aliases ---
    /// Compatibility alias for Chief of Staff commands (prefer `epsilon send /`, `epsilon status --digest`, `epsilon agent`; alias: `user-agent`).
    #[command(name = "cos", alias = "user-agent", hide = true)]
    UserAgent(UserAgentArgs),
    /// Compatibility alias for multi-agent swarms (prefer `epsilon tree`, `epsilon spawn --parent`, `epsilon send`).
    #[command(hide = true)]
    Swarm(SwarmArgs),
    /// Compatibility alias for session commands (prefer `epsilon agent list|get|branches|compact`).
    #[command(hide = true)]
    Session(SessionArgs),
    /// Compatibility alias for `epsilon node` mesh subcommands.
    #[command(hide = true)]
    Mesh(crate::mesh::MeshArgs),
    /// Compatibility alias for `epsilon node policy`.
    #[command(hide = true)]
    Policy(crate::policy_inbox::PolicyArgs),
    /// Compatibility alias for `epsilon node cp`.
    #[command(hide = true)]
    Cp(CpArgs),
    /// Compatibility alias for `epsilon node sync`.
    #[command(hide = true)]
    GitSync(GitSyncArgs),
    /// Compatibility alias for `epsilon node compute`.
    #[command(hide = true)]
    Compute(ComputeArgs),
    /// Compatibility alias for `epsilon node coord`.
    #[command(hide = true)]
    Coord(super::coord::CoordArgs),
    /// Compatibility alias for `epsilon daemon models`.
    #[command(hide = true)]
    Models(ModelsArgs),
    /// Compatibility alias for `epsilon send` headless prompts.
    #[command(alias = "prompt", hide = true)]
    Run(RunArgs),
    /// Compatibility alias for bare `epsilon` interactive TUI launch.
    #[command(hide = true)]
    Tui(TuiArgs),
    /// Compatibility alias for `epsilon daemon gc` / `epsilon show`.
    #[command(hide = true)]
    Artifact(crate::commands::show::ArtifactArgs),
}

/// Top-level `epsilon node` arguments unifying mesh, bootstrap, policy, file/git sync, compute, and coordinator commands.
#[derive(Debug, Args)]
pub struct NodeArgs {
    #[command(subcommand)]
    pub command: NodeCommands,
}

/// Subcommands under `epsilon node`.
#[derive(Debug, Subcommand)]
pub enum NodeCommands {
    /// List paired Personal Mesh peers and active revocations (`mesh.list`).
    List(crate::mesh::MeshListArgs),
    /// Show this node's Personal Mesh identity, Root CA status, and live iroh listener (`mesh.status`).
    Status(crate::mesh::MeshStatusArgs),
    /// Initialize a Personal Mesh Root CA on this OwnerDevice node (`mesh.init`).
    Init(crate::mesh::MeshInitArgs),
    /// Mint a Personal Mesh invite token (Root CA or delegated DevServer) (`mesh.invite`).
    Invite(crate::mesh::MeshInviteArgs),
    /// Join a Personal Mesh using an out-of-band invite token (`mesh.join`).
    Join(crate::mesh::MeshJoinArgs),
    /// Pair and register a verified mesh peer certificate (`mesh.pair`).
    #[command(hide = true)]
    Pair(crate::mesh::MeshPairArgs),
    /// Revoke a peer or certificate ID with cascading delegated revocation (`mesh.revoke`).
    Revoke(crate::mesh::MeshRevokeArgs),
    /// Discover, configure, inspect, or clear blind-relay coordinators (`mesh.relay.{get,set,clear}`).
    Relay(crate::mesh::MeshRelayArgs),
    /// Bootstrap a remote host over SSH (or `--local`) with epsilon daemon and Personal Mesh pairing.
    Bootstrap(crate::mesh::MeshBootstrapArgs),
    /// Inspect or configure local-only receiver-side inbound execution policy.
    Policy(crate::policy_inbox::PolicyArgs),
    /// Copy files to or from a daemon workspace via verified chunked transfer.
    Cp(CpArgs),
    /// Sync git commits to or from a daemon workspace via verified git bundles.
    #[command(alias = "git-sync")]
    Sync(GitSyncArgs),
    /// Provision, inspect, and destroy vendor-neutral remote/local compute sandboxes (`epsilon-compute-v1`).
    Compute(ComputeArgs),
    /// Run or inspect trustless global `epsilon-coord` coordinators (`serve`, `info`).
    Coord(super::coord::CoordArgs),
}

/// Provider choice for `epsilon setup --provider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SetupProvider {
    Gemini,
    Openai,
    Vertex,
}

#[derive(Debug, Args, Default)]
pub struct SetupArgs {
    /// Never prompt on stdin; use detected credentials/flags or exit with actionable instructions.
    #[arg(long)]
    pub non_interactive: bool,
    /// Model provider to configure (`gemini`, `openai`, or `vertex`).
    #[arg(long, value_enum)]
    pub provider: Option<SetupProvider>,
    /// Default model identifier to save in `~/.epsilon/daemon.env`.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    /// Skip registering the current git repository as an epsilon project.
    #[arg(long)]
    pub no_register_project: bool,
    /// Scaffold `epsilon.toml` in the current git repository if absent.
    #[arg(long)]
    pub init: bool,
    /// Skip live `models.list` verification after configuring credentials.
    #[arg(long)]
    pub skip_verify: bool,
}

#[derive(Debug, Args, Default)]
pub struct DoctorArgs {}

#[derive(Debug, Args, Default)]
pub struct InitArgs {
    /// Target repository directory (defaults to current working directory).
    #[arg(value_name = "PATH")]
    pub path: Option<PathBuf>,
    /// Overwrite an existing `epsilon.toml`.
    #[arg(long)]
    pub force: bool,
    /// Skip registering the repository with the local daemon (for offline/CI scaffolding).
    #[arg(long)]
    pub no_register: bool,
}

/// Provider-neutral server-side tool identifiers (`[D92]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServerTool {
    /// Web search grounding (`web-search`, alias `google-search`).
    #[value(name = "web-search", alias = "google-search")]
    WebSearch,
    /// URL context retrieval (`url-context`).
    #[value(name = "url-context")]
    UrlContext,
    /// Server-side code execution sandbox (`code-execution`).
    #[value(name = "code-execution")]
    CodeExecution,
}

impl ServerTool {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::WebSearch => "web-search",
            Self::UrlContext => "url-context",
            Self::CodeExecution => "code-execution",
        }
    }
}

/// Provider-neutral server-side tool flags (`--tool <TOOL>`, `[D92]`).
#[derive(Debug, Clone, Default, Args)]
pub struct ServerToolFlags {
    /// Enable a provider server-side tool (`web-search`, `url-context`, `code-execution`).
    #[arg(long = "tool", value_enum, value_name = "TOOL")]
    pub tools: Vec<ServerTool>,
}

impl ServerToolFlags {
    pub fn has_any(&self) -> bool {
        !self.tools.is_empty()
    }

    pub fn has(&self, tool: ServerTool) -> bool {
        self.tools.contains(&tool)
    }

    pub fn apply_to_params(&self, obj: &mut serde_json::Map<String, Value>) {
        if self.has(ServerTool::WebSearch) {
            obj.insert("google_search".to_owned(), json!(true));
        }
        if self.has(ServerTool::UrlContext) {
            obj.insert("url_context".to_owned(), json!(true));
        }
        if self.has(ServerTool::CodeExecution) {
            obj.insert("code_execution".to_owned(), json!(true));
        }
    }
}

/// Resolved server-side tool enable/disable toggles.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResolvedServerToolToggles {
    pub google_search: Option<bool>,
    pub url_context: Option<bool>,
    pub code_execution: Option<bool>,
}

impl ResolvedServerToolToggles {
    pub fn has_any(&self) -> bool {
        self.google_search.is_some() || self.url_context.is_some() || self.code_execution.is_some()
    }

    pub fn apply_to_params(&self, obj: &mut serde_json::Map<String, Value>) {
        if let Some(v) = self.google_search {
            obj.insert("google_search".to_owned(), json!(v));
        }
        if let Some(v) = self.url_context {
            obj.insert("url_context".to_owned(), json!(v));
        }
        if let Some(v) = self.code_execution {
            obj.insert("code_execution".to_owned(), json!(v));
        }
    }
}

/// Provider-neutral server-side tool toggle flags (`--tool <TOOL>` / `--no-tool <TOOL>`, `[D92]`).
#[derive(Debug, Clone, Default, Args)]
pub struct ServerToolToggleFlags {
    /// Enable a provider server-side tool (`web-search`, `url-context`, `code-execution`).
    #[arg(long = "tool", value_enum, value_name = "TOOL")]
    pub enable: Vec<ServerTool>,
    /// Disable a provider server-side tool (`web-search`, `url-context`, `code-execution`).
    #[arg(long = "no-tool", value_enum, value_name = "TOOL")]
    pub disable: Vec<ServerTool>,
}

impl ServerToolToggleFlags {
    pub fn resolve(&self) -> Result<ResolvedServerToolToggles, String> {
        let mut out = ResolvedServerToolToggles::default();
        for tool in [
            ServerTool::WebSearch,
            ServerTool::UrlContext,
            ServerTool::CodeExecution,
        ] {
            let on = self.enable.contains(&tool);
            let off = self.disable.contains(&tool);
            if on && off {
                return Err(format!(
                    "conflicting flags: `--tool {}` cannot be combined with `--no-tool {}`",
                    tool.display_name(),
                    tool.display_name()
                ));
            }
            let val = if on {
                Some(true)
            } else if off {
                Some(false)
            } else {
                None
            };
            match tool {
                ServerTool::WebSearch => out.google_search = val,
                ServerTool::UrlContext => out.url_context = val,
                ServerTool::CodeExecution => out.code_execution = val,
            }
        }
        Ok(out)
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
    /// Open the authenticated launch URL in the default system browser (even when stdout is not a TTY).
    #[arg(long, conflicts_with = "no_open")]
    pub open: bool,
    /// Do not automatically open the launch URL in the default system browser.
    #[arg(long = "no-open", conflicts_with = "open")]
    pub no_open: bool,
    /// Allow binding the HTTP/WS bridge even when `epsilon_web_ui.wasm` is missing (headless API mode).
    #[arg(long = "allow-missing-wasm")]
    pub allow_missing_wasm: bool,
    /// Additional explicitly allowed `https://` or `wss://` relay origin emitted in CSP
    /// `connect-src` (enables local `epsilon web` in Blind-Relay-Only mode). Repeatable.
    #[arg(long = "allow-relay", value_name = "ORIGIN")]
    pub allow_relays: Vec<String>,
    /// Allow arbitrary `wss:` destinations in CSP `connect-src` for Blind-Relay-Only hosts.
    #[arg(long = "allow-any-wss", default_value_t = false)]
    pub allow_any_wss: bool,
}

#[derive(Debug, Args, Default)]
pub struct TuiArgs {
    /// Optional workspace path (defaults to current working directory).
    pub path: Option<PathBuf>,
    /// Resume a specific session ID directly.
    #[arg(long, value_name = "ID", conflicts_with = "swarm")]
    pub session: Option<String>,
    /// Attach directly to a swarm's coordinator session.
    #[arg(long, value_name = "ID", conflicts_with = "session")]
    pub swarm: Option<String>,
    /// Model identifier used if creating a fresh session.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    #[command(flatten)]
    pub tools: ServerToolFlags,
    /// Enable persistent mode on this session.
    #[arg(long)]
    pub persistent: bool,
    /// Automatic `direnv` environment loading mode for spawned `bash` calls (`auto`, `on`, or `off`).
    #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
    pub direnv: Option<DirenvMode>,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Default Gemini model identifier for newly created sessions (overrides `$EPSILON_MODEL` and `gemini-4-neon`).
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,

    /// `iroh` relay mode for the live peer bus (`public`, `local`, or `http(s)://...`; overrides `$EPSILON_IROH_RELAY`, default: `public`).
    #[arg(long, value_name = "public|local|URL")]
    pub iroh_relay: Option<String>,

    /// Explicit strict local UDP bind port (`1..=65535`) for the `iroh` QUIC endpoint (overrides `$EPSILON_IROH_PORT`).
    #[arg(long = "iroh-port", value_name = "PORT", value_parser = parse_nonzero_port_arg)]
    pub iroh_port: Option<u16>,

    /// Loopback WebSocket (`Noise_IK` / SPAKE2) bind port on `127.0.0.1` (`0` disables the loopback WS listener; default tries `29471, 29472, 29473` non-fatally).
    #[arg(long = "loopback-ws-port", value_name = "PORT")]
    pub loopback_ws_port: Option<u16>,

    /// Daemon-wide automatic `direnv` mode (`auto`, `on`, or `off`; overrides `$EPSILON_DIRENV`, default: `auto`).
    #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
    pub direnv: Option<DirenvMode>,

    #[command(subcommand)]
    pub action: Option<DaemonAction>,
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Show status of the running local per-user daemon (`daemon.info`).
    #[command(alias = "info")]
    Status(DaemonStatusArgs),
    /// Stop the running local per-user daemon gracefully via SIGTERM.
    Stop(DaemonStopArgs),
    /// Gracefully drain, stop, and restart the local daemon with a replacement binary.
    Upgrade(DaemonUpgradeArgs),
    /// Internal detached worker spawned by `epsilon daemon upgrade --detached`.
    #[command(hide = true)]
    UpgradeWorker(DaemonUpgradeWorkerArgs),
    /// Install, enable, and start a persistent background service (`systemd` on Linux, `launchd` on macOS).
    Install(DaemonInstallArgs),
    /// Stop, disable, and remove the persistent background service (`systemd` on Linux, `launchd` on macOS).
    Uninstall(DaemonUninstallArgs),
    /// Discover available models from the configured provider endpoint.
    Models(ModelsArgs),
    /// Run fail-closed mark-and-sweep garbage collection on `<home>/blobs/` (`OwnerAdmin`).
    Gc(DaemonGcArgs),
    /// Internal stdio JSON-RPC bridge for SSH transport (`epsilon daemon _attach --stdio`).
    #[command(name = "_attach", hide = true)]
    Attach(AttachArgs),
}

#[derive(Debug, Args, Default)]
pub struct DaemonGcArgs {
    /// Report what would be reclaimed without deleting any blobs.
    #[arg(long)]
    pub dry_run: bool,
}

/// Systemd service scope for `epsilon daemon install|uninstall` and `epsilon mesh bootstrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum DaemonServiceScope {
    #[default]
    User,
    System,
}

impl DaemonServiceScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Args)]
pub struct DaemonInstallArgs {
    /// Service scope (`user` installs user service / LaunchAgent, `system` installs system service / LaunchDaemon).
    #[arg(long, value_enum, default_value_t = DaemonServiceScope::User)]
    pub service: DaemonServiceScope,

    /// Explicit path to the `epsilon` executable (defaults to the current executable).
    #[arg(long, value_name = "PATH")]
    pub binary: Option<PathBuf>,

    /// Default Gemini model identifier baked into the service ExecStart.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,

    /// `iroh` relay mode (`public`, `local`, or `http(s)://...`, validated fail-closed).
    #[arg(long, value_name = "public|local|URL")]
    pub iroh_relay: Option<String>,

    /// Fixed UDP port (`1..=65535`) for the live `iroh` peer bus baked into the service ExecStart.
    #[arg(long = "iroh-port", value_name = "PORT", value_parser = parse_nonzero_port_arg)]
    pub iroh_port: Option<u16>,

    /// Daemon-wide `direnv` mode (`auto`, `on`, or `off`) baked into the service ExecStart.
    #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
    pub direnv: Option<DirenvMode>,

    /// Runtime environment file (mode `0600`/`0400`, outside `/nix/store`) to copy into the managed daemon env file.
    #[arg(long, value_name = "PATH", conflicts_with = "env_stdin")]
    pub env_file: Option<PathBuf>,

    /// Read runtime environment file bytes strictly from stdin (mutually exclusive with `--env-file`).
    #[arg(long, conflicts_with = "env_file")]
    pub env_stdin: bool,

    /// Allow overwriting an existing managed daemon env file when `--env-file` or `--env-stdin` is supplied.
    #[arg(long)]
    pub force_env: bool,

    /// Enable `systemd-logind` lingering so the user service survives SSH logout (default: enabled in user mode).
    #[arg(long, conflicts_with = "no_linger")]
    pub linger: bool,

    /// Disable automatic `loginctl enable-linger` in user mode.
    #[arg(long, conflicts_with = "linger", conflicts_with = "strict_linger")]
    pub no_linger: bool,

    /// Fail closed if `loginctl enable-linger` cannot be enabled in user mode.
    #[arg(long, conflicts_with = "no_linger")]
    pub strict_linger: bool,

    /// Service Unix account name (`--service system` only; default: `epsilon`).
    #[arg(long, value_name = "NAME")]
    pub user: Option<String>,

    /// Service Unix group name (`--service system` only; default: `epsilon`).
    #[arg(long, value_name = "NAME")]
    pub group: Option<String>,

    /// Render the systemd unit and print planned paths without modifying disk or invoking `systemctl`.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct DaemonUninstallArgs {
    /// Systemd service scope (`user` or `system`, default: `user`).
    #[arg(long, value_enum, default_value_t = DaemonServiceScope::User)]
    pub service: DaemonServiceScope,

    /// Also remove the managed daemon environment file (`daemon.env` / `/etc/epsilon/epsilon.env`); default preserves secrets and state.
    #[arg(long)]
    pub purge_env: bool,

    /// Show planned uninstall actions without modifying disk or invoking `systemctl`.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args, Default)]
pub struct DaemonStatusArgs {}

#[derive(Debug, Args, Default)]
pub struct DaemonStopArgs {
    /// Gracefully drain in-flight turns and background tasks before stopping.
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
    /// Override `iroh` relay mode (`public`, `local`, or `http(s)://...`; otherwise checks `$EPSILON_IROH_RELAY` or preserves running daemon's `iroh_relay_mode`).
    #[arg(long, value_name = "public|local|URL")]
    pub iroh_relay: Option<String>,
    /// Override `iroh` UDP bind port (`1..=65535`; otherwise checks `$EPSILON_IROH_PORT` or preserves running daemon's `iroh_bind_port`).
    #[arg(long = "iroh-port", value_name = "PORT", value_parser = parse_nonzero_port_arg)]
    pub iroh_port: Option<u16>,
    /// Override daemon-wide `direnv` mode (`auto`, `on`, or `off`; otherwise checks `$EPSILON_DIRENV` or preserves running daemon's `direnv_mode`).
    #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
    pub direnv: Option<DirenvMode>,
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
    /// Optional `iroh` relay mode override for the restarted daemon (`public`, `local`, or `http(s)://...`).
    #[arg(long, value_name = "public|local|URL")]
    pub iroh_relay: Option<String>,
    /// Optional `iroh` UDP bind port override for the restarted daemon (`1..=65535`).
    #[arg(long = "iroh-port", value_name = "PORT", value_parser = parse_nonzero_port_arg)]
    pub iroh_port: Option<u16>,
    /// Optional daemon-wide `direnv` mode override for the restarted daemon (`auto`, `on`, or `off`).
    #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
    pub direnv: Option<DirenvMode>,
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
    pub tools: ServerToolFlags,
    /// Enable persistent mode on this session.
    #[arg(long)]
    pub persistent: bool,
    /// Automatic `direnv` environment loading mode for spawned `bash` calls (`auto`, `on`, or `off`).
    #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
    pub direnv: Option<DirenvMode>,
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
    /// Boot a fresh session with `builtin:<name>` or `global:<name>`. Repeat for each Skill.
    /// Omit `--session` and unset `EPSILON_SESSION`. Mesh scope forbids `repo:` Skills even
    /// with `--cwd`.
    #[arg(long = "skill", value_name = "NS:NAME", value_parser = crate::agent::parse_boot_skill)]
    pub skills: Vec<String>,
    /// Workspace working directory used when creating a new session (defaults to cwd).
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<PathBuf>,
    /// Model identifier used when creating a new session.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    #[command(flatten)]
    pub tools: ServerToolFlags,
    /// Enable persistent mode on this session.
    #[arg(long)]
    pub persistent: bool,
    /// Automatic `direnv` environment loading mode for spawned `bash` calls (`auto`, `on`, or `off`).
    #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
    pub direnv: Option<DirenvMode>,
    /// Turn submission mode (`normal`, `steer`, or `follow-up`).
    #[arg(long, value_enum, default_value_t = CliPromptMode::Normal)]
    pub mode: CliPromptMode,
}

/// Top-level CLI arguments for `epsilon session` supporting both read-only inspection (`list`,
/// `open`, `tree`, `OPP-12`) and session mutations (`tools`, `compact`, `promote`).
#[derive(Debug, Args)]
pub struct SessionArgs {
    #[command(subcommand)]
    pub command: SessionCommands,
}

#[derive(Debug, Subcommand)]
pub enum SessionCommands {
    /// List daemon sessions (`session.list`).
    List {
        /// Include background reflection and system audit sessions (`self-reflect:`, `refl_`).
        #[arg(long)]
        include_system: bool,
    },
    /// Inspect one session snapshot (`session.open`).
    Open {
        /// Target session ID (defaults to `$EPSILON_SESSION`).
        session_id: Option<String>,
        /// Page the active branch in chronological order. Use --json to see entry contents.
        #[arg(long, visible_alias = "tail", value_name = "COUNT")]
        tail_limit: Option<std::num::NonZeroUsize>,
        /// Pass next_before_id from the previous page to fetch older entries.
        #[arg(
            long,
            requires = "tail_limit",
            value_name = "ENTRY_ID",
            value_parser = clap::builder::NonEmptyStringValueParser::new()
        )]
        before_entry_id: Option<String>,
    },
    /// Inspect the full branch tree for a session (`session.tree`).
    Tree {
        /// Target session ID (defaults to `$EPSILON_SESSION`).
        session_id: Option<String>,
    },
    /// Inspect or toggle provider server-side tools on a session.
    Tools {
        /// Target session ID (defaults to `$EPSILON_SESSION`).
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        #[command(flatten)]
        tools: ServerToolToggleFlags,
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
    /// Losslessly promote a solo session into a new swarm's `coordinator`.
    Promote {
        /// Solo session ID to promote into the new swarm's coordinator.
        #[arg(value_name = "SESSION_ID")]
        session_id: String,
        /// Target swarm ID for the newly created swarm.
        #[arg(long, value_name = "SWARM_ID")]
        swarm: String,
        /// Optional human-readable swarm title.
        #[arg(long, value_name = "TITLE")]
        title: Option<String>,
        /// Optional registered project slug owning the new swarm.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliWorkspaceMode {
    None,
    Isolated,
    Inherit,
    Worktree,
    Fork,
}

impl From<CliWorkspaceMode> for WorkspaceMode {
    fn from(mode: CliWorkspaceMode) -> Self {
        match mode {
            CliWorkspaceMode::None => Self::None,
            CliWorkspaceMode::Isolated => Self::Isolated,
            CliWorkspaceMode::Inherit => Self::Inherit,
            CliWorkspaceMode::Worktree => Self::Worktree,
            CliWorkspaceMode::Fork => Self::Fork,
        }
    }
}

#[derive(Debug, Args)]
pub struct SwarmArgs {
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
        /// Optional owning Project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Optional explicit swarm ID slug.
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Optional coordinator model identifier (inherits Project default_model if omitted).
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        #[command(flatten)]
        tools: ServerToolFlags,
        /// Enable persistent mode on the swarm coordinator session.
        #[arg(long)]
        persistent: bool,
        /// Optional stall monitor timeout (humantime like `30s`, `5m`, or integer milliseconds).
        #[arg(
            long = "stall-timeout",
            alias = "stall-timeout-ms",
            value_name = "DURATION",
            value_parser = parse_duration_ms_arg
        )]
        stall_timeout_ms: Option<u64>,
        /// Automatic `direnv` environment loading mode for swarm sessions (`auto`, `on`, or `off`).
        #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
        direnv: Option<DirenvMode>,
        /// Initial task prompt posted immediately to `@coordinator` as board #1.
        #[arg(long, value_name = "TEXT", conflicts_with = "prompt_file")]
        prompt: Option<String>,
        /// Read the initial task prompt from a file path (or `-` for stdin) and post to `@coordinator`.
        #[arg(long = "prompt-file", value_name = "PATH|-", conflicts_with = "prompt")]
        prompt_file: Option<String>,
    },
    /// List all swarms managed by the daemon (optionally filtered by `--project`).
    List {
        /// Filter swarms belonging to a specific Project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Include archived swarms hidden from default listings.
        #[arg(long)]
        include_archived: bool,
    },
    /// Show roster status for a swarm.
    Status {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Include separately sampled session state, background tasks and cached health on this node.
        #[arg(long)]
        activity: bool,
    },
    /// Render the hierarchical parent-child agent tree for a swarm.
    Tree {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
    },
    /// Spawn a named worker (or sharded worker group) in a swarm.
    #[command(alias = "spawn")]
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
        tools: ServerToolFlags,
        /// Enable persistent mode on the spawned worker session(s).
        #[arg(long, conflicts_with = "no_persistent")]
        persistent: bool,
        /// Disable persistent mode on the spawned worker session(s), even when inherited.
        #[arg(long)]
        no_persistent: bool,
        /// Auto-retire (`force = false`) after completing a clean turn (preserves dirty worktrees).
        #[arg(long, conflicts_with = "persistent")]
        ephemeral: bool,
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
        /// Dispatch worker to a remote Personal Mesh peer by label or `PeerId`.
        #[arg(
            id = "worker_node",
            long = "on",
            alias = "placement",
            value_name = "LABEL|PEER",
            conflicts_with = "node_selector"
        )]
        node: Option<String>,
        /// Dispatch worker to a remote Personal Mesh peer matching a tag/capability/tier selector.
        #[arg(long, value_name = "TAG", conflicts_with = "worker_node")]
        node_selector: Option<String>,
        /// Provision and attach a sandbox from `~/.config/epsilon/compute.json` (`epsilon-compute-v1`).
        #[arg(long, value_name = "PROVIDER", conflicts_with_all = ["worker_node", "node_selector"])]
        provider: Option<String>,
        /// Optional provider-defined profile/flavor name (used with `--provider`).
        #[arg(long, value_name = "PROFILE", requires = "provider")]
        profile: Option<String>,
        /// Sandbox execution attachment mode (`auto`, `remote-exec`, or `mesh-peer`).
        #[arg(long, value_enum, requires = "provider")]
        attachment: Option<CliAttachmentMode>,
        /// Explicitly approve external compute spend for this spawn (`[D8]`).
        #[arg(long, requires = "provider")]
        approve_budget: bool,
    },
    /// Switch the model or server-side tools for a swarm member.
    Model {
        /// Target swarm member name.
        name: String,
        /// Optional new model identifier (preserves current model if omitted when toggling tools).
        model: Option<String>,
        #[command(flatten)]
        tools: ServerToolToggleFlags,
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
    #[command(alias = "rm", alias = "remove", alias = "retire")]
    Kill {
        /// Target swarm worker name.
        name: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Recursively kill the target worker and all its non-killed descendants atomically.
        #[arg(long, short = 'r')]
        recursive: bool,
        /// Force-remove dirty isolated worktrees.
        #[arg(long)]
        force: bool,
        /// Salvage uncommitted worktree changes before removing.
        #[arg(long)]
        salvage: bool,
        /// Requester agent name (defaults to `$EPSILON_AGENT`, else `coordinator`).
        #[arg(long, value_name = "NAME")]
        requester: Option<String>,
    },
    /// Archive (or unarchive) a swarm without deleting worktrees or session logs.
    Archive {
        /// Target swarm ID to archive or unarchive.
        #[arg(value_name = "SWARM_ID")]
        swarm_id: String,
        /// Restore an archived swarm back into active listings.
        #[arg(long)]
        unarchive: bool,
        /// Archive even while a member is currently working or has active background tasks.
        #[arg(long)]
        force: bool,
    },
    /// Wait reactively via `events.subscribe` (zero busy-polling) for swarm members to settle.
    Wait {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Member name(s) to watch (comma-separated or repeatable; defaults to all non-coordinator non-killed members).
        #[arg(long, value_name = "NAMES", value_delimiter = ',')]
        members: Vec<String>,
        /// Bounded timeout (default: `5m`; accepts humantime like `30s`, `5m`, or integer milliseconds).
        #[arg(
            long = "timeout",
            alias = "timeout-ms",
            value_name = "DURATION",
            value_parser = parse_duration_ms_arg
        )]
        timeout_ms: Option<u64>,
        /// Return as soon as ANY watched member reaches a settled state (`waiting`, `stopped`, or `killed`).
        #[arg(long)]
        any: bool,
    },
}

#[derive(Debug, Args)]
pub struct ProjectArgs {
    #[command(subcommand)]
    pub command: ProjectCommands,
}

#[derive(Debug, Subcommand)]
pub enum ProjectCommands {
    /// Initialize `epsilon.toml` and register a local project repository (canonical form of `epsilon init`).
    Init(InitArgs),
    /// Register a local repository (defaults to `.`), auto-detecting git root, slug, remote, and `epsilon.toml`.
    Add {
        /// Path inside the repository to register (defaults to current working directory).
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
        /// Explicit lowercase ASCII project slug (defaults to `epsilon.toml` slug or directory name).
        #[arg(long, value_name = "SLUG")]
        slug: Option<String>,
        /// Optional git remote URL override (defaults to `origin` remote when present).
        #[arg(long, value_name = "URL")]
        remote: Option<String>,
        /// Optional human-readable project title.
        #[arg(long, value_name = "TITLE")]
        title: Option<String>,
        /// Optional default model identifier for this project.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Optional fail-closed total token budget cap (unlimited when omitted).
        #[arg(long, value_name = "N")]
        max_tokens: Option<u64>,
        /// Optional project-scoped MCP configuration path.
        #[arg(long, value_name = "PATH")]
        mcp_config: Option<String>,
        /// Optional project-scoped skills search path(s).
        #[arg(long = "skills-path", value_name = "PATH")]
        skills_paths: Vec<String>,
        /// Post-session self-reflection policy (`off`, `on-anomaly`, or `always`).
        #[arg(long, value_name = "POLICY")]
        reflect: Option<String>,
        /// Project-scoped automatic `direnv` mode (`auto`, `on`, or `off`).
        #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
        direnv: Option<DirenvMode>,
        /// Explicitly trust repository-local `workspace.setup` hooks and `skills.paths` in `epsilon.toml`.
        #[arg(long)]
        trust_repo_config: bool,
    },
    /// Create a new Project boundary (`<home>/projects/<slug>/project.json`).
    Create {
        /// Lowercase ASCII project slug (`^[a-z0-9][a-z0-9_-]{0,63}$`).
        slug: String,
        /// Repository root path for this project.
        #[arg(long, value_name = "PATH")]
        repo: PathBuf,
        /// Optional git remote URL (normalized for cross-node auto-linking).
        #[arg(long, value_name = "URL")]
        remote: Option<String>,
        /// Optional human-readable project title (defaults to `<slug>`).
        #[arg(long, value_name = "TITLE")]
        title: Option<String>,
        /// Optional default model identifier inherited by swarms created in this project.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Fail-closed total token budget cap.
        #[arg(long, value_name = "N")]
        max_tokens: Option<u64>,
        /// Fail-closed prompt token budget cap.
        #[arg(long, value_name = "N")]
        max_prompt_tokens: Option<u64>,
        /// Fail-closed output token budget cap.
        #[arg(long, value_name = "N")]
        max_output_tokens: Option<u64>,
        /// Optional project-scoped MCP configuration path.
        #[arg(long, value_name = "PATH")]
        mcp_config: Option<String>,
        /// Optional project-scoped skills search path(s).
        #[arg(long = "skills-path", value_name = "PATH")]
        skills_paths: Vec<String>,
        /// Post-session self-reflection policy (`off`, `on-anomaly`, or `always`; default `on-anomaly`).
        #[arg(long, value_name = "POLICY")]
        reflect: Option<String>,
        /// Project-scoped automatic `direnv` mode (`auto`, `on`, or `off`).
        #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
        direnv: Option<DirenvMode>,
        /// Explicitly trust repository-local `workspace.setup` hooks and `skills.paths` in `epsilon.toml`.
        #[arg(long)]
        trust_repo_config: bool,
    },
    /// Update fields on an existing Project record.
    Update {
        /// Lowercase ASCII project slug.
        slug: String,
        /// Updated repository root path.
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        /// Updated git remote URL.
        #[arg(long, value_name = "URL")]
        remote: Option<String>,
        /// Updated human-readable project title.
        #[arg(long, value_name = "TITLE")]
        title: Option<String>,
        /// Updated default model identifier.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Updated fail-closed total token budget cap.
        #[arg(long, value_name = "N", conflicts_with = "clear_budget")]
        max_tokens: Option<u64>,
        /// Clear the project's token budget cap (unlimited).
        #[arg(long, conflicts_with = "max_tokens")]
        clear_budget: bool,
        /// Updated project-scoped MCP configuration path.
        #[arg(long, value_name = "PATH", conflicts_with = "clear_mcp_config")]
        mcp_config: Option<String>,
        /// Clear the project's explicit MCP configuration path.
        #[arg(long, conflicts_with = "mcp_config")]
        clear_mcp_config: bool,
        /// Updated project-scoped skills search path(s) (repeatable).
        #[arg(
            long = "skills-path",
            value_name = "PATH",
            conflicts_with = "clear_skills_paths"
        )]
        skills_paths: Vec<String>,
        /// Clear all project-scoped skills search paths.
        #[arg(long, conflicts_with = "skills_paths")]
        clear_skills_paths: bool,
        /// Post-session self-reflection policy (`off`, `on-anomaly`, or `always`).
        #[arg(long, value_name = "POLICY")]
        reflect: Option<String>,
        /// Project-scoped automatic `direnv` mode (`auto`, `on`, or `off`).
        #[arg(
            long = "direnv",
            value_name = "auto|on|off",
            value_parser = parse_direnv_mode_arg,
            conflicts_with = "clear_direnv"
        )]
        direnv: Option<DirenvMode>,
        /// Clear any project-scoped `direnv` mode override so sessions inherit the daemon default.
        #[arg(long, conflicts_with = "direnv")]
        clear_direnv: bool,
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
    /// Resolve a cross-node `ProjectSlug` via normalized git remote auto-linking & collision check.
    ResolveSlug {
        /// Local repository path.
        #[arg(long, value_name = "PATH")]
        repo: PathBuf,
        /// Optional git remote URL to normalize and match across paired mesh peers.
        #[arg(long, value_name = "URL")]
        remote: Option<String>,
        /// Optional proposed project slug.
        #[arg(long, value_name = "SLUG")]
        slug: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct UserAgentArgs {
    #[command(subcommand)]
    pub command: UserAgentCommands,
}

#[derive(Debug, Subcommand)]
pub enum UserAgentCommands {
    /// List configured Chief of Staff instances (Global CoS and Project CoS).
    List {
        /// Include disabled Project CoS instances.
        #[arg(long)]
        include_disabled: bool,
    },
    /// Initialize Global CoS (when `--project` is omitted) or enable a Project CoS (`--project`).
    Init {
        /// Optional project slug to enable a dedicated Project CoS (`cos.<slug>`).
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Home server identifier to pin CoS to (required for Global CoS, optional for Project CoS).
        #[arg(long, value_name = "ID")]
        server: Option<String>,
        /// Optional model identifier for CoS.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Project CoS boundary policy (`standard` or `sealed`).
        #[arg(long, value_name = "standard|sealed")]
        boundary: Option<String>,
        /// Project CoS replication scope (`mesh_wide` or `owner_devices_only`).
        #[arg(long, value_name = "mesh_wide|owner_devices_only")]
        replication: Option<String>,
    },
    /// Enable a dedicated Project Chief of Staff (`cos.<slug>`).
    Enable {
        /// Target project slug.
        #[arg(long, value_name = "SLUG")]
        project: String,
        /// Optional home server identifier.
        #[arg(long, value_name = "ID")]
        server: Option<String>,
        /// Optional model identifier.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Boundary policy (`standard` or `sealed`).
        #[arg(long, value_name = "standard|sealed")]
        boundary: Option<String>,
        /// Replication scope (`mesh_wide` or `owner_devices_only`).
        #[arg(long, value_name = "mesh_wide|owner_devices_only")]
        replication: Option<String>,
    },
    /// Disable a Project Chief of Staff (`cos.<slug>`).
    Disable {
        /// Target project slug.
        #[arg(long, value_name = "SLUG")]
        project: String,
    },
    /// Show the current Chief of Staff placement, monotonic epoch, and session ID.
    Status {
        /// Optional project slug to query `cos.<slug>` status instead of Global CoS.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
    },
    /// Read a fast zero-LLM digest snapshot across projects (or one `--project`).
    Digest {
        /// Optional project slug filter.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Omit Project CoS `MEMORY.md` status summaries.
        #[arg(long)]
        no_memory: bool,
    },
    /// Migrate Chief of Staff to a new pinned home server, bumping `epoch += 1`.
    Migrate {
        /// Optional project slug (`cos.migrate` on project CoS).
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// New home server identifier.
        #[arg(long, value_name = "ID")]
        server: String,
        /// Required current epoch fence to prevent split-brain migration.
        #[arg(long, value_name = "N")]
        expected_epoch: u64,
    },
    /// Ask Global CoS or delegate to a Project CoS (`--project <slug>`).
    Ask {
        /// Optional project slug to prompt `cos.<slug>` via `cos.prompt`.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Optional expected epoch fence.
        #[arg(long, value_name = "N")]
        expected_epoch: Option<u64>,
        /// Queue the prompt and return immediately (`status = "queued"`).
        #[arg(long)]
        no_wait: bool,
        /// Synchronous wait timeout (`1s..=10m`, default `2m`; accepts humantime or integer milliseconds).
        #[arg(
            long = "timeout",
            alias = "timeout-ms",
            value_name = "DURATION",
            value_parser = parse_duration_ms_arg
        )]
        timeout_ms: Option<u64>,
        /// Read prompt body from a file path or `-` for stdin.
        #[arg(long, value_name = "PATH|-")]
        file: Option<String>,
        /// Prompt words joined with spaces (optional when `--file` is supplied).
        #[arg(num_args = 0.., value_name = "PROMPT")]
        prompt: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct BoardArgs {
    #[command(subcommand)]
    pub command: BoardCommands,
}

#[derive(Debug, Subcommand)]
pub enum BoardCommands {
    /// Post a durable message (or typed Board v2 entry) to a swarm's shared board.
    Post {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Sender name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Honest non-impersonating delegator provenance (e.g. `--from chief-of-staff --delegated-by user`).
        #[arg(long, value_name = "NAME")]
        delegated_by: Option<String>,
        /// Explicit recipient(s) (e.g. `--to @worker` or `--to all`); repeatable.
        #[arg(long, value_name = "@NAME")]
        to: Vec<String>,
        /// Mark wake-up as urgent (`steer` if recipient is currently working).
        #[arg(long)]
        urgent: bool,
        /// Board v2 entry kind (`message`, `decision_request`, `handoff`, `task_card`, `review_verdict`, `system_alert`).
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Optional thread identifier for threaded Board v2 conversations.
        #[arg(long, value_name = "THREAD_ID")]
        thread: Option<String>,
        /// Copy the parent entry's `op_id` from `epsilon board get <SEQ> --swarm <ID> --json`.
        /// This flag treats sequence numbers as literal operation IDs.
        #[arg(long, value_name = "OP_ID")]
        reply_to: Option<String>,
        /// Optional structured JSON payload matching `--kind`.
        #[arg(long, value_name = "JSON")]
        payload_json: Option<String>,
        /// Read message body from a file path, or `-` for stdin.
        #[arg(long, value_name = "PATH|-", conflicts_with = "message")]
        file: Option<String>,
        /// Inline message body.
        message: Vec<String>,
    },
    /// Read one complete board entry by exact sequence number without advancing a cursor.
    Get {
        /// Positive sequence number on this node's swarm board.
        seq: std::num::NonZeroU64,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
    },
    /// Tail or filter messages from a swarm's durable board.
    #[command(alias = "read", alias = "list")]
    Tail {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Only return messages with `seq > since`.
        #[arg(long, value_name = "SEQ")]
        since: Option<u64>,
        /// Return only the last `N` matching messages (must be >= 1).
        #[arg(short = 'n', long, alias = "tail", value_name = "N")]
        limit: Option<usize>,
        /// Filter by Board v2 entry kind.
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Filter by Board v2 thread identifier.
        #[arg(long, value_name = "THREAD_ID")]
        thread: Option<String>,
        /// Only show unresolved entries.
        #[arg(long)]
        open_only: bool,
    },
    /// Append a causal `Resolve` operation for a prior Board v2 entry.
    Resolve {
        /// Target op_id of the Board v2 entry to resolve.
        op_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Resolver name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Resolution status (`resolved`, `approved`, `rejected`, `superseded`, `dismissed`).
        #[arg(long, default_value = "resolved", value_name = "STATUS")]
        status: String,
        /// Optional chosen option label when resolving a `decision_request`.
        #[arg(long, value_name = "OPTION")]
        choice: Option<String>,
        /// Optional rationale or summary note.
        #[arg(long, value_name = "TEXT")]
        rationale: Option<String>,
    },
    /// List threaded Board v2 conversations on a swarm board.
    Threads {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Show only threads with unresolved entries/decisions.
        #[arg(long)]
        open_only: bool,
    },
    /// List unresolved Board v2 `decision_request` entries.
    Open {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
    },
    /// Inspect read-only routing and direct causal response status for swarm board entries.
    Routing {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Inspect a single board entry by exact sequence number.
        #[arg(long, value_name = "SEQ", conflicts_with_all = ["since", "limit"])]
        seq: Option<u64>,
        /// Only inspect entries with `seq > since`.
        #[arg(long, value_name = "SEQ")]
        since: Option<u64>,
        /// Return only the last `N` matching entries (must be >= 1).
        #[arg(short = 'n', long, value_name = "N")]
        limit: Option<usize>,
        /// Filter by Board v2 thread identifier.
        #[arg(long, value_name = "THREAD_ID")]
        thread: Option<String>,
        /// Only show entries with at least one unconfirmed routed recipient (no direct reply/resolve).
        #[arg(long)]
        pending_only: bool,
    },
}

#[derive(Debug, Args)]
pub struct TaskArgs {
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
    #[command(visible_alias = "cancel")]
    Kill {
        /// Task identifier.
        id: String,
    },
}

#[derive(Debug, Args)]
pub struct ScheduleArgs {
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

/// Sandbox execution attachment mode selector on the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliAttachmentMode {
    Auto,
    #[value(name = "remote-exec", alias = "remote_exec")]
    RemoteExec,
    #[value(name = "mesh-peer", alias = "mesh_peer")]
    MeshPeer,
}

impl CliAttachmentMode {
    pub fn into_wire(self) -> Option<epsilon_proto::AttachmentMode> {
        match self {
            Self::Auto => None,
            Self::RemoteExec => Some(epsilon_proto::AttachmentMode::RemoteExec),
            Self::MeshPeer => Some(epsilon_proto::AttachmentMode::MeshPeer),
        }
    }
}

#[derive(Debug, Args)]
pub struct ComputeArgs {
    #[command(subcommand)]
    pub command: ComputeCommands,
}

#[derive(Debug, Subcommand)]
pub enum ComputeCommands {
    /// Scaffold a private (mode 0600) `compute.json` template without requiring a running daemon.
    Init {
        /// Custom output path (defaults to `<global_config_dir>/compute.json`).
        #[arg(long, value_name = "PATH")]
        path: Option<PathBuf>,
        /// Overwrite an existing regular `compute.json` file.
        #[arg(long)]
        force: bool,
    },
    /// List configured compute providers, capabilities, and fail-closed budget status.
    Providers,
    /// Provision a new ephemeral sandbox through a configured provider.
    Provision {
        /// Sandbox slug name (`[a-z0-9][a-z0-9_-]{0,62}`).
        name: String,
        /// Provider key from `~/.config/epsilon/compute.json` (defaults to `default_provider`).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        /// Provider-defined profile/flavor name (for example `small`, `medium`).
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Optional OCI image, template, or snapshot reference.
        #[arg(long, value_name = "IMAGE")]
        image: Option<String>,
        /// Desired absolute workspace directory path inside the sandbox.
        #[arg(long, value_name = "PATH")]
        workdir: Option<String>,
        /// Execution attachment mode (`auto`, `remote-exec`, or `mesh-peer`).
        #[arg(long, value_enum)]
        attachment: Option<CliAttachmentMode>,
        /// Advisory max lifetime (humantime like `30m`, `2h`, or integer seconds).
        #[arg(
            long = "ttl",
            alias = "ttl-secs",
            value_name = "DURATION",
            value_parser = parse_duration_secs_arg
        )]
        ttl_secs: Option<u64>,
        /// Advisory idle pause/stop threshold (humantime like `5m`, `300s`, or integer seconds).
        #[arg(
            long = "idle-timeout",
            alias = "idle-timeout-secs",
            value_name = "DURATION",
            value_parser = parse_duration_secs_arg
        )]
        idle_timeout_secs: Option<u64>,
        /// Estimated cost in cents charged against the fail-closed `[D8]` compute budget.
        #[arg(long, value_name = "CENTS", default_value_t = 0)]
        estimated_cost_cents: u64,
        /// Explicitly approve external compute spend for this call (`[D8]`).
        #[arg(long)]
        approve_budget: bool,
    },
    /// List sandboxes managed by configured compute providers.
    List {
        /// Filter to a single provider key.
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        /// Show only untracked orphan sandboxes discovered during startup reconciliation.
        #[arg(long)]
        orphans: bool,
    },
    /// Query status for an existing sandbox.
    Status {
        /// Sandbox identifier.
        id: String,
        /// Provider key (defaults to `default_provider`).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
    },
    /// Destroy an existing sandbox (fails closed on dirty workspaces unless `--salvage` or `--force`).
    Destroy {
        /// Sandbox identifier.
        id: String,
        /// Provider key (defaults to `default_provider`).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        /// Bypass dirty-workspace protection (`PR-09`) and force destruction.
        #[arg(long)]
        force: bool,
        /// Export a salvage artifact before destroying (`PR-09`).
        #[arg(long)]
        salvage: bool,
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
    Servers,
    /// List tools exposed by a configured MCP server.
    Tools {
        /// Configured MCP server name.
        server: String,
        /// Optional substring filter over tool names/descriptions.
        filter: Option<String>,
    },
    /// Invoke a tool on a persistent daemon-managed MCP server.
    Call {
        /// Configured MCP server name.
        server: String,
        /// Tool name on the server.
        tool: String,
        /// JSON arguments string, or `-` to read JSON arguments from stdin.
        #[arg(long, value_name = "JSON|-")]
        args: Option<String>,
    },
    /// Restart an unhealthy or stopped MCP server.
    Restart {
        /// Configured MCP server name.
        server: String,
    },
}

#[derive(Debug, Args, Default)]
pub struct ModelsArgs {}

const PATCH_AFTER_HELP: &str = "\
Examples:
  Raw multiline block stdin mode (`--stdin`, recommended for multi-line edits; no JSON escaping):
    epsilon patch --stdin <<'PATCH'
    FILE: src/lib.rs
    <<<<<<< SEARCH
    fn old<'a>(s: &'a str) -> &'a str {
        s
    }
    =======
    fn new<'a>(s: &'a str) -> &'a str {
        s.trim()
    }
    >>>>>>> REPLACE
    PATCH
    (Repeat blocks for multi-edit/multi-file patches; optional `LINES: A-B`, `STRICT: true`, and `replace_all: true` headers apply to the next block.)

  Hashline anchor stdin mode (zero transcription, matching `epsilon read --hashline`):
    epsilon patch --stdin <<'PATCH'
    FILE: src/lib.rs
    REPLACE 10:a4..12:f0
    replacement lines
    END
    INSERT_AFTER 20:3b
    inserted line
    END
    DELETE 30:7c
    PATCH

  Flag mode (single edit):
    epsilon patch --file src/lib.rs --old 'old text' --new 'new text'
    epsilon patch --file src/lib.rs --old-file old.txt --new-file new.txt --replace-all

  JSON stdin mode (`--stdin`, auto-detected when stdin starts with `{` or `[`; `replace_all` optional, default false):
    Single edit:
      epsilon patch --stdin <<'JSON'
      {\"file\":\"src/lib.rs\",\"old\":\"a\",\"new\":\"b\",\"replace_all\":false}
      JSON

    Single-file batch:
      epsilon patch --stdin <<'JSON'
      {\"file\":\"src/lib.rs\",\"edits\":[{\"old\":\"a\",\"new\":\"b\"},{\"old\":\"c\",\"new\":\"d\"}]}
      JSON

    Multi-file array:
      epsilon patch --stdin <<'JSON'
      [{\"file\":\"src/a.rs\",\"old\":\"x\",\"new\":\"y\"},{\"file\":\"src/b.rs\",\"old\":\"m\",\"new\":\"n\"}]
      JSON";

#[derive(Debug, Args)]
#[command(after_help = PATCH_AFTER_HELP)]
pub struct PatchArgs {
    /// Target file path (omit or pass `--stdin` to read raw SEARCH/REPLACE blocks or JSON from stdin).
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
    /// Read raw SEARCH/REPLACE blocks (recommended for multi-line edits) or JSON from stdin.
    #[arg(long)]
    pub stdin: bool,
    /// Restrict matching strictly to Tier 1 byte-exact matching (disable Tiers 2-5 normalization).
    #[arg(long)]
    pub strict: bool,
    /// Validate all hunks and print the patch report without modifying any files on disk.
    #[arg(long)]
    pub dry_run: bool,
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
    },
}

/// Signed PWA release manifest subcommands (`epsilon release`).
#[derive(Debug, Args)]
pub struct ReleaseArgs {
    #[command(subcommand)]
    pub command: ReleaseCommands,
}

#[derive(Debug, Subcommand)]
pub enum ReleaseCommands {
    /// Compute SHA-256 digests of allowlisted PWA assets and write a signed `release-manifest.json` + `.sig`.
    SignPwa {
        /// Directory containing the static PWA bundle.
        #[arg(long, value_name = "PWA_DIR")]
        dir: PathBuf,

        /// Ed25519 private signing key file (32 raw bytes, 64-char hex, or JSON `secret_key_hex`).
        #[arg(long, value_name = "ED25519_KEY_FILE")]
        key: PathBuf,

        /// Release version label (e.g. `0.1.0`).
        #[arg(long, value_name = "VER")]
        version: String,

        /// Strictly monotonic anti-downgrade release epoch (`>= 1`).
        #[arg(long, value_name = "N")]
        epoch: u64,

        /// Optional output directory for `release-manifest.json` and `.sig` (defaults to `--dir`).
        #[arg(long, value_name = "DIR")]
        out_dir: Option<PathBuf>,
    },
    /// Verify `release-manifest.json`, its Ed25519 signature, anti-downgrade epoch, and every asset SHA-256.
    VerifyPwa {
        /// Directory containing the signed static PWA bundle.
        #[arg(long, value_name = "PWA_DIR")]
        dir: PathBuf,

        /// Expected 64-character hex Ed25519 release signing public key.
        #[arg(long, value_name = "HEX")]
        pubkey: String,

        /// Minimum required anti-downgrade epoch (defaults to `1`).
        #[arg(long, default_value_t = 1, value_name = "N")]
        min_epoch: u64,
    },
}

#[cfg(test)]
mod tests {
    #[test]
    fn run_help_explains_fresh_session_skill_scope() {
        let err = super::parse_cli_from(["epsilon", "run", "--help"]).expect_err("run help");
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = err.to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for hint in [
            "fresh session with `builtin:<name>` or `global:<name>`",
            "Repeat for each Skill",
            "Omit `--session` and unset `EPSILON_SESSION`",
            "Mesh scope forbids `repo:` Skills even with `--cwd`",
        ] {
            assert!(help.contains(hint), "missing {hint} in {help}");
        }
    }
}
