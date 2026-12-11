use clap::{Parser, Subcommand};
use epsilon_daemon::DaemonConfig;

/// Native Rust coding-agent harness (`epsilon`).
#[derive(Debug, Parser)]
#[command(name = "epsilon", version, about = "Native Rust coding-agent harness")]
struct Cli {
    /// Target a remote daemon over SSH (`epsilon --ssh <host> <subcommand>`).
    #[arg(long, global = true)]
    ssh: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start or manage the per-user epsilon daemon.
    Daemon,
    /// Bridge stdio JSON-RPC frames to the local per-user daemon.
    Attach {
        #[arg(long)]
        stdio: bool,
        #[arg(long)]
        autostart: bool,
    },
    /// Attach interactive TUI to a remote VM over SSH.
    Ssh { host: String, path: Option<String> },
    /// Run a headless prompt against a session.
    Run { prompt: String },
    /// Inspect or control multi-agent swarms.
    Swarm,
    /// Post to or tail a swarm's durable message board.
    Board,
    /// Manage reactive one-shot and cron schedules.
    Schedule,
    /// Inspect or control daemon-supervised background bash tasks.
    Task,
    /// Inspect or invoke daemon-managed MCP servers and tools.
    Mcp,
    /// Apply structured multi-line patches cleanly from bash.
    Patch,
}

fn main() {
    let cli = Cli::parse();
    let cfg = DaemonConfig::default_paths();
    match cli.command {
        None => {
            println!("epsilon TUI stub (socket: {})", cfg.socket_path.display());
        }
        Some(cmd) => {
            println!("epsilon subcommand stub: {cmd:?} (ssh: {:?})", cli.ssh);
        }
    }
}
