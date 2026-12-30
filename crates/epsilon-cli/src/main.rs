use std::process::ExitCode;

use clap::Parser;
use epsilon_cli::commands::{Cli, CliError, Commands, run_cli};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    // Only short-lived CLI subcommands restore standard Unix `SIGPIPE = SIG_DFL` pipeline
    // semantics so `epsilon ... | head` exits cleanly without panicking on `Broken pipe`.
    // Long-lived server/interactive surfaces (`daemon`, `web`, `tui`, `attach`, `ssh`, and bare
    // `epsilon` which launches TUI) MUST retain Rust's default `SIG_IGN` so closed client
    // sockets/pipes return `EPIPE` instead of terminating the process.
    let retain_sigpipe_ign = cli.ssh.is_some()
        || matches!(
            cli.command,
            None | Some(Commands::Daemon(_))
                | Some(Commands::Web(_))
                | Some(Commands::Tui(_))
                | Some(Commands::Attach(_))
                | Some(Commands::Ssh(_))
                | Some(Commands::Bootstrap(_))
                | Some(Commands::Node(_))
                | Some(Commands::Mesh(_))
                | Some(Commands::Cp(_))
                | Some(Commands::GitSync(_))
        );
    #[cfg(unix)]
    if !retain_sigpipe_ign {
        // SAFETY: Setting `SIGPIPE` to `SIG_DFL` is async-signal-safe and restricted to
        // short-lived CLI commands after argument parsing.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    // Let `run_daemon_command` initialize its own INFO-level stderr tracing subscriber for
    // foreground/detached daemon runs, while keeping non-daemon CLI/TUI commands quiet at WARN.
    let is_daemon_serve = matches!(
        cli.command,
        Some(Commands::Daemon(ref args)) if args.action.is_none()
    );
    if !is_daemon_serve {
        init_tracing();
    }
    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // The harness can merge stderr into stdout. Keep JSON results parseable.
            if !matches!(err, CliError::ReportedJson(_)) {
                eprintln!("error: {err}");
            }
            ExitCode::from(err.exit_code())
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
