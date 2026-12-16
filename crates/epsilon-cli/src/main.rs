use std::process::ExitCode;

use clap::Parser;
use epsilon_cli::commands::{Cli, Commands, run_cli};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    #[cfg(unix)]
    // SAFETY: Restores standard Unix pipeline semantics so `epsilon ... | head` exits cleanly
    // instead of panicking on `Broken pipe (os error 32)`.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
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
            eprintln!("error: {err}");
            ExitCode::FAILURE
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
