//! Per-user `epsilon` daemon hosting sessions, tasks, schedules, swarms, and MCP pools (ADR 0005).

use std::path::PathBuf;

/// Configuration for the per-user Unix-socket daemon (`~/.epsilon/daemon.sock`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
}

impl DaemonConfig {
    /// Resolve default per-user paths under `~/.epsilon`.
    pub fn default_paths() -> Self {
        let base = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".epsilon");
        let socket_path = base.join("daemon.sock");
        Self {
            state_dir: base,
            socket_path,
        }
    }
}

/// Daemon server stub (full Unix-socket RPC and supervisor runtime lands in Phase C).
#[derive(Debug, Clone)]
pub struct Daemon {
    pub config: DaemonConfig,
}

impl Daemon {
    pub fn new(config: DaemonConfig) -> Self {
        Self { config }
    }
}
