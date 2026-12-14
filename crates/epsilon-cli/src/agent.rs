//! Unified Layer-2 `epsilon agent {list,get,tree}` CLI subcommand (`[D73]`, ADR 0020).
//!
//! Owned by `prim-agent-unify` during Phase 2.

use clap::{Args, Subcommand};
use epsilon_daemon::RpcClient;

use crate::commands::{CliError, CliResult};

/// Arguments for `epsilon agent`.
#[derive(Debug, Args)]
pub struct AgentArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: AgentCommands,
}

#[derive(Debug, Subcommand)]
pub enum AgentCommands {
    /// List unified Layer-2 agents (solo sessions, swarm members, and User Agent).
    List {
        /// Optional filter by kind (`solo`, `swarm_member`, or `user_agent`).
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Optional filter by swarm ID.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Optional filter by project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
    },
    /// Inspect one agent by `agent_id` or `session_id`.
    Get {
        /// Agent identifier (`<session_id>`, `<swarm_id>/<name>`, or `user-agent`).
        agent_id: String,
    },
    /// Render the unified hierarchical agent tree across solo, swarm, and User Agent.
    Tree {
        /// Optional filter by swarm ID.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
    },
}

pub async fn run_agent_command(_client: &RpcClient, _args: AgentArgs) -> CliResult<()> {
    Err(CliError::Usage(
        "epsilon agent pending implementation".to_owned(),
    ))
}
