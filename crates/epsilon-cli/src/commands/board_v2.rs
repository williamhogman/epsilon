//! Board v2 CLI handler (`[D75]`, ADR 0020).
//!
//! Owned by `prim-board-v2` during Phase 2.

use epsilon_daemon::RpcClient;

use super::swarm::run_board_command_legacy;
use super::{BoardArgs, CliResult};

pub(super) async fn run_board_v2_command(client: &RpcClient, args: BoardArgs) -> CliResult<()> {
    run_board_command_legacy(client, args).await
}
