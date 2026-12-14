//! Structured threaded Board v2 RPC handlers (`[D75]`, ADR 0020).
//!
//! Owned by `prim-board-v2` during Phase 2.

use std::sync::Arc;

use epsilon_proto::RpcError;
use serde_json::Value;

use crate::state::DaemonState;

impl DaemonState {
    pub(crate) async fn rpc_board_post_v2(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_board_post(params).await
    }

    pub(crate) async fn rpc_board_list(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_board_tail(params).await
    }

    pub(crate) async fn rpc_board_resolve(
        self: &Arc<Self>,
        _params: Value,
    ) -> Result<Value, RpcError> {
        Err(RpcError::new(
            RpcError::INTERNAL_ERROR,
            "board.resolve pending implementation",
        ))
    }

    pub(crate) async fn rpc_board_threads(&self, _params: Value) -> Result<Value, RpcError> {
        Err(RpcError::new(
            RpcError::INTERNAL_ERROR,
            "board.threads pending implementation",
        ))
    }
}
