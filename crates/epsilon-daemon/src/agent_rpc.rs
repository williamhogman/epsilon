//! Unified Layer-2 `Agent` RPC handlers (`[D73]`, ADR 0020).
//!
//! Owned by `prim-agent-unify` during Phase 2.

use std::sync::Arc;

use epsilon_proto::RpcError;
use serde_json::Value;

use crate::state::DaemonState;

impl DaemonState {
    pub(crate) async fn rpc_agent_list(&self, _params: Value) -> Result<Value, RpcError> {
        Err(RpcError::new(
            RpcError::INTERNAL_ERROR,
            "agent.list pending implementation",
        ))
    }

    pub(crate) async fn rpc_agent_get(&self, _params: Value) -> Result<Value, RpcError> {
        Err(RpcError::new(
            RpcError::INTERNAL_ERROR,
            "agent.get pending implementation",
        ))
    }

    pub(crate) async fn rpc_agent_tree(&self, _params: Value) -> Result<Value, RpcError> {
        Err(RpcError::new(
            RpcError::INTERNAL_ERROR,
            "agent.tree pending implementation",
        ))
    }

    pub(crate) async fn rpc_agent_spawn(
        self: &Arc<Self>,
        _params: Value,
    ) -> Result<Value, RpcError> {
        Err(RpcError::new(
            RpcError::INTERNAL_ERROR,
            "agent.spawn pending implementation",
        ))
    }
}
