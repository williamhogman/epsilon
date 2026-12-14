//! Five-layer canonical RPC namespace aliases (`mesh.bus.*`, `mesh.cert.*`, `mesh.rendezvous.*`,
//! `models.cache.*`, `models.files.*`, `[D74]`, ADR 0020).
//!
//! Owned by `prim-layers-cleanup` during Phase 2.

use std::sync::Arc;

use epsilon_proto::RpcError;
use serde_json::Value;

use crate::state::DaemonState;

impl DaemonState {
    pub(crate) async fn rpc_mesh_bus_id(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_bus_id(params).await
    }

    pub(crate) async fn rpc_mesh_cert_issue(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_bus_cert_issue(params).await
    }

    pub(crate) async fn rpc_mesh_cert_verify(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_bus_cert_verify(params).await
    }

    pub(crate) async fn rpc_mesh_rendezvous_announce(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_announce(params).await
    }

    pub(crate) async fn rpc_mesh_rendezvous_discover(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_discover(params).await
    }

    pub(crate) async fn rpc_mesh_rendezvous_post(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_post(params).await
    }

    pub(crate) async fn rpc_mesh_rendezvous_poll(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_poll(params).await
    }

    pub(crate) async fn rpc_models_cache_create(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_create(params).await
    }

    pub(crate) async fn rpc_models_cache_get(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_get(params).await
    }

    pub(crate) async fn rpc_models_cache_list(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_list(params).await
    }

    pub(crate) async fn rpc_models_cache_update_ttl(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_update_ttl(params).await
    }

    pub(crate) async fn rpc_models_cache_delete(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_delete(params).await
    }

    pub(crate) async fn rpc_models_files_upload(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_file_upload(params).await
    }

    pub(crate) async fn rpc_models_files_get(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_file_get(params).await
    }

    pub(crate) async fn rpc_models_files_list(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_file_list(params).await
    }

    pub(crate) async fn rpc_models_files_delete(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_file_delete(params).await
    }
}
