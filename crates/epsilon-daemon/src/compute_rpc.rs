//! Daemon JSON-RPC handlers for vendor-neutral external/local compute sandbox lifecycle
//! (`epsilon-compute-v1`, `[D8]`, `PR-04`, `PR-08`, `PR-09`).

use std::collections::BTreeMap;
use std::sync::Arc;

use epsilon_core::{ProcessRunner, WorkspaceFs};
use epsilon_proto::{AttachmentMode, RpcError, SandboxHandle, SandboxSalvageFormat, SandboxSpec};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::state::{DaemonState, map_core_err, parse_optional_params, parse_params};

/// Per-session `RemoteExec` sandbox binding attaching a remote [`ProcessRunner`] and
/// [`WorkspaceFs`] to an [`epsilon_core::AgentLoop`] while keeping host `state_fs` isolated.
#[derive(Clone)]
pub struct SandboxSessionBinding {
    pub handle: SandboxHandle,
    pub runner: Arc<dyn ProcessRunner>,
    pub workspace_fs: Arc<dyn WorkspaceFs>,
}

/// Fail-closed persisted sandbox binding state for a session (`[D8]`, RFC §6.4).
///
/// If a daemon restarts and a previously bound session's compute provider is missing or
/// unavailable, the session remains marked [`Self::Unavailable`] and fails closed instead of
/// silently downgrading to host-local execution.
#[derive(Clone)]
pub enum SessionSandboxEntry {
    Bound(SandboxSessionBinding),
    Unavailable {
        handle: SandboxHandle,
        error: String,
    },
}

impl SessionSandboxEntry {
    pub fn handle(&self) -> &SandboxHandle {
        match self {
            Self::Bound(b) => &b.handle,
            Self::Unavailable { handle, .. } => handle,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeProvidersParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeProvisionParams {
    name: String,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    workdir: Option<String>,
    #[serde(default)]
    attachment: Option<AttachmentMode>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    provider_options: Value,
    #[serde(default)]
    estimated_cost_cents: u64,
    #[serde(default)]
    approve_budget: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeListParams {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    orphans: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeStatusParams {
    id: String,
    #[serde(default)]
    provider: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeDestroyParams {
    id: String,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    salvage: bool,
    #[serde(default)]
    format: Option<SandboxSalvageFormat>,
}

impl DaemonState {
    pub(crate) async fn rpc_compute_providers(&self, params: Value) -> Result<Value, RpcError> {
        let _: ComputeProvidersParams = parse_optional_params(params)?;
        let providers = self
            .compute_registry()
            .list_providers()
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "default_provider": self.compute_registry().default_provider(),
            "budget": self.compute_registry().budget(),
            "providers": providers,
        }))
    }

    pub(crate) async fn rpc_compute_provision(&self, params: Value) -> Result<Value, RpcError> {
        let p: ComputeProvisionParams = parse_params(params)?;
        let spec = SandboxSpec {
            name: p.name,
            provider: p.provider.unwrap_or_default(),
            profile: p.profile,
            image: p.image,
            workdir: p.workdir,
            attachment: p.attachment,
            ttl_secs: p.ttl_secs,
            idle_timeout_secs: p.idle_timeout_secs,
            env: p.env,
            provider_options: p.provider_options,
            estimated_cost_cents: p.estimated_cost_cents,
        };
        let handle = self
            .compute_registry()
            .provision(spec, p.approve_budget)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "sandbox": handle,
            "budget": self.compute_registry().budget(),
        }))
    }

    pub(crate) async fn rpc_compute_list(&self, params: Value) -> Result<Value, RpcError> {
        let p: ComputeListParams = parse_optional_params(params)?;
        let sandboxes = self
            .compute_registry()
            .list(p.provider.as_deref(), p.orphans)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "sandboxes": sandboxes,
            "budget": self.compute_registry().budget(),
        }))
    }

    pub(crate) async fn rpc_compute_status(&self, params: Value) -> Result<Value, RpcError> {
        let p: ComputeStatusParams = parse_params(params)?;
        let sandbox = self
            .compute_registry()
            .status(p.provider.as_deref(), &p.id)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "sandbox": sandbox }))
    }

    pub(crate) async fn rpc_compute_destroy(&self, params: Value) -> Result<Value, RpcError> {
        let p: ComputeDestroyParams = parse_params(params)?;
        if p.salvage {
            let outcome = self
                .compute_registry()
                .salvage_and_destroy(
                    p.provider.as_deref(),
                    &p.id,
                    p.format.unwrap_or(SandboxSalvageFormat::GitBundle),
                )
                .await
                .map_err(map_core_err)?;
            Ok(json!({
                "destroyed": outcome.destroyed,
                "salvage": outcome.salvage,
                "budget": self.compute_registry().budget(),
            }))
        } else {
            self.compute_registry()
                .destroy(p.provider.as_deref(), &p.id, p.force)
                .await
                .map_err(map_core_err)?;
            Ok(json!({
                "destroyed": true,
                "salvage": Value::Null,
                "budget": self.compute_registry().budget(),
            }))
        }
    }
}
