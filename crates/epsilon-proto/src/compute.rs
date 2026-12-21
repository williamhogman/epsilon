use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current external compute provider JSON-RPC protocol version (`epsilon-compute-v1`).
pub const COMPUTE_PROTOCOL_VERSION_V1: u32 = 1;

/// Standard `epsilon-compute-v1` JSON-RPC application error code: sandbox not found.
pub const SANDBOX_ERR_NOT_FOUND: i64 = -32001;
/// Standard `epsilon-compute-v1` JSON-RPC application error code: sandbox busy or quota exceeded.
pub const SANDBOX_ERR_BUSY_OR_QUOTA: i64 = -32002;
/// Standard `epsilon-compute-v1` JSON-RPC application error code: provider auth required.
pub const SANDBOX_ERR_AUTH_REQUIRED: i64 = -32003;
/// Standard `epsilon-compute-v1` JSON-RPC application error code: dirty workspace refusal (`PR-09`).
pub const SANDBOX_ERR_DIRTY_WORKSPACE: i64 = -32004;
/// Standard `epsilon-compute-v1` JSON-RPC application error code: command execution timed out.
pub const SANDBOX_ERR_EXEC_TIMEOUT: i64 = -32005;
/// Standard `epsilon-compute-v1` JSON-RPC application error code: path escapes workspace (`PR-08`).
pub const SANDBOX_ERR_PATH_OUTSIDE_WORKSPACE: i64 = -32006;

/// Execution attachment mode supported by a compute provider (`epsilon-compute-v1`, `PR-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentMode {
    /// Agentless execution: `AgentLoop`, session logs, and LLM keys remain on the host daemon
    /// while `bash` and workspace file I/O execute through the provider protocol.
    RemoteExec,
    /// Autonomous remote execution: sandbox runs a headless `epsilon` daemon enrolled as an
    /// `EphemeralVm` peer on the Personal Mesh.
    MeshPeer,
}

/// Capabilities declared by a compute provider during `provider.hello` (`epsilon-compute-v1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    #[serde(default)]
    pub protocol_version: u32,
    #[serde(default)]
    pub remote_exec: bool,
    #[serde(default)]
    pub mesh_peer: bool,
    #[serde(default)]
    pub pause_resume: bool,
    #[serde(default)]
    pub file_io: bool,
    #[serde(default)]
    pub git_sync: bool,
    #[serde(default)]
    pub salvage_export: bool,
    #[serde(default)]
    pub control_callback: bool,
    #[serde(default)]
    pub supported_profiles: Vec<String>,
}

/// Declarative, vendor-neutral specification for provisioning an ephemeral sandbox
/// (`epsilon-compute-v1`, `[D8]`, `[D59]`, `PR-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSpec {
    pub name: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<AttachmentMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub provider_options: Value,
    #[serde(default)]
    pub estimated_cost_cents: u64,
}

/// Lifecycle state of a sandbox managed by a `SandboxProvider` (`epsilon-compute-v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Provisioning,
    Running,
    Paused,
    Stopped,
    Destroyed,
    Failed,
}

/// Handle returned by a `SandboxProvider` identifying a provisioned sandbox instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxHandle {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub state: SandboxState,
    pub attachment: AttachmentMode,
    pub workspace_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub estimated_cost_cents: u64,
    #[serde(default)]
    pub created_at_ms: u64,
}

/// Execution request payload sent over `sandbox.exec` (`epsilon-compute-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxExecRequest {
    pub id: String,
    pub exec_id: String,
    pub command: String,
    pub cwd: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub stdin_open: bool,
}

/// Output stream tag for `sandbox.exec.output` notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxExecOutputStream {
    Stdout,
    Stderr,
}

/// Streamed output chunk delivered via `sandbox.exec.output` notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxExecChunk {
    pub exec_id: String,
    pub stream: SandboxExecOutputStream,
    pub data_b64: String,
}

/// Final completion result returned by `sandbox.exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxExecResult {
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default)]
    pub timed_out: bool,
}

/// Signal selector for `sandbox.exec.cancel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SandboxSignal {
    Term,
    Kill,
}

/// Salvage export artifact format for `sandbox.salvage` (`PR-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxSalvageFormat {
    GitBundle,
    TarZst,
}

/// Result of `sandbox.salvage` (`PR-09`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSalvageResult {
    pub dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_b64: Option<String>,
    #[serde(default)]
    pub summary: String,
}

/// Workspace sync direction for `sandbox.sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxSyncDirection {
    Push,
    Pull,
}

/// Workspace sync payload for `sandbox.sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSyncSpec {
    pub id: String,
    pub direction: SandboxSyncDirection,
    pub kind: SandboxSalvageFormat,
    pub target_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
}

/// Result returned by `sandbox.sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSyncResult {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
}

/// Public summary of a configured compute provider returned by `compute.providers` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeProviderInfo {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_attachment: Option<AttachmentMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_profile: Option<String>,
    pub capabilities: ProviderCapabilities,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Fail-closed compute spend and instance cap budget (`[D8]`, `[D50]`, ADR 0018).
///
/// `owner_approved` defaults to `false` so external compute spend always fails closed
/// until explicitly authorized by the owner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeBudget {
    pub max_instances: u32,
    pub max_spend_cents: u64,
    #[serde(default)]
    pub active_instances: u32,
    #[serde(default)]
    pub spent_cents: u64,
    #[serde(default)]
    pub owner_approved: bool,
}

/// Lifecycle state of a compute VM instance managed behind `ComputeProvider` (`[D50]`, ADR 0018).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Provisioning,
    Running,
    Stopped,
    Destroyed,
    Failed,
}

/// Declarative specification for provisioning and bootstrapping a single VM (`[D50]`, `[D60]`, ADR 0018).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSpec {
    pub name: String,
    pub provider: String,
    pub machine_type: String,
    pub region: String,
    pub nix_flake_ref: String,
    pub ssh_user: String,
    pub ssh_key_path: String,
    pub join_cert_runtime_path: String,
    pub estimated_cost_cents: u64,
    #[serde(default)]
    pub enable_gcp_oslogin: bool,
}

/// Handle returned by a `ComputeProvider` identifying a provisioned VM instance (`[D50]`, ADR 0018).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHandle {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub address: String,
    pub state: VmState,
    pub estimated_cost_cents: u64,
    pub created_at_ms: u64,
}

/// Pure, shell-free argv bootstrap plan produced for `nixos-anywhere` and optional GCP OS Login
/// (`[D60]`, ADR 0018).
///
/// `argv` holds ordered executable argument vectors (never shell command strings).
/// `extra_files_rel_paths` maps logical staged secret roles (such as `"join_cert"`) to their
/// deterministic relative destination paths inside `--extra-files` (outside `/nix/store`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapCommandPlan {
    pub argv: Vec<Vec<String>>,
    #[serde(default)]
    pub extra_files_rel_paths: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_budget_defaults_fail_closed_for_owner_approval() {
        let default_budget = ComputeBudget::default();
        assert!(!default_budget.owner_approved);
        assert_eq!(default_budget.max_instances, 0);
        assert_eq!(default_budget.max_spend_cents, 0);
        assert_eq!(default_budget.active_instances, 0);
        assert_eq!(default_budget.spent_cents, 0);

        // Deserializing JSON without `owner_approved` also fails closed (`false`).
        let parsed: ComputeBudget =
            serde_json::from_str(r#"{"max_instances":1,"max_spend_cents":500}"#)
                .expect("deserialize ComputeBudget");
        assert!(!parsed.owner_approved);
        assert_eq!(parsed.active_instances, 0);
        assert_eq!(parsed.spent_cents, 0);
    }

    #[test]
    fn compute_protocol_types_round_trip_deterministically() {
        let spec = VmSpec {
            name: "worker-vm-01".to_owned(),
            provider: "gcp".to_owned(),
            machine_type: "e2-standard-4".to_owned(),
            region: "us-central1-a".to_owned(),
            nix_flake_ref: "/home/operator/infra#epsilon-vm".to_owned(),
            ssh_user: "nixos".to_owned(),
            ssh_key_path: "/home/operator/.ssh/id_ed25519".to_owned(),
            join_cert_runtime_path: "/var/lib/epsilon/join-cert.json".to_owned(),
            estimated_cost_cents: 250,
            enable_gcp_oslogin: true,
        };
        let encoded = serde_json::to_string(&spec).expect("serialize VmSpec");
        let decoded: VmSpec = serde_json::from_str(&encoded).expect("deserialize VmSpec");
        assert_eq!(decoded, spec);

        let handle = VmHandle {
            id: "vm-0001".to_owned(),
            name: spec.name.clone(),
            provider: spec.provider.clone(),
            address: "203.0.113.10".to_owned(),
            state: VmState::Running,
            estimated_cost_cents: 250,
            created_at_ms: 1_700_000_000_000,
        };
        let encoded_handle = serde_json::to_string(&handle).expect("serialize VmHandle");
        assert!(encoded_handle.contains("\"running\""));
        let decoded_handle: VmHandle =
            serde_json::from_str(&encoded_handle).expect("deserialize VmHandle");
        assert_eq!(decoded_handle, handle);

        let mut extra = BTreeMap::new();
        extra.insert(
            "join_cert".to_owned(),
            "var/lib/epsilon/join-cert.json".to_owned(),
        );
        let plan = BootstrapCommandPlan {
            argv: vec![vec!["nixos-anywhere".to_owned(), "--flake".to_owned()]],
            extra_files_rel_paths: extra,
        };
        let encoded_plan = serde_json::to_string(&plan).expect("serialize BootstrapCommandPlan");
        let decoded_plan: BootstrapCommandPlan =
            serde_json::from_str(&encoded_plan).expect("deserialize BootstrapCommandPlan");
        assert_eq!(decoded_plan, plan);
    }

    #[test]
    fn sandbox_protocol_types_round_trip_and_ignore_unknown_fields() {
        let mut env = BTreeMap::new();
        env.insert("RUST_LOG".to_owned(), "info".to_owned());
        let spec = SandboxSpec {
            name: "build-box-1".to_owned(),
            provider: "docker-local".to_owned(),
            profile: Some("medium".to_owned()),
            image: Some("ubuntu:24.04".to_owned()),
            workdir: Some("/workspace".to_owned()),
            attachment: Some(AttachmentMode::RemoteExec),
            ttl_secs: Some(3600),
            idle_timeout_secs: Some(600),
            env,
            provider_options: serde_json::json!({"cpus": 4}),
            estimated_cost_cents: 50,
        };
        let encoded = serde_json::to_string(&spec).expect("serialize SandboxSpec");
        let decoded: SandboxSpec = serde_json::from_str(&encoded).expect("deserialize SandboxSpec");
        assert_eq!(decoded, spec);

        let handle_json = r#"{
            "id": "sbx-001",
            "name": "build-box-1",
            "provider": "docker-local",
            "state": "running",
            "attachment": "remote_exec",
            "workspace_path": "/workspace",
            "estimated_cost_cents": 50,
            "created_at_ms": 1700000000000,
            "future_extension_field": "ignored_cleanly"
        }"#;
        let handle: SandboxHandle =
            serde_json::from_str(handle_json).expect("forward-compatible SandboxHandle parse");
        assert_eq!(handle.state, SandboxState::Running);
        assert_eq!(handle.attachment, AttachmentMode::RemoteExec);
        assert_eq!(handle.workspace_path, "/workspace");
        assert_eq!(handle.peer_id, None);

        let caps_json = r#"{
            "protocol_version": 1,
            "remote_exec": true,
            "file_io": true,
            "salvage_export": true,
            "supported_profiles": ["small", "medium"],
            "unknown_cap": true
        }"#;
        let caps: ProviderCapabilities =
            serde_json::from_str(caps_json).expect("forward-compatible ProviderCapabilities");
        assert_eq!(caps.protocol_version, COMPUTE_PROTOCOL_VERSION_V1);
        assert!(caps.remote_exec);
        assert!(caps.file_io);
        assert!(caps.salvage_export);
        assert!(!caps.mesh_peer);

        let signal_json = serde_json::to_string(&SandboxSignal::Term).expect("serialize signal");
        assert_eq!(signal_json, "\"TERM\"");
        let sig_back: SandboxSignal = serde_json::from_str("\"KILL\"").expect("deserialize KILL");
        assert_eq!(sig_back, SandboxSignal::Kill);
    }
}
