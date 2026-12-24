//! Vendor-neutral remote compute and ephemeral sandbox provider adapter (`epsilon-compute-v1`).
//!
//! Connects `epsilon-core`'s pure [`SandboxProvider`], [`SandboxExecTransport`], and
//! [`BudgetedSandboxManager`] seams to:
//! - Any external provider binary speaking NDJSON JSON-RPC 2.0 over stdio
//!   ([`ExternalComputeProvider`]), configured strictly in mode-`0600`
//!   `~/.config/epsilon/compute.json` (`[D59]`, `PR-08`).
//! - A built-in zero-dependency local directory/process sandbox provider
//!   ([`LocalComputeProvider`]).
//! - Host-side `RemoteExec` adapters ([`RemoteProcessRunner`] and [`RemoteWorkspaceFs`]) that keep
//!   `AgentLoop`, session JSONL logs, and all LLM API keys strictly on the trusted host daemon.

pub mod config;
pub mod local;
pub mod protocol;
pub mod registry;
pub mod remote_exec;
pub mod remote_fs;
pub mod stdio;

pub use config::{
    COMPUTE_CONFIG_SCHEMA_VERSION, ComputeConfig, DEFAULT_EXEC_TIMEOUT_MS,
    DEFAULT_HELLO_TIMEOUT_MS, DEFAULT_PROVISION_TIMEOUT_MS, DEFAULT_STATUS_TIMEOUT_MS,
    MAX_COMPUTE_CONFIG_BYTES, ProviderEntry, ProviderKind,
};
pub use local::{LocalComputeProvider, seed_local_sandbox_workspace};
pub use protocol::{
    IncomingProviderFrame, MAX_FRAME_LINE_BYTES, MAX_JSON_DEPTH, ProviderRpcError,
    ProviderRpcRequest, check_json_depth, map_provider_rpc_error, parse_incoming_frame,
};
pub use registry::ComputeRegistry;
pub use remote_exec::{RemoteProcessRunner, TaskExitCallback};
pub use remote_fs::{DEFAULT_REMOTE_READ_MAX_BYTES, DEFAULT_REMOTE_WRITE_MODE, RemoteWorkspaceFs};
pub use stdio::ExternalComputeProvider;
