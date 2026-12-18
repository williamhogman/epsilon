//! Per-user persistent `epsilon` daemon hosting multi-workspace sessions, real OS process/FS
//! seams, sequenced event replay, reactive timers, multi-agent swarms, and persistent MCP pools
//! (ADR 0003..0009, ADR 0013, ADR 0016, PR-03..PR-09).

pub mod agent_rpc;
pub mod board_v2;
pub mod bus_rpc;
pub mod card_rpc;
pub mod client;
pub mod direnv;
pub mod events;
pub mod layers_rpc;
pub mod mesh_dispatch;
pub mod mesh_gateway;
pub mod mesh_rpc;
pub mod mesh_sync;
pub mod mobile_bridge;
pub mod os_seams;
pub mod provider;
pub mod reflection;
pub mod server;
pub mod state;
pub mod transfer;

pub use bus_rpc::{DEFAULT_RENDEZVOUS_ANNOUNCE_TTL_MS, MAX_JOIN_CERT_TTL_MS};
pub use client::{RpcClient, RpcClientError, RpcClientResult};
pub use direnv::{
    DEFAULT_DIRENV_EXPORT_TIMEOUT, DEFAULT_DIRENV_MAX_ENTRIES,
    DEFAULT_DIRENV_MISSING_BINARY_TTL_MS, DEFAULT_DIRENV_SOFT_TTL_MS,
    DEFAULT_DIRENV_STATUS_TIMEOUT, DirenvConfig, DirenvDelta, DirenvResolution, OsDirenvResolver,
    VerifiedWorktree, detect_verified_linked_worktree, find_direnv_in_path, is_direnv_on_path,
    strip_ansi_escapes,
};
pub use events::{DEFAULT_EVENT_RING_CAPACITY, EventHub, EventSubscription, scope_matches};
pub use mesh_dispatch::DEFAULT_REMOTE_KILL_ACK_TIMEOUT_MS;
pub use mesh_gateway::{
    DEFAULT_GATEWAY_SNAPSHOT_TIMEOUT_MS, DEFAULT_RPC_PROXY_TIMEOUT_MS, MAX_RPC_PROXY_TIMEOUT_MS,
};
pub use mesh_rpc::{DEFAULT_ROOT_NODE_CERT_TTL_MS, EncryptedCaRecovery, MAX_NODE_CERT_TTL_MS};
pub use mesh_sync::{
    DEFAULT_SYNC_POLL_INTERVAL_MS, MAX_SYNC_POLL_INTERVAL_MS, MIN_SYNC_POLL_INTERVAL_MS,
    MeshControlFrame, RendezvousSyncSupervisor,
};
pub use mobile_bridge::{
    ACTIVE_POLL_INTERVAL_MS, DEFAULT_MOBILE_RELAY_KEY_FILENAME, DEFAULT_MOBILE_RELAY_URL_FILENAME,
    ERROR_BACKOFF_INITIAL_MS, ERROR_BACKOFF_MAX_MS, IDLE_POLL_INTERVAL_MS, MAX_RECENT_REQUEST_IDS,
    MOBILE_BRIDGE_CONFIG_FILENAME, MOBILE_BRIDGE_CURSOR_FILENAME, MobileBridgeConfig,
    MobileBridgeMethod, MobileBridgeStatus, redact_rendezvous_url_origin,
};
pub use os_seams::{
    DEFAULT_BASH_WAIT_MS, DEFAULT_KILL_GRACE_MS, OsProcessRunner, OsWorkspaceFs, SystemClock,
    SystemRng,
};
pub use provider::{
    ModelProvider, MultiProviderEnvInit, MultiProviderModelClient, normalize_openai_model_id,
    provider_for_model,
};
pub use server::{
    DaemonError, DaemonResult, DaemonServer, RunningDaemon, ShutdownHandle, serve_stream,
};
pub use state::{
    DEFAULT_AUTO_COMPACT_KEEP_RECENT, DEFAULT_AUTO_COMPACT_PROMPT_TOKENS,
    DEFAULT_COMPACT_KEEP_RECENT, DEFAULT_DRAIN_TIMEOUT_MS, DEFAULT_MODEL_NAME,
    DEFAULT_SCHEDULER_TICK_MS, DRAIN_REVIVE_FILENAME, DaemonConfig, DaemonState, DrainReviveEntry,
    DrainReviveManifest, DrainReviveWork, MAX_GEMINI_FILE_UPLOAD_BYTES, SessionSummary,
    error_codes, map_core_err, project_key_for_workspace,
};
pub use transfer::{
    DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_BYTES, DEFAULT_TRANSFER_IDLE_TIMEOUT_MS,
    GIT_SYNC_STAGING_DIR, MAX_CONCURRENT_TRANSFERS, MAX_TRANSFER_CHUNK_BYTES,
    normalize_and_validate_git_branch, validate_git_ref,
};
