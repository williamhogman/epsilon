//! Per-user persistent `epsilon` daemon hosting multi-workspace sessions, real OS process/FS
//! seams, sequenced event replay, reactive timers, multi-agent swarms, and persistent MCP pools
//! (ADR 0003..0009, ADR 0013, ADR 0016, PR-03..PR-09).

pub mod agent_rpc;
pub mod artifact_rpc;
pub mod blob_store;
pub mod board_v2;
pub mod bus_rpc;
pub mod card_rpc;
pub mod client;
pub mod compute_rpc;
pub mod direnv;
pub mod env_file;
pub mod events;
pub mod layers_rpc;
pub mod liveness;
pub mod loopback_ws;
pub mod mesh_authz;
pub mod mesh_dispatch;
pub mod mesh_gateway;
pub mod mesh_infra;
pub mod mesh_rpc;
pub mod mesh_sync;
pub mod noise_tunnel;
pub mod os_seams;
pub mod pairing_service;
pub mod private_io;
pub mod provider;
pub mod reflection;
pub mod relay_tunnel;
pub mod rendezvous_service;
pub mod server;
pub mod state;
pub mod transfer;
pub mod web_pairing;
pub mod webauthn_rpc;
pub mod workspace_file;

pub use blob_store::{
    BlobPutResult, BlobSliceResult, BlobStore, BlobStoreError, DEFAULT_GC_CREATION_GRACE_MS,
    DEFAULT_UPLOAD_IDLE_TIMEOUT_MS,
};
pub use bus_rpc::{DEFAULT_RENDEZVOUS_ANNOUNCE_TTL_MS, MAX_JOIN_CERT_TTL_MS};
pub use client::{RpcClient, RpcClientError, RpcClientResult};
pub use direnv::{
    DEFAULT_DIRENV_EXPORT_TIMEOUT, DEFAULT_DIRENV_MAX_ENTRIES,
    DEFAULT_DIRENV_MISSING_BINARY_TTL_MS, DEFAULT_DIRENV_SOFT_TTL_MS,
    DEFAULT_DIRENV_STATUS_TIMEOUT, DirenvConfig, DirenvDelta, DirenvResolution, OsDirenvResolver,
    VerifiedWorktree, detect_verified_linked_worktree, find_direnv_in_path, is_direnv_on_path,
    strip_ansi_escapes,
};
pub use env_file::{
    DAEMON_ENV_FILENAME, DaemonEnvStatus, MAX_DAEMON_ENV_BYTES, check_daemon_env_permissions,
    daemon_env_path, format_daemon_env_entries, load_daemon_env_file, parse_daemon_env_str,
    validate_env_key, write_daemon_env_file_atomic,
};
pub use events::{DEFAULT_EVENT_RING_CAPACITY, EventHub, EventSubscription, scope_matches};
pub use loopback_ws::{
    LoopbackWsHandle, MAX_LOOPBACK_ACTIVE_SESSIONS, MAX_LOOPBACK_GENERAL_PREAUTH,
    MAX_LOOPBACK_PAIRED_PREAUTH, MAX_LOOPBACK_PRE_HTTP_CONNS, MAX_PREAUTH_PER_ORIGIN,
    MAX_TRACKED_PREAUTH_ORIGINS, WsClientBinaryTransport, validate_loopback_host_header,
    validate_loopback_origin_header,
};
pub use mesh_authz::{
    EventFilterPolicy, MAX_REMOTE_SUBS_GLOBAL, MAX_REMOTE_SUBS_PER_PEER, RemoteSubscriptionGuard,
    RemoteSubscriptionTracker, RpcCallerContext, VerifiedMeshPeer,
};
pub use mesh_dispatch::DEFAULT_REMOTE_KILL_ACK_TIMEOUT_MS;
pub use mesh_gateway::{
    DEFAULT_GATEWAY_SNAPSHOT_TIMEOUT_MS, DEFAULT_RPC_PROXY_TIMEOUT_MS, MAX_RPC_PROXY_TIMEOUT_MS,
};
pub use mesh_infra::{
    MAX_MESH_INFRA_JSON_BYTES, MESH_INFRA_FILENAME, MESH_INFRA_VERSION, MeshInfraConfig,
    coord_origin_to_daemon_ws_url, load_mesh_infra_config, mesh_infra_path,
    remove_mesh_infra_config, save_mesh_infra_config,
};
pub use mesh_rpc::{
    DEFAULT_ROOT_NODE_CERT_TTL_MS, EncryptedCaRecovery, MAX_NODE_CERT_TTL_MS,
    canonicalize_relay_claim_origin, derive_daemon_relay_claim_token, derive_daemon_relay_slot_id,
};
pub use mesh_sync::{
    DEFAULT_SYNC_POLL_INTERVAL_MS, MAX_SYNC_POLL_INTERVAL_MS, MIN_SYNC_POLL_INTERVAL_MS,
    MeshControlFrame, RendezvousSyncSupervisor,
};
pub use noise_tunnel::{
    BinaryFrameTransport, ChannelFrameTransport, NOISE_TUNNEL_PROTOCOL_VERSION, NoiseControlOp,
    NoiseIkClient, NoiseIkClientConfig, TunnelTransportError, serve_noise_ik_tunnel,
};
pub use os_seams::{
    DEFAULT_BASH_WAIT_MS, DEFAULT_KILL_GRACE_MS, OsProcessRunner, OsWorkspaceFs, SystemClock,
    SystemRng,
};
pub use pairing_service::{PairV3JoinResult, execute_pair_v3_join, verify_pair_v3_issued_bundle};
pub use provider::{
    DEFAULT_OPENAI_FALLBACK_MODEL, ENV_EPSILON_DEFAULT_MODEL, ENV_EPSILON_MODEL, EnvOverlay,
    ModelProvider, MultiProviderEnvInit, MultiProviderModelClient, ProviderReadiness,
    ProviderRuntimeState, ReloadableModelClient, WatchdogModelClient, normalize_openai_model_id,
    provider_for_model, resolve_provider_readiness,
};
pub use relay_tunnel::{
    RelayClient, RelayTunnelConfig, RelayTunnelHandle, RelayVirtualStream,
    build_rustls_client_config, connect_ws_with_rustls, connect_ws_with_rustls_with_policy,
    connect_ws_with_rustls_with_policy_and_timeout,
};
pub use rendezvous_service::{
    DEFAULT_CONTACT_CARD_TTL_MS, DEFAULT_CONTACT_KEEPALIVE_INTERVAL_MS,
    DEFAULT_OFFLINE_NOTE_POLL_INTERVAL_MS, DrainNotesReport, MAX_PROCESSED_NOTE_IDS,
    RENDEZVOUS_CONFIG_FILENAME, RENDEZVOUS_CURSOR_FILENAME, RENDEZVOUS_KEY_FILENAME,
    RendezvousServiceConfig, RendezvousServiceStatus, redact_rendezvous_url_origin,
};
pub use server::{
    DaemonError, DaemonResult, DaemonServer, RunningDaemon, ShutdownHandle, serve_stream,
    serve_stream_with_caller,
};
pub use state::{
    DEFAULT_AUTO_COMPACT_KEEP_RECENT, DEFAULT_AUTO_COMPACT_PROMPT_TOKENS,
    DEFAULT_COMPACT_KEEP_RECENT, DEFAULT_DRAIN_TIMEOUT_MS,
    DEFAULT_LOOPBACK_WS_HANDSHAKE_TIMEOUT_MS, DEFAULT_LOOPBACK_WS_PORTS, DEFAULT_MODEL_NAME,
    DEFAULT_SCHEDULER_TICK_MS, DEFAULT_SHUTDOWN_DRAIN_BUDGET_MS, DRAIN_REVIVE_FILENAME,
    DaemonConfig, DaemonState, DrainController, DrainEvictionSummary, DrainReviveEntry,
    DrainReviveManifest, DrainReviveWork, MAX_GEMINI_FILE_UPLOAD_BYTES, ScopeSyncReviveOutcome,
    SessionSummary, error_codes, is_transient_model_error, map_core_err, mesh_rpc_error,
    project_key_for_workspace,
};
pub use transfer::{
    DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_BYTES, DEFAULT_TRANSFER_IDLE_TIMEOUT_MS,
    GIT_SYNC_STAGING_DIR, MAX_CONCURRENT_TRANSFERS, MAX_TRANSFER_CHUNK_BYTES,
    normalize_and_validate_git_branch, validate_git_ref,
};
pub use web_pairing::{
    MAX_WEB_PAIR_ATTEMPTS, MAX_WEB_PAIR_FRAME_BYTES, WebPairClientConfirm, WebPairClientHello,
    WebPairCompletion, WebPairHostHello, WebPairIssuedBundle, WebPairState, WebPairStatus,
    execute_web_pairing_client, format_web_pairing_uri, open_web_pair_bundle, seal_web_pair_bundle,
    serve_web_pairing_stream,
};
pub use workspace_file::OsSafeFileReader;
