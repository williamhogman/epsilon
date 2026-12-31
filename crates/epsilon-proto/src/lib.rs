//! Pure wire and domain protocol types for `epsilon`.
//!
//! This crate performs zero OS or network I/O and uses `BTreeMap` rather than
//! `HashMap` to guarantee deterministic serialization (`PR-01`).

pub mod agent;
pub mod artifact;
pub mod bus;
pub mod card;
pub mod compute;
pub mod dispatch;
pub mod event;
pub mod health;
pub mod inbox;
pub mod mcp;
pub mod mesh;
pub mod model;
pub mod pairing;
pub mod project;
pub mod qr;
pub mod reflection;
pub mod rendezvous_v2;
pub mod rpc;
pub mod scope;
pub mod session;
pub mod skill;
pub mod swarm;
pub mod task;
pub mod tool;
pub mod user_agent;

pub use agent::{
    AGENT_TREE_SCHEMA_VERSION, AgentDisposition, AgentId, AgentKind, AgentLifecycleState,
    AgentNode, AgentRecord, AgentTreeNode, AgentTreeSnapshot, BlockReason, BoardBinding,
    DrainInterruptPhase, DrainPhase, DrainPolicy, DrainSnapshot, InboxItem, InboxItemKind,
    LiveTurnPhase, MAX_AGENT_SLUG_LEN, PrivacyBoundary, SideEffectSafety, TerminalKind, WaitReason,
    validate_agent_slug,
};
pub use artifact::{
    ArtifactBlobMeta, ArtifactBlobRef, ArtifactEntry, ArtifactGcParams, ArtifactGcReport,
    ArtifactGetParams, ArtifactListParams, ArtifactListResponse, ArtifactPinParams,
    ArtifactProvenance, ArtifactPublishParams, ArtifactPublishResponse, ArtifactPublishSource,
    ArtifactPutBeginParams, ArtifactPutBeginResponse, ArtifactPutChunkParams,
    ArtifactPutChunkResponse, ArtifactReadParams, ArtifactReadResponse, ArtifactReadSlice,
    ArtifactRef, ArtifactRetention, ArtifactStatParams, ArtifactStatResponse, ArtifactUnpinParams,
    CardRefRole, DEFAULT_MAX_ARTIFACT_BYTES, EpsilonUri, FileAnchor, FileDiffParams,
    FileDiffResponse, FilePresentationRef, FileReadParams, FileReadResponse, FileRef, FileRootRef,
    FileStatParams, FileStatResponse, LiveFileSnapshotHint, LiveFileStatus,
    MAX_ANCHOR_EXCERPT_BYTES, MAX_ARTIFACT_FILENAME_BYTES, MAX_ARTIFACT_INLINE_BYTES,
    MAX_FILE_READ_LINE_BYTES, MAX_FILE_READ_LINES, MAX_MEDIA_TYPE_BYTES,
    MAX_PRESENTATION_CHUNK_BYTES, MAX_PRESENTATION_PATH_DEPTH, MAX_PRESENTATION_REL_PATH_BYTES,
    MAX_PRESENTED_FILES_PER_CARD, PresentationDisposition, PresentedFile, Sha256Digest,
    is_forbidden_bidi_or_invisible, is_valid_git_oid, parse_epsilon_uri,
    validate_artifact_filename, validate_media_type, validate_presentation_rel_path,
};
pub use bus::{
    ALPN_FILE_TRANSFER, ALPN_MESH_CTRL, ALPN_RENDEZVOUS, ALPN_RPC_STREAM, ALPN_SWARM_SYNC,
    CausalClock, EPSILON_PAIR_ALPN, EPSILON_RPC_ALPN, FileTransferChunk, FileTransferHeader,
    JoinCertClaims, MAX_PEER_ID_LEN, PeerId, PeerRole, RPC_PROTOCOL_VERSION_CURRENT,
    RPC_PROTOCOL_VERSION_MIN, RendezvousEnvelope, SignedJoinCert, TransportLayer,
};
pub use card::{
    Card, CardAnswerDeliveryStatus, CardChoice, CardKind, CardLifecycleState, CardPayload,
    CardResponse, CardResponsePayload, CardTransitionParams, CardTriageOp, MAX_CARD_ACTIONS,
    MAX_CARD_BODY_BYTES, MAX_CARD_CHOICES, MAX_CARD_DATA_JSON_BYTES, MAX_CARD_DEDUP_KEY_BYTES,
    MAX_CARD_REPLY_TO_MEMBER_BYTES, MAX_CARD_TRIAGE_RECOMMENDATION_CHARS, MAX_CARD_TYPE_TAG_LEN,
};
pub use compute::{
    AttachmentMode, BootstrapCommandPlan, COMPUTE_PROTOCOL_VERSION_V1, ComputeBudget,
    ComputeProviderInfo, ProviderCapabilities, SANDBOX_ERR_AUTH_REQUIRED,
    SANDBOX_ERR_BUSY_OR_QUOTA, SANDBOX_ERR_DIRTY_WORKSPACE, SANDBOX_ERR_EXEC_TIMEOUT,
    SANDBOX_ERR_NOT_FOUND, SANDBOX_ERR_PATH_OUTSIDE_WORKSPACE, SandboxExecChunk,
    SandboxExecOutputStream, SandboxExecRequest, SandboxExecResult, SandboxHandle,
    SandboxSalvageFormat, SandboxSalvageResult, SandboxSignal, SandboxSpec, SandboxState,
    SandboxSyncDirection, SandboxSyncResult, SandboxSyncSpec, VmHandle, VmSpec, VmState,
};
pub use dispatch::{
    ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, DEFAULT_MAX_CONCURRENT_REMOTE_WORKERS,
    DEFAULT_MAX_DISPATCH_TTL_MS, DispatchAck, DispatchAckStatus, InboundPolicyConfig,
    InboundPolicyMode, MAX_DISPATCH_ID_LEN, MAX_MOBILE_APPROVAL_TTL_MS,
    MOBILE_PAIRING_BUNDLE_VERSION, MOBILE_PAIRING_URI_PREFIX, MobilePairingBundle,
    MobileRendezvousMessage, ProjectInboundPolicy, RemoteDispatchOp, RemoteDispatchRequest,
    SignedMobileApprovalDecision,
};
pub use event::{DaemonEvent, StreamChannel};
pub use health::{
    AgentHealthSnapshot, AgentStatusBadge, BadgeTone, DescendantForensicRow, DrainEvictOutcome,
    EnforcementMode, EscalationLevel, ExplicitWaitHint, FaultClass, FaultEnforcementTrack,
    ForensicBundle, ForensicCaptureStatus, GraceSnooze, LivenessConfidence, LivenessTier,
    ProcessWorktreeHold, Sampled, SignalCompleteness, StuckRecoveryStage, SubprocessStuckCause,
    SubprocessStuckReport, UnavailableReason, WatchdogMode, WorktreeHoldKind,
    WorktreeLivenessCheck,
};
pub use inbox::{
    InboxProjectionItem, InboxProjectionSnapshot, InboxTier, InboxTierCounts,
    cmp_inbox_projection_items,
};
pub use mcp::{McpCallResult, McpServerHealth, McpServerInfo, McpToolInfo, McpTransportKind};
pub use mesh::{
    CosSummary, CrossNodeBudgetSummary, DEFAULT_MIGRATING_GRACE_MS, DaemonRpcMethod,
    GatewayNodeSnapshot, IdempotentRpcIntent, MAX_IDEMPOTENT_RPCS, MAX_IN_FLIGHT_RPCS,
    MAX_NODE_LABEL_LEN, MAX_SCOPE_WATERMARKS, MESH_INVITE_TOKEN_VERSION, MeshErrorKind,
    MeshGatewaySnapshot, MeshInviteToken, MeshRelaySummary, MuxUiState, NodeCapabilities,
    NodeCertClaims, NodeHealthState, NodeTrustTier, NoiseRouteMux, PeerRecord, ProjectSpendReport,
    RelayTunnelStatusSummary, RouteKind, RouteTransitionOutcome, RpcAccessClass, RpcCosPolicy,
    RpcHopPolicy, RpcMethodSpec, RpcMultiplayerScope, RpcResponseFilter, RpcScopeExtractor,
    RpcUaGuard, ScopeWatermark, SignedNodeCert, SignedPeerEndpointRecord, StreamScope,
    TransportPath, TunnelOpenResponse, WebAuthnApprovalAssertion, WebAuthnCredentialRecord,
    is_strict_128_bit_hex,
};
pub use mesh_wire::is_strict_64_lower_hex;
pub use model::{
    ModelConfig, ModelProvider, PromptMode, ProviderErrorMeta, StreamWatchdogPhase, ThinkingLevel,
    TokenUsage, provider_for_model,
};
pub use pairing::{
    DEFAULT_PAIR_V3_TTL_MS, MAX_PAIR_V3_FRAME_BYTES, MAX_PAIR_V3_HINT_LEN,
    MAX_PAIR_V3_PENDING_SESSIONS, MAX_PAIR_V3_TTL_MS, MAX_PAIR_V3_URI_BYTES, PAIR_V3_MAC_BYTES,
    PAIR_V3_NONCE_BYTES, PAIR_V3_SECRET_BYTES, PAIR_V3_SESSION_ID_BYTES, PAIRING_URI_V1_PREFIX,
    PAIRING_URI_V2_PREFIX, PAIRING_URI_V3_PREFIX, PAIRING_V3_VERSION, PairV3Completion,
    PairV3HostChallengeAck, PairV3IssuedBundle, PairV3JoinRequest, PairV3Payload,
    PairV3SessionState, PairV3SessionStatus, RedactedPairingUri, is_strict_lower_hex,
    reject_if_pairing_uri_v1, validate_pair_direct_addr, validate_pair_node_label,
    validate_pair_relay_hint,
};
pub use project::{
    CosBoundaryPolicy, DirenvMode, MAX_PROJECT_SLUG_LEN, ProjectCosConfig, ProjectKind,
    ProjectRecord, ProjectSlug, ProjectSlugResolution, RemoteProjectSummary, ReplicationScope,
    TokenBudget,
};
pub use qr::{DEFAULT_QR_QUIET_ZONE, EcLevel, MAX_QR_VERSION, MIN_QR_VERSION, QrCode, QrError};
pub use reflection::{
    DEFAULT_TELEMETRY_QUERY_LIMIT, FlywheelHealthStatus, MAX_COMMIT_REF_LEN,
    MAX_TELEMETRY_QUERY_LIMIT, ReflectionPolicy, SessionMetrics, SessionOutcome, TelemetryStatus,
};
pub use rendezvous_v2::{
    ApprovalWakeupHint, ContactCard, MAX_CONTACT_BODY_BYTES, MAX_CONTACT_CARD_TTL_MS,
    MAX_CONTACT_CIPHERTEXT_BYTES, MAX_CONTACT_CLOCK_SKEW_MS, MAX_CONTACT_DIRECT_ADDRS,
    MAX_OFFLINE_AGENT_PATH_BYTES, MAX_OFFLINE_ATTACHMENT_CAP_LEN, MAX_OFFLINE_ATTACHMENT_CAPS,
    MAX_OFFLINE_CARD_BODY_BYTES, MAX_OFFLINE_IDEMPOTENCY_KEY_LEN, MAX_OFFLINE_NOTE_BODY_BYTES,
    MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES, MAX_OFFLINE_NOTE_PLAINTEXT_BYTES, MAX_OFFLINE_NOTE_TTL_MS,
    MAX_OFFLINE_NOTES_PER_MAILBOX, MAX_OFFLINE_NOTES_POLL_RESPONSE_BYTES, MAX_OFFLINE_PROMPT_BYTES,
    OfflineNote, OfflineNotePayload, PendingIntentKind, PendingIntentNote, RENDEZVOUS_V2_VERSION,
    SealedContactCard, SealedOfflineNote, SequencedOfflineNote, SyncWakeupNote, SyncWakeupReason,
};
pub use rpc::{
    EventEnvelope, EventScope, RpcError, RpcId, RpcOutcome, RpcRequest, RpcResponse, ServerFrame,
};
pub use scope::{
    LOCAL_APPROVALS_SCOPE_ID, MAX_SCOPE_ID_LEN, ScopeId, ScopeKind, ScopeNode, ScopePolicy,
};
pub use session::{
    AssistantPart, BranchOutcome, EntryId, EntryKind, SessionEntry, SessionId, SessionMeta,
    SessionState, SystemNoticeKind, render_code_execution_result_display,
    render_executable_code_display,
};
pub use skill::{
    BootSkillSnapshot, CausalProvenance, MAX_SKILL_NAME_LEN, SkillNamespace, SkillRef,
    StructuralHopKey,
};
pub use swarm::{
    AlertSeverity, BoardEntry, BoardEntryKind, BoardEventKind, BoardPayload, BoardReadView,
    BoardResolution, BoardResolutionStatus, BoardThreadSummary, MAX_BOARD_READ_FRAME_BYTES,
    MemberFaultCounters, MemberState, ResolvedBoardEntry, ReviewOutcome, SwarmId, SwarmMember,
    SwarmRoster, SwarmTreeNode, WorkspaceMode,
};
pub use task::{ScheduleId, ScheduleInfo, ScheduleKind, TaskId, TaskInfo, TaskState};
pub use tool::{
    BashArgs, CoreTool, ImageAttachment, ToolCall, ToolDefinition, ToolResult, ViewImageArgs,
};
pub use user_agent::{
    CosBackupSnapshot, CosDigestSnapshot, CosRecord, EpochFenceNotice,
    MESH_COS_PROVENANCE_PARAM_KEY, MESH_COS_SCOPE_ID, MeshCosCallerProvenance, ProjectCosDigest,
    UserAgentBackupSnapshot, UserAgentPlacement, UserAgentRecord,
};
