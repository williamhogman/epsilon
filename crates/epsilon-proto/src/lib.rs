//! Pure wire and domain protocol types for `epsilon`.
//!
//! This crate performs zero OS or network I/O and uses `BTreeMap` rather than
//! `HashMap` to guarantee deterministic serialization (`PR-01`).

pub mod agent;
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
pub mod project;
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
    AgentDisposition, AgentKind, AgentLifecycleState, AgentRecord, AgentTreeNode, BlockReason,
    DrainInterruptPhase, DrainPhase, DrainPolicy, DrainSnapshot, InboxItem, InboxItemKind,
    SideEffectSafety, TerminalKind, WaitReason,
};
pub use bus::{
    ALPN_DISPATCH, ALPN_FILE_TRANSFER, ALPN_MESH_CTRL, ALPN_RENDEZVOUS, ALPN_RPC_PROXY,
    ALPN_RPC_STREAM, ALPN_SWARM_SYNC, CausalClock, EPSILON_RPC_ALPN, FileTransferChunk,
    FileTransferHeader, JoinCertClaims, MAX_PEER_ID_LEN, PeerId, PeerRole,
    RPC_PROTOCOL_VERSION_CURRENT, RPC_PROTOCOL_VERSION_MIN, RendezvousEnvelope, SignedJoinCert,
    SyncEnvelope, SyncOpKind, TransportLayer,
};
pub use card::{
    Card, CardChoice, CardKind, CardLifecycleState, CardPayload, CardResponse, CardResponsePayload,
    CardTransitionParams, CardTriageOp, MAX_CARD_ACTIONS, MAX_CARD_BODY_BYTES, MAX_CARD_CHOICES,
    MAX_CARD_DATA_JSON_BYTES, MAX_CARD_TYPE_TAG_LEN,
};
pub use compute::{BootstrapCommandPlan, ComputeBudget, VmHandle, VmSpec, VmState};
pub use dispatch::{
    ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, DEFAULT_MAX_CONCURRENT_REMOTE_WORKERS,
    DEFAULT_MAX_DISPATCH_TTL_MS, DispatchAck, DispatchAckStatus, DispatchWireFrame,
    InboundPolicyConfig, InboundPolicyMode, MAX_DISPATCH_ID_LEN, MAX_MOBILE_APPROVAL_TTL_MS,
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
pub use inbox::{InboxProjectionItem, InboxProjectionSnapshot, InboxTier, InboxTierCounts};
pub use mcp::{McpCallResult, McpServerHealth, McpServerInfo, McpToolInfo, McpTransportKind};
pub use mesh::{
    CrossNodeBudgetSummary, DaemonRpcMethod, GatewayNodeSnapshot, MAX_NODE_LABEL_LEN,
    MESH_INVITE_TOKEN_VERSION, MeshErrorKind, MeshGatewaySnapshot, MeshInviteToken,
    NodeCapabilities, NodeCertClaims, NodeHealthState, NodeTrustTier, PeerRecord,
    ProjectSpendReport, ReadOnlyProxyMethod, RpcAccessClass, RpcProxyRequest, RpcProxyResponse,
    RpcProxyWireFrame, SignedNodeCert, SignedPeerEndpointRecord, StreamScope, TransportPath,
    TunnelOpenResponse,
};
pub use model::{
    ModelConfig, PromptMode, ProviderErrorMeta, StreamWatchdogPhase, ThinkingLevel, TokenUsage,
};
pub use project::{
    DirenvMode, MAX_PROJECT_SLUG_LEN, ProjectRecord, ProjectSlug, ProjectSlugResolution,
    RemoteProjectSummary, TokenBudget,
};
pub use reflection::{
    DEFAULT_TELEMETRY_QUERY_LIMIT, MAX_FINDING_CATEGORY_LEN, MAX_FINDING_EVIDENCE_BYTES,
    MAX_FINDING_FIX_BYTES, MAX_FINDING_SUMMARY_BYTES, MAX_REFLECTION_FINDINGS,
    MAX_REFLECTION_SUMMARY_BYTES, MAX_TELEMETRY_QUERY_LIMIT, ReflectionFinding, ReflectionPolicy,
    ReflectionRecord, ReflectionStatus, ReflectionTarget, SessionMetrics, SessionOutcome,
    SynthesisDigest,
};
pub use rendezvous_v2::{
    ApprovalWakeupHint, ContactCard, MAX_CONTACT_BODY_BYTES, MAX_CONTACT_CARD_TTL_MS,
    MAX_CONTACT_CIPHERTEXT_BYTES, MAX_CONTACT_CLOCK_SKEW_MS, MAX_CONTACT_DIRECT_ADDRS,
    MAX_OFFLINE_CARD_BODY_BYTES, MAX_OFFLINE_NOTE_BODY_BYTES, MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES,
    MAX_OFFLINE_NOTE_PLAINTEXT_BYTES, MAX_OFFLINE_NOTE_TTL_MS, MAX_OFFLINE_NOTES_PER_MAILBOX,
    MAX_OFFLINE_NOTES_POLL_RESPONSE_BYTES, MAX_OFFLINE_PROMPT_BYTES, OfflineNote,
    OfflineNotePayload, PendingIntentKind, PendingIntentNote, RENDEZVOUS_V2_VERSION,
    SealedContactCard, SealedOfflineNote, SequencedOfflineNote, SyncWakeupNote, SyncWakeupReason,
};
pub use rpc::{
    EventEnvelope, EventScope, RpcError, RpcId, RpcOutcome, RpcRequest, RpcResponse, ServerFrame,
};
pub use scope::{MAX_SCOPE_ID_LEN, ScopeId, ScopeKind, ScopeNode, ScopePolicy};
pub use session::{
    AssistantPart, BranchOutcome, EntryId, EntryKind, SessionEntry, SessionId, SessionMeta,
    SessionState, SystemNoticeKind,
};
pub use skill::{
    BootSkillSnapshot, CausalProvenance, MAX_SKILL_NAME_LEN, SkillNamespace, SkillRef,
    StructuralHopKey,
};
pub use swarm::{
    AlertSeverity, BoardEntry, BoardEntryKind, BoardEventKind, BoardMessage, BoardPayload,
    BoardResolution, BoardResolutionStatus, BoardThreadSummary, MemberFaultCounters, MemberState,
    ResolvedBoardEntry, ReviewOutcome, SwarmId, SwarmMember, SwarmRoster, SwarmTreeNode,
    WorkspaceMode,
};
pub use task::{ScheduleId, ScheduleInfo, ScheduleKind, TaskId, TaskInfo, TaskState};
pub use tool::{
    BashArgs, CoreTool, ImageAttachment, ToolCall, ToolDefinition, ToolResult, ViewImageArgs,
};
pub use user_agent::{
    EpochFenceNotice, UserAgentBackupSnapshot, UserAgentPlacement, UserAgentRecord,
};
