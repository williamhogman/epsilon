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
pub mod mcp;
pub mod mesh;
pub mod model;
pub mod project;
pub mod reflection;
pub mod rpc;
pub mod session;
pub mod swarm;
pub mod task;
pub mod tool;
pub mod user_agent;

pub use agent::{
    AgentKind, AgentLifecycleState, AgentRecord, AgentTreeNode, InboxItem, InboxItemKind,
};
pub use bus::{
    ALPN_DISPATCH, ALPN_FILE_TRANSFER, ALPN_MESH_CTRL, ALPN_RENDEZVOUS, ALPN_RPC_PROXY,
    ALPN_SWARM_SYNC, CausalClock, FileTransferChunk, FileTransferHeader, JoinCertClaims,
    MAX_PEER_ID_LEN, PeerId, PeerRole, RendezvousEnvelope, SignedJoinCert, SyncEnvelope,
    SyncOpKind, TransportLayer,
};
pub use card::{
    Card, CardChoice, CardKind, CardLifecycleState, CardPayload, CardResponse, CardResponsePayload,
    MAX_CARD_ACTIONS, MAX_CARD_BODY_BYTES, MAX_CARD_CHOICES, MAX_CARD_DATA_JSON_BYTES,
    MAX_CARD_TYPE_TAG_LEN,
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
pub use mcp::{McpCallResult, McpServerHealth, McpServerInfo, McpToolInfo, McpTransportKind};
pub use mesh::{
    CrossNodeBudgetSummary, GatewayNodeSnapshot, MAX_NODE_LABEL_LEN, MESH_INVITE_TOKEN_VERSION,
    MeshGatewaySnapshot, MeshInviteToken, NodeCapabilities, NodeCertClaims, NodeTrustTier,
    PeerRecord, ProjectSpendReport, RpcProxyRequest, RpcProxyResponse, RpcProxyWireFrame,
    SignedNodeCert, StreamScope,
};
pub use model::{ModelConfig, PromptMode, ThinkingLevel, TokenUsage};
pub use project::{
    MAX_PROJECT_SLUG_LEN, ProjectRecord, ProjectSlug, ProjectSlugResolution, RemoteProjectSummary,
    TokenBudget,
};
pub use reflection::{
    DEFAULT_TELEMETRY_QUERY_LIMIT, MAX_FINDING_CATEGORY_LEN, MAX_FINDING_EVIDENCE_BYTES,
    MAX_FINDING_FIX_BYTES, MAX_FINDING_SUMMARY_BYTES, MAX_REFLECTION_FINDINGS,
    MAX_REFLECTION_SUMMARY_BYTES, MAX_TELEMETRY_QUERY_LIMIT, ReflectionFinding, ReflectionPolicy,
    ReflectionRecord, ReflectionStatus, ReflectionTarget, SessionMetrics, SessionOutcome,
    SynthesisDigest,
};
pub use rpc::{
    EventEnvelope, EventScope, RpcError, RpcId, RpcOutcome, RpcRequest, RpcResponse, ServerFrame,
};
pub use session::{
    AssistantPart, EntryId, EntryKind, SessionEntry, SessionId, SessionMeta, SessionState,
    SystemNoticeKind,
};
pub use swarm::{
    AlertSeverity, BoardEntry, BoardEntryKind, BoardMessage, BoardPayload, BoardResolution,
    BoardResolutionStatus, BoardThreadSummary, MemberState, ResolvedBoardEntry, ReviewOutcome,
    SwarmId, SwarmMember, SwarmRoster, SwarmTreeNode, WorkspaceMode,
};
pub use task::{ScheduleId, ScheduleInfo, ScheduleKind, TaskId, TaskInfo, TaskState};
pub use tool::{
    BashArgs, CoreTool, ImageAttachment, ToolCall, ToolDefinition, ToolResult, ViewImageArgs,
};
pub use user_agent::{
    EpochFenceNotice, UserAgentBackupSnapshot, UserAgentPlacement, UserAgentRecord,
};
