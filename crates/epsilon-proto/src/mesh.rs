//! Pure protocol types for the Personal Multi-Project, Multi-Node Mesh (`[D66]`, `[D67]`, ADR 0019).
//!
//! Performs zero OS or network I/O and compiles cleanly on `wasm32-unknown-unknown`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use mesh_wire::cert::{
    DEFAULT_NODE_CERT_DOMAIN, NodeTrustTier, WebAuthnApprovalAssertion, WebAuthnCredentialRecord,
};
pub use mesh_wire::identity::{
    DEFAULT_PEER_ENDPOINT_DOMAIN, MAX_NODE_LABEL_LEN, MESH_INVITE_TOKEN_VERSION, MeshErrorKind,
    NodeCapabilities, NodeHealthState, SignedPeerEndpointRecord, TransportPath, TunnelOpenResponse,
};
pub use mesh_wire::route_mux::{
    DEFAULT_MIGRATING_GRACE_MS, IdempotentRpcIntent, MAX_IDEMPOTENT_RPCS, MAX_IN_FLIGHT_RPCS,
    MAX_SCOPE_WATERMARKS, MuxUiState, NoiseRouteMux, RouteKind, RouteTransitionOutcome,
    ScopeWatermark, is_strict_128_bit_hex,
};

use crate::bus::PeerId;
use crate::project::{CosBoundaryPolicy, ProjectRecord, ProjectSlug, ReplicationScope};
use crate::scope::ScopeId;
use crate::session::SessionId;
use crate::swarm::{SwarmId, SwarmRoster};

/// Claims embedded in a Personal Mesh node certificate (`[D66]`, `[D67]`, ADR 0019),
/// specialized to [`ProjectSlug`] scopes.
pub type NodeCertClaims = mesh_wire::NodeCertClaims<ProjectSlug>;

/// Signed Personal Mesh node certificate specialized to [`ProjectSlug`] scopes.
pub type SignedNodeCert = mesh_wire::SignedNodeCert<ProjectSlug>;

/// Persisted peer membership record specialized to [`ProjectSlug`] certificate scopes.
pub type PeerRecord = mesh_wire::PeerRecord<ProjectSlug>;

/// Out-of-band onboarding token specialized to [`ProjectSlug`] certificate scopes.
pub type MeshInviteToken = mesh_wire::MeshInviteToken<ProjectSlug>;

/// Logical authorization scope carried on multiplexed `iroh` QUIC bus streams (`[D66]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamScope {
    MeshControl,
    Swarm {
        swarm_id: SwarmId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
    },
}

/// Best-effort per-node project token spend report (`[D71]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSpendReport {
    pub peer_id: PeerId,
    pub peer_label: String,
    pub project: ProjectSlug,
    #[serde(default)]
    pub spent_prompt_tokens: u64,
    #[serde(default)]
    pub spent_output_tokens: u64,
    #[serde(default)]
    pub spent_total_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cap_total_tokens: Option<u64>,
    pub reported_at_ms: u64,
}

/// Aggregated cross-node project `TokenBudget` summary preserving local fail-closed caps
/// (`[D71]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossNodeBudgetSummary {
    pub project: ProjectSlug,
    #[serde(default)]
    pub local_spent_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cap_total: Option<u64>,
    #[serde(default)]
    pub aggregate_spent_total: u64,
    #[serde(default)]
    pub per_node: Vec<ProjectSpendReport>,
}

/// Six-tier zero-trust security access class for every daemon RPC method (`SEC-01..SEC-06`,
/// `[D68]`, ADR 0019, ADR 0024).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcAccessClass {
    /// Strictly local Unix socket only; unconditionally denied over remote iroh QUIC for all tiers.
    LocalOnly,
    /// Privileged node/owner administrative operations; remote `OwnerDevice` only.
    OwnerAdmin,
    /// Project-scoped mutations; `OwnerDevice` (scoped if `allowed_projects` set) or policy-gated
    /// `DevServer` (`Auto` in `inbound-policy.json`); hard-denied for `EphemeralVm`.
    ProjectMutate,
    /// Project-scoped read/inspection operations with strict precheck and response post-filtering.
    ScopedRead,
    /// Node-level non-mutating metadata and summary reads.
    NodeRead,
    /// Full-duplex live event subscription (`events.subscribe`).
    EventStream,
}

impl RpcAccessClass {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::OwnerAdmin => "owner_admin",
            Self::ProjectMutate => "project_mutate",
            Self::ScopedRead => "scoped_read",
            Self::NodeRead => "node_read",
            Self::EventStream => "event_stream",
        }
    }
}

impl fmt::Display for RpcAccessClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Remote Chief of Staff (CoS) authorization policy (`[D58]`, `PR-08`, `SEC-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcCosPolicy {
    /// Default policy for the method's [`RpcAccessClass`]:
    /// - `OwnerAdmin`: denied to all remote CoS callers.
    /// - `NodeRead`: allowed for Global CoS, denied to Project CoS.
    /// - `ProjectMutate` / `ScopedRead`: subject to normal scope & Sealed guards.
    Default,
    /// Explicitly permitted to verified remote CoS callers on `OwnerAdmin`, or explicitly
    /// permitted to scoped/project CoS on `NodeRead` (`daemon.ping`).
    AllowCos,
    /// Permitted to verified remote Global CoS (`user-agent`) only on `OwnerAdmin`
    /// (`user_agent.status`).
    AllowGlobalCosOnly,
    /// Hard-denied to remote Global CoS (`user-agent`) on `NodeRead` (`PR-08` Sealed isolation).
    DenyGlobalCos,
}

/// Cross-CA shared-swarm multiplayer scope requirement (`crates/epsilon-coord/src/multiplayer.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcMultiplayerScope {
    /// Denied to cross-CA multiplayer members (fail-closed default).
    Denied,
    /// Read-only board / swarm status (`SwarmBoardRead`).
    BoardRead,
    /// Collaborator board write (`SwarmBoardPost`).
    BoardPost,
    /// Read-only card inspection (`SwarmCardRead`).
    CardRead,
    /// Collaborator card mutation / triage (`SwarmCardRespond`).
    CardRespond,
    /// Collaborator prompt execution (`SwarmPrompt`).
    Prompt,
}

/// `SEC-10` anti-hop / anti-fan-out policy enforced on remote `MeshPeer` invocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcHopPolicy {
    /// No special forwarding-param rewriting or anti-hop rejection.
    None,
    /// Reject non-null `peer_id` / `node` / `ssh_host` forwarding params (`SEC-10` anti-hop).
    RejectForwardingParams,
    /// Reject non-null `origin_peer` param (`SEC-10 hop_count == 0`, artifact reads).
    RejectOriginPeer,
    /// Force `refresh_remote = false` (`mesh.gateway.snapshot`).
    ForceLocalSnapshot,
    /// Force `include_remote = false` and dispatch local inbox projection (`inbox.list`).
    ForceLocalInbox,
    /// Forbid `A -> B -> A` loop back to `caller_peer` (`swarm.add`, `agent.spawn`).
    AntiLoop,
}

/// Declarative target-scope extractor describing how a method identifies its target project/scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcScopeExtractor {
    /// Unscoped / global method (or `LocalOnly` / `NodeRead` / `EventStream`).
    None,
    /// Explicit `slug` / `project` parameter (`project.{get,update,resolve_slug}`, `cos.{status,digest,prompt}`).
    ProjectParam,
    /// Optional `project` / `swarm_id` filter parameter (`swarm.list`, `agent.list`, `agent.tree`, `inbox.list`, `telemetry.*`, `mesh.budget.summary`).
    OptionalProjectFilter,
    /// Target `swarm_id` parameter (`swarm.{status,tree,sync.status,kill,archive,model,set_model}`, `board.*`).
    SwarmId,
    /// Target `session_id` parameter (`session.{open,tree,prompt,cancel,switch_branch,compact,set_model,set_tools,promote}`, `schedule.create`, `agent.{forensics,health,snooze_grace}`).
    SessionId,
    /// Target `agent_id` parameter (`agent.{get,branches,digest,send,kill,archive,model,switch_branch,compact,migrate,nudge,unstick,salvage}`).
    AgentId,
    /// Target `task_id` / `id` parameter (`task.{status,input,kill}`).
    TaskId,
    /// Target `schedule_id` / `id` parameter (`schedule.cancel`).
    ScheduleId,
    /// Card target (`card_id` / `swarm_id` / `scope_id`: `card.*`).
    CardScope,
    /// Artifact target (`artifact_id` / `upload_id` / provenance: `artifact.*`).
    ArtifactScope,
    /// Live workspace root/file path (`file.{stat,read,diff}`, `mcp.*`, `transfer.*`, `git.bundle_*`).
    WorkspacePath,
    /// Approval / inbox target (`approval_id` / `card_id` / `item_id`: `inbox.{approve,deny,respond,triage,approve_signed}`).
    InboxTarget,
    /// Creation / spawn target (`swarm.create`, `swarm.add`, `session.create`, `agent.spawn`).
    CreateTarget,
}

/// Declarative UserAgent / CoS isolation guard (`SEC-06`, `SEC-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcUaGuard {
    /// No special UserAgent/CoS read guard.
    None,
    /// Target `session_id` must not be a pinned CoS / UserAgent session.
    DenyCosSessionParam,
    /// Target `task_id` must not belong to a pinned CoS / UserAgent session.
    DenyCosTaskParam,
    /// Target `agent_id` must not resolve to a pinned CoS / UserAgent node.
    DenyCosAgentParam,
    /// Target card/artifact scope must not belong to a pinned CoS / UserAgent scope.
    DenyCosCardOrArtifact,
    /// Target file path must not point into CoS / UserAgent private state.
    DenyCosFilePath,
}

/// Declarative post-dispatch response redaction / scope-filtering shape (`SEC-06`, `SEC-11`, `[D58]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcResponseFilter {
    /// No post-dispatch response filtering/redaction.
    None,
    /// Filter `sessions` array (`session.list`, `agent.health`).
    SessionsArray,
    /// Filter `tasks` array (`task.list`).
    TasksArray,
    /// Filter `schedules` array (`schedule.list`).
    SchedulesArray,
    /// Filter `sessions`, `projects`, `swarms`, and clear `cos_agents` (`mesh.node.summary`).
    NodeSummary,
    /// Filter `projects` array by `slug` (`project.list`).
    ProjectsArray,
    /// Filter `swarms` array by `project`/`swarm_id` (`swarm.list`).
    SwarmsArray,
    /// Filter `agents` array + `nodes` array + update `count` (`agent.list`).
    AgentsArray,
    /// Filter `roots` tree + `nodes` array + update `total` (`agent.tree`).
    AgentTree,
    /// Filter `nodes` array (`agent.digest`).
    AgentDigestNodes,
    /// Filter `cards` array + update `count` & `open_count` (`card.list`).
    CardsArray,
    /// Filter `projection.items` / `items` + recompute inbox counts (`inbox.list`).
    InboxProjection,
    /// Filter per-project `projects` / `policies` / `sessions` summaries (`telemetry.status`).
    TelemetryStatus,
    /// Filter telemetry `sessions` array (`telemetry.sessions`).
    TelemetrySessions,
    /// Filter per-project `projects` array + recompute budget totals (`mesh.budget.summary`).
    BudgetSummary,
}

/// Compile-time declarative policy specification for one [`DaemonRpcMethod`] (`SEC-01..SEC-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RpcMethodSpec {
    pub method: DaemonRpcMethod,
    pub name: &'static str,
    pub access: RpcAccessClass,
    pub cos_policy: RpcCosPolicy,
    pub multiplayer_scope: RpcMultiplayerScope,
    pub hop_policy: RpcHopPolicy,
    pub scope_extractor: RpcScopeExtractor,
    pub ua_guard: RpcUaGuard,
    pub response_filter: RpcResponseFilter,
}

macro_rules! define_rpc_methods {
    (
        $(
            $variant:ident => $name:literal {
                access: $access:ident,
                cos: $cos:ident,
                mp: $mp:ident,
                hop: $hop:ident,
                scope: $scope:ident,
                ua: $ua:ident,
                filter: $filter:ident $(,)?
            }
        ),* $(,)?
    ) => {
        /// Exhaustive compile-time catalog of every daemon JSON-RPC method, generated alongside
        /// its [`RpcMethodSpec`] from ONE declarative table (`SEC-01..SEC-12`, `[D68]`, ADR 0024).
        ///
        /// Unknown methods are rejected fail-closed (`METHOD_NOT_FOUND` / `AuthDenied`) and
        /// never fall through to an implicit default tier.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum DaemonRpcMethod {
            $(
                #[serde(rename = $name)]
                $variant,
            )*
        }

        impl DaemonRpcMethod {
            /// All catalogued daemon RPC methods in canonical tier order.
            pub const ALL: &'static [Self] = &[
                $(Self::$variant,)*
            ];

            /// Return the exact JSON-RPC wire method name.
            pub const fn as_method_name(&self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            /// Parse a JSON-RPC wire method name fail-closed (`None` for any unknown method).
            pub fn from_method_name(method: &str) -> Option<Self> {
                match method {
                    $($name => Some(Self::$variant),)*
                    _ => None,
                }
            }

            /// Return the compile-time declarative [`RpcMethodSpec`] for this method.
            pub const fn spec(self) -> RpcMethodSpec {
                match self {
                    $(
                        Self::$variant => RpcMethodSpec {
                            method: Self::$variant,
                            name: $name,
                            access: RpcAccessClass::$access,
                            cos_policy: RpcCosPolicy::$cos,
                            multiplayer_scope: RpcMultiplayerScope::$mp,
                            hop_policy: RpcHopPolicy::$hop,
                            scope_extractor: RpcScopeExtractor::$scope,
                            ua_guard: RpcUaGuard::$ua,
                            response_filter: RpcResponseFilter::$filter,
                        },
                    )*
                }
            }

            /// Return the mandatory authorization tier for this method (`SEC-01`).
            pub const fn access_class(&self) -> RpcAccessClass {
                self.spec().access
            }

            /// Return `true` iff this method mutates state or performs privileged administrative
            /// side effects requiring anti-replay enforcement on unary RPC proxy frames (`SEC-09`).
            pub const fn is_mutating(&self) -> bool {
                matches!(
                    self.access_class(),
                    RpcAccessClass::LocalOnly
                        | RpcAccessClass::OwnerAdmin
                        | RpcAccessClass::ProjectMutate
                )
            }
        }
    };
}

define_rpc_methods! {
    // -------------------------------------------------------------------------
    // LocalOnly (31: 24 original + 7 former shadow local RPCs closed per SEC-01)
    // -------------------------------------------------------------------------
    MeshInit                     => "mesh.init"                       { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshJoin                     => "mesh.join"                       { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshPair                     => "mesh.pair"                       { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshPairStart                => "mesh.pair.start"                 { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshPairStatus               => "mesh.pair.status"                { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshPairConfirm              => "mesh.pair.confirm"               { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshPairCancel               => "mesh.pair.cancel"                { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshPairJoin                 => "mesh.pair.join"                  { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshRelaySet                 => "mesh.relay.set"                  { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshRelayClear               => "mesh.relay.clear"                { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshInvite                   => "mesh.invite"                     { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshRevoke                   => "mesh.revoke"                     { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshCaExport                 => "mesh.ca.export"                  { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    InboxPairingUri              => "inbox.pairing_uri"               { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshRendezvousConfigure      => "mesh.rendezvous.configure"       { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshRendezvousStatus         => "mesh.rendezvous.status"          { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshRendezvousResolveContact => "mesh.rendezvous.resolve_contact" { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshRendezvousDrainNotes     => "mesh.rendezvous.drain_notes"     { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    PolicySet                    => "policy.set"                      { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshGatewayProxy             => "mesh.gateway.proxy"              { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshTunnelOpen               => "mesh.tunnel.open"                { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    SwarmSyncConfigure           => "swarm.sync.configure"            { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    SwarmSyncPush                => "swarm.sync.push"                 { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    SwarmSyncPull                => "swarm.sync.pull"                 { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    DaemonReloadConfig           => "daemon.reload_config"            { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    DaemonConfigureProvider      => "daemon.configure_provider"       { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    WaitArm                      => "wait.arm"                        { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    WaitResume                   => "wait.resume"                     { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    WaitCancel                   => "wait.cancel"                     { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    AgentSetDisposition          => "agent.set_disposition"           { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
    SwarmSpawn                   => "swarm.spawn"                     { access: LocalOnly, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },

    // -------------------------------------------------------------------------
    // OwnerAdmin (39)
    // -------------------------------------------------------------------------
    DaemonDrain                  => "daemon.drain"                    { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    MeshWebauthnEnroll           => "mesh.webauthn.enroll"            { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    ProjectCreate                => "project.create"                  { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: ProjectParam, ua: None, filter: None },
    ProjectUpdate                => "project.update"                  { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: ProjectParam, ua: None, filter: None },
    ProjectDelete                => "project.delete"                  { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: ProjectParam, ua: None, filter: None },
    ProjectResolveSlug           => "project.resolve_slug"            { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: ProjectParam, ua: None, filter: None },
    UserAgentInit                => "user_agent.init"                 { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    UserAgentStatus              => "user_agent.status"               { access: OwnerAdmin, cos: AllowGlobalCosOnly, mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    UserAgentMigrate             => "user_agent.migrate"              { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    UserAgentPrompt              => "user_agent.prompt"               { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    UserAgentFence               => "user_agent.fence"                { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    UserAgentBackupExport        => "user_agent.backup.export"        { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    UserAgentBackupApply         => "user_agent.backup.apply"         { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    CosList                      => "cos.list"                        { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    CosEnable                    => "cos.enable"                      { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    CosDisable                   => "cos.disable"                     { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    CosStatus                    => "cos.status"                      { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: None,                   scope: ProjectParam, ua: None, filter: None },
    CosDigest                    => "cos.digest"                      { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: None,                   scope: ProjectParam, ua: None, filter: None },
    CosPrompt                    => "cos.prompt"                      { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: None,                   scope: ProjectParam, ua: None, filter: None },
    CosMigrate                   => "cos.migrate"                     { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    CosFence                     => "cos.fence"                       { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    CosBackupExport              => "cos.backup.export"               { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    CosBackupApply               => "cos.backup.apply"                { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    InboxApprove                 => "inbox.approve"                   { access: OwnerAdmin, cos: Default,            mp: Denied, hop: RejectForwardingParams, scope: InboxTarget,  ua: None, filter: None },
    InboxApproveSigned           => "inbox.approve_signed"            { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: InboxTarget,  ua: None, filter: None },
    InboxDeny                    => "inbox.deny"                      { access: OwnerAdmin, cos: Default,            mp: Denied, hop: RejectForwardingParams, scope: InboxTarget,  ua: None, filter: None },
    InboxRespond                 => "inbox.respond"                   { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: RejectForwardingParams, scope: InboxTarget,  ua: None, filter: None },
    InboxTriage                  => "inbox.triage"                    { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: RejectForwardingParams, scope: InboxTarget,  ua: None, filter: None },
    MeshGatewaySnapshot          => "mesh.gateway.snapshot"           { access: OwnerAdmin, cos: Default,            mp: Denied, hop: ForceLocalSnapshot,     scope: None,         ua: None, filter: None },
    AgentNudge                   => "agent.nudge"                     { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: RejectForwardingParams, scope: SessionId,    ua: None, filter: None },
    AgentUnstick                 => "agent.unstick"                   { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: RejectForwardingParams, scope: SessionId,    ua: None, filter: None },
    AgentSalvage                 => "agent.salvage"                   { access: OwnerAdmin, cos: AllowCos,           mp: Denied, hop: RejectForwardingParams, scope: SessionId,    ua: None, filter: None },
    AgentMigrate                 => "agent.migrate"                   { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: AgentId,      ua: None, filter: None },
    ArtifactGc                   => "artifact.gc"                     { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    ComputeProviders             => "compute.providers"               { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    ComputeProvision             => "compute.provision"               { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    ComputeList                  => "compute.list"                    { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    ComputeStatus                => "compute.status"                  { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },
    ComputeDestroy               => "compute.destroy"                 { access: OwnerAdmin, cos: Default,            mp: Denied, hop: None,                   scope: None,         ua: None, filter: None },

    // -------------------------------------------------------------------------
    // ProjectMutate (50)
    // -------------------------------------------------------------------------
    SwarmCreate                  => "swarm.create"                    { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: CreateTarget,  ua: None, filter: None },
    SwarmAdd                     => "swarm.add"                       { access: ProjectMutate, cos: Default, mp: Denied,      hop: AntiLoop,               scope: CreateTarget,  ua: None, filter: None },
    SwarmKill                    => "swarm.kill"                      { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SwarmId,       ua: None, filter: None },
    SwarmArchive                 => "swarm.archive"                   { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SwarmId,       ua: None, filter: None },
    SwarmModel                   => "swarm.model"                     { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SwarmId,       ua: None, filter: None },
    SwarmSetModel                => "swarm.set_model"                 { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SwarmId,       ua: None, filter: None },
    BoardPost                    => "board.post"                      { access: ProjectMutate, cos: Default, mp: BoardPost,   hop: None,                   scope: SwarmId,       ua: None, filter: None },
    BoardResolve                 => "board.resolve"                   { access: ProjectMutate, cos: Default, mp: BoardPost,   hop: None,                   scope: SwarmId,       ua: None, filter: None },
    CardAsk                      => "card.ask"                        { access: ProjectMutate, cos: Default, mp: CardRespond, hop: None,                   scope: CardScope,     ua: None, filter: None },
    CardCreate                   => "card.create"                     { access: ProjectMutate, cos: Default, mp: CardRespond, hop: None,                   scope: CardScope,     ua: None, filter: None },
    CardPost                     => "card.post"                       { access: ProjectMutate, cos: Default, mp: CardRespond, hop: None,                   scope: CardScope,     ua: None, filter: None },
    CardRespond                  => "card.respond"                    { access: ProjectMutate, cos: Default, mp: CardRespond, hop: None,                   scope: CardScope,     ua: None, filter: None },
    CardResolve                  => "card.resolve"                    { access: ProjectMutate, cos: Default, mp: CardRespond, hop: None,                   scope: CardScope,     ua: None, filter: None },
    CardCancel                   => "card.cancel"                     { access: ProjectMutate, cos: Default, mp: CardRespond, hop: None,                   scope: CardScope,     ua: None, filter: None },
    CardTriage                   => "card.triage"                     { access: ProjectMutate, cos: Default, mp: CardRespond, hop: RejectForwardingParams, scope: CardScope,     ua: None, filter: None },
    SessionCreate                => "session.create"                  { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: CreateTarget,  ua: None, filter: None },
    SessionPrompt                => "session.prompt"                  { access: ProjectMutate, cos: Default, mp: Prompt,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    SessionCancel                => "session.cancel"                  { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    SessionSwitchBranch          => "session.switch_branch"           { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    SessionCompact               => "session.compact"                 { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    SessionPromote               => "session.promote"                 { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    SessionSetModel              => "session.set_model"               { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    SessionSetTools              => "session.set_tools"               { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    AgentSpawn                   => "agent.spawn"                     { access: ProjectMutate, cos: Default, mp: Denied,      hop: AntiLoop,               scope: CreateTarget,  ua: None, filter: None },
    AgentSend                    => "agent.send"                      { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: AgentId,       ua: None, filter: None },
    AgentKill                    => "agent.kill"                      { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: AgentId,       ua: None, filter: None },
    AgentArchive                 => "agent.archive"                   { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: AgentId,       ua: None, filter: None },
    AgentModel                   => "agent.model"                     { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: AgentId,       ua: None, filter: None },
    AgentSwitchBranch            => "agent.switch_branch"             { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: AgentId,       ua: None, filter: None },
    AgentCompact                 => "agent.compact"                   { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: AgentId,       ua: None, filter: None },
    TaskInput                    => "task.input"                      { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: TaskId,        ua: None, filter: None },
    TaskKill                     => "task.kill"                       { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: TaskId,        ua: None, filter: None },
    ScheduleCreate               => "schedule.create"                 { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    ScheduleCancel               => "schedule.cancel"                 { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: ScheduleId,    ua: None, filter: None },
    McpCall                      => "mcp.call"                        { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    McpRestart                   => "mcp.restart"                     { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    TransferBegin                => "transfer.begin"                  { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    TransferChunk                => "transfer.chunk"                  { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    TransferGet                  => "transfer.get"                    { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    TransferAbort                => "transfer.abort"                  { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    GitBundleApply               => "git.bundle_apply"                { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    GitBundleCreate              => "git.bundle_create"               { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    GitBundleCleanup             => "git.bundle_cleanup"              { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: WorkspacePath, ua: None, filter: None },
    AgentSnoozeGrace             => "agent.snooze_grace"              { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: SessionId,     ua: None, filter: None },
    ArtifactPublish              => "artifact.publish"                { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: ArtifactScope, ua: None, filter: None },
    ArtifactPutBegin             => "artifact.put_begin"              { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: ArtifactScope, ua: None, filter: None },
    ArtifactPutChunk             => "artifact.put_chunk"              { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: ArtifactScope, ua: None, filter: None },
    ArtifactPin                  => "artifact.pin"                    { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: ArtifactScope, ua: None, filter: None },
    ArtifactUnpin                => "artifact.unpin"                  { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: ArtifactScope, ua: None, filter: None },
    CardPromote                  => "card.promote"                    { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: CardScope,     ua: None, filter: None },
    CardCite                     => "card.cite"                       { access: ProjectMutate, cos: Default, mp: Denied,      hop: None,                   scope: CardScope,     ua: None, filter: None },

    // -------------------------------------------------------------------------
    // ScopedRead (35)
    // -------------------------------------------------------------------------
    ProjectList                  => "project.list"                    { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: None,                  ua: None,                  filter: ProjectsArray },
    ProjectGet                   => "project.get"                     { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: ProjectParam,          ua: None,                  filter: None },
    SwarmList                    => "swarm.list"                      { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: OptionalProjectFilter, ua: None,                  filter: SwarmsArray },
    SwarmStatus                  => "swarm.status"                    { access: ScopedRead, cos: Default, mp: BoardRead, hop: None,             scope: SwarmId,               ua: None,                  filter: None },
    SwarmTree                    => "swarm.tree"                      { access: ScopedRead, cos: Default, mp: BoardRead, hop: None,             scope: SwarmId,               ua: None,                  filter: None },
    SwarmSyncStatus              => "swarm.sync.status"               { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: SwarmId,               ua: None,                  filter: None },
    AgentList                    => "agent.list"                      { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: OptionalProjectFilter, ua: None,                  filter: AgentsArray },
    AgentGet                     => "agent.get"                       { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: AgentId,               ua: DenyCosAgentParam,     filter: None },
    AgentTree                    => "agent.tree"                      { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: OptionalProjectFilter, ua: None,                  filter: AgentTree },
    AgentDigest                  => "agent.digest"                    { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: AgentId,               ua: DenyCosAgentParam,     filter: AgentDigestNodes },
    AgentBranches                => "agent.branches"                  { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: AgentId,               ua: DenyCosAgentParam,     filter: None },
    BoardTail                    => "board.tail"                      { access: ScopedRead, cos: Default, mp: BoardRead, hop: None,             scope: SwarmId,               ua: None,                  filter: None },
    BoardRead                    => "board.read"                      { access: ScopedRead, cos: Default, mp: BoardRead, hop: None,             scope: SwarmId,               ua: None,                  filter: None },
    BoardList                    => "board.list"                      { access: ScopedRead, cos: Default, mp: BoardRead, hop: None,             scope: SwarmId,               ua: None,                  filter: None },
    BoardThreads                 => "board.threads"                   { access: ScopedRead, cos: Default, mp: BoardRead, hop: None,             scope: SwarmId,               ua: None,                  filter: None },
    CardRead                     => "card.read"                       { access: ScopedRead, cos: Default, mp: CardRead,  hop: None,             scope: CardScope,             ua: DenyCosCardOrArtifact, filter: CardsArray },
    CardList                     => "card.list"                       { access: ScopedRead, cos: Default, mp: CardRead,  hop: None,             scope: CardScope,             ua: DenyCosCardOrArtifact, filter: CardsArray },
    CardShow                     => "card.show"                       { access: ScopedRead, cos: Default, mp: CardRead,  hop: None,             scope: CardScope,             ua: DenyCosCardOrArtifact, filter: None },
    CardGet                      => "card.get"                        { access: ScopedRead, cos: Default, mp: CardRead,  hop: None,             scope: CardScope,             ua: DenyCosCardOrArtifact, filter: None },
    SessionOpen                  => "session.open"                    { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: SessionId,             ua: DenyCosSessionParam,   filter: None },
    SessionTree                  => "session.tree"                    { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: SessionId,             ua: DenyCosSessionParam,   filter: None },
    TaskStatus                   => "task.status"                     { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: TaskId,                ua: DenyCosTaskParam,      filter: None },
    InboxList                    => "inbox.list"                      { access: ScopedRead, cos: Default, mp: Denied,    hop: ForceLocalInbox,  scope: OptionalProjectFilter, ua: None,                  filter: InboxProjection },
    TelemetryStatus              => "telemetry.status"                { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: OptionalProjectFilter, ua: None,                  filter: TelemetryStatus },
    TelemetrySessions            => "telemetry.sessions"              { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: OptionalProjectFilter, ua: None,                  filter: TelemetrySessions },
    MeshBudgetSummary            => "mesh.budget.summary"             { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: OptionalProjectFilter, ua: None,                  filter: BudgetSummary },
    McpServers                   => "mcp.servers"                     { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: WorkspacePath,         ua: None,                  filter: None },
    McpTools                     => "mcp.tools"                       { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: WorkspacePath,         ua: None,                  filter: None },
    AgentHealth                  => "agent.health"                    { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: SessionId,             ua: DenyCosSessionParam,   filter: SessionsArray },
    AgentForensics               => "agent.forensics"                 { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: SessionId,             ua: DenyCosSessionParam,   filter: None },
    ArtifactStat                 => "artifact.stat"                   { access: ScopedRead, cos: Default, mp: Denied,    hop: RejectOriginPeer, scope: ArtifactScope,         ua: DenyCosCardOrArtifact, filter: None },
    ArtifactGet                  => "artifact.get"                    { access: ScopedRead, cos: Default, mp: Denied,    hop: RejectOriginPeer, scope: ArtifactScope,         ua: DenyCosCardOrArtifact, filter: None },
    ArtifactRead                 => "artifact.read"                   { access: ScopedRead, cos: Default, mp: Denied,    hop: RejectOriginPeer, scope: ArtifactScope,         ua: DenyCosCardOrArtifact, filter: None },
    ArtifactList                 => "artifact.list"                   { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: ArtifactScope,         ua: DenyCosCardOrArtifact, filter: None },
    FileStat                     => "file.stat"                       { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: WorkspacePath,         ua: DenyCosFilePath,       filter: None },
    FileRead                     => "file.read"                       { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: WorkspacePath,         ua: DenyCosFilePath,       filter: None },
    FileDiff                     => "file.diff"                       { access: ScopedRead, cos: Default, mp: Denied,    hop: None,             scope: WorkspacePath,         ua: DenyCosFilePath,       filter: None },

    // -------------------------------------------------------------------------
    // NodeRead (13)
    // -------------------------------------------------------------------------
    DaemonPing                   => "daemon.ping"                     { access: NodeRead, cos: AllowCos,      mp: Denied, hop: None, scope: None, ua: None, filter: None },
    DaemonInfo                   => "daemon.info"                     { access: NodeRead, cos: Default,       mp: Denied, hop: None, scope: None, ua: None, filter: None },
    LayersInfo                   => "layers.info"                     { access: NodeRead, cos: Default,       mp: Denied, hop: None, scope: None, ua: None, filter: None },
    ModelsList                   => "models.list"                     { access: NodeRead, cos: Default,       mp: Denied, hop: None, scope: None, ua: None, filter: None },
    SessionList                  => "session.list"                    { access: NodeRead, cos: DenyGlobalCos, mp: Denied, hop: None, scope: None, ua: None, filter: SessionsArray },
    TaskList                     => "task.list"                       { access: NodeRead, cos: DenyGlobalCos, mp: Denied, hop: None, scope: None, ua: None, filter: TasksArray },
    ScheduleList                 => "schedule.list"                   { access: NodeRead, cos: DenyGlobalCos, mp: Denied, hop: None, scope: None, ua: None, filter: SchedulesArray },
    MeshStatus                   => "mesh.status"                     { access: NodeRead, cos: Default,       mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshRelayGet                 => "mesh.relay.get"                  { access: NodeRead, cos: Default,       mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshList                     => "mesh.list"                       { access: NodeRead, cos: Default,       mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshBusId                    => "mesh.bus.id"                     { access: NodeRead, cos: Default,       mp: Denied, hop: None, scope: None, ua: None, filter: None },
    MeshNodeSummary              => "mesh.node.summary"               { access: NodeRead, cos: DenyGlobalCos, mp: Denied, hop: None, scope: None, ua: None, filter: NodeSummary },
    PolicyGet                    => "policy.get"                      { access: NodeRead, cos: DenyGlobalCos, mp: Denied, hop: None, scope: None, ua: None, filter: None },

    // -------------------------------------------------------------------------
    // EventStream (1)
    // -------------------------------------------------------------------------
    EventsSubscribe              => "events.subscribe"                { access: EventStream, cos: Default, mp: Denied, hop: None, scope: None, ua: None, filter: None },
}

impl fmt::Display for DaemonRpcMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_method_name())
    }
}

impl FromStr for DaemonRpcMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_method_name(s).ok_or_else(|| format!("unknown daemon RPC method '{s}'"))
    }
}

fn default_cos_summary_enabled() -> bool {
    true
}

/// Summary of a Chief of Staff instance projected onto a [`GatewayNodeSnapshot`]
/// (strictly redacted from non-`OwnerDevice` peers per `SEC-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosSummary {
    pub cos_id: ScopeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    pub label: String,
    #[serde(default)]
    pub boundary: CosBoundaryPolicy,
    #[serde(default)]
    pub replication_scope: ReplicationScope,
    #[serde(default = "default_cos_summary_enabled")]
    pub enabled: bool,
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_node: Option<PeerId>,
    pub epoch: u64,
}

/// Mesh Gateway snapshot for one node (local or paired peer) (`[D71]`, ADR 0019, ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayNodeSnapshot {
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    pub is_local: bool,
    pub online: bool,
    #[serde(default)]
    pub capabilities: NodeCapabilities,
    #[serde(default)]
    pub projects: Vec<ProjectRecord>,
    #[serde(default)]
    pub swarms: Vec<SwarmRoster>,
    #[serde(default)]
    pub sessions: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cos_agents: Vec<CosSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refreshed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_state: Option<NodeHealthState>,
    #[serde(default)]
    pub transport_path: TransportPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<MeshErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Live blind-relay WSS tunnel status entry for one configured coordinator (`ADR 0027`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTunnelStatusSummary {
    pub coord: String,
    pub connected: bool,
}

/// Active coordinator / blind-relay infrastructure summary surfaced on `mesh.status`,
/// `mesh.gateway.snapshot`, `epsilon status`, and WebUI `Nodes & Devices` (`ADR 0027`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshRelaySummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coords: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pwa_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_tunnels: Vec<RelayTunnelStatusSummary>,
}

/// Aggregated Mesh Gateway snapshot returned by `mesh.gateway.snapshot` (`[D71]`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshGatewaySnapshot {
    pub local_peer_id: PeerId,
    #[serde(default)]
    pub nodes: Vec<GatewayNodeSnapshot>,
    #[serde(default)]
    pub budgets: Vec<CrossNodeBudgetSummary>,
    #[serde(default)]
    pub pending_approvals_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<MeshRelaySummary>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{JoinCertClaims, PeerRole};

    #[test]
    fn node_cert_canonical_bytes_are_domain_separated_and_injective() {
        let claims_a = NodeCertClaims {
            cert_id: "c1|x".to_owned(),
            peer_id: PeerId::from("peer-a"),
            label: "dev".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: 100,
            expires_at_ms: 200,
            delegation_depth: 0,
            issuer_cert_id: None,
        };
        let claims_b = NodeCertClaims {
            cert_id: "c1".to_owned(),
            peer_id: PeerId::from("x|peer-a"),
            label: "dev".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: 100,
            expires_at_ms: 200,
            delegation_depth: 0,
            issuer_cert_id: None,
        };
        let ca_hex = "aa".repeat(32);
        assert_ne!(
            claims_a.canonical_bytes_for_issuer(&ca_hex),
            claims_b.canonical_bytes_for_issuer(&ca_hex)
        );

        // Domain separation from JoinCertClaims.
        let join_claims = JoinCertClaims {
            cert_id: "c1|x".to_owned(),
            swarm_id: SwarmId::from("dev"),
            project: Some(ProjectSlug::from("epsilon")),
            peer_id: PeerId::from("peer-a"),
            role: PeerRole::Worker,
            issued_at_ms: 100,
            expires_at_ms: 200,
        };
        assert_ne!(
            claims_a.canonical_bytes_for_issuer(&ca_hex),
            join_claims.canonical_bytes_for_ca(&ca_hex)
        );
    }

    #[test]
    fn stream_scope_serializes_with_kind_tag() {
        let ctrl = serde_json::to_value(StreamScope::MeshControl).expect("serialize ctrl");
        assert_eq!(ctrl["kind"], "mesh_control");

        let swarm = serde_json::to_value(StreamScope::Swarm {
            swarm_id: SwarmId::from("sw-1"),
            project: Some(ProjectSlug::from("epsilon")),
        })
        .expect("serialize swarm");
        assert_eq!(swarm["kind"], "swarm");
        assert_eq!(swarm["swarm_id"], "sw-1");
        assert_eq!(swarm["project"], "epsilon");
    }

    #[test]
    fn node_trust_tier_uses_snake_case_serde() {
        assert_eq!(
            serde_json::to_string(&NodeTrustTier::OwnerDevice).unwrap(),
            "\"owner_device\""
        );
        assert_eq!(
            serde_json::to_string(&NodeTrustTier::DevServer).unwrap(),
            "\"dev_server\""
        );
        assert_eq!(
            serde_json::to_string(&NodeTrustTier::EphemeralVm).unwrap(),
            "\"ephemeral_vm\""
        );
    }

    #[test]
    fn daemon_rpc_method_bijection_access_classes_and_fail_closed() {
        assert_eq!(DaemonRpcMethod::ALL.len(), 172);

        let mut seen = std::collections::BTreeSet::new();
        let mut counts = std::collections::BTreeMap::new();
        for &method in DaemonRpcMethod::ALL {
            let name = method.as_method_name();
            assert!(seen.insert(name), "duplicate daemon rpc method '{name}'");
            assert_eq!(DaemonRpcMethod::from_method_name(name), Some(method));
            assert_eq!(method.to_string(), name);
            assert_eq!(name.parse::<DaemonRpcMethod>().unwrap(), method);
            let spec = method.spec();
            assert_eq!(spec.method, method);
            assert_eq!(spec.name, name);
            assert_eq!(spec.access, method.access_class());

            let wire = serde_json::to_string(&method).expect("serialize DaemonRpcMethod");
            assert_eq!(wire, format!("\"{name}\""));
            let back: DaemonRpcMethod =
                serde_json::from_str(&wire).expect("deserialize DaemonRpcMethod");
            assert_eq!(back, method);

            *counts.entry(method.access_class()).or_insert(0usize) += 1;
            match method.access_class() {
                RpcAccessClass::LocalOnly
                | RpcAccessClass::OwnerAdmin
                | RpcAccessClass::ProjectMutate => assert!(method.is_mutating()),
                RpcAccessClass::ScopedRead
                | RpcAccessClass::NodeRead
                | RpcAccessClass::EventStream => assert!(!method.is_mutating()),
            }
        }

        assert_eq!(counts[&RpcAccessClass::LocalOnly], 31);
        assert_eq!(counts[&RpcAccessClass::OwnerAdmin], 39);
        assert_eq!(counts[&RpcAccessClass::ProjectMutate], 51);
        assert_eq!(counts[&RpcAccessClass::ScopedRead], 37);
        assert_eq!(counts[&RpcAccessClass::NodeRead], 13);
        assert_eq!(counts[&RpcAccessClass::EventStream], 1);

        // SEC-11: Every `cos.*` RPC MUST be strictly `OwnerAdmin`.
        for cos_method in [
            DaemonRpcMethod::CosList,
            DaemonRpcMethod::CosEnable,
            DaemonRpcMethod::CosDisable,
            DaemonRpcMethod::CosStatus,
            DaemonRpcMethod::CosDigest,
            DaemonRpcMethod::CosPrompt,
            DaemonRpcMethod::CosMigrate,
            DaemonRpcMethod::CosFence,
            DaemonRpcMethod::CosBackupExport,
            DaemonRpcMethod::CosBackupApply,
        ] {
            assert_eq!(cos_method.access_class(), RpcAccessClass::OwnerAdmin);
        }

        // Spot-check key security tiers.
        assert_eq!(
            DaemonRpcMethod::MeshTunnelOpen.access_class(),
            RpcAccessClass::LocalOnly
        );
        assert_eq!(
            DaemonRpcMethod::MeshGatewayProxy.access_class(),
            RpcAccessClass::LocalOnly
        );
        assert_eq!(
            DaemonRpcMethod::PolicySet.access_class(),
            RpcAccessClass::LocalOnly
        );
        assert_eq!(
            DaemonRpcMethod::MeshNodeSummary.access_class(),
            RpcAccessClass::NodeRead
        );
        assert_eq!(
            DaemonRpcMethod::EventsSubscribe.access_class(),
            RpcAccessClass::EventStream
        );

        // Unknown, whitespace, and case-mismatched methods MUST fail closed.
        for bad in [
            "",
            "unknown.method",
            "DAEMON.PING",
            " daemon.ping",
            "daemon.ping ",
            "mesh.tunnel.open.extra",
        ] {
            assert_eq!(DaemonRpcMethod::from_method_name(bad), None);
            assert!(bad.parse::<DaemonRpcMethod>().is_err());
        }
    }

    #[test]
    fn gateway_node_snapshot_deserializes_legacy_v1_json_with_defaults() {
        let legacy = serde_json::json!({
            "peer_id": "peer-legacy",
            "label": "orcrist",
            "trust_tier": "dev_server",
            "is_local": false,
            "online": true
        });
        let snap: GatewayNodeSnapshot =
            serde_json::from_value(legacy).expect("legacy GatewayNodeSnapshot deserializes");
        assert_eq!(snap.health_state, None);
        assert_eq!(snap.transport_path, TransportPath::Unknown);
        assert_eq!(snap.rtt_ms, None);
        assert_eq!(snap.active_addr, None);
        assert_eq!(snap.daemon_version, None);
        assert_eq!(snap.protocol_version, None);
        assert_eq!(snap.cert_expires_at_ms, None);
        assert_eq!(snap.last_error_code, None);
        assert_eq!(snap.last_error, None);
    }

    #[test]
    fn signed_peer_endpoint_record_canonical_bytes_domain_separated_and_injective() {
        let rec_a = SignedPeerEndpointRecord {
            peer_id: PeerId::from("peer-a"),
            endpoint_epoch_ms: 1_700_000_000_000,
            direct_addrs: vec!["10.0.0.1:4433".to_owned(), "10.0.0.2:4433".to_owned()],
            relay_url: Some("https://relay.example.com".to_owned()),
            signature_hex: String::new(),
        };
        let mut rec_b = rec_a.clone();
        rec_b.direct_addrs = vec!["10.0.0.1:443310.0.0.2:4433".to_owned()];
        assert_ne!(rec_a.canonical_bytes(), rec_b.canonical_bytes());

        let mut rec_epoch = rec_a.clone();
        rec_epoch.endpoint_epoch_ms += 1;
        assert_ne!(rec_a.canonical_bytes(), rec_epoch.canonical_bytes());

        let mut rec_no_relay = rec_a.clone();
        rec_no_relay.relay_url = None;
        assert_ne!(rec_a.canonical_bytes(), rec_no_relay.canonical_bytes());

        assert!(
            rec_a
                .canonical_bytes()
                .starts_with(b"epsilon-peer-endpoint-v1\0")
        );
    }

    #[test]
    fn tunnel_open_response_and_mesh_error_kind_round_trip() {
        let resp = TunnelOpenResponse {
            attached: true,
            mode: "iroh_quic".to_owned(),
            peer_id: Some(PeerId::from("peer-orcrist")),
            label: Some("orcrist".to_owned()),
            transport_path: TransportPath::DirectQuic,
            rtt_ms: Some(3),
            active_addr: Some("10.0.0.5:49152".to_owned()),
            daemon_version: Some("0.1.0".to_owned()),
            protocol_version: Some(2),
            writable: true,
        };
        let wire = serde_json::to_string(&resp).expect("serialize TunnelOpenResponse");
        let back: TunnelOpenResponse =
            serde_json::from_str(&wire).expect("deserialize TunnelOpenResponse");
        assert_eq!(back, resp);

        assert_eq!(MeshErrorKind::VersionSkew.rpc_error_code(), -32044);
        assert_eq!(MeshErrorKind::ProxyHopLimit.rpc_error_code(), -32048);
        assert_eq!(NodeHealthState::default(), NodeHealthState::Offline);
        assert_eq!(TransportPath::default(), TransportPath::Unknown);
    }

    #[test]
    fn peer_record_bound_origin_and_tunnel_key_backward_compatible() {
        let legacy_json = serde_json::json!({
            "peer_id": "peer-legacy-1",
            "label": "legacy-node",
            "trust_tier": "owner_device",
            "can_enroll_ephemeral": false,
            "cert": {
                "claims": {
                    "cert_id": "nc-legacy",
                    "peer_id": "peer-legacy-1",
                    "label": "legacy-node",
                    "trust_tier": "owner_device",
                    "can_enroll_ephemeral": false,
                    "allowed_projects": [],
                    "delegation_depth": 0,
                    "issued_at_ms": 1000,
                    "expires_at_ms": 2000
                },
                "issuer_public_key_hex": "aa",
                "signature_hex": "bb"
            },
            "paired_at_ms": 1000
        });
        let legacy: PeerRecord =
            serde_json::from_value(legacy_json).expect("deserialize legacy PeerRecord");
        assert_eq!(legacy.bound_origin, None);
        assert_eq!(legacy.tunnel_x25519_pubkey_hex, None);
        let serialized = serde_json::to_value(&legacy).expect("serialize legacy PeerRecord");
        assert!(serialized.get("bound_origin").is_none());
        assert!(serialized.get("tunnel_x25519_pubkey_hex").is_none());

        let mut web_peer = legacy;
        web_peer.bound_origin = Some("https://app.epsilon.example".to_owned());
        web_peer.tunnel_x25519_pubkey_hex = Some("ab".repeat(32));
        let wire = serde_json::to_string(&web_peer).expect("serialize web PeerRecord");
        let round_trip: PeerRecord =
            serde_json::from_str(&wire).expect("deserialize web PeerRecord");
        assert_eq!(round_trip, web_peer);
    }

    #[test]
    fn golden_vector_node_cert_claims_canonical_bytes_byte_identical_to_pre_split() {
        let claims = NodeCertClaims {
            cert_id: "nc-1".to_owned(),
            peer_id: PeerId::from("peer-1"),
            label: "orcrist".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![ProjectSlug::from("epsilon"), ProjectSlug::from("alpha")],
            issued_at_ms: 0x0102_0304_0506_0708,
            expires_at_ms: 0x1112_1314_1516_1718,
            delegation_depth: 1,
            issuer_cert_id: Some("root-0".to_owned()),
        };
        let issuer = "aa01";
        let actual = claims.canonical_bytes_for_issuer(issuer);

        // Exact pre-split wire format:
        // domain || len+issuer || len+cert_id || len+peer_id || len+label
        // || trust_tier(2) || can_enroll(1) || len(allowed_projects=2)
        // || len+"epsilon" || len+"alpha" || issued_at_be || expires_at_be
        // || delegation_depth(1) || Some(1) || len+"root-0"
        let mut expected = Vec::new();
        expected.extend_from_slice(b"epsilon-mesh-node-cert-v1\0");
        for s in ["aa01", "nc-1", "peer-1", "orcrist"] {
            expected.extend_from_slice(&(s.len() as u64).to_be_bytes());
            expected.extend_from_slice(s.as_bytes());
        }
        expected.push(2); // NodeTrustTier::DevServer
        expected.push(1); // can_enroll_ephemeral = true
        expected.extend_from_slice(&2u64.to_be_bytes());
        for s in ["epsilon", "alpha"] {
            expected.extend_from_slice(&(s.len() as u64).to_be_bytes());
            expected.extend_from_slice(s.as_bytes());
        }
        expected.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        expected.extend_from_slice(&0x1112_1314_1516_1718u64.to_be_bytes());
        expected.push(1); // delegation_depth
        expected.push(1); // issuer_cert_id = Some
        expected.extend_from_slice(&6u64.to_be_bytes());
        expected.extend_from_slice(b"root-0");

        assert_eq!(actual, expected);

        let signed = SignedNodeCert {
            claims,
            issuer_public_key_hex: issuer.to_owned(),
            signature_hex: "ff".to_owned(),
            delegation_chain: None,
        };
        assert_eq!(signed.canonical_bytes(), expected);
    }

    #[test]
    fn golden_vector_signed_peer_endpoint_record_canonical_bytes_byte_identical_to_pre_split() {
        let rec = SignedPeerEndpointRecord {
            peer_id: PeerId::from("peer-a"),
            endpoint_epoch_ms: 0x0000_018b_cfb0_0000,
            direct_addrs: vec!["10.0.0.1:4433".to_owned()],
            relay_url: Some("https://relay.example".to_owned()),
            signature_hex: "deadbeef".to_owned(),
        };
        let actual = rec.canonical_bytes();

        let mut expected = Vec::new();
        expected.extend_from_slice(b"epsilon-peer-endpoint-v1\0");
        expected.extend_from_slice(&6u64.to_be_bytes());
        expected.extend_from_slice(b"peer-a");
        expected.extend_from_slice(&0x0000_018b_cfb0_0000u64.to_be_bytes());
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&13u64.to_be_bytes());
        expected.extend_from_slice(b"10.0.0.1:4433");
        expected.push(1);
        expected.extend_from_slice(&21u64.to_be_bytes());
        expected.extend_from_slice(b"https://relay.example");

        assert_eq!(actual, expected);
    }

    #[test]
    fn daemon_rpc_method_declarative_registry_is_exhaustive_and_consistent() {
        let mut seen_names = std::collections::BTreeSet::new();
        let mut seen_variants = std::collections::BTreeSet::new();
        assert!(!DaemonRpcMethod::ALL.is_empty());

        for &method in DaemonRpcMethod::ALL {
            assert!(
                seen_variants.insert(format!("{method:?}")),
                "duplicate DaemonRpcMethod variant: {method:?}"
            );
            let name = method.as_method_name();
            assert!(!name.is_empty(), "empty wire name for {method:?}");
            assert!(
                seen_names.insert(name),
                "duplicate wire method name '{name}'"
            );

            // Round-trip name & Display / FromStr.
            assert_eq!(DaemonRpcMethod::from_method_name(name), Some(method));
            assert_eq!(method.to_string(), name);
            assert_eq!(name.parse::<DaemonRpcMethod>().ok(), Some(method));

            // Spec self-consistency.
            let spec = method.spec();
            assert_eq!(spec.method, method);
            assert_eq!(spec.name, name);
            assert_eq!(spec.access, method.access_class());

            // Security invariants on LocalOnly / EventStream classes.
            if matches!(
                spec.access,
                RpcAccessClass::LocalOnly | RpcAccessClass::EventStream
            ) {
                assert_eq!(
                    spec.multiplayer_scope,
                    RpcMultiplayerScope::Denied,
                    "{name} must not be exposed to cross-CA multiplayer"
                );
                assert_eq!(
                    spec.cos_policy,
                    RpcCosPolicy::Default,
                    "{name} must not carry a remote CoS override"
                );
            }
        }

        // All 7 former `try_dispatch_local_s2b_rpc` shadow RPCs are now catalogued as LocalOnly (`SEC-01`).
        for former_shadow in [
            "daemon.reload_config",
            "daemon.configure_provider",
            "wait.arm",
            "wait.resume",
            "wait.cancel",
            "agent.set_disposition",
            "swarm.spawn",
        ] {
            let method = DaemonRpcMethod::from_method_name(former_shadow).unwrap_or_else(|| {
                panic!("former shadow RPC '{former_shadow}' missing from registry")
            });
            assert_eq!(
                method.access_class(),
                RpcAccessClass::LocalOnly,
                "former shadow RPC '{former_shadow}' must be strictly LocalOnly"
            );
        }

        // [D68]: `policy.set` is strictly LocalOnly.
        assert_eq!(
            DaemonRpcMethod::PolicySet.access_class(),
            RpcAccessClass::LocalOnly
        );
    }
}
