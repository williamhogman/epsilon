//! Fail-closed JSON-RPC parameter structs, validation helpers, and error code mappings (`PR-08`, `PR-09`).

use epsilon_core::CoreError;
use epsilon_gemini::{WireContent, WirePart, WireTool};
use epsilon_proto::{
    CausalProvenance, CosBoundaryPolicy, DirenvMode, DrainPolicy, EntryId, EpochFenceNotice,
    FileTransferChunk, FileTransferHeader, MeshErrorKind, ModelConfig, PeerId, ProjectCosConfig,
    ProjectKind, ProjectSlug, PromptMode, ReflectionPolicy, RemoteProjectSummary, ReplicationScope,
    RpcError, ScheduleId, ScopeId, SessionId, SwarmId, TaskId, ThinkingLevel, TokenBudget,
    UserAgentBackupSnapshot, WorkspaceMode,
};
use serde::Deserialize;
use serde_json::{Value, json};

/// Domain JSON-RPC error codes (`-32000..-32099`, `PR-08`, `PR-09`).
pub mod error_codes {
    pub const NOT_FOUND: i32 = -32004;
    pub const DIRTY_WORKSPACE: i32 = -32009;
    pub const INVALID_STATE: i32 = -32010;
    pub const CORRUPT_LOG: i32 = -32011;
    pub const MCP_ERROR: i32 = -32012;
    pub const WORKSPACE_ERROR: i32 = -32013;
    pub const PROCESS_ERROR: i32 = -32014;
    pub const MODEL_ERROR: i32 = -32015;
    pub const IO_ERROR: i32 = -32016;
    pub const CANCELLED: i32 = -32017;
    pub const ALREADY_DRAINING: i32 = -32018;
    pub const INVALID_DRAIN_ID: i32 = -32019;
    pub const DRAIN_PAST_POINT_OF_NO_RETURN: i32 = -32020;
    pub const SECURITY_DENIED: i32 = -32030;
    pub const MESH_PEER_UNKNOWN: i32 = -32040;
    pub const MESH_PEER_AMBIGUOUS: i32 = -32041;
    pub const MESH_PEER_OFFLINE: i32 = -32042;
    pub const MESH_PEER_REVOKED: i32 = -32043;
    pub const MESH_VERSION_SKEW: i32 = -32044;
    pub const MESH_AUTH_DENIED: i32 = -32045;
    pub const MESH_POLICY_DENIED: i32 = -32046;
    pub const MESH_LOCAL_DISABLED: i32 = -32047;
    pub const MESH_PROXY_HOP_LIMIT: i32 = -32048;
    pub const MESH_CERT_EXPIRED: i32 = -32049;
}

/// Build a structured mesh transport/authorization [`RpcError`] carrying both the canonical
/// `-32040..-32049` code and `data.mesh_error_kind` (ADR 0024).
pub fn mesh_rpc_error(kind: MeshErrorKind, message: impl Into<String>) -> RpcError {
    RpcError::new(kind.rpc_error_code(), message).with_data(json!({
        "mesh_error_kind": kind,
    }))
}

pub(crate) fn validate_id_slug(kind: &str, raw: &str) -> Result<(), RpcError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "{kind} must be 1..=64 ASCII characters matching ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$"
            ),
        ));
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "{kind} '{raw}' contains invalid characters (expected ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$)"
            ),
        ));
    }
    Ok(())
}

/// Map a `CoreError` (or any L1 error convertible into `CoreError`) to a structured fail-closed
/// `RpcError` (`PR-08`, `PR-09`).
pub fn map_core_err(err: impl Into<CoreError>) -> RpcError {
    let err = err.into();
    let code = match &err {
        CoreError::NotFound(_) | CoreError::EntryNotFound(_) => error_codes::NOT_FOUND,
        CoreError::DirtyWorkspace { .. } => error_codes::DIRTY_WORKSPACE,
        CoreError::InvalidState(_) | CoreError::InvalidEntry(_) | CoreError::DuplicateEntry(_) => {
            error_codes::INVALID_STATE
        }
        CoreError::CorruptSessionLog { .. } => error_codes::CORRUPT_LOG,
        CoreError::Mcp(_) => error_codes::MCP_ERROR,
        CoreError::Workspace(_) => error_codes::WORKSPACE_ERROR,
        CoreError::Process(_) | CoreError::ComputeProviderUnavailable(_) => {
            error_codes::PROCESS_ERROR
        }
        CoreError::AuthRequired(_) => error_codes::INVALID_STATE,
        CoreError::Model(_) => error_codes::MODEL_ERROR,
        CoreError::Io(_) => error_codes::IO_ERROR,
        CoreError::Cancelled => error_codes::CANCELLED,
        CoreError::UnknownTool(_) | CoreError::InvalidToolArguments { .. } => {
            RpcError::INVALID_PARAMS
        }
    };
    RpcError::new(code, err.to_string())
}

pub(crate) fn map_serde_err(err: serde_json::Error) -> RpcError {
    RpcError::new(
        RpcError::INTERNAL_ERROR,
        format!("failed to serialize RPC result: {err}"),
    )
}

pub(crate) fn parse_params<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, RpcError> {
    serde_json::from_value(params)
        .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, format!("invalid params: {err}")))
}

pub(crate) fn parse_optional_params<T: for<'de> Deserialize<'de>>(
    params: Value,
) -> Result<T, RpcError> {
    let normalized = if params.is_null() { json!({}) } else { params };
    parse_params(normalized)
}

// -----------------------------------------------------------------------------
// Typed fail-closed RPC parameter structs (`#[serde(deny_unknown_fields)]`)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ModelConfigInput {
    pub(super) model: String,
    #[serde(default)]
    pub(super) thinking_level: ThinkingLevel,
    #[serde(default)]
    pub(super) thinking_budget: Option<u32>,
    #[serde(default)]
    pub(super) temperature: Option<f32>,
    #[serde(default)]
    pub(super) max_output_tokens: Option<u32>,
    #[serde(default)]
    pub(super) cached_content: Option<String>,
    #[serde(default)]
    pub(super) google_search: bool,
    #[serde(default)]
    pub(super) url_context: bool,
    #[serde(default)]
    pub(super) code_execution: bool,
    #[serde(default)]
    pub(super) persistent_mode: Option<bool>,
    #[serde(default)]
    pub(super) disable_implicit_cache: bool,
}

impl ModelConfigInput {
    pub(super) fn into_config(self, fallback_persistent_mode: bool) -> ModelConfig {
        ModelConfig {
            model: self.model,
            thinking_level: self.thinking_level,
            thinking_budget: self.thinking_budget,
            temperature: self.temperature,
            max_output_tokens: self.max_output_tokens,
            cached_content: self.cached_content,
            google_search: self.google_search,
            url_context: self.url_context,
            code_execution: self.code_execution,
            persistent_mode: self.persistent_mode.unwrap_or(fallback_persistent_mode),
            disable_implicit_cache: self.disable_implicit_cache,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(super) enum ModelInput {
    Name(String),
    Config(ModelConfigInput),
}

impl ModelInput {
    pub(super) fn into_config(self) -> ModelConfig {
        match self {
            Self::Name(name) => ModelConfig::new(name),
            Self::Config(cfg) => cfg.into_config(false),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct EmptyParams {}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DaemonDrainParams {
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
    #[serde(default)]
    pub(super) cancel_drain: Option<bool>,
    #[serde(default)]
    pub(super) drain_id: Option<u64>,
    #[serde(default)]
    pub(super) policy: Option<DrainPolicy>,
    #[serde(default)]
    pub(super) attach_wait: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionCreateParams {
    #[serde(default)]
    pub(super) workspace_path: String,
    #[serde(default)]
    pub(super) session_id: Option<SessionId>,
    #[serde(default)]
    pub(super) title: Option<String>,
    #[serde(default)]
    pub(super) model: Option<ModelInput>,
    #[serde(default)]
    pub(super) google_search: Option<bool>,
    #[serde(default)]
    pub(super) url_context: Option<bool>,
    #[serde(default)]
    pub(super) code_execution: Option<bool>,
    #[serde(default)]
    pub(super) cached_content: Option<String>,
    #[serde(default)]
    pub(super) persistent_mode: Option<bool>,
    #[serde(default)]
    pub(super) agent_name: Option<String>,
    #[serde(default)]
    pub(super) swarm_id: Option<SwarmId>,
    #[serde(default)]
    pub(super) extra_instructions: Option<String>,
    #[serde(default)]
    pub(super) is_reflector: Option<bool>,
    #[serde(default)]
    pub(super) direnv_mode: Option<DirenvMode>,
    #[serde(default)]
    pub(super) skills: Vec<String>,
    #[serde(default)]
    pub(super) workspace_mode: Option<WorkspaceMode>,
    #[serde(default)]
    pub(super) scope_id: Option<ScopeId>,
    #[serde(default)]
    pub(super) parent_scope_id: Option<ScopeId>,
    #[serde(default)]
    pub(super) pinned_node: Option<PeerId>,
    #[serde(default)]
    pub(super) provenance: Option<CausalProvenance>,
    #[serde(default)]
    pub(super) trigger_op_id: Option<String>,
    #[serde(default)]
    pub(super) no_recurse: Option<bool>,
    #[serde(default)]
    pub(super) persistent: Option<bool>,
    #[serde(default)]
    pub(super) project: Option<ProjectSlug>,
}

#[derive(Debug, Deserialize)]
pub(super) struct SessionListParams {
    #[serde(default)]
    pub(super) workspace_path: Option<String>,
    #[serde(default)]
    pub(super) include_system: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct SessionIdParams {
    pub(super) session_id: SessionId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionOpenParams {
    pub(super) session_id: SessionId,
    /// Optional maximum number of tail entries on the active branch to return (`O(tail_limit)`).
    #[serde(default)]
    pub(super) tail_limit: Option<usize>,
    /// Optional cursor entry ID: return up to `tail_limit` entries strictly older than this entry.
    #[serde(default)]
    pub(super) before_entry_id: Option<EntryId>,
    /// When explicitly `false`, omit the duplicate `active_branch` array (halves payload size).
    /// Defaults to `true` for full backwards compatibility with legacy CLI/TUI callers.
    #[serde(default)]
    pub(super) include_active_branch: Option<bool>,
    /// Optional serialized response byte budget (clamped to the safe RPC frame ceiling).
    #[serde(default)]
    pub(super) max_bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OptionalSessionIdParams {
    #[serde(default)]
    pub(super) session_id: Option<SessionId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TaskListParams {
    #[serde(default)]
    pub(super) session_id: Option<SessionId>,
    #[serde(default)]
    pub(super) running: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionPromptParams {
    pub(super) session_id: SessionId,
    pub(super) text: String,
    #[serde(default)]
    pub(super) mode: Option<PromptMode>,
    #[serde(default)]
    pub(super) wait: Option<bool>,
    #[serde(default)]
    pub(super) prompt_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionCancelParams {
    pub(super) session_id: SessionId,
    #[serde(default)]
    pub(super) reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionSwitchBranchParams {
    pub(super) session_id: SessionId,
    pub(super) target_id: EntryId,
    #[serde(default)]
    pub(super) summary: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionCompactParams {
    pub(super) session_id: SessionId,
    #[serde(default)]
    pub(super) summary: Option<String>,
    #[serde(default)]
    pub(super) keep_recent: Option<usize>,
    #[serde(default)]
    pub(super) focus: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionPromoteParams {
    pub(super) session_id: SessionId,
    pub(super) swarm_id: SwarmId,
    #[serde(default)]
    pub(super) title: Option<String>,
    #[serde(default)]
    pub(super) project: Option<ProjectSlug>,
    #[serde(default)]
    pub(super) stall_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionSetModelParams {
    pub(super) session_id: SessionId,
    #[serde(default)]
    pub(super) model: Option<ModelInput>,
    #[serde(default)]
    pub(super) google_search: Option<bool>,
    #[serde(default)]
    pub(super) url_context: Option<bool>,
    #[serde(default)]
    pub(super) code_execution: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) cached_content: Option<Option<String>>,
    #[serde(default)]
    pub(super) persistent_mode: Option<bool>,
    #[serde(default)]
    pub(super) direnv_mode: Option<DirenvMode>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionSetToolsParams {
    pub(super) session_id: SessionId,
    #[serde(default)]
    pub(super) google_search: Option<bool>,
    #[serde(default)]
    pub(super) url_context: Option<bool>,
    #[serde(default)]
    pub(super) code_execution: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) cached_content: Option<Option<String>>,
    #[serde(default)]
    pub(super) persistent_mode: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(super) struct TaskStatusParams {
    pub(super) task_id: TaskId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TaskIdParams {
    pub(super) task_id: TaskId,
    /// Optional session ID of the caller invoking `task.kill` (for example from
    /// `$EPSILON_SESSION` inside `epsilon task kill`). When present and equal to the owning
    /// task's `session_id`, the kill is treated as an intentional self-stop and suppresses
    /// autonomous wakeup. When absent or belonging to another session, it is treated as an
    /// external cancellation that emits `TaskExited`, appends a durable `SystemNotice`, and
    /// triggers an autonomous session wakeup.
    #[serde(default)]
    pub(super) caller_session_id: Option<SessionId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TaskInputParams {
    pub(super) task_id: TaskId,
    pub(super) input: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduleCreateParams {
    pub(super) session_id: SessionId,
    pub(super) kind: String,
    pub(super) prompt: String,
    #[serde(default)]
    pub(super) duration_ms: Option<u64>,
    #[serde(default)]
    pub(super) cancel_on: Option<String>,
    #[serde(default)]
    pub(super) expression: Option<String>,
    #[serde(default)]
    pub(super) max_runs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduleCancelParams {
    pub(super) schedule_id: ScheduleId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProjectCreateParams {
    pub(super) slug: ProjectSlug,
    #[serde(default)]
    pub(super) title: Option<String>,
    #[serde(default)]
    pub(super) repo_path: String,
    #[serde(default)]
    pub(super) kind: ProjectKind,
    #[serde(default)]
    pub(super) area_uuid: Option<String>,
    #[serde(default)]
    pub(super) canonical_git_remote: Option<String>,
    #[serde(default)]
    pub(super) default_model: Option<ModelInput>,
    #[serde(default)]
    pub(super) token_budget: Option<TokenBudget>,
    #[serde(default)]
    pub(super) max_total_tokens: Option<u64>,
    #[serde(default)]
    pub(super) max_prompt_tokens: Option<u64>,
    #[serde(default)]
    pub(super) max_output_tokens: Option<u64>,
    #[serde(default)]
    pub(super) mcp_config_path: Option<String>,
    #[serde(default)]
    pub(super) inherit_global_mcp: Option<bool>,
    #[serde(default)]
    pub(super) skills_paths: Option<Vec<String>>,
    #[serde(default)]
    pub(super) reflection_policy: Option<ReflectionPolicy>,
    #[serde(default)]
    pub(super) direnv_mode: Option<DirenvMode>,
    #[serde(default)]
    pub(super) cos: Option<ProjectCosConfig>,
    /// Explicitly trust repository-local `workspace.setup` hooks and `skills.paths` in `epsilon.toml`.
    #[serde(default)]
    pub(super) trust_repo_config: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(super) struct ProjectGetParams {
    pub(super) slug: ProjectSlug,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProjectSlugParams {
    pub(super) slug: ProjectSlug,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProjectUpdateParams {
    pub(super) slug: ProjectSlug,
    #[serde(default)]
    pub(super) title: Option<String>,
    #[serde(default)]
    pub(super) repo_path: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) canonical_git_remote: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) default_model: Option<Option<ModelInput>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) token_budget: Option<Option<TokenBudget>>,
    #[serde(default)]
    pub(super) max_total_tokens: Option<u64>,
    #[serde(default)]
    pub(super) max_prompt_tokens: Option<u64>,
    #[serde(default)]
    pub(super) max_output_tokens: Option<u64>,
    #[serde(default)]
    pub(super) clear_budget: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) mcp_config_path: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) inherit_global_mcp: Option<Option<bool>>,
    #[serde(default)]
    pub(super) skills_paths: Option<Vec<String>>,
    #[serde(default)]
    pub(super) reflection_policy: Option<ReflectionPolicy>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) direnv_mode: Option<Option<DirenvMode>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) cos: Option<Option<ProjectCosConfig>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CosListParams {
    #[serde(default)]
    pub(super) include_disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CosEnableParams {
    pub(super) project: ProjectSlug,
    #[serde(default)]
    pub(super) server: Option<String>,
    #[serde(default)]
    pub(super) pinned_node: Option<String>,
    #[serde(default)]
    pub(super) model: Option<ModelInput>,
    #[serde(default)]
    pub(super) boundary: Option<CosBoundaryPolicy>,
    #[serde(default)]
    pub(super) replication_scope: Option<ReplicationScope>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CosDisableParams {
    pub(super) project: ProjectSlug,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CosStatusParams {
    #[serde(default)]
    pub(super) cos_id: Option<ScopeId>,
    #[serde(default)]
    pub(super) project: Option<ProjectSlug>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CosDigestParams {
    #[serde(default)]
    pub(super) project: Option<ProjectSlug>,
    #[serde(default)]
    pub(super) include_memory: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CosPromptParams {
    #[serde(default)]
    pub(super) cos_id: Option<ScopeId>,
    #[serde(default)]
    pub(super) project: Option<ProjectSlug>,
    pub(super) prompt: String,
    #[serde(default)]
    pub(super) expected_epoch: Option<u64>,
    #[serde(default)]
    pub(super) mode: Option<PromptMode>,
    #[serde(default)]
    pub(super) wait: Option<bool>,
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
    #[serde(default)]
    pub(super) idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UserAgentInitParams {
    pub(super) server_id: String,
    #[serde(default)]
    pub(super) model: Option<ModelInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UserAgentMigrateParams {
    pub(super) expected_epoch: u64,
    pub(super) server_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UserAgentPromptParams {
    pub(super) prompt: String,
    #[serde(default)]
    pub(super) expected_epoch: Option<u64>,
    #[serde(default)]
    pub(super) mode: Option<PromptMode>,
    #[serde(default)]
    pub(super) wait: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProjectResolveSlugParams {
    #[serde(default)]
    pub(super) proposed_slug: Option<ProjectSlug>,
    pub(super) repo_path: String,
    #[serde(default)]
    pub(super) git_remote: Option<String>,
    #[serde(default)]
    pub(super) peer_projects: Option<Vec<RemoteProjectSummary>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UserAgentFenceParams {
    pub(super) notice: EpochFenceNotice,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UserAgentBackupExportParams {
    #[serde(default)]
    pub(super) local_server_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UserAgentBackupApplyParams {
    pub(super) snapshot: UserAgentBackupSnapshot,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct SwarmListParams {
    #[serde(default)]
    pub(super) project: Option<ProjectSlug>,
    #[serde(default)]
    pub(super) include_archived: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SwarmArchiveParams {
    pub(super) swarm_id: SwarmId,
    #[serde(default)]
    pub(super) unarchive: bool,
    #[serde(default)]
    pub(super) force: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SwarmCreateParams {
    pub(super) title: String,
    pub(super) base_repo_path: String,
    #[serde(default)]
    pub(super) project: Option<ProjectSlug>,
    #[serde(default)]
    pub(super) swarm_id: Option<SwarmId>,
    #[serde(default)]
    pub(super) coordinator_model: Option<ModelInput>,
    #[serde(default, alias = "cached_content")]
    pub(super) shared_cached_content: Option<String>,
    #[serde(default)]
    pub(super) google_search: Option<bool>,
    #[serde(default)]
    pub(super) url_context: Option<bool>,
    #[serde(default)]
    pub(super) code_execution: Option<bool>,
    #[serde(default)]
    pub(super) persistent_mode: Option<bool>,
    #[serde(default)]
    pub(super) stall_timeout_ms: Option<u64>,
    #[serde(default)]
    pub(super) direnv_mode: Option<DirenvMode>,
}

#[derive(Debug, Deserialize)]
pub(super) struct SwarmIdParams {
    pub(super) swarm_id: SwarmId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SwarmAddParams {
    pub(super) swarm_id: SwarmId,
    #[serde(default)]
    pub(super) requester: Option<String>,
    pub(super) name: String,
    #[serde(default)]
    pub(super) workspace_mode: Option<WorkspaceMode>,
    #[serde(default)]
    pub(super) workspace_dir: Option<String>,
    #[serde(default)]
    pub(super) fork_from_member: Option<String>,
    #[serde(default)]
    pub(super) model: Option<ModelInput>,
    #[serde(default)]
    pub(super) google_search: Option<bool>,
    #[serde(default)]
    pub(super) url_context: Option<bool>,
    #[serde(default)]
    pub(super) code_execution: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) cached_content: Option<Option<String>>,
    #[serde(default)]
    pub(super) persistent_mode: Option<bool>,
    #[serde(default)]
    pub(super) ephemeral: Option<bool>,
    #[serde(default)]
    pub(super) shards: Option<u32>,
    #[serde(default)]
    pub(super) brief: Option<String>,
    #[serde(default)]
    pub(super) start: Option<bool>,
    #[serde(default)]
    pub(super) node: Option<String>,
    #[serde(default)]
    pub(super) node_selector: Option<String>,
    #[serde(default)]
    pub(super) sync_git_bundle: Option<bool>,
    #[serde(default)]
    pub(super) git_ref: Option<String>,
    #[serde(default)]
    pub(super) dispatch_ttl_ms: Option<u64>,
    #[serde(default)]
    pub(super) await_ack_ms: Option<u64>,
    /// Optional compute provider name from `~/.config/epsilon/compute.json` (`epsilon-compute-v1`).
    #[serde(default)]
    pub(super) provider: Option<String>,
    /// Optional compute provider profile/flavor name.
    #[serde(default)]
    pub(super) profile: Option<String>,
    /// Optional compute attachment mode (`remote_exec` or `mesh_peer`).
    #[serde(default)]
    pub(super) attachment: Option<epsilon_proto::AttachmentMode>,
    /// Explicit per-call owner approval for external compute spend (`[D8]`).
    #[serde(default)]
    pub(super) approve_budget: Option<bool>,
    /// Server-side `EPSILON_CALLER_TOKEN` presented by agent subprocesses (`#7 §3.2`, `F2-C4`).
    #[serde(default)]
    pub(super) caller_token: Option<String>,
    /// Client-supplied provenance (strictly IGNORED when `caller_token` authenticates an agent!).
    #[serde(default)]
    pub(super) provenance: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SwarmModelParams {
    pub(super) swarm_id: SwarmId,
    #[serde(default)]
    pub(super) requester: Option<String>,
    pub(super) member: String,
    #[serde(default)]
    pub(super) model: Option<ModelInput>,
    #[serde(default)]
    pub(super) google_search: Option<bool>,
    #[serde(default)]
    pub(super) url_context: Option<bool>,
    #[serde(default)]
    pub(super) code_execution: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub(super) cached_content: Option<Option<String>>,
    #[serde(default)]
    pub(super) persistent_mode: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SwarmKillParams {
    pub(super) swarm_id: SwarmId,
    #[serde(default)]
    pub(super) requester: Option<String>,
    pub(super) member: String,
    #[serde(default)]
    pub(super) force: Option<bool>,
    #[serde(default)]
    pub(super) recursive: Option<bool>,
    #[serde(default)]
    pub(super) salvage: Option<bool>,
    #[serde(default)]
    pub(super) dispatch_ttl_ms: Option<u64>,
    #[serde(default)]
    pub(super) await_ack_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BoardPostParams {
    pub(super) swarm_id: SwarmId,
    pub(super) from: String,
    pub(super) body: String,
    #[serde(default)]
    pub(super) to: Option<Vec<String>>,
    #[serde(default)]
    pub(super) urgent: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(super) struct BoardTailParams {
    pub(super) swarm_id: SwarmId,
    #[serde(default)]
    pub(super) since_seq: Option<u64>,
    #[serde(default)]
    pub(super) canonical: Option<bool>,
    #[serde(default)]
    pub(super) limit: Option<usize>,
}

/// Wire parameters for durable `card.triage` snooze / unsnooze RPC (`OPP-06`, `[D83]`, `[D85]`, ADR 0021).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CardTriageParams {
    #[serde(default)]
    pub(crate) swarm_id: Option<SwarmId>,
    #[serde(default)]
    pub(crate) scope_id: Option<ScopeId>,
    pub(crate) card_id: String,
    #[serde(alias = "from")]
    pub(crate) actor: String,
    #[serde(default)]
    pub(crate) snoozed_until_ms: Option<u64>,
    #[serde(default)]
    pub(crate) wake_on_activity: Option<bool>,
    #[serde(default)]
    pub(crate) recommendation: Option<String>,
    #[serde(default)]
    pub(crate) delegated_by: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct McpServersParams {
    #[serde(default)]
    pub(super) workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct McpToolsParams {
    pub(super) server: String,
    #[serde(default)]
    pub(super) filter: Option<String>,
    #[serde(default)]
    pub(super) workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct McpCallParams {
    pub(super) server: String,
    pub(super) tool: String,
    #[serde(default)]
    pub(super) arguments: Option<Value>,
    #[serde(default)]
    pub(super) workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct McpRestartParams {
    pub(super) server: String,
    #[serde(default)]
    pub(super) workspace_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum CacheTextOrContent {
    Text(String),
    Content(WireContent),
}

impl CacheTextOrContent {
    pub(super) fn into_wire_content(self, default_role: Option<&str>) -> WireContent {
        match self {
            Self::Text(text) => WireContent {
                role: default_role.map(ToOwned::to_owned),
                parts: vec![WirePart::text(text)],
            },
            Self::Content(content) => content,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GeminiCacheCreateParams {
    #[serde(default)]
    pub(super) model: Option<String>,
    #[serde(default)]
    pub(super) display_name: Option<String>,
    #[serde(default)]
    pub(super) system_instruction: Option<CacheTextOrContent>,
    #[serde(default)]
    pub(super) contents: Vec<CacheTextOrContent>,
    #[serde(default)]
    pub(super) tools: Vec<WireTool>,
    #[serde(default)]
    pub(super) ttl: Option<String>,
    #[serde(default)]
    pub(super) expire_time: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GeminiResourceNameParams {
    pub(super) name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GeminiListParams {
    #[serde(default)]
    pub(super) page_size: Option<u32>,
    #[serde(default)]
    pub(super) page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GeminiCacheUpdateTtlParams {
    pub(super) name: String,
    pub(super) ttl: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GeminiFileUploadParams {
    pub(super) path: String,
    #[serde(default)]
    pub(super) mime_type: Option<String>,
    #[serde(default)]
    pub(super) display_name: Option<String>,
}

pub(super) fn deserialize_double_option<'de, T, D>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

pub(super) fn validate_non_empty_param<'a>(
    field: &str,
    value: &'a str,
) -> Result<&'a str, RpcError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("{field} must not be empty"),
        ));
    }
    Ok(trimmed)
}

pub(super) fn normalize_rpc_cached_content(
    raw: Option<String>,
) -> Result<Option<String>, RpcError> {
    match raw {
        None => Ok(None),
        Some(value) => {
            let trimmed = validate_non_empty_param("cached_content", &value)?;
            Ok(Some(trimmed.to_owned()))
        }
    }
}

pub(super) fn validate_model_config_rpc(model: &ModelConfig) -> Result<(), RpcError> {
    if model.model.trim().is_empty() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "model name must not be empty",
        ));
    }
    if let Some(ref cached) = model.cached_content {
        validate_non_empty_param("cached_content", cached)?;
    }
    Ok(())
}

pub(super) fn apply_model_tool_overrides(
    model: &mut ModelConfig,
    google_search: Option<bool>,
    url_context: Option<bool>,
    code_execution: Option<bool>,
    cached_content: Option<Option<String>>,
    persistent_mode: Option<bool>,
) -> Result<(), RpcError> {
    if let Some(enabled) = google_search {
        model.google_search = enabled;
    }
    if let Some(enabled) = url_context {
        model.url_context = enabled;
    }
    if let Some(enabled) = code_execution {
        model.code_execution = enabled;
    }
    if let Some(cache_opt) = cached_content {
        model.cached_content = normalize_rpc_cached_content(cache_opt)?;
    } else {
        model.cached_content = normalize_rpc_cached_content(model.cached_content.take())?;
    }
    if let Some(enabled) = persistent_mode {
        model.persistent_mode = enabled;
    }
    Ok(())
}

pub(super) fn resolve_updated_model_config(
    current: &ModelConfig,
    model_input: Option<ModelInput>,
    google_search: Option<bool>,
    url_context: Option<bool>,
    code_execution: Option<bool>,
    cached_content: Option<Option<String>>,
    persistent_mode: Option<bool>,
) -> Result<ModelConfig, RpcError> {
    let mut next = match model_input {
        Some(ModelInput::Config(cfg)) => cfg.into_config(current.persistent_mode),
        Some(ModelInput::Name(name)) => {
            let mut updated = current.clone();
            updated.model = name;
            updated
        }
        None => current.clone(),
    };
    apply_model_tool_overrides(
        &mut next,
        google_search,
        url_context,
        code_execution,
        cached_content,
        persistent_mode,
    )?;
    validate_model_config_rpc(&next)?;
    Ok(next)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TransferBeginParams {
    pub(super) workspace: String,
    pub(super) header: FileTransferHeader,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TransferChunkParams {
    pub(super) transfer_id: String,
    pub(super) chunk: FileTransferChunk,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TransferGetParams {
    pub(super) workspace: String,
    pub(super) rel_path: String,
    #[serde(default)]
    pub(super) offset: u64,
    pub(super) chunk_size: Option<usize>,
    pub(super) transfer_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TransferAbortParams {
    pub(super) transfer_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitBundleApplyParams {
    pub(super) workspace: String,
    pub(super) bundle_rel_path: String,
    pub(super) target_branch: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitBundleCreateParams {
    pub(super) workspace: String,
    pub(super) git_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitBundleCleanupParams {
    pub(super) workspace: String,
    pub(super) bundle_rel_path: String,
}
