//! Pure core state machines, strict two-tool registry, and I/O trait seams for `epsilon`.
//!
//! This crate performs zero ambient OS or network I/O and avoids `HashMap` to
//! preserve deterministic replay (`PR-01`).

pub mod agent_loop;
pub mod agent_tree;
pub mod base64;
pub mod board_events;
pub mod bubble;
pub mod bus;
pub mod circuit_breaker;
pub mod compaction;
pub mod compute;
pub mod contrast;
pub mod credential_pool;
pub mod discovery;
pub mod dispatch;
pub mod error;
pub mod inbox;
pub mod liveness;
pub mod loop_detector;
pub mod mesh;
pub mod project;
pub mod project_config;
pub mod reflection;
pub mod retry;
pub mod safe_file;
pub mod safety;
pub mod scheduler;
pub mod scope;
pub mod seams;
pub mod session_tree;
pub mod stream_watchdog;
pub mod stuck_recovery;
pub mod subprocess_watchdog;
pub mod swarm;
pub mod tools;
pub mod user_agent;
pub mod wfg;

pub use agent_loop::{
    AgentControlHandle, AgentLoop, AgentLoopConfig, AgentRuntimeDeps, CancelFuture,
    DEFAULT_BASH_TAIL_MAX_BYTES, DEFAULT_COMMAND_SUMMARY_MAX_CHARS, DEFAULT_MAX_TURN_ITERATIONS,
    DEFAULT_VIEW_IMAGE_MAX_BYTES, ENV_EPSILON_NODE, JsonlLoadReport, QueuedSystemNotice,
    SteerFuture, TokenBudgetHook, TurnRunSummary, detect_image_mime, enforce_active_writer_lease,
    parse_jsonl_bytes_with_tail_quarantine, parse_jsonl_with_tail_quarantine,
    repair_unmatched_tool_calls, truncate_command_summary, truncate_head_tail_utf8,
    truncate_tail_utf8,
};
pub use agent_tree::{
    AGENT_TREE_REL_PATH, AgentAccessCaller, AgentTree, LegacyImportReport, MAX_AGENT_TREE_DEPTH,
    ROOT_AGENT_ID, ROOT_AGENT_SLUG, ROOT_BOARD_HANDLE, SendRoute, authorize_agent_access,
    import_legacy_state_into_agent_tree, is_agent_visible_to,
};
pub use base64::{decode_base64, encode_base64};
pub use board_events::{
    BarrierEvaluation, BarrierOutcome, BarrierProjection, BarrierStatus, BranchKey, BranchLatch,
    BubbleSyncOp, CanonicalOpRef, CausalSnapshot, DedupFoldResult, DirectChildSnapshot,
    DisarmReason, JoinPredicate, PartialFailurePolicy, ProjectedBarrier, ReadyBarrierWake,
    ReplicatedWakeCommitRequest, ReplicatedWakeCommitResult, ScopeBoardEventPayload,
    SubscriptionSyncOp, TurnExitContext, TurnExitDecision, classify_turn_exit,
    commit_replicated_wake, compute_wake_op_id, fold_canonical_dedup_key, op_dedup_key,
    project_barriers_and_wakes,
};
pub use bubble::{
    CoordinatorStallGuard, CoordinatorStallVerdict, DEFAULT_MAX_PER_CHILD_RECOVERIES,
    DEFAULT_MAX_SCOPE_FAULT_RECOVERIES, DEFAULT_MAX_SCOPE_SPAWNS_PER_WINDOW,
    DEFAULT_RECOVERY_BUDGET_WINDOW_MS, FaultDeliveryAction, MAX_HARD_BUBBLE_HOPS, MemberFaultView,
    PendingChildFault, ScopeRecoveryBudgetConfig, ScopeRecoveryBudgetState,
    derive_pending_unsubscribed_faults, loop_guard_alert_dedup_key,
    plan_unsubscribed_fault_delivery, validate_reactive_hop,
};
pub use bus::{
    ActiveWriterLease, ActiveWriterLeasePolicy, BusTransport,
    CardTriageState as ScopeCardTriageState, DEFAULT_LEASE_HEARTBEAT_MS,
    DEFAULT_LEASE_PRE_EXPIRY_KILLPG_MARGIN_MS, DEFAULT_LEASE_TTL_MS, DELEGATION_CHAIN_SEP,
    DelegationChain, EnvelopeCipher, FileTransferReceiver, JoinCertAuthorizer, LeaseGrantRecord,
    LeaseGuardDecision, MAX_DELEGATED_BY_LEN, MAX_DELEGATION_HOP_LEN, MAX_DELEGATION_HOPS,
    MemoryConflict, MemoryMaterialization, OfflineSwarmSync, ScopeSyncEnvelope, ScopeSyncLog,
    ScopeSyncOpKind, SessionDagProjection, SignatureSigner, SignatureVerifier,
    chunk_file_for_transfer, constant_time_eq, hash_swarm_id, issue_join_cert,
    open_rendezvous_envelope, seal_rendezvous_envelope, sha256, sha256_hex,
    validate_transfer_rel_path,
};
pub use circuit_breaker::{
    BreakerState, DEFAULT_BREAKER_COOLDOWN_MS, DEFAULT_BREAKER_FAILURE_THRESHOLD,
    ParkedProbeCandidate, ProviderBreakerConfig, ProviderBreakerEntry, ProviderBreakerKey,
    ProviderCircuitBreaker, is_breaker_trip_eligible,
};
pub use compaction::{
    DEFAULT_AUTO_COMPACT_KEEP_RECENT, LosslessCompactionPlan, MAX_BASH_PREVIEW_BYTES,
    MAX_FOCUS_BYTES, MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES, MAX_PRIOR_COMPACTION_PREVIEW_BYTES,
    MAX_TOOL_SUMMARY_BYTES, excerpt_with_focus, has_orphaned_tool_result, is_unsafe_compaction_cut,
    last_assistant_prompt_tokens, persist_verified_compaction_entry, plan_lossless_compaction,
    select_lossless_compaction_replaces_idx, synthesize_lossless_compaction_summary,
    truncate_utf8_chars,
};
pub use compute::{
    BudgetedComputeManager, BudgetedSandboxManager, ComputeProvider, SandboxDestroyOutcome,
    SandboxExecTransport, SandboxProvider, SandboxReconcileReport, SharedComputeBudget,
    build_nixos_anywhere_bootstrap_plan, decode_verified_salvage_artifact,
    is_definite_pre_allocation_rejection, validate_sandbox_env_key, validate_sandbox_handle,
    validate_sandbox_id, validate_sandbox_inventory, validate_sandbox_slug, validate_sandbox_spec,
    validate_sandbox_workdir, validate_sandbox_workspace_path, validate_vm_spec,
};
pub use contrast::{
    ArmEvidence, ArmScoreSummary, CONTRAST_TRIAL_SCHEMA_VERSION, CandidateAssessment, CaseOutcome,
    CaseResult, ContrastBudgets, ContrastDecision, ContrastReport, ContrastTrial, ControlSpec,
    EvidenceKind, KeepBaseReason, MAX_CONTRAST_ID_LEN, RejectionReason, evaluate_contrast,
    format_contrast_review_markdown, is_safe_contrast_id,
};
pub use credential_pool::{
    CredentialAcquire, CredentialFailureKind, CredentialFailureOutcome, CredentialHealthState,
    CredentialInput, CredentialKeyStatus, CredentialLease, CredentialPool, CredentialPoolConfig,
    CredentialPoolError, CredentialPoolSnapshot, DEFAULT_CREDENTIAL_BASE_COOLDOWN_MS,
    DEFAULT_CREDENTIAL_MAX_COOLDOWN_MS, DEFAULT_CREDENTIAL_MAX_RETRY_AFTER_MS,
    REDACTED_SECRET_PLACEHOLDER, derive_credential_key_id,
};
pub use discovery::{
    AgentsDoc, BuiltinSkill, DEFAULT_MAX_MEMORY_MD_BYTES, DiscoveryBundle, DiscoveryConfig,
    MAX_OWNER_CONTEXT_MD_BYTES, MAX_SKILL_BODY_BYTES, MAX_SKILL_DESC_CHARS,
    MAX_SKILL_DESCRIPTION_CHARS, MAX_SKILL_FRONTMATTER_BYTES, PromptTemplate,
    RESERVED_BUILTIN_SKILL_NAMES, SkillSource, SkillSummary, SwarmPromptContext, SystemPromptInput,
    bound_memory_markdown, bound_owner_context_markdown, build_system_prompt, builtin_skills,
    discover_context, format_boot_skills_prompt, get_builtin_skill, join_posix_path,
    normalize_posix_path, read_bounded_memory_markdown, read_bounded_owner_context_markdown,
    resolve_boot_skills, resolve_boot_skills_with_options,
};
pub use dispatch::{
    ApprovalQueueStore, DispatchDedupEntry, DispatchDedupLog, InboundDecision, InboundEvalContext,
    InboundPolicyEngine, InboundRequesterInfo, compute_dispatch_payload_sha256_hex,
    sign_dispatch_ack, sign_dispatch_request, sign_mobile_approval_decision,
    validate_policy_config, verify_dispatch_ack, verify_dispatch_request,
    verify_mobile_approval_decision,
};
pub use epsilon_crypto::{CryptoError, CryptoResult};
pub use error::{CoreError, CoreResult};
pub use inbox::{
    CardTriageStore, InboxProjectionInput, META_ANSWER_DELIVERY_STATUS,
    META_ANSWER_RESUMED_TARGETS, META_COS_TRIAGE_BY, META_COS_TRIAGE_RECOMMENDATION,
    META_COS_TRIAGE_TS_MS, META_DEDUP_KEY, META_PROJECT_SEALED, META_QUIET_HANDOFF,
    canonical_cos_triage_by, cmp_inbox_projection_items, merge_inbox_snapshots, project_inbox,
};
pub use liveness::{
    ExplicitWaitHint, ExternalUnixIpc, ExternalWaitReason, FileLockWait, LivenessClassification,
    LivenessClassifier, LivenessConfig, LivenessVerdict, LockHolderState, PipeEndpoint,
    PressureSample, PressureScope, ProcessIdentity, ProcessNodeSample, ProcessTreeSample,
    ResourceStarvationCause, SocketEndpoint, ThreadRunState, ThreadSample,
    WorktreeLivenessInspector, canonical_forensic_json_bytes, forensic_bundle_sha256_hex,
};
pub use loop_detector::{
    CommandOutcomeClass, CompactionObservation, CounterfactualObservation, InterventionAction,
    InterventionStage, LoopDetector, LoopDetectorConfig, LoopEvaluation, LoopSignalKind,
    ProgressEntropy, ReadIntent, RewindWorkspacePolicy, TurnObservation, TurnToolObservation,
    WorkspaceDigest, classify_command_outcome, compute_error_fingerprint, compute_ratio_milli,
    compute_reclamation_milli, contains_inline_interpreter_sleep_poll,
    contains_shell_sleep_command, extract_cmd_family, extract_primary_binary,
    normalize_command_hash, parse_read_intent, parse_test_counts, strip_volatile_tokens,
};
pub use mesh::{
    AuthorizedNode, DEFAULT_MAX_RPC_PROXY_TTL_MS, DaemonRpcMethod, MAX_ENDPOINT_ADDR_LEN,
    MAX_ENDPOINT_DIRECT_ADDRS, MAX_REPLAY_ENTRIES_GLOBAL, MAX_REPLAY_ENTRIES_PER_PEER,
    MAX_RPC_PROXY_REQUEST_ID_LEN, MeshErrorKind, MeshNodeAuthorizer, MultiScopeAuthorizer,
    NodeHealthState, PeerStore, RPC_PROXY_READ_ONLY_METHODS, ReadOnlyProxyMethod, RpcAccessClass,
    RpcReplayCache, SignedPeerEndpointRecord, TransportPath, TunnelOpenResponse,
    is_read_only_rpc_proxy_method, is_rpc_proxy_method_allowed, issue_delegated_ephemeral_cert,
    issue_root_node_cert, sign_peer_endpoint_record, sign_rpc_proxy_request,
    sign_rpc_proxy_request_v2, sign_rpc_proxy_response, verify_rpc_proxy_request,
    verify_rpc_proxy_request_envelope, verify_rpc_proxy_request_envelope_v2,
    verify_rpc_proxy_response, verify_signed_peer_endpoint_record,
};
pub use project::{
    CreateProjectRequest, ProjectStore, UpdateProjectRequest, aggregate_cross_node_budgets,
    canonicalize_or_validate_git_remote, generate_area_uuid, normalize_git_remote,
    resolve_cross_node_project_slug, resolve_cross_node_project_slug_with_area,
    suggest_project_slug, validate_area_uuid, validate_project_cos_invariants,
    validate_project_slug,
};
pub use project_config::{
    BudgetSection, ComputeSection, EffectiveProjectConfig, LEGACY_MCP_JSON_REL_PATH,
    LEGACY_WORKTREE_TOML_REL_PATH, MAX_PROJECT_CONFIG_BYTES, McpSection, PROJECT_CONFIG_FILENAME,
    PROJECT_CONFIG_SCHEMA_VERSION, ProjectConfig, ProjectConfigSource, ProjectSection,
    ProjectWorkspaceMode, SkillsSection, SwarmsSection, WorkspaceSection,
    load_effective_project_config, parse_project_config, render_default_epsilon_toml,
    resolve_effective_project_config, validate_repo_rel_path,
};
pub use reflection::{
    BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID, BoardEventSubscription, CacheHitQuantiles,
    CalibrationRecommendation, CausalProvenanceRegistry, CausalWakeRejection,
    DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO, DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE,
    DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE, DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD,
    DEFAULT_CALIBRATION_MIN_SAMPLES, DEFAULT_MAX_CAUSAL_WAKE_DEPTH, DurationQuantiles,
    MAX_DELIVERED_EVENT_CURSORS, MAX_OUT_OF_ORDER_GAP_PER_PEER, MAX_TRACKED_PROVENANCE_SESSIONS,
    ReflectionBoardEvent, ReflectionBoardLog, ReflectionDecision, SCHEDULE_FIRED_SYNTHESIS_TARGET,
    SCHEDULE_FIRED_SYNTHESIS_TRIGGER_PREFIX, SubscriptionDeliveryCursor, SubscriptionMatchOutcome,
    TBD_MEASURE_FIRST, TelemetryCalibrationReport, ToolErrorRateQuantiles, build_synthesis_digest,
    calibrate_telemetry, drain_subscription_events, evaluate_causal_wake, extract_session_metrics,
    extract_session_metrics_with_context, inherit_child_session_provenance, is_active_provenance,
    is_synthesis_trigger_id, legacy_no_recurse_provenance, match_and_advance_subscription,
    should_reflect, synthesis_schedule_trigger_id,
};
pub use retry::{
    RetryConfig, RetryDecision, RetryEngine, RetryFaultClass, SideEffectCommitPhase,
    classify_provider_error, compute_equal_jitter_delay_ms,
};
pub use safe_file::{
    MAX_RASTER_IMAGE_PIXELS, SafeFileError, SafeFileReader, SafeFileSlice, SafeFileStat,
    SecretDenialTier, check_raster_image_dimensions, check_tier0_and_tier1_rel_path,
    check_tier0_root_path, normalize_segment_for_denylist, scan_content_for_secrets,
    sniff_media_type,
};
pub use safety::{BoundedSlotTable, PanicRollbackGuard, SlotTableError};
pub use scheduler::{CronExpr, Scheduler, SchedulerTrigger, StallMonitorEntry};
pub use scope::{
    DEFAULT_MAX_WAKE_DEPTH, DEFAULT_MESH_SCOPE_ID, PROJECT_COS_AGENT_PREFIX,
    PROJECT_COS_SCOPE_PREFIX, ScopeCapability, ScopeStore, authorize_skill_ref,
    build_agent_tree_from_records, is_cos_agent_id, is_cos_scope_id, is_repo_skill_allowlisted,
    parse_project_cos_agent_id, parse_project_cos_scope_id, project_cos_agent_id,
    project_cos_scope_id, sort_agent_records, validate_spawn_provenance,
};
pub use seams::{
    BashOutputEvent, BashRunRequest, BashRunResult, Clock, DirtyStatus, McpClient, ModelClient,
    ModelEventStream, ModelMessage, ModelMessageRole, ModelPart, ModelRequest, ModelStreamEvent,
    PipeLeakCheckOutcome, ProcessInspector, ProcessRunner, ProcessTelemetrySampler, RngSource,
    SalvageReport, SignalDeliveryOutcome, SignalTarget, WorkspaceBackend, WorkspaceFs,
    WorkspaceHandle, command_sniffs_fd0_non_interactively, should_open_bash_stdin,
};
pub use session_tree::{ActiveBranchTail, SessionTree};
pub use stream_watchdog::{
    ModelStreamTelemetryRecord, StreamWatchdog, StreamWatchdogConfig, StreamWatchdogDecision,
    WatchdogEnforcement, estimate_prompt_tokens,
};
pub use stuck_recovery::{
    MobileInterventionKind, PlaybookGuardViolation, PlaybookOpMeta,
    RetryDecision as PlaybookRetryDecision, StuckRecoveryConfig, StuckRecoveryEngine,
    project_agent_status_badge,
};
pub use subprocess_watchdog::{
    OutputActivityTracker, SubprocessWatchdogConfig, SubprocessWatchdogFsm, WatchdogAction,
    WatchdogState, format_subprocess_stuck_report, is_pure_cr_spinner_line,
    is_wrapper_heartbeat_line, parse_nextest_slow_heartbeat,
};
pub use swarm::{
    AddWorkerRequest, AppliedSyncOutcome, BOARD_EVENT_TYPE_TAG, BROADCAST_TARGET_NAME,
    BUILTIN_SCOPE_SKILL_ACTORS, BoardEventPayload, CARD_DELIVERY_CONFIRM_TYPE_TAG,
    CARD_TRIAGE_TYPE_TAG, COORDINATOR_NAME, CanonicalBoardKind, CardDeliveryConfirmOp,
    CardTriageState, CreateSwarmConfig, LEGACY_TASK_CARD_TYPE_TAG, OWNER_ACTOR_NAME,
    RESERVED_SYSTEM_ACTORS, SYSTEM_ACTOR_NAME, SwarmDeps, SwarmManager, SwarmStallAlert,
    WakeUpDelivery, WakeUpMode, canonical_approval_card_response_bytes, canonical_board_kind,
    card_matches_scoped_dedup, extract_board_event, extract_card_delivery_confirm,
    extract_card_triage, is_authorized_system_actor, is_authorized_system_actor_for_project,
    is_internal_board_meta_card, is_reserved_system_slug, parse_mentions,
    sign_approval_card_response, upcast_board_entry, upcast_legacy_entry_to_card_payload,
    validate_member_slug, verify_approval_card_response_signature,
};
pub use tools::ToolRegistry;
pub use user_agent::{
    CosInstanceStore, CosRegistryStore, MAX_BACKUP_MEMORY_MD_BYTES, MAX_COS_DIGEST_SUMMARY_BYTES,
    MAX_COS_DIGEST_TOTAL_MEMORY_BYTES, MAX_SERVER_ID_LEN, USER_AGENT_AGENT_ID, USER_AGENT_SCOPE_ID,
    UserAgentManager, UserAgentStore, build_cos_system_prompt, build_user_agent_system_prompt,
    build_user_agent_system_prompt_with_projects, chief_of_staff_boot_snapshot,
    cos_to_agent_record, cos_to_scope_node, cos_to_summary, extract_cos_memory_digest,
    format_user_agent_workspace_context, is_ed25519_peer_id_hex, project_cos_boot_snapshot,
    sign_backup_snapshot, sign_cos_backup_snapshot, sign_cos_epoch_fence, sign_epoch_fence,
    user_agent_from_agent_record, user_agent_to_agent_record, user_agent_to_scope_node,
    validate_server_id, verify_backup_snapshot, verify_epoch_fence,
};
pub use wfg::{
    CardId, DeadlockAnalysis, DeadlockBreakDecision, DiagnosticEdge, JoinCondition, LeaseAuthority,
    MemberKey, NonHumanWaitTimeoutPolicy, RequirementVictimDecision, SinkKind, VictimRank,
    VictimSelectionError, WaitEdgeKind, WaitForGraph, WaitRequirement, WfgEdge, WfgNode,
    WfgNodeState, detect_deadlocked_nodes, select_deadlock_victim_from_reqs,
    sweep_deadlocks_until_free, validate_non_human_wait_timeout,
};
