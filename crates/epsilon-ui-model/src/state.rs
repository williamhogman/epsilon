//! Pure deterministic view model for the Rust/WASM WebUI (`[D45]`, `[D55]`, `[D65]`, `PR-01`, `PR-05`).
//!
//! All session, tree, project, task, and swarm authority remains on `epsilon-daemon`.
//! This state machine folds typed [`ServerFrame`]s and [`UiEvent`]s deterministically
//! and emits [`RpcRequest`] frames via [`WebTransport`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use epsilon_proto::{
    AgentDisposition, AgentId, AgentKind, AgentNode, AgentRecord, ApprovalRecord, ApprovalStatus,
    ArtifactGetParams, ArtifactReadParams, ArtifactReadResponse, ArtifactReadSlice, AssistantPart,
    BashArgs, BoardBinding, BoardEntry, BoardEntryKind, BoardMessage, CoreTool, CosBoundaryPolicy,
    CosRecord, CosSummary, CrossNodeBudgetSummary, DaemonEvent, EntryId, EntryKind, EpsilonUri,
    EventEnvelope, EventScope, FileAnchor, FileReadParams, FileReadResponse, FileRef, FileRootRef,
    GatewayNodeSnapshot, InboundPolicyConfig, InboxItemKind, InboxProjectionItem,
    InboxProjectionSnapshot, InboxTier, InboxTierCounts, LiveFileSnapshotHint, LiveFileStatus,
    MESH_COS_SCOPE_ID, MemberFaultCounters, MemberState, MeshGatewaySnapshot, MeshRelaySummary,
    ModelConfig, NodeHealthState, NodeTrustTier, PeerId, PeerRecord, PrivacyBoundary,
    ProjectRecord, ProjectSlug, PromptMode, ReplicationScope, RpcId, RpcOutcome, RpcRequest,
    RpcResponse, ScopeId, ScopePolicy, ServerFrame, SessionEntry, SessionId, SessionMeta,
    SessionState, Sha256Digest, SignedNodeCert, StreamChannel, SwarmId, SwarmMember, SwarmRoster,
    SystemNoticeKind, TaskId, TaskInfo, TaskState, ThinkingLevel, TokenUsage, ToolCall, ToolResult,
    TransportPath, UserAgentPlacement, UserAgentRecord, ViewImageArgs, WaitReason, WorkspaceMode,
    parse_epsilon_uri,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use epsilon_proto::cmp_inbox_projection_items;

use crate::artifact_state::{
    ArtifactBoardFilter, ArtifactDrawerState, ArtifactFormatKind, ArtifactPreviewMode,
    ArtifactTabItem, TurnArtifactItem, WebArtifactFileSummary, detect_preview_kind,
};
use crate::commands::{
    PaletteAction, ParsedSlashCommand, build_palette_items, filter_slash_commands,
    is_reflection_session, parse_slash_command, parse_thinking_level, parse_toggle_arg,
};
use crate::remote_stream::{
    PeerSubscriptionKey, PeerSubscriptionRecord, ReadOnlyReason, RpcAccessClass, TargetNode,
    WritabilityCheck,
};
use crate::sanitize::{build_safe_image_data_uri, sanitize_human_label};
use crate::transport::{
    ActiveModal, AgentTab, ConnectionStatus, InboxFilter, InspectorTab, ProjectTab,
    SidebarFilterMode, SpawnAgentModalState, SwarmTab, ThemeMode, UiEvent, WebAction, WebTransport,
    WebView,
};
use crate::voice::VoiceBarState;

/// Default model identifier displayed before a session snapshot arrives (`[D37]`, `[D51]`).
pub const DEFAULT_MODEL_NAME: &str = "gemini-4-neon";

/// Default number of latest Swarm Board messages rendered before "Load earlier" (`WUI-P0-04`).
pub const DEFAULT_BOARD_VISIBLE_LIMIT: usize = 40;

/// Canonical definition of an active (currently running) swarm member: `Working` only.
pub fn is_member_active(state: MemberState) -> bool {
    matches!(state, MemberState::Working)
}

/// Canonical definition of an active (currently running) direct session:
/// `Streaming | RunningTool | Compacting` only (excludes `Waiting` and `Idle`).
pub fn is_session_active(state: SessionState) -> bool {
    matches!(
        state,
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting
    )
}

/// Sanitize raw daemon / provider / proxy error messages before surfacing them in the
/// status banner or diagnostics error log (`WUI-P1-06`, `WUI-P1-20`).
///
/// - Replaces raw HTML error pages (`<!DOCTYPE`, `<html`, `<body`) with a concise notice.
/// - Truncates raw 64-character hex `PeerId`s to an 8-char prefix (`abc12345…`).
/// - Strips internal `rpcpx-...` proxy correlation IDs.
pub fn sanitize_error_message(msg: &str) -> String {
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<html") || lower.contains("<body") {
        return "Provider HTTP error (HTML response omitted)".to_owned();
    }

    // 1. Strip internal `rpcpx-<alnum/dash/underscore>` correlation IDs
    let mut no_rpcpx = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"rpcpx-") {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if prev_ok {
                i += 6;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
                {
                    i += 1;
                }
                continue;
            }
        }
        let ch = trimmed[i..].chars().next().unwrap_or(' ');
        no_rpcpx.push(ch);
        i += ch.len_utf8();
    }

    // 2. Truncate raw 64-char hex PeerIds to 8-char prefix + ellipsis (`abc12345…`)
    let mut out = String::with_capacity(no_rpcpx.len());
    let b2 = no_rpcpx.as_bytes();
    let mut j = 0;
    while j < b2.len() {
        if b2[j].is_ascii_hexdigit() {
            let start = j;
            while j < b2.len() && b2[j].is_ascii_hexdigit() {
                j += 1;
            }
            let run = &no_rpcpx[start..j];
            let prev_ok = start == 0 || !b2[start - 1].is_ascii_alphanumeric();
            let next_ok = j == b2.len() || !b2[j].is_ascii_alphanumeric();
            if run.len() == 64 && prev_ok && next_ok {
                out.push_str(&run[..8]);
                out.push('…');
            } else {
                out.push_str(run);
            }
        } else {
            let ch = no_rpcpx[j..].chars().next().unwrap_or(' ');
            out.push(ch);
            j += ch.len_utf8();
        }
    }

    // Collapse empty parens or double whitespace left behind by stripped `rpcpx-...` IDs.
    let collapsed = out
        .replace("()", "")
        .replace("( )", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    const MAX_ERR_CHARS: usize = 512;
    if collapsed.chars().count() > MAX_ERR_CHARS {
        let prefix: String = collapsed.chars().take(MAX_ERR_CHARS).collect();
        format!("{prefix}…")
    } else {
        collapsed
    }
}

/// Enriched Board v2 message metadata view preserving `kind`, `thread_id`, `delegated_by`,
/// and `ts_ms` alongside legacy `BoardMessage` fields (`WUI-P0-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardMessageView {
    pub seq: u64,
    pub swarm_id: SwarmId,
    pub from: String,
    pub delegated_by: Option<String>,
    pub mentions: Vec<String>,
    pub body: String,
    pub ts_ms: u64,
    pub kind: BoardEntryKind,
    pub thread_id: Option<String>,
    pub reply_to: Option<String>,
    pub is_resolved: bool,
}

impl From<&BoardMessage> for BoardMessageView {
    fn from(msg: &BoardMessage) -> Self {
        Self {
            seq: msg.seq,
            swarm_id: msg.swarm_id.clone(),
            from: msg.from.clone(),
            delegated_by: msg.delegated_by.clone(),
            mentions: msg.mentions.clone(),
            body: msg.body.clone(),
            ts_ms: msg.ts_ms,
            kind: BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            is_resolved: false,
        }
    }
}

impl BoardMessageView {
    pub fn from_entry(entry: &BoardEntry, is_resolved: bool) -> Self {
        Self {
            seq: entry.seq,
            swarm_id: entry.swarm_id.clone(),
            from: entry.from.clone(),
            delegated_by: entry.delegated_by.clone(),
            mentions: entry.mentions.clone(),
            body: entry.body.clone(),
            ts_ms: entry.ts_ms,
            kind: entry.kind,
            thread_id: entry.thread_id.clone(),
            reply_to: entry.reply_to.clone(),
            is_resolved,
        }
    }
}

/// Sensible fallback models shown in the header dropdown when `models.list` is empty or offline.
pub const FALLBACK_MODELS: &[&str] = &[
    "gemini-4-neon",
    "gemini-2.5-pro",
    "gemini-2.5-flash",
    "gemini-2.0-flash",
];

/// Capability badges derived from a [`ModelConfig`].
pub fn model_badges(model: &ModelConfig) -> Vec<&'static str> {
    let mut badges = Vec::new();
    if model.google_search {
        badges.push("[search]");
    }
    if model.url_context {
        badges.push("[url]");
    }
    if model.code_execution {
        badges.push("[code]");
    }
    if model.persistent_mode {
        badges.push("[persistent]");
    }
    badges
}

/// Canonical short label for a [`ThinkingLevel`].
pub const fn thinking_level_label(level: ThinkingLevel) -> &'static str {
    match level {
        ThinkingLevel::Off => "off",
        ThinkingLevel::Minimal => "minimal",
        ThinkingLevel::Low => "low",
        ThinkingLevel::Medium => "medium",
        ThinkingLevel::High => "high",
        ThinkingLevel::XHigh => "xhigh",
        ThinkingLevel::Max => "max",
    }
}

/// All selectable [`ThinkingLevel`] variants in canonical order.
pub const ALL_THINKING_LEVELS: [ThinkingLevel; 7] = [
    ThinkingLevel::Off,
    ThinkingLevel::Minimal,
    ThinkingLevel::Low,
    ThinkingLevel::Medium,
    ThinkingLevel::High,
    ThinkingLevel::XHigh,
    ThinkingLevel::Max,
];

/// Extract deterministic, deduplicated `@mention` targets from a board message body.
pub fn extract_mentions(body: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let preceded_by_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if !preceded_by_ident {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'_'
                        || bytes[end] == b'-')
                {
                    end += 1;
                }
                if end > start {
                    let mention = &body[start..end];
                    if seen.insert(mention.to_owned()) {
                        out.push(mention.to_owned());
                    }
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Summary row shown in the Sessions sidebar section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebSessionSummary {
    pub session_id: SessionId,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub workspace_path: String,
    #[serde(default)]
    pub state: SessionState,
    #[serde(default)]
    pub model: Option<ModelConfig>,
    #[serde(default)]
    pub swarm_id: Option<SwarmId>,
    #[serde(default)]
    pub agent_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peer: Option<PeerId>,
}

/// Deterministically match a direct session to a known project:
/// 1. `session.project_key` matching a project's `slug` (exact match first, then lowercase).
/// 2. `session.workspace_path` exact or path-prefix match against `project.repo_path`
///    (trimmed of trailing `/`), preferring the longest `repo_path` and tie-breaking by `slug` asc.
pub fn match_session_to_project(
    session: &WebSessionSummary,
    projects: &[ProjectRecord],
) -> Option<ProjectSlug> {
    if let Some(raw_key) = session.project_key.as_deref() {
        let key = raw_key.trim();
        if !key.is_empty() {
            if let Some(exact) = projects.iter().find(|p| p.slug.as_str() == key) {
                return Some(exact.slug.clone());
            }
            let key_lower = key.to_ascii_lowercase();
            let mut ci_match: Option<&ProjectRecord> = None;
            for p in projects {
                if p.slug.as_str().to_ascii_lowercase() == key_lower
                    && ci_match.is_none_or(|best| p.slug.as_str() < best.slug.as_str())
                {
                    ci_match = Some(p);
                }
            }
            if let Some(matched) = ci_match {
                return Some(matched.slug.clone());
            }
        }
    }

    let ws = session.workspace_path.trim().trim_end_matches('/');
    if ws.is_empty() {
        return None;
    }
    let mut best: Option<(&ProjectRecord, usize)> = None;
    for p in projects {
        let repo = p.repo_path.trim().trim_end_matches('/');
        if repo.is_empty() {
            continue;
        }
        let matches_path = ws == repo
            || (ws.len() > repo.len()
                && ws.starts_with(repo)
                && ws.as_bytes().get(repo.len()) == Some(&b'/'));
        if matches_path {
            let replace = match best {
                None => true,
                Some((best_p, best_len)) => {
                    repo.len() > best_len
                        || (repo.len() == best_len && p.slug.as_str() < best_p.slug.as_str())
                }
            };
            if replace {
                best = Some((p, repo.len()));
            }
        }
    }
    best.map(|(p, _)| p.slug.clone())
}

fn parse_session_summary_value(
    item: &Value,
    host_peer: Option<PeerId>,
) -> Option<WebSessionSummary> {
    if let Ok(mut summary) = serde_json::from_value::<WebSessionSummary>(item.clone()) {
        if summary
            .project_key
            .as_deref()
            .is_some_and(|k| k.trim().is_empty())
        {
            summary.project_key = None;
        }
        summary.host_peer = host_peer;
        return Some(summary);
    }
    let meta = item
        .get("meta")
        .and_then(|m| serde_json::from_value::<SessionMeta>(m.clone()).ok())?;
    let state = item
        .get("state")
        .and_then(|s| serde_json::from_value::<SessionState>(s.clone()).ok())
        .unwrap_or_default();
    let project_key = if meta.project_key.trim().is_empty() {
        None
    } else {
        Some(meta.project_key)
    };
    Some(WebSessionSummary {
        session_id: meta.session_id,
        title: meta.title,
        workspace_path: meta.workspace_path,
        state,
        model: Some(meta.model),
        swarm_id: meta.swarm_id,
        agent_name: meta.agent_name,
        project_key,
        host_peer,
    })
}

/// Node-scoped key uniquely identifying a local (`host_peer: None`) or remote
/// (`host_peer: Some(peer_id)`) swarm so identical `SwarmId`s across nodes never collide (`#83`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SwarmKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peer: Option<PeerId>,
    pub swarm_id: SwarmId,
}

impl SwarmKey {
    pub fn local(swarm_id: SwarmId) -> Self {
        Self {
            host_peer: None,
            swarm_id,
        }
    }

    pub fn remote(peer_id: PeerId, swarm_id: SwarmId) -> Self {
        Self {
            host_peer: Some(peer_id),
            swarm_id,
        }
    }
}

/// Summary row shown in the Swarm list / sidebar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebSwarmSummary {
    pub swarm_id: SwarmId,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub member_count: usize,
    #[serde(default)]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peer: Option<PeerId>,
}

impl WebSwarmSummary {
    pub fn key(&self) -> SwarmKey {
        SwarmKey {
            host_peer: self.host_peer.clone(),
            swarm_id: self.swarm_id.clone(),
        }
    }
}

/// Causal lifecycle status for an interactive Board/Inbox Card (`[D78]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebCardStatus {
    #[default]
    Open,
    Responded,
    Resolved,
    Expired,
    Cancelled,
}

/// Selectable option inside a [`WebCardKind::Question`], preserving canonical wire `id`
/// for `card.respond` submission while rendering human `label` (`[D78]`, `[D83]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebCardChoice {
    pub id: String,
    pub label: String,
    pub description: Option<String>,
}

impl WebCardChoice {
    pub fn new(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            description: None,
        }
    }
}

/// Soft-failed or reachable remote node status returned by cross-node `inbox.list` (`ADR 0021`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteInboxNodeStatus {
    pub peer_id: PeerId,
    #[serde(default)]
    pub node_label: String,
    #[serde(default)]
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub item_count: usize,
}

/// Divergent offline-branch metadata surfaced as a calm reconciliation pill in the workspace header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergentBranchNotice {
    pub node_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_head_id: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_head_id: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default)]
    pub remote_turn_count: usize,
}

/// Tabular counts for the calm Attention Inbox filter pills (`[D83]`, ADR 0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InboxFilterCounts {
    pub all_open: usize,
    pub approvals: usize,
    pub questions: usize,
    pub snoozed: usize,
    pub resolved: usize,
}

/// Additive, forward-compatible Card specialization parsed from JSON (`[D78]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WebCardKind {
    Question {
        prompt: String,
        choices: Vec<WebCardChoice>,
        multi_select: bool,
        allow_freeform: bool,
    },
    Approval {
        approval_id: String,
        requester_label: String,
        project: String,
        swarm_id: String,
        op_summary: String,
    },
    Handoff {
        branch: Option<String>,
        commit: Option<String>,
        tree: Option<String>,
        checks: Option<String>,
        summary: String,
    },
    Review {
        target_card_id: Option<String>,
        verdict: String,
        findings: Vec<String>,
    },
    Artifact {
        artifact_kind: String,
        preview: String,
        path: Option<String>,
        files: Vec<WebArtifactFileSummary>,
        is_snapshot: bool,
        short_sha: Option<String>,
        node_label: Option<String>,
        pinned: bool,
    },
    Alert {
        severity: String,
        message: String,
    },
    Custom {
        type_tag: String,
        body_md: String,
        actions: Vec<String>,
    },
}

/// Interactive calm Card block rendered in Attention Inbox and Swarm Board (`[D78]`, ADR 0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebCardView {
    pub card_id: String,
    pub parent_card_id: Option<String>,
    pub thread_id: Option<String>,
    pub swarm_id: Option<SwarmId>,
    pub peer_id: Option<PeerId>,
    pub node_label: Option<String>,
    pub author: String,
    pub delegated_by: Option<String>,
    pub title: String,
    pub status: WebCardStatus,
    pub kind: WebCardKind,
    pub response_summary: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Visible chip representing a Steer or Follow-up prompt queued while a turn is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedPromptChip {
    pub text: String,
    pub mode: PromptMode,
}

/// Collapsible thought block inside an assistant turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThoughtBlockState {
    pub text: String,
    pub collapsed: bool,
    pub user_toggled: bool,
}

/// Dirty-region bitmask flags so the JS host patches ONLY mutated DOM islands (`DOM-1`/`DOM-5`).
pub const DIRTY_NONE: u32 = 0;
pub const DIRTY_STREAM_TAIL: u32 = 1 << 0;
pub const DIRTY_PALETTE_LIST: u32 = 1 << 1;
pub const DIRTY_SLASH_MENU: u32 = 1 << 2;
pub const DIRTY_TRANSCRIPT: u32 = 1 << 3;
pub const DIRTY_HEADER: u32 = 1 << 4;
pub const DIRTY_WORKSPACE: u32 = 1 << 5;
pub const DIRTY_SIDEBAR: u32 = 1 << 6;
pub const DIRTY_MODAL: u32 = 1 << 7;
pub const DIRTY_DIAGNOSTICS: u32 = 1 << 8;
pub const DIRTY_SHELL: u32 = 1 << 9;
pub const DIRTY_COMPOSER: u32 = 1 << 10;
pub const DIRTY_INBOX: u32 = 1 << 11;
pub const DIRTY_AGENTS_ROSTER: u32 = 1 << 12;
pub const DIRTY_INSPECTOR: u32 = 1 << 13;
pub const DIRTY_FILE_DRAWER: u32 = 1 << 14;
pub const DIRTY_VOICE_BAR: u32 = 1 << 15;
pub const DIRTY_TOASTS: u32 = 1 << 16;
pub const DIRTY_IUI: u32 = 1 << 17;
pub const DIRTY_ONBOARDING: u32 = 1 << 18;
pub const DIRTY_ALL: u32 = 0x7FF;
pub const DIRTY_ALL_SECTIONS: u32 = 0x7_FFFF;

/// Default initial tail window size for fast cold `session.open` (`BE-2`/`NET-5`).
pub const SESSION_OPEN_TAIL_LIMIT: usize = 32;
/// Maximum number of session transcripts kept in the in-memory SWR LRU cache (`NET-2`).
const SESSION_CACHE_CAPACITY: usize = 24;
/// Maximum concurrent hover/idle prefetches in flight (`NET-3`).
const MAX_CONCURRENT_PREFETCHES: usize = 2;
/// Hard bound on Day-1 Chief-of-Staff prompts queued while `user_agent.init` is in flight.
pub(crate) const MAX_PENDING_COS_PROMPTS: usize = 16;
const OPENING_COS_HANDOFF: &str = "Opening Chief of Staff… Dismiss to cancel.";

/// Cached per-session transcript state for `<16ms` instant Frame-0 warm switches (`NET-2`).
#[derive(Debug, Clone)]
pub struct CachedSessionTranscript {
    pub session_id: SessionId,
    pub meta: Option<SessionMeta>,
    pub state: SessionState,
    pub model_config: ModelConfig,
    pub total_usage: TokenUsage,
    pub transcript: Vec<WebTranscriptItem>,
    pub tree_entries: Vec<SessionEntry>,
    pub transcript_entries: Vec<SessionEntry>,
    pub rendered_entry_ids: BTreeSet<EntryId>,
    pub total_entries: usize,
    pub has_older_entries: bool,
    pub oldest_entry_id: Option<EntryId>,
    pub latest_seq: u64,
    pub divergent_branch: Option<DivergentBranchNotice>,
    pub remote_context: Option<RemoteSessionContext>,
    pub transcript_version: u64,
    pub turn_artifacts: Vec<TurnArtifactItem>,
}

/// Rendered assistant turn item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantTurnView {
    pub id: Option<EntryId>,
    pub thought: Option<ThoughtBlockState>,
    pub text: String,
    pub streaming: bool,
    pub usage: Option<TokenUsage>,
    pub finish_reason: Option<String>,
}

/// Collapsible `bash` execution block item with smart auto-collapse (`[D65]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashBlockView {
    pub call_id: String,
    pub task_id: Option<TaskId>,
    pub command: String,
    pub cwd: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub output_summary: Option<String>,
    pub collapsed: bool,
    pub user_toggled: bool,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub is_error: bool,
    pub skipped: bool,
    pub spilled_log_path: Option<String>,
}

impl BashBlockView {
    /// Combined preview output across stdout, stderr, and completion summary.
    pub fn combined_output(&self) -> String {
        let mut out = String::new();
        if !self.stdout.is_empty() {
            out.push_str(&self.stdout);
        }
        if !self.stderr.is_empty() {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&self.stderr);
        }
        if out.is_empty()
            && let Some(summary) = &self.output_summary
        {
            out.push_str(summary);
        }
        out
    }

    /// Number of lines currently buffered in this block.
    pub fn line_count(&self) -> usize {
        let combined = self.combined_output();
        if combined.is_empty() {
            0
        } else {
            combined.lines().count()
        }
    }

    /// True iff this bash execution finished cleanly with exit code 0 and no error.
    pub fn is_successful_complete(&self) -> bool {
        !self.running && !self.is_error && !self.skipped && self.exit_code == Some(0)
    }

    /// True iff this bash execution failed (`is_error` or non-zero exit code).
    pub fn is_failed(&self) -> bool {
        !self.running && (self.is_error || matches!(self.exit_code, Some(c) if c != 0))
    }
}

/// Image card for `view_image` tool calls with strictly validated inline raster preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMarkerView {
    pub call_id: String,
    pub path: Option<String>,
    pub mime_type: String,
    pub byte_len: usize,
    pub inline_data_uri: Option<String>,
    pub is_error: bool,
    pub skipped: bool,
    pub error_message: Option<String>,
}

/// Advisory inline pre-triage recommendation projected from Slice A2's `cos_triage_*`
/// keys on [`InboxProjectionItem::metadata`] (`<= 280` chars, strictly non-mutating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosTriageNote {
    pub by: String,
    pub recommendation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<u64>,
}

/// Extract an inline advisory [`CosTriageNote`] from `InboxProjectionItem.metadata`
/// using Slice A2's locked keys (`cos_triage_by`, `cos_triage_recommendation`, `cos_triage_ts_ms`).
pub fn extract_cos_triage(metadata: &BTreeMap<String, String>) -> Option<CosTriageNote> {
    let rec_raw = metadata
        .get("cos_triage_recommendation")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let by_raw = metadata
        .get("cos_triage_by")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cos");
    let ts_ms = metadata
        .get("cos_triage_ts_ms")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0);
    Some(CosTriageNote {
        by: by_raw.to_owned(),
        recommendation: truncate_single_line(rec_raw, 280),
        ts_ms,
    })
}

/// Canonical redacted title for `Sealed` or unknown-boundary local notifications (`PR-08`).
pub const REDACTED_NOTIFICATION_TITLE: &str = "Private item requires attention";

/// Canonical redacted body for `Sealed` or unknown-boundary local notifications (`PR-08`).
pub const REDACTED_NOTIFICATION_BODY: &str = "Open Epsilon to view details";

/// Structured answer delivery status projected from `answer_delivery_status` and
/// `answer_resumed_targets` metadata keys (`Upward Escalation Phase 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerDeliveryInfo {
    /// Canonical status string (`"recorded"` or `"resumed"`).
    pub status: String,
    /// Target agent names resumed by the answer (empty when `"recorded"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_targets: Vec<String>,
}

impl AnswerDeliveryInfo {
    pub fn is_recorded_not_resumed(&self) -> bool {
        self.status.eq_ignore_ascii_case("recorded")
    }

    pub fn is_resumed(&self) -> bool {
        self.status.eq_ignore_ascii_case("resumed")
    }
}

/// Extract structured answer delivery status from `InboxProjectionItem.metadata`.
pub fn extract_answer_delivery(metadata: &BTreeMap<String, String>) -> Option<AnswerDeliveryInfo> {
    let status = metadata
        .get("answer_delivery_status")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_ascii_lowercase();
    let resumed_targets = metadata
        .get("answer_resumed_targets")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Some(AnswerDeliveryInfo {
        status,
        resumed_targets,
    })
}

/// Return `true` iff `metadata` carries the positive `project_sealed=true` hint.
///
/// NOTE: `false` is NEVER an affirmative signal that an item is `Standard`! Callers MUST also
/// verify project boundary knowledge and fail closed on unknown projects.
pub fn is_sealed_hint_metadata(metadata: &BTreeMap<String, String>) -> bool {
    metadata
        .get("project_sealed")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

/// Return `true` iff `item` represents a quiet `CardKind::Handoff` completion that must NEVER
/// emit noisy OS/browser notifications.
pub fn is_quiet_handoff_item(item: &InboxProjectionItem) -> bool {
    item.card_kind
        .as_deref()
        .is_some_and(|k| k.trim().eq_ignore_ascii_case("handoff"))
        || item
            .metadata
            .get("quiet_handoff")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

/// Deterministic notification deduplication key (`metadata["dedup_key"]` falling back to `item.id`).
///
/// NOTE: Keep raw dedup keys strictly internal! Never leak raw `dedup_key` (which may contain
/// private swarm/project slugs) into OS or browser-facing identifiers for redacted notifications;
/// use [`opaque_redacted_notification_id`] instead.
pub fn notification_dedup_key(item: &InboxProjectionItem) -> String {
    item.metadata
        .get("dedup_key")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| item.id.clone())
}

/// Deterministic opaque OS/browser-facing notification identifier for redacted (`Sealed` or
/// unknown-boundary) items: zero plaintext project slugs, swarm IDs, or card IDs!
pub fn opaque_redacted_notification_id(internal_dedup_key: &str) -> String {
    // 64-bit FNV-1a (domain-separated) -> 16 lowercase hex chars.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in b"epsilon-private-notify-v1:"
        .iter()
        .chain(internal_dedup_key.as_bytes())
    {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("epsilon-private-{hash:016x}")
}

/// Fail-closed privacy boundary resolution for sensitive notifications and `DiscussCardWithCos`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectBoundaryResolution {
    /// Item has no project scope and no `project_sealed=true` hint.
    NoProject,
    /// Project is loaded locally and affirmatively `Standard` (with `project_sealed != "true"`).
    KnownStandard,
    /// Project is known `Sealed` or carries `project_sealed=true`.
    Sealed,
    /// Item has a `project_slug` whose boundary is not yet loaded locally (offline/stale/older
    /// daemon). Must fail closed!
    UnknownProject,
}

impl ProjectBoundaryResolution {
    /// Return `true` when callers MUST redact notifications and block Global CoS fallback.
    pub const fn must_fail_closed(self) -> bool {
        matches!(self, Self::Sealed | Self::UnknownProject)
    }
}

/// One rendered item in the single-column streaming transcript.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "item", rename_all = "snake_case")]
pub enum WebTranscriptItem {
    UserMessage {
        id: Option<EntryId>,
        text: String,
        mode: PromptMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegated_by: Option<String>,
    },
    AssistantTurn(AssistantTurnView),
    BashBlock(BashBlockView),
    ImageAttachment(ImageMarkerView),
    SystemNotice {
        id: Option<EntryId>,
        kind: SystemNoticeKind,
        source: String,
        body: String,
    },
    Compaction {
        id: Option<EntryId>,
        summary: String,
        replaces_through_id: EntryId,
    },
    BranchSummary {
        id: Option<EntryId>,
        summary: String,
        abandoned_head_id: EntryId,
    },
    ModelChange {
        id: Option<EntryId>,
        model: ModelConfig,
    },
    TurnError {
        message: String,
    },
    Cancelled {
        id: Option<EntryId>,
        reason: Option<String>,
    },
}

/// One deterministic row in the visual Branches (`/tree`) session timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeNodeRow {
    pub entry_id: EntryId,
    pub parent_id: Option<EntryId>,
    pub depth: usize,
    pub prefix: String,
    pub kind_badge: &'static str,
    pub label: String,
    pub is_active_branch: bool,
    pub is_head: bool,
    pub is_selected: bool,
    pub is_fork_point: bool,
}

/// Context when viewing a remote session fetched via `mesh.gateway.proxy` (`[D71]`, ADR 0024).
///
/// Remote sessions are writable when the target peer's trust tier and live health permit
/// writing (`OwnerDevice` or healthy `DevServer`), and fall back to read-only otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSessionContext {
    pub peer_id: PeerId,
    pub node_label: String,
    pub session_id: SessionId,
}

/// Maximum number of recent RPC/connection diagnostic entries retained in memory.
pub const MAX_DIAGNOSTIC_ERRORS: usize = 50;

/// Per-provider configuration readiness returned inside `daemon.info` / `daemon.reload_config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderReadinessSnapshot {
    #[serde(default)]
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregated native provider readiness (`gemini` and `openai`) returned by `daemon.info`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonProvidersSnapshot {
    #[serde(default)]
    pub gemini: ProviderReadinessSnapshot,
    #[serde(default)]
    pub openai: ProviderReadinessSnapshot,
}

fn deserialize_model_string_or_object<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::String(s) => Ok(s),
        Value::Object(map) => Ok(map
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()),
        Value::Null => Ok(String::new()),
        _ => Ok(String::new()),
    }
}

/// On-demand daemon runtime snapshot returned by `daemon.info` (`[D72]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInfoSnapshot {
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub home_dir: String,
    #[serde(default)]
    pub socket_path: String,
    #[serde(default)]
    pub sessions_count: usize,
    #[serde(default)]
    pub swarms_count: usize,
    #[serde(default)]
    pub projects_count: usize,
    #[serde(default)]
    pub tasks_count: usize,
    #[serde(default)]
    pub schedules_count: usize,
    #[serde(default)]
    pub latest_seq: u64,
    #[serde(default, deserialize_with = "deserialize_model_string_or_object")]
    pub default_model: String,
    #[serde(default)]
    pub default_model_name: String,
    #[serde(default)]
    pub default_provider: String,
    #[serde(default)]
    pub model_configured: bool,
    #[serde(default)]
    pub model_auth_error: Option<String>,
    #[serde(default)]
    pub providers: DaemonProvidersSnapshot,
    #[serde(default)]
    pub env_file_path: String,
    #[serde(default)]
    pub env_file_loaded: bool,
    #[serde(default)]
    pub draining: bool,
    #[serde(default)]
    pub active_turns: usize,
    #[serde(default)]
    pub running_tasks: usize,
    #[serde(default)]
    pub iroh_relay_mode: String,
}

/// On-demand local mesh connectivity snapshot returned by `mesh.status` (`[D72]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshStatusSnapshot {
    pub peer_id: PeerId,
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub has_root_ca: bool,
    #[serde(default)]
    pub mesh_ca_public_key_hex: Option<String>,
    #[serde(default)]
    pub node_cert: Option<SignedNodeCert>,
    #[serde(default)]
    pub iroh_listening: bool,
    #[serde(default)]
    pub iroh_relay_mode: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub bound_addrs: Vec<String>,
    #[serde(default)]
    pub peer_count: usize,
    #[serde(default)]
    pub revoked_count: usize,
}

/// On-demand receiver-side inbound dispatch policy snapshot returned by `policy.get` (`[D68]`, `[D72]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundPolicySnapshot {
    #[serde(default)]
    pub policy: InboundPolicyConfig,
    pub local_tier: NodeTrustTier,
    #[serde(default)]
    pub path: String,
}

/// On-demand cross-node token spend summary returned by `mesh.budget.summary` (`[D71]`, `[D72]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BudgetSummarySnapshot {
    #[serde(default)]
    pub budgets: Vec<CrossNodeBudgetSummary>,
}

/// Bounded chronological RPC or connection diagnostic event entry (`[D72]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticErrorEntry {
    pub seq: u64,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    pub message: String,
}

/// Honest client-visible security & transport trust posture (`PR-08`, ADR 0027).
///
/// Surfaces the exact active code-delivery and transport trust model persistently in shell
/// chrome, diagnostics, and pairing modals with zero silent downgrade or hidden trust assumptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum UiTrustMode {
    /// Served locally on loopback (`epsilon web` or localhost) over direct loopback transport.
    LocalDirectLoopback,
    /// Local / self-hosted UI communicating strictly via a blind E2EE WSS relay.
    BlindRelayOnly {
        #[serde(default)]
        relay_label: String,
    },
    /// Hosted on a remote HTTPS origin (`epsilon-coord --serve-ui` or external static host) where
    /// the browser trusts the serving origin for HTML/JS/WASM code delivery while RPC traffic is
    /// E2EE (`Noise_IK`) end-to-end to paired daemons.
    HostedOriginTrusted {
        #[serde(default)]
        origin: String,
    },
}

impl UiTrustMode {
    /// Concise human-readable badge text displayed in shell chrome & diagnostics.
    pub fn badge_label(&self) -> String {
        match self {
            Self::LocalDirectLoopback => "Local UI · Direct Loopback".to_owned(),
            Self::BlindRelayOnly { relay_label } => {
                let trimmed = relay_label.trim();
                if trimmed.is_empty() {
                    "Local / Self-Hosted UI · Blind Relay Only".to_owned()
                } else {
                    format!("Local / Self-Hosted UI · Blind Relay Only ({trimmed})")
                }
            }
            Self::HostedOriginTrusted { origin } => {
                let trimmed = origin.trim();
                if trimmed.is_empty() {
                    "Hosted UI · Origin-Trusted".to_owned()
                } else {
                    format!("Hosted UI · Origin-Trusted ({trimmed})")
                }
            }
        }
    }

    /// Stable machine-readable CSS modifier class name (`style-src 'self'` compliant).
    pub fn css_modifier(&self) -> &'static str {
        match self {
            Self::LocalDirectLoopback => "is-local-direct",
            Self::BlindRelayOnly { .. } => "is-blind-relay",
            Self::HostedOriginTrusted { .. } => "is-hosted-origin",
        }
    }

    /// Stable machine-readable `data-trust-mode` attribute value.
    pub fn slug(&self) -> &'static str {
        match self {
            Self::LocalDirectLoopback => "local_direct_loopback",
            Self::BlindRelayOnly { .. } => "blind_relay_only",
            Self::HostedOriginTrusted { .. } => "hosted_origin_trusted",
        }
    }

    /// True when the UI assets are delivered from a remote HTTPS origin rather than local loopback.
    pub fn is_hosted_origin_trusted(&self) -> bool {
        matches!(self, Self::HostedOriginTrusted { .. })
    }

    /// Honest, plain-language security disclosure shown in Diagnostics and pairing modals.
    pub fn disclosure_text(&self) -> String {
        match self {
            Self::LocalDirectLoopback => {
                "UI code is served locally over loopback and communicates directly with your local daemon.".to_owned()
            }
            Self::BlindRelayOnly { relay_label } => {
                let target = if relay_label.trim().is_empty() {
                    "your configured blind relay".to_owned()
                } else {
                    relay_label.trim().to_owned()
                };
                format!(
                    "UI code is local/self-hosted. All RPC traffic is end-to-end encrypted (Noise_IK) through {target}, which sees only opaque ciphertext."
                )
            }
            Self::HostedOriginTrusted { origin } => {
                let host = if origin.trim().is_empty() {
                    "the serving origin".to_owned()
                } else {
                    origin.trim().to_owned()
                };
                format!(
                    "Origin code trust: your browser executes HTML/JS/WASM served by {host}. RPC frames are end-to-end encrypted (Noise_IK) directly to paired daemons, and pairing binds browser credentials strictly to {host}."
                )
            }
        }
    }
}

/// Cryptographic PWA release manifest verification state (`[D4]`, `PR-08`, ADR 0027).
///
/// Displayed alongside `Hosted UI · Origin-Trusted` without EVER hiding `Origin-Trusted`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PwaReleaseVerification {
    #[default]
    Unverified,
    Verified {
        version: String,
        epoch: u64,
        release_pubkey_hex: String,
    },
}

impl PwaReleaseVerification {
    /// Short badge suffix appended onto `Hosted UI · Origin-Trusted`.
    pub fn badge_suffix(&self) -> String {
        match self {
            Self::Unverified => "Unverified".to_owned(),
            Self::Verified { version, .. } => {
                let clean = version.trim().strip_prefix('v').unwrap_or(version.trim());
                if clean.is_empty() {
                    "Signed".to_owned()
                } else {
                    format!("Signed v{clean}")
                }
            }
        }
    }

    /// Detailed diagnostic release label (`Verified Release vX.Y.Z (epoch N)` or `Unverified`).
    pub fn diagnostic_label(&self) -> String {
        match self {
            Self::Unverified => "Unverified".to_owned(),
            Self::Verified { version, epoch, .. } => {
                let clean = version.trim().strip_prefix('v').unwrap_or(version.trim());
                format!("Verified Release v{clean} (epoch {epoch})")
            }
        }
    }

    /// Machine-readable slug (`"verified"` or `"unverified"`).
    pub fn slug(&self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Verified { .. } => "verified",
        }
    }
}

/// Staged TOFU-verified PWA update awaiting explicit user reload confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwaPendingUpdate {
    pub version: String,
    pub epoch: u64,
    pub release_pubkey_hex: String,
}

impl PwaPendingUpdate {
    /// Canonical user-facing upgrade banner text.
    pub fn banner_text(&self) -> String {
        let clean = self
            .version
            .trim()
            .strip_prefix('v')
            .unwrap_or(self.version.trim());
        format!(
            "Verified update v{clean} (epoch {}) ready — Reload to activate",
            self.epoch
        )
    }
}

/// Ordered multi-coordinator `[coordA, coordB]` blind relay failover telemetry surfaced in
/// onboarding, Trust-Mode Badge, and Diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RelayFailoverState {
    #[serde(default)]
    pub relays: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_relay_index: Option<usize>,
    #[serde(default)]
    pub failover_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failover_reason: Option<String>,
    #[serde(default)]
    pub status: String,
}

/// Non-secret metadata for an active zero-knowledge mobile/browser rendezvous pairing (`[D49]`, `[D52]`).
///
/// Strictly omits `SwarmKey` bytes so no secret material can ever leak into rendered DOM or logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousPairingView {
    pub rendezvous_url: String,
    pub swarm_id: SwarmId,
    pub target_peer_id: PeerId,
    pub swarm_id_hash: String,
}

/// One deterministic row in the hierarchical Swarm worker tree (`[D45]`, `[D71]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwarmTreeRow {
    pub name: String,
    pub session_id: SessionId,
    pub state: MemberState,
    pub model: ModelConfig,
    pub workspace_mode: WorkspaceMode,
    pub branch: Option<String>,
    pub parent: Option<String>,
    pub spawned_by: Option<String>,
    pub host_peer: Option<PeerId>,
    pub depth: usize,
    pub prefix: String,
    pub is_selected: bool,
    #[serde(default)]
    pub role_label: String,
    #[serde(default)]
    pub has_children: bool,
    #[serde(default)]
    pub is_last_sibling: bool,
    #[serde(default)]
    pub ancestor_continuations: Vec<bool>,
    #[serde(default)]
    pub active_descendant_count: usize,
    #[serde(default)]
    pub total_descendant_count: usize,
    #[serde(default)]
    pub unread_mentions: usize,
    #[serde(default)]
    pub is_active: bool,
    #[serde(default)]
    pub is_retired: bool,
    #[serde(default)]
    pub is_collapsed: bool,
}

/// Recompute `is_last_sibling`, `ancestor_continuations` (exact length = `depth`),
/// and Unicode box-drawing `prefix` (`├─ `, `└─ `, `│  `, `   `) strictly over the
/// visible filtered/partitioned slice so tree rails never dangle into hidden or
/// collapsed nodes.
pub fn finalize_visible_tree_topology(rows: &mut [SwarmTreeRow]) {
    let n = rows.len();
    let mut stack: Vec<(usize, bool)> = Vec::new();
    for i in 0..n {
        let depth = rows[i].depth;
        while stack.last().is_some_and(|&(sd, _)| sd >= depth) {
            stack.pop();
        }

        let mut is_last_sibling = true;
        for next in &rows[i + 1..] {
            if next.depth < depth {
                break;
            }
            if next.depth == depth {
                is_last_sibling = false;
                break;
            }
        }

        let mut ancestor_continuations = vec![false; depth];
        for &(sd, has_more) in &stack {
            if sd < depth {
                ancestor_continuations[sd] = has_more;
            }
        }

        let prefix = if depth == 0 {
            String::new()
        } else {
            let mut p = String::with_capacity(depth * 4);
            for &cont in ancestor_continuations.iter().skip(1) {
                if cont {
                    p.push_str("│  ");
                } else {
                    p.push_str("   ");
                }
            }
            if is_last_sibling {
                p.push_str("└─ ");
            } else {
                p.push_str("├─ ");
            }
            p
        };

        rows[i].is_last_sibling = is_last_sibling;
        rows[i].ancestor_continuations = ancestor_continuations;
        rows[i].prefix = prefix;

        stack.push((depth, !is_last_sibling));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CosInitPurpose {
    Launch,
    OpenPinned,
    // A Card brief is an unsent prefill, separate from explicitly submitted prompts.
    Handoff(String),
}

/// Only switch to Chief of Staff if the user hasn't navigated away since requesting it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CosInit {
    source: Option<SessionId>,
    req_seq: u64,
    view: WebView,
    purpose: CosInitPurpose,
}

impl CosInit {
    fn same_session(&self, state: &WebUiState) -> bool {
        self.req_seq == state.session_open_seq && self.source == state.active_session_id
    }

    fn is_current(&self, state: &WebUiState) -> bool {
        self.same_session(state) && self.view == state.active_view && !state.is_viewing_remote()
    }

    fn owns_loading(&self, state: &WebUiState) -> bool {
        self.purpose == CosInitPurpose::OpenPinned
            && self.same_session(state)
            && state.session_loading
    }
}

/// Pending RPC request category so responses automatically hydrate state.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingRequest {
    SessionList,
    SessionCreate,
    SessionOpen {
        session_id: SessionId,
        req_seq: u64,
        is_prefetch: bool,
        is_prepend: bool,
    },
    SessionTree {
        session_id: SessionId,
        req_seq: u64,
    },
    SwitchBranch {
        session_id: SessionId,
        target_id: EntryId,
    },
    SwarmList,
    SwarmCreate,
    SwarmStatus(SwarmId),
    BoardTail(SwarmId),
    BoardList {
        swarm_id: SwarmId,
        since_seq: u64,
    },
    ProjectList,
    UserAgentStatus,
    // None marks the redundant reply after a racing status request satisfied the init.
    UserAgentInit(Option<CosInit>),
    CosList,
    CosEnable {
        project: ProjectSlug,
    },
    CosDisable {
        project: ProjectSlug,
    },
    CosStatus {
        target: ScopeId,
    },
    ModelsList,
    TaskList,
    TaskKill(TaskId),
    Subscribe(EventScope),
    GatewaySnapshot,
    MeshList,
    ProxyRemoteRpc {
        peer_id: PeerId,
        method: String,
        target_session_id: Option<SessionId>,
        target_swarm_id: Option<SwarmId>,
        req_seq: u64,
    },
    InboxList,
    InboxApprove {
        approval_id: String,
    },
    InboxDeny {
        approval_id: String,
    },
    PromoteSession {
        session_id: SessionId,
        swarm_id: SwarmId,
    },
    Prompt,
    Cancel,
    Compact,
    SetModel,
    SetTools,
    BoardPost,
    DaemonInfo,
    MeshStatus,
    PolicyGet,
    MeshBudgetSummary,
    RespondCard {
        card_id: String,
        swarm_id: Option<SwarmId>,
        choice: Option<String>,
        action: Option<String>,
        text: Option<String>,
        is_legacy_fallback: bool,
    },
    TriageInbox {
        card_id: String,
        snoozed_until_ms: Option<u64>,
        wake_on_activity: bool,
    },
    AgentList {
        scoped: bool,
    },
    AgentTree {
        scoped: bool,
    },
    AgentSpawn {
        kind: AgentKind,
        workspace_path: String,
        title: Option<String>,
    },
    AgentSend {
        target: String,
    },
    AgentDigest {
        target: Option<String>,
    },
    ArtifactCardShow {
        card_id: String,
        scope_id: Option<String>,
        request_gen: u64,
    },
    ArtifactRead {
        card_id: String,
        tab_index: usize,
        method: &'static str,
        request_gen: u64,
    },
    FileRead {
        rel_path: String,
        tab_index: usize,
        request_gen: u64,
    },
}

impl PendingRequest {
    fn diagnostic_label(&self) -> &'static str {
        match self {
            Self::SessionList => "session.list",
            Self::SessionCreate => "session.create",
            Self::SessionOpen { .. } => "session.open",
            Self::SessionTree { .. } => "session.tree",
            Self::SwitchBranch { .. } => "session.switch_branch",
            Self::SwarmList => "swarm.list",
            Self::SwarmCreate => "swarm.create",
            Self::SwarmStatus(_) => "swarm.status",
            Self::BoardTail(_) => "board.tail",
            Self::BoardList { .. } => "board.list",
            Self::ProjectList => "project.list",
            Self::UserAgentStatus => "user_agent.status",
            Self::UserAgentInit(_) => "user_agent.init",
            Self::CosList => "cos.list",
            Self::CosEnable { .. } => "cos.enable",
            Self::CosDisable { .. } => "cos.disable",
            Self::CosStatus { .. } => "cos.status",
            Self::ModelsList => "models.list",
            Self::TaskList => "task.list",
            Self::TaskKill(_) => "task.kill",
            Self::Subscribe(_) => "events.subscribe",
            Self::GatewaySnapshot => "mesh.gateway.snapshot",
            Self::MeshList => "mesh.list",
            Self::ProxyRemoteRpc { .. } => "mesh.gateway.proxy",
            Self::InboxList => "inbox.list",
            Self::InboxApprove { .. } => "inbox.approve",
            Self::InboxDeny { .. } => "inbox.deny",
            Self::PromoteSession { .. } => "session.promote",
            Self::Prompt => "session.prompt",
            Self::Cancel => "session.cancel",
            Self::Compact => "session.compact",
            Self::SetModel => "session.set_model",
            Self::SetTools => "session.set_tools",
            Self::BoardPost => "board.post",
            Self::DaemonInfo => "daemon.info",
            Self::MeshStatus => "mesh.status",
            Self::PolicyGet => "policy.get",
            Self::MeshBudgetSummary => "mesh.budget.summary",
            Self::RespondCard {
                is_legacy_fallback: true,
                ..
            } => "card.respond",
            Self::RespondCard { .. } => "inbox.respond",
            Self::TriageInbox { .. } => "inbox.triage",
            Self::AgentList { .. } => "agent.list",
            Self::AgentTree { .. } => "agent.tree",
            Self::AgentSpawn { .. } => "agent.spawn",
            Self::AgentSend { .. } => "agent.send",
            Self::AgentDigest { .. } => "agent.digest",
            Self::ArtifactCardShow { .. } => "card.show",
            Self::ArtifactRead { method, .. } => method,
            Self::FileRead { .. } => "file.read",
        }
    }

    fn is_user_mutating(&self) -> bool {
        match self {
            Self::SessionCreate
            | Self::SwitchBranch { .. }
            | Self::SwarmCreate
            | Self::UserAgentInit(_)
            | Self::CosEnable { .. }
            | Self::CosDisable { .. }
            | Self::TaskKill(_)
            | Self::InboxApprove { .. }
            | Self::InboxDeny { .. }
            | Self::PromoteSession { .. }
            | Self::Prompt
            | Self::Cancel
            | Self::Compact
            | Self::SetModel
            | Self::SetTools
            | Self::BoardPost
            | Self::RespondCard { .. }
            | Self::TriageInbox { .. }
            | Self::AgentSpawn { .. }
            | Self::AgentSend { .. } => true,
            Self::ProxyRemoteRpc { method, .. } => !matches!(
                method.as_str(),
                "session.open"
                    | "session.list"
                    | "session.tree"
                    | "swarm.list"
                    | "swarm.status"
                    | "board.tail"
                    | "board.list"
                    | "card.list"
                    | "task.list"
                    | "project.list"
                    | "models.list"
                    | "inbox.list"
                    | "agent.list"
                    | "agent.tree"
                    | "daemon.info"
                    | "mesh.status"
                    | "mesh.list"
                    | "policy.get"
                    | "mesh.budget.summary"
            ),
            Self::SessionList
            | Self::SessionOpen { .. }
            | Self::SessionTree { .. }
            | Self::SwarmList
            | Self::SwarmStatus(_)
            | Self::BoardTail(_)
            | Self::BoardList { .. }
            | Self::ProjectList
            | Self::UserAgentStatus
            | Self::CosList
            | Self::CosStatus { .. }
            | Self::ModelsList
            | Self::TaskList
            | Self::Subscribe(_)
            | Self::GatewaySnapshot
            | Self::MeshList
            | Self::InboxList
            | Self::DaemonInfo
            | Self::MeshStatus
            | Self::PolicyGet
            | Self::MeshBudgetSummary
            | Self::AgentList { .. }
            | Self::AgentTree { .. }
            | Self::AgentDigest { .. }
            | Self::ArtifactCardShow { .. }
            | Self::ArtifactRead { .. }
            | Self::FileRead { .. } => false,
        }
    }
}

/// Pure, deterministic WebUI application state (`PR-01`, `PR-05`, `[D45]`, `[D55]`, `[D65]`).
#[derive(Debug, Clone)]
pub struct WebUiState {
    pub active_view: WebView,
    pub swarm_tab: SwarmTab,
    pub active_project_slug: Option<ProjectSlug>,
    pub project_tab: ProjectTab,
    pub pending_focus_entry_id: Option<EntryId>,
    /// Multi-CoS registry hydrated from both `cos.list` and `GatewayNodeSnapshot.cos_agents`.
    pub cos_instances: BTreeMap<ScopeId, CosSummary>,
    /// Draft-preserving CoS loading guard keyed by target `ScopeId` (`"user-agent"` or `"cos.<slug>"`).
    pub(crate) loading_cos_target: Option<ScopeId>,
    /// Saved unsent composer drafts per CoS scope so drafts never leak between Global CoS and `cos.<slug>`.
    pub(crate) cos_drafts: BTreeMap<ScopeId, String>,
    pub theme: ThemeMode,
    pub sidebar_open: bool,
    /// Retired permanent right-hand inspector flag (kept `false`; `Cmd+.` toggles Swarm Board/Chat).
    pub inspector_open: bool,
    pub inspector_tab: InspectorTab,
    pub active_modal: ActiveModal,
    /// Optional pre-selected project slug when opening New Swarm / New Session from a Project `+` button.
    pub modal_project_slug: Option<ProjectSlug>,
    pub palette_query: String,
    pub palette_selected_index: usize,
    pub slash_selected_index: usize,
    pub connection: ConnectionStatus,
    pub status_banner: Option<String>,
    pub status_banner_is_error: bool,
    pub active_session_id: Option<SessionId>,
    pub session_meta: Option<SessionMeta>,
    pub session_state: SessionState,
    pub model_config: ModelConfig,
    pub total_usage: TokenUsage,
    pub transcript: Vec<WebTranscriptItem>,
    pub tree_entries: Vec<SessionEntry>,
    /// Paginated entries currently loaded into `transcript` (distinct from `tree_entries` when
    /// `session.tree` loads the full session tree for the Branches modal).
    pub transcript_entries: Vec<SessionEntry>,
    pub selected_tree_entry: Option<EntryId>,
    pub user_agent: Option<UserAgentRecord>,
    pub projects: Vec<ProjectRecord>,
    pub available_models: Vec<String>,
    pub sessions: Vec<WebSessionSummary>,
    pub swarms: Vec<WebSwarmSummary>,
    pub swarm_rosters: BTreeMap<SwarmKey, SwarmRoster>,
    pub collapsed_swarms: BTreeSet<SwarmKey>,
    pub expanded_idle_swarms: BTreeSet<SwarmKey>,
    /// Swarms explicitly expanded by the user in the sidebar (all swarms default to collapsed).
    pub expanded_swarms: BTreeSet<SwarmKey>,
    pub collapsed_projects: BTreeSet<ProjectSlug>,
    pub expanded_idle_projects: BTreeSet<ProjectSlug>,
    pub show_idle_projects: bool,
    pub sidebar_filter_mode: SidebarFilterMode,
    pub sidebar_query: String,
    pub show_idle_swarms: BTreeSet<ProjectSlug>,
    pub collapsed_swarm_nodes: BTreeMap<SwarmKey, BTreeSet<String>>,
    pub active_swarm_id: Option<SwarmId>,
    pub active_swarm_host_peer: Option<PeerId>,
    pub swarm_roster: Option<SwarmRoster>,
    pub selected_swarm_member: Option<String>,
    pub board_messages: Vec<BoardMessage>,
    /// Enriched Board v2 message metadata indexed by `seq` (`WUI-P0-15`).
    pub board_message_views: BTreeMap<u64, BoardMessageView>,
    /// Number of latest board posts rendered before `"Load earlier"` (`WUI-P0-04`).
    pub board_visible_limit: usize,
    pub board_cards: Vec<WebCardView>,
    pub inbox_cards: Vec<WebCardView>,
    pub unread_mentions_by_swarm: BTreeMap<SwarmKey, BTreeMap<String, usize>>,
    pub tasks: Vec<TaskInfo>,
    pub queued_prompts: Vec<QueuedPromptChip>,
    pub composer_text: String,
    pub composer_mode: PromptMode,
    pub board_author: String,
    pub local_peer_id: Option<PeerId>,
    pub local_node_label: Option<String>,
    pub mesh_nodes: Vec<GatewayNodeSnapshot>,
    pub mesh_relay: Option<MeshRelaySummary>,
    pub(crate) local_project_slugs: BTreeSet<ProjectSlug>,
    pub(crate) remote_project_slugs: BTreeSet<ProjectSlug>,
    pub mesh_peers: Vec<PeerRecord>,
    pub peer_labels: BTreeMap<PeerId, String>,
    pub swarm_host_peers: BTreeMap<SwarmId, PeerId>,
    pub cross_node_budgets: Vec<CrossNodeBudgetSummary>,
    /// Canonical 5-tier Attention Inbox projection from `inbox.list` (`OPP-07`, ADR 0021).
    pub inbox_projection: InboxProjectionSnapshot,
    /// Soft-failed or reachable remote peer statuses from cross-node `inbox.list`.
    pub inbox_remote_nodes: Vec<RemoteInboxNodeStatus>,
    /// Detail cache for local/legacy Approvals and PR-02 fallback projection synthesis.
    pub inbox_approvals: Vec<ApprovalRecord>,
    pub inbox_pending_count: usize,
    pub inbox_filter: InboxFilter,
    pub inbox_selected_index: usize,
    pub inbox_expanded_ids: BTreeSet<String>,
    pub inbox_card_errors: BTreeMap<String, String>,
    pub show_retired_workers: BTreeSet<SwarmKey>,
    /// Live canonical `AgentNode` registry hydrated from `agent.tree` / `agent.list` `"nodes"`
    /// (ADR 0028). When empty, [`WebUiState::effective_agent_nodes`] synthesizes a deterministic
    /// fallback tree from legacy `user_agent`, `cos_instances`, `swarms`, and `sessions`.
    pub agent_nodes: BTreeMap<AgentId, AgentNode>,
    /// Daemon-reported canonical `/` paths for hydrated `AgentNode`s (ADR 0028).
    pub agent_node_paths: BTreeMap<AgentId, String>,
    /// Collapsed node IDs in the unified recursive `AgentTree` sidebar (ADR 0028).
    pub collapsed_agent_nodes: BTreeSet<AgentId>,
    /// Explicitly selected `AgentNode` under the canonical 2-route `UiRoute::Agent` flow.
    pub active_agent_id: Option<AgentId>,
    /// Active center tab (`Chat` | `Board`) for the selected `AgentNode`.
    pub active_agent_tab: AgentTab,
    /// Unified `ActiveModal::SpawnAgent` form state (ADR 0028).
    pub spawn_agent_modal: SpawnAgentModalState,
    /// Most recent `agent.digest` response payload for subtree status inspection (ADR 0028).
    pub last_agent_digest: Option<Value>,
    pub divergent_branch: Option<DivergentBranchNotice>,
    pub remote_session_view: Option<RemoteSessionContext>,
    pub promote_target_session: Option<SessionId>,
    pub rendezvous_pairing: Option<RendezvousPairingView>,
    pub show_trace: bool,
    pub diagnostics_open: bool,
    pub diagnostics_loading: bool,
    pub diagnostics_refresh_count: u64,
    pub daemon_info: Option<DaemonInfoSnapshot>,
    pub mesh_status: Option<MeshStatusSnapshot>,
    pub inbound_policy: Option<InboundPolicySnapshot>,
    pub budget_summary: Option<BudgetSummarySnapshot>,
    pub recent_rpc_errors: VecDeque<DiagnosticErrorEntry>,
    next_diag_error_seq: u64,
    last_seq_by_scope: BTreeMap<EventScope, u64>,
    next_rpc_id: u64,
    pending_requests: BTreeMap<RpcId, PendingRequest>,
    pending_followups: Vec<WebAction>,
    /// Bounded FIFO queue of prompts submitted on Day-1 while Chief of Staff initializes.
    pub(crate) pending_cos_prompts: VecDeque<(String, PromptMode)>,
    rendered_entry_ids: BTreeSet<EntryId>,
    initial_remote_gateway_refreshed: bool,
    /// Total entries reported by the daemon for the active session (even when tail-paginated).
    pub session_total_entries: usize,
    /// True when older entries exist before `oldest_entry_id` on the active branch.
    pub has_older_entries: bool,
    /// Cursor entry ID for `LoadOlderEntries` backward pagination.
    pub oldest_entry_id: Option<EntryId>,
    /// True while an initial cold `session.open` is in flight (prevents empty-hero flash).
    pub session_loading: bool,
    /// True while initial swarm status / board load is in flight (`WUI-P0-07`).
    pub swarm_loading: bool,
    /// True while initial Attention Inbox load is in flight (`WUI-P0-07`).
    pub inbox_loading: bool,
    /// Optimistic provisional title shown while cold `session.open` is in flight (`WUI-P0-07`).
    pub pending_session_title: Option<String>,
    /// True while `LoadOlderEntries` is in flight.
    pub loading_older_entries: bool,
    /// Monotonic session-open sequence counter guarding against stale out-of-order responses (`WUI-P0-06`).
    pub session_open_seq: u64,
    /// Last-visited member session per swarm key string so `SwitchSwarmTab::Chat` stays in-swarm (`WUI-P0-06`).
    pub last_swarm_session: BTreeMap<String, SessionId>,
    /// Swarm awaiting its initial `swarm.status` roster reply so `OpenSwarm` can open `coordinator` chat immediately.
    pending_open_coordinator_swarm: Option<SwarmKey>,
    /// Whether `EventScope::Global` is already subscribed on the current WS connection (`WUI-P0-15`).
    global_subscribed: bool,
    /// True after a disconnect/reconnect drop until `Connected` completes `resubscribe_after_reconnect`.
    needs_resubscribe: bool,
    /// Recheck a lost bootstrap on the new connection without replaying submissions.
    needs_cos_status: bool,
    /// Active subscribed scopes on the current WS connection (`WUI-P0-15`).
    subscribed_scopes: BTreeSet<EventScope>,
    /// Sidebar toggle showing collapsed `self-reflect` background sessions (`WUI-P0-08`).
    pub show_reflections: bool,
    /// Agents-tab retired worker toggle, decoupled from sidebar `show_retired_workers` (`WUI-P1-09`).
    pub agents_show_retired: bool,
    /// Instant client-side search filter for the Swarm Agents tab (`WUI-P1-09`).
    pub agents_filter: String,
    /// Status filter chip for the Swarm Agents tab (`"all"`, `"active"`, `"working"`, `"waiting"`, `"retired"`).
    pub agents_status_filter: String,
    /// Board composer `Urgent` toggle persisted across partial re-renders (`WUI-P0-01`).
    pub board_urgent: bool,
    /// Model selector popover open state persisted across re-renders (`WUI-P0-01`, `WUI-P1-13`).
    pub model_popover_open: bool,
    /// Pending composer prompt submission mode (`WUI-P1-13`).
    pub pending_prompt_mode: PromptMode,
    /// Completed/failed task IDs dismissed by the user in the Tasks modal (`WUI-P1-03`).
    pub dismissed_task_ids: BTreeSet<String>,
    /// Active filter tab inside the Background Tasks modal (`"all"`, `"running"`, `"failed"`, `"exited"`).
    pub tasks_filter: String,
    /// Task IDs whose inline log preview is expanded inside the Tasks modal (`WUI-P1-03`).
    pub expanded_task_log_ids: BTreeSet<String>,
    /// Bounded LRU cache of hydrated session transcripts (`NET-2`).
    session_cache: BTreeMap<SessionId, CachedSessionTranscript>,
    session_cache_order: VecDeque<SessionId>,
    /// In-flight prefetch session IDs (capped at `MAX_CONCURRENT_PREFETCHES`).
    in_flight_prefetches: BTreeSet<SessionId>,
    /// Accumulated dirty-region bitmask since last render flush (`DOM-1`).
    pub dirty_mask: u32,
    /// Monotonic version of the active session's rendered transcript for O(1) JS DOM subtree caching.
    pub transcript_version: u64,
    next_transcript_version: u64,
    /// Monotonic version bumped whenever WASM programmatically mutates `composer_text`
    /// (e.g. slash completion or submit clear), so `DIRTY_COMPOSER` preserves unsaved typing.
    pub composer_text_version: u64,
    /// Slide-over Split-Pane File & Artifact Viewer Drawer state.
    pub artifact_drawer: ArtifactDrawerState,
    /// Monotonic generation bumped on every drawer open, tab selection, or close to
    /// reject stale in-flight `card.show` / `artifact.*` / `file.read` responses/errors.
    drawer_request_gen: u64,
    /// Target 0-based tab index preserved while an uncached multi-file bundle is awaiting
    /// `card.show` metadata so `/2`..`/N` URIs land on the requested tab instead of clamping to 0.
    drawer_pending_tab: Option<usize>,
    /// Deduplicated Turn Artifact Strip entries for the active session.
    pub turn_artifacts: Vec<TurnArtifactItem>,
    /// Chronological Swarm Board filter (`All | OpenCards | Artifacts`).
    pub board_artifact_filter: ArtifactBoardFilter,
    /// Full-duplex realtime audio voice mode seam (`[Q-VOICE-PROVIDER-BOUNDARY]`, ADR 0025).
    pub voice_bar: VoiceBarState,
    /// Multi-node event stream watermarks keyed by `(Option<PeerId>, EventScope)` (`ADR 0024`, `PR-05`).
    pub peer_subscriptions: BTreeMap<PeerSubscriptionKey, PeerSubscriptionRecord>,
    /// Honest active trust posture (default `None` -> renders as `LocalDirectLoopback` without
    /// altering legacy serialized ViewModel fixtures).
    pub trust_mode: Option<UiTrustMode>,
    /// TOFU-pinned Ed25519 PWA release manifest verification state (`Verified` vs `Unverified`).
    pub pwa_release: PwaReleaseVerification,
    /// Staged verified Service Worker update awaiting explicit user reload activation.
    pub pending_pwa_update: Option<PwaPendingUpdate>,
    /// Multi-coordinator `[coordA, coordB]` blind relay failover configuration & telemetry.
    pub relay_failover: RelayFailoverState,
    /// When `true`, browser/client connects directly per-peer over E2EE `Noise_IK` tunnels:
    /// fans out `inbox.list { include_remote: false }` and `mesh.gateway.snapshot { refresh_remote: false }`
    /// per connected peer and dispatches remote RPCs directly with `target_peer: Some(peer_id)`
    /// (zero `LocalOnly` `mesh.gateway.proxy` or forwarding params, `SEC-10`).
    pub direct_multi_peer_mode: bool,
    /// Connected direct per-peer `Noise_IK` transports and their live [`TransportPath`].
    pub connected_direct_peers: BTreeMap<PeerId, TransportPath>,
    /// Per-request explicit peer routing targets populated in `direct_multi_peer_mode` and drained
    /// into [`crate::model::UiEffect::RpcCall::target_peer`].
    pub(crate) pending_request_targets: BTreeMap<u64, PeerId>,
    /// Coalesced 60fps streaming deltas awaiting native surface drain (`ADR 0025`).
    pub(crate) pending_hot_patches: Vec<crate::model::UiHotPatch>,
    /// Monotonic hot-patch sequence number.
    next_hot_patch_seq: u64,
    /// Logical monotonic clock injected by surface shells (`PR-01`, ADR 0011).
    pub now_ms: u64,
}

impl Default for WebUiState {
    fn default() -> Self {
        Self::new()
    }
}

impl WebUiState {
    /// Create an empty, deterministic initial WebUI state.
    pub fn new() -> Self {
        Self {
            active_view: WebView::Transcript,
            swarm_tab: SwarmTab::Chat,
            active_project_slug: None,
            project_tab: ProjectTab::Chat,
            pending_focus_entry_id: None,
            cos_instances: BTreeMap::new(),
            loading_cos_target: None,
            cos_drafts: BTreeMap::new(),
            theme: ThemeMode::Dark,
            sidebar_open: true,
            inspector_open: false,
            inspector_tab: InspectorTab::Board,
            active_modal: ActiveModal::None,
            modal_project_slug: None,
            palette_query: String::new(),
            palette_selected_index: 0,
            slash_selected_index: 0,
            connection: ConnectionStatus::Connecting,
            status_banner: None,
            status_banner_is_error: false,
            active_session_id: None,
            session_meta: None,
            session_state: SessionState::Idle,
            model_config: ModelConfig::new(DEFAULT_MODEL_NAME),
            total_usage: TokenUsage::default(),
            transcript: Vec::new(),
            tree_entries: Vec::new(),
            transcript_entries: Vec::new(),
            selected_tree_entry: None,
            user_agent: None,
            projects: Vec::new(),
            available_models: FALLBACK_MODELS.iter().map(|s| (*s).to_owned()).collect(),
            sessions: Vec::new(),
            swarms: Vec::new(),
            swarm_rosters: BTreeMap::new(),
            collapsed_swarms: BTreeSet::new(),
            expanded_idle_swarms: BTreeSet::new(),
            expanded_swarms: BTreeSet::new(),
            collapsed_projects: BTreeSet::new(),
            expanded_idle_projects: BTreeSet::new(),
            show_idle_projects: false,
            sidebar_filter_mode: SidebarFilterMode::All,
            sidebar_query: String::new(),
            show_idle_swarms: BTreeSet::new(),
            collapsed_swarm_nodes: BTreeMap::new(),
            active_swarm_id: None,
            active_swarm_host_peer: None,
            swarm_roster: None,
            selected_swarm_member: None,
            board_messages: Vec::new(),
            board_message_views: BTreeMap::new(),
            board_visible_limit: DEFAULT_BOARD_VISIBLE_LIMIT,
            board_cards: Vec::new(),
            inbox_cards: Vec::new(),
            unread_mentions_by_swarm: BTreeMap::new(),
            tasks: Vec::new(),
            queued_prompts: Vec::new(),
            composer_text: String::new(),
            composer_mode: PromptMode::Normal,
            board_author: "user".to_owned(),
            local_peer_id: None,
            local_node_label: None,
            mesh_nodes: Vec::new(),
            mesh_relay: None,
            local_project_slugs: BTreeSet::new(),
            remote_project_slugs: BTreeSet::new(),
            mesh_peers: Vec::new(),
            peer_labels: BTreeMap::new(),
            swarm_host_peers: BTreeMap::new(),
            cross_node_budgets: Vec::new(),
            inbox_projection: InboxProjectionSnapshot::default(),
            inbox_remote_nodes: Vec::new(),
            inbox_approvals: Vec::new(),
            inbox_pending_count: 0,
            inbox_filter: InboxFilter::AllOpen,
            inbox_selected_index: 0,
            inbox_expanded_ids: BTreeSet::new(),
            inbox_card_errors: BTreeMap::new(),
            show_retired_workers: BTreeSet::new(),
            agent_nodes: BTreeMap::new(),
            agent_node_paths: BTreeMap::new(),
            collapsed_agent_nodes: BTreeSet::new(),
            active_agent_id: None,
            active_agent_tab: AgentTab::Chat,
            spawn_agent_modal: SpawnAgentModalState::default(),
            last_agent_digest: None,
            divergent_branch: None,
            remote_session_view: None,
            promote_target_session: None,
            rendezvous_pairing: None,
            show_trace: false,
            diagnostics_open: false,
            diagnostics_loading: false,
            diagnostics_refresh_count: 0,
            daemon_info: None,
            mesh_status: None,
            inbound_policy: None,
            budget_summary: None,
            recent_rpc_errors: VecDeque::new(),
            next_diag_error_seq: 1,
            last_seq_by_scope: BTreeMap::new(),
            next_rpc_id: 1,
            pending_requests: BTreeMap::new(),
            pending_followups: Vec::new(),
            pending_cos_prompts: VecDeque::new(),
            rendered_entry_ids: BTreeSet::new(),
            initial_remote_gateway_refreshed: false,
            session_total_entries: 0,
            has_older_entries: false,
            oldest_entry_id: None,
            session_loading: false,
            swarm_loading: false,
            inbox_loading: false,
            pending_session_title: None,
            loading_older_entries: false,
            session_open_seq: 0,
            last_swarm_session: BTreeMap::new(),
            pending_open_coordinator_swarm: None,
            global_subscribed: false,
            needs_resubscribe: false,
            needs_cos_status: false,
            subscribed_scopes: BTreeSet::new(),
            show_reflections: false,
            agents_show_retired: false,
            agents_filter: String::new(),
            agents_status_filter: "all".to_owned(),
            board_urgent: false,
            model_popover_open: false,
            pending_prompt_mode: PromptMode::Normal,
            dismissed_task_ids: BTreeSet::new(),
            tasks_filter: "all".to_owned(),
            expanded_task_log_ids: BTreeSet::new(),
            session_cache: BTreeMap::new(),
            session_cache_order: VecDeque::new(),
            in_flight_prefetches: BTreeSet::new(),
            dirty_mask: DIRTY_ALL,
            transcript_version: 1,
            next_transcript_version: 2,
            composer_text_version: 1,
            artifact_drawer: ArtifactDrawerState::default(),
            drawer_request_gen: 0,
            drawer_pending_tab: None,
            turn_artifacts: Vec::new(),
            board_artifact_filter: ArtifactBoardFilter::All,
            voice_bar: VoiceBarState::default(),
            peer_subscriptions: BTreeMap::new(),
            trust_mode: None,
            pwa_release: PwaReleaseVerification::Unverified,
            pending_pwa_update: None,
            relay_failover: RelayFailoverState::default(),
            direct_multi_peer_mode: false,
            connected_direct_peers: BTreeMap::new(),
            pending_request_targets: BTreeMap::new(),
            pending_hot_patches: Vec::new(),
            next_hot_patch_seq: 1,
            now_ms: 0,
        }
    }

    /// Return the effective [`UiTrustMode`] (defaulting to [`UiTrustMode::LocalDirectLoopback`]).
    pub fn effective_trust_mode(&self) -> UiTrustMode {
        self.trust_mode
            .clone()
            .unwrap_or(UiTrustMode::LocalDirectLoopback)
    }

    /// Render the honest Trust-Mode Badge label, appending `· Signed vX.Y.Z` / `· Unverified`
    /// on `Hosted UI · Origin-Trusted` WITHOUT EVER hiding `Origin-Trusted` (`[D4]` Never Lie).
    pub fn trust_badge_label(&self) -> String {
        let mode = self.effective_trust_mode();
        let base = mode.badge_label();
        if mode.is_hosted_origin_trusted() {
            format!("{base} · {}", self.pwa_release.badge_suffix())
        } else {
            base
        }
    }

    /// Return the first connected direct peer ID (if any) for single-target fallback routing
    /// when `direct_multi_peer_mode` is active.
    pub fn primary_direct_peer(&self) -> Option<PeerId> {
        self.connected_direct_peers.keys().next().cloned()
    }

    fn bump_drawer_request_gen(&mut self) -> u64 {
        self.drawer_request_gen = self.drawer_request_gen.wrapping_add(1);
        self.drawer_pending_tab = None;
        self.drawer_request_gen
    }

    fn bump_transcript_version(&mut self) {
        self.transcript_version = self.next_transcript_version;
        self.next_transcript_version = self.next_transcript_version.wrapping_add(1);
    }

    fn bump_composer_text_version(&mut self) {
        self.composer_text_version = self.composer_text_version.wrapping_add(1);
    }

    /// Consume and reset the accumulated dirty-region bitmask.
    pub fn take_dirty_mask(&mut self) -> u32 {
        let mask = self.dirty_mask;
        self.dirty_mask = DIRTY_NONE;
        mask
    }

    /// Snapshot the currently active session into the bounded LRU cache so returning to it is instant.
    fn save_active_session_to_cache(&mut self) {
        let Some(sid) = self.active_session_id.clone() else {
            return;
        };
        if self.session_loading {
            self.session_cache.remove(&sid);
            return;
        }
        let latest_seq = self.after_seq(&EventScope::Session(sid.clone()));
        let entry = CachedSessionTranscript {
            session_id: sid.clone(),
            meta: self.session_meta.clone(),
            state: self.session_state,
            model_config: self.model_config.clone(),
            total_usage: self.total_usage,
            transcript: self.transcript.clone(),
            tree_entries: self.tree_entries.clone(),
            transcript_entries: self.transcript_entries.clone(),
            rendered_entry_ids: self.rendered_entry_ids.clone(),
            total_entries: self
                .session_total_entries
                .max(self.tree_entries.len())
                .max(self.transcript_entries.len()),
            has_older_entries: self.has_older_entries,
            oldest_entry_id: self.oldest_entry_id.clone(),
            latest_seq,
            divergent_branch: self.divergent_branch.clone(),
            remote_context: self.remote_session_view.clone(),
            transcript_version: self.transcript_version,
            turn_artifacts: self.turn_artifacts.clone(),
        };
        self.insert_session_cache(entry);
    }

    fn insert_session_cache(&mut self, cached: CachedSessionTranscript) {
        let sid = cached.session_id.clone();
        self.session_cache.insert(sid.clone(), cached);
        self.session_cache_order.retain(|id| id != &sid);
        self.session_cache_order.push_back(sid);
        while self.session_cache_order.len() > SESSION_CACHE_CAPACITY {
            if let Some(evicted) = self.session_cache_order.pop_front() {
                self.session_cache.remove(&evicted);
            }
        }
    }

    fn begin_local_session_switch(&mut self) {
        self.save_active_session_to_cache();
        self.session_open_seq = self.session_open_seq.wrapping_add(1);
        self.remote_session_view = None;
        self.active_swarm_host_peer = None;
        self.queued_prompts.clear();
    }

    fn open_local_session<T: WebTransport>(&mut self, sid: SessionId, transport: &mut T) {
        self.begin_local_session_switch();
        self.active_view = WebView::Transcript;
        if let Some(cached_seq) = self.try_hydrate_from_cache(&sid) {
            self.pending_session_title = None;
            // Frame-0 cache hit: subscribe incrementally with explicit `Some(after_seq)`
            // (including `Some(0)`) so events `1..N` emitted after caching are never dropped.
            let scope = EventScope::Session(sid);
            let after_seq = cached_seq.max(self.after_seq(&scope));
            let _ = self.dispatch_action(
                WebAction::Subscribe {
                    scope,
                    after_seq: Some(after_seq),
                },
                transport,
            );
        } else {
            let provisional_title = self.provisional_title_for_session(&sid);
            self.active_session_id = Some(sid.clone());
            self.session_meta = None;
            self.session_state = SessionState::Idle;
            self.transcript.clear();
            self.tree_entries.clear();
            self.transcript_entries.clear();
            self.rendered_entry_ids.clear();
            self.turn_artifacts.clear();
            self.session_total_entries = 0;
            self.has_older_entries = false;
            self.oldest_entry_id = None;
            self.pending_session_title = provisional_title;
            self.session_loading = true;
            self.bump_transcript_version();
            let _ = self.dispatch_action(WebAction::OpenSession { session_id: sid }, transport);
        }
    }

    /// Hydrate active view synchronously from LRU cache on Frame 0 (`<16ms` warm switch).
    fn try_hydrate_from_cache(&mut self, sid: &SessionId) -> Option<u64> {
        let cached = self.session_cache.get(sid)?.clone();
        self.session_cache_order.retain(|id| id != sid);
        self.session_cache_order.push_back(sid.clone());

        self.active_session_id = Some(cached.session_id);
        self.session_meta = cached.meta;
        self.session_state = cached.state;
        self.model_config = cached.model_config;
        self.total_usage = cached.total_usage;
        self.transcript = cached.transcript;
        self.tree_entries = cached.tree_entries;
        self.transcript_entries = cached.transcript_entries;
        self.rendered_entry_ids = cached.rendered_entry_ids;
        self.session_total_entries = cached.total_entries;
        self.has_older_entries = cached.has_older_entries;
        self.oldest_entry_id = cached.oldest_entry_id;
        self.divergent_branch = cached.divergent_branch;
        self.remote_session_view = cached.remote_context;
        self.transcript_version = cached.transcript_version;
        self.turn_artifacts = cached.turn_artifacts;
        self.session_loading = false;
        self.loading_older_entries = false;
        Some(cached.latest_seq)
    }

    pub fn set_info_banner(&mut self, msg: impl Into<String>) {
        self.status_banner = Some(msg.into());
        self.status_banner_is_error = false;
    }

    pub fn set_error_banner(&mut self, msg: impl Into<String>) {
        let sanitized = sanitize_error_message(&msg.into());
        self.status_banner = Some(sanitized);
        self.status_banner_is_error = true;
    }

    pub(crate) fn clear_banner(&mut self) {
        self.status_banner = None;
        self.status_banner_is_error = false;
    }

    /// Current highest processed event sequence for `scope` (`0` if none seen yet).
    pub fn after_seq(&self, scope: &EventScope) -> u64 {
        self.last_seq_by_scope.get(scope).copied().unwrap_or(0)
    }

    /// Active head entry ID if known from session metadata.
    pub fn head_id(&self) -> Option<&EntryId> {
        self.session_meta.as_ref().and_then(|m| m.head_id.as_ref())
    }

    /// True while the active session is executing a turn or running a tool.
    pub fn is_session_busy(&self) -> bool {
        matches!(
            self.session_state,
            SessionState::Streaming
                | SessionState::RunningTool
                | SessionState::Compacting
                | SessionState::Waiting
        )
    }

    /// Deterministic model selector choices: active model + fetched models + defaults.
    pub fn model_selector_options(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        if !self.model_config.model.is_empty() && seen.insert(self.model_config.model.clone()) {
            out.push(self.model_config.model.clone());
        }
        for m in &self.available_models {
            if !m.is_empty() && seen.insert(m.clone()) {
                out.push(m.clone());
            }
        }
        for m in FALLBACK_MODELS {
            if seen.insert((*m).to_owned()) {
                out.push((*m).to_owned());
            }
        }
        out
    }

    /// Node-scoped key of the currently focused swarm, if any.
    pub fn active_swarm_key(&self) -> Option<SwarmKey> {
        self.active_swarm_id.clone().map(|swarm_id| SwarmKey {
            host_peer: self
                .active_swarm_host_peer
                .clone()
                .filter(|p| self.is_remote_peer(p)),
            swarm_id,
        })
    }

    /// Resolve a node-scoped [`SwarmKey`], normalizing local `PeerId` to `None` and falling
    /// back to a unique remote swarm when `host_peer` is omitted (`#83`).
    pub fn resolve_swarm_key(&self, swarm_id: &SwarmId, host_peer: Option<PeerId>) -> SwarmKey {
        if let Some(peer) = host_peer {
            if self.is_remote_peer(&peer) {
                return SwarmKey::remote(peer, swarm_id.clone());
            }
            return SwarmKey::local(swarm_id.clone());
        }
        let local_key = SwarmKey::local(swarm_id.clone());
        if self.swarm_rosters.contains_key(&local_key)
            || self
                .swarms
                .iter()
                .any(|s| s.host_peer.is_none() && &s.swarm_id == swarm_id)
        {
            return local_key;
        }
        if let Some(remote_summary) = self
            .swarms
            .iter()
            .find(|s| s.host_peer.is_some() && &s.swarm_id == swarm_id)
        {
            return remote_summary.key();
        }
        if let Some(remote_peer) = self.swarm_host_peers.get(swarm_id).cloned()
            && self.is_remote_peer(&remote_peer)
        {
            return SwarmKey::remote(remote_peer, swarm_id.clone());
        }
        local_key
    }

    /// Human-friendly display label for a peer, never returning a raw 64-char hex PeerId.
    pub fn peer_display_label(&self, peer_id: &PeerId) -> String {
        if let Some(lbl) = self.peer_labels.get(peer_id)
            && !lbl.trim().is_empty()
        {
            return lbl.clone();
        }
        if let Some(node) = self.mesh_nodes.iter().find(|n| &n.peer_id == peer_id)
            && !node.label.trim().is_empty()
        {
            return node.label.clone();
        }
        "remote".to_owned()
    }

    /// Total unread board mentions for a node-scoped swarm key across all members.
    pub fn swarm_unread_mentions_for_key(&self, key: &SwarmKey) -> usize {
        self.unread_mentions_by_swarm
            .get(key)
            .map(|m| m.values().sum())
            .unwrap_or(0)
    }

    /// Total unread board mentions for a swarm across all members.
    pub fn swarm_unread_mentions(&self, swarm_id: &SwarmId) -> usize {
        let key = self.resolve_swarm_key(swarm_id, None);
        self.swarm_unread_mentions_for_key(&key)
    }

    /// Unread board mentions targeting a specific worker in a node-scoped swarm.
    pub fn worker_unread_mentions_for_key(&self, key: &SwarmKey, member: &str) -> usize {
        self.unread_mentions_by_swarm
            .get(key)
            .and_then(|m| m.get(member))
            .copied()
            .unwrap_or(0)
    }

    /// Unread board mentions targeting a specific worker in a swarm.
    pub fn worker_unread_mentions(&self, swarm_id: &SwarmId, member: &str) -> usize {
        let key = self.resolve_swarm_key(swarm_id, None);
        self.worker_unread_mentions_for_key(&key, member)
    }

    /// Resolve a human-friendly node label for `peer_id`, falling back to a compact peer ID prefix.
    pub fn peer_label(&self, peer_id: &PeerId) -> String {
        if let Some(lbl) = self.peer_labels.get(peer_id)
            && !lbl.is_empty()
        {
            return lbl.clone();
        }
        if let Some(node) = self.mesh_nodes.iter().find(|n| &n.peer_id == peer_id)
            && !node.label.is_empty()
        {
            return node.label.clone();
        }
        let raw = peer_id.as_str();
        if raw.len() <= 16 {
            raw.to_owned()
        } else {
            format!("{}…", &raw[..12])
        }
    }

    /// True if `peer_id` refers to a paired remote peer (distinct from `local_peer_id`).
    pub fn is_remote_peer(&self, peer_id: &PeerId) -> bool {
        self.local_peer_id.as_ref() != Some(peer_id)
    }

    /// Look up the latest gateway snapshot for `peer_id`, if present.
    pub fn mesh_node(&self, peer_id: &PeerId) -> Option<&GatewayNodeSnapshot> {
        self.mesh_nodes.iter().find(|n| &n.peer_id == peer_id)
    }

    /// Effective health state for a mesh node snapshot, incorporating peer revocation state.
    pub fn effective_node_health(&self, node: &GatewayNodeSnapshot) -> NodeHealthState {
        if self
            .mesh_peers
            .iter()
            .any(|p| p.peer_id == node.peer_id && p.revoked)
            || node.health_state == Some(NodeHealthState::Revoked)
        {
            return NodeHealthState::Revoked;
        }
        if let Some(hs) = node.health_state {
            return hs;
        }
        if node.online {
            NodeHealthState::Online
        } else {
            NodeHealthState::Offline
        }
    }

    /// Capability- and health-aware check for whether a mesh peer accepts remote writes
    /// via `mesh.gateway.proxy` (ADR 0024).
    ///
    /// - Connected local daemon (not a remote peer): always writable.
    /// - Paired remote peer in `mesh_nodes`: writable when online, not revoked/skewed/denied,
    ///   and trust tier is `OwnerDevice` or `DevServer` (`EphemeralVm` stays fail-closed read-only).
    /// - Unknown remote peer absent from `mesh_nodes`: fail-closed read-only.
    pub fn is_peer_writable(&self, peer_id: &PeerId) -> bool {
        if !self.is_remote_peer(peer_id) {
            return true;
        }
        if self
            .mesh_peers
            .iter()
            .any(|p| &p.peer_id == peer_id && p.revoked)
        {
            return false;
        }
        let Some(node) = self.mesh_node(peer_id) else {
            return false;
        };
        if !node.online {
            return false;
        }
        if matches!(
            node.health_state,
            Some(
                NodeHealthState::Offline
                    | NodeHealthState::Revoked
                    | NodeHealthState::VersionSkew
                    | NodeHealthState::AuthDenied
            )
        ) {
            return false;
        }
        matches!(
            node.trust_tier,
            NodeTrustTier::OwnerDevice | NodeTrustTier::DevServer
        )
    }

    /// True whenever the UI is currently viewing a remote session or remote swarm (`WUI-P0-13`).
    pub fn is_viewing_remote(&self) -> bool {
        self.remote_session_view.is_some() || self.active_swarm_host_peer.is_some()
    }

    /// True whenever the active swarm belongs to a remote paired peer (`WUI-P0-13`).
    pub fn is_remote_swarm(&self) -> bool {
        self.active_swarm_host_peer.is_some()
    }

    /// Stable string slug for the currently active modal (`WUI-P0-01`).
    pub fn active_modal_slug(&self) -> &'static str {
        match self.active_modal {
            ActiveModal::None => "none",
            ActiveModal::NewSession => "new_session",
            ActiveModal::NewSwarm => "new_swarm",
            ActiveModal::PromoteSession => "promote_session",
            ActiveModal::PairMobile => "pair_mobile",
            ActiveModal::CommandPalette => "palette",
            ActiveModal::Branches => "branches",
            ActiveModal::Tasks => "tasks",
            ActiveModal::SpawnAgent => "spawn_agent",
            ActiveModal::ReconcileBranch => "reconcile_branch",
            ActiveModal::RegisterProject => "register_project",
            ActiveModal::Onboarding => "onboarding",
            ActiveModal::Nodes => "nodes",
        }
    }

    /// Look up enriched Board v2 metadata (`kind`, `thread_id`, `delegated_by`, `ts_ms`) by `seq`.
    pub fn board_message_view(&self, seq: u64) -> Option<&BoardMessageView> {
        self.board_message_views.get(&seq)
    }

    /// Count active (currently running `Working`) members in `key` using the unified [`is_member_active`] rule.
    pub fn swarm_active_member_count(&self, key: &SwarmKey) -> usize {
        self.swarm_rosters
            .get(key)
            .or_else(|| {
                self.swarm_roster
                    .as_ref()
                    .filter(|_| self.active_swarm_key().as_ref() == Some(key))
            })
            .map(|r| {
                r.members
                    .values()
                    .filter(|m| is_member_active(m.state))
                    .count()
            })
            .unwrap_or(0)
    }

    fn swarm_key_storage_id(key: &SwarmKey) -> String {
        match &key.host_peer {
            Some(peer) => format!("{}:{}", peer.as_str(), key.swarm_id.as_str()),
            None => key.swarm_id.as_str().to_owned(),
        }
    }

    fn session_belongs_to_swarm(&self, sid: &SessionId, key: &SwarmKey) -> bool {
        let roster = self.swarm_rosters.get(key).or_else(|| {
            self.swarm_roster.as_ref().filter(|r| {
                r.swarm_id == key.swarm_id && self.active_swarm_key().as_ref() == Some(key)
            })
        });
        roster.is_some_and(|r| r.members.values().any(|m| &m.session_id == sid))
    }

    fn pick_default_swarm_member(&self, key: &SwarmKey) -> Option<String> {
        let roster = self.swarm_rosters.get(key).or_else(|| {
            self.swarm_roster.as_ref().filter(|r| {
                r.swarm_id == key.swarm_id && self.active_swarm_key().as_ref() == Some(key)
            })
        })?;
        let storage_key = Self::swarm_key_storage_id(key);
        if let Some(last_sid) = self.last_swarm_session.get(&storage_key)
            && let Some(member) = roster.members.values().find(|m| &m.session_id == last_sid)
        {
            return Some(member.name.clone());
        }
        if roster.members.contains_key("coordinator") {
            return Some("coordinator".to_owned());
        }
        if let Some(active) = roster.members.values().find(|m| is_member_active(m.state)) {
            return Some(active.name.clone());
        }
        roster.members.keys().next().cloned()
    }

    /// Prefer opening `"coordinator"` directly when clicking a Swarm row, falling back to
    /// [`Self::pick_default_swarm_member`] only when `"coordinator"` is absent from the roster.
    fn pick_coordinator_or_default_member(&self, key: &SwarmKey) -> Option<String> {
        let roster = self.swarm_rosters.get(key).or_else(|| {
            self.swarm_roster.as_ref().filter(|r| {
                r.swarm_id == key.swarm_id && self.active_swarm_key().as_ref() == Some(key)
            })
        })?;
        if roster.members.contains_key("coordinator") {
            return Some("coordinator".to_owned());
        }
        self.pick_default_swarm_member(key)
    }

    fn sync_swarm_member_count(&mut self, key: &SwarmKey, member_count: usize) {
        if let Some(summary) = self.swarms.iter_mut().find(|s| s.key() == *key) {
            summary.member_count = member_count;
        }
    }

    fn guard_remote_mutation(&mut self) -> bool {
        if self.is_viewing_remote() {
            self.set_info_banner("Read-only remote view — mutations are disabled");
            return true;
        }
        false
    }

    fn provisional_title_for_session(&self, sid: &SessionId) -> Option<String> {
        if self.is_user_agent_session(sid) {
            return Some("Chief of Staff".to_owned());
        }
        if let Some(s) = self.sessions.iter().find(|s| &s.session_id == sid) {
            return Some(
                s.title
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| sid.as_str().to_owned()),
            );
        }
        for (key, roster) in &self.swarm_rosters {
            if let Some(member) = roster.members.values().find(|m| &m.session_id == sid) {
                return Some(format!("{} / {}", key.swarm_id, member.name));
            }
        }
        Some(sid.as_str().to_owned())
    }

    /// True ONLY when viewing a remote proxy session whose host peer is not writable.
    pub fn is_remote_session_read_only(&self) -> bool {
        self.remote_session_view
            .as_ref()
            .is_some_and(|r| !self.is_peer_writable(&r.peer_id))
    }

    /// True ONLY when viewing a remote proxy swarm whose host peer is not writable.
    pub fn is_active_swarm_read_only(&self) -> bool {
        self.active_swarm_key()
            .and_then(|k| k.host_peer)
            .is_some_and(|peer| !self.is_peer_writable(&peer))
    }

    /// Live transport path + RTT telemetry for a remote peer, if known.
    pub fn peer_transport_telemetry(&self, peer_id: &PeerId) -> (TransportPath, Option<u32>, bool) {
        if let Some(&direct_path) = self.connected_direct_peers.get(peer_id) {
            let is_local = direct_path == TransportPath::Local
                || self.mesh_node(peer_id).is_some_and(|n| n.is_local);
            let rtt_ms = self.mesh_node(peer_id).and_then(|n| n.rtt_ms);
            return (direct_path, rtt_ms, is_local);
        }
        if let Some(node) = self.mesh_node(peer_id) {
            (node.transport_path, node.rtt_ms, node.is_local)
        } else {
            (TransportPath::Unknown, None, !self.is_remote_peer(peer_id))
        }
    }

    /// Look up the cross-node budget summary for `slug` if present.
    pub fn cross_node_budget(&self, slug: &ProjectSlug) -> Option<&CrossNodeBudgetSummary> {
        self.cross_node_budgets.iter().find(|b| &b.project == slug)
    }

    /// Determine the currently targeted execution node (`TargetNode::Local` or `TargetNode::Remote(PeerId)`).
    pub fn active_target_node(&self) -> TargetNode {
        if let Some(remote) = &self.remote_session_view {
            return TargetNode::Remote(remote.peer_id.clone());
        }
        if let Some(peer) = &self.active_swarm_host_peer {
            return TargetNode::Remote(peer.clone());
        }
        TargetNode::Local
    }

    /// Unified fail-closed writability check for any `(TargetNode, RpcAccessClass)` pair (`ADR 0024`, `ADR 0025`).
    pub fn check_writability(
        &self,
        target: &TargetNode,
        access: RpcAccessClass,
    ) -> WritabilityCheck {
        if access == RpcAccessClass::ReadOnly {
            return WritabilityCheck::Writable;
        }
        let TargetNode::Remote(peer_id) = target else {
            return WritabilityCheck::Writable;
        };
        if !self.is_remote_peer(peer_id) {
            return WritabilityCheck::Writable;
        }
        if access == RpcAccessClass::LocalOnly {
            return WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::MethodLocalOnly,
            };
        }
        if self
            .mesh_peers
            .iter()
            .any(|p| &p.peer_id == peer_id && p.revoked)
        {
            return WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::PeerRevoked,
            };
        }
        let Some(node) = self.mesh_node(peer_id) else {
            return WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::PeerUnknown,
            };
        };
        if !node.online {
            return WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::PeerOffline,
            };
        }
        if let Some(hs) = node.health_state {
            match hs {
                NodeHealthState::Revoked => {
                    return WritabilityCheck::ReadOnly {
                        reason: ReadOnlyReason::PeerRevoked,
                    };
                }
                NodeHealthState::Offline => {
                    return WritabilityCheck::ReadOnly {
                        reason: ReadOnlyReason::PeerOffline,
                    };
                }
                NodeHealthState::VersionSkew | NodeHealthState::AuthDenied => {
                    return WritabilityCheck::ReadOnly {
                        reason: ReadOnlyReason::PeerUnhealthy { state: hs },
                    };
                }
                NodeHealthState::Online | NodeHealthState::Degraded => {}
            }
        }
        match node.trust_tier {
            NodeTrustTier::OwnerDevice | NodeTrustTier::DevServer => WritabilityCheck::Writable,
            NodeTrustTier::EphemeralVm => WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::EphemeralVmReadOnly,
            },
        }
    }

    /// Push a coalesced 60fps streaming hot patch into `pending_hot_patches`.
    pub(crate) fn push_hot_patch(
        &mut self,
        kind: crate::model::UiHotPatchKind,
        target_id: &str,
        chunk: &str,
    ) {
        if chunk.is_empty() && kind != crate::model::UiHotPatchKind::ResetDraft {
            return;
        }
        let seq = self.next_hot_patch_seq;
        self.next_hot_patch_seq = self.next_hot_patch_seq.wrapping_add(1);
        if kind != crate::model::UiHotPatchKind::ResetDraft
            && let Some(last) = self.pending_hot_patches.last_mut()
            && last.kind == kind
            && last.target_id == target_id
        {
            last.chunk.push_str(chunk);
            last.seq = seq;
            return;
        }
        self.pending_hot_patches.push(crate::model::UiHotPatch {
            kind,
            target_id: target_id.to_owned(),
            chunk: chunk.to_owned(),
            seq,
        });
    }

    /// Drain all coalesced 60fps hot patches accumulated since the previous frame.
    pub fn drain_hot_patches(&mut self) -> Vec<crate::model::UiHotPatch> {
        std::mem::take(&mut self.pending_hot_patches)
    }

    /// Allocate a monotonic collision-free RPC request ID for `UiModel`-owned onboarding/IUI RPCs.
    pub(crate) fn alloc_ui_model_rpc_id(&mut self) -> u64 {
        let id = self.next_rpc_id;
        self.next_rpc_id = self.next_rpc_id.saturating_add(1);
        id
    }

    /// Enqueue a `daemon.info` refresh request tracked by `WebUiState`.
    pub(crate) fn enqueue_daemon_info<T: WebTransport>(&mut self, transport: &mut T) {
        let req = self.alloc_request("daemon.info", json!({}), PendingRequest::DaemonInfo);
        let _ = transport.enqueue_request(req);
    }

    /// Emit one coalesced 60fps [`UiHotPatchKind::IuiPatch`] delta for a streaming IUI block.
    pub(crate) fn push_iui_hot_patch(&mut self, block_id: &str, chunk: &str) {
        self.push_hot_patch(crate::model::UiHotPatchKind::IuiPatch, block_id, chunk);
    }

    /// Flush any follow-up actions queued while processing server responses
    /// (such as subscribing to newly created sessions/swarms or initialized User Agent).
    pub fn flush_followups<T: WebTransport>(&mut self, transport: &mut T) {
        let actions = std::mem::take(&mut self.pending_followups);
        for action in actions {
            let _ = self.dispatch_action(action, transport);
        }
    }

    /// Enqueue initial bootstrap RPC calls (`session.list`, `swarm.list`,
    /// `project.list`, `user_agent.status`, `models.list`, `task.list`,
    /// `mesh.gateway.snapshot`, `inbox.list`, `mesh.list`).
    pub fn bootstrap<T: WebTransport>(&mut self, transport: &mut T) {
        self.initial_remote_gateway_refreshed = false;
        if self.inbox_projection.items.is_empty()
            && self.inbox_approvals.is_empty()
            && self.inbox_cards.is_empty()
        {
            self.inbox_loading = true;
        }
        let _ = self.dispatch_action(WebAction::ListSessions, transport);
        let _ = self.dispatch_action(WebAction::ListSwarms, transport);
        let _ = self.dispatch_action(WebAction::ListProjects, transport);
        let _ = self.dispatch_action(WebAction::UserAgentStatus, transport);
        let _ = self.dispatch_action(WebAction::ListModels, transport);
        let _ = self.dispatch_action(WebAction::ListTasks { session_id: None }, transport);
        let _ = self.dispatch_action(
            WebAction::RefreshGateway {
                refresh_remote: false,
            },
            transport,
        );
        let _ = self.dispatch_action(WebAction::RefreshInbox, transport);
        let _ = self.dispatch_action(WebAction::ListMeshPeers, transport);
        let _ = self.dispatch_action(WebAction::ListAgents { swarm_id: None }, transport);
        let global_after = self.after_seq(&EventScope::Global);
        let _ = self.dispatch_action(
            WebAction::Subscribe {
                scope: EventScope::Global,
                after_seq: (global_after > 0).then_some(global_after),
            },
            transport,
        );
        let info_req = self.alloc_request("daemon.info", json!({}), PendingRequest::DaemonInfo);
        let _ = transport.enqueue_request(info_req);
        let _ = self.dispatch_action(
            WebAction::ListCos {
                include_disabled: true,
            },
            transport,
        );
    }

    /// Handle one UI/host event, mutating state and emitting any required RPC requests.
    pub fn handle_ui_event<T: WebTransport>(&mut self, event: UiEvent, transport: &mut T) {
        let fast_dirty: Option<u32> = match &event {
            UiEvent::UpdatePaletteQuery { .. } | UiEvent::PaletteMove { .. } => {
                Some(DIRTY_PALETTE_LIST)
            }
            UiEvent::UpdateComposer { .. } | UiEvent::SlashMove { .. } => Some(DIRTY_SLASH_MENU),
            UiEvent::OpenModal { .. } | UiEvent::CloseModal => Some(DIRTY_MODAL),
            UiEvent::ToggleTheme | UiEvent::SetTheme { .. } => {
                Some(DIRTY_SIDEBAR | DIRTY_HEADER | DIRTY_SHELL)
            }
            UiEvent::ToggleSidebar | UiEvent::SetSidebarOpen { .. } => {
                Some(DIRTY_SIDEBAR | DIRTY_HEADER | DIRTY_SHELL)
            }
            UiEvent::ToggleDiagnostics | UiEvent::OpenDiagnostics | UiEvent::CloseDiagnostics => {
                Some(DIRTY_DIAGNOSTICS | DIRTY_SHELL | DIRTY_MODAL)
            }
            UiEvent::ToggleBashBlock { .. } | UiEvent::ToggleThought { .. } => {
                Some(DIRTY_TRANSCRIPT)
            }
            UiEvent::ToggleTrace | UiEvent::SetTraceVisible { .. } => {
                Some(DIRTY_TRANSCRIPT | DIRTY_HEADER)
            }
            UiEvent::PrefetchSession { .. } => Some(DIRTY_NONE),
            UiEvent::OpenSession { .. } => {
                if self.active_view == WebView::Transcript {
                    Some(DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER | DIRTY_SIDEBAR)
                } else {
                    Some(DIRTY_WORKSPACE | DIRTY_SIDEBAR | DIRTY_HEADER)
                }
            }
            UiEvent::OpenProject { .. }
            | UiEvent::SwitchProjectTab { .. }
            | UiEvent::OpenProjectCos { .. } => {
                Some(DIRTY_WORKSPACE | DIRTY_SIDEBAR | DIRTY_HEADER | DIRTY_COMPOSER)
            }
            UiEvent::EnableProjectCos { .. } => {
                Some(DIRTY_WORKSPACE | DIRTY_HEADER | DIRTY_SIDEBAR)
            }
            UiEvent::LoadMoreBoard
            | UiEvent::ToggleAgentsRetired
            | UiEvent::SetAgentsFilter { .. }
            | UiEvent::SetAgentsStatusFilter { .. } => Some(DIRTY_WORKSPACE),
            UiEvent::ToggleReflections
            | UiEvent::ToggleProjectGroup { .. }
            | UiEvent::ToggleIdleProjects
            | UiEvent::SetSidebarFilterMode { .. }
            | UiEvent::SetSidebarQuery { .. }
            | UiEvent::ToggleProjectIdleSwarms { .. } => Some(DIRTY_SIDEBAR),
            UiEvent::ToggleSwarmTreeNode { .. } => Some(DIRTY_SIDEBAR | DIRTY_AGENTS_ROSTER),
            UiEvent::ToggleAgentNodeCollapsed { .. } => Some(DIRTY_SIDEBAR),
            UiEvent::UpdateSpawnAgentModal { .. } => Some(DIRTY_MODAL),
            UiEvent::SelectAgentNode { .. } => Some(
                DIRTY_WORKSPACE | DIRTY_SIDEBAR | DIRTY_HEADER | DIRTY_TRANSCRIPT | DIRTY_SHELL,
            ),
            UiEvent::SetBoardUrgent { .. } | UiEvent::SetModelPopoverOpen { .. } => {
                Some(DIRTY_NONE)
            }
            UiEvent::SetPromptMode { .. } => Some(DIRTY_COMPOSER),
            UiEvent::DismissCompletedTasks => Some(DIRTY_HEADER | DIRTY_MODAL),
            UiEvent::SetTasksFilter { .. } | UiEvent::ToggleTaskLog { .. } => Some(DIRTY_MODAL),
            UiEvent::ConnectionChanged { .. } => Some(
                DIRTY_HEADER
                    | DIRTY_SHELL
                    | if self.diagnostics_open {
                        DIRTY_DIAGNOSTICS
                    } else {
                        DIRTY_NONE
                    },
            ),
            _ => None,
        };

        self.handle_ui_event_inner(event, transport);
        if let Some(mask) = fast_dirty {
            self.dirty_mask |= mask;
        } else {
            self.dirty_mask |= DIRTY_ALL;
        }
    }

    fn handle_ui_event_inner<T: WebTransport>(&mut self, event: UiEvent, transport: &mut T) {
        // Keep legacy route derivation intact when navigating via legacy views; `SelectAgentNode`
        // installs `active_agent_id` explicitly for `UiRoute::Agent`.
        if matches!(
            event,
            UiEvent::OpenInbox
                | UiEvent::OpenUserAgent
                | UiEvent::OpenProject { .. }
                | UiEvent::OpenProjectCos { .. }
                | UiEvent::OpenSwarm { .. }
                | UiEvent::OpenSession { .. }
                | UiEvent::JumpToWorker { .. }
                | UiEvent::SwitchView {
                    view: WebView::Inbox
                }
        ) {
            self.active_agent_id = None;
        }
        // Retire the request on cancellation, including navigation away and back
        // without opening another session. Late replies cannot revive the brief.
        if matches!(
            event,
            UiEvent::DismissBanner
                | UiEvent::OpenInbox
                | UiEvent::OpenSession { .. }
                | UiEvent::JumpToWorker { .. }
                | UiEvent::CancelTurn
                | UiEvent::SwitchView { .. }
                | UiEvent::OpenSwarm { .. }
                | UiEvent::OpenProject { .. }
                | UiEvent::OpenProjectCos { .. }
                | UiEvent::ConnectionChanged {
                    status: ConnectionStatus::Reconnecting { .. }
                        | ConnectionStatus::Disconnected { .. }
                }
        ) {
            let mut cancelled = false;
            self.pending_requests.retain(|_, pending| {
                if let PendingRequest::UserAgentInit(Some(init)) = pending
                    && matches!(init.purpose, CosInitPurpose::Handoff(_))
                {
                    init.purpose = CosInitPurpose::Launch;
                    cancelled = true;
                    // An explicit Day-1 submission may share this initialization.
                    return !self.pending_cos_prompts.is_empty();
                }
                true
            });
            if cancelled && self.status_banner.as_deref() == Some(OPENING_COS_HANDOFF) {
                self.clear_banner();
            }
            if cancelled && matches!(event, UiEvent::CancelTurn) {
                return;
            }
        }
        match event {
            UiEvent::SwitchView { view } => match view {
                WebView::Tree => {
                    self.active_modal = ActiveModal::Branches;
                    if !self.is_viewing_remote()
                        && let Some(session_id) = self.active_session_id.clone()
                    {
                        let _ = self.dispatch_action(WebAction::OpenTree { session_id }, transport);
                    }
                }
                WebView::Swarm => {
                    self.active_view = WebView::Swarm;
                    self.swarm_tab = SwarmTab::Board;
                    if let Some(key) = self.active_swarm_key() {
                        self.unread_mentions_by_swarm.remove(&key);
                    }
                    self.refresh_active_swarm_key(transport);
                }
                WebView::Inbox => {
                    self.active_view = WebView::Inbox;
                    self.remote_session_view = None;
                    self.active_swarm_host_peer = None;
                    if self.inbox_projection.items.is_empty()
                        && self.inbox_approvals.is_empty()
                        && self.inbox_cards.is_empty()
                    {
                        self.inbox_loading = true;
                    }
                    let _ = self.dispatch_action(WebAction::RefreshInbox, transport);
                }
                WebView::Sessions => {
                    self.sidebar_open = true;
                    let _ = self.dispatch_action(WebAction::ListSessions, transport);
                }
                WebView::Transcript => {
                    self.active_view = WebView::Transcript;
                    self.swarm_tab = SwarmTab::Chat;
                }
                WebView::Project => {
                    if self.active_project_slug.is_some() {
                        self.active_view = WebView::Project;
                    } else if let Some(first) = self.projects.first().map(|p| p.slug.clone()) {
                        self.open_project_workspace(first, ProjectTab::Chat, None, None, transport);
                    }
                }
            },
            UiEvent::ToggleTheme => {
                self.theme = match self.theme {
                    ThemeMode::Dark => ThemeMode::Light,
                    ThemeMode::Light => ThemeMode::Dark,
                };
            }
            UiEvent::SetTheme { theme } => {
                self.theme = theme;
            }
            UiEvent::ToggleSidebar => {
                self.sidebar_open = !self.sidebar_open;
            }
            UiEvent::SetSidebarOpen { open } => {
                self.sidebar_open = open;
            }
            UiEvent::ToggleInspector => {
                // Retired right sidebar (#235): Cmd+. toggles between Swarm Board and Chat,
                // or between Attention Inbox and Transcript when no swarm is active.
                self.inspector_open = false;
                if self.active_view == WebView::Swarm && self.swarm_tab == SwarmTab::Board {
                    self.switch_active_swarm_to_chat(transport);
                } else if self.active_swarm_key().is_some() {
                    self.active_view = WebView::Swarm;
                    self.swarm_tab = SwarmTab::Board;
                    if let Some(key) = self.active_swarm_key() {
                        self.unread_mentions_by_swarm.remove(&key);
                    }
                    self.refresh_active_swarm_key(transport);
                } else if self.active_view == WebView::Inbox {
                    self.active_view = WebView::Transcript;
                } else {
                    self.active_view = WebView::Inbox;
                    self.remote_session_view = None;
                    self.active_swarm_host_peer = None;
                    if self.inbox_projection.items.is_empty()
                        && self.inbox_approvals.is_empty()
                        && self.inbox_cards.is_empty()
                    {
                        self.inbox_loading = true;
                    }
                    let _ = self.dispatch_action(WebAction::RefreshInbox, transport);
                }
            }
            UiEvent::SetInspectorOpen { .. } => {
                // Permanent right-hand inspector sidebar is retired (#235).
                self.inspector_open = false;
            }
            UiEvent::SwitchInspectorTab { tab } => {
                self.inspector_open = false;
                self.inspector_tab = tab;
                match tab {
                    InspectorTab::Board => {
                        self.active_view = WebView::Swarm;
                        self.swarm_tab = SwarmTab::Board;
                        if let Some(key) = self.active_swarm_key() {
                            self.unread_mentions_by_swarm.remove(&key);
                        }
                        self.refresh_active_swarm_key(transport);
                    }
                    InspectorTab::Tree => {
                        self.active_modal = ActiveModal::Branches;
                        if !self.is_viewing_remote()
                            && let Some(session_id) = self.active_session_id.clone()
                        {
                            let _ =
                                self.dispatch_action(WebAction::OpenTree { session_id }, transport);
                        }
                    }
                    InspectorTab::Tasks => {
                        self.active_modal = ActiveModal::Tasks;
                        let _ = self
                            .dispatch_action(WebAction::ListTasks { session_id: None }, transport);
                    }
                    InspectorTab::Inbox => {
                        self.active_view = WebView::Inbox;
                        self.remote_session_view = None;
                        self.active_swarm_host_peer = None;
                        if self.inbox_projection.items.is_empty()
                            && self.inbox_approvals.is_empty()
                            && self.inbox_cards.is_empty()
                        {
                            self.inbox_loading = true;
                        }
                        let _ = self.dispatch_action(WebAction::RefreshInbox, transport);
                    }
                }
            }
            UiEvent::OpenInbox => {
                self.switch_cos_draft_scope(None);
                self.active_project_slug = None;
                self.pending_focus_entry_id = None;
                self.loading_cos_target = None;
                self.active_view = WebView::Inbox;
                self.active_modal = ActiveModal::None;
                self.modal_project_slug = None;
                self.pending_open_coordinator_swarm = None;
                self.remote_session_view = None;
                self.active_swarm_host_peer = None;
                if self.inbox_projection.items.is_empty()
                    && self.inbox_approvals.is_empty()
                    && self.inbox_cards.is_empty()
                {
                    self.inbox_loading = true;
                }
                let _ = self.dispatch_action(WebAction::RefreshInbox, transport);
            }
            UiEvent::SwitchSwarmTab { tab } => {
                self.swarm_tab = tab;
                match tab {
                    SwarmTab::Chat => {
                        self.switch_active_swarm_to_chat(transport);
                    }
                    SwarmTab::Board => {
                        self.pending_open_coordinator_swarm = None;
                        self.active_view = WebView::Swarm;
                        if let Some(key) = self.active_swarm_key() {
                            self.unread_mentions_by_swarm.remove(&key);
                        }
                        self.refresh_active_swarm_key(transport);
                    }
                    SwarmTab::Agents => {
                        self.pending_open_coordinator_swarm = None;
                        self.active_view = WebView::Swarm;
                        if !self.is_remote_swarm() {
                            let sw = self.active_swarm_id.clone();
                            let _ = self
                                .dispatch_action(WebAction::AgentTree { swarm_id: sw }, transport);
                        }
                        self.refresh_active_swarm_key(transport);
                    }
                }
            }
            UiEvent::OpenBranchesModal => {
                self.active_modal = ActiveModal::Branches;
                if !self.is_viewing_remote()
                    && let Some(session_id) = self.active_session_id.clone()
                {
                    let _ = self.dispatch_action(WebAction::OpenTree { session_id }, transport);
                }
            }
            UiEvent::ForkBranch { target_id } => {
                if self.guard_remote_mutation() {
                    return;
                }
                let target = EntryId::from(target_id);
                self.selected_tree_entry = Some(target.clone());
                self.active_modal = ActiveModal::None;
                self.active_view = WebView::Transcript;
                if let Some(session_id) = self.active_session_id.clone() {
                    let _ = self.dispatch_action(
                        WebAction::SwitchBranch {
                            session_id,
                            target_id: target,
                            summary: None,
                        },
                        transport,
                    );
                } else {
                    self.set_info_banner("No active session selected.");
                }
            }
            UiEvent::OpenTasksModal => {
                self.active_modal = ActiveModal::Tasks;
                let _ = self.dispatch_action(WebAction::ListTasks { session_id: None }, transport);
            }
            UiEvent::ToggleSwarmGroup {
                swarm_id,
                host_peer,
            } => {
                let key = self.resolve_swarm_key(&SwarmId::from(swarm_id), host_peer);
                let expanded_now = if self.expanded_swarms.remove(&key) {
                    self.expanded_idle_swarms.remove(&key);
                    false
                } else {
                    self.expanded_swarms.insert(key.clone());
                    self.expanded_idle_swarms.insert(key.clone());
                    true
                };
                if expanded_now && !self.swarm_rosters.contains_key(&key) {
                    if let Some(remote_peer) = key.host_peer.clone()
                        && self.is_remote_peer(&remote_peer)
                    {
                        let _ = self.dispatch_action(
                            WebAction::ProxyRemoteRpc {
                                peer_id: remote_peer,
                                method: "swarm.status".to_owned(),
                                params: json!({ "swarm_id": key.swarm_id }),
                            },
                            transport,
                        );
                    } else {
                        let status_req = self.alloc_request(
                            "swarm.status",
                            json!({ "swarm_id": key.swarm_id }),
                            PendingRequest::SwarmStatus(key.swarm_id.clone()),
                        );
                        let _ = transport.enqueue_request(status_req);
                    }
                }
            }
            UiEvent::ToggleProjectGroup { slug } => {
                if !self.collapsed_projects.remove(&slug) {
                    self.collapsed_projects.insert(slug);
                }
            }
            UiEvent::ToggleIdleProjects => {
                if self.sidebar_filter_mode == SidebarFilterMode::All {
                    self.sidebar_filter_mode = SidebarFilterMode::Active;
                    self.show_idle_projects = false;
                } else {
                    self.show_idle_projects = !self.show_idle_projects;
                }
            }
            UiEvent::SetSidebarFilterMode { mode } => {
                self.sidebar_filter_mode = mode;
            }
            UiEvent::SetSidebarQuery { query } => {
                self.sidebar_query = query;
            }
            UiEvent::ToggleProjectIdleSwarms { slug } => {
                if !self.show_idle_swarms.remove(&slug) {
                    self.show_idle_swarms.insert(slug);
                }
            }
            UiEvent::ToggleSwarmTreeNode {
                swarm_id,
                host_peer,
                member_name,
            } => {
                let trimmed = member_name.trim();
                if !trimmed.is_empty() {
                    let key = self.resolve_swarm_key(&SwarmId::from(swarm_id), host_peer);
                    let entry = self.collapsed_swarm_nodes.entry(key).or_default();
                    if !entry.remove(trimmed) {
                        entry.insert(trimmed.to_owned());
                    }
                }
            }
            UiEvent::OpenUserAgent => {
                let target_scope = ScopeId::from(MESH_COS_SCOPE_ID);
                self.switch_cos_draft_scope(Some(&target_scope));
                self.active_project_slug = None;
                self.pending_focus_entry_id = None;
                self.loading_cos_target = None;
                self.active_swarm_id = None;
                self.active_swarm_host_peer = None;
                self.swarm_roster = None;
                self.selected_swarm_member = None;
                self.pending_open_coordinator_swarm = None;
                if let Some(ua) = &self.user_agent {
                    self.open_local_session(ua.session_id.clone(), transport);
                } else {
                    self.begin_local_session_switch();
                    self.active_view = WebView::Transcript;
                    self.pending_session_title = Some("Chief of Staff".to_owned());
                    self.session_loading = true;
                    self.loading_cos_target = Some(target_scope);
                    let _ = self.request_user_agent_init(
                        "local".to_owned(),
                        Some(self.model_config.clone()),
                        CosInitPurpose::OpenPinned,
                        transport,
                    );
                }
            }
            UiEvent::OpenProject { slug } => {
                self.open_project_workspace(slug, ProjectTab::Chat, None, None, transport);
            }
            UiEvent::SwitchProjectTab { tab } => {
                if let Some(slug) = self.active_project_slug.clone() {
                    self.active_view = WebView::Project;
                    self.project_tab = tab;
                    match tab {
                        ProjectTab::Inbox => {
                            self.inbox_selected_index = 0;
                            self.clamp_inbox_selection();
                        }
                        ProjectTab::Chat => {
                            if let Some(cos) = self.project_cos(&slug).cloned()
                                && cos.enabled
                                && self.active_session_id.as_ref() != Some(&cos.session_id)
                            {
                                self.open_project_cos_session(&slug, &cos, transport);
                            }
                        }
                    }
                }
            }
            UiEvent::EnableProjectCos { slug, boundary } => {
                let target_scope = ScopeId::from(format!("cos.{}", slug.as_str()));
                self.switch_cos_draft_scope(Some(&target_scope));
                self.active_view = WebView::Project;
                self.active_project_slug = Some(slug.clone());
                self.project_tab = ProjectTab::Chat;
                self.active_swarm_id = None;
                self.active_swarm_host_peer = None;
                self.pending_open_coordinator_swarm = None;
                self.remote_session_view = None;
                self.loading_cos_target = Some(target_scope);
                let _ = self.dispatch_action(
                    WebAction::EnableCos {
                        project: slug,
                        boundary,
                    },
                    transport,
                );
            }
            UiEvent::OpenProjectCos {
                slug,
                focus_entry_id,
            } => {
                self.open_project_workspace(
                    slug,
                    ProjectTab::Chat,
                    focus_entry_id,
                    None,
                    transport,
                );
            }
            UiEvent::RefreshProjects => {
                let _ = self.dispatch_action(WebAction::ListProjects, transport);
            }
            UiEvent::RefreshTasks => {
                let _ = self.dispatch_action(WebAction::ListTasks { session_id: None }, transport);
            }
            UiEvent::KillTask { task_id } => {
                if self.guard_remote_mutation() {
                    return;
                }
                let _ = self.dispatch_action(
                    WebAction::KillTask {
                        task_id: TaskId::from(task_id),
                    },
                    transport,
                );
            }
            UiEvent::SetModelName { model } => {
                if self.guard_remote_mutation() {
                    return;
                }
                let trimmed = model.trim();
                if trimmed.is_empty() {
                    return;
                }
                self.model_popover_open = false;
                let mut next = self.model_config.clone();
                next.model = trimmed.to_owned();
                self.model_config = next.clone();
                if let Some(session_id) = self.active_session_id.clone() {
                    let _ = self.dispatch_action(
                        WebAction::SetModel {
                            session_id,
                            model: next,
                        },
                        transport,
                    );
                }
            }
            UiEvent::SetThinkingLevel { level } => {
                if self.guard_remote_mutation() {
                    return;
                }
                self.model_popover_open = false;
                let mut next = self.model_config.clone();
                next.thinking_level = level;
                self.model_config = next.clone();
                if let Some(session_id) = self.active_session_id.clone() {
                    let _ = self.dispatch_action(
                        WebAction::SetModel {
                            session_id,
                            model: next,
                        },
                        transport,
                    );
                }
            }
            UiEvent::ToggleToolFlag { tool } => {
                if self.guard_remote_mutation() {
                    return;
                }
                let mut google_search = None;
                let mut url_context = None;
                let mut code_execution = None;
                let mut persistent_mode = None;
                match tool.as_str() {
                    "search" => {
                        let v = !self.model_config.google_search;
                        self.model_config.google_search = v;
                        google_search = Some(v);
                    }
                    "url" => {
                        let v = !self.model_config.url_context;
                        self.model_config.url_context = v;
                        url_context = Some(v);
                    }
                    "code" => {
                        let v = !self.model_config.code_execution;
                        self.model_config.code_execution = v;
                        code_execution = Some(v);
                    }
                    "persistent" => {
                        let v = !self.model_config.persistent_mode;
                        self.model_config.persistent_mode = v;
                        persistent_mode = Some(v);
                    }
                    _ => return,
                }
                if let Some(session_id) = self.active_session_id.clone() {
                    let _ = self.dispatch_action(
                        WebAction::SetTools {
                            session_id,
                            google_search,
                            url_context,
                            code_execution,
                            persistent_mode,
                        },
                        transport,
                    );
                }
            }
            UiEvent::CompactSession { focus } => {
                if self.guard_remote_mutation() {
                    return;
                }
                if let Some(session_id) = self.active_session_id.clone() {
                    let _ = self.dispatch_action(
                        WebAction::CompactSession { session_id, focus },
                        transport,
                    );
                } else {
                    self.set_info_banner("No active session selected.");
                }
            }
            UiEvent::OpenModal { modal, project } => {
                if modal == ActiveModal::SpawnAgent && self.is_viewing_remote() {
                    self.set_info_banner("Read-only remote view — mutations are disabled");
                    return;
                }
                self.active_modal = modal;
                self.modal_project_slug = project.and_then(|p| {
                    let t = p.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(ProjectSlug::from(t))
                    }
                });
                match modal {
                    ActiveModal::CommandPalette => {
                        self.palette_query.clear();
                        self.palette_selected_index = 0;
                    }
                    ActiveModal::Branches => {
                        if !self.is_viewing_remote()
                            && let Some(session_id) = self.active_session_id.clone()
                        {
                            let _ =
                                self.dispatch_action(WebAction::OpenTree { session_id }, transport);
                        }
                    }
                    ActiveModal::Tasks => {
                        let _ = self
                            .dispatch_action(WebAction::ListTasks { session_id: None }, transport);
                    }
                    ActiveModal::SpawnAgent => {
                        let nodes = self.effective_agent_nodes();
                        let selected = self.selected_agent_node_id();
                        let parent_node = selected.as_ref().and_then(|id| nodes.get(id));
                        let parent_id = selected
                            .as_ref()
                            .map(|id| self.canonical_agent_path(id, &nodes));
                        let project = self
                            .modal_project_slug
                            .clone()
                            .or_else(|| parent_node.and_then(|n| n.project.clone()));
                        let privacy = parent_node
                            .map(|n| n.privacy)
                            .unwrap_or(PrivacyBoundary::Standard);
                        self.spawn_agent_modal = SpawnAgentModalState {
                            parent_id,
                            name: String::new(),
                            project,
                            workspace_mode: WorkspaceMode::default(),
                            skills: Vec::new(),
                            has_memory: false,
                            privacy,
                            model: None,
                            brief: None,
                            persistent: false,
                            new_board: false,
                        };
                        let _ = self
                            .dispatch_action(WebAction::AgentTree { swarm_id: None }, transport);
                    }
                    ActiveModal::Nodes => {
                        if matches!(self.connection, ConnectionStatus::Connected) {
                            let _ = self.dispatch_action(
                                WebAction::RefreshGateway {
                                    refresh_remote: false,
                                },
                                transport,
                            );
                            let mesh_req = self.alloc_request(
                                "mesh.status",
                                json!({}),
                                PendingRequest::MeshStatus,
                            );
                            let _ = transport.enqueue_request(mesh_req);
                        }
                    }
                    _ => {}
                }
            }
            UiEvent::CloseModal => {
                self.active_modal = ActiveModal::None;
                self.modal_project_slug = None;
                self.spawn_agent_modal = SpawnAgentModalState::default();
                self.palette_query.clear();
                self.palette_selected_index = 0;
            }
            UiEvent::CreateSession {
                workspace_path,
                title,
                skills,
                workspace_mode,
                project,
            } => {
                if self.guard_remote_mutation() {
                    self.active_modal = ActiveModal::None;
                    self.modal_project_slug = None;
                    return;
                }
                let clean_proj = project
                    .and_then(|p| {
                        let t = p.trim();
                        if t.is_empty() {
                            None
                        } else {
                            Some(ProjectSlug::from(t))
                        }
                    })
                    .or_else(|| self.modal_project_slug.clone());
                let resolved_ws: String = {
                    let trimmed = workspace_path.trim();
                    if !trimmed.is_empty() {
                        trimmed.to_owned()
                    } else if let Some(slug) = &clean_proj {
                        self.projects
                            .iter()
                            .find(|p| &p.slug == slug)
                            .map(|p| p.repo_path.trim().to_owned())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    }
                };
                if resolved_ws.is_empty() {
                    self.set_info_banner("Workspace path is required.");
                    return;
                }
                self.active_modal = ActiveModal::None;
                self.modal_project_slug = None;
                let clean_title = title.and_then(|t| {
                    let tr = t.trim();
                    if tr.is_empty() {
                        None
                    } else {
                        Some(tr.to_owned())
                    }
                });
                let clean_skills = normalize_skill_tags(&skills);
                if !clean_skills.is_empty() || workspace_mode.is_some() {
                    let _ = self.dispatch_action(
                        WebAction::SpawnAgent {
                            kind: AgentKind::Solo,
                            name: clean_title.clone(),
                            swarm_id: None,
                            workspace_path: resolved_ws,
                            workspace_mode,
                            skills: clean_skills,
                            title: clean_title,
                        },
                        transport,
                    );
                } else {
                    let _ = self.dispatch_action(
                        WebAction::CreateSession {
                            workspace_path: resolved_ws,
                            title: clean_title,
                        },
                        transport,
                    );
                }
            }
            UiEvent::CreateSwarm {
                title,
                base_repo_path,
                swarm_id,
                project,
            } => {
                if self.guard_remote_mutation() {
                    self.active_modal = ActiveModal::None;
                    self.modal_project_slug = None;
                    return;
                }
                let clean_title = title.trim();
                let clean_proj = project.and_then(|p| {
                    let t = p.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(ProjectSlug::from(t))
                    }
                });
                let resolved_repo: String = {
                    let trimmed = base_repo_path.trim();
                    if !trimmed.is_empty() {
                        trimmed.to_owned()
                    } else if let Some(slug) = &clean_proj {
                        self.projects
                            .iter()
                            .find(|p| &p.slug == slug)
                            .map(|p| p.repo_path.trim().to_owned())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    }
                };
                if clean_title.is_empty() || resolved_repo.is_empty() {
                    self.set_info_banner("Swarm title and repository path are required.");
                    return;
                }
                self.active_modal = ActiveModal::None;
                self.modal_project_slug = None;
                let clean_id = swarm_id.and_then(|s| {
                    let t = s.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(SwarmId::from(t))
                    }
                });
                let _ = self.dispatch_action(
                    WebAction::CreateSwarm {
                        title: clean_title.to_owned(),
                        base_repo_path: resolved_repo,
                        swarm_id: clean_id,
                        project: clean_proj,
                    },
                    transport,
                );
            }
            UiEvent::UpdatePaletteQuery { query } => {
                self.palette_query = query;
                self.palette_selected_index = 0;
            }
            UiEvent::PaletteMove { delta } => {
                let count = build_palette_items(self, &self.palette_query).len();
                if count > 0 {
                    let cur = self.palette_selected_index.min(count - 1) as isize;
                    let next = (cur + delta as isize).rem_euclid(count as isize) as usize;
                    self.palette_selected_index = next;
                }
            }
            UiEvent::PaletteSelect { index } => {
                let items = build_palette_items(self, &self.palette_query);
                let idx = index.unwrap_or(self.palette_selected_index);
                if let Some(item) = items.get(idx).cloned() {
                    self.active_modal = ActiveModal::None;
                    self.palette_query.clear();
                    self.palette_selected_index = 0;
                    self.execute_palette_action(item.action, transport);
                }
            }
            UiEvent::SlashMove { delta } => {
                let count = filter_slash_commands(&self.composer_text).len();
                if count > 0 {
                    let cur = self.slash_selected_index.min(count - 1) as isize;
                    let next = (cur + delta as isize).rem_euclid(count as isize) as usize;
                    self.slash_selected_index = next;
                }
            }
            UiEvent::SlashSelect { index } => {
                let matches = filter_slash_commands(&self.composer_text);
                let idx = index.unwrap_or(self.slash_selected_index);
                if let Some(spec) = matches.get(idx) {
                    if spec.takes_arg {
                        self.composer_text = format!("{} ", spec.name);
                        self.bump_composer_text_version();
                        self.slash_selected_index = 0;
                    } else {
                        self.composer_text.clear();
                        self.bump_composer_text_version();
                        self.slash_selected_index = 0;
                        self.execute_slash_command(spec.name, transport);
                    }
                }
            }
            UiEvent::DismissBanner => {
                self.clear_banner();
            }
            UiEvent::UpdateComposer { text } => {
                self.composer_text = text;
                self.slash_selected_index = 0;
            }
            UiEvent::SetPromptMode { mode } => {
                self.composer_mode = mode;
                self.pending_prompt_mode = mode;
            }
            UiEvent::SubmitPrompt { text, mode } => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    return;
                }
                // Fail closed when viewing a Project CoS whose pinned node is offline (preserve draft).
                if let WritabilityCheck::ReadOnly {
                    reason: reason @ ReadOnlyReason::PinnedNodeOffline { .. },
                } = self.active_project_cos_writability()
                {
                    self.composer_text = text;
                    self.bump_composer_text_version();
                    self.set_info_banner(reason.user_message().into_owned());
                    return;
                }
                // Draft-preserving loading guard keyed by target CoS ScopeId (never leaks drafts).
                if let Some(target_cos) = self.loading_cos_target.clone() {
                    self.composer_text = text;
                    self.bump_composer_text_version();
                    self.set_info_banner(format!(
                        "{} is still opening. Your draft was not sent.",
                        if target_cos.as_str() == MESH_COS_SCOPE_ID {
                            "Chief of Staff".to_owned()
                        } else {
                            target_cos.as_str().to_owned()
                        }
                    ));
                    return;
                }
                // An unbound pinned row can still have the previous session behind its
                // loading skeleton. Restore the host-cleared draft until the recipient is known.
                if self.active_session_id.is_some() && self.pinned_session_loading() {
                    self.composer_text = text;
                    self.bump_composer_text_version();
                    self.set_info_banner(
                        "Chief of Staff is still opening. Your draft was not sent.",
                    );
                    return;
                }
                // Fail closed on Project Chat tab when cos.<slug> is disabled (never route to Global CoS!).
                if self.active_view == WebView::Project
                    && self.project_tab == ProjectTab::Chat
                    && self.active_session_id.is_none()
                {
                    self.composer_text = text;
                    self.bump_composer_text_version();
                    self.set_info_banner(
                        "Enable Project Chief of Staff before sending a prompt here.",
                    );
                    return;
                }
                if trimmed.starts_with('/') {
                    self.composer_text.clear();
                    self.bump_composer_text_version();
                    self.slash_selected_index = 0;
                    self.execute_slash_command(trimmed, transport);
                    return;
                }
                if let Some(remote) = self.remote_session_view.clone() {
                    if !self.is_peer_writable(&remote.peer_id) {
                        self.set_info_banner(format!(
                            "Viewing read-only remote session on {}; peer is not writable.",
                            remote.node_label
                        ));
                        return;
                    }
                    let effective_mode = if self.is_session_busy() && mode == PromptMode::Normal {
                        match self.pending_prompt_mode {
                            PromptMode::Steer => PromptMode::Steer,
                            PromptMode::FollowUp | PromptMode::Normal => PromptMode::FollowUp,
                        }
                    } else {
                        mode
                    };
                    self.composer_text.clear();
                    self.bump_composer_text_version();
                    self.slash_selected_index = 0;
                    self.clear_banner();
                    let _ = self.dispatch_action(
                        WebAction::ProxyRemoteRpc {
                            peer_id: remote.peer_id,
                            method: "session.prompt".to_owned(),
                            params: json!({
                                "session_id": remote.session_id,
                                "text": trimmed,
                                "mode": effective_mode,
                            }),
                        },
                        transport,
                    );
                    return;
                }
                if self.active_swarm_host_peer.is_some() {
                    self.set_info_banner("Read-only remote view — mutations are disabled");
                    return;
                }
                if let Some(session_id) = self.active_session_id.clone() {
                    let effective_mode = if self.is_session_busy() && mode == PromptMode::Normal {
                        match self.composer_mode {
                            PromptMode::Steer => PromptMode::Steer,
                            PromptMode::FollowUp | PromptMode::Normal => PromptMode::FollowUp,
                        }
                    } else {
                        mode
                    };
                    if self.is_session_busy() {
                        self.queued_prompts.push(QueuedPromptChip {
                            text: trimmed.to_owned(),
                            mode: effective_mode,
                        });
                    }
                    self.composer_text.clear();
                    self.bump_composer_text_version();
                    self.slash_selected_index = 0;
                    self.clear_banner();
                    let _ = self.dispatch_action(
                        WebAction::SendPrompt {
                            session_id,
                            text: trimmed.to_owned(),
                            mode: effective_mode,
                        },
                        transport,
                    );
                } else {
                    // Fix Day-1 dead composer: auto-open or auto-init Chief of Staff and deliver prompt seamlessly.
                    self.composer_text.clear();
                    self.bump_composer_text_version();
                    self.slash_selected_index = 0;
                    self.clear_banner();
                    if let Some(ua) = self.user_agent.clone() {
                        let sid = ua.session_id.clone();
                        self.active_session_id = Some(sid.clone());
                        self.active_view = WebView::Transcript;
                        let _ = self.dispatch_action(
                            WebAction::OpenSession {
                                session_id: sid.clone(),
                            },
                            transport,
                        );
                        let _ = self.dispatch_action(
                            WebAction::SendPrompt {
                                session_id: sid,
                                text: trimmed.to_owned(),
                                mode,
                            },
                            transport,
                        );
                    } else {
                        self.enqueue_pending_cos_prompt(trimmed.to_owned(), mode);
                        self.active_view = WebView::Transcript;
                        if !self.has_in_flight_user_agent_init() {
                            let server_id = self
                                .local_peer_id
                                .as_ref()
                                .map(|p| p.as_str().to_owned())
                                .unwrap_or_else(|| "local".to_owned());
                            let _ = self.dispatch_action(
                                WebAction::UserAgentInit {
                                    server_id,
                                    model: None,
                                },
                                transport,
                            );
                        }
                    }
                }
            }
            UiEvent::CancelTurn => {
                if let Some(remote) = self.remote_session_view.clone() {
                    if self.is_peer_writable(&remote.peer_id) {
                        self.queued_prompts.clear();
                        let _ = self.dispatch_action(
                            WebAction::ProxyRemoteRpc {
                                peer_id: remote.peer_id,
                                method: "session.cancel".to_owned(),
                                params: json!({ "session_id": remote.session_id }),
                            },
                            transport,
                        );
                    } else {
                        self.set_info_banner("Read-only remote view — mutations are disabled");
                    }
                } else if !self.guard_remote_mutation()
                    && let Some(session_id) = self.active_session_id.clone()
                {
                    self.queued_prompts.clear();
                    let _ = self.dispatch_action(WebAction::CancelTurn { session_id }, transport);
                }
            }
            UiEvent::ToggleBashBlock { call_id } => {
                for item in &mut self.transcript {
                    if let WebTranscriptItem::BashBlock(block) = item
                        && block.call_id == call_id
                    {
                        block.user_toggled = true;
                        block.collapsed = !block.collapsed;
                    }
                }
                self.bump_transcript_version();
            }
            UiEvent::ToggleThought { turn_index } => {
                if let Some(WebTranscriptItem::AssistantTurn(turn)) =
                    self.transcript.get_mut(turn_index)
                    && let Some(thought) = &mut turn.thought
                {
                    thought.user_toggled = true;
                    thought.collapsed = !thought.collapsed;
                }
                self.bump_transcript_version();
            }
            UiEvent::SelectTreeNode { entry_id } => {
                self.selected_tree_entry = Some(EntryId::from(entry_id));
            }
            UiEvent::SwitchBranch { target_id } => {
                if self.guard_remote_mutation() {
                    return;
                }
                let target = EntryId::from(target_id);
                self.selected_tree_entry = Some(target.clone());
                if let Some(session_id) = self.active_session_id.clone() {
                    let _ = self.dispatch_action(
                        WebAction::SwitchBranch {
                            session_id,
                            target_id: target,
                            summary: None,
                        },
                        transport,
                    );
                } else {
                    self.set_info_banner("No active session selected.");
                }
            }
            UiEvent::RefreshTree => {
                if !self.is_viewing_remote()
                    && let Some(session_id) = self.active_session_id.clone()
                {
                    let _ = self.dispatch_action(WebAction::OpenTree { session_id }, transport);
                }
            }
            UiEvent::OpenSession { session_id } => {
                let sid = SessionId::from(session_id);
                let target_scope = self
                    .is_user_agent_session(&sid)
                    .then(|| ScopeId::from(MESH_COS_SCOPE_ID));
                self.switch_cos_draft_scope(target_scope.as_ref());
                self.active_project_slug = None;
                self.pending_focus_entry_id = None;
                self.loading_cos_target = None;
                self.pending_open_coordinator_swarm = None;
                // Record last-visited session if this session belongs to a known local swarm;
                // otherwise clear active swarm context so solo chat does not retain stale swarm chrome.
                let roster_swarm_key = self
                    .swarm_rosters
                    .iter()
                    .find(|(k, r)| {
                        k.host_peer.is_none() && r.members.values().any(|m| m.session_id == sid)
                    })
                    .map(|(k, _)| k.clone());
                let active_roster_match = self
                    .active_swarm_key()
                    .is_some_and(|k| self.session_belongs_to_swarm(&sid, &k));
                let summary_has_swarm = self
                    .sessions
                    .iter()
                    .find(|s| s.host_peer.is_none() && s.session_id == sid)
                    .is_some_and(|s| s.swarm_id.is_some());
                if let Some(sw_key) = roster_swarm_key {
                    self.last_swarm_session
                        .insert(Self::swarm_key_storage_id(&sw_key), sid.clone());
                } else if !active_roster_match && !summary_has_swarm {
                    self.active_swarm_id = None;
                    self.active_swarm_host_peer = None;
                    self.swarm_roster = None;
                    self.selected_swarm_member = None;
                }
                self.open_local_session(sid, transport);
            }
            UiEvent::PrefetchSession {
                session_id,
                host_peer,
            } => {
                let sid = SessionId::from(session_id);
                if host_peer.is_some()
                    || self.active_session_id.as_ref() == Some(&sid)
                    || self.session_cache.contains_key(&sid)
                    || self.in_flight_prefetches.contains(&sid)
                    || self.in_flight_prefetches.len() >= MAX_CONCURRENT_PREFETCHES
                {
                    return;
                }
                self.in_flight_prefetches.insert(sid.clone());
                let _ =
                    self.dispatch_action(WebAction::PrefetchSession { session_id: sid }, transport);
            }
            UiEvent::LoadOlderEntries => {
                if self.loading_older_entries
                    || !self.has_older_entries
                    || self.remote_session_view.is_some()
                {
                    return;
                }
                if let (Some(sid), Some(before_id)) =
                    (self.active_session_id.clone(), self.oldest_entry_id.clone())
                {
                    self.loading_older_entries = true;
                    let _ = self.dispatch_action(
                        WebAction::LoadOlderEntries {
                            session_id: sid,
                            before_entry_id: before_id,
                        },
                        transport,
                    );
                }
            }
            UiEvent::RefreshSessions => {
                let _ = self.dispatch_action(WebAction::ListSessions, transport);
            }
            UiEvent::OpenSwarm {
                swarm_id,
                host_peer,
            } => {
                let sw = SwarmId::from(swarm_id);
                let key = self.resolve_swarm_key(&sw, host_peer);
                let remote_peer_opt = key
                    .host_peer
                    .clone()
                    .filter(|peer| self.is_remote_peer(peer));
                let effective_key = match &remote_peer_opt {
                    Some(_) => key.clone(),
                    None => SwarmKey::local(sw.clone()),
                };
                let switching = self.active_swarm_key().as_ref() != Some(&effective_key);

                // Chat-first default: clicking a Swarm opens its `coordinator` chat directly
                // while keeping the Swarm workspace context (`Chat | Board | Org Tree` tabs) active,
                // preserving unread Board mentions until Board is explicitly opened, and never
                // auto-expanding the collapsed Swarm node in the sidebar.
                self.switch_cos_draft_scope(None);
                self.active_project_slug = None;
                self.pending_focus_entry_id = None;
                self.loading_cos_target = None;
                self.active_view = WebView::Transcript;
                self.swarm_tab = SwarmTab::Chat;
                self.inspector_open = false;
                self.remote_session_view = None;
                self.switch_active_swarm_key(effective_key.clone());
                self.swarm_roster = self.swarm_rosters.get(&effective_key).cloned();
                self.swarm_loading =
                    switching || (self.board_messages.is_empty() && self.swarm_roster.is_none());

                if let Some(member_name) = self.pick_coordinator_or_default_member(&effective_key) {
                    self.pending_open_coordinator_swarm = None;
                    self.handle_ui_event_inner(
                        UiEvent::JumpToWorker {
                            name: member_name,
                            swarm_id: Some(effective_key.swarm_id.as_str().to_owned()),
                            host_peer: effective_key.host_peer.clone(),
                        },
                        transport,
                    );
                } else {
                    self.pending_open_coordinator_swarm = Some(effective_key.clone());
                    self.save_active_session_to_cache();
                    self.session_open_seq = self.session_open_seq.wrapping_add(1);
                    self.active_session_id = None;
                    self.session_meta = None;
                    self.session_state = SessionState::Idle;
                    self.transcript.clear();
                    self.tree_entries.clear();
                    self.rendered_entry_ids.clear();
                    self.turn_artifacts.clear();
                    self.session_total_entries = 0;
                    self.has_older_entries = false;
                    self.oldest_entry_id = None;
                    self.pending_session_title = Some(format!("{} / coordinator", sw));
                    self.session_loading = true;
                    self.bump_transcript_version();
                }

                // Always refresh swarm status & board metadata in the background so roster/status stay fresh.
                if let Some(remote_peer) = remote_peer_opt {
                    let _ = self.dispatch_action(
                        WebAction::ProxyRemoteRpc {
                            peer_id: remote_peer.clone(),
                            method: "swarm.status".to_owned(),
                            params: json!({ "swarm_id": sw }),
                        },
                        transport,
                    );
                    let _ = self.dispatch_action(
                        WebAction::ProxyRemoteRpc {
                            peer_id: remote_peer,
                            method: "board.list".to_owned(),
                            params: json!({ "swarm_id": sw, "since_seq": 0 }),
                        },
                        transport,
                    );
                } else {
                    let _ = self.dispatch_action(WebAction::OpenSwarm { swarm_id: sw }, transport);
                }
            }
            UiEvent::RefreshSwarm => {
                if let Some(key) = self.active_swarm_key() {
                    if let Some(remote_peer) = key.host_peer
                        && self.is_remote_peer(&remote_peer)
                    {
                        let _ = self.dispatch_action(
                            WebAction::RefreshGateway {
                                refresh_remote: true,
                            },
                            transport,
                        );
                        let _ = self.dispatch_action(
                            WebAction::ProxyRemoteRpc {
                                peer_id: remote_peer,
                                method: "board.list".to_owned(),
                                params: json!({ "swarm_id": key.swarm_id, "since_seq": 0 }),
                            },
                            transport,
                        );
                    } else {
                        let _ = self.dispatch_action(WebAction::ListSwarms, transport);
                        let _ = self.dispatch_action(
                            WebAction::OpenSwarm {
                                swarm_id: key.swarm_id,
                            },
                            transport,
                        );
                    }
                } else {
                    let _ = self.dispatch_action(WebAction::ListSwarms, transport);
                }
            }
            UiEvent::SelectSwarmMember { name } => {
                self.selected_swarm_member = Some(name);
            }
            UiEvent::JumpToWorker {
                name,
                swarm_id,
                host_peer,
            } => {
                self.pending_open_coordinator_swarm = None;
                let target_session = if let Some(sw_raw) = swarm_id {
                    let sw = SwarmId::from(sw_raw);
                    let key = self.resolve_swarm_key(&sw, host_peer);
                    self.swarm_rosters
                        .get(&key)
                        .or_else(|| {
                            self.swarm_roster.as_ref().filter(|r| {
                                r.swarm_id == sw && self.active_swarm_key().as_ref() == Some(&key)
                            })
                        })
                        .and_then(|r| r.members.get(&name))
                        .map(|m| (Some(key), m.session_id.clone(), m.host_peer.clone()))
                } else {
                    self.swarm_roster
                        .as_ref()
                        .and_then(|r| r.members.get(&name))
                        .map(|m| {
                            (
                                self.active_swarm_key(),
                                m.session_id.clone(),
                                m.host_peer.clone(),
                            )
                        })
                        .or_else(|| {
                            self.swarm_rosters.iter().find_map(|(sw_key, roster)| {
                                roster.members.get(&name).map(|m| {
                                    (
                                        Some(sw_key.clone()),
                                        m.session_id.clone(),
                                        m.host_peer.clone(),
                                    )
                                })
                            })
                        })
                };
                if let Some((key_opt, session_id, member_host_peer)) = target_session {
                    let swarm_remote_peer = key_opt.as_ref().and_then(|k| k.host_peer.clone());
                    let remote_peer = member_host_peer
                        .or_else(|| swarm_remote_peer.clone())
                        .filter(|p| self.is_remote_peer(p));
                    let mut provisional_title = Some(name.clone());
                    if let Some(key) = key_opt {
                        provisional_title = Some(format!("{} / {}", key.swarm_id, name));
                        let target_key = if key
                            .host_peer
                            .as_ref()
                            .is_some_and(|p| self.is_remote_peer(p))
                        {
                            key.clone()
                        } else {
                            SwarmKey::local(key.swarm_id.clone())
                        };
                        self.last_swarm_session
                            .insert(Self::swarm_key_storage_id(&target_key), session_id.clone());
                        if let Some(map) = self.unread_mentions_by_swarm.get_mut(&key) {
                            map.remove(&name);
                        }
                        if self.active_swarm_key().as_ref() != Some(&target_key) {
                            self.switch_active_swarm_key(target_key.clone());
                            self.swarm_roster = self.swarm_rosters.get(&target_key).cloned();
                        }
                    }
                    self.switch_cos_draft_scope(None);
                    self.active_project_slug = None;
                    self.pending_focus_entry_id = None;
                    self.loading_cos_target = None;
                    self.save_active_session_to_cache();
                    self.session_open_seq = self.session_open_seq.wrapping_add(1);
                    self.selected_swarm_member = Some(name);
                    self.active_view = WebView::Transcript;
                    self.swarm_tab = SwarmTab::Chat;
                    self.queued_prompts.clear();
                    if let Some(peer_id) = remote_peer {
                        let node_label = self.peer_label(&peer_id);
                        let cache_hit = self.try_hydrate_from_cache(&session_id).is_some();
                        if !cache_hit {
                            self.active_session_id = Some(session_id.clone());
                            self.session_meta = None;
                            self.session_state = SessionState::Idle;
                            self.transcript.clear();
                            self.tree_entries.clear();
                            self.transcript_entries.clear();
                            self.rendered_entry_ids.clear();
                            self.turn_artifacts.clear();
                            self.session_total_entries = 0;
                            self.has_older_entries = false;
                            self.oldest_entry_id = None;
                            self.pending_session_title = provisional_title;
                            self.session_loading = true;
                            self.bump_transcript_version();
                        } else {
                            self.pending_session_title = None;
                        }
                        self.remote_session_view = Some(RemoteSessionContext {
                            peer_id: peer_id.clone(),
                            node_label,
                            session_id: session_id.clone(),
                        });
                        let _ = self.dispatch_action(
                            WebAction::ProxyRemoteRpc {
                                peer_id,
                                method: "session.open".to_owned(),
                                params: json!({
                                    "session_id": session_id,
                                    "tail_limit": SESSION_OPEN_TAIL_LIMIT,
                                    "include_active_branch": false,
                                }),
                            },
                            transport,
                        );
                    } else {
                        self.remote_session_view = None;
                        if let Some(cached_seq) = self.try_hydrate_from_cache(&session_id) {
                            self.pending_session_title = None;
                            let scope = EventScope::Session(session_id);
                            let after_seq = cached_seq.max(self.after_seq(&scope));
                            let _ = self.dispatch_action(
                                WebAction::Subscribe {
                                    scope,
                                    after_seq: Some(after_seq),
                                },
                                transport,
                            );
                        } else {
                            self.active_session_id = Some(session_id.clone());
                            self.session_meta = None;
                            self.session_state = SessionState::Idle;
                            self.transcript.clear();
                            self.tree_entries.clear();
                            self.transcript_entries.clear();
                            self.rendered_entry_ids.clear();
                            self.turn_artifacts.clear();
                            self.session_total_entries = 0;
                            self.has_older_entries = false;
                            self.oldest_entry_id = None;
                            self.pending_session_title = provisional_title;
                            self.session_loading = true;
                            self.bump_transcript_version();
                            let _ = self
                                .dispatch_action(WebAction::OpenSession { session_id }, transport);
                        }
                    }
                } else {
                    self.set_info_banner(format!("Swarm member '{name}' not found in roster."));
                }
            }
            UiEvent::PostBoard { from, body, urgent } => {
                let trimmed = body.trim();
                if trimmed.is_empty() {
                    return;
                }
                if let Some(key) = self.active_swarm_key() {
                    let sender = if from.trim().is_empty() {
                        self.board_author.clone()
                    } else {
                        from.trim().to_owned()
                    };
                    let to = extract_mentions(trimmed);
                    if let Some(remote_peer) = key.host_peer {
                        if !self.is_peer_writable(&remote_peer) {
                            let node_label = self.peer_display_label(&remote_peer);
                            self.set_info_banner(format!(
                                "Remote swarm '{}' on {} is read-only; peer is not writable.",
                                key.swarm_id, node_label
                            ));
                            return;
                        }
                        self.board_author = sender.clone();
                        self.board_urgent = false;
                        let _ = self.dispatch_action(
                            WebAction::ProxyRemoteRpc {
                                peer_id: remote_peer,
                                method: "board.post".to_owned(),
                                params: json!({
                                    "swarm_id": key.swarm_id,
                                    "from": sender,
                                    "body": trimmed,
                                    "to": to,
                                    "urgent": urgent,
                                }),
                            },
                            transport,
                        );
                        return;
                    }
                    if self.remote_session_view.is_some() {
                        self.set_info_banner("Read-only remote view — mutations are disabled");
                        return;
                    }
                    let swarm_id = key.swarm_id;
                    self.board_author = sender.clone();
                    self.board_urgent = false;
                    let _ = self.dispatch_action(
                        WebAction::PostBoard {
                            swarm_id,
                            from: sender,
                            body: trimmed.to_owned(),
                            to,
                            urgent,
                        },
                        transport,
                    );
                } else {
                    self.set_info_banner("No active swarm selected.");
                }
            }
            UiEvent::RefreshGateway { refresh_remote } => {
                let _ =
                    self.dispatch_action(WebAction::RefreshGateway { refresh_remote }, transport);
                let _ = self.dispatch_action(WebAction::ListMeshPeers, transport);
            }
            UiEvent::ProxyRemoteRpc {
                peer_id,
                method,
                params,
            } => {
                let _ = self.dispatch_action(
                    WebAction::ProxyRemoteRpc {
                        peer_id,
                        method,
                        params,
                    },
                    transport,
                );
            }
            UiEvent::RefreshInbox => {
                let _ = self.dispatch_action(WebAction::RefreshInbox, transport);
            }
            UiEvent::ApproveInbox {
                approval_id,
                for_swarm,
                peer_id,
                card_id,
            } => {
                let trimmed = approval_id.trim();
                if trimmed.is_empty() {
                    self.set_info_banner("Approval ID is required.");
                    return;
                }
                if let Some(cid) = card_id.as_deref() {
                    self.inbox_card_errors.remove(cid);
                }
                let resolved_peer = peer_id.or_else(|| {
                    self.inbox_projection
                        .items
                        .iter()
                        .find(|it| {
                            it.approval_id.as_deref() == Some(trimmed)
                                || it.id == trimmed
                                || card_id
                                    .as_deref()
                                    .is_some_and(|cid| it.card_id.as_deref() == Some(cid))
                        })
                        .and_then(|it| it.peer_id.clone())
                });
                let remote_peer = resolved_peer.filter(|p| self.is_remote_peer(p));
                let _ = self.dispatch_action(
                    WebAction::ApproveInbox {
                        approval_id: trimmed.to_owned(),
                        for_swarm,
                        peer_id: remote_peer,
                    },
                    transport,
                );
            }
            UiEvent::DenyInbox {
                approval_id,
                reason,
                peer_id,
                card_id,
            } => {
                let trimmed = approval_id.trim();
                if trimmed.is_empty() {
                    self.set_info_banner("Approval ID is required.");
                    return;
                }
                if let Some(cid) = card_id.as_deref() {
                    self.inbox_card_errors.remove(cid);
                }
                let clean_reason = reason.and_then(|r| {
                    let t = r.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_owned())
                    }
                });
                let resolved_peer = peer_id.or_else(|| {
                    self.inbox_projection
                        .items
                        .iter()
                        .find(|it| {
                            it.approval_id.as_deref() == Some(trimmed)
                                || it.id == trimmed
                                || card_id
                                    .as_deref()
                                    .is_some_and(|cid| it.card_id.as_deref() == Some(cid))
                        })
                        .and_then(|it| it.peer_id.clone())
                });
                let remote_peer = resolved_peer.filter(|p| self.is_remote_peer(p));
                let _ = self.dispatch_action(
                    WebAction::DenyInbox {
                        approval_id: trimmed.to_owned(),
                        reason: clean_reason,
                        peer_id: remote_peer,
                    },
                    transport,
                );
            }
            UiEvent::OpenPromoteModal { session_id } => {
                let target = session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(SessionId::from)
                    .or_else(|| self.active_session_id.clone())
                    .or_else(|| {
                        self.sessions
                            .iter()
                            .find(|s| {
                                s.swarm_id.is_none()
                                    && self
                                        .user_agent
                                        .as_ref()
                                        .is_none_or(|ua| ua.session_id != s.session_id)
                            })
                            .map(|s| s.session_id.clone())
                    });
                self.promote_target_session = target;
                self.active_modal = ActiveModal::PromoteSession;
            }
            UiEvent::PromoteSession {
                session_id,
                swarm_id,
                title,
                project,
            } => {
                if self.guard_remote_mutation() {
                    self.active_modal = ActiveModal::None;
                    return;
                }
                let sid = session_id.as_str().trim();
                let sw = swarm_id.as_str().trim();
                if sid.is_empty() || sw.is_empty() {
                    self.set_info_banner("Session ID and Swarm ID are required to promote.");
                    return;
                }
                self.active_modal = ActiveModal::None;
                let clean_title = title.and_then(|t| {
                    let tr = t.trim();
                    if tr.is_empty() {
                        None
                    } else {
                        Some(tr.to_owned())
                    }
                });
                let clean_proj = project.and_then(|p| {
                    let tr = p.as_str().trim();
                    if tr.is_empty() {
                        None
                    } else {
                        Some(ProjectSlug::from(tr))
                    }
                });
                let _ = self.dispatch_action(
                    WebAction::PromoteSession {
                        session_id: SessionId::from(sid),
                        swarm_id: SwarmId::from(sw),
                        title: clean_title,
                        project: clean_proj,
                    },
                    transport,
                );
            }
            UiEvent::ToggleDiagnostics => {
                if self.diagnostics_open {
                    self.diagnostics_open = false;
                } else {
                    self.diagnostics_open = true;
                    self.diagnostics_loading = true;
                    let _ = self.dispatch_action(WebAction::FetchDiagnostics, transport);
                }
            }
            UiEvent::OpenDiagnostics => {
                self.diagnostics_open = true;
                self.diagnostics_loading = true;
                self.active_modal = ActiveModal::None;
                let _ = self.dispatch_action(WebAction::FetchDiagnostics, transport);
            }
            UiEvent::CloseDiagnostics => {
                self.diagnostics_open = false;
            }
            UiEvent::RefreshDiagnostics => {
                self.diagnostics_loading = true;
                let _ = self.dispatch_action(
                    WebAction::RefreshGateway {
                        refresh_remote: true,
                    },
                    transport,
                );
                let _ = self.dispatch_action(WebAction::ListMeshPeers, transport);
                let _ = self.dispatch_action(WebAction::FetchDiagnostics, transport);
            }
            UiEvent::CopyDiagnosticSnapshot => {
                self.set_info_banner("Diagnostic snapshot copied to clipboard.");
            }
            UiEvent::ClearDiagnosticErrors => {
                self.recent_rpc_errors.clear();
            }
            UiEvent::ToggleTrace => {
                self.show_trace = !self.show_trace;
                self.bump_transcript_version();
            }
            UiEvent::SetTraceVisible { visible } => {
                self.show_trace = visible;
                self.bump_transcript_version();
            }
            UiEvent::RespondCard {
                card_id,
                swarm_id,
                peer_id,
                choice,
                action,
                text,
            } => {
                let proj_item = self.find_projection_item(&card_id).cloned();
                let resolved_peer = peer_id
                    .or_else(|| proj_item.as_ref().and_then(|it| it.peer_id.clone()))
                    .or_else(|| {
                        self.inbox_cards
                            .iter()
                            .chain(self.board_cards.iter())
                            .find(|c| c.card_id == card_id)
                            .and_then(|c| c.peer_id.clone())
                    });
                let sw = swarm_id
                    .filter(|s| !s.trim().is_empty())
                    .map(SwarmId::from)
                    .or_else(|| proj_item.as_ref().and_then(|it| it.swarm_id.clone()))
                    .or_else(|| {
                        self.inbox_cards
                            .iter()
                            .chain(self.board_cards.iter())
                            .find(|c| c.card_id == card_id)
                            .and_then(|c| c.swarm_id.clone())
                    })
                    .or_else(|| self.active_swarm_id.clone());
                let _ = self.dispatch_action(
                    WebAction::RespondCard {
                        card_id,
                        swarm_id: sw,
                        peer_id: resolved_peer,
                        choice,
                        card_action: action,
                        text,
                        delegated_by: None,
                    },
                    transport,
                );
            }
            UiEvent::SetInboxFilter { filter } => {
                self.inbox_filter = filter;
                self.inbox_selected_index = 0;
                self.clamp_inbox_selection();
            }
            UiEvent::InboxMove { delta } => {
                let scope = self.active_inbox_scope().cloned();
                let len = self.visible_inbox_items_for(scope.as_ref()).len();
                if len == 0 {
                    self.inbox_selected_index = 0;
                } else {
                    let max_idx = (len - 1) as isize;
                    let next = (self.inbox_selected_index as isize + delta as isize)
                        .clamp(0, max_idx) as usize;
                    self.inbox_selected_index = next;
                }
            }
            UiEvent::InboxToggleExpand { item_id } => {
                let scope = self.active_inbox_scope().cloned();
                let visible_ids: Vec<String> = self
                    .visible_inbox_items_for(scope.as_ref())
                    .into_iter()
                    .map(|it| it.id.clone())
                    .collect();
                let explicit = item_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let target_id = if let Some(id) = explicit {
                    if let Some(pos) = visible_ids.iter().position(|vid| vid == &id) {
                        self.inbox_selected_index = pos;
                    }
                    Some(id)
                } else {
                    self.clamp_inbox_selection();
                    visible_ids.get(self.inbox_selected_index).cloned()
                };
                if let Some(id) = target_id
                    && !self.inbox_expanded_ids.remove(&id)
                {
                    self.inbox_expanded_ids.insert(id);
                }
            }
            UiEvent::InboxQuickApprove => {
                self.clamp_inbox_selection();
                let scope = self.active_inbox_scope().cloned();
                let Some(item) = self
                    .visible_inbox_items_for(scope.as_ref())
                    .get(self.inbox_selected_index)
                    .cloned()
                    .cloned()
                else {
                    return;
                };
                if let Some(approval_id) = self.pending_approval_id_for_item(&item) {
                    self.handle_ui_event(
                        UiEvent::ApproveInbox {
                            approval_id,
                            for_swarm: false,
                            peer_id: item.peer_id,
                            card_id: item.card_id,
                        },
                        transport,
                    );
                } else {
                    self.set_info_banner("Quick approve (a) applies only to pending approvals.");
                }
            }
            UiEvent::InboxQuickDeny => {
                self.clamp_inbox_selection();
                let scope = self.active_inbox_scope().cloned();
                let Some(item) = self
                    .visible_inbox_items_for(scope.as_ref())
                    .get(self.inbox_selected_index)
                    .cloned()
                    .cloned()
                else {
                    return;
                };
                if let Some(approval_id) = self.pending_approval_id_for_item(&item) {
                    self.handle_ui_event(
                        UiEvent::DenyInbox {
                            approval_id,
                            reason: None,
                            peer_id: item.peer_id,
                            card_id: item.card_id,
                        },
                        transport,
                    );
                } else if item.tier.is_active() {
                    let target_card = item.card_id.unwrap_or(item.id);
                    let _ = self.dispatch_action(
                        WebAction::RespondCard {
                            card_id: target_card,
                            swarm_id: item.swarm_id,
                            peer_id: item.peer_id,
                            choice: None,
                            card_action: Some("dismiss".to_owned()),
                            text: None,
                            delegated_by: None,
                        },
                        transport,
                    );
                }
            }
            UiEvent::SnoozeCard {
                card_id,
                duration_ms,
                now_ms,
                peer_id,
            } => {
                let trimmed = card_id.trim();
                if trimmed.is_empty() {
                    return;
                }
                let proj_item = self.find_projection_item(trimmed).cloned();
                if proj_item
                    .as_ref()
                    .is_some_and(|it| it.tier == InboxTier::Resolved)
                {
                    return;
                }
                let resolved_peer =
                    peer_id.or_else(|| proj_item.as_ref().and_then(|it| it.peer_id.clone()));
                let target_card = proj_item
                    .as_ref()
                    .and_then(|it| it.card_id.clone())
                    .unwrap_or_else(|| trimmed.to_owned());
                let base_ms = now_ms
                    .filter(|&ts| ts > 0)
                    .unwrap_or(self.inbox_projection.generated_at_ms);
                let dur = duration_ms.filter(|&d| d > 0).unwrap_or(3_600_000);
                let until_ms = base_ms.saturating_add(dur);
                let _ = self.dispatch_action(
                    WebAction::TriageInbox {
                        card_id: target_card,
                        snoozed_until_ms: Some(until_ms),
                        wake_on_activity: true,
                        peer_id: resolved_peer,
                    },
                    transport,
                );
            }
            UiEvent::UnsnoozeCard { card_id, peer_id } => {
                let trimmed = card_id.trim();
                if trimmed.is_empty() {
                    return;
                }
                let proj_item = self.find_projection_item(trimmed).cloned();
                let resolved_peer =
                    peer_id.or_else(|| proj_item.as_ref().and_then(|it| it.peer_id.clone()));
                let target_card = proj_item
                    .as_ref()
                    .and_then(|it| it.card_id.clone())
                    .unwrap_or_else(|| trimmed.to_owned());
                let _ = self.dispatch_action(
                    WebAction::TriageInbox {
                        card_id: target_card,
                        snoozed_until_ms: None,
                        wake_on_activity: true,
                        peer_id: resolved_peer,
                    },
                    transport,
                );
            }
            UiEvent::InboxQuickSnooze { now_ms } => {
                self.clamp_inbox_selection();
                let scope = self.active_inbox_scope().cloned();
                let Some(item) = self
                    .visible_inbox_items_for(scope.as_ref())
                    .get(self.inbox_selected_index)
                    .cloned()
                    .cloned()
                else {
                    return;
                };
                if item.tier == InboxTier::Resolved {
                    return;
                }
                let target_id = item.card_id.clone().unwrap_or_else(|| item.id.clone());
                if item.tier == InboxTier::Snoozed {
                    self.handle_ui_event(
                        UiEvent::UnsnoozeCard {
                            card_id: target_id,
                            peer_id: item.peer_id,
                        },
                        transport,
                    );
                } else {
                    self.handle_ui_event(
                        UiEvent::SnoozeCard {
                            card_id: target_id,
                            duration_ms: Some(3_600_000),
                            now_ms,
                            peer_id: item.peer_id,
                        },
                        transport,
                    );
                }
            }
            UiEvent::RefreshAgents => {
                if self.is_remote_swarm() {
                    self.refresh_active_swarm_key(transport);
                    return;
                }
                let _ = self.dispatch_action(
                    WebAction::ListAgents {
                        swarm_id: self.active_swarm_id.clone(),
                    },
                    transport,
                );
                let _ = self.dispatch_action(
                    WebAction::AgentTree {
                        swarm_id: self.active_swarm_id.clone(),
                    },
                    transport,
                );
            }
            UiEvent::SpawnAgent {
                kind,
                name,
                swarm_id,
                workspace_path,
                workspace_mode,
                skills,
                title,
            } => {
                if self.guard_remote_mutation() {
                    self.active_modal = ActiveModal::None;
                    return;
                }
                let ws = workspace_path.trim();
                if ws.is_empty() && kind == AgentKind::Solo {
                    self.set_info_banner("Workspace path is required.");
                    return;
                }
                let clean_skills = normalize_skill_tags(&skills);
                let clean_swarm = swarm_id
                    .and_then(|s| {
                        let t = s.trim();
                        if t.is_empty() {
                            None
                        } else {
                            Some(SwarmId::from(t))
                        }
                    })
                    .or_else(|| {
                        if kind == AgentKind::SwarmMember {
                            self.active_swarm_id.clone()
                        } else {
                            None
                        }
                    });
                let clean_name = name.and_then(|s| {
                    let t = s.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_owned())
                    }
                });
                let clean_title = title.and_then(|s| {
                    let t = s.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_owned())
                    }
                });
                self.active_modal = ActiveModal::None;
                let _ = self.dispatch_action(
                    WebAction::SpawnAgent {
                        kind,
                        name: clean_name,
                        swarm_id: clean_swarm,
                        workspace_path: ws.to_owned(),
                        workspace_mode,
                        skills: clean_skills,
                        title: clean_title,
                    },
                    transport,
                );
            }
            UiEvent::ReconcileBranch { strategy } => {
                if self.guard_remote_mutation() {
                    self.active_modal = ActiveModal::None;
                    return;
                }
                let Some(notice) = self.divergent_branch.clone() else {
                    self.active_modal = ActiveModal::None;
                    return;
                };
                self.active_modal = ActiveModal::None;
                match strategy.as_str() {
                    "switch_branch" => {
                        if let (Some(session_id), Some(target_id)) =
                            (self.active_session_id.clone(), notice.remote_head_id)
                        {
                            let _ = self.dispatch_action(
                                WebAction::SwitchBranch {
                                    session_id,
                                    target_id,
                                    summary: None,
                                },
                                transport,
                            );
                            self.divergent_branch = None;
                        } else {
                            self.set_info_banner(
                                "Offline branch head ID unavailable to switch directly.",
                            );
                        }
                    }
                    "summarize_fold_in" => {
                        let summary_line = notice
                            .summary
                            .as_deref()
                            .map(|s| format!(" Summary: {s}"))
                            .unwrap_or_default();
                        let prompt = format!(
                            "Summarize and fold in the divergent offline branch from {} ({} turns).{}",
                            notice.node_label, notice.remote_turn_count, summary_line
                        );
                        if let Some(session_id) = self.active_session_id.clone() {
                            let _ = self.dispatch_action(
                                WebAction::SendPrompt {
                                    session_id,
                                    text: prompt,
                                    mode: PromptMode::Normal,
                                },
                                transport,
                            );
                            self.divergent_branch = None;
                        }
                    }
                    _ => {
                        // "keep_separate"
                        self.divergent_branch = None;
                        self.set_info_banner(format!(
                            "Kept offline branch on {} separate.",
                            notice.node_label
                        ));
                    }
                }
            }
            UiEvent::DiscussCardWithCos {
                card_id,
                is_approval,
            } => {
                let Some(brief) = self.format_cos_handoff_brief(&card_id, is_approval) else {
                    self.set_info_banner(format!("Inbox item '{card_id}' not found."));
                    return;
                };
                let proj_item = self.find_projection_item(&card_id).cloned();
                let project_slug = self.resolve_card_project_slug(&card_id);
                let sealed_hint = proj_item
                    .as_ref()
                    .is_some_and(|it| is_sealed_hint_metadata(&it.metadata));
                let boundary = if project_slug.is_some() {
                    self.classify_project_slug_boundary(project_slug.as_ref(), sealed_hint)
                } else if let Some(ref item) = proj_item {
                    // Fail closed on ANY unverified remote, swarm-scoped, or scope-tagged item
                    // identically to local notification redaction (`classify_item_boundary`).
                    self.classify_item_boundary(item)
                } else {
                    let legacy_has_unverified_scope = self
                        .inbox_cards
                        .iter()
                        .chain(self.board_cards.iter())
                        .find(|c| c.card_id == card_id.trim())
                        .is_some_and(|c| {
                            c.swarm_id
                                .as_ref()
                                .is_some_and(|s| !s.as_str().trim().is_empty())
                                || self.is_remote_peer_id(c.peer_id.as_ref())
                        });
                    if legacy_has_unverified_scope {
                        ProjectBoundaryResolution::UnknownProject
                    } else {
                        self.classify_project_slug_boundary(None, sealed_hint)
                    }
                };

                if let Some(slug) = project_slug.clone()
                    && let Some(cos) = self.project_cos(&slug).cloned()
                    && cos.enabled
                {
                    let (node_lbl, node_online) = self.cos_pinned_node_status(&cos);
                    let has_session = !cos.session_id.as_str().trim().is_empty();
                    if node_online && has_session {
                        // Strict Single-Voice Delegation: route directly to `cos.<slug>`.
                        self.open_project_workspace(
                            slug,
                            ProjectTab::Chat,
                            None,
                            Some(brief),
                            transport,
                        );
                        return;
                    }
                    // Strict Single-Voice: whenever an enabled Project CoS owns the route and its
                    // pinned node is offline (or session missing), ALWAYS block with a calm visible
                    // banner and NEVER fall back to Global CoS (for both Sealed AND Standard projects)!
                    if !node_online {
                        let label = node_lbl.unwrap_or_else(|| "remote node".to_owned());
                        if boundary.must_fail_closed() {
                            self.set_info_banner(format!(
                                "cos.{}'s pinned node ({label}) is offline, and Global Chief of Staff cannot view Sealed project items.",
                                slug.as_str()
                            ));
                        } else {
                            self.set_info_banner(format!(
                                "cos.{}'s pinned node ({label}) is offline. Reconnect {label} to discuss this project's items with cos.{}.",
                                slug.as_str(),
                                slug.as_str()
                            ));
                        }
                    } else {
                        self.set_info_banner(format!(
                            "cos.{}'s session is currently unavailable. Retry once cos.{} is ready.",
                            slug.as_str(),
                            slug.as_str()
                        ));
                    }
                    return;
                } else if boundary.must_fail_closed() {
                    // FAIL CLOSED: Sealed or unknown-boundary project MUST NEVER route to Global CoS!
                    match boundary {
                        ProjectBoundaryResolution::UnknownProject => {
                            let slug_lbl = project_slug
                                .as_ref()
                                .map(|s| s.as_str())
                                .unwrap_or("unknown");
                            self.set_info_banner(format!(
                                "Cannot verify privacy boundary for project '{slug_lbl}' (project metadata not loaded). Global Chief of Staff handoff is blocked to protect Sealed items."
                            ));
                        }
                        ProjectBoundaryResolution::Sealed => {
                            if let Some(slug) = project_slug.as_ref() {
                                self.set_info_banner(format!(
                                    "Global Chief of Staff cannot view Sealed project '{}' items. Enable cos.{} to discuss privately.",
                                    slug.as_str(),
                                    slug.as_str()
                                ));
                            } else {
                                self.set_info_banner(
                                    "Global Chief of Staff cannot view Sealed project items."
                                        .to_owned(),
                                );
                            }
                        }
                        ProjectBoundaryResolution::NoProject
                        | ProjectBoundaryResolution::KnownStandard => {}
                    }
                    return;
                }

                // Backwards-compatible fallback for Standard projects without cos.<slug> (or unassigned swarms).
                if self.pinned_session_loading() {
                    self.clear_pinned_loading();
                }
                let global_scope = ScopeId::from(MESH_COS_SCOPE_ID);
                self.save_active_cos_draft();
                self.active_project_slug = None;
                self.pending_focus_entry_id = None;
                self.loading_cos_target = None;
                self.save_active_session_to_cache();
                self.session_open_seq = self.session_open_seq.wrapping_add(1);
                self.remote_session_view = None;
                self.active_swarm_host_peer = None;
                if let Some(ua) = self.user_agent.clone() {
                    self.active_view = WebView::Transcript;
                    self.active_session_id = Some(ua.session_id.clone());
                    self.composer_text = brief;
                    self.bump_composer_text_version();
                    self.cos_drafts.remove(&global_scope);
                    self.pending_session_title = Some("Chief of Staff".to_owned());
                    self.session_loading = true;
                    let _ = self.dispatch_action(
                        WebAction::OpenSession {
                            session_id: ua.session_id,
                        },
                        transport,
                    );
                } else {
                    // Keep the Inbox visible and the source composer untouched.
                    self.active_view = WebView::Inbox;
                    self.set_info_banner(OPENING_COS_HANDOFF);
                    let _ = self.request_user_agent_init(
                        "local".to_owned(),
                        Some(self.model_config.clone()),
                        CosInitPurpose::Handoff(brief),
                        transport,
                    );
                }
            }
            UiEvent::ToggleRetiredWorkers {
                swarm_id,
                host_peer,
            } => {
                let key = self.resolve_swarm_key(&SwarmId::from(swarm_id), host_peer);
                if !self.show_retired_workers.remove(&key) {
                    self.show_retired_workers.insert(key);
                }
            }
            UiEvent::LoadMoreBoard => {
                self.board_visible_limit = self
                    .board_visible_limit
                    .saturating_add(DEFAULT_BOARD_VISIBLE_LIMIT);
            }
            UiEvent::ToggleReflections => {
                self.show_reflections = !self.show_reflections;
            }
            UiEvent::ToggleAgentsRetired => {
                self.agents_show_retired = !self.agents_show_retired;
            }
            UiEvent::SetAgentsFilter { query } => {
                self.agents_filter = query;
            }
            UiEvent::SetAgentsStatusFilter { status } => {
                let normalized = status.trim().to_ascii_lowercase();
                self.agents_status_filter = if normalized.is_empty() {
                    "all".to_owned()
                } else {
                    normalized
                };
            }
            UiEvent::SetBoardUrgent { urgent } => {
                self.board_urgent = urgent;
            }
            UiEvent::SetModelPopoverOpen { open } => {
                self.model_popover_open = open;
            }
            UiEvent::DismissCompletedTasks => {
                for task in &self.tasks {
                    if task.state != TaskState::Running {
                        self.dismissed_task_ids.insert(task.id.as_str().to_owned());
                    }
                }
            }
            UiEvent::SetTasksFilter { filter } => {
                let normalized = filter.trim().to_ascii_lowercase();
                self.tasks_filter = if normalized.is_empty() {
                    "all".to_owned()
                } else {
                    normalized
                };
            }
            UiEvent::ToggleTaskLog { task_id } => {
                let trimmed = task_id.trim();
                if !trimmed.is_empty() && !self.expanded_task_log_ids.remove(trimmed) {
                    self.expanded_task_log_ids.insert(trimmed.to_owned());
                }
            }
            UiEvent::OpenFileRef { uri, title } => {
                self.handle_open_file_ref(uri, title, transport);
                self.dirty_mask |= DIRTY_SHELL | DIRTY_WORKSPACE;
            }
            UiEvent::OpenArtifactCard {
                card_id,
                scope_id,
                item_idx,
            } => {
                let tab_index = item_idx.unwrap_or(0);
                self.open_artifact_card_in_drawer(
                    card_id,
                    scope_id,
                    tab_index,
                    None,
                    None,
                    (None, None),
                    transport,
                );
                self.dirty_mask |= DIRTY_SHELL | DIRTY_WORKSPACE;
            }
            UiEvent::CloseArtifactDrawer => {
                self.bump_drawer_request_gen();
                self.artifact_drawer.close();
                self.dirty_mask |= DIRTY_SHELL | DIRTY_WORKSPACE;
            }
            UiEvent::SelectArtifactTab { index } => {
                self.handle_select_artifact_tab(index, transport);
                self.dirty_mask |= DIRTY_SHELL | DIRTY_WORKSPACE;
            }
            UiEvent::SetArtifactPreviewMode { mode } => {
                self.artifact_drawer.mode = ArtifactPreviewMode::parse_str(&mode);
                self.refresh_artifact_tab_preview_urls();
                self.dirty_mask |= DIRTY_SHELL | DIRTY_WORKSPACE;
            }
            UiEvent::SetBoardArtifactFilter { filter } => {
                self.board_artifact_filter = ArtifactBoardFilter::parse_str(&filter);
                self.dirty_mask |= DIRTY_WORKSPACE;
            }
            UiEvent::DisconnectRendezvous => {
                self.rendezvous_pairing = None;
                self.active_modal = ActiveModal::None;
                self.set_info_banner("Zero-Knowledge Rendezvous pairing cleared.");
            }
            UiEvent::ConnectionChanged { status } => {
                let was_reconnecting = matches!(
                    self.connection,
                    ConnectionStatus::Reconnecting { .. } | ConnectionStatus::Disconnected { .. }
                );
                match &status {
                    ConnectionStatus::Reconnecting { attempt } => {
                        self.record_diagnostic_error(
                            "transport",
                            None,
                            format!("Connection lost; reconnecting (attempt {attempt})"),
                        );
                    }
                    ConnectionStatus::Disconnected { reason } => {
                        self.record_diagnostic_error(
                            "transport",
                            None,
                            format!("Disconnected: {reason}"),
                        );
                    }
                    ConnectionStatus::Connected | ConnectionStatus::Connecting => {}
                }
                self.connection = status.clone();
                if matches!(
                    status,
                    ConnectionStatus::Disconnected { .. } | ConnectionStatus::Reconnecting { .. }
                ) {
                    self.initial_remote_gateway_refreshed = false;
                    self.global_subscribed = false;
                    self.needs_resubscribe = true;
                    self.subscribed_scopes.clear();
                    self.on_local_disconnect();
                }
                if matches!(status, ConnectionStatus::Connected)
                    && (was_reconnecting || self.needs_resubscribe)
                {
                    self.initial_remote_gateway_refreshed = false;
                    self.needs_resubscribe = false;
                    self.resubscribe_after_reconnect(transport);
                }
            }
            UiEvent::SelectAgentNode { node_id, tab } => {
                let effective = self.effective_agent_nodes();
                let resolved_tab = tab.unwrap_or(AgentTab::Chat);
                self.active_agent_id = Some(node_id.clone());
                self.active_agent_tab = resolved_tab;
                if let Some(node) = effective.get(&node_id).cloned() {
                    self.active_project_slug = node.project.clone();
                    if let Some(board) = &node.board {
                        let swarm_id = SwarmId::from(board.board_scope_id.as_str());
                        self.active_swarm_id = Some(swarm_id.clone());
                        if resolved_tab == AgentTab::Board {
                            self.active_view = WebView::Swarm;
                            self.swarm_tab = SwarmTab::Board;
                            let _ = self.dispatch_action(
                                WebAction::ListBoard {
                                    swarm_id,
                                    since_seq: 0,
                                },
                                transport,
                            );
                        } else {
                            self.active_view = WebView::Transcript;
                            self.swarm_tab = SwarmTab::Chat;
                        }
                    } else {
                        self.active_view = WebView::Transcript;
                    }
                    self.active_session_id = Some(node.session_id.clone());
                    let _ = self.dispatch_action(
                        WebAction::OpenSession {
                            session_id: node.session_id,
                        },
                        transport,
                    );
                } else {
                    self.active_view = WebView::Transcript;
                    self.set_info_banner(format!(
                        "Selected agent '{}'; refreshing AgentTree…",
                        node_id.as_str()
                    ));
                    let _ =
                        self.dispatch_action(WebAction::AgentTree { swarm_id: None }, transport);
                }
            }
            UiEvent::ToggleAgentNodeCollapsed { node_id } => {
                if !self.collapsed_agent_nodes.remove(&node_id) {
                    self.collapsed_agent_nodes.insert(node_id);
                }
            }
            UiEvent::SendToAgent {
                target,
                prompt,
                mode,
                wait,
            } => {
                if self.guard_remote_mutation() {
                    return;
                }
                let clean_target = target.trim();
                let clean_prompt = prompt.trim();
                if clean_target.is_empty() || clean_prompt.is_empty() {
                    self.set_info_banner("Usage: /send <target> [--no-wait] <message>");
                    return;
                }
                let clean_mode = mode.and_then(|m| {
                    let t = m.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_owned())
                    }
                });
                let _ = self.dispatch_action(
                    WebAction::SendToAgent {
                        target: clean_target.to_owned(),
                        prompt: clean_prompt.to_owned(),
                        mode: clean_mode,
                        wait,
                    },
                    transport,
                );
            }
            UiEvent::SpawnAgentNode {
                parent,
                name,
                project,
                workspace_mode,
                skills,
                has_memory,
                privacy,
                model,
                brief,
                persistent,
                new_board,
            } => {
                if self.guard_remote_mutation() {
                    self.active_modal = ActiveModal::None;
                    return;
                }
                let clean_name = name.trim();
                if clean_name.is_empty() {
                    self.set_info_banner("Agent name is required.");
                    return;
                }
                let clean_parent = parent.and_then(|p| {
                    let t = p.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_owned())
                    }
                });
                let clean_skills = normalize_skill_tags(&skills);
                let clean_model = model.and_then(|m| {
                    let t = m.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_owned())
                    }
                });
                let clean_brief = brief.and_then(|b| {
                    let t = b.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_owned())
                    }
                });
                self.active_modal = ActiveModal::None;
                self.modal_project_slug = None;
                self.spawn_agent_modal = SpawnAgentModalState::default();
                let _ = self.dispatch_action(
                    WebAction::SpawnAgentNode {
                        parent: clean_parent,
                        name: clean_name.to_owned(),
                        project,
                        workspace_mode,
                        skills: clean_skills,
                        has_memory,
                        privacy,
                        model: clean_model,
                        brief: clean_brief,
                        persistent,
                        new_board,
                    },
                    transport,
                );
            }
            UiEvent::RequestAgentDigest { target, project } => {
                let clean_target = target.and_then(|t| {
                    let s = t.trim();
                    if s.is_empty() {
                        None
                    } else {
                        Some(s.to_owned())
                    }
                });
                let _ = self.dispatch_action(
                    WebAction::RequestAgentDigest {
                        target: clean_target,
                        project,
                    },
                    transport,
                );
            }
            UiEvent::UpdateSpawnAgentModal { form } => {
                self.spawn_agent_modal = form;
            }
        }
    }

    /// Translate a semantic [`WebAction`] into one or more [`RpcRequest`] frames
    /// and enqueue them onto `transport`.
    pub fn dispatch_action<T: WebTransport>(
        &mut self,
        action: WebAction,
        transport: &mut T,
    ) -> Result<(), crate::transport::TransportError> {
        match action {
            WebAction::SendPrompt {
                session_id,
                text,
                mode,
            } => {
                let req = self.alloc_request(
                    "session.prompt",
                    json!({
                        "session_id": session_id,
                        "text": text,
                        "mode": mode,
                    }),
                    PendingRequest::Prompt,
                );
                transport.enqueue_request(req)?;
            }
            WebAction::CancelTurn { session_id } => {
                let req = self.alloc_request(
                    "session.cancel",
                    json!({ "session_id": session_id }),
                    PendingRequest::Cancel,
                );
                transport.enqueue_request(req)?;
            }
            WebAction::ListSessions => {
                let req =
                    self.alloc_request("session.list", json!({}), PendingRequest::SessionList);
                transport.enqueue_request(req)?;
            }
            WebAction::CreateSession {
                workspace_path,
                title,
            } => {
                let mut params = json!({ "workspace_path": workspace_path });
                if let Some(t) = title
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("title".to_owned(), Value::String(t));
                }
                let req =
                    self.alloc_request("session.create", params, PendingRequest::SessionCreate);
                transport.enqueue_request(req)?;
            }
            WebAction::OpenSession { session_id } => {
                let req_seq = self.session_open_seq;
                let open_req = self.alloc_request(
                    "session.open",
                    json!({
                        "session_id": session_id,
                        "tail_limit": SESSION_OPEN_TAIL_LIMIT,
                        "include_active_branch": false,
                    }),
                    PendingRequest::SessionOpen {
                        session_id: session_id.clone(),
                        req_seq,
                        is_prefetch: false,
                        is_prepend: false,
                    },
                );
                transport.enqueue_request(open_req)?;
                let scope = EventScope::Session(session_id);
                let after_seq = self.after_seq(&scope);
                let sub_params = if after_seq > 0 {
                    json!({ "scope": scope, "after_seq": after_seq, "replace_session": true })
                } else {
                    json!({ "scope": scope, "replace_session": true })
                };
                self.subscribed_scopes
                    .retain(|s| !matches!(s, EventScope::Session(_)));
                self.subscribed_scopes.insert(scope.clone());
                let sub_req = self.alloc_request(
                    "events.subscribe",
                    sub_params,
                    PendingRequest::Subscribe(scope),
                );
                transport.enqueue_request(sub_req)?;
            }
            WebAction::PrefetchSession { session_id } => {
                let req_seq = self.session_open_seq;
                let open_req = self.alloc_request(
                    "session.open",
                    json!({
                        "session_id": session_id,
                        "tail_limit": SESSION_OPEN_TAIL_LIMIT,
                        "include_active_branch": false,
                    }),
                    PendingRequest::SessionOpen {
                        session_id,
                        req_seq,
                        is_prefetch: true,
                        is_prepend: false,
                    },
                );
                transport.enqueue_request(open_req)?;
            }
            WebAction::LoadOlderEntries {
                session_id,
                before_entry_id,
            } => {
                let req_seq = self.session_open_seq;
                let open_req = self.alloc_request(
                    "session.open",
                    json!({
                        "session_id": session_id,
                        "tail_limit": SESSION_OPEN_TAIL_LIMIT,
                        "before_entry_id": before_entry_id,
                        "include_active_branch": false,
                    }),
                    PendingRequest::SessionOpen {
                        session_id,
                        req_seq,
                        is_prefetch: false,
                        is_prepend: true,
                    },
                );
                transport.enqueue_request(open_req)?;
            }
            WebAction::OpenTree { session_id } => {
                let req_seq = self.session_open_seq;
                let req = self.alloc_request(
                    "session.tree",
                    json!({ "session_id": session_id }),
                    PendingRequest::SessionTree {
                        session_id,
                        req_seq,
                    },
                );
                transport.enqueue_request(req)?;
            }
            WebAction::SwitchBranch {
                session_id,
                target_id,
                summary,
            } => {
                let mut params = json!({
                    "session_id": session_id,
                    "target_id": target_id,
                });
                if let Some(sum) = summary
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("summary".to_owned(), Value::String(sum));
                }
                let req = self.alloc_request(
                    "session.switch_branch",
                    params,
                    PendingRequest::SwitchBranch {
                        session_id,
                        target_id,
                    },
                );
                transport.enqueue_request(req)?;
            }
            WebAction::CompactSession { session_id, focus } => {
                let mut params = json!({ "session_id": session_id });
                if let Some(f) = focus
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("focus".to_owned(), Value::String(f));
                }
                let req = self.alloc_request("session.compact", params, PendingRequest::Compact);
                transport.enqueue_request(req)?;
            }
            WebAction::SetModel { session_id, model } => {
                let req = self.alloc_request(
                    "session.set_model",
                    json!({ "session_id": session_id, "model": model }),
                    PendingRequest::SetModel,
                );
                transport.enqueue_request(req)?;
            }
            WebAction::SetTools {
                session_id,
                google_search,
                url_context,
                code_execution,
                persistent_mode,
            } => {
                let mut params = json!({ "session_id": session_id });
                if let Some(obj) = params.as_object_mut() {
                    if let Some(v) = google_search {
                        obj.insert("google_search".to_owned(), Value::Bool(v));
                    }
                    if let Some(v) = url_context {
                        obj.insert("url_context".to_owned(), Value::Bool(v));
                    }
                    if let Some(v) = code_execution {
                        obj.insert("code_execution".to_owned(), Value::Bool(v));
                    }
                    if let Some(v) = persistent_mode {
                        obj.insert("persistent_mode".to_owned(), Value::Bool(v));
                    }
                }
                let req = self.alloc_request("session.set_tools", params, PendingRequest::SetTools);
                transport.enqueue_request(req)?;
            }
            WebAction::ListModels => {
                let req = self.alloc_request("models.list", json!({}), PendingRequest::ModelsList);
                transport.enqueue_request(req)?;
            }
            WebAction::ListProjects => {
                let req =
                    self.alloc_request("project.list", json!({}), PendingRequest::ProjectList);
                transport.enqueue_request(req)?;
            }
            WebAction::UserAgentStatus => {
                let req = self.alloc_request(
                    "user_agent.status",
                    json!({}),
                    PendingRequest::UserAgentStatus,
                );
                transport.enqueue_request(req)?;
            }
            WebAction::UserAgentInit { server_id, model } => {
                self.request_user_agent_init(server_id, model, CosInitPurpose::Launch, transport)?;
            }
            WebAction::ListCos { include_disabled } => {
                let req = self.alloc_request(
                    "cos.list",
                    json!({ "include_disabled": include_disabled }),
                    PendingRequest::CosList,
                );
                transport.enqueue_request(req)?;
            }
            WebAction::EnableCos { project, boundary } => {
                let mut params = json!({ "project": project });
                if let Some(b) = boundary
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("boundary".to_owned(), json!(b));
                }
                let req =
                    self.alloc_request("cos.enable", params, PendingRequest::CosEnable { project });
                transport.enqueue_request(req)?;
            }
            WebAction::DisableCos { project } => {
                let req = self.alloc_request(
                    "cos.disable",
                    json!({ "project": project }),
                    PendingRequest::CosDisable { project },
                );
                transport.enqueue_request(req)?;
            }
            WebAction::CosStatus { cos_id, project } => {
                let target = cos_id
                    .clone()
                    .or_else(|| {
                        project
                            .as_ref()
                            .map(|p| ScopeId::from(format!("cos.{}", p.as_str())))
                    })
                    .unwrap_or_else(|| ScopeId::from(MESH_COS_SCOPE_ID));
                let mut params = json!({});
                if let Some(obj) = params.as_object_mut() {
                    if let Some(cid) = cos_id {
                        obj.insert("cos_id".to_owned(), json!(cid));
                    }
                    if let Some(p) = project {
                        obj.insert("project".to_owned(), json!(p));
                    }
                }
                let req =
                    self.alloc_request("cos.status", params, PendingRequest::CosStatus { target });
                transport.enqueue_request(req)?;
            }
            WebAction::ListSwarms => {
                let req = self.alloc_request("swarm.list", json!({}), PendingRequest::SwarmList);
                transport.enqueue_request(req)?;
            }
            WebAction::CreateSwarm {
                title,
                base_repo_path,
                swarm_id,
                project,
            } => {
                let mut params = json!({
                    "title": title,
                    "base_repo_path": base_repo_path,
                });
                if let Some(obj) = params.as_object_mut() {
                    if let Some(sw) = swarm_id {
                        obj.insert("swarm_id".to_owned(), json!(sw));
                    }
                    if let Some(proj) = project {
                        obj.insert("project".to_owned(), json!(proj));
                    }
                }
                let req = self.alloc_request("swarm.create", params, PendingRequest::SwarmCreate);
                transport.enqueue_request(req)?;
            }
            WebAction::OpenSwarm { swarm_id } => {
                self.switch_active_swarm(swarm_id.clone());
                let status_req = self.alloc_request(
                    "swarm.status",
                    json!({ "swarm_id": swarm_id }),
                    PendingRequest::SwarmStatus(swarm_id.clone()),
                );
                transport.enqueue_request(status_req)?;
                let since_seq = self.board_messages.last().map(|m| m.seq).unwrap_or(0);
                let list_req = self.alloc_request(
                    "board.list",
                    json!({ "swarm_id": swarm_id, "since_seq": since_seq }),
                    PendingRequest::BoardList {
                        swarm_id: swarm_id.clone(),
                        since_seq,
                    },
                );
                transport.enqueue_request(list_req)?;
                let scope = EventScope::Swarm(swarm_id);
                if self.subscribed_scopes.insert(scope.clone()) {
                    let after_seq = self.after_seq(&scope);
                    let sub_req = self.alloc_request(
                        "events.subscribe",
                        json!({ "scope": scope, "after_seq": after_seq }),
                        PendingRequest::Subscribe(scope),
                    );
                    transport.enqueue_request(sub_req)?;
                }
            }
            WebAction::ListBoard {
                swarm_id,
                since_seq,
            } => {
                let list_req = self.alloc_request(
                    "board.list",
                    json!({ "swarm_id": swarm_id, "since_seq": since_seq }),
                    PendingRequest::BoardList {
                        swarm_id,
                        since_seq,
                    },
                );
                transport.enqueue_request(list_req)?;
            }
            WebAction::TailBoard {
                swarm_id,
                since_seq,
            } => {
                let tail_req = self.alloc_request(
                    "board.tail",
                    json!({ "swarm_id": swarm_id, "since_seq": since_seq }),
                    PendingRequest::BoardTail(swarm_id),
                );
                transport.enqueue_request(tail_req)?;
            }
            WebAction::PostBoard {
                swarm_id,
                from,
                body,
                to,
                urgent,
            } => {
                let mut params = json!({
                    "swarm_id": swarm_id,
                    "from": from,
                    "body": body,
                    "urgent": urgent,
                });
                if !to.is_empty()
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("to".to_owned(), json!(to));
                }
                let req = self.alloc_request("board.post", params, PendingRequest::BoardPost);
                transport.enqueue_request(req)?;
            }
            WebAction::ListTasks { session_id } => {
                let params = match session_id {
                    Some(sid) => json!({ "session_id": sid }),
                    None => json!({}),
                };
                let req = self.alloc_request("task.list", params, PendingRequest::TaskList);
                transport.enqueue_request(req)?;
            }
            WebAction::KillTask { task_id } => {
                let req = self.alloc_request(
                    "task.kill",
                    json!({ "task_id": task_id }),
                    PendingRequest::TaskKill(task_id),
                );
                transport.enqueue_request(req)?;
            }
            WebAction::Subscribe { scope, after_seq } => {
                // Never double-subscribe `EventScope::Global` on the same WS connection (`WUI-P0-15`).
                if scope == EventScope::Global {
                    if self.global_subscribed {
                        return Ok(());
                    }
                    self.global_subscribed = true;
                    self.subscribed_scopes.insert(EventScope::Global);
                } else if matches!(scope, EventScope::Session(_)) {
                    self.subscribed_scopes
                        .retain(|s| !matches!(s, EventScope::Session(_)));
                    self.subscribed_scopes.insert(scope.clone());
                } else {
                    self.subscribed_scopes.insert(scope.clone());
                }
                let is_session = matches!(scope, EventScope::Session(_));
                let params = match (is_session, after_seq) {
                    (true, Some(seq)) => {
                        json!({ "scope": scope, "after_seq": seq, "replace_session": true })
                    }
                    (true, None) => json!({ "scope": scope, "replace_session": true }),
                    (false, Some(seq)) => json!({ "scope": scope, "after_seq": seq }),
                    (false, None) => json!({ "scope": scope }),
                };
                let req = self.alloc_request(
                    "events.subscribe",
                    params,
                    PendingRequest::Subscribe(scope),
                );
                transport.enqueue_request(req)?;
            }
            WebAction::RefreshGateway { refresh_remote } => {
                if self.direct_multi_peer_mode {
                    let peers: Vec<PeerId> = self.connected_direct_peers.keys().cloned().collect();
                    if peers.is_empty() {
                        let req = self.alloc_request(
                            "mesh.gateway.snapshot",
                            json!({ "refresh_remote": false }),
                            PendingRequest::GatewaySnapshot,
                        );
                        transport.enqueue_request(req)?;
                    } else {
                        for pid in peers {
                            let req = self.alloc_request(
                                "mesh.gateway.snapshot",
                                json!({ "refresh_remote": false }),
                                PendingRequest::GatewaySnapshot,
                            );
                            if let RpcId::Number(id) = req.id {
                                self.pending_request_targets.insert(id, pid);
                            }
                            transport.enqueue_request(req)?;
                        }
                    }
                } else {
                    let req = self.alloc_request(
                        "mesh.gateway.snapshot",
                        json!({ "refresh_remote": refresh_remote }),
                        PendingRequest::GatewaySnapshot,
                    );
                    transport.enqueue_request(req)?;
                }
            }
            WebAction::ListMeshPeers => {
                let req = self.alloc_request("mesh.list", json!({}), PendingRequest::MeshList);
                transport.enqueue_request(req)?;
            }
            WebAction::ProxyRemoteRpc {
                peer_id,
                method,
                params,
            } => {
                let target_session_id = params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .map(SessionId::from);
                let target_swarm_id = params
                    .get("swarm_id")
                    .and_then(Value::as_str)
                    .map(SwarmId::from);
                if self.direct_multi_peer_mode {
                    // Direct per-peer Noise_IK dispatch: NEVER wrap inside LocalOnly `mesh.gateway.proxy`.
                    let method_name = method.clone();
                    let req = self.alloc_request(
                        &method_name,
                        params,
                        PendingRequest::ProxyRemoteRpc {
                            peer_id: peer_id.clone(),
                            method,
                            target_session_id,
                            target_swarm_id,
                            req_seq: self.session_open_seq,
                        },
                    );
                    if let RpcId::Number(id) = req.id {
                        self.pending_request_targets.insert(id, peer_id);
                    }
                    transport.enqueue_request(req)?;
                } else {
                    let req = self.alloc_request(
                        "mesh.gateway.proxy",
                        json!({
                            "peer_id": peer_id,
                            "method": method,
                            "params": params,
                        }),
                        PendingRequest::ProxyRemoteRpc {
                            peer_id,
                            method,
                            target_session_id,
                            target_swarm_id,
                            req_seq: self.session_open_seq,
                        },
                    );
                    transport.enqueue_request(req)?;
                }
            }
            WebAction::RefreshInbox => {
                if self.direct_multi_peer_mode {
                    let peers: Vec<PeerId> = self.connected_direct_peers.keys().cloned().collect();
                    if peers.is_empty() {
                        let req = self.alloc_request(
                            "inbox.list",
                            json!({
                                "pending_only": false,
                                "include_remote": false,
                                "include_snoozed": true,
                                "include_resolved": true,
                            }),
                            PendingRequest::InboxList,
                        );
                        transport.enqueue_request(req)?;
                    } else {
                        for pid in peers {
                            let req = self.alloc_request(
                                "inbox.list",
                                json!({
                                    "pending_only": false,
                                    "include_remote": false,
                                    "include_snoozed": true,
                                    "include_resolved": true,
                                }),
                                PendingRequest::InboxList,
                            );
                            if let RpcId::Number(id) = req.id {
                                self.pending_request_targets.insert(id, pid);
                            }
                            transport.enqueue_request(req)?;
                        }
                    }
                } else {
                    let req = self.alloc_request(
                        "inbox.list",
                        json!({
                            "pending_only": false,
                            "include_remote": true,
                            "include_snoozed": true,
                            "include_resolved": true,
                        }),
                        PendingRequest::InboxList,
                    );
                    transport.enqueue_request(req)?;
                }
            }
            WebAction::ApproveInbox {
                approval_id,
                for_swarm,
                peer_id,
            } => {
                self.inbox_card_errors.remove(&approval_id);
                let mode = if for_swarm { "swarm" } else { "once" };
                let mut params = json!({
                    "approval_id": approval_id,
                    "mode": mode,
                });
                if !self.direct_multi_peer_mode
                    && let Some(peer) = peer_id.as_ref()
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert(
                        "peer_id".to_owned(),
                        Value::String(peer.as_str().to_owned()),
                    );
                }
                let req = self.alloc_request(
                    "inbox.approve",
                    params,
                    PendingRequest::InboxApprove { approval_id },
                );
                if self.direct_multi_peer_mode
                    && let RpcId::Number(id) = req.id
                    && let Some(pid) = peer_id.or_else(|| self.primary_direct_peer())
                {
                    self.pending_request_targets.insert(id, pid);
                }
                transport.enqueue_request(req)?;
            }
            WebAction::DenyInbox {
                approval_id,
                reason,
                peer_id,
            } => {
                self.inbox_card_errors.remove(&approval_id);
                let mut params = json!({ "approval_id": approval_id });
                if let Some(obj) = params.as_object_mut() {
                    if let Some(r) = reason {
                        obj.insert("reason".to_owned(), Value::String(r));
                    }
                    if !self.direct_multi_peer_mode
                        && let Some(peer) = peer_id.as_ref()
                    {
                        obj.insert(
                            "peer_id".to_owned(),
                            Value::String(peer.as_str().to_owned()),
                        );
                    }
                }
                let req = self.alloc_request(
                    "inbox.deny",
                    params,
                    PendingRequest::InboxDeny { approval_id },
                );
                if self.direct_multi_peer_mode
                    && let RpcId::Number(id) = req.id
                    && let Some(pid) = peer_id.or_else(|| self.primary_direct_peer())
                {
                    self.pending_request_targets.insert(id, pid);
                }
                transport.enqueue_request(req)?;
            }
            WebAction::PromoteSession {
                session_id,
                swarm_id,
                title,
                project,
            } => {
                let mut params = json!({
                    "session_id": session_id,
                    "swarm_id": swarm_id,
                });
                if let Some(t) = title
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("title".to_owned(), Value::String(t));
                }
                if let Some(p) = project
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("project".to_owned(), Value::String(p.as_str().to_owned()));
                }
                let req = self.alloc_request(
                    "session.promote",
                    params,
                    PendingRequest::PromoteSession {
                        session_id,
                        swarm_id,
                    },
                );
                transport.enqueue_request(req)?;
            }
            WebAction::FetchDiagnostics => {
                let daemon_req =
                    self.alloc_request("daemon.info", json!({}), PendingRequest::DaemonInfo);
                transport.enqueue_request(daemon_req)?;
                let mesh_req =
                    self.alloc_request("mesh.status", json!({}), PendingRequest::MeshStatus);
                transport.enqueue_request(mesh_req)?;
                let policy_req =
                    self.alloc_request("policy.get", json!({}), PendingRequest::PolicyGet);
                transport.enqueue_request(policy_req)?;
                let budget_req = self.alloc_request(
                    "mesh.budget.summary",
                    json!({}),
                    PendingRequest::MeshBudgetSummary,
                );
                transport.enqueue_request(budget_req)?;
            }
            WebAction::RespondCard {
                card_id,
                swarm_id,
                peer_id,
                choice,
                card_action: action,
                text,
                delegated_by,
            } => {
                self.inbox_card_errors.remove(&card_id);
                let mut params = json!({
                    "card_id": card_id,
                    "from": "user",
                });
                if let Some(obj) = params.as_object_mut() {
                    if let Some(sw) = &swarm_id {
                        obj.insert("swarm_id".to_owned(), json!(sw));
                    }
                    // SEC-10 anti-hop: in direct_multi_peer_mode, route via target_peer with ZERO
                    // forwarding `peer_id` parameter in the RPC payload.
                    if !self.direct_multi_peer_mode
                        && let Some(peer) = &peer_id
                    {
                        obj.insert("peer_id".to_owned(), json!(peer));
                    }
                    if let Some(c) = &choice {
                        obj.insert("selected_choice".to_owned(), Value::String(c.clone()));
                    }
                    if let Some(act) = &action {
                        obj.insert("action".to_owned(), Value::String(act.clone()));
                    }
                    if let Some(t) = &text {
                        obj.insert("answer".to_owned(), Value::String(t.clone()));
                        obj.insert("body".to_owned(), Value::String(t.clone()));
                    }
                    if let Some(del) = &delegated_by {
                        obj.insert("delegated_by".to_owned(), Value::String(del.clone()));
                    }
                }
                let method = if self.direct_multi_peer_mode {
                    "card.respond"
                } else {
                    "inbox.respond"
                };
                let req = self.alloc_request(
                    method,
                    params,
                    PendingRequest::RespondCard {
                        card_id,
                        swarm_id,
                        choice,
                        action,
                        text,
                        is_legacy_fallback: false,
                    },
                );
                if self.direct_multi_peer_mode
                    && let RpcId::Number(id) = req.id
                    && let Some(pid) = peer_id.or_else(|| self.primary_direct_peer())
                {
                    self.pending_request_targets.insert(id, pid);
                }
                transport.enqueue_request(req)?;
            }
            WebAction::TriageInbox {
                card_id,
                snoozed_until_ms,
                wake_on_activity,
                peer_id,
            } => {
                self.inbox_card_errors.remove(&card_id);
                let mut params = json!({
                    "card_id": card_id,
                    "snoozed_until_ms": snoozed_until_ms,
                    "wake_on_activity": wake_on_activity,
                    "actor": "user",
                });
                if !self.direct_multi_peer_mode
                    && let Some(peer) = peer_id.as_ref()
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("peer_id".to_owned(), json!(peer));
                }
                let req = self.alloc_request(
                    "inbox.triage",
                    params,
                    PendingRequest::TriageInbox {
                        card_id,
                        snoozed_until_ms,
                        wake_on_activity,
                    },
                );
                if self.direct_multi_peer_mode
                    && let RpcId::Number(id) = req.id
                    && let Some(pid) = peer_id.or_else(|| self.primary_direct_peer())
                {
                    self.pending_request_targets.insert(id, pid);
                }
                transport.enqueue_request(req)?;
            }
            WebAction::ListAgents { swarm_id } => {
                let scoped = swarm_id.is_some();
                let mut params = json!({});
                if let Some(sw) = swarm_id
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("swarm_id".to_owned(), json!(sw));
                }
                let req =
                    self.alloc_request("agent.list", params, PendingRequest::AgentList { scoped });
                transport.enqueue_request(req)?;
            }
            WebAction::AgentTree { swarm_id } => {
                let scoped = swarm_id.is_some();
                let mut params = json!({});
                if let Some(sw) = swarm_id
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("swarm_id".to_owned(), json!(sw));
                }
                let req =
                    self.alloc_request("agent.tree", params, PendingRequest::AgentTree { scoped });
                transport.enqueue_request(req)?;
            }
            WebAction::SpawnAgent {
                kind,
                name,
                swarm_id,
                workspace_path,
                workspace_mode,
                skills,
                title,
            } => {
                let mut params = json!({
                    "kind": kind,
                });
                if let Some(obj) = params.as_object_mut() {
                    if !workspace_path.is_empty() {
                        obj.insert(
                            "workspace_path".to_owned(),
                            Value::String(workspace_path.clone()),
                        );
                    }
                    if let Some(n) = name {
                        obj.insert("name".to_owned(), Value::String(n));
                    }
                    if let Some(sw) = swarm_id {
                        obj.insert("swarm_id".to_owned(), json!(sw));
                    }
                    if let Some(mode) = workspace_mode {
                        obj.insert("workspace_mode".to_owned(), json!(mode));
                    }
                    if !skills.is_empty() {
                        obj.insert("skills".to_owned(), json!(skills));
                    }
                    if let Some(t) = &title {
                        obj.insert("title".to_owned(), Value::String(t.clone()));
                    }
                }
                let req = self.alloc_request(
                    "agent.spawn",
                    params,
                    PendingRequest::AgentSpawn {
                        kind,
                        workspace_path,
                        title,
                    },
                );
                transport.enqueue_request(req)?;
            }
            WebAction::SendToAgent {
                target,
                prompt,
                mode,
                wait,
            } => {
                let mut params = json!({
                    "target": target,
                    "prompt": prompt,
                    "wait": wait,
                });
                if let Some(m) = mode
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("mode".to_owned(), Value::String(m));
                }
                let req =
                    self.alloc_request("agent.send", params, PendingRequest::AgentSend { target });
                transport.enqueue_request(req)?;
            }
            WebAction::SpawnAgentNode {
                parent,
                name,
                project,
                workspace_mode,
                skills,
                has_memory,
                privacy,
                model,
                brief,
                persistent,
                new_board,
            } => {
                let mut params = json!({
                    "name": name,
                    "workspace_mode": workspace_mode,
                    "has_memory": has_memory,
                    "privacy": privacy,
                    "persistent": persistent,
                    "new_board": new_board,
                });
                if let Some(obj) = params.as_object_mut() {
                    if let Some(p) = parent {
                        obj.insert("parent".to_owned(), Value::String(p));
                    }
                    if let Some(proj) = project {
                        obj.insert("project".to_owned(), json!(proj));
                    }
                    if !skills.is_empty() {
                        obj.insert("skills".to_owned(), json!(skills));
                    }
                    if let Some(m) = model {
                        obj.insert("model".to_owned(), Value::String(m));
                    }
                    if let Some(b) = brief {
                        obj.insert("brief".to_owned(), Value::String(b));
                    }
                }
                let req = self.alloc_request(
                    "agent.spawn",
                    params,
                    PendingRequest::AgentSpawn {
                        kind: AgentKind::Solo,
                        workspace_path: String::new(),
                        title: Some(name),
                    },
                );
                transport.enqueue_request(req)?;
            }
            WebAction::RequestAgentDigest { target, project } => {
                let mut params = json!({});
                if let Some(obj) = params.as_object_mut() {
                    if let Some(ref t) = target {
                        obj.insert("target".to_owned(), Value::String(t.clone()));
                    }
                    if let Some(proj) = project {
                        obj.insert("project".to_owned(), json!(proj));
                    }
                }
                let req = self.alloc_request(
                    "agent.digest",
                    params,
                    PendingRequest::AgentDigest { target },
                );
                transport.enqueue_request(req)?;
            }
        }
        Ok(())
    }

    /// Re-subscribe to active session and swarm scopes using tracked `after_seq` (`PR-05`).
    /// When reconnecting while a session was busy, also refresh `session.open` so a turn that
    /// completed during the disconnect never leaves a stuck spinner (#242).
    pub fn resubscribe_after_reconnect<T: WebTransport>(&mut self, transport: &mut T) {
        if std::mem::take(&mut self.needs_cos_status) {
            let _ = self.dispatch_action(WebAction::UserAgentStatus, transport);
        }
        if self.remote_session_view.is_none() {
            if let Some(session_id) = self.active_session_id.clone() {
                let scope = EventScope::Session(session_id.clone());
                let after_seq = Some(self.after_seq(&scope));
                let _ = self.dispatch_action(WebAction::Subscribe { scope, after_seq }, transport);
                if self.is_session_busy() {
                    let req_seq = self.session_open_seq;
                    let open_req = self.alloc_request(
                        "session.open",
                        json!({
                            "session_id": session_id,
                            "tail_limit": SESSION_OPEN_TAIL_LIMIT,
                            "include_active_branch": false,
                        }),
                        PendingRequest::SessionOpen {
                            session_id,
                            req_seq,
                            is_prefetch: false,
                            is_prepend: false,
                        },
                    );
                    let _ = transport.enqueue_request(open_req);
                }
            } else {
                let _ = self.dispatch_action(WebAction::ListSessions, transport);
            }
        }
        if let Some(key) = self.active_swarm_key().filter(|k| k.host_peer.is_none()) {
            let scope = EventScope::Swarm(key.swarm_id);
            let after_seq = Some(self.after_seq(&scope));
            let _ = self.dispatch_action(WebAction::Subscribe { scope, after_seq }, transport);
        }
        let global_after = self.after_seq(&EventScope::Global);
        let _ = self.dispatch_action(
            WebAction::Subscribe {
                scope: EventScope::Global,
                after_seq: Some(global_after),
            },
            transport,
        );
        let _ = self.dispatch_action(WebAction::ListSwarms, transport);
        let info_req = self.alloc_request("daemon.info", json!({}), PendingRequest::DaemonInfo);
        let _ = transport.enqueue_request(info_req);
    }

    /// Returns `true` when `id` corresponds to an in-flight `inbox.list` RPC request.
    pub(crate) fn is_pending_inbox_list(&self, id: &RpcId) -> bool {
        matches!(
            self.pending_requests.get(id),
            Some(PendingRequest::InboxList)
        )
    }

    /// Apply a decoded [`ServerFrame`] (either an `RpcResponse` or a sequenced
    /// `EventEnvelope`). Returns `true` when the frame was processed and `false`
    /// when a duplicate or out-of-order event sequence was safely ignored (`PR-05`).
    pub fn apply_server_frame(&mut self, frame: ServerFrame) -> bool {
        match frame {
            ServerFrame::Response(resp) => {
                self.apply_rpc_response(resp);
                true
            }
            ServerFrame::Event(env) => self.apply_event_envelope(*env),
        }
    }

    /// Apply one sequenced [`EventEnvelope`], deduplicating strictly by `(scope, seq)` (`PR-05`).
    pub fn apply_event_envelope(&mut self, env: EventEnvelope) -> bool {
        // Handle `SnapshotCatchUp` BEFORE `env.seq <= last` deduplication so daemon restarts
        // (which reset sequence numbers to lower values) and lag recovery ALWAYS apply cleanly.
        if let DaemonEvent::SnapshotCatchUp {
            scope,
            latest_seq,
            snapshot,
        } = env.event
        {
            if env.scope != scope && env.seq > 0 {
                self.last_seq_by_scope.insert(env.scope, env.seq);
            }
            self.last_seq_by_scope.insert(scope.clone(), latest_seq);
            match scope {
                EventScope::Session(sid) => {
                    if self.active_session_id.is_none() || self.is_active_session(&sid) {
                        self.apply_session_open_payload(sid.clone(), &snapshot);
                        self.last_seq_by_scope
                            .insert(EventScope::Session(sid), latest_seq);
                        self.bump_transcript_version();
                        self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                    } else {
                        self.cache_session_open_payload_inner(
                            sid.clone(),
                            &snapshot,
                            None,
                            Some(latest_seq),
                        );
                        self.last_seq_by_scope
                            .insert(EventScope::Session(sid), latest_seq);
                    }
                }
                EventScope::Swarm(sw) => {
                    let local_key = SwarmKey::local(sw.clone());
                    self.apply_swarm_status_payload(sw.clone(), &snapshot);
                    self.apply_board_tail_payload(sw.clone(), &snapshot);
                    self.last_seq_by_scope
                        .insert(EventScope::Swarm(sw), latest_seq);
                    self.dirty_mask |= DIRTY_SIDEBAR;
                    if self.active_swarm_key().as_ref() == Some(&local_key)
                        && self.active_view == WebView::Swarm
                    {
                        self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                    }
                }
                EventScope::Global | EventScope::Scope(_) => {}
            }
            return true;
        }

        if env.seq > 0 {
            let last = self.after_seq(&env.scope);
            if env.seq <= last {
                return false;
            }
            self.last_seq_by_scope.insert(env.scope.clone(), env.seq);
        }

        match env.event {
            DaemonEvent::TurnStarted { session_id, .. } => {
                if self.is_active_session(&session_id) {
                    self.session_state = SessionState::Streaming;
                    let _ = self.ensure_streaming_turn();
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_STREAM_TAIL | DIRTY_COMPOSER;
                }
            }
            DaemonEvent::ThoughtDelta { session_id, delta } => {
                if self.is_active_session(&session_id) {
                    let state_changed = self.session_state != SessionState::Streaming;
                    self.session_state = SessionState::Streaming;
                    self.push_hot_patch(
                        crate::model::UiHotPatchKind::AssistantThought,
                        session_id.as_str(),
                        &delta,
                    );
                    let turn = self.ensure_streaming_turn();
                    if let Some(thought) = &mut turn.thought {
                        thought.text.push_str(&delta);
                    } else {
                        turn.thought = Some(ThoughtBlockState {
                            text: delta,
                            collapsed: false,
                            user_toggled: false,
                        });
                    }
                    if state_changed {
                        self.dirty_mask |= DIRTY_HEADER | DIRTY_COMPOSER;
                    }
                    if self.show_trace {
                        self.bump_transcript_version();
                        self.dirty_mask |= DIRTY_STREAM_TAIL;
                    }
                }
            }
            DaemonEvent::TurnTextDelta { session_id, delta } => {
                if self.is_active_session(&session_id) {
                    let state_changed = self.session_state != SessionState::Streaming;
                    self.session_state = SessionState::Streaming;
                    self.push_hot_patch(
                        crate::model::UiHotPatchKind::AssistantText,
                        session_id.as_str(),
                        &delta,
                    );
                    let turn = self.ensure_streaming_turn();
                    turn.text.push_str(&delta);
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_STREAM_TAIL;
                    if state_changed {
                        self.dirty_mask |= DIRTY_HEADER | DIRTY_COMPOSER;
                    }
                }
            }
            DaemonEvent::TurnCompleted {
                session_id,
                entry_id,
                usage,
            } => {
                if self.is_active_session(&session_id) {
                    if self.rendered_entry_ids.insert(entry_id.clone()) {
                        if let Some(u) = usage {
                            self.total_usage = self.total_usage.saturating_add(u);
                        }
                        if let Some(WebTranscriptItem::AssistantTurn(turn)) = self
                            .transcript
                            .iter_mut()
                            .rev()
                            .find(|item| matches!(item, WebTranscriptItem::AssistantTurn(t) if t.streaming))
                        {
                            turn.streaming = false;
                            turn.id = Some(entry_id);
                            turn.usage = usage;
                            if let Some(thought) = &mut turn.thought
                                && !thought.user_toggled
                            {
                                thought.collapsed = true;
                            }
                        }
                    }
                    self.clear_active_turn_indicators();
                    self.bump_transcript_version();
                    self.dirty_mask |=
                        DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_SIDEBAR | DIRTY_COMPOSER;
                }
            }
            DaemonEvent::TurnError {
                session_id,
                message,
            } => {
                self.record_diagnostic_error("turn.error", None, message.clone());
                self.dirty_mask |= DIRTY_DIAGNOSTICS | DIRTY_SIDEBAR;
                if self.is_active_session(&session_id) {
                    self.clear_active_turn_indicators();
                    self.auto_collapse_previous_successful_bash_blocks();
                    self.transcript
                        .push(WebTranscriptItem::TurnError { message });
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                }
            }
            DaemonEvent::ToolStarted { session_id, call } => {
                if self.is_active_session(&session_id) {
                    self.session_state = SessionState::RunningTool;
                    self.push_tool_started(call);
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                }
            }
            DaemonEvent::BashOutputChunk {
                session_id,
                call_id,
                task_id,
                channel,
                chunk,
            } => {
                if self.is_active_session(&session_id) {
                    let patch_kind = match channel {
                        StreamChannel::Stdout => crate::model::UiHotPatchKind::BashStdout,
                        StreamChannel::Stderr => crate::model::UiHotPatchKind::BashStderr,
                    };
                    self.push_hot_patch(patch_kind, &call_id, &chunk);
                    if let Some(block) = self.find_bash_block_mut(&call_id) {
                        if task_id.is_some() {
                            block.task_id = task_id;
                        }
                        match channel {
                            StreamChannel::Stdout => block.stdout.push_str(&chunk),
                            StreamChannel::Stderr => block.stderr.push_str(&chunk),
                        }
                    } else {
                        self.auto_collapse_previous_successful_bash_blocks();
                        let mut block = BashBlockView {
                            call_id,
                            task_id,
                            command: String::new(),
                            cwd: None,
                            stdout: String::new(),
                            stderr: String::new(),
                            output_summary: None,
                            collapsed: false,
                            user_toggled: false,
                            running: true,
                            exit_code: None,
                            is_error: false,
                            skipped: false,
                            spilled_log_path: None,
                        };
                        match channel {
                            StreamChannel::Stdout => block.stdout.push_str(&chunk),
                            StreamChannel::Stderr => block.stderr.push_str(&chunk),
                        }
                        self.transcript.push(WebTranscriptItem::BashBlock(block));
                    }
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_STREAM_TAIL;
                }
            }
            DaemonEvent::ToolCompleted { session_id, result } => {
                if self.is_active_session(&session_id) {
                    self.apply_tool_completed(result);
                    let still_running_tool = self.transcript.iter().any(
                        |item| matches!(item, WebTranscriptItem::BashBlock(block) if block.running),
                    );
                    if self.session_state == SessionState::RunningTool && !still_running_tool {
                        self.session_state = SessionState::Streaming;
                    }
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                }
            }
            DaemonEvent::SessionStateChanged { session_id, state } => {
                let is_active = self.is_active_session(&session_id);
                if is_active {
                    if matches!(state, SessionState::Idle | SessionState::Waiting) {
                        self.clear_active_turn_indicators();
                        self.session_state = state;
                        self.bump_transcript_version();
                        self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                    } else {
                        self.session_state = state;
                        self.dirty_mask |= DIRTY_HEADER | DIRTY_COMPOSER;
                    }
                }
                for summary in &mut self.sessions {
                    if summary.session_id == session_id {
                        summary.state = state;
                    }
                }
                self.dirty_mask |= DIRTY_SIDEBAR;
            }
            DaemonEvent::SessionEntryAppended { session_id, entry } => {
                if self.is_active_session(&session_id) {
                    self.ingest_session_entry(entry);
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                }
            }
            DaemonEvent::BranchSwitched {
                session_id,
                new_head_id,
                ..
            } => {
                let is_active = self.is_active_session(&session_id);
                self.handle_branch_switch_update(session_id, new_head_id);
                if is_active {
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER;
                    if self.active_modal == ActiveModal::Branches {
                        self.dirty_mask |= DIRTY_MODAL;
                    }
                }
            }
            DaemonEvent::BoardPosted { message } => {
                let local_key = SwarmKey::local(message.swarm_id.clone());
                if (!self.swarms.iter().any(|s| s.key() == local_key)
                    || !self.swarm_rosters.contains_key(&local_key))
                    && !self
                        .pending_followups
                        .iter()
                        .any(|a| matches!(a, WebAction::ListSwarms))
                {
                    self.pending_followups.push(WebAction::ListSwarms);
                }
                // WUI-P1-06: NEVER mutate `self.active_swarm_id` from a background `BoardPosted` event!
                let is_viewing_board = self.active_view == WebView::Swarm
                    && self.swarm_tab == SwarmTab::Board
                    && self.active_swarm_key().as_ref() == Some(&local_key);
                if !is_viewing_board {
                    let targets = if message.mentions.is_empty() {
                        extract_mentions(&message.body)
                    } else {
                        message.mentions.clone()
                    };
                    if !targets.is_empty() {
                        let entry = self
                            .unread_mentions_by_swarm
                            .entry(local_key.clone())
                            .or_default();
                        for target in targets {
                            *entry.entry(target).or_insert(0) += 1;
                        }
                    }
                }
                if self.active_swarm_key().as_ref() == Some(&local_key) {
                    self.insert_board_message(message);
                    if self.active_view == WebView::Swarm {
                        self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                    }
                }
                self.dirty_mask |= DIRTY_SIDEBAR;
            }
            DaemonEvent::MemberStateChanged {
                swarm_id,
                member,
                state,
            } => {
                let local_key = SwarmKey::local(swarm_id.clone());
                if (!self.swarms.iter().any(|s| s.key() == local_key)
                    || !self.swarm_rosters.contains_key(&local_key))
                    && !self
                        .pending_followups
                        .iter()
                        .any(|a| matches!(a, WebAction::ListSwarms))
                {
                    self.pending_followups.push(WebAction::ListSwarms);
                }
                let is_active_local = self.active_swarm_key().as_ref() == Some(&local_key);
                if is_active_local
                    && let Some(roster) = &mut self.swarm_roster
                    && roster.swarm_id == swarm_id
                    && let Some(m) = roster.members.get_mut(&member)
                {
                    m.state = state;
                }
                let mut synced_len = None;
                if let Some(roster) = self.swarm_rosters.get_mut(&local_key) {
                    if let Some(m) = roster.members.get_mut(&member) {
                        m.state = state;
                    }
                    synced_len = Some(roster.members.len());
                }
                if let Some(len) = synced_len {
                    self.sync_swarm_member_count(&local_key, len);
                }
                self.dirty_mask |= DIRTY_SIDEBAR;
                if is_active_local && self.active_view == WebView::Swarm {
                    self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                }
            }
            DaemonEvent::SnapshotCatchUp { .. } => unreachable!("handled before dedup check"),
            DaemonEvent::TaskExited { task } => {
                if let Some(existing) = self.tasks.iter_mut().find(|t| t.id == task.id) {
                    *existing = task;
                } else {
                    self.tasks.push(task);
                }
                self.dirty_mask |= DIRTY_HEADER;
                if self.active_modal == ActiveModal::Tasks {
                    self.dirty_mask |= DIRTY_MODAL;
                }
            }
            DaemonEvent::CardUpserted { scope_id, card } => {
                self.handle_card_upserted(scope_id.as_str(), card.as_ref());
            }
            DaemonEvent::TurnRetryScheduled {
                session_id,
                clear_partial_draft,
                ..
            } => {
                if clear_partial_draft
                    && self.is_active_session(&session_id)
                    && let Some(WebTranscriptItem::AssistantTurn(turn)) = self
                        .transcript
                        .iter_mut()
                        .rev()
                        .find(|item| {
                            matches!(item, WebTranscriptItem::AssistantTurn(t) if t.streaming)
                        })
                {
                    turn.text.clear();
                    turn.thought = None;
                    self.bump_transcript_version();
                    self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_STREAM_TAIL;
                }
            }
            DaemonEvent::ScheduleFired { .. }
            | DaemonEvent::AgentHealthUpdated { .. }
            | DaemonEvent::ForensicCaptured { .. }
            | DaemonEvent::SubprocessStuckDetected { .. }
            | DaemonEvent::StuckRecoveryStageChanged { .. }
            | DaemonEvent::Unknown { .. } => {}
        }
        true
    }

    /// Build deterministic `/tree` rows sorted cleanly by `(ts_ms, id)`.
    pub fn build_tree_rows(&self) -> Vec<TreeNodeRow> {
        if self.tree_entries.is_empty() {
            return Vec::new();
        }
        let by_id: BTreeMap<&EntryId, &SessionEntry> = self
            .tree_entries
            .iter()
            .map(|entry| (&entry.id, entry))
            .collect();
        let active_set = self.active_branch_id_set(&by_id);
        let head = self.head_id();

        let mut children: BTreeMap<Option<&EntryId>, Vec<&SessionEntry>> = BTreeMap::new();
        for entry in &self.tree_entries {
            let parent_key = entry
                .parent_id
                .as_ref()
                .filter(|pid| by_id.contains_key(pid));
            children.entry(parent_key).or_default().push(entry);
        }
        for list in children.values_mut() {
            list.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.id.cmp(&b.id)));
        }

        let mut rows = Vec::with_capacity(self.tree_entries.len());
        let mut visited = BTreeSet::new();
        let roots = children.get(&None).cloned().unwrap_or_default();
        for (idx, root) in roots.iter().enumerate() {
            let is_last = idx + 1 == roots.len();
            self.walk_tree_rows(
                root,
                &children,
                &active_set,
                head,
                0,
                "",
                is_last,
                &mut visited,
                &mut rows,
            );
        }
        rows
    }

    /// Build deterministic hierarchical parent-child Swarm worker rows for the
    /// active swarm roster preferring `SwarmMember.parent` and falling back to
    /// `SwarmMember.spawned_by` (`[D45]`, ADR 0014). Guards against missing parents and cycles.
    pub fn build_swarm_tree_rows(&self) -> Vec<SwarmTreeRow> {
        let Some(roster) = &self.swarm_roster else {
            return Vec::new();
        };
        let key = self
            .active_swarm_key()
            .filter(|k| k.swarm_id == roster.swarm_id)
            .unwrap_or_else(|| SwarmKey::local(roster.swarm_id.clone()));
        self.build_swarm_tree_rows_for_key(&key, roster)
    }

    /// True when a swarm has zero active members and is not the currently selected swarm
    /// (so it defaults to collapsed in the sidebar unless explicitly expanded).
    pub fn is_swarm_idle_collapsed_by_default(&self, key: &SwarmKey) -> bool {
        self.swarm_active_member_count(key) == 0 && self.active_swarm_key().as_ref() != Some(key)
    }

    /// Canonical collapse state for a swarm group in the sidebar.
    /// All swarms default to collapsed (`true`) unless explicitly expanded by the user.
    pub fn is_swarm_collapsed(&self, key: &SwarmKey) -> bool {
        !self.expanded_swarms.contains(key)
    }

    /// True when a project has zero active swarm members and zero active direct sessions.
    pub fn is_project_idle(&self, slug: &ProjectSlug) -> bool {
        let has_active_swarm = self.swarms.iter().any(|sw| {
            sw.project.as_ref() == Some(slug) && self.swarm_active_member_count(&sw.key()) > 0
        });
        if has_active_swarm {
            return false;
        }
        let mut worker_sids: BTreeSet<&str> = BTreeSet::new();
        if let Some(ua) = &self.user_agent {
            worker_sids.insert(ua.session_id.as_str());
        }
        for roster in self.swarm_rosters.values() {
            for m in roster.members.values() {
                worker_sids.insert(m.session_id.as_str());
            }
        }
        let has_active_session = self.sessions.iter().any(|s| {
            s.swarm_id.is_none()
                && !worker_sids.contains(s.session_id.as_str())
                && !is_reflection_session(s)
                && is_session_active(s.state)
                && match_session_to_project(s, &self.projects).as_ref() == Some(slug)
        });
        !has_active_session
    }

    /// Latest known board sequence number for a node-scoped swarm.
    pub fn swarm_board_seq(&self, key: &SwarmKey, roster: Option<&SwarmRoster>) -> u64 {
        let mut seq = roster
            .map(|r| {
                r.members
                    .values()
                    .map(|m| m.last_board_seq)
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let scope = EventScope::Swarm(key.swarm_id.clone());
        if key.host_peer.is_none() {
            seq = seq.max(self.after_seq(&scope));
        }
        if let Some(sub) = self.peer_subscriptions.get(&PeerSubscriptionKey {
            peer_id: key.host_peer.clone(),
            scope,
        }) {
            seq = seq.max(sub.last_seen_seq);
        }
        if self.active_swarm_key().as_ref() == Some(key)
            && let Some(max_msg_seq) = self.board_messages.iter().map(|m| m.seq).max()
        {
            seq = seq.max(max_msg_seq);
        }
        seq
    }

    /// Look up one canonical [`InboxProjectionItem`] by `id`, `card_id`, or `approval_id`.
    pub fn find_projection_item(&self, id: &str) -> Option<&InboxProjectionItem> {
        let trimmed = id.trim();
        self.inbox_projection.items.iter().find(|it| {
            it.id == trimmed
                || it.card_id.as_deref() == Some(trimmed)
                || it.approval_id.as_deref() == Some(trimmed)
        })
    }

    /// Clear all active streaming, running-tool, and queued-prompt indicators when a turn ends,
    /// fails, cancels, or returns to `Idle` (#242).
    pub fn clear_active_turn_indicators(&mut self) {
        self.session_state = SessionState::Idle;
        self.queued_prompts.clear();
        for item in &mut self.transcript {
            match item {
                WebTranscriptItem::AssistantTurn(turn) => {
                    if turn.streaming {
                        turn.streaming = false;
                    }
                    if let Some(thought) = &mut turn.thought
                        && !thought.user_toggled
                    {
                        thought.collapsed = true;
                    }
                }
                WebTranscriptItem::BashBlock(block) if block.running => {
                    block.running = false;
                }
                _ => {}
            }
        }
    }

    /// Recompute canonical [`InboxTierCounts`] and sidebar badge count from `inbox_projection` (`OPP-07`).
    pub fn recompute_inbox_pending_count(&mut self) {
        self.inbox_projection.counts = InboxTierCounts::from_items(&self.inbox_projection.items);
        self.inbox_pending_count = self.inbox_projection.counts.all_open();
    }

    fn pending_approval_id_for_item(&self, item: &InboxProjectionItem) -> Option<String> {
        if item.tier == InboxTier::Resolved {
            return None;
        }
        if let Some(aid) = item.approval_id.as_ref().filter(|s| !s.trim().is_empty()) {
            return Some(aid.clone());
        }
        if item.item_kind == Some(InboxItemKind::Approval)
            || item.card_kind.as_deref() == Some("approval")
        {
            return Some(item.id.clone());
        }
        None
    }

    /// Currently active Project Inbox scope (when on `WebView::Project` + `ProjectTab::Inbox`).
    pub fn active_inbox_scope(&self) -> Option<&ProjectSlug> {
        if self.active_view == WebView::Project && self.project_tab == ProjectTab::Inbox {
            self.active_project_slug.as_ref()
        } else {
            None
        }
    }

    /// Resolve the owning [`ProjectSlug`] for a canonical [`InboxProjectionItem`], checking
    /// canonical `item.project_slug` first, then metadata, swarm/card/approval associations,
    /// and `cos/*` sender prefixes.
    pub fn inbox_item_project_slug(&self, item: &InboxProjectionItem) -> Option<ProjectSlug> {
        if let Some(slug) = item
            .project_slug
            .as_ref()
            .filter(|s| !s.as_str().trim().is_empty())
        {
            return Some(slug.clone());
        }
        for key in ["project", "project_slug"] {
            if let Some(slug) = item
                .metadata
                .get(key)
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(ProjectSlug::from(slug));
            }
        }
        if let Some(sw_id) = &item.swarm_id
            && let Some(p) = self.project_slug_for_swarm(sw_id, item.peer_id.as_ref())
        {
            return Some(p);
        }
        if let Some(aid) = item.approval_id.as_deref()
            && let Some(appr) = self
                .inbox_approvals
                .iter()
                .find(|a| a.approval_id == aid && !a.project.as_str().trim().is_empty())
        {
            return Some(appr.project.clone());
        }
        if let Some(scope) = item.scope_id.as_ref() {
            if let Some(cos) = self.cos_instances.get(scope)
                && let Some(proj) = cos.project.as_ref()
            {
                return Some(proj.clone());
            }
            let raw = scope.as_str().trim();
            if let Some(rest) = raw
                .strip_prefix("cos.")
                .or_else(|| raw.strip_prefix("cos/"))
                .filter(|s| !s.is_empty())
            {
                return Some(ProjectSlug::from(rest));
            }
        }
        if let Some(raw_scope) = item
            .metadata
            .get("scope_id")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(cos) = self.cos_instances.get(&ScopeId::from(raw_scope))
                && let Some(proj) = cos.project.as_ref()
            {
                return Some(proj.clone());
            }
            if let Some(rest) = raw_scope
                .strip_prefix("cos.")
                .or_else(|| raw_scope.strip_prefix("cos/"))
                .filter(|s| !s.is_empty())
            {
                return Some(ProjectSlug::from(rest));
            }
        }
        if let Some(rest) = item
            .id
            .trim()
            .strip_prefix("card:cos.")
            .or_else(|| item.id.trim().strip_prefix("card:cos/"))
            && let Some(slug) = rest.split(':').next().filter(|s| !s.is_empty())
        {
            return Some(ProjectSlug::from(slug));
        }
        if let Some(from) = item.from.as_deref().map(str::trim)
            && let Some(rest) = from
                .strip_prefix("cos/")
                .or_else(|| from.strip_prefix("cos."))
                .filter(|s| !s.is_empty())
        {
            return Some(ProjectSlug::from(rest));
        }
        None
    }

    /// Peer-qualified swarm-to-project lookup ONLY — NEVER cross-match a remote item's bare
    /// `swarm_id` against a local swarm or another peer's swarm!
    fn project_slug_for_swarm(
        &self,
        sw_id: &SwarmId,
        peer_id: Option<&PeerId>,
    ) -> Option<ProjectSlug> {
        let item_remote_peer = peer_id.filter(|pid| self.is_remote_peer_id(Some(pid)));
        let peer_matches = |host_peer: Option<&PeerId>| -> bool {
            match item_remote_peer {
                Some(remote_pid) => host_peer == Some(remote_pid),
                None => host_peer.is_none() || !self.is_remote_peer_id(host_peer),
            }
        };
        if let Some(sw) = self.swarms.iter().find(|s| {
            &s.swarm_id == sw_id && s.project.is_some() && peer_matches(s.host_peer.as_ref())
        }) && let Some(p) = &sw.project
        {
            return Some(p.clone());
        }
        if let Some((_, roster)) = self.swarm_rosters.iter().find(|(k, r)| {
            &k.swarm_id == sw_id && r.project.is_some() && peer_matches(k.host_peer.as_ref())
        }) && let Some(p) = &roster.project
        {
            return Some(p.clone());
        }
        if let Some(roster) = self.swarm_roster.as_ref().filter(|r| {
            &r.swarm_id == sw_id
                && r.project.is_some()
                && peer_matches(self.active_swarm_host_peer.as_ref())
        }) && let Some(p) = &roster.project
        {
            return Some(p.clone());
        }
        if let Some(remote_pid) = item_remote_peer
            && let Some(node) = self.mesh_nodes.iter().find(|n| &n.peer_id == remote_pid)
            && let Some(roster) = node
                .swarms
                .iter()
                .find(|r| &r.swarm_id == sw_id && r.project.is_some())
            && let Some(p) = &roster.project
        {
            return Some(p.clone());
        }
        None
    }

    /// Resolve the owning [`ProjectSlug`] for a card or approval ID (used by `DiscussCardWithCos`
    /// for fail-closed `Sealed` containment and Strict Single-Voice Delegation).
    pub fn resolve_card_project_slug(&self, card_id: &str) -> Option<ProjectSlug> {
        let trimmed = card_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        let proj_item = self.find_projection_item(trimmed);
        if let Some(item) = proj_item
            && let Some(slug) = self.inbox_item_project_slug(item)
        {
            return Some(slug);
        }
        if let Some(appr) = self
            .inbox_approvals
            .iter()
            .find(|a| a.approval_id == trimmed && !a.project.as_str().trim().is_empty())
        {
            return Some(appr.project.clone());
        }
        if let Some(rest) = trimmed
            .strip_prefix("card:cos.")
            .or_else(|| trimmed.strip_prefix("card:cos/"))
            && let Some(slug) = rest.split(':').next().filter(|s| !s.is_empty())
        {
            return Some(ProjectSlug::from(slug));
        }
        let proj_peer = proj_item.and_then(|it| it.peer_id.as_ref());
        if let Some((card, is_board_card)) = self
            .inbox_cards
            .iter()
            .map(|c| (c, false))
            .chain(self.board_cards.iter().map(|c| (c, true)))
            .find(|(c, _)| c.card_id == trimmed)
        {
            let effective_peer = proj_peer.or(card.peer_id.as_ref());
            if let Some(sw_id) = &card.swarm_id
                && let Some(p) = self.project_slug_for_swarm(sw_id, effective_peer)
            {
                return Some(p);
            }
            if is_board_card
                && card.swarm_id.is_none()
                && let Some(sw_id) = &self.active_swarm_id
                && let Some(p) = self.project_slug_for_swarm(
                    sw_id,
                    effective_peer.or(self.active_swarm_host_peer.as_ref()),
                )
            {
                return Some(p);
            }
            let author = card.author.trim();
            if let Some(rest) = author
                .strip_prefix("cos/")
                .or_else(|| author.strip_prefix("cos."))
                .filter(|s| !s.is_empty())
            {
                return Some(ProjectSlug::from(rest));
            }
        }
        None
    }

    /// Canonical Attention Inbox items visible under the active [`InboxFilter`] and optional
    /// [`ProjectSlug`] scope (`None` = Global Inbox, `Some(slug)` = Project Inbox).
    /// Preserves the exact daemon-projected unblock-oldest-first ordering without re-ranking.
    pub fn visible_inbox_items_for(
        &self,
        scope: Option<&ProjectSlug>,
    ) -> Vec<&InboxProjectionItem> {
        self.inbox_projection
            .items
            .iter()
            .filter(|item| {
                if let Some(target_slug) = scope
                    && self.inbox_item_project_slug(item).as_ref() != Some(target_slug)
                {
                    return false;
                }
                match self.inbox_filter {
                    InboxFilter::AllOpen => item.tier.is_active(),
                    InboxFilter::Approvals => item.tier == InboxTier::NeedsApproval,
                    InboxFilter::Questions => item.tier == InboxTier::Questions,
                    InboxFilter::Snoozed => item.tier == InboxTier::Snoozed,
                    InboxFilter::Resolved => item.tier == InboxTier::Resolved,
                }
            })
            .collect()
    }

    /// Canonical Attention Inbox items visible under the active [`InboxFilter`] (`OPP-07`, ADR 0021).
    pub fn visible_inbox_items(&self) -> Vec<&InboxProjectionItem> {
        self.visible_inbox_items_for(None)
    }

    /// Snoozed (`InboxTier::Snoozed`) items filtered by optional [`ProjectSlug`] scope.
    pub fn snoozed_inbox_items_for(
        &self,
        scope: Option<&ProjectSlug>,
    ) -> Vec<&InboxProjectionItem> {
        self.inbox_projection
            .items
            .iter()
            .filter(|item| {
                item.tier == InboxTier::Snoozed
                    && scope.is_none_or(|slug| {
                        self.inbox_item_project_slug(item).as_ref() == Some(slug)
                    })
            })
            .collect()
    }

    /// Snoozed (`InboxTier::Snoozed`) items rendered inside the collapsible bucket at the bottom of `All Open`.
    pub fn snoozed_inbox_items(&self) -> Vec<&InboxProjectionItem> {
        self.snoozed_inbox_items_for(None)
    }

    /// Tabular counts for the 5 Attention Inbox filter pills derived from `inbox_projection`,
    /// optionally scoped to a single [`ProjectSlug`].
    pub fn inbox_filter_counts_for(&self, scope: Option<&ProjectSlug>) -> InboxFilterCounts {
        let Some(target_slug) = scope else {
            return self.inbox_filter_counts();
        };
        let mut counts = InboxFilterCounts::default();
        for item in &self.inbox_projection.items {
            if self.inbox_item_project_slug(item).as_ref() != Some(target_slug) {
                continue;
            }
            match item.tier {
                InboxTier::NeedsApproval => {
                    counts.all_open += 1;
                    counts.approvals += 1;
                }
                InboxTier::Questions => {
                    counts.all_open += 1;
                    counts.questions += 1;
                }
                InboxTier::AlertsAndUpdates => {
                    counts.all_open += 1;
                }
                InboxTier::Snoozed => {
                    counts.snoozed += 1;
                }
                InboxTier::Resolved => {
                    counts.resolved += 1;
                }
            }
        }
        counts
    }

    /// Tabular counts for the 5 Attention Inbox filter pills derived directly from canonical
    /// [`InboxProjectionSnapshot::counts`] (`OPP-07`, `[D83]`).
    pub fn inbox_filter_counts(&self) -> InboxFilterCounts {
        let c = self.inbox_projection.counts;
        InboxFilterCounts {
            all_open: c.all_open(),
            approvals: c.needs_approval,
            questions: c.questions,
            snoozed: c.snoozed,
            resolved: c.resolved,
        }
    }

    /// Count of open Attention Inbox items belonging to `slug` (for sidebar & Project Inbox tab badge).
    pub fn project_inbox_open_count(&self, slug: &ProjectSlug) -> usize {
        self.inbox_filter_counts_for(Some(slug)).all_open
    }

    /// Deterministically clamp `inbox_selected_index` to visible canonical items.
    pub fn clamp_inbox_selection(&mut self) {
        let scope = self.active_inbox_scope().cloned();
        let len = self.visible_inbox_items_for(scope.as_ref()).len();
        if len == 0 {
            self.inbox_selected_index = 0;
        } else if self.inbox_selected_index >= len {
            self.inbox_selected_index = len - 1;
        }
    }

    /// Look up the [`ProjectRecord`] for `slug`, if loaded.
    pub fn project_record(&self, slug: &ProjectSlug) -> Option<&ProjectRecord> {
        self.projects.iter().find(|p| &p.slug == slug)
    }

    /// Look up the [`CosSummary`] for `cos.<slug>`, if hydrated via `cos.list` or gateway snapshot.
    pub fn project_cos(&self, slug: &ProjectSlug) -> Option<&CosSummary> {
        let scope = ScopeId::from(format!("cos.{}", slug.as_str()));
        self.cos_instances.get(&scope).or_else(|| {
            self.cos_instances
                .values()
                .find(|c| c.project.as_ref() == Some(slug))
        })
    }

    /// Return `true` iff `slug` has `CosBoundaryPolicy::Sealed` (on its `ProjectRecord` or `CosSummary`).
    pub fn is_project_sealed(&self, slug: &ProjectSlug) -> bool {
        self.project_record(slug)
            .is_some_and(ProjectRecord::is_sealed)
            || self
                .project_cos(slug)
                .is_some_and(|c| c.boundary == CosBoundaryPolicy::Sealed)
    }

    /// Fail-closed privacy boundary classification for an optional [`ProjectSlug`] and positive
    /// `project_sealed=true` hint.
    ///
    /// - Absent `project_sealed` is NEVER treated as affirmative `Standard`!
    /// - Any item with `project_slug = Some(slug)` where `slug` is not loaded in `self.projects`
    ///   or `self.cos_instances` resolves to [`ProjectBoundaryResolution::UnknownProject`] and
    ///   MUST fail closed for notifications and Global CoS fallback.
    pub fn classify_project_slug_boundary(
        &self,
        slug: Option<&ProjectSlug>,
        sealed_hint: bool,
    ) -> ProjectBoundaryResolution {
        if sealed_hint {
            return ProjectBoundaryResolution::Sealed;
        }
        let Some(proj_slug) = slug.filter(|s| !s.as_str().trim().is_empty()) else {
            return ProjectBoundaryResolution::NoProject;
        };
        if self.is_project_sealed(proj_slug) {
            return ProjectBoundaryResolution::Sealed;
        }
        if self.project_record(proj_slug).is_some() || self.project_cos(proj_slug).is_some() {
            ProjectBoundaryResolution::KnownStandard
        } else {
            ProjectBoundaryResolution::UnknownProject
        }
    }

    /// Return `true` iff `peer_id` refers to a remote paired peer (not `None`, not `"local"`,
    /// and not equal to `self.local_peer_id`).
    pub fn is_remote_peer_id(&self, peer_id: Option<&PeerId>) -> bool {
        let Some(pid) = peer_id else {
            return false;
        };
        let raw = pid.as_str().trim();
        if raw.is_empty() || raw == "local" {
            return false;
        }
        self.local_peer_id.as_ref().is_none_or(|local| local != pid)
    }

    /// Fail-closed privacy boundary classification for an [`InboxProjectionItem`].
    ///
    /// Treats any unverified remote or swarm-scoped item lacking a resolved `project_slug`
    /// as [`ProjectBoundaryResolution::UnknownProject`] (fail closed / redact)!
    pub fn classify_item_boundary(&self, item: &InboxProjectionItem) -> ProjectBoundaryResolution {
        let sealed_hint = is_sealed_hint_metadata(&item.metadata);
        let slug = self.inbox_item_project_slug(item);
        let res = self.classify_project_slug_boundary(slug.as_ref(), sealed_hint);
        if res == ProjectBoundaryResolution::NoProject {
            let has_swarm = item
                .swarm_id
                .as_ref()
                .is_some_and(|s| !s.as_str().trim().is_empty());
            let has_remote_peer = self.is_remote_peer_id(item.peer_id.as_ref());
            let has_unverified_node =
                item.node_label
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|lbl| {
                        !lbl.is_empty()
                            && self
                                .local_node_label
                                .as_deref()
                                .is_none_or(|local| local != lbl)
                    });
            let has_scope = item
                .scope_id
                .as_ref()
                .is_some_and(|s| !s.as_str().trim().is_empty());
            if has_swarm || has_remote_peer || has_unverified_node || has_scope {
                return ProjectBoundaryResolution::UnknownProject;
            }
        }
        res
    }

    /// Resolve `(remote_node_label, online)` for a [`CosSummary`]'s `pinned_node`.
    /// Local or unset `pinned_node` returns `(None, true)`. Unknown remote peers fail closed (`false`).
    pub fn cos_pinned_node_status(&self, cos: &CosSummary) -> (Option<String>, bool) {
        let Some(peer) = &cos.pinned_node else {
            return (None, true);
        };
        if peer.as_str() == "local" || self.local_peer_id.as_ref() == Some(peer) {
            return (None, true);
        }
        if let Some(node) = self.mesh_nodes.iter().find(|n| &n.peer_id == peer) {
            if node.is_local {
                return (None, true);
            }
            let raw = if !node.label.trim().is_empty() {
                node.label.as_str()
            } else {
                peer.as_str()
            };
            let label = sanitize_human_label(raw, "remote node");
            return (Some(label), node.online);
        }
        let fallback_raw = self
            .peer_labels
            .get(peer)
            .map(String::as_str)
            .or_else(|| {
                self.mesh_peers
                    .iter()
                    .find(|p| &p.peer_id == peer)
                    .map(|p| p.label.as_str())
            })
            .unwrap_or(peer.as_str());
        let label = sanitize_human_label(fallback_raw, "remote node");
        // Fail closed when pinned remote peer is not present as online in gateway snapshot.
        (Some(label), false)
    }

    /// Return `WritabilityCheck::ReadOnly(PinnedNodeOffline)` when the currently active Project CoS
    /// is pinned to an offline remote node; otherwise `WritabilityCheck::Writable`.
    pub fn active_project_cos_writability(&self) -> WritabilityCheck {
        if self.active_view != WebView::Project || self.project_tab != ProjectTab::Chat {
            return WritabilityCheck::Writable;
        }
        let Some(slug) = &self.active_project_slug else {
            return WritabilityCheck::Writable;
        };
        let Some(cos) = self.project_cos(slug) else {
            return WritabilityCheck::Writable;
        };
        if !cos.enabled {
            return WritabilityCheck::Writable;
        }
        let (node_label, online) = self.cos_pinned_node_status(cos);
        if !online {
            return WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::PinnedNodeOffline {
                    node_label: node_label.unwrap_or_else(|| "remote node".to_owned()),
                },
            };
        }
        WritabilityCheck::Writable
    }

    /// Return the currently focused CoS `ScopeId` (`"user-agent"` or `"cos.<slug>"`), if any.
    pub fn active_cos_scope_id(&self) -> Option<ScopeId> {
        if self.active_view == WebView::Project
            && let Some(slug) = &self.active_project_slug
        {
            return Some(ScopeId::from(format!("cos.{}", slug.as_str())));
        }
        if self.active_view == WebView::Transcript
            && self.remote_session_view.is_none()
            && (self
                .active_session_id
                .as_ref()
                .is_some_and(|sid| self.is_user_agent_session(sid))
                || self
                    .session_meta
                    .as_ref()
                    .and_then(|m| m.agent_name.as_deref())
                    == Some("user-agent")
                || (self.active_session_id.is_none()
                    && self.pending_session_title.as_deref() == Some("Chief of Staff")))
        {
            return Some(ScopeId::from(MESH_COS_SCOPE_ID));
        }
        None
    }

    /// Save the unsent composer text for the currently active CoS scope (if any).
    fn save_active_cos_draft(&mut self) {
        if let Some(scope) = self.active_cos_scope_id() {
            if self.composer_text.is_empty() {
                self.cos_drafts.remove(&scope);
            } else {
                self.cos_drafts.insert(scope, self.composer_text.clone());
            }
        }
    }

    /// Switch draft ownership between CoS scopes so unsent drafts never leak between Global CoS
    /// and `cos.<slug>` (or across non-CoS worker sessions) and restore any previously saved
    /// draft for `target_scope`.
    fn switch_cos_draft_scope(&mut self, target_scope: Option<&ScopeId>) {
        let prev_scope = self.active_cos_scope_id();
        if prev_scope.as_ref() == target_scope {
            return;
        }
        if let Some(prev) = prev_scope {
            if self.composer_text.is_empty() {
                self.cos_drafts.remove(&prev);
            } else {
                self.cos_drafts.insert(prev, self.composer_text.clone());
            }
        }
        let restored = target_scope
            .and_then(|t| self.cos_drafts.remove(t))
            .unwrap_or_default();
        if restored != self.composer_text {
            self.composer_text = restored;
            self.bump_composer_text_version();
        }
    }

    /// Open a Project workspace (`Chat` for `cos.<slug>` or `Inbox` scoped to `<slug>`).
    fn open_project_workspace<T: WebTransport>(
        &mut self,
        slug: ProjectSlug,
        tab: ProjectTab,
        focus_entry_id: Option<EntryId>,
        prefill_brief: Option<String>,
        transport: &mut T,
    ) {
        let target_scope = ScopeId::from(format!("cos.{}", slug.as_str()));
        if prefill_brief.is_some() {
            self.save_active_cos_draft();
        } else {
            self.switch_cos_draft_scope(Some(&target_scope));
        }

        self.active_view = WebView::Project;
        self.active_project_slug = Some(slug.clone());
        self.project_tab = tab;
        self.pending_focus_entry_id = focus_entry_id;
        self.active_swarm_id = None;
        self.active_swarm_host_peer = None;
        self.swarm_roster = None;
        self.selected_swarm_member = None;
        self.pending_open_coordinator_swarm = None;

        if let Some(brief) = prefill_brief {
            self.composer_text = brief;
            self.bump_composer_text_version();
            self.cos_drafts.remove(&target_scope);
        }

        if tab == ProjectTab::Inbox {
            self.loading_cos_target = None;
            self.inbox_selected_index = 0;
            self.clamp_inbox_selection();
            return;
        }

        if let Some(cos) = self.project_cos(&slug).cloned()
            && cos.enabled
        {
            self.open_project_cos_session(&slug, &cos, transport);
        } else {
            self.begin_local_session_switch();
            self.active_view = WebView::Project;
            self.active_session_id = None;
            self.session_meta = None;
            self.session_state = SessionState::Idle;
            self.transcript.clear();
            self.tree_entries.clear();
            self.transcript_entries.clear();
            self.rendered_entry_ids.clear();
            self.turn_artifacts.clear();
            self.session_total_entries = 0;
            self.has_older_entries = false;
            self.oldest_entry_id = None;
            self.pending_session_title = None;
            self.session_loading = false;
            self.loading_cos_target = None;
            self.bump_transcript_version();
        }
    }

    /// Open a Project CoS session using the shared `open_session` cache & subscription path.
    fn open_project_cos_session<T: WebTransport>(
        &mut self,
        slug: &ProjectSlug,
        cos: &CosSummary,
        transport: &mut T,
    ) {
        let sid = cos.session_id.clone();
        let target_scope = cos.cos_id.clone();
        let (remote_label, online) = self.cos_pinned_node_status(cos);

        self.begin_local_session_switch();
        self.active_view = WebView::Project;
        self.active_project_slug = Some(slug.clone());
        self.project_tab = ProjectTab::Chat;

        // If pinned to a remote node, respect offline/online telemetry cleanly.
        if let Some(peer) = cos
            .pinned_node
            .clone()
            .filter(|p| p.as_str() != "local" && self.local_peer_id.as_ref() != Some(p))
            .filter(|_| remote_label.is_some())
        {
            let label = remote_label.unwrap_or_else(|| self.peer_label(&peer));
            if let Some(_cached_seq) = self.try_hydrate_from_cache(&sid) {
                self.pending_session_title = None;
                self.loading_cos_target = None;
            } else {
                self.active_session_id = Some(sid.clone());
                self.session_meta = None;
                self.session_state = SessionState::Idle;
                self.transcript.clear();
                self.tree_entries.clear();
                self.transcript_entries.clear();
                self.rendered_entry_ids.clear();
                self.turn_artifacts.clear();
                self.session_total_entries = 0;
                self.has_older_entries = false;
                self.oldest_entry_id = None;
                self.pending_session_title = Some(format!("cos.{}", slug.as_str()));
                self.session_loading = online;
                self.loading_cos_target = online.then_some(target_scope);
                self.bump_transcript_version();
            }
            self.remote_session_view = Some(RemoteSessionContext {
                peer_id: peer.clone(),
                node_label: label,
                session_id: sid.clone(),
            });
            if online {
                let _ = self.dispatch_action(
                    WebAction::ProxyRemoteRpc {
                        peer_id: peer,
                        method: "session.open".to_owned(),
                        params: json!({
                            "session_id": sid,
                            "tail_limit": SESSION_OPEN_TAIL_LIMIT,
                            "include_active_branch": false,
                        }),
                    },
                    transport,
                );
            }
            return;
        }

        if let Some(cached_seq) = self.try_hydrate_from_cache(&sid) {
            self.pending_session_title = None;
            self.loading_cos_target = None;
            let scope = EventScope::Session(sid);
            let after_seq = cached_seq.max(self.after_seq(&scope));
            let _ = self.dispatch_action(
                WebAction::Subscribe {
                    scope,
                    after_seq: Some(after_seq),
                },
                transport,
            );
        } else {
            self.active_session_id = Some(sid.clone());
            self.session_meta = None;
            self.session_state = SessionState::Idle;
            self.transcript.clear();
            self.tree_entries.clear();
            self.transcript_entries.clear();
            self.rendered_entry_ids.clear();
            self.turn_artifacts.clear();
            self.session_total_entries = 0;
            self.has_older_entries = false;
            self.oldest_entry_id = None;
            self.pending_session_title = Some(format!("cos.{}", slug.as_str()));
            self.session_loading = true;
            self.loading_cos_target = Some(target_scope);
            self.bump_transcript_version();
            let _ = self.dispatch_action(WebAction::OpenSession { session_id: sid }, transport);
        }
    }

    fn cos_record_to_summary(rec: &CosRecord) -> CosSummary {
        let pinned_node = match &rec.placement {
            UserAgentPlacement::Pinned { server_id } => PeerId::parse(server_id.clone()).ok(),
        };
        CosSummary {
            cos_id: rec.cos_id.clone(),
            project: rec.project.clone(),
            label: rec.label.clone(),
            boundary: rec.boundary,
            replication_scope: rec.replication_scope,
            enabled: rec.enabled,
            session_id: rec.session_id.clone(),
            pinned_node,
            epoch: rec.epoch,
        }
    }

    fn apply_cos_list_payload(&mut self, val: &Value) {
        let Some(arr) = val
            .get("cos_agents")
            .or_else(|| val.get("cos"))
            .and_then(Value::as_array)
        else {
            return;
        };
        for item in arr {
            if let Ok(summary) = serde_json::from_value::<CosSummary>(item.clone()) {
                self.cos_instances.insert(summary.cos_id.clone(), summary);
            } else if let Ok(rec) = serde_json::from_value::<CosRecord>(item.clone()) {
                let summary = Self::cos_record_to_summary(&rec);
                self.cos_instances.insert(summary.cos_id.clone(), summary);
            }
        }
    }

    fn apply_cos_mutation_payload(&mut self, val: &Value, open_if_active: bool) {
        if let Some(proj_val) = val.get("project")
            && let Ok(proj) = serde_json::from_value::<ProjectRecord>(proj_val.clone())
        {
            if let Some(existing) = self.projects.iter_mut().find(|p| p.slug == proj.slug) {
                *existing = proj;
            } else {
                self.projects.push(proj);
            }
        }
        let rec_opt = val
            .get("cos")
            .and_then(|v| serde_json::from_value::<CosRecord>(v.clone()).ok())
            .or_else(|| serde_json::from_value::<CosRecord>(val.clone()).ok());
        if let Some(rec) = rec_opt {
            let summary = Self::cos_record_to_summary(&rec);
            let cos_id = summary.cos_id.clone();
            let sid = summary.session_id.clone();
            let slug_opt = summary.project.clone();
            let enabled = summary.enabled;
            self.cos_instances.insert(cos_id.clone(), summary);
            if self.loading_cos_target.as_ref() == Some(&cos_id) {
                self.loading_cos_target = None;
            }
            if open_if_active
                && enabled
                && self.active_view == WebView::Project
                && self.project_tab == ProjectTab::Chat
                && slug_opt.is_some()
                && self.active_project_slug == slug_opt
            {
                self.active_session_id = Some(sid.clone());
                self.session_loading = true;
                self.loading_cos_target = Some(cos_id);
                self.pending_session_title =
                    slug_opt.as_ref().map(|s| format!("cos.{}", s.as_str()));
                self.pending_followups
                    .push(WebAction::OpenSession { session_id: sid });
            }
        }
    }

    /// Count currently running (`Working`) swarm members across local + remote `swarm_rosters`
    /// plus running direct `sessions` (and the active session if streaming/running a tool),
    /// deduplicated by [`SessionId`].
    pub fn total_active_agents_count(&self) -> usize {
        let mut active: BTreeSet<&SessionId> = BTreeSet::new();
        for roster in self.swarm_rosters.values().chain(self.swarm_roster.iter()) {
            for member in roster.members.values() {
                if is_member_active(member.state) {
                    active.insert(&member.session_id);
                }
            }
        }
        for sess in &self.sessions {
            if sess.swarm_id.is_none() && is_session_active(sess.state) {
                active.insert(&sess.session_id);
            }
        }
        if let Some(active_sid) = &self.active_session_id
            && is_session_active(self.session_state)
        {
            active.insert(active_sid);
        }
        active.len()
    }

    /// True when the specified swarm member currently has an active (non-resolved, non-snoozed)
    /// blocking attention item in `inbox_projection`, `inbox_approvals`, or `inbox_cards`.
    pub fn member_has_blocking_attention(
        &self,
        swarm_key: &SwarmKey,
        member_name: &str,
        session_id: &SessionId,
    ) -> bool {
        let peer_matches = |item_peer: Option<&PeerId>| -> bool {
            match &swarm_key.host_peer {
                Some(expected) => item_peer == Some(expected),
                None => item_peer.is_none() || item_peer == self.local_peer_id.as_ref(),
            }
        };

        // 1. Canonical Attention Inbox projection items (active non-snoozed, non-resolved tiers).
        for item in &self.inbox_projection.items {
            if !item.tier.is_active() {
                continue;
            }
            let status_lower = item.status.trim().to_ascii_lowercase();
            if matches!(
                status_lower.as_str(),
                "resolved" | "responded" | "expired" | "cancelled" | "snoozed" | "denied"
            ) {
                continue;
            }
            let matches_session = item.scope_id.as_ref().is_some_and(|sc| {
                let raw = sc.as_str();
                raw == session_id.as_str()
                    || raw.strip_prefix("session:") == Some(session_id.as_str())
            }) || item
                .metadata
                .get("session_id")
                .is_some_and(|sid| sid == session_id.as_str());
            let matches_member = item.swarm_id.as_ref() == Some(&swarm_key.swarm_id)
                && peer_matches(item.peer_id.as_ref())
                && (item.from.as_deref() == Some(member_name)
                    || item
                        .metadata
                        .get("agent_name")
                        .is_some_and(|a| a == member_name));
            if matches_session || matches_member {
                return true;
            }
        }

        // 2. Pending governance approvals.
        for approval in &self.inbox_approvals {
            if approval.status != ApprovalStatus::Pending {
                continue;
            }
            let matches_swarm = approval.swarm_id == swarm_key.swarm_id;
            let matches_agent = approval.request.op.member_name() == member_name
                || approval.requester_label == member_name;
            let matches_session = approval.op_summary.contains(session_id.as_str());
            if (matches_swarm && matches_agent) || matches_session {
                return true;
            }
        }

        // 3. Open blocking inbox cards.
        for card in &self.inbox_cards {
            if card.status != WebCardStatus::Open {
                continue;
            }
            let matches_swarm = card.swarm_id.as_ref() == Some(&swarm_key.swarm_id)
                && peer_matches(card.peer_id.as_ref());
            if matches_swarm && card.author == member_name {
                return true;
            }
        }

        false
    }

    /// Partition swarm tree rows into `(visible_rows, hidden_inactive_rows)` for a specific swarm.
    ///
    /// Keeps any currently running (`Working`) row, any row focused via `active_session_id`,
    /// any row with a blocking attention item (`member_has_blocking_attention`), and any ancestor
    /// of a kept row so tree hierarchy stays unbroken. All other (`Waiting`, `Stopped`, `Killed`)
    /// rows go into the hidden inactive bucket.
    pub fn partition_swarm_tree_rows_for_key<'a>(
        &self,
        key: &SwarmKey,
        rows: &'a [SwarmTreeRow],
    ) -> (Vec<&'a SwarmTreeRow>, Vec<&'a SwarmTreeRow>) {
        self.partition_swarm_tree_rows_inner(Some(key), rows)
    }

    /// Partition swarm tree rows using the active swarm key (if any).
    pub fn partition_swarm_tree_rows<'a>(
        &self,
        rows: &'a [SwarmTreeRow],
    ) -> (Vec<&'a SwarmTreeRow>, Vec<&'a SwarmTreeRow>) {
        let active_key = self.active_swarm_key();
        self.partition_swarm_tree_rows_inner(active_key.as_ref(), rows)
    }

    fn partition_swarm_tree_rows_inner<'a>(
        &self,
        key: Option<&SwarmKey>,
        rows: &'a [SwarmTreeRow],
    ) -> (Vec<&'a SwarmTreeRow>, Vec<&'a SwarmTreeRow>) {
        if rows.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let mut keep = vec![false; rows.len()];
        for (i, row) in rows.iter().enumerate() {
            if is_member_active(row.state)
                || self.active_session_id.as_ref() == Some(&row.session_id)
                || key.is_some_and(|k| {
                    self.member_has_blocking_attention(k, &row.name, &row.session_id)
                })
            {
                keep[i] = true;
            }
        }
        let mut ancestors: Vec<(usize, usize)> = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            while ancestors.last().is_some_and(|&(_, d)| d >= row.depth) {
                ancestors.pop();
            }
            if keep[i] {
                for &(anc_idx, _) in &ancestors {
                    keep[anc_idx] = true;
                }
            }
            ancestors.push((i, row.depth));
        }

        let mut active_rows = Vec::new();
        let mut hidden_rows = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            if keep[i] {
                active_rows.push(row);
            } else {
                hidden_rows.push(row);
            }
        }
        (active_rows, hidden_rows)
    }

    /// True if `session_id` belongs to the singleton Chief of Staff / User Agent.
    pub fn is_user_agent_session(&self, session_id: &SessionId) -> bool {
        self.user_agent
            .as_ref()
            .is_some_and(|ua| &ua.session_id == session_id)
    }

    /// Format a crisp, bounded plain-text structured brief for 1-click Chief of Staff handoff (`[D83]`).
    pub fn format_cos_handoff_brief(&self, card_id: &str, is_approval: bool) -> Option<String> {
        let trimmed = card_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        let format_approval = |rec: &ApprovalRecord| -> String {
            let mut lines = vec![
                "[Card Context]".to_owned(),
                format!("ID: {}", truncate_single_line(&rec.approval_id, 120)),
                "Kind: Approval".to_owned(),
                format!("From: {}", truncate_single_line(&rec.requester_label, 120)),
                format!(
                    "Swarm / Project: {} / {}",
                    truncate_single_line(rec.swarm_id.as_str(), 80),
                    truncate_single_line(rec.project.as_str(), 80)
                ),
                "Title: Dispatch approval request".to_owned(),
                format!("Summary: {}", truncate_single_line(&rec.op_summary, 480)),
            ];
            lines.push(String::new());
            lines.push(
                "Please review this item, inspect relevant context, and recommend how to respond before taking action."
                    .to_owned(),
            );
            lines.join("\n")
        };

        let format_card = |card: &WebCardView| -> String {
            let (kind_lbl, body, choices_line) = match &card.kind {
                WebCardKind::Question {
                    prompt, choices, ..
                } => {
                    let choices_str = if choices.is_empty() {
                        None
                    } else {
                        Some(
                            choices
                                .iter()
                                .map(|c| {
                                    if c.id == c.label {
                                        truncate_single_line(&c.label, 80)
                                    } else {
                                        format!(
                                            "{} ({})",
                                            truncate_single_line(&c.label, 64),
                                            truncate_single_line(&c.id, 32)
                                        )
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(", "),
                        )
                    };
                    ("Question", prompt.as_str(), choices_str)
                }
                WebCardKind::Approval { op_summary, .. } => ("Approval", op_summary.as_str(), None),
                WebCardKind::Handoff { summary, .. } => ("Handoff", summary.as_str(), None),
                WebCardKind::Review { verdict, .. } => ("Review", verdict.as_str(), None),
                WebCardKind::Artifact { preview, .. } => ("Artifact", preview.as_str(), None),
                WebCardKind::Alert { message, .. } => ("Alert", message.as_str(), None),
                WebCardKind::Custom {
                    type_tag, body_md, ..
                } => (type_tag.as_str(), body_md.as_str(), None),
            };
            let swarm_lbl = card.swarm_id.as_ref().map(|s| s.as_str()).unwrap_or("none");
            let mut lines = vec![
                "[Card Context]".to_owned(),
                format!("ID: {}", truncate_single_line(&card.card_id, 120)),
                format!("Kind: {}", truncate_single_line(kind_lbl, 64)),
                format!("From: {}", truncate_single_line(&card.author, 120)),
                format!("Swarm: {}", truncate_single_line(swarm_lbl, 80)),
            ];
            if !card.title.trim().is_empty() {
                lines.push(format!("Title: {}", truncate_single_line(&card.title, 180)));
            }
            if !body.trim().is_empty() {
                lines.push(format!("Prompt: {}", truncate_single_line(body, 480)));
            }
            if let Some(ch) = choices_line {
                lines.push(format!("Choices: {}", truncate_single_line(&ch, 360)));
            }
            lines.push(String::new());
            lines.push(
                "Please review this item, inspect relevant context, and recommend how to respond before taking action."
                    .to_owned(),
            );
            lines.join("\n")
        };

        if let Some(item) = self.find_projection_item(trimmed) {
            let mut lines = vec![
                "[Card Context]".to_owned(),
                format!("ID: {}", truncate_single_line(&item.id, 120)),
                format!(
                    "Kind: {}",
                    truncate_single_line(
                        item.card_kind.as_deref().unwrap_or(if is_approval {
                            "approval"
                        } else {
                            "card"
                        }),
                        64
                    )
                ),
            ];
            if let Some(from) = item.from.as_deref().filter(|s| !s.trim().is_empty()) {
                if let Some(del) = item
                    .delegated_by
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    lines.push(format!(
                        "From: {} (delegated by {})",
                        truncate_single_line(from, 80),
                        truncate_single_line(del, 80)
                    ));
                } else {
                    lines.push(format!("From: {}", truncate_single_line(from, 120)));
                }
            }
            if let Some(node) = item.node_label.as_deref().filter(|s| !s.trim().is_empty()) {
                lines.push(format!("Node: {}", truncate_single_line(node, 80)));
            }
            if let Some(sw) = &item.swarm_id {
                lines.push(format!("Swarm: {}", truncate_single_line(sw.as_str(), 80)));
            }
            if !item.title.trim().is_empty() {
                lines.push(format!("Title: {}", truncate_single_line(&item.title, 180)));
            }
            if !item.summary.trim().is_empty() {
                lines.push(format!(
                    "Summary: {}",
                    truncate_single_line(&item.summary, 480)
                ));
            }
            lines.push(String::new());
            lines.push(
                "Please review this item, inspect relevant context, and recommend how to respond before taking action."
                    .to_owned(),
            );
            return Some(lines.join("\n"));
        }
        if is_approval {
            if let Some(rec) = self
                .inbox_approvals
                .iter()
                .find(|a| a.approval_id == trimmed)
            {
                return Some(format_approval(rec));
            }
            if let Some(card) = self
                .inbox_cards
                .iter()
                .chain(self.board_cards.iter())
                .find(|c| c.card_id == trimmed)
            {
                return Some(format_card(card));
            }
        } else {
            if let Some(card) = self
                .inbox_cards
                .iter()
                .chain(self.board_cards.iter())
                .find(|c| c.card_id == trimmed)
            {
                return Some(format_card(card));
            }
            if let Some(rec) = self
                .inbox_approvals
                .iter()
                .find(|a| a.approval_id == trimmed)
            {
                return Some(format_approval(rec));
            }
        }
        None
    }

    /// Build deterministic hierarchical parent-child Swarm worker rows for any [`SwarmRoster`].
    pub fn build_swarm_tree_rows_for(&self, roster: &SwarmRoster) -> Vec<SwarmTreeRow> {
        let key = self
            .active_swarm_key()
            .filter(|k| k.swarm_id == roster.swarm_id)
            .unwrap_or_else(|| SwarmKey::local(roster.swarm_id.clone()));
        self.build_swarm_tree_rows_for_key(&key, roster)
    }

    /// Build deterministic hierarchical parent-child Swarm worker rows for a specific
    /// node-scoped [`SwarmKey`] and [`SwarmRoster`], respecting `collapsed_swarm_nodes`
    /// and populating rich tree-rail topology (`role_label`, `has_children`,
    /// `ancestor_continuations`, `total_descendant_count`, `active_descendant_count`,
    /// `unread_mentions`, `is_collapsed`).
    pub fn build_swarm_tree_rows_for_key(
        &self,
        key: &SwarmKey,
        roster: &SwarmRoster,
    ) -> Vec<SwarmTreeRow> {
        self.build_swarm_tree_rows_with_depth(key, roster, true).0
    }

    /// Build deterministic swarm tree rows alongside the full-tree `max_depth`.
    /// When `apply_collapse` is `false`, all collapsed subtrees are expanded (useful for
    /// full-tree search and depth calculation).
    pub fn build_swarm_tree_rows_with_depth(
        &self,
        key: &SwarmKey,
        roster: &SwarmRoster,
        apply_collapse: bool,
    ) -> (Vec<SwarmTreeRow>, usize) {
        if roster.members.is_empty() {
            return (Vec::new(), 0);
        }

        // Flatten the redundant `"coordinator"` root: the Swarm row itself IS the coordinator chat,
        // so `"coordinator"` is omitted from the worker tree and its direct children are promoted
        // to `depth = 0`, shifting all descendants up by 1 indentation level.
        let mut children: BTreeMap<Option<&str>, Vec<&SwarmMember>> = BTreeMap::new();
        for member in roster.members.values() {
            if member.name == "coordinator" {
                continue;
            }
            let parent_key = member
                .parent
                .as_deref()
                .or(member.spawned_by.as_deref())
                .filter(|p| {
                    *p != member.name && *p != "coordinator" && roster.members.contains_key(*p)
                });
            children.entry(parent_key).or_default().push(member);
        }
        for list in children.values_mut() {
            list.sort_by(|a, b| {
                let state_rank = |st: MemberState| match st {
                    MemberState::Working => 0u8,
                    MemberState::Waiting => 1,
                    MemberState::Stopped => 2,
                    MemberState::Killed => 3,
                };
                state_rank(a.state)
                    .cmp(&state_rank(b.state))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }

        struct NodeTreeStats<'a> {
            member: &'a SwarmMember,
            depth: usize,
            total_descendants: usize,
            active_descendants: usize,
            ordered_children: Vec<&'a str>,
        }

        fn collect_stats<'a>(
            member: &'a SwarmMember,
            depth: usize,
            children: &BTreeMap<Option<&'a str>, Vec<&'a SwarmMember>>,
            visited: &mut BTreeSet<&'a str>,
            stats: &mut BTreeMap<&'a str, NodeTreeStats<'a>>,
            max_depth: &mut usize,
        ) -> (usize, usize) {
            if !visited.insert(member.name.as_str()) {
                return (0, 0);
            }
            *max_depth = (*max_depth).max(depth);
            let mut total_desc = 0usize;
            let mut active_desc = 0usize;
            let mut ordered_children = Vec::new();
            if let Some(kids) = children.get(&Some(member.name.as_str())) {
                for kid in kids {
                    if !visited.contains(kid.name.as_str()) {
                        ordered_children.push(kid.name.as_str());
                        let (sub_total, sub_active) =
                            collect_stats(kid, depth + 1, children, visited, stats, max_depth);
                        total_desc += sub_total;
                        active_desc += sub_active;
                    }
                }
            }
            stats.insert(
                member.name.as_str(),
                NodeTreeStats {
                    member,
                    depth,
                    total_descendants: total_desc,
                    active_descendants: active_desc,
                    ordered_children,
                },
            );
            let self_active = usize::from(is_member_active(member.state));
            (1 + total_desc, self_active + active_desc)
        }

        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut stats: BTreeMap<&str, NodeTreeStats<'_>> = BTreeMap::new();
        let mut root_names: Vec<&str> = Vec::new();
        let mut max_depth = 0usize;

        let roots = children.get(&None).cloned().unwrap_or_default();
        for root in roots {
            if !visited.contains(root.name.as_str()) {
                root_names.push(root.name.as_str());
                collect_stats(root, 0, &children, &mut visited, &mut stats, &mut max_depth);
            }
        }

        // Cycle-safe fallback: if any members formed a pure parent cycle with no root,
        // emit them deterministically at depth 0 so no worker is ever silently dropped.
        let remaining: Vec<&SwarmMember> = roster
            .members
            .values()
            .filter(|m| m.name != "coordinator" && !visited.contains(m.name.as_str()))
            .collect();
        for member in remaining {
            if !visited.contains(member.name.as_str()) {
                root_names.push(member.name.as_str());
                collect_stats(
                    member,
                    0,
                    &children,
                    &mut visited,
                    &mut stats,
                    &mut max_depth,
                );
            }
        }

        let collapsed_set = if apply_collapse {
            self.collapsed_swarm_nodes.get(key)
        } else {
            None
        };
        let mentions_map = self.unread_mentions_by_swarm.get(key);

        fn emit_rows<'a>(
            name: &'a str,
            stats: &BTreeMap<&'a str, NodeTreeStats<'a>>,
            collapsed_set: Option<&BTreeSet<String>>,
            mentions_map: Option<&BTreeMap<String, usize>>,
            selected_member: Option<&str>,
            rows: &mut Vec<SwarmTreeRow>,
        ) {
            let Some(node) = stats.get(name) else {
                return;
            };
            let member = node.member;
            let has_children = node.total_descendants > 0;
            let is_active = is_member_active(member.state);
            let is_retired = matches!(member.state, MemberState::Stopped | MemberState::Killed);
            let is_collapsed = collapsed_set.is_some_and(|s| s.contains(member.name.as_str()));
            let role_label =
                if has_children || member.name.to_ascii_lowercase().contains("director") {
                    "Director".to_owned()
                } else {
                    "Worker".to_owned()
                };
            let unread_mentions = mentions_map
                .and_then(|m| m.get(&member.name))
                .copied()
                .unwrap_or(0);

            rows.push(SwarmTreeRow {
                name: member.name.clone(),
                session_id: member.session_id.clone(),
                state: member.state,
                model: member.model.clone(),
                workspace_mode: member.workspace_mode,
                branch: member.branch.clone(),
                parent: member.parent.clone().or_else(|| member.spawned_by.clone()),
                spawned_by: member.spawned_by.clone(),
                host_peer: member.host_peer.clone(),
                depth: node.depth,
                prefix: String::new(),
                is_selected: selected_member == Some(member.name.as_str()),
                role_label,
                has_children,
                is_last_sibling: true,
                ancestor_continuations: Vec::new(),
                active_descendant_count: node.active_descendants,
                total_descendant_count: node.total_descendants,
                unread_mentions,
                is_active,
                is_retired,
                is_collapsed,
            });

            if !is_collapsed {
                for &child_name in &node.ordered_children {
                    emit_rows(
                        child_name,
                        stats,
                        collapsed_set,
                        mentions_map,
                        selected_member,
                        rows,
                    );
                }
            }
        }

        let mut rows = Vec::with_capacity(roster.members.len());
        let selected_member = self.selected_swarm_member.as_deref();
        for root_name in root_names {
            emit_rows(
                root_name,
                &stats,
                collapsed_set,
                mentions_map,
                selected_member,
                &mut rows,
            );
        }

        finalize_visible_tree_topology(&mut rows);
        (rows, max_depth)
    }

    /// Number of transcript entries currently loaded for backward-pagination counts.
    #[must_use]
    pub fn loaded_transcript_entry_count(&self) -> usize {
        if !self.transcript_entries.is_empty() {
            self.transcript_entries.len()
        } else if !self.rendered_entry_ids.is_empty() {
            self.rendered_entry_ids.len()
        } else {
            self.tree_entries.len()
        }
    }

    /// Hydrate session state directly from a list of entries and metadata (also convenient for tests).
    pub fn hydrate_session(
        &mut self,
        meta: SessionMeta,
        state: SessionState,
        entries: Vec<SessionEntry>,
        latest_seq: u64,
    ) {
        let sid = meta.session_id.clone();
        self.active_session_id = Some(sid.clone());
        self.model_config = meta.model.clone();
        self.session_meta = Some(meta);
        self.session_state = state;
        self.tree_entries = entries.clone();
        self.transcript_entries = entries;
        self.session_loading = false;
        self.pending_session_title = None;
        if latest_seq > self.after_seq(&EventScope::Session(sid.clone())) {
            self.last_seq_by_scope
                .insert(EventScope::Session(sid), latest_seq);
        }
        self.rebuild_transcript_from_tree();
    }

    /// Hydrate swarm roster + board directly (also convenient for tests).
    pub fn hydrate_swarm(
        &mut self,
        roster: SwarmRoster,
        board: Vec<BoardMessage>,
        latest_seq: u64,
    ) {
        let sw = roster.swarm_id.clone();
        let local_key = SwarmKey::local(sw.clone());
        if self.active_swarm_key().as_ref() != Some(&local_key) {
            self.selected_swarm_member = None;
        }
        self.active_swarm_id = Some(sw.clone());
        self.active_swarm_host_peer = None;
        self.swarm_loading = false;
        let member_count = roster.members.len();
        self.swarm_rosters.insert(local_key.clone(), roster.clone());
        if let Some(existing) = self.swarms.iter_mut().find(|s| s.key() == local_key) {
            existing.member_count = member_count;
            if !roster.title.is_empty() {
                existing.title = roster.title.clone();
            }
        } else {
            self.swarms.push(WebSwarmSummary {
                swarm_id: sw.clone(),
                title: roster.title.clone(),
                member_count,
                project: roster.project.clone(),
                host_peer: None,
            });
        }
        self.swarm_roster = Some(roster);
        self.board_messages.clear();
        self.board_message_views.clear();
        self.board_visible_limit = DEFAULT_BOARD_VISIBLE_LIMIT;
        self.insert_board_messages_batch(board);
        if latest_seq > self.after_seq(&EventScope::Swarm(sw.clone())) {
            self.last_seq_by_scope
                .insert(EventScope::Swarm(sw), latest_seq);
        }
    }

    // ---- Internal helpers ----

    fn switch_active_swarm_to_chat<T: WebTransport>(&mut self, transport: &mut T) {
        self.swarm_tab = SwarmTab::Chat;
        self.active_view = WebView::Transcript;
        if let Some(key) = self.active_swarm_key() {
            let belongs = self
                .active_session_id
                .as_ref()
                .is_some_and(|sid| self.session_belongs_to_swarm(sid, &key));
            if !belongs {
                if let Some(member_name) = self.pick_default_swarm_member(&key) {
                    self.handle_ui_event_inner(
                        UiEvent::JumpToWorker {
                            name: member_name,
                            swarm_id: Some(key.swarm_id.as_str().to_owned()),
                            host_peer: key.host_peer,
                        },
                        transport,
                    );
                } else {
                    // Never show another swarm's transcript under this swarm's Chat tab (`WUI-P0-06`).
                    self.save_active_session_to_cache();
                    self.session_open_seq = self.session_open_seq.wrapping_add(1);
                    self.active_session_id = None;
                    self.session_meta = None;
                    self.transcript.clear();
                    self.tree_entries.clear();
                    self.transcript_entries.clear();
                    self.rendered_entry_ids.clear();
                    self.turn_artifacts.clear();
                    self.pending_session_title = None;
                    self.session_loading = false;
                    self.bump_transcript_version();
                }
            }
        }
    }

    fn refresh_active_swarm_key<T: WebTransport>(&mut self, transport: &mut T) {
        if let Some(key) = self.active_swarm_key() {
            if let Some(remote_peer) = key.host_peer
                && self.is_remote_peer(&remote_peer)
            {
                let _ = self.dispatch_action(
                    WebAction::ProxyRemoteRpc {
                        peer_id: remote_peer.clone(),
                        method: "swarm.status".to_owned(),
                        params: json!({ "swarm_id": key.swarm_id }),
                    },
                    transport,
                );
                let _ = self.dispatch_action(
                    WebAction::ProxyRemoteRpc {
                        peer_id: remote_peer,
                        method: "board.list".to_owned(),
                        params: json!({ "swarm_id": key.swarm_id, "since_seq": 0 }),
                    },
                    transport,
                );
            } else {
                let _ = self.dispatch_action(
                    WebAction::OpenSwarm {
                        swarm_id: key.swarm_id,
                    },
                    transport,
                );
            }
        } else {
            let _ = self.dispatch_action(WebAction::ListSwarms, transport);
        }
    }

    fn execute_palette_action<T: WebTransport>(
        &mut self,
        action: PaletteAction,
        transport: &mut T,
    ) {
        match action {
            PaletteAction::OpenUserAgent => {
                self.handle_ui_event(UiEvent::OpenUserAgent, transport);
            }
            PaletteAction::OpenSession(sid) => {
                self.handle_ui_event(
                    UiEvent::OpenSession {
                        session_id: sid.as_str().to_owned(),
                    },
                    transport,
                );
            }
            PaletteAction::OpenSwarm(key) => {
                self.handle_ui_event(
                    UiEvent::OpenSwarm {
                        swarm_id: key.swarm_id.as_str().to_owned(),
                        host_peer: key.host_peer,
                    },
                    transport,
                );
            }
            PaletteAction::JumpToWorker { swarm_key, name } => {
                self.handle_ui_event(
                    UiEvent::JumpToWorker {
                        name,
                        swarm_id: Some(swarm_key.swarm_id.as_str().to_owned()),
                        host_peer: swarm_key.host_peer,
                    },
                    transport,
                );
            }
            PaletteAction::ToggleTheme => {
                self.handle_ui_event(UiEvent::ToggleTheme, transport);
            }
            PaletteAction::ToggleTrace => {
                self.handle_ui_event(UiEvent::ToggleTrace, transport);
            }
            PaletteAction::CompactSession => {
                self.handle_ui_event(UiEvent::CompactSession { focus: None }, transport);
            }
            PaletteAction::RefreshMeshNodes => {
                self.handle_ui_event(
                    UiEvent::RefreshGateway {
                        refresh_remote: true,
                    },
                    transport,
                );
            }
            PaletteAction::OpenPromoteModal => {
                self.handle_ui_event(UiEvent::OpenPromoteModal { session_id: None }, transport);
            }
            PaletteAction::OpenDiagnostics => {
                self.handle_ui_event(UiEvent::OpenDiagnostics, transport);
            }
            PaletteAction::OpenInspector(tab) => {
                self.handle_ui_event(UiEvent::SwitchInspectorTab { tab }, transport);
            }
            PaletteAction::OpenModal(modal) => {
                self.handle_ui_event(
                    UiEvent::OpenModal {
                        modal,
                        project: None,
                    },
                    transport,
                );
            }
        }
    }

    fn execute_slash_command<T: WebTransport>(&mut self, raw: &str, transport: &mut T) {
        let trimmed = raw.trim();
        let (cmd, rest) = match trimmed.find(char::is_whitespace) {
            Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
            None => (trimmed, ""),
        };
        let cmd_lower = cmd.to_ascii_lowercase();
        match cmd_lower.as_str() {
            "/model" => {
                if rest.is_empty() {
                    self.set_info_banner(format!(
                        "Active model: {} ({}). Usage: /model <name>",
                        self.model_config.model,
                        thinking_level_label(self.model_config.thinking_level)
                    ));
                } else {
                    self.handle_ui_event(
                        UiEvent::SetModelName {
                            model: rest.to_owned(),
                        },
                        transport,
                    );
                }
            }
            "/thinking" => {
                if let Some(level) = parse_thinking_level(rest) {
                    self.handle_ui_event(UiEvent::SetThinkingLevel { level }, transport);
                } else {
                    self.set_info_banner(
                        "Usage: /thinking <off|minimal|low|medium|high|xhigh|max>",
                    );
                }
            }
            "/search" => {
                self.apply_slash_tool_toggle(
                    "search",
                    rest,
                    self.model_config.google_search,
                    transport,
                );
            }
            "/url-context" | "/url" => {
                self.apply_slash_tool_toggle("url", rest, self.model_config.url_context, transport);
            }
            "/code-exec" | "/code" => {
                self.apply_slash_tool_toggle(
                    "code",
                    rest,
                    self.model_config.code_execution,
                    transport,
                );
            }
            "/persistent" => {
                self.apply_slash_tool_toggle(
                    "persistent",
                    rest,
                    self.model_config.persistent_mode,
                    transport,
                );
            }
            "/compact" => {
                let focus = if rest.is_empty() {
                    None
                } else {
                    Some(rest.to_owned())
                };
                self.handle_ui_event(UiEvent::CompactSession { focus }, transport);
            }
            "/send" | "/tree" | "/branches" | "/spawn" | "/digest" => {
                match parse_slash_command(trimmed) {
                    Ok(Some(ParsedSlashCommand::Send {
                        target,
                        prompt,
                        mode,
                        wait,
                    })) => {
                        self.handle_ui_event(
                            UiEvent::SendToAgent {
                                target,
                                prompt,
                                mode,
                                wait,
                            },
                            transport,
                        );
                    }
                    Ok(Some(ParsedSlashCommand::Branches)) => {
                        self.handle_ui_event(UiEvent::OpenBranchesModal, transport);
                    }
                    Ok(Some(ParsedSlashCommand::Tree { target })) => {
                        if let Some(target_path) = target {
                            if let Some(node_id) = self.resolve_agent_target_id(&target_path) {
                                self.handle_ui_event(
                                    UiEvent::SelectAgentNode {
                                        node_id,
                                        tab: Some(AgentTab::Chat),
                                    },
                                    transport,
                                );
                            } else {
                                self.set_info_banner(format!(
                                    "Agent target '{target_path}' not found; refreshing AgentTree…"
                                ));
                                let _ = self.dispatch_action(
                                    WebAction::AgentTree { swarm_id: None },
                                    transport,
                                );
                            }
                        } else {
                            let _ = self.dispatch_action(
                                WebAction::AgentTree { swarm_id: None },
                                transport,
                            );
                        }
                    }
                    Ok(Some(ParsedSlashCommand::Spawn { args: None })) => {
                        self.handle_ui_event(
                            UiEvent::OpenModal {
                                modal: ActiveModal::SpawnAgent,
                                project: None,
                            },
                            transport,
                        );
                    }
                    Ok(Some(ParsedSlashCommand::Spawn { args: Some(args) })) => {
                        self.handle_ui_event(
                            UiEvent::SpawnAgentNode {
                                parent: args.parent,
                                name: args.name,
                                project: args.project,
                                workspace_mode: args.workspace_mode,
                                skills: args.skills,
                                has_memory: args.has_memory,
                                privacy: args.privacy,
                                model: args.model,
                                brief: args.brief,
                                persistent: args.persistent,
                                new_board: args.new_board,
                            },
                            transport,
                        );
                    }
                    Ok(Some(ParsedSlashCommand::Digest { target, project })) => {
                        self.handle_ui_event(
                            UiEvent::RequestAgentDigest { target, project },
                            transport,
                        );
                    }
                    Ok(None) => {}
                    Err(msg) => {
                        self.set_info_banner(msg);
                    }
                }
            }
            "/tasks" => {
                self.handle_ui_event(UiEvent::OpenTasksModal, transport);
            }
            "/new-session" => {
                if rest.is_empty() {
                    self.handle_ui_event(
                        UiEvent::OpenModal {
                            modal: ActiveModal::NewSession,
                            project: None,
                        },
                        transport,
                    );
                } else {
                    self.handle_ui_event(
                        UiEvent::CreateSession {
                            workspace_path: rest.to_owned(),
                            title: None,
                            skills: Vec::new(),
                            workspace_mode: None,
                            project: None,
                        },
                        transport,
                    );
                }
            }
            "/new-swarm" => {
                self.handle_ui_event(
                    UiEvent::OpenModal {
                        modal: ActiveModal::NewSwarm,
                        project: None,
                    },
                    transport,
                );
            }
            "/inbox" => {
                self.handle_ui_event(UiEvent::OpenInbox, transport);
            }
            "/diagnostics" => {
                self.handle_ui_event(UiEvent::OpenDiagnostics, transport);
            }
            "/trace" => {
                if let Some(target) = parse_toggle_arg(rest, self.show_trace) {
                    self.handle_ui_event(UiEvent::SetTraceVisible { visible: target }, transport);
                } else {
                    self.set_info_banner("Usage: /trace [on|off]");
                }
            }
            "/promote" => {
                if rest.is_empty() {
                    self.handle_ui_event(
                        UiEvent::OpenPromoteModal {
                            session_id: self
                                .active_session_id
                                .as_ref()
                                .map(|s| s.as_str().to_owned()),
                        },
                        transport,
                    );
                } else if let Some(session_id) = self.active_session_id.clone() {
                    let (swarm_id_raw, title_raw) = match rest.find(char::is_whitespace) {
                        Some(idx) => (&rest[..idx], rest[idx..].trim()),
                        None => (rest, ""),
                    };
                    let title = if title_raw.is_empty() {
                        None
                    } else {
                        Some(title_raw.to_owned())
                    };
                    self.handle_ui_event(
                        UiEvent::PromoteSession {
                            session_id,
                            swarm_id: SwarmId::from(swarm_id_raw),
                            title,
                            project: None,
                        },
                        transport,
                    );
                } else {
                    self.set_info_banner("No active solo session to promote.");
                }
            }
            _ => {
                self.set_info_banner(format!(
                    "Unknown slash command '{cmd}'. Type / to see available commands."
                ));
            }
        }
    }

    fn apply_slash_tool_toggle<T: WebTransport>(
        &mut self,
        tool: &str,
        arg: &str,
        current: bool,
        transport: &mut T,
    ) {
        let Some(target) = parse_toggle_arg(arg, current) else {
            self.set_info_banner(format!("Usage: /{tool} [on|off]"));
            return;
        };
        if target != current {
            self.handle_ui_event(
                UiEvent::ToggleToolFlag {
                    tool: tool.to_owned(),
                },
                transport,
            );
        } else if let Some(session_id) = self.active_session_id.clone() {
            let (google_search, url_context, code_execution, persistent_mode) = match tool {
                "search" => (Some(target), None, None, None),
                "url" => (None, Some(target), None, None),
                "code" => (None, None, Some(target), None),
                "persistent" => (None, None, None, Some(target)),
                _ => return,
            };
            let _ = self.dispatch_action(
                WebAction::SetTools {
                    session_id,
                    google_search,
                    url_context,
                    code_execution,
                    persistent_mode,
                },
                transport,
            );
        }
    }

    fn alloc_request(
        &mut self,
        method: &str,
        params: Value,
        pending: PendingRequest,
    ) -> RpcRequest {
        let id = RpcId::Number(self.next_rpc_id);
        self.next_rpc_id = self.next_rpc_id.saturating_add(1);
        // Keep PendingRequest::Subscribe bounded to at most 1 entry per EventScope so
        // repeated reconnects over UiEffect::SubscribeEvents never leak pending_requests,
        // while preserving latest_seq updates when an explicit subscribe RPC response arrives.
        if let PendingRequest::Subscribe(ref scope) = pending {
            self.pending_requests.retain(
                |_, existing| !matches!(existing, PendingRequest::Subscribe(s) if s == scope),
            );
        }
        self.pending_requests.insert(id.clone(), pending);
        RpcRequest::new(id, method, params)
    }

    fn apply_rpc_response(&mut self, resp: RpcResponse) {
        let pending = self.pending_requests.remove(&resp.id);
        if matches!(pending, Some(PendingRequest::UserAgentInit(None))) {
            // Status already supplied the initial session. A late init (including
            // "already initialized") must not reset a turn or clear a newer banner.
            return;
        }
        match resp.outcome {
            RpcOutcome::Err(err) => {
                let source = pending
                    .as_ref()
                    .map(PendingRequest::diagnostic_label)
                    .unwrap_or("rpc");
                self.record_diagnostic_error(source, Some(err.code), err.message.clone());
                if matches!(
                    pending,
                    Some(
                        PendingRequest::DaemonInfo
                            | PendingRequest::MeshStatus
                            | PendingRequest::PolicyGet
                            | PendingRequest::MeshBudgetSummary
                    )
                ) {
                    self.update_diagnostics_loading_flag();
                }
                // PR-02 graceful fallback: if an older daemon lacks `board.list`, fall back directly to `board.tail`.
                if err.code == -32601 {
                    match &pending {
                        Some(PendingRequest::BoardList {
                            swarm_id,
                            since_seq,
                        }) => {
                            self.pending_followups.push(WebAction::TailBoard {
                                swarm_id: swarm_id.clone(),
                                since_seq: *since_seq,
                            });
                            return;
                        }
                        Some(PendingRequest::ProxyRemoteRpc {
                            peer_id,
                            method,
                            target_swarm_id: Some(sw),
                            ..
                        }) if method == "board.list" => {
                            self.pending_followups.push(WebAction::ProxyRemoteRpc {
                                peer_id: peer_id.clone(),
                                method: "board.tail".to_owned(),
                                params: json!({ "swarm_id": sw, "since_seq": 0 }),
                            });
                            return;
                        }
                        _ => {}
                    }
                }
                // PR-02 graceful fallback: if an older daemon lacks `agent.spawn` (Solo), fall back to `session.create`.
                if err.code == -32601
                    && let Some(PendingRequest::AgentSpawn {
                        kind: AgentKind::Solo,
                        workspace_path,
                        title,
                    }) = pending
                {
                    self.pending_followups.push(WebAction::CreateSession {
                        workspace_path,
                        title,
                    });
                    return;
                }
                let mut err_dirty = DIRTY_NONE;
                match &pending {
                    Some(PendingRequest::SessionOpen {
                        session_id,
                        req_seq,
                        is_prefetch,
                        is_prepend,
                    }) => {
                        if *is_prefetch {
                            self.in_flight_prefetches.remove(session_id);
                            return;
                        }
                        if *is_prepend {
                            self.loading_older_entries = false;
                            err_dirty |= DIRTY_TRANSCRIPT | DIRTY_HEADER;
                        } else if *req_seq == self.session_open_seq
                            && self.active_session_id.as_ref() == Some(session_id)
                        {
                            self.session_loading = false;
                            self.pending_session_title = None;
                            self.loading_cos_target = None;
                            err_dirty |= DIRTY_TRANSCRIPT | DIRTY_HEADER;
                        }
                    }
                    Some(PendingRequest::CosEnable { project }) => {
                        let target = ScopeId::from(format!("cos.{}", project.as_str()));
                        if self.loading_cos_target.as_ref() == Some(&target) {
                            self.loading_cos_target = None;
                        }
                        err_dirty |= DIRTY_WORKSPACE | DIRTY_HEADER | DIRTY_SIDEBAR;
                    }
                    Some(PendingRequest::CosDisable { .. }) => {
                        err_dirty |= DIRTY_WORKSPACE | DIRTY_HEADER | DIRTY_SIDEBAR;
                    }
                    Some(PendingRequest::CosList | PendingRequest::CosStatus { .. }) => {}
                    Some(PendingRequest::UserAgentInit(Some(init))) => {
                        // init_pinned_cos rejects an existing CoS. If its status is
                        // still pending, let that reply complete this same request.
                        if !matches!(init.purpose, CosInitPurpose::Handoff(_))
                            && err.code == -32010
                            && err.message.contains("is already initialized")
                            && let Some(status) = self
                                .pending_requests
                                .values_mut()
                                .find(|r| matches!(r, PendingRequest::UserAgentStatus))
                        {
                            *status = PendingRequest::UserAgentInit(Some(init.clone()));
                            return;
                        }
                        self.pending_cos_prompts.clear();
                        if init.owns_loading(self) {
                            self.clear_pinned_loading();
                        }
                        err_dirty |= DIRTY_TRANSCRIPT | DIRTY_HEADER;
                    }
                    Some(
                        PendingRequest::SwarmStatus(_)
                        | PendingRequest::BoardTail(_)
                        | PendingRequest::BoardList { .. },
                    ) => {
                        self.swarm_loading = false;
                        if matches!(pending, Some(PendingRequest::SwarmStatus(_)))
                            && self.pending_open_coordinator_swarm.is_some()
                        {
                            self.pending_open_coordinator_swarm = None;
                            self.session_loading = false;
                            err_dirty |= DIRTY_TRANSCRIPT;
                        }
                        err_dirty |= DIRTY_WORKSPACE | DIRTY_HEADER;
                    }
                    Some(PendingRequest::InboxList) => {
                        self.inbox_loading = false;
                        err_dirty |= DIRTY_WORKSPACE;
                    }
                    Some(PendingRequest::ProxyRemoteRpc {
                        method,
                        target_session_id,
                        req_seq,
                        ..
                    }) => {
                        if method == "session.open"
                            && *req_seq == self.session_open_seq
                            && target_session_id.as_ref() == self.active_session_id.as_ref()
                        {
                            self.session_loading = false;
                            self.pending_session_title = None;
                            self.loading_cos_target = None;
                            err_dirty |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                        } else if matches!(
                            method.as_str(),
                            "swarm.status" | "board.list" | "board.tail"
                        ) {
                            self.swarm_loading = false;
                            if method == "swarm.status"
                                && self.pending_open_coordinator_swarm.is_some()
                            {
                                self.pending_open_coordinator_swarm = None;
                                self.session_loading = false;
                                err_dirty |= DIRTY_TRANSCRIPT;
                            }
                            err_dirty |= DIRTY_WORKSPACE | DIRTY_HEADER;
                        }
                    }
                    _ => {}
                }
                if matches!(pending, Some(PendingRequest::Prompt)) {
                    self.queued_prompts.clear();
                    if self.session_state == SessionState::Waiting {
                        self.session_state = SessionState::Idle;
                    }
                    err_dirty |= DIRTY_COMPOSER | DIRTY_HEADER;
                }
                // Surface failed inbox mutations inline on the affected card/approval so they
                // can never fail silently.
                let safe_err = sanitize_error_message(&err.message);
                match &pending {
                    Some(
                        PendingRequest::RespondCard { card_id, .. }
                        | PendingRequest::TriageInbox { card_id, .. },
                    ) => {
                        self.inbox_card_errors.insert(
                            card_id.clone(),
                            format!("Failed ({}): {safe_err}", err.code),
                        );
                        err_dirty |= DIRTY_WORKSPACE;
                    }
                    Some(
                        PendingRequest::InboxApprove { approval_id }
                        | PendingRequest::InboxDeny { approval_id },
                    ) => {
                        self.inbox_card_errors.insert(
                            approval_id.clone(),
                            format!("Failed ({}): {safe_err}", err.code),
                        );
                        err_dirty |= DIRTY_WORKSPACE;
                    }
                    Some(PendingRequest::ArtifactCardShow {
                        card_id,
                        request_gen,
                        ..
                    }) => {
                        if *request_gen == self.drawer_request_gen
                            && self.artifact_drawer.open
                            && self.artifact_drawer.card_id.as_deref() == Some(card_id.as_str())
                            && self.artifact_drawer.content_text.is_none()
                            && self.artifact_drawer.content_data_uri.is_none()
                            && !self.has_pending_artifact_read_for(card_id, *request_gen)
                        {
                            self.artifact_drawer.loading = false;
                            self.artifact_drawer.error = Some(format!(
                                "Failed to load artifact ({}): {safe_err}",
                                err.code
                            ));
                            err_dirty |= DIRTY_SHELL | DIRTY_WORKSPACE;
                        }
                    }
                    Some(PendingRequest::ArtifactRead {
                        card_id,
                        tab_index,
                        request_gen,
                        ..
                    }) => {
                        let tab_matches = self.artifact_drawer.active_tab == *tab_index
                            || self.drawer_pending_tab == Some(*tab_index);
                        if *request_gen == self.drawer_request_gen
                            && self.artifact_drawer.open
                            && self.artifact_drawer.card_id.as_deref() == Some(card_id.as_str())
                            && tab_matches
                        {
                            self.artifact_drawer.loading = false;
                            if self.artifact_drawer.content_text.is_none()
                                && self.artifact_drawer.content_data_uri.is_none()
                            {
                                self.artifact_drawer.error = Some(format!(
                                    "Failed to read artifact ({}): {safe_err}",
                                    err.code
                                ));
                            }
                            err_dirty |= DIRTY_SHELL | DIRTY_WORKSPACE;
                        }
                    }
                    Some(PendingRequest::FileRead {
                        rel_path,
                        tab_index,
                        request_gen,
                    }) if *request_gen == self.drawer_request_gen
                        && self.artifact_drawer.open
                        && self.artifact_drawer.active_tab == *tab_index
                        && self
                            .artifact_drawer
                            .active_item()
                            .and_then(|t| t.rel_path.as_deref())
                            == Some(rel_path.as_str()) =>
                    {
                        self.artifact_drawer.loading = false;
                        self.artifact_drawer.error =
                            Some(format!("Failed to read file ({}): {safe_err}", err.code));
                        err_dirty |= DIRTY_SHELL | DIRTY_WORKSPACE;
                    }
                    _ => {}
                }
                // Internal RPC / daemon command failures route quietly into Diagnostics
                // (`recent_rpc_errors`) rather than shouting over the workspace via `status_banner`.
                err_dirty |= DIRTY_DIAGNOSTICS | DIRTY_SIDEBAR;
                self.dirty_mask |= err_dirty;
            }
            RpcOutcome::Ok(val) => {
                // Only user-initiated mutating RPCs clear the status banner; background refreshes
                // (`SwarmList`, `SessionList`, `BoardTail`, `InboxList`, etc.) must never wipe an
                // active error banner.
                if pending
                    .as_ref()
                    .is_some_and(PendingRequest::is_user_mutating)
                {
                    self.clear_banner();
                    self.dirty_mask |= DIRTY_SHELL;
                }
                match pending {
                    Some(PendingRequest::SessionList) => {
                        self.apply_session_list_payload(&val);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_modal == ActiveModal::CommandPalette {
                            self.dirty_mask |= DIRTY_PALETTE_LIST;
                        }
                    }
                    Some(PendingRequest::SessionCreate) => {
                        self.apply_session_create_payload(&val);
                        self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_SIDEBAR | DIRTY_HEADER;
                    }
                    Some(PendingRequest::SessionOpen {
                        session_id,
                        req_seq,
                        is_prefetch,
                        is_prepend,
                    }) => {
                        if is_prefetch {
                            self.in_flight_prefetches.remove(&session_id);
                            self.cache_session_open_payload(session_id, &val, None);
                        } else if is_prepend {
                            if req_seq == self.session_open_seq
                                && self.is_active_session(&session_id)
                            {
                                self.apply_older_entries_payload(session_id, &val);
                                self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER;
                            } else {
                                self.loading_older_entries = false;
                            }
                        } else if req_seq != self.session_open_seq
                            || (self.active_session_id.is_some()
                                && self.active_session_id.as_ref() != Some(&session_id))
                        {
                            // Stale out-of-order switch response: cache it, never clobber active view (`WUI-P0-06`).
                            self.cache_session_open_payload(session_id, &val, None);
                        } else {
                            self.apply_session_open_payload(session_id, &val);
                            if self.active_view == WebView::Transcript
                                || (self.active_view == WebView::Project
                                    && self.project_tab == ProjectTab::Chat)
                            {
                                self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                            } else {
                                self.dirty_mask |= DIRTY_HEADER | DIRTY_SIDEBAR;
                            }
                        }
                    }
                    Some(PendingRequest::SessionTree {
                        session_id,
                        req_seq,
                    }) => {
                        if req_seq == self.session_open_seq && self.is_active_session(&session_id) {
                            self.apply_session_tree_payload(session_id, &val);
                            self.dirty_mask |= DIRTY_HEADER;
                            if self.active_modal == ActiveModal::Branches {
                                self.dirty_mask |= DIRTY_MODAL;
                            }
                        }
                    }
                    Some(PendingRequest::SwitchBranch {
                        session_id,
                        target_id,
                    }) => {
                        let new_head = val
                            .get("new_head_id")
                            .and_then(|v| serde_json::from_value::<EntryId>(v.clone()).ok())
                            .unwrap_or(target_id);
                        self.handle_branch_switch_update(session_id, new_head);
                        self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER;
                        if self.active_modal == ActiveModal::Branches {
                            self.dirty_mask |= DIRTY_MODAL;
                        }
                    }
                    Some(PendingRequest::SwarmList) => {
                        self.apply_swarm_list_payload(&val);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_view == WebView::Swarm {
                            self.dirty_mask |= DIRTY_HEADER;
                        }
                    }
                    Some(PendingRequest::SwarmCreate) => {
                        self.apply_swarm_create_payload(&val);
                        self.dirty_mask |= DIRTY_TRANSCRIPT
                            | DIRTY_WORKSPACE
                            | DIRTY_SIDEBAR
                            | DIRTY_HEADER
                            | DIRTY_COMPOSER;
                    }
                    Some(PendingRequest::SwarmStatus(sw)) => {
                        self.apply_swarm_status_payload(sw, &val);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_view == WebView::Swarm {
                            self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                        }
                    }
                    Some(
                        PendingRequest::BoardTail(sw)
                        | PendingRequest::BoardList { swarm_id: sw, .. },
                    ) => {
                        self.apply_board_tail_payload(sw, &val);
                        if self.active_view == WebView::Swarm {
                            self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                        }
                    }
                    Some(PendingRequest::ProjectList) => {
                        self.apply_project_list_payload(&val);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                    }
                    Some(PendingRequest::UserAgentStatus) => {
                        self.apply_user_agent_payload(&val, None);
                    }
                    Some(PendingRequest::UserAgentInit(init)) => {
                        self.apply_user_agent_payload(&val, init);
                    }
                    Some(PendingRequest::CosList) => {
                        self.apply_cos_list_payload(&val);
                        self.dirty_mask |= DIRTY_SIDEBAR | DIRTY_HEADER;
                        if self.active_view == WebView::Project {
                            self.dirty_mask |= DIRTY_WORKSPACE;
                        }
                    }
                    Some(PendingRequest::CosEnable { .. }) => {
                        self.apply_cos_mutation_payload(&val, true);
                        self.dirty_mask |=
                            DIRTY_WORKSPACE | DIRTY_HEADER | DIRTY_SIDEBAR | DIRTY_COMPOSER;
                    }
                    Some(PendingRequest::CosDisable { .. }) => {
                        self.apply_cos_mutation_payload(&val, false);
                        self.dirty_mask |=
                            DIRTY_WORKSPACE | DIRTY_HEADER | DIRTY_SIDEBAR | DIRTY_COMPOSER;
                    }
                    Some(PendingRequest::CosStatus { .. }) => {
                        self.apply_cos_mutation_payload(&val, false);
                        self.dirty_mask |= DIRTY_SIDEBAR | DIRTY_HEADER;
                        if self.active_view == WebView::Project {
                            self.dirty_mask |= DIRTY_WORKSPACE;
                        }
                    }
                    Some(PendingRequest::ModelsList) => {
                        self.apply_models_list_payload(&val);
                        self.dirty_mask |= DIRTY_COMPOSER;
                    }
                    Some(PendingRequest::TaskList) => {
                        self.apply_task_list_payload(&val);
                        self.dirty_mask |= DIRTY_HEADER;
                        if self.active_modal == ActiveModal::Tasks {
                            self.dirty_mask |= DIRTY_MODAL;
                        }
                    }
                    Some(PendingRequest::TaskKill(tid)) => {
                        for t in &mut self.tasks {
                            if t.id == tid {
                                t.state = TaskState::Killed;
                            }
                        }
                        self.dirty_mask |= DIRTY_HEADER;
                        if self.active_modal == ActiveModal::Tasks {
                            self.dirty_mask |= DIRTY_MODAL;
                        }
                    }
                    Some(PendingRequest::Subscribe(scope)) => {
                        if let Some(latest) = val.get("latest_seq").and_then(Value::as_u64) {
                            let current = self.after_seq(&scope);
                            let no_replay = val.get("replayed").and_then(Value::as_u64) == Some(0);
                            let no_snapshot =
                                val.get("snapshot_required").and_then(Value::as_bool) != Some(true);
                            if latest > current && no_replay && no_snapshot {
                                self.last_seq_by_scope.insert(scope, latest);
                            }
                        }
                    }
                    Some(PendingRequest::GatewaySnapshot) => {
                        self.apply_gateway_snapshot_payload(&val);
                        self.dirty_mask |= DIRTY_SIDEBAR | DIRTY_HEADER;
                        if self.active_view == WebView::Inbox {
                            self.dirty_mask |= DIRTY_WORKSPACE;
                        }
                        if self.diagnostics_open {
                            self.dirty_mask |= DIRTY_DIAGNOSTICS;
                        }
                        if self.active_modal == ActiveModal::Nodes {
                            self.dirty_mask |= DIRTY_MODAL;
                        }
                    }
                    Some(PendingRequest::MeshList) => {
                        self.apply_mesh_list_payload(&val);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.diagnostics_open {
                            self.dirty_mask |= DIRTY_DIAGNOSTICS;
                        }
                        if self.active_modal == ActiveModal::Nodes {
                            self.dirty_mask |= DIRTY_MODAL;
                        }
                    }
                    Some(PendingRequest::ProxyRemoteRpc {
                        peer_id,
                        method,
                        target_session_id,
                        target_swarm_id,
                        req_seq,
                    }) => {
                        let is_stale_session_open =
                            matches!(method.as_str(), "session.open" | "session.tree")
                                && (req_seq != self.session_open_seq
                                    || target_session_id.as_ref().is_some_and(|sid| {
                                        self.active_session_id.is_some()
                                            && self.active_session_id.as_ref() != Some(sid)
                                    }));
                        if is_stale_session_open {
                            if method == "session.open"
                                && let Some(sid) = target_session_id
                            {
                                let inner = val.get("result").unwrap_or(&val);
                                let node_label = self.peer_label(&peer_id);
                                self.cache_session_open_payload(
                                    sid.clone(),
                                    inner,
                                    Some(RemoteSessionContext {
                                        peer_id,
                                        node_label,
                                        session_id: sid,
                                    }),
                                );
                            }
                        } else {
                            self.apply_proxy_remote_rpc_payload(
                                peer_id,
                                &method,
                                target_session_id,
                                target_swarm_id,
                                &val,
                            );
                            match method.as_str() {
                                "session.open" => {
                                    self.dirty_mask |=
                                        DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
                                }
                                "swarm.status" | "board.list" | "board.tail" => {
                                    self.dirty_mask |= DIRTY_SIDEBAR;
                                    if self.active_view == WebView::Swarm {
                                        self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                                    }
                                }
                                _ => {
                                    self.dirty_mask |= DIRTY_HEADER;
                                }
                            }
                        }
                    }
                    Some(PendingRequest::InboxList) => {
                        self.apply_inbox_list_payload(&val);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_view == WebView::Inbox {
                            self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                        }
                    }
                    Some(PendingRequest::InboxApprove { approval_id }) => {
                        self.apply_inbox_decision_payload(&approval_id, &val, true);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_view == WebView::Inbox {
                            self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                        }
                    }
                    Some(PendingRequest::InboxDeny { approval_id }) => {
                        self.apply_inbox_decision_payload(&approval_id, &val, false);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_view == WebView::Inbox {
                            self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                        }
                    }
                    Some(PendingRequest::PromoteSession {
                        session_id,
                        swarm_id,
                    }) => {
                        self.apply_promote_session_payload(session_id, swarm_id, &val);
                        self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_SIDEBAR | DIRTY_HEADER;
                    }
                    Some(PendingRequest::SetModel | PendingRequest::SetTools) => {
                        if let Some(m) = val
                            .get("model")
                            .and_then(|v| serde_json::from_value::<ModelConfig>(v.clone()).ok())
                        {
                            self.model_config = m;
                        }
                        self.dirty_mask |= DIRTY_COMPOSER | DIRTY_HEADER;
                    }
                    Some(PendingRequest::DaemonInfo) => {
                        if let Ok(info) = serde_json::from_value::<DaemonInfoSnapshot>(val) {
                            self.daemon_info = Some(info);
                            self.diagnostics_refresh_count =
                                self.diagnostics_refresh_count.saturating_add(1);
                        }
                        self.update_diagnostics_loading_flag();
                        self.dirty_mask |= DIRTY_ONBOARDING | DIRTY_SHELL;
                        if self.diagnostics_open {
                            self.dirty_mask |= DIRTY_DIAGNOSTICS;
                        }
                    }
                    Some(PendingRequest::MeshStatus) => {
                        if let Ok(status) = serde_json::from_value::<MeshStatusSnapshot>(val) {
                            self.local_peer_id = Some(status.peer_id.clone());
                            self.mesh_status = Some(status);
                            self.diagnostics_refresh_count =
                                self.diagnostics_refresh_count.saturating_add(1);
                        }
                        self.update_diagnostics_loading_flag();
                        if self.diagnostics_open {
                            self.dirty_mask |= DIRTY_DIAGNOSTICS;
                        }
                        if self.active_modal == ActiveModal::Nodes {
                            self.dirty_mask |= DIRTY_MODAL;
                        }
                    }
                    Some(PendingRequest::PolicyGet) => {
                        if let Ok(policy) = serde_json::from_value::<InboundPolicySnapshot>(val) {
                            self.inbound_policy = Some(policy);
                            self.diagnostics_refresh_count =
                                self.diagnostics_refresh_count.saturating_add(1);
                        }
                        self.update_diagnostics_loading_flag();
                        if self.diagnostics_open {
                            self.dirty_mask |= DIRTY_DIAGNOSTICS;
                        }
                    }
                    Some(PendingRequest::MeshBudgetSummary) => {
                        if let Ok(summary) = serde_json::from_value::<BudgetSummarySnapshot>(val) {
                            self.cross_node_budgets = summary.budgets.clone();
                            self.budget_summary = Some(summary);
                            self.diagnostics_refresh_count =
                                self.diagnostics_refresh_count.saturating_add(1);
                        }
                        self.update_diagnostics_loading_flag();
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.diagnostics_open {
                            self.dirty_mask |= DIRTY_DIAGNOSTICS;
                        }
                    }
                    Some(PendingRequest::RespondCard { card_id, .. }) => {
                        self.apply_card_response_payload(&card_id, &val);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if matches!(self.active_view, WebView::Inbox | WebView::Swarm) {
                            self.dirty_mask |= DIRTY_WORKSPACE;
                        }
                    }
                    Some(PendingRequest::TriageInbox {
                        card_id,
                        snoozed_until_ms,
                        wake_on_activity,
                    }) => {
                        self.apply_inbox_triage_payload(
                            &card_id,
                            snoozed_until_ms,
                            wake_on_activity,
                            &val,
                        );
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_view == WebView::Inbox {
                            self.dirty_mask |= DIRTY_WORKSPACE;
                        }
                    }
                    Some(PendingRequest::AgentList { scoped }) => {
                        self.apply_agent_list_payload(&val, scoped);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_view == WebView::Swarm && self.swarm_tab == SwarmTab::Agents
                        {
                            self.dirty_mask |= DIRTY_WORKSPACE;
                        }
                        if self.active_modal == ActiveModal::SpawnAgent {
                            self.dirty_mask |= DIRTY_MODAL;
                        }
                    }
                    Some(PendingRequest::AgentTree { scoped }) => {
                        self.apply_agent_tree_payload(&val, scoped);
                        self.dirty_mask |= DIRTY_SIDEBAR;
                        if self.active_view == WebView::Swarm && self.swarm_tab == SwarmTab::Agents
                        {
                            self.dirty_mask |= DIRTY_WORKSPACE;
                        }
                        if self.active_modal == ActiveModal::SpawnAgent {
                            self.dirty_mask |= DIRTY_MODAL;
                        }
                    }
                    Some(PendingRequest::AgentSpawn { .. }) => {
                        self.apply_agent_spawn_payload(&val);
                        self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_SIDEBAR | DIRTY_HEADER;
                    }
                    Some(PendingRequest::AgentSend { target }) => {
                        self.apply_agent_send_payload(&target, &val);
                        self.dirty_mask |= DIRTY_SIDEBAR | DIRTY_HEADER | DIRTY_COMPOSER;
                    }
                    Some(PendingRequest::AgentDigest { target }) => {
                        self.apply_agent_digest_payload(target.as_deref(), &val);
                        self.dirty_mask |= DIRTY_SIDEBAR | DIRTY_HEADER | DIRTY_TOASTS;
                    }
                    Some(PendingRequest::Cancel) => {
                        self.queued_prompts.clear();
                        self.dirty_mask |= DIRTY_COMPOSER | DIRTY_HEADER;
                    }
                    Some(PendingRequest::Prompt | PendingRequest::Compact) => {
                        self.dirty_mask |= DIRTY_COMPOSER | DIRTY_HEADER;
                    }
                    Some(PendingRequest::ArtifactCardShow {
                        card_id,
                        scope_id,
                        request_gen,
                    }) => {
                        self.apply_artifact_card_show_payload(
                            &card_id,
                            scope_id.as_deref(),
                            request_gen,
                            &val,
                        );
                        self.dirty_mask |= DIRTY_SHELL | DIRTY_WORKSPACE;
                    }
                    Some(PendingRequest::ArtifactRead {
                        card_id,
                        tab_index,
                        request_gen,
                        ..
                    }) => {
                        self.apply_artifact_read_payload(&card_id, tab_index, request_gen, &val);
                        self.dirty_mask |= DIRTY_SHELL | DIRTY_WORKSPACE;
                    }
                    Some(PendingRequest::FileRead {
                        rel_path,
                        tab_index,
                        request_gen,
                    }) => {
                        self.apply_file_read_payload(&rel_path, tab_index, request_gen, &val);
                        self.dirty_mask |= DIRTY_SHELL | DIRTY_WORKSPACE;
                    }
                    Some(PendingRequest::BoardPost) if self.active_view == WebView::Swarm => {
                        self.dirty_mask |= DIRTY_WORKSPACE;
                    }
                    Some(PendingRequest::BoardPost) => {}
                    None => {}
                }
            }
        }
    }

    fn apply_session_list_payload(&mut self, val: &Value) {
        let Some(arr) = val
            .get("sessions")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
        else {
            return;
        };
        let mut parsed = Vec::with_capacity(arr.len());
        let mut seen_local = BTreeSet::new();
        for item in arr {
            if let Some(summary) = parse_session_summary_value(item, None)
                && seen_local.insert(summary.session_id.clone())
            {
                parsed.push(summary);
            }
        }
        let has_unseen_swarm = parsed.iter().any(|s| {
            s.swarm_id.as_ref().is_some_and(|sw| {
                let key = SwarmKey::local(sw.clone());
                !self.swarms.iter().any(|existing| existing.key() == key)
            })
        });
        // Preserve remote sessions hydrated from `mesh.gateway.snapshot` while replacing local ones.
        let mut merged = parsed;
        let mut seen_remote = BTreeSet::new();
        for existing in self.sessions.drain(..) {
            if let Some(peer) = &existing.host_peer
                && seen_remote.insert((peer.clone(), existing.session_id.clone()))
            {
                merged.push(existing);
            }
        }
        self.sessions = merged;
        if has_unseen_swarm
            && !self
                .pending_followups
                .iter()
                .any(|a| matches!(a, WebAction::ListSwarms))
        {
            self.pending_followups.push(WebAction::ListSwarms);
        }
    }

    fn apply_session_create_payload(&mut self, val: &Value) {
        if let Some(summary) = parse_session_summary_value(val, None) {
            let sid = summary.session_id.clone();
            let model = summary
                .model
                .clone()
                .unwrap_or_else(|| self.model_config.clone());
            let meta = SessionMeta {
                session_id: sid.clone(),
                project_key: summary.project_key.clone().unwrap_or_default(),
                workspace_path: summary.workspace_path.clone(),
                title: summary.title.clone(),
                model,
                created_at_ms: 0,
                head_id: None,
                swarm_id: summary.swarm_id.clone(),
                agent_name: summary.agent_name.clone(),
                is_reflector: false,
                direnv_mode: None,
            };
            if !self
                .sessions
                .iter()
                .any(|s| s.host_peer.is_none() && s.session_id == sid)
            {
                self.sessions.insert(0, summary);
            }
            self.pending_open_coordinator_swarm = None;
            self.remote_session_view = None;
            if meta.swarm_id.is_none() {
                self.active_swarm_id = None;
                self.active_swarm_host_peer = None;
                self.swarm_roster = None;
                self.selected_swarm_member = None;
            }
            self.active_view = WebView::Transcript;
            self.hydrate_session(meta, SessionState::Idle, Vec::new(), 0);
            self.pending_followups.push(WebAction::Subscribe {
                scope: EventScope::Session(sid),
                after_seq: None,
            });
        }
    }

    fn apply_session_open_payload(&mut self, sid: SessionId, val: &Value) {
        self.session_loading = false;
        self.pending_session_title = None;
        self.loading_cos_target = None;
        self.loading_older_entries = false;
        if val.get("found").and_then(Value::as_bool) == Some(false) {
            self.set_info_banner(format!("Session '{sid}' not found."));
            return;
        }
        let entries = val
            .get("entries")
            .and_then(|v| serde_json::from_value::<Vec<SessionEntry>>(v.clone()).ok())
            .unwrap_or_default();
        let state = val
            .get("session")
            .and_then(|s| s.get("state"))
            .or_else(|| val.get("state"))
            .and_then(|v| serde_json::from_value::<SessionState>(v.clone()).ok())
            .unwrap_or_default();
        let latest_seq = val
            .get("latest_seq")
            .or_else(|| val.get("last_seq"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total_entries = val
            .get("total_entries")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(entries.len());
        let has_more = val
            .get("has_more")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let next_before_id = val
            .get("next_before_id")
            .and_then(Value::as_str)
            .map(EntryId::from)
            .or_else(|| {
                if has_more {
                    entries.first().map(|e| e.id.clone())
                } else {
                    None
                }
            });

        if let Some(meta) = self.hydrate_session_meta_from_payload(&sid, val, &entries) {
            self.hydrate_session(meta, state, entries, latest_seq);
        } else {
            self.active_session_id = Some(sid);
            self.session_meta = None;
            self.session_state = state;
            self.tree_entries = entries.clone();
            self.transcript_entries = entries;
            self.rebuild_transcript_from_tree();
        }
        if matches!(state, SessionState::Idle | SessionState::Waiting) {
            self.clear_active_turn_indicators();
            self.session_state = state;
        }
        self.session_total_entries = total_entries.max(self.transcript_entries.len());
        self.has_older_entries = has_more;
        self.oldest_entry_id = next_before_id;
        self.divergent_branch = parse_divergent_branch_notice(val);
        self.save_active_session_to_cache();
    }

    fn cache_session_open_payload(
        &mut self,
        sid: SessionId,
        val: &Value,
        remote_context: Option<RemoteSessionContext>,
    ) {
        self.cache_session_open_payload_inner(sid, val, remote_context, None);
    }

    fn cache_session_open_payload_inner(
        &mut self,
        sid: SessionId,
        val: &Value,
        remote_context: Option<RemoteSessionContext>,
        authoritative_snapshot_seq: Option<u64>,
    ) {
        if val.get("found").and_then(Value::as_bool) == Some(false) {
            return;
        }
        let entries = val
            .get("entries")
            .and_then(|v| serde_json::from_value::<Vec<SessionEntry>>(v.clone()).ok())
            .unwrap_or_default();
        let state = val
            .get("session")
            .and_then(|s| s.get("state"))
            .or_else(|| val.get("state"))
            .and_then(|v| serde_json::from_value::<SessionState>(v.clone()).ok())
            .unwrap_or_default();
        let latest_seq = authoritative_snapshot_seq.unwrap_or_else(|| {
            val.get("latest_seq")
                .or_else(|| val.get("last_seq"))
                .and_then(Value::as_u64)
                .unwrap_or(0)
        });
        if authoritative_snapshot_seq.is_none() {
            let scope_seq = self.after_seq(&EventScope::Session(sid.clone()));
            if latest_seq < scope_seq {
                return;
            }
            if let Some(existing) = self.session_cache.get(&sid)
                && (existing.latest_seq > latest_seq
                    || (existing.latest_seq == latest_seq
                        && existing.transcript_entries.len() >= entries.len()))
            {
                return;
            }
        }
        let total_entries = val
            .get("total_entries")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(entries.len());
        let has_more = val
            .get("has_more")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let next_before_id = val
            .get("next_before_id")
            .and_then(Value::as_str)
            .map(EntryId::from)
            .or_else(|| {
                if has_more {
                    entries.first().map(|e| e.id.clone())
                } else {
                    None
                }
            });
        let meta = self.hydrate_session_meta_from_payload(&sid, val, &entries);
        let divergent = parse_divergent_branch_notice(val);

        let mut scratch = WebUiState::new();
        if let Some(m) = meta {
            scratch.hydrate_session(m, state, entries, latest_seq);
        } else {
            scratch.active_session_id = Some(sid.clone());
            scratch.session_state = state;
            scratch.tree_entries = entries.clone();
            scratch.transcript_entries = entries;
            scratch.rebuild_transcript_from_tree();
        }
        let scratch_entries_len = scratch.transcript_entries.len();
        let cached = CachedSessionTranscript {
            session_id: sid.clone(),
            meta: scratch.session_meta,
            state: scratch.session_state,
            model_config: scratch.model_config,
            total_usage: scratch.total_usage,
            transcript: scratch.transcript,
            tree_entries: scratch.tree_entries,
            transcript_entries: scratch.transcript_entries,
            rendered_entry_ids: scratch.rendered_entry_ids,
            total_entries: total_entries.max(scratch_entries_len),
            has_older_entries: has_more,
            oldest_entry_id: next_before_id,
            latest_seq,
            divergent_branch: divergent,
            remote_context,
            transcript_version: {
                let v = self.next_transcript_version;
                self.next_transcript_version = self.next_transcript_version.wrapping_add(1);
                v
            },
            turn_artifacts: scratch.turn_artifacts,
        };
        if latest_seq > self.after_seq(&EventScope::Session(sid.clone())) {
            self.last_seq_by_scope
                .insert(EventScope::Session(sid), latest_seq);
        }
        self.insert_session_cache(cached);
    }

    fn apply_older_entries_payload(&mut self, sid: SessionId, val: &Value) {
        self.loading_older_entries = false;
        if self.active_session_id.as_ref() != Some(&sid) {
            return;
        }
        let older = val
            .get("entries")
            .and_then(|v| serde_json::from_value::<Vec<SessionEntry>>(v.clone()).ok())
            .unwrap_or_default();
        let has_more = val
            .get("has_more")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let next_before_id = val
            .get("next_before_id")
            .and_then(Value::as_str)
            .map(EntryId::from)
            .or_else(|| {
                if has_more {
                    older.first().map(|e| e.id.clone())
                } else {
                    None
                }
            });
        if !older.is_empty() {
            let existing_transcript_ids: BTreeSet<EntryId> = self
                .transcript_entries
                .iter()
                .map(|e| e.id.clone())
                .collect();
            let mut merged_transcript: Vec<SessionEntry> = older
                .iter()
                .filter(|e| !existing_transcript_ids.contains(&e.id))
                .cloned()
                .collect();
            merged_transcript.append(&mut self.transcript_entries);
            self.transcript_entries = merged_transcript;

            let existing_tree_ids: BTreeSet<EntryId> =
                self.tree_entries.iter().map(|e| e.id.clone()).collect();
            let mut merged_tree: Vec<SessionEntry> = older
                .into_iter()
                .filter(|e| !existing_tree_ids.contains(&e.id))
                .collect();
            merged_tree.append(&mut self.tree_entries);
            self.tree_entries = merged_tree;
            self.session_total_entries = self
                .session_total_entries
                .max(self.transcript_entries.len())
                .max(self.tree_entries.len());

            self.rebuild_transcript_from_tree();
        }
        self.has_older_entries = has_more;
        self.oldest_entry_id = next_before_id;
        self.save_active_session_to_cache();
    }

    fn hydrate_session_meta_from_payload(
        &self,
        sid: &SessionId,
        val: &Value,
        entries: &[SessionEntry],
    ) -> Option<SessionMeta> {
        let mut meta = val
            .get("meta")
            .and_then(|v| serde_json::from_value::<SessionMeta>(v.clone()).ok())
            .or_else(|| {
                val.get("session")
                    .and_then(|v| serde_json::from_value::<SessionMeta>(v.clone()).ok())
            })
            .or_else(|| {
                entries.iter().find_map(|entry| match &entry.kind {
                    EntryKind::SessionMeta(m) => Some(m.clone()),
                    _ => None,
                })
            })
            .or_else(|| {
                if val.get("session").is_some() || val.get("active_branch_ids").is_some() {
                    self.session_meta
                        .as_ref()
                        .filter(|m| &m.session_id == sid)
                        .cloned()
                        .or_else(|| {
                            Some(SessionMeta {
                                session_id: sid.clone(),
                                project_key: String::new(),
                                workspace_path: String::new(),
                                title: None,
                                model: self.model_config.clone(),
                                created_at_ms: 0,
                                head_id: None,
                                swarm_id: None,
                                agent_name: None,
                                is_reflector: false,
                                direnv_mode: None,
                            })
                        })
                } else {
                    None
                }
            })?;

        if let Some(sess) = val.get("session").and_then(Value::as_object) {
            if let Some(session_id) = sess
                .get("session_id")
                .and_then(|v| serde_json::from_value::<SessionId>(v.clone()).ok())
            {
                meta.session_id = session_id;
            }
            if let Some(project_key) = sess.get("project_key").and_then(Value::as_str) {
                meta.project_key = project_key.to_owned();
            }
            if let Some(workspace) = sess
                .get("workspace_path")
                .or_else(|| sess.get("workspace"))
                .and_then(Value::as_str)
            {
                meta.workspace_path = workspace.to_owned();
            }
            if let Some(title) = sess.get("title") {
                meta.title = title.as_str().map(str::to_owned);
            }
            if let Some(model) = sess
                .get("model")
                .and_then(|v| serde_json::from_value::<ModelConfig>(v.clone()).ok())
            {
                meta.model = model;
            }
            if let Some(created_at_ms) = sess.get("created_at_ms").and_then(Value::as_u64) {
                meta.created_at_ms = created_at_ms;
            }
            if let Some(head) = sess
                .get("head_id")
                .and_then(|v| serde_json::from_value::<EntryId>(v.clone()).ok())
            {
                meta.head_id = Some(head);
            }
            if let Some(swarm_id) = sess
                .get("swarm_id")
                .and_then(|v| serde_json::from_value::<SwarmId>(v.clone()).ok())
            {
                meta.swarm_id = Some(swarm_id);
            }
            if let Some(agent_name) = sess.get("agent_name").and_then(Value::as_str) {
                meta.agent_name = Some(agent_name.to_owned());
            }
        }

        if meta.head_id.is_none() {
            meta.head_id = val
                .get("head_id")
                .and_then(|v| serde_json::from_value::<EntryId>(v.clone()).ok())
                .or_else(|| {
                    val.get("active_branch_ids")
                        .and_then(|v| serde_json::from_value::<Vec<EntryId>>(v.clone()).ok())
                        .and_then(|ids| ids.into_iter().last())
                });
        }

        Some(meta)
    }

    fn handle_branch_switch_update(&mut self, session_id: SessionId, new_head: EntryId) {
        self.session_cache.remove(&session_id);
        if !self.is_active_session(&session_id) {
            return;
        }
        if let Some(meta) = &mut self.session_meta {
            meta.head_id = Some(new_head.clone());
        }
        self.selected_tree_entry = Some(new_head.clone());
        if !self.has_older_entries && self.tree_entries.iter().any(|e| e.id == new_head) {
            self.transcript_entries = self.tree_entries.clone();
            self.rebuild_transcript_from_tree();
            self.bump_transcript_version();
        } else {
            // Tail-paginated session or head outside loaded tail: fetch the new active branch tail
            // cleanly instead of walking an incomplete `tree_entries` subset.
            self.has_older_entries = false;
            self.oldest_entry_id = None;
            self.loading_older_entries = false;
            self.session_loading = true;
            self.bump_transcript_version();
            self.pending_followups
                .push(WebAction::OpenSession { session_id });
        }
    }

    fn apply_session_tree_payload(&mut self, sid: SessionId, val: &Value) {
        if !self.is_active_session(&sid) {
            return;
        }
        if let Some(entries) = val
            .get("entries")
            .and_then(|v| serde_json::from_value::<Vec<SessionEntry>>(v.clone()).ok())
            .or_else(|| serde_json::from_value::<Vec<SessionEntry>>(val.clone()).ok())
        {
            self.session_total_entries = self.session_total_entries.max(entries.len());
            self.tree_entries = entries;
        }
        if let Some(head) = val
            .get("head_id")
            .and_then(|v| serde_json::from_value::<EntryId>(v.clone()).ok())
            && let Some(meta) = &mut self.session_meta
        {
            meta.head_id = Some(head);
        }
        if let Some(div) = parse_divergent_branch_notice(val) {
            self.divergent_branch = Some(div);
        }
    }

    fn apply_swarm_list_payload(&mut self, val: &Value) {
        let Some(arr) = val
            .get("swarms")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
        else {
            return;
        };
        let mut parsed = Vec::with_capacity(arr.len());
        for item in arr {
            if let Ok(roster) = serde_json::from_value::<SwarmRoster>(item.clone()) {
                let sw_key = SwarmKey::local(roster.swarm_id.clone());
                parsed.push(WebSwarmSummary {
                    swarm_id: roster.swarm_id.clone(),
                    title: roster.title.clone(),
                    member_count: roster.members.len(),
                    project: roster.project.clone(),
                    host_peer: None,
                });
                self.swarm_rosters.insert(sw_key, roster);
            } else if let Ok(mut summary) = serde_json::from_value::<WebSwarmSummary>(item.clone())
            {
                summary.host_peer = None;
                parsed.push(summary);
            }
        }
        // Preserve already-discovered remote swarms from gateway snapshots (`#83`).
        for existing in &self.swarms {
            if existing.host_peer.is_some() {
                parsed.push(existing.clone());
            }
        }
        self.swarms = parsed;
    }

    fn apply_swarm_create_payload(&mut self, val: &Value) {
        if let Some(roster) = val
            .get("roster")
            .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok())
            .or_else(|| serde_json::from_value::<SwarmRoster>(val.clone()).ok())
        {
            let sw = roster.swarm_id.clone();
            let key = SwarmKey::local(sw.clone());
            let coord_member = roster
                .members
                .get("coordinator")
                .or_else(|| roster.members.values().next())
                .map(|m| (m.name.clone(), m.session_id.clone()));
            self.hydrate_swarm(roster, Vec::new(), 0);
            self.active_view = WebView::Transcript;
            self.swarm_tab = SwarmTab::Chat;
            self.inspector_open = false;
            self.remote_session_view = None;
            if let Some((member_name, coord_sid)) = coord_member {
                self.pending_open_coordinator_swarm = None;
                self.selected_swarm_member = Some(member_name.clone());
                self.last_swarm_session
                    .insert(Self::swarm_key_storage_id(&key), coord_sid.clone());
                self.save_active_session_to_cache();
                self.session_open_seq = self.session_open_seq.wrapping_add(1);
                self.active_session_id = Some(coord_sid.clone());
                self.session_meta = None;
                self.session_state = SessionState::Idle;
                self.transcript.clear();
                self.tree_entries.clear();
                self.rendered_entry_ids.clear();
                self.turn_artifacts.clear();
                self.session_total_entries = 0;
                self.has_older_entries = false;
                self.oldest_entry_id = None;
                self.pending_session_title = Some(format!("{sw} / {member_name}"));
                self.session_loading = true;
                self.bump_transcript_version();
                self.pending_followups.push(WebAction::OpenSession {
                    session_id: coord_sid,
                });
            } else {
                self.pending_open_coordinator_swarm = Some(key);
            }
            self.pending_followups.push(WebAction::Subscribe {
                scope: EventScope::Swarm(sw),
                after_seq: None,
            });
        }
    }

    fn apply_project_list_payload(&mut self, val: &Value) {
        let Some(arr) = val
            .get("projects")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
        else {
            return;
        };
        let mut merged = Vec::with_capacity(arr.len() + self.remote_project_slugs.len());
        let mut seen = BTreeSet::new();
        self.local_project_slugs.clear();
        for item in arr {
            if let Ok(rec) = serde_json::from_value::<ProjectRecord>(item.clone())
                && seen.insert(rec.slug.clone())
            {
                self.local_project_slugs.insert(rec.slug.clone());
                merged.push(rec);
            }
        }
        // Preserve remote mesh projects populated by `mesh.gateway.snapshot` (#264).
        for existing in &self.projects {
            if self.remote_project_slugs.contains(&existing.slug)
                && seen.insert(existing.slug.clone())
            {
                merged.push(existing.clone());
            }
        }
        self.projects = merged;
    }

    fn apply_user_agent_payload(&mut self, val: &Value, mut init: Option<CosInit>) {
        let rec = val
            .get("user_agent")
            .and_then(|v| {
                if v.is_null() {
                    None
                } else {
                    serde_json::from_value::<UserAgentRecord>(v.clone()).ok()
                }
            })
            .or_else(|| serde_json::from_value::<UserAgentRecord>(val.clone()).ok());
        if let Some(div) = parse_divergent_branch_notice(val) {
            self.divergent_branch = Some(div);
        }
        self.dirty_mask |= DIRTY_SIDEBAR;
        let Some(ua) = rec else {
            // Bootstrap can observe an empty store while init is creating it.
            if init.is_none() && self.has_in_flight_user_agent_init() {
                return;
            }
            self.pending_cos_prompts.clear();
            self.user_agent = None;
            if let Some(init) = init {
                if init.owns_loading(self) {
                    self.clear_pinned_loading();
                }
                if init.is_current(self) {
                    self.set_error_banner("Chief of Staff initialization returned no session.");
                    self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER;
                }
            }
            return;
        };

        // Either request can establish the pinned identity. Satisfy the original
        // navigation once and retire the other reply, including a stale null status.
        if init.is_some() {
            self.pending_requests
                .retain(|_, pending| !matches!(pending, PendingRequest::UserAgentStatus));
        } else {
            init = self.pending_requests.values_mut().find_map(|pending| {
                if let PendingRequest::UserAgentInit(request) = pending
                    && request
                        .as_ref()
                        .is_some_and(|init| !matches!(init.purpose, CosInitPurpose::Handoff(_)))
                {
                    request.take()
                } else {
                    None
                }
            });
        }
        // The Inbox changes the view without switching sessions. Retire this
        // request's skeleton there too, but never a newer chat's session.open.
        if init.as_ref().is_some_and(|init| init.owns_loading(self)) {
            self.clear_pinned_loading();
        }
        if let Some(init) = init
            && init.is_current(self)
        {
            if self.active_session_id.as_ref() != Some(&ua.session_id) {
                let meta = SessionMeta {
                    session_id: ua.session_id.clone(),
                    project_key: "user-agent".to_owned(),
                    workspace_path: ua.home_dir.clone(),
                    title: Some("User Agent".to_owned()),
                    model: ua.model.clone(),
                    created_at_ms: ua.created_at_ms,
                    head_id: None,
                    swarm_id: None,
                    agent_name: Some("user-agent".to_owned()),
                    is_reflector: false,
                    direnv_mode: None,
                };
                self.hydrate_session(meta, SessionState::Idle, Vec::new(), 0);
                self.pending_followups.push(WebAction::OpenSession {
                    session_id: ua.session_id.clone(),
                });
            }
            self.active_view = WebView::Transcript;
            if let CosInitPurpose::Handoff(brief) = init.purpose {
                self.composer_text = brief;
                self.bump_composer_text_version();
                if self.status_banner.as_deref() == Some(OPENING_COS_HANDOFF) {
                    self.clear_banner();
                }
            }
            self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_HEADER | DIRTY_COMPOSER;
        }
        // A later navigation changes focus, never the recipient of an explicit send.
        while let Some((text, mode)) = self.pending_cos_prompts.pop_front() {
            self.pending_followups.push(WebAction::SendPrompt {
                session_id: ua.session_id.clone(),
                text,
                mode,
            });
        }
        self.user_agent = Some(ua);
    }

    pub(crate) fn enqueue_pending_cos_prompt(&mut self, text: String, mode: PromptMode) -> bool {
        if self.pending_cos_prompts.len() >= MAX_PENDING_COS_PROMPTS {
            self.set_error_banner(format!(
                "Too many queued Chief of Staff prompts (limit {MAX_PENDING_COS_PROMPTS})."
            ));
            return false;
        }
        self.pending_cos_prompts.push_back((text, mode));
        true
    }

    fn request_user_agent_init<T: WebTransport>(
        &mut self,
        server_id: String,
        model: Option<ModelConfig>,
        purpose: CosInitPurpose,
        transport: &mut T,
    ) -> Result<(), crate::transport::TransportError> {
        let init = CosInit {
            source: self.active_session_id.clone(),
            req_seq: self.session_open_seq,
            view: self.active_view,
            purpose,
        };
        if let Some(PendingRequest::UserAgentInit(Some(previous))) = self
            .pending_requests
            .values_mut()
            .find(|req| matches!(req, PendingRequest::UserAgentInit(Some(_))))
        {
            *previous = init;
            return Ok(());
        }
        let mut params = json!({ "server_id": server_id });
        if let Some(m) = model
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("model".to_owned(), json!(m));
        }
        let req = self.alloc_request(
            "user_agent.init",
            params,
            PendingRequest::UserAgentInit(Some(init)),
        );
        transport.enqueue_request(req)
    }

    pub(crate) fn has_in_flight_user_agent_init(&self) -> bool {
        self.pending_requests
            .values()
            .any(|req| matches!(req, PendingRequest::UserAgentInit(Some(_))))
    }

    fn pinned_session_loading(&self) -> bool {
        self.pending_requests.values().any(|req| {
            matches!(req, PendingRequest::UserAgentInit(Some(init)) if init.owns_loading(self))
        })
    }

    fn clear_pinned_loading(&mut self) {
        self.pending_session_title = None;
        self.session_loading = false;
        if self
            .loading_cos_target
            .as_ref()
            .is_some_and(|s| s.as_str() == MESH_COS_SCOPE_ID)
        {
            self.loading_cos_target = None;
        }
        self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER;
    }

    pub(crate) fn on_local_disconnect(&mut self) {
        if self.pinned_session_loading() {
            self.clear_pinned_loading();
        }
        self.loading_cos_target = None;
        if self.status_banner.as_deref() == Some(OPENING_COS_HANDOFF) {
            self.clear_banner();
        }
        self.pending_cos_prompts.clear();
        // An old status must never satisfy a new connection's pending submission.
        self.pending_requests.retain(|_, req| {
            if matches!(
                req,
                PendingRequest::UserAgentInit(_) | PendingRequest::UserAgentStatus
            ) {
                self.needs_cos_status |= self.user_agent.is_none();
                return false;
            }
            true
        });
    }

    fn apply_models_list_payload(&mut self, val: &Value) {
        let Some(arr) = val
            .get("models")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
        else {
            return;
        };
        let mut seen = BTreeSet::new();
        let mut names = Vec::new();
        for item in arr {
            let raw_name = item
                .as_str()
                .or_else(|| item.get("baseModelId").and_then(Value::as_str))
                .or_else(|| item.get("name").and_then(Value::as_str));
            if let Some(raw) = raw_name {
                let normalized = raw.strip_prefix("models/").unwrap_or(raw).trim();
                if !normalized.is_empty() && seen.insert(normalized.to_owned()) {
                    names.push(normalized.to_owned());
                }
            }
        }
        if !names.is_empty() {
            self.available_models = names;
        }
    }

    fn apply_task_list_payload(&mut self, val: &Value) {
        if let Some(tasks) = val
            .get("tasks")
            .and_then(|v| serde_json::from_value::<Vec<TaskInfo>>(v.clone()).ok())
            .or_else(|| serde_json::from_value::<Vec<TaskInfo>>(val.clone()).ok())
        {
            self.tasks = tasks;
        }
    }

    fn apply_gateway_snapshot_payload(&mut self, val: &Value) {
        let Ok(snap) = serde_json::from_value::<MeshGatewaySnapshot>(val.clone()) else {
            return;
        };
        self.local_peer_id = Some(snap.local_peer_id.clone());
        self.cross_node_budgets = snap.budgets;
        self.mesh_relay = snap.relay;
        self.recompute_inbox_pending_count();
        if self.inbox_approvals.is_empty() && snap.pending_approvals_count > 0 {
            self.inbox_pending_count += snap.pending_approvals_count;
        }

        let mut known_project_slugs: BTreeSet<ProjectSlug> =
            self.projects.iter().map(|p| p.slug.clone()).collect();
        for node in &snap.nodes {
            if !node.label.is_empty() {
                self.peer_labels
                    .insert(node.peer_id.clone(), node.label.clone());
            }
        }

        self.remote_project_slugs.clear();
        for node in &snap.nodes {
            for proj in &node.projects {
                if node.is_local {
                    self.local_project_slugs.insert(proj.slug.clone());
                    if let Some(existing) = self.projects.iter_mut().find(|p| p.slug == proj.slug) {
                        *existing = proj.clone();
                    } else {
                        known_project_slugs.insert(proj.slug.clone());
                        self.projects.push(proj.clone());
                    }
                } else {
                    self.remote_project_slugs.insert(proj.slug.clone());
                    if known_project_slugs.insert(proj.slug.clone()) {
                        self.projects.push(proj.clone());
                    }
                }
            }

            // Key every swarm strictly by node-scoped `SwarmKey { host_peer, swarm_id }`
            // so local and remote swarms sharing the same `SwarmId` (e.g. `self-host`)
            // BOTH appear and remain independently inspectable (`#83`).
            let host_peer = if node.is_local {
                None
            } else {
                Some(node.peer_id.clone())
            };
            for roster in &node.swarms {
                let sw_id = roster.swarm_id.clone();
                let sw_key = SwarmKey {
                    host_peer: host_peer.clone(),
                    swarm_id: sw_id.clone(),
                };
                if let Some(remote_peer) = &host_peer {
                    self.swarm_host_peers
                        .entry(sw_id.clone())
                        .or_insert_with(|| remote_peer.clone());
                }
                let summary = WebSwarmSummary {
                    swarm_id: sw_id,
                    title: roster.title.clone(),
                    member_count: roster.members.len(),
                    project: roster.project.clone(),
                    host_peer: host_peer.clone(),
                };
                if let Some(existing) = self.swarms.iter_mut().find(|s| s.key() == sw_key) {
                    *existing = summary;
                } else {
                    self.swarms.push(summary);
                }
                self.swarm_rosters.insert(sw_key, roster.clone());
            }

            // Hydrate multi-CoS summaries advertised by each gateway node (Slice A1 `cos_agents`).
            for cos in &node.cos_agents {
                self.cos_instances.insert(cos.cos_id.clone(), cos.clone());
            }

            // Also ingest direct/solo sessions advertised on each gateway node,
            // merging cleanly by `(host_peer, session_id)` without duplicates.
            for session_val in &node.sessions {
                if let Some(summary) = parse_session_summary_value(session_val, host_peer.clone()) {
                    if let Some(existing) = self.sessions.iter_mut().find(|s| {
                        s.host_peer == summary.host_peer && s.session_id == summary.session_id
                    }) {
                        *existing = summary;
                    } else {
                        self.sessions.push(summary);
                    }
                }
            }
        }

        self.mesh_nodes = snap.nodes;
    }

    fn apply_mesh_list_payload(&mut self, val: &Value) {
        let Some(arr) = val
            .get("peers")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
        else {
            return;
        };
        let mut parsed = Vec::with_capacity(arr.len());
        for item in arr {
            if let Ok(rec) = serde_json::from_value::<PeerRecord>(item.clone()) {
                if !rec.cert.claims.label.is_empty() {
                    self.peer_labels
                        .insert(rec.peer_id.clone(), rec.cert.claims.label.clone());
                }
                parsed.push(rec);
            }
        }
        let has_active_remote_peer = parsed
            .iter()
            .any(|rec| !rec.revoked && self.local_peer_id.as_ref() != Some(&rec.peer_id));
        self.mesh_peers = parsed;
        if has_active_remote_peer && !self.initial_remote_gateway_refreshed {
            self.initial_remote_gateway_refreshed = true;
            self.pending_followups.push(WebAction::RefreshGateway {
                refresh_remote: true,
            });
        }
    }

    fn apply_proxy_remote_rpc_payload(
        &mut self,
        peer_id: PeerId,
        method: &str,
        target_session_id: Option<SessionId>,
        target_swarm_id: Option<SwarmId>,
        val: &Value,
    ) {
        let inner = val.get("result").unwrap_or(val);
        let node_label = self.peer_label(&peer_id);
        match method {
            "session.open" => {
                let sid = target_session_id
                    .or_else(|| {
                        inner
                            .get("session")
                            .and_then(|s| s.get("session_id"))
                            .and_then(Value::as_str)
                            .map(SessionId::from)
                    })
                    .or_else(|| {
                        inner
                            .get("meta")
                            .and_then(|m| m.get("session_id"))
                            .and_then(Value::as_str)
                            .map(SessionId::from)
                    });
                if let Some(sid) = sid {
                    self.apply_session_open_payload(sid.clone(), inner);
                    self.remote_session_view = Some(RemoteSessionContext {
                        peer_id,
                        node_label,
                        session_id: sid,
                    });
                }
            }
            "board.list" | "board.tail" => {
                if let Some(sw) = target_swarm_id {
                    self.apply_board_tail_payload_for_key(SwarmKey::remote(peer_id, sw), inner);
                }
            }
            "swarm.status" => {
                if let Some(sw) = target_swarm_id {
                    self.apply_swarm_status_payload_for_key(SwarmKey::remote(peer_id, sw), inner);
                }
            }
            _ => {}
        }
    }

    fn apply_inbox_list_payload(&mut self, val: &Value) {
        self.inbox_loading = false;
        if let Some(peer) = val
            .get("local_peer_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            self.local_peer_id = Some(PeerId::from(peer));
        }
        if let Some(label) = val
            .get("local_node_label")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            self.local_node_label = Some(label.to_owned());
        }
        if let Some(remote_nodes) = val
            .get("remote_nodes")
            .and_then(|v| serde_json::from_value::<Vec<RemoteInboxNodeStatus>>(v.clone()).ok())
        {
            self.inbox_remote_nodes = remote_nodes;
        }

        // Hydrate legacy detail caches (`open_cards`, `cards`, `approvals`) for rich choice/action
        // rendering and PR-02 graceful fallback when connecting to an older daemon without `projection`.
        if let Some(raw_cards) = val
            .get("open_cards")
            .and_then(Value::as_array)
            .or_else(|| val.get("cards").and_then(Value::as_array))
            .or_else(|| val.get("items").and_then(Value::as_array))
        {
            self.inbox_cards = raw_cards.iter().filter_map(parse_web_card_value).collect();
        }

        let mut had_approvals = false;
        if let Some(approvals) = val
            .get("approvals")
            .and_then(|v| serde_json::from_value::<Vec<ApprovalRecord>>(v.clone()).ok())
            .or_else(|| serde_json::from_value::<Vec<ApprovalRecord>>(val.clone()).ok())
        {
            self.inbox_approvals = approvals;
            had_approvals = true;
        }

        if let Some(mut snap) = val
            .get("projection")
            .and_then(|v| serde_json::from_value::<InboxProjectionSnapshot>(v.clone()).ok())
        {
            if snap.counts.total() == 0 && !snap.items.is_empty() {
                snap.counts = InboxTierCounts::from_items(&snap.items);
            }
            self.inbox_pending_count = snap.counts.all_open();
            self.inbox_projection = snap;
        } else {
            // PR-02 graceful fallback for older daemons lacking `"projection"`.
            self.inbox_projection = synthesize_pr02_inbox_projection(
                &self.inbox_approvals,
                &self.inbox_cards,
                self.local_peer_id.as_ref(),
                self.local_node_label.as_deref(),
            );
            self.recompute_inbox_pending_count();
            if !had_approvals
                && self.inbox_approvals.is_empty()
                && self.inbox_projection.items.is_empty()
                && let Some(count) = val.get("pending_count").and_then(Value::as_u64)
            {
                self.inbox_pending_count = count as usize;
            }
        }
        self.clamp_inbox_selection();
    }

    fn apply_inbox_triage_payload(
        &mut self,
        card_id: &str,
        requested_until_ms: Option<u64>,
        requested_wake: bool,
        val: &Value,
    ) {
        let snoozed = val
            .get("snoozed")
            .and_then(Value::as_bool)
            .unwrap_or(requested_until_ms.is_some());
        let snoozed_until_ms = val
            .get("triage")
            .and_then(|t| t.get("snoozed_until_ms"))
            .and_then(Value::as_u64)
            .or(if snoozed { requested_until_ms } else { None });
        let wake_on_activity = val
            .get("triage")
            .and_then(|t| t.get("wake_on_activity"))
            .and_then(Value::as_bool)
            .unwrap_or(requested_wake);

        self.inbox_card_errors.remove(card_id);
        for item in &mut self.inbox_projection.items {
            if item.id == card_id
                || item.card_id.as_deref() == Some(card_id)
                || item.approval_id.as_deref() == Some(card_id)
            {
                self.inbox_card_errors.remove(&item.id);
                if let Some(cid) = item.card_id.as_deref() {
                    self.inbox_card_errors.remove(cid);
                }
                if let Some(aid) = item.approval_id.as_deref() {
                    self.inbox_card_errors.remove(aid);
                }
                item.snoozed_until_ms = snoozed_until_ms;
                item.wake_on_activity = wake_on_activity;
                if item.tier != InboxTier::Resolved {
                    if snoozed {
                        item.tier = InboxTier::Snoozed;
                    } else {
                        item.tier = active_tier_for_item(item);
                    }
                }
            }
        }
        self.inbox_projection
            .items
            .sort_by(cmp_inbox_projection_items);
        self.recompute_inbox_pending_count();
        self.clamp_inbox_selection();
        self.set_info_banner(if snoozed {
            format!("Snoozed '{card_id}' (will wake on new activity).")
        } else {
            format!("Unsnoozed '{card_id}'.")
        });
        self.pending_followups.push(WebAction::RefreshInbox);
    }

    fn apply_card_response_payload(&mut self, card_id: &str, val: &Value) {
        let summary = val
            .get("response")
            .and_then(|r| {
                r.get("choice")
                    .or_else(|| r.get("selected_choice"))
                    .or_else(|| r.get("answer"))
                    .or_else(|| r.get("text"))
                    .or_else(|| r.get("body"))
                    .or_else(|| r.get("action"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        r.get("selected_choices")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                            .filter(|s| !s.is_empty())
                    })
            })
            .or_else(|| {
                val.get("choice")
                    .or_else(|| val.get("selected_choice"))
                    .or_else(|| val.get("answer"))
                    .or_else(|| val.get("text"))
                    .or_else(|| val.get("action"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .or_else(|| {
                val.get("selected_choices")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .filter(|s| !s.is_empty())
            });
        let next_status = val
            .get("card")
            .and_then(|c| c.get("state").or_else(|| c.get("status")))
            .or_else(|| val.get("state"))
            .or_else(|| val.get("status"))
            .and_then(Value::as_str)
            .map(parse_card_status)
            .unwrap_or(WebCardStatus::Responded);

        let delivery_status = val
            .get("delivery_status")
            .or_else(|| val.get("response").and_then(|r| r.get("delivery_status")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let resumed_targets: Vec<String> = val
            .get("resumed_targets")
            .or_else(|| val.get("response").and_then(|r| r.get("resumed_targets")))
            .map(|v| match v {
                Value::Array(arr) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
                Value::String(s) => s
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned)
                    .collect(),
                _ => Vec::new(),
            })
            .unwrap_or_default();
        let is_recorded_not_resumed = delivery_status.as_deref() == Some("recorded");

        for card in self
            .inbox_cards
            .iter_mut()
            .chain(self.board_cards.iter_mut())
        {
            if card.card_id == card_id {
                card.status = next_status;
                if let Some(s) = &summary {
                    card.response_summary = Some(s.clone());
                }
            }
        }
        self.inbox_card_errors.remove(card_id);
        for item in &mut self.inbox_projection.items {
            if item.id == card_id
                || item.card_id.as_deref() == Some(card_id)
                || item.approval_id.as_deref() == Some(card_id)
            {
                self.inbox_card_errors.remove(&item.id);
                if let Some(cid) = item.card_id.as_deref() {
                    self.inbox_card_errors.remove(cid);
                }
                if let Some(aid) = item.approval_id.as_deref() {
                    self.inbox_card_errors.remove(aid);
                }
                item.status = match next_status {
                    WebCardStatus::Open => "open",
                    WebCardStatus::Responded => "responded",
                    WebCardStatus::Resolved => "resolved",
                    WebCardStatus::Expired => "expired",
                    WebCardStatus::Cancelled => "cancelled",
                }
                .to_owned();
                if let Some(ref ds) = delivery_status {
                    item.metadata
                        .insert("answer_delivery_status".to_owned(), ds.clone());
                }
                if !resumed_targets.is_empty() {
                    item.metadata.insert(
                        "answer_resumed_targets".to_owned(),
                        resumed_targets.join(","),
                    );
                }
                // Keep cards whose answer was only recorded (target not resumed) visible in active Inbox!
                let keep_active =
                    is_recorded_not_resumed && next_status == WebCardStatus::Responded;
                if next_status != WebCardStatus::Open && !keep_active {
                    item.tier = InboxTier::Resolved;
                    item.snoozed_until_ms = None;
                }
                if let Some(s) = &summary {
                    item.metadata
                        .insert("response_summary".to_owned(), s.clone());
                }
            }
        }
        self.inbox_projection
            .items
            .sort_by(cmp_inbox_projection_items);
        self.recompute_inbox_pending_count();
        self.clamp_inbox_selection();
        let banner = match delivery_status.as_deref() {
            Some("recorded") => {
                format!("Answer recorded for card '{card_id}' (target not resumed).")
            }
            Some("resumed") if !resumed_targets.is_empty() => {
                let targets = resumed_targets
                    .iter()
                    .map(|t| format!("@{}", t.trim_start_matches('@')))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("Answer delivered for card '{card_id}' · resumed {targets}.")
            }
            Some("resumed") => format!("Answer delivered for card '{card_id}'."),
            _ => format!("Response sent for card '{card_id}'."),
        };
        self.set_info_banner(banner);
        self.dirty_mask |= DIRTY_INBOX;
        self.pending_followups.push(WebAction::RefreshInbox);
    }

    fn apply_inbox_decision_payload(&mut self, approval_id: &str, val: &Value, approved: bool) {
        self.inbox_card_errors.remove(approval_id);
        let mut decided_id: Option<String> = None;
        let mut decided_status: Option<String> = None;
        if let Some(rec) = val
            .get("approval")
            .and_then(|v| serde_json::from_value::<ApprovalRecord>(v.clone()).ok())
        {
            let id = rec.approval_id.clone();
            let status_str = rec.status.as_str().to_owned();
            decided_id = Some(id.clone());
            decided_status = Some(status_str.clone());
            if let Some(existing) = self
                .inbox_approvals
                .iter_mut()
                .find(|a| a.approval_id == rec.approval_id)
            {
                *existing = rec;
            } else {
                self.inbox_approvals.insert(0, rec);
            }
            self.set_info_banner(format!("Approval '{id}' {status_str}."));
        } else {
            self.set_info_banner(if approved {
                "Approval granted."
            } else {
                "Approval denied."
            });
        }
        let target_id = decided_id.as_deref().unwrap_or(approval_id);
        self.inbox_card_errors.remove(target_id);
        for item in &mut self.inbox_projection.items {
            if item.id == target_id
                || item.approval_id.as_deref() == Some(target_id)
                || item.card_id.as_deref() == Some(target_id)
            {
                self.inbox_card_errors.remove(&item.id);
                if let Some(cid) = item.card_id.as_deref() {
                    self.inbox_card_errors.remove(cid);
                }
                if let Some(aid) = item.approval_id.as_deref() {
                    self.inbox_card_errors.remove(aid);
                }
                if decided_id.is_some() {
                    item.tier = InboxTier::Resolved;
                    item.snoozed_until_ms = None;
                    if let Some(st) = &decided_status {
                        item.status = st.clone();
                    }
                }
            }
        }
        self.recompute_inbox_pending_count();
        self.clamp_inbox_selection();
        self.pending_followups.push(WebAction::RefreshInbox);
        self.pending_followups.push(WebAction::ListSwarms);
        self.pending_followups.push(WebAction::RefreshGateway {
            refresh_remote: false,
        });
    }

    fn hydrate_agent_nodes_from_payload(&mut self, val: &Value, scoped: bool) {
        let Some((nodes, paths)) = parse_agent_nodes_payload(val) else {
            return;
        };
        if scoped {
            for (id, node) in nodes {
                self.agent_nodes.insert(id, node);
            }
            for (id, path) in paths {
                self.agent_node_paths.insert(id, path);
            }
        } else {
            self.agent_nodes = nodes;
            self.agent_node_paths = paths;
            // Prune stale collapse markers for nodes no longer present in the full tree.
            self.collapsed_agent_nodes
                .retain(|id| self.agent_nodes.contains_key(id));
        }
    }

    fn apply_agent_list_payload(&mut self, val: &Value, scoped: bool) {
        self.hydrate_agent_nodes_from_payload(val, scoped);
    }

    fn apply_agent_tree_payload(&mut self, val: &Value, scoped: bool) {
        self.hydrate_agent_nodes_from_payload(val, scoped);
    }

    fn apply_agent_spawn_payload(&mut self, val: &Value) {
        if let Some(node) = val
            .get("node")
            .and_then(|v| serde_json::from_value::<AgentNode>(v.clone()).ok())
        {
            let node_id = node.id.clone();
            let sid = node.session_id.clone();
            let label = node.label.clone();
            if let Some(path) = val.get("path").and_then(Value::as_str)
                && !path.trim().is_empty()
            {
                self.agent_node_paths
                    .insert(node_id.clone(), path.trim().to_owned());
            }
            self.agent_nodes.insert(node_id.clone(), node);
            self.active_agent_id = Some(node_id);
            self.active_agent_tab = AgentTab::Chat;
            if let Some(session_val) = val.get("session") {
                self.apply_session_create_payload(session_val);
            } else {
                self.active_view = WebView::Transcript;
                self.active_session_id = Some(sid.clone());
                self.pending_followups
                    .push(WebAction::OpenSession { session_id: sid });
            }
            self.set_info_banner(format!("Spawned agent '{label}'."));
        } else if let Some(session_val) = val.get("session") {
            self.apply_session_create_payload(session_val);
        } else if let Some(agent) = val
            .get("agent")
            .and_then(|v| serde_json::from_value::<AgentRecord>(v.clone()).ok())
        {
            let sid = agent.session_id.clone();
            self.set_info_banner(format!("Spawned agent '{}' ({sid}).", agent.name));
            self.active_view = WebView::Transcript;
            self.active_session_id = Some(sid.clone());
            self.pending_followups
                .push(WebAction::OpenSession { session_id: sid });
        }
        self.pending_followups
            .push(WebAction::AgentTree { swarm_id: None });
        if let Some(sw) = self.active_swarm_id.clone() {
            self.pending_followups
                .push(WebAction::OpenSwarm { swarm_id: sw });
        }
    }

    fn apply_agent_send_payload(&mut self, target: &str, val: &Value) {
        let status = val.get("status").and_then(Value::as_str).unwrap_or("sent");
        let path = val.get("path").and_then(Value::as_str).unwrap_or(target);
        self.set_info_banner(format!("Message to {path}: {status}."));
        if let Some(raw_id) = val.get("agent_id").and_then(Value::as_str)
            && let Ok(agent_id) = AgentId::new(raw_id)
            && let Some(node) = self.agent_nodes.get_mut(&agent_id)
            && status == "queued"
        {
            node.disposition = AgentDisposition::Working;
        }
        self.pending_followups
            .push(WebAction::AgentTree { swarm_id: None });
    }

    fn apply_agent_digest_payload(&mut self, target: Option<&str>, val: &Value) {
        self.last_agent_digest = Some(val.clone());
        let label = val
            .get("target")
            .and_then(Value::as_str)
            .or(target)
            .unwrap_or("/");
        let total = val.get("total_nodes").and_then(Value::as_u64).unwrap_or(0);
        let working = val.get("working").and_then(Value::as_u64).unwrap_or(0);
        let blocked = val
            .get("blocked_or_faulted")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.set_info_banner(format!(
            "Digest for {label}: {total} nodes ({working} working, {blocked} blocked)."
        ));
    }

    /// Return the live hydrated canonical `AgentNode` map when available, or deterministically
    /// synthesize an equivalent `AgentTree` from legacy `user_agent`, `cos_instances`, `swarms`,
    /// `swarm_rosters`, and `sessions` when connected to an older daemon or legacy fixture
    /// (ADR 0028).
    pub fn effective_agent_nodes(&self) -> BTreeMap<AgentId, AgentNode> {
        if !self.agent_nodes.is_empty() {
            return self.agent_nodes.clone();
        }
        self.synthesize_legacy_agent_nodes()
    }

    /// Compute the canonical `/` tree path for `id` within `nodes`, preferring any daemon-supplied
    /// path in `self.agent_node_paths` and falling back to deterministic ancestor-slug assembly.
    pub fn canonical_agent_path(
        &self,
        id: &AgentId,
        nodes: &BTreeMap<AgentId, AgentNode>,
    ) -> String {
        if id.as_str() == MESH_COS_SCOPE_ID {
            return "/".to_owned();
        }
        if let Some(path) = self.agent_node_paths.get(id)
            && !path.is_empty()
        {
            return path.clone();
        }
        let Some(node) = nodes.get(id) else {
            return format!("id:{}", id.as_str());
        };
        let mut segments = Vec::new();
        let mut visited = BTreeSet::new();
        visited.insert(id.clone());
        let mut cur = node.parent_id.as_ref();
        while let Some(pid) = cur {
            if visited.len() >= 32 || !visited.insert(pid.clone()) {
                break;
            }
            let Some(parent) = nodes.get(pid) else {
                break;
            };
            if parent.id.as_str() != MESH_COS_SCOPE_ID {
                segments.push(parent.slug.as_str());
            }
            cur = parent.parent_id.as_ref();
        }
        segments.reverse();
        segments.push(node.slug.as_str());
        format!("/{}", segments.join("/"))
    }

    /// Find the `AgentId` owning `session_id` across the effective canonical `AgentTree`.
    pub fn agent_node_for_session(&self, session_id: &SessionId) -> Option<AgentId> {
        let nodes = self.effective_agent_nodes();
        nodes
            .values()
            .find(|n| n.session_id == *session_id)
            .map(|n| n.id.clone())
    }

    /// Return the currently selected `AgentId` in the unified sidebar (if any).
    pub fn selected_agent_node_id(&self) -> Option<AgentId> {
        if self.active_view == WebView::Inbox {
            return None;
        }
        let nodes = self.effective_agent_nodes();
        if let Some(id) = &self.active_agent_id
            && nodes.contains_key(id)
        {
            return Some(id.clone());
        }
        if let Some(sid) = &self.active_session_id
            && let Some(found) = nodes.values().find(|n| n.session_id == *sid)
        {
            return Some(found.id.clone());
        }
        if self.active_view == WebView::Project
            && let Some(slug) = &self.active_project_slug
            && let Some(found) = nodes.values().find(|n| {
                n.id.as_str() == format!("cos.{}", slug.as_str())
                    || (n.project.as_ref() == Some(slug)
                        && n.parent_id
                            .as_ref()
                            .is_none_or(|p| p.as_str() == MESH_COS_SCOPE_ID)
                        && n.has_memory)
            })
        {
            return Some(found.id.clone());
        }
        self.active_agent_id.clone()
    }

    /// Resolve a user-typed `/` path, `id:<id>`, or unambiguous slug/id against the effective
    /// `AgentTree`.
    pub fn resolve_agent_target_id(&self, raw_target: &str) -> Option<AgentId> {
        let target = raw_target.trim();
        if target.is_empty() {
            return None;
        }
        let nodes = self.effective_agent_nodes();
        if target == "/" {
            let root = AgentId::new(MESH_COS_SCOPE_ID).ok()?;
            return nodes.contains_key(&root).then_some(root);
        }
        if let Some(raw_id) = target.strip_prefix("id:") {
            let id = AgentId::new(raw_id.trim()).ok()?;
            return nodes.contains_key(&id).then_some(id);
        }
        if let Ok(direct_id) = AgentId::new(target)
            && nodes.contains_key(&direct_id)
        {
            return Some(direct_id);
        }
        // Match exact canonical `/` path.
        for id in nodes.keys() {
            if self.canonical_agent_path(id, &nodes) == target {
                return Some(id.clone());
            }
        }
        // Fallback: unambiguous slug match.
        let mut slug_matches: Vec<AgentId> = nodes
            .values()
            .filter(|n| n.slug == target)
            .map(|n| n.id.clone())
            .collect();
        if slug_matches.len() == 1 {
            return slug_matches.pop();
        }
        None
    }

    /// Synthesize a deterministic fallback `AgentTree` from legacy `user_agent`, `cos_instances`,
    /// `projects`, `swarms`/`swarm_rosters`, and standalone `sessions` (ADR 0028).
    fn synthesize_legacy_agent_nodes(&self) -> BTreeMap<AgentId, AgentNode> {
        let mut nodes: BTreeMap<AgentId, AgentNode> = BTreeMap::new();
        let mut owned_sessions: BTreeSet<SessionId> = BTreeSet::new();
        let root_id = AgentId::new(MESH_COS_SCOPE_ID).expect("valid root scope id");

        let mut projects_by_slug: BTreeMap<ProjectSlug, &ProjectRecord> = BTreeMap::new();
        let mut sealed_projects: BTreeSet<ProjectSlug> = BTreeSet::new();
        for proj in &self.projects {
            projects_by_slug.insert(proj.slug.clone(), proj);
            if proj.is_sealed()
                || proj
                    .cos
                    .as_ref()
                    .is_some_and(|c| c.boundary == CosBoundaryPolicy::Sealed)
            {
                sealed_projects.insert(proj.slug.clone());
            }
        }
        for cos in self.cos_instances.values() {
            if cos.boundary == CosBoundaryPolicy::Sealed
                && let Some(slug) = &cos.project
            {
                sealed_projects.insert(slug.clone());
            }
        }

        let live_state_for = |sid: &SessionId| -> Option<SessionState> {
            if self.active_session_id.as_ref() == Some(sid) {
                Some(self.session_state)
            } else {
                self.sessions
                    .iter()
                    .find(|s| s.session_id == *sid)
                    .map(|s| s.state)
            }
        };

        // 1. Root Chief of Staff (`user_agent` or `cos_instances` root entry).
        if let Some(ua) = &self.user_agent {
            owned_sessions.insert(ua.session_id.clone());
            let disp = session_state_to_disposition(
                live_state_for(&ua.session_id).unwrap_or(SessionState::Idle),
            );
            let UserAgentPlacement::Pinned { server_id } = &ua.placement;
            let pinned_node = Some(PeerId::from(server_id.as_str()));
            nodes.insert(
                root_id.clone(),
                AgentNode {
                    id: root_id.clone(),
                    slug: "root".to_owned(),
                    parent_id: None,
                    session_id: ua.session_id.clone(),
                    label: "Chief of Staff".to_owned(),
                    project: None,
                    privacy: PrivacyBoundary::Standard,
                    replication: ReplicationScope::MeshWide,
                    single_voice: false,
                    policy: ScopePolicy {
                        default_model: Some(ua.model.clone()),
                        persistent: Some(true),
                        ..ScopePolicy::default()
                    },
                    model: ua.model.clone(),
                    workspace_mode: WorkspaceMode::Isolated,
                    workspace_path: ua.home_dir.clone(),
                    branch: None,
                    direnv_mode: None,
                    shared_cached_content: None,
                    has_memory: true,
                    boot_skills: Vec::new(),
                    board: Some(BoardBinding {
                        board_scope_id: root_id.clone(),
                        handle: "chief-of-staff".to_owned(),
                        last_board_seq: 0,
                    }),
                    disposition: disp,
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    ephemeral: false,
                    enabled: true,
                    archived: false,
                    archived_at_ms: None,
                    provenance: None,
                    pinned_node,
                    lease_epoch: ua.epoch,
                    remote_dispatched: false,
                    created_at_ms: ua.created_at_ms,
                    updated_at_ms: ua.created_at_ms,
                },
            );
        }

        // 2. Project Chief of Staff instances (`cos.<slug>`, or root if `user_agent` absent).
        let mut project_cos_ids: BTreeMap<ProjectSlug, AgentId> = BTreeMap::new();
        for cos in self.cos_instances.values() {
            owned_sessions.insert(cos.session_id.clone());
            let cos_model = self
                .sessions
                .iter()
                .find(|s| s.session_id == cos.session_id)
                .and_then(|s| s.model.clone())
                .unwrap_or_else(|| ModelConfig::new(DEFAULT_MODEL_NAME));
            if cos.cos_id.as_str() == MESH_COS_SCOPE_ID {
                if !nodes.contains_key(&root_id) {
                    let disp = session_state_to_disposition(
                        live_state_for(&cos.session_id).unwrap_or(SessionState::Idle),
                    );
                    nodes.insert(
                        root_id.clone(),
                        AgentNode {
                            id: root_id.clone(),
                            slug: "root".to_owned(),
                            parent_id: None,
                            session_id: cos.session_id.clone(),
                            label: if cos.label.is_empty() {
                                "Chief of Staff".to_owned()
                            } else {
                                cos.label.clone()
                            },
                            project: None,
                            privacy: PrivacyBoundary::Standard,
                            replication: cos.replication_scope,
                            single_voice: false,
                            policy: ScopePolicy {
                                default_model: Some(cos_model.clone()),
                                persistent: Some(true),
                                ..ScopePolicy::default()
                            },
                            model: cos_model,
                            workspace_mode: WorkspaceMode::Isolated,
                            workspace_path: String::new(),
                            branch: None,
                            direnv_mode: None,
                            shared_cached_content: None,
                            has_memory: true,
                            boot_skills: Vec::new(),
                            board: Some(BoardBinding {
                                board_scope_id: root_id.clone(),
                                handle: "chief-of-staff".to_owned(),
                                last_board_seq: 0,
                            }),
                            disposition: disp,
                            dispatch_epoch: 0,
                            fault_counters: MemberFaultCounters::default(),
                            ephemeral: false,
                            enabled: cos.enabled,
                            archived: false,
                            archived_at_ms: None,
                            provenance: None,
                            pinned_node: cos.pinned_node.clone(),
                            lease_epoch: cos.epoch,
                            remote_dispatched: false,
                            created_at_ms: 0,
                            updated_at_ms: 0,
                        },
                    );
                }
                continue;
            }
            let Some(proj_slug) = cos.project.clone() else {
                continue;
            };
            let is_sealed = sealed_projects.contains(&proj_slug);
            let privacy = if is_sealed {
                PrivacyBoundary::Sealed
            } else {
                PrivacyBoundary::Standard
            };
            let slug = sanitize_fallback_slug(proj_slug.as_str(), "project");
            let parent_id = nodes.contains_key(&root_id).then(|| root_id.clone());
            let proj_opt = projects_by_slug.get(&proj_slug).copied();
            let label = if !cos.label.is_empty() {
                cos.label.clone()
            } else if let Some(proj) = proj_opt {
                format!("{} CoS", proj.title)
            } else {
                format!("{} CoS", proj_slug.as_str())
            };
            let workspace_path = proj_opt.map(|p| p.repo_path.clone()).unwrap_or_default();
            let disp = session_state_to_disposition(
                live_state_for(&cos.session_id).unwrap_or(SessionState::Idle),
            );
            project_cos_ids.insert(proj_slug.clone(), cos.cos_id.clone());
            nodes.insert(
                cos.cos_id.clone(),
                AgentNode {
                    id: cos.cos_id.clone(),
                    slug,
                    parent_id,
                    session_id: cos.session_id.clone(),
                    label,
                    project: Some(proj_slug),
                    privacy,
                    replication: cos.replication_scope,
                    single_voice: true,
                    policy: ScopePolicy {
                        default_model: Some(cos_model.clone()),
                        persistent: Some(true),
                        ..ScopePolicy::default()
                    },
                    model: cos_model,
                    workspace_mode: WorkspaceMode::Isolated,
                    workspace_path,
                    branch: None,
                    direnv_mode: None,
                    shared_cached_content: None,
                    has_memory: true,
                    boot_skills: Vec::new(),
                    board: None,
                    disposition: disp,
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    ephemeral: false,
                    enabled: cos.enabled,
                    archived: false,
                    archived_at_ms: None,
                    provenance: None,
                    pinned_node: cos.pinned_node.clone(),
                    lease_epoch: cos.epoch,
                    remote_dispatched: false,
                    created_at_ms: 0,
                    updated_at_ms: 0,
                },
            );
        }

        // 3. Swarms and their rosters (Coordinator -> nested Workers).
        for sw in &self.swarms {
            let key = sw.key();
            let roster = self.swarm_rosters.get(&key).or_else(|| {
                self.swarm_roster
                    .as_ref()
                    .filter(|r| r.swarm_id == sw.swarm_id && key.host_peer.is_none())
            });
            let project = sw
                .project
                .clone()
                .or_else(|| roster.and_then(|r| r.project.clone()));
            let privacy = if project
                .as_ref()
                .is_some_and(|p| sealed_projects.contains(p))
            {
                PrivacyBoundary::Sealed
            } else {
                PrivacyBoundary::Standard
            };
            let coord_parent = project
                .as_ref()
                .and_then(|p| project_cos_ids.get(p).cloned())
                .or_else(|| nodes.contains_key(&root_id).then(|| root_id.clone()));
            let board_scope_id = sanitize_fallback_agent_id(sw.swarm_id.as_str(), "swarm");

            if let Some(roster) = roster {
                let mut member_ids: BTreeMap<String, AgentId> = BTreeMap::new();
                for name in roster.members.keys() {
                    let raw = if name == "coordinator" {
                        sw.swarm_id.as_str().to_owned()
                    } else {
                        format!("{}.{}", sw.swarm_id.as_str(), name)
                    };
                    member_ids.insert(name.clone(), sanitize_fallback_agent_id(&raw, "member"));
                }
                let coord_id = member_ids.get("coordinator").cloned();
                for (name, member) in &roster.members {
                    owned_sessions.insert(member.session_id.clone());
                    let node_id = member_ids[name].clone();
                    let parent_id = if name == "coordinator" {
                        coord_parent.clone()
                    } else {
                        member
                            .parent
                            .as_deref()
                            .or(member.spawned_by.as_deref())
                            .and_then(|p| member_ids.get(p).cloned())
                            .filter(|pid| pid != &node_id)
                            .or_else(|| coord_id.clone().filter(|cid| cid != &node_id))
                            .or_else(|| coord_parent.clone())
                    };
                    let slug = if name == "coordinator" {
                        sanitize_fallback_slug(sw.swarm_id.as_str(), "coordinator")
                    } else {
                        sanitize_fallback_slug(name, "worker")
                    };
                    let label = if name == "coordinator" && !sw.title.is_empty() {
                        sw.title.clone()
                    } else {
                        name.clone()
                    };
                    let disposition = member
                        .disposition
                        .clone()
                        .unwrap_or_else(|| member_state_to_disposition(member.state));
                    nodes.insert(
                        node_id.clone(),
                        AgentNode {
                            id: node_id,
                            slug,
                            parent_id,
                            session_id: member.session_id.clone(),
                            label,
                            project: project.clone(),
                            privacy,
                            replication: if privacy == PrivacyBoundary::Sealed {
                                ReplicationScope::OwnerDevicesOnly
                            } else {
                                ReplicationScope::MeshWide
                            },
                            single_voice: false,
                            policy: ScopePolicy::default(),
                            model: member.model.clone(),
                            workspace_mode: member.workspace_mode,
                            workspace_path: member.workspace_path.clone(),
                            branch: member.branch.clone(),
                            direnv_mode: None,
                            shared_cached_content: None,
                            has_memory: false,
                            boot_skills: Vec::new(),
                            board: Some(BoardBinding {
                                board_scope_id: board_scope_id.clone(),
                                handle: member.name.clone(),
                                last_board_seq: member.last_board_seq,
                            }),
                            disposition,
                            dispatch_epoch: member.dispatch_epoch,
                            fault_counters: member.fault_counters,
                            ephemeral: member.ephemeral,
                            enabled: true,
                            archived: roster.archived,
                            archived_at_ms: roster.archived_at_ms,
                            provenance: None,
                            pinned_node: member.host_peer.clone().or_else(|| sw.host_peer.clone()),
                            lease_epoch: 0,
                            remote_dispatched: false,
                            created_at_ms: roster.created_at_ms,
                            updated_at_ms: roster.created_at_ms,
                        },
                    );
                }
            } else {
                let node_id = board_scope_id.clone();
                let label = if sw.title.is_empty() {
                    sw.swarm_id.as_str().to_owned()
                } else {
                    sw.title.clone()
                };
                nodes.insert(
                    node_id.clone(),
                    AgentNode {
                        id: node_id,
                        slug: sanitize_fallback_slug(sw.swarm_id.as_str(), "swarm"),
                        parent_id: coord_parent,
                        session_id: SessionId::from(format!("swarm-{}", sw.swarm_id.as_str())),
                        label,
                        project,
                        privacy,
                        replication: if privacy == PrivacyBoundary::Sealed {
                            ReplicationScope::OwnerDevicesOnly
                        } else {
                            ReplicationScope::MeshWide
                        },
                        single_voice: false,
                        policy: ScopePolicy::default(),
                        model: ModelConfig::new(DEFAULT_MODEL_NAME),
                        workspace_mode: WorkspaceMode::Inherit,
                        workspace_path: String::new(),
                        branch: None,
                        direnv_mode: None,
                        shared_cached_content: None,
                        has_memory: false,
                        boot_skills: Vec::new(),
                        board: Some(BoardBinding {
                            board_scope_id,
                            handle: "coordinator".to_owned(),
                            last_board_seq: 0,
                        }),
                        disposition: AgentDisposition::Idle {
                            implicit: false,
                            summary: None,
                        },
                        dispatch_epoch: 0,
                        fault_counters: MemberFaultCounters::default(),
                        ephemeral: false,
                        enabled: true,
                        archived: false,
                        archived_at_ms: None,
                        provenance: None,
                        pinned_node: sw.host_peer.clone(),
                        lease_epoch: 0,
                        remote_dispatched: false,
                        created_at_ms: 0,
                        updated_at_ms: 0,
                    },
                );
            }
        }

        // 4. Detached standalone solo sessions not already owned by CoS or Swarm members.
        for sess in &self.sessions {
            if owned_sessions.contains(&sess.session_id) || sess.swarm_id.is_some() {
                continue;
            }
            let node_id = sanitize_fallback_agent_id(sess.session_id.as_str(), "solo");
            if nodes.contains_key(&node_id) {
                continue;
            }
            let label = sess
                .title
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| sess.session_id.as_str())
                .to_owned();
            let slug = sanitize_fallback_slug(sess.session_id.as_str(), "solo");
            let project = sess
                .project_key
                .as_deref()
                .and_then(|pk| {
                    self.projects
                        .iter()
                        .find(|p| p.slug.as_str() == pk)
                        .map(|p| p.slug.clone())
                })
                .or_else(|| match_session_to_project(sess, &self.projects));
            let privacy = if project
                .as_ref()
                .is_some_and(|p| sealed_projects.contains(p))
            {
                PrivacyBoundary::Sealed
            } else {
                PrivacyBoundary::Standard
            };
            nodes.insert(
                node_id.clone(),
                AgentNode {
                    id: node_id,
                    slug,
                    parent_id: None,
                    session_id: sess.session_id.clone(),
                    label,
                    project,
                    privacy,
                    replication: if privacy == PrivacyBoundary::Sealed {
                        ReplicationScope::OwnerDevicesOnly
                    } else {
                        ReplicationScope::MeshWide
                    },
                    single_voice: false,
                    policy: ScopePolicy::default(),
                    model: sess
                        .model
                        .clone()
                        .unwrap_or_else(|| ModelConfig::new(DEFAULT_MODEL_NAME)),
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: sess.workspace_path.clone(),
                    branch: None,
                    direnv_mode: None,
                    shared_cached_content: None,
                    has_memory: false,
                    boot_skills: Vec::new(),
                    board: None,
                    disposition: session_state_to_disposition(sess.state),
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    ephemeral: false,
                    enabled: true,
                    archived: false,
                    archived_at_ms: None,
                    provenance: None,
                    pinned_node: sess.host_peer.clone(),
                    lease_epoch: 0,
                    remote_dispatched: false,
                    created_at_ms: 0,
                    updated_at_ms: 0,
                },
            );
        }

        nodes
    }

    fn apply_promote_session_payload(
        &mut self,
        retired_session_id: SessionId,
        requested_swarm_id: SwarmId,
        val: &Value,
    ) {
        self.sessions.retain(|s| s.session_id != retired_session_id);
        self.promote_target_session = None;
        self.remote_session_view = None;

        let roster_opt = val
            .get("roster")
            .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok());
        let sw_id = roster_opt
            .as_ref()
            .map(|r| r.swarm_id.clone())
            .or_else(|| {
                val.get("swarm_id")
                    .and_then(Value::as_str)
                    .map(SwarmId::from)
            })
            .unwrap_or(requested_swarm_id);
        let coord_session_id = val
            .get("coordinator_session_id")
            .and_then(Value::as_str)
            .map(SessionId::from)
            .or_else(|| {
                roster_opt
                    .as_ref()
                    .and_then(|r| r.members.get("coordinator"))
                    .map(|m| m.session_id.clone())
            });

        if let Some(roster) = roster_opt {
            self.hydrate_swarm(roster, Vec::new(), 0);
        } else {
            self.active_swarm_id = Some(sw_id.clone());
        }
        self.collapsed_swarms
            .remove(&SwarmKey::local(sw_id.clone()));
        self.active_view = WebView::Swarm;
        self.swarm_tab = SwarmTab::Board;
        self.inspector_open = false;
        self.active_view = WebView::Swarm;
        self.set_info_banner(format!(
            "Promoted session '{}' into swarm '{}'.",
            retired_session_id, sw_id
        ));

        self.pending_followups
            .push(WebAction::OpenSwarm { swarm_id: sw_id });
        if let Some(coord_sid) = coord_session_id {
            self.pending_followups.push(WebAction::OpenSession {
                session_id: coord_sid,
            });
        }
        self.pending_followups.push(WebAction::ListSessions);
        self.pending_followups.push(WebAction::ListSwarms);
        self.pending_followups.push(WebAction::RefreshGateway {
            refresh_remote: false,
        });
    }

    fn switch_active_swarm_key(&mut self, key: SwarmKey) {
        if self.active_swarm_key().as_ref() != Some(&key) {
            self.active_swarm_id = Some(key.swarm_id);
            self.active_swarm_host_peer = key.host_peer;
            self.swarm_roster = None;
            self.selected_swarm_member = None;
            self.board_messages.clear();
            self.board_message_views.clear();
            self.board_visible_limit = DEFAULT_BOARD_VISIBLE_LIMIT;
            self.board_cards.clear();
        }
    }

    fn switch_active_swarm(&mut self, swarm_id: SwarmId) {
        self.switch_active_swarm_key(SwarmKey::local(swarm_id));
    }

    fn apply_swarm_status_payload(&mut self, sw: SwarmId, val: &Value) {
        self.apply_swarm_status_payload_for_key(SwarmKey::local(sw), val);
    }

    fn apply_swarm_status_payload_for_key(&mut self, key: SwarmKey, val: &Value) {
        let roster = val
            .get("roster")
            .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok())
            .or_else(|| serde_json::from_value::<SwarmRoster>(val.clone()).ok());
        let effective_key = if let Some(r) = &roster {
            let ek = SwarmKey {
                host_peer: key.host_peer.clone(),
                swarm_id: r.swarm_id.clone(),
            };
            let member_count = r.members.len();
            // Always cache the roster in `swarm_rosters` so expanding a collapsed non-active
            // swarm populates its child workers immediately without hijacking active view state.
            self.swarm_rosters.insert(ek.clone(), r.clone());
            self.sync_swarm_member_count(&ek, member_count);
            ek
        } else {
            key.clone()
        };

        // Never hijack active view/chat when `swarm.status` was triggered for a non-active swarm
        // (e.g. expanding a collapsed swarm chevron while viewing Chief of Staff, a Solo Chat,
        // or another swarm) — even when `active_swarm_id` is `None`.
        if self.active_swarm_key().as_ref() != Some(&effective_key)
            && self.pending_open_coordinator_swarm.as_ref() != Some(&effective_key)
        {
            return;
        }
        self.swarm_loading = false;
        if let Some(roster) = roster {
            self.active_swarm_id = Some(roster.swarm_id.clone());
            self.active_swarm_host_peer = effective_key.host_peer.clone();
            self.swarm_roster = Some(roster);
        } else {
            self.active_swarm_id = Some(effective_key.swarm_id.clone());
            self.active_swarm_host_peer = effective_key.host_peer.clone();
        }
        if let Some(board) = val
            .get("board")
            .and_then(|v| serde_json::from_value::<Vec<BoardMessage>>(v.clone()).ok())
        {
            self.insert_board_messages_batch(board);
        }
        self.extract_cards_from_board_value(val);

        // Only auto-open `"coordinator"` chat when an explicit `OpenSwarm` / `SwarmCreate`
        // recorded `pending_open_coordinator_swarm` for this exact swarm key.
        let should_open_coordinator =
            self.pending_open_coordinator_swarm.as_ref() == Some(&effective_key);
        if should_open_coordinator {
            self.pending_open_coordinator_swarm = None;
            if let Some(member_name) = self.pick_coordinator_or_default_member(&effective_key)
                && let Some(member) = self
                    .swarm_rosters
                    .get(&effective_key)
                    .and_then(|r| r.members.get(&member_name))
                    .cloned()
            {
                let session_id = member.session_id.clone();
                let remote_peer = member
                    .host_peer
                    .clone()
                    .or_else(|| effective_key.host_peer.clone())
                    .filter(|p| self.is_remote_peer(p));
                self.selected_swarm_member = Some(member_name.clone());
                self.last_swarm_session.insert(
                    Self::swarm_key_storage_id(&effective_key),
                    session_id.clone(),
                );
                self.session_open_seq = self.session_open_seq.wrapping_add(1);
                let provisional_title =
                    Some(format!("{} / {}", effective_key.swarm_id, member_name));
                if let Some(peer_id) = remote_peer {
                    let node_label = self.peer_label(&peer_id);
                    let cache_hit = self.try_hydrate_from_cache(&session_id).is_some();
                    if !cache_hit {
                        self.active_session_id = Some(session_id.clone());
                        self.session_meta = None;
                        self.session_state = SessionState::Idle;
                        self.transcript.clear();
                        self.tree_entries.clear();
                        self.rendered_entry_ids.clear();
                        self.turn_artifacts.clear();
                        self.session_total_entries = 0;
                        self.has_older_entries = false;
                        self.oldest_entry_id = None;
                        self.pending_session_title = provisional_title;
                        self.session_loading = true;
                        self.bump_transcript_version();
                    } else {
                        self.pending_session_title = None;
                    }
                    self.remote_session_view = Some(RemoteSessionContext {
                        peer_id: peer_id.clone(),
                        node_label,
                        session_id: session_id.clone(),
                    });
                    self.pending_followups.push(WebAction::ProxyRemoteRpc {
                        peer_id,
                        method: "session.open".to_owned(),
                        params: json!({
                            "session_id": session_id,
                            "tail_limit": SESSION_OPEN_TAIL_LIMIT,
                            "include_active_branch": false,
                        }),
                    });
                } else {
                    self.remote_session_view = None;
                    if let Some(cached_seq) = self.try_hydrate_from_cache(&session_id) {
                        self.pending_session_title = None;
                        let scope = EventScope::Session(session_id);
                        let after_seq = cached_seq.max(self.after_seq(&scope));
                        self.pending_followups.push(WebAction::Subscribe {
                            scope,
                            after_seq: Some(after_seq),
                        });
                    } else {
                        self.active_session_id = Some(session_id.clone());
                        self.session_meta = None;
                        self.session_state = SessionState::Idle;
                        self.transcript.clear();
                        self.tree_entries.clear();
                        self.rendered_entry_ids.clear();
                        self.turn_artifacts.clear();
                        self.session_total_entries = 0;
                        self.has_older_entries = false;
                        self.oldest_entry_id = None;
                        self.pending_session_title = provisional_title;
                        self.session_loading = true;
                        self.bump_transcript_version();
                        self.pending_followups
                            .push(WebAction::OpenSession { session_id });
                    }
                }
                self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER | DIRTY_COMPOSER | DIRTY_SIDEBAR;
            } else {
                self.session_loading = false;
                self.dirty_mask |= DIRTY_TRANSCRIPT | DIRTY_HEADER;
            }
        }
    }

    fn apply_board_tail_payload(&mut self, sw: SwarmId, val: &Value) {
        self.apply_board_tail_payload_for_key(SwarmKey::local(sw), val);
    }

    fn apply_board_tail_payload_for_key(&mut self, key: SwarmKey, val: &Value) {
        if self.active_swarm_key().as_ref() != Some(&key) && self.active_swarm_id.is_some() {
            return;
        }
        self.swarm_loading = false;
        let mut batch: Vec<BoardMessage> = Vec::new();
        let mut parsed_entries = false;

        let mut seen_in_batch: BTreeSet<u64> = BTreeSet::new();

        // Parse Board v2 `entries` (`Vec<ResolvedBoardEntry>` or `Vec<BoardEntry>`) when present (`WUI-P0-15`).
        // Always overwrite (`insert`) so enriched v2 metadata supersedes legacy `BoardPosted` stubs and updates `is_resolved`.
        if let Some(entries_arr) = val.get("entries").and_then(Value::as_array) {
            for item in entries_arr {
                let is_resolved = item
                    .get("is_resolved")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let entry_val = item.get("entry").unwrap_or(item);
                if let Ok(entry) = serde_json::from_value::<BoardEntry>(entry_val.clone()) {
                    if seen_in_batch.insert(entry.seq) {
                        let view = BoardMessageView::from_entry(&entry, is_resolved);
                        self.board_message_views.insert(entry.seq, view);
                        batch.push(entry.to_board_message());
                    }
                    parsed_entries = true;
                }
            }
        }

        // Fall back or merge `messages` (`Vec<BoardEntry>` or legacy `Vec<BoardMessage>`) or top-level array.
        if !parsed_entries
            && let Some(msgs_arr) = val
                .get("messages")
                .and_then(Value::as_array)
                .or_else(|| val.as_array())
        {
            for item in msgs_arr {
                if let Ok(entry) = serde_json::from_value::<BoardEntry>(item.clone()) {
                    if seen_in_batch.insert(entry.seq) {
                        let view = BoardMessageView::from_entry(&entry, false);
                        self.board_message_views.insert(entry.seq, view);
                        batch.push(entry.to_board_message());
                    }
                } else if let Ok(msg) = serde_json::from_value::<BoardMessage>(item.clone())
                    && seen_in_batch.insert(msg.seq)
                {
                    self.board_message_views
                        .entry(msg.seq)
                        .or_insert_with(|| BoardMessageView::from(&msg));
                    batch.push(msg);
                }
            }
        }

        if !batch.is_empty() {
            self.insert_board_messages_batch(batch);
        }
        self.extract_cards_from_board_value(val);
    }

    fn extract_cards_from_board_value(&mut self, val: &Value) {
        if let Some(cards_arr) = val.get("cards").and_then(Value::as_array) {
            for item in cards_arr {
                if let Some(card) = parse_web_card_value(item) {
                    self.upsert_board_card(card);
                }
            }
        }
        if let Some(msgs) = val
            .get("messages")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
        {
            for msg in msgs {
                if let Some(card_val) = msg.get("card")
                    && let Some(card) = parse_web_card_value(card_val)
                {
                    self.upsert_board_card(card);
                }
            }
        }
    }

    fn upsert_board_card(&mut self, card: WebCardView) {
        if let Some(existing) = self
            .board_cards
            .iter_mut()
            .find(|c| c.card_id == card.card_id)
        {
            *existing = card;
        } else {
            self.board_cards.push(card);
        }
    }

    pub(crate) fn is_active_session(&self, session_id: &SessionId) -> bool {
        self.active_session_id.as_ref() == Some(session_id)
    }

    /// Smart auto-collapse (`[D65]`): whenever a newer transcript item/step appears,
    /// auto-collapse any earlier completed successful (`!is_error && exit 0`) bash
    /// blocks unless the user explicitly toggled them (`user_toggled`).
    fn auto_collapse_previous_successful_bash_blocks(&mut self) {
        for item in &mut self.transcript {
            if let WebTranscriptItem::BashBlock(block) = item
                && block.is_successful_complete()
                && !block.user_toggled
            {
                block.collapsed = true;
            }
        }
    }

    fn ensure_streaming_turn(&mut self) -> &mut AssistantTurnView {
        let needs_new = !matches!(
            self.transcript.last(),
            Some(WebTranscriptItem::AssistantTurn(turn)) if turn.streaming
        );
        if needs_new {
            self.auto_collapse_previous_successful_bash_blocks();
            self.transcript
                .push(WebTranscriptItem::AssistantTurn(AssistantTurnView {
                    id: None,
                    thought: None,
                    text: String::new(),
                    streaming: true,
                    usage: None,
                    finish_reason: None,
                }));
        }
        match self.transcript.last_mut() {
            Some(WebTranscriptItem::AssistantTurn(turn)) => turn,
            _ => unreachable!("just pushed streaming AssistantTurn"),
        }
    }

    fn find_bash_block_mut(&mut self, call_id: &str) -> Option<&mut BashBlockView> {
        self.transcript
            .iter_mut()
            .rev()
            .find_map(|item| match item {
                WebTranscriptItem::BashBlock(block) if block.call_id == call_id => Some(block),
                _ => None,
            })
    }

    fn find_bash_block_index(&self, call_id: &str) -> Option<usize> {
        self.transcript.iter().rposition(|item| match item {
            WebTranscriptItem::BashBlock(block) => block.call_id == call_id,
            _ => false,
        })
    }

    fn find_image_marker_mut(&mut self, call_id: &str) -> Option<&mut ImageMarkerView> {
        self.transcript
            .iter_mut()
            .rev()
            .find_map(|item| match item {
                WebTranscriptItem::ImageAttachment(marker) if marker.call_id == call_id => {
                    Some(marker)
                }
                _ => None,
            })
    }

    fn push_tool_started(&mut self, call: ToolCall) {
        match call.tool {
            CoreTool::Bash => {
                let (command, cwd) =
                    match serde_json::from_value::<BashArgs>(call.arguments.clone()) {
                        Ok(args) => (args.command, args.cwd),
                        Err(_) => (call.arguments.to_string(), None),
                    };
                if let Some(existing) = self.find_bash_block_mut(&call.id) {
                    if !command.is_empty() {
                        existing.command = command;
                    }
                    if cwd.is_some() {
                        existing.cwd = cwd;
                    }
                    if existing.exit_code.is_none()
                        && existing.output_summary.is_none()
                        && !existing.is_error
                        && !existing.skipped
                    {
                        existing.running = true;
                    }
                } else {
                    self.auto_collapse_previous_successful_bash_blocks();
                    self.transcript
                        .push(WebTranscriptItem::BashBlock(BashBlockView {
                            call_id: call.id,
                            task_id: None,
                            command,
                            cwd,
                            stdout: String::new(),
                            stderr: String::new(),
                            output_summary: None,
                            collapsed: false,
                            user_toggled: false,
                            running: true,
                            exit_code: None,
                            is_error: false,
                            skipped: false,
                            spilled_log_path: None,
                        }));
                }
            }
            CoreTool::ViewImage => {
                let path = serde_json::from_value::<ViewImageArgs>(call.arguments)
                    .ok()
                    .map(|a| a.path);
                if let Some(existing) = self.find_image_marker_mut(&call.id) {
                    if path.is_some() {
                        existing.path = path;
                    }
                } else {
                    self.auto_collapse_previous_successful_bash_blocks();
                    self.transcript
                        .push(WebTranscriptItem::ImageAttachment(ImageMarkerView {
                            call_id: call.id,
                            path,
                            mime_type: String::new(),
                            byte_len: 0,
                            inline_data_uri: None,
                            is_error: false,
                            skipped: false,
                            error_message: None,
                        }));
                }
            }
        }
    }

    fn apply_tool_completed(&mut self, result: ToolResult) {
        match result.tool {
            CoreTool::Bash => {
                let idx_opt = self.find_bash_block_index(&result.call_id);
                if let Some(idx) = idx_opt {
                    let has_newer_item = idx + 1 < self.transcript.len();
                    if let Some(WebTranscriptItem::BashBlock(block)) = self.transcript.get_mut(idx)
                    {
                        block.running = false;
                        block.exit_code = result.exit_code;
                        block.is_error = result.is_error;
                        block.skipped = result.skipped;
                        block.spilled_log_path = result.spilled_log_path;
                        if result.task_id.is_some() {
                            block.task_id = result.task_id;
                        }
                        if !result.output.is_empty() {
                            block.output_summary = Some(result.output);
                        }
                        if !block.user_toggled {
                            if block.is_failed() {
                                block.collapsed = false;
                            } else if block.is_successful_complete() && has_newer_item {
                                block.collapsed = true;
                            }
                        }
                    }
                } else {
                    self.auto_collapse_previous_successful_bash_blocks();
                    self.transcript
                        .push(WebTranscriptItem::BashBlock(BashBlockView {
                            call_id: result.call_id,
                            task_id: result.task_id,
                            command: String::new(),
                            cwd: None,
                            stdout: String::new(),
                            stderr: String::new(),
                            output_summary: if result.output.is_empty() {
                                None
                            } else {
                                Some(result.output)
                            },
                            collapsed: false,
                            user_toggled: false,
                            running: false,
                            exit_code: result.exit_code,
                            is_error: result.is_error,
                            skipped: result.skipped,
                            spilled_log_path: result.spilled_log_path,
                        }));
                }
            }
            CoreTool::ViewImage => {
                let (mime, byte_len, path, inline_data_uri) = match result.image {
                    Some(img) => {
                        let uri = build_safe_image_data_uri(&img.mime_type, &img.base64_data);
                        (img.mime_type, img.base64_data.len(), img.path, uri)
                    }
                    None => (String::new(), 0, None, None),
                };
                if let Some(marker) = self.find_image_marker_mut(&result.call_id) {
                    if path.is_some() {
                        marker.path = path;
                    }
                    if !mime.is_empty() {
                        marker.mime_type = mime;
                    }
                    marker.byte_len = byte_len;
                    marker.inline_data_uri = inline_data_uri;
                    marker.is_error = result.is_error;
                    marker.skipped = result.skipped;
                    if result.is_error && !result.output.is_empty() {
                        marker.error_message = Some(result.output);
                    }
                } else {
                    self.auto_collapse_previous_successful_bash_blocks();
                    self.transcript
                        .push(WebTranscriptItem::ImageAttachment(ImageMarkerView {
                            call_id: result.call_id,
                            path,
                            mime_type: mime,
                            byte_len,
                            inline_data_uri,
                            is_error: result.is_error,
                            skipped: result.skipped,
                            error_message: if result.is_error && !result.output.is_empty() {
                                Some(result.output)
                            } else {
                                None
                            },
                        }));
                }
            }
        }
    }

    fn ingest_session_entry(&mut self, entry: SessionEntry) {
        if let Some(meta) = &mut self.session_meta {
            meta.head_id = Some(entry.id.clone());
        }
        if !self.tree_entries.iter().any(|e| e.id == entry.id) {
            self.tree_entries.push(entry.clone());
            self.session_total_entries = self
                .session_total_entries
                .saturating_add(1)
                .max(self.tree_entries.len());
        }
        if !self.transcript_entries.iter().any(|e| e.id == entry.id) {
            self.transcript_entries.push(entry.clone());
        }
        if !self.rendered_entry_ids.insert(entry.id.clone()) {
            return;
        }
        self.push_entry_to_transcript(&entry);
    }

    fn rebuild_transcript_from_tree(&mut self) {
        self.transcript.clear();
        self.rendered_entry_ids.clear();
        self.turn_artifacts.clear();
        self.total_usage = TokenUsage::default();
        self.bump_transcript_version();
        if let Some(meta) = &self.session_meta {
            self.model_config = meta.model.clone();
        }

        let source_entries = if !self.transcript_entries.is_empty() {
            &self.transcript_entries
        } else {
            &self.tree_entries
        };

        let by_id: BTreeMap<&EntryId, &SessionEntry> = source_entries
            .iter()
            .map(|entry| (&entry.id, entry))
            .collect();

        let branch_entries: Vec<SessionEntry> = if let Some(head) = self.head_id().cloned() {
            let mut chain = Vec::new();
            let mut seen = BTreeSet::new();
            let mut cursor = Some(head);
            while let Some(id) = cursor {
                if !seen.insert(id.clone()) {
                    break;
                }
                if let Some(entry) = by_id.get(&id) {
                    chain.push((*entry).clone());
                    cursor = entry.parent_id.clone();
                } else {
                    break;
                }
            }
            chain.reverse();
            chain
        } else {
            source_entries.clone()
        };

        for entry in &branch_entries {
            self.rendered_entry_ids.insert(entry.id.clone());
            self.push_entry_to_transcript(entry);
        }
    }

    fn push_entry_to_transcript(&mut self, entry: &SessionEntry) {
        match &entry.kind {
            EntryKind::SessionMeta(meta) => {
                if self.session_meta.is_none() {
                    self.model_config = meta.model.clone();
                }
            }
            EntryKind::UserMessage {
                text,
                mode,
                from,
                delegated_by,
            } => {
                if let Some(pos) = self.queued_prompts.iter().position(|q| q.text == *text) {
                    self.queued_prompts.remove(pos);
                }
                self.auto_collapse_previous_successful_bash_blocks();
                self.transcript.push(WebTranscriptItem::UserMessage {
                    id: Some(entry.id.clone()),
                    text: text.clone(),
                    mode: *mode,
                    from: from.clone(),
                    delegated_by: delegated_by.clone(),
                });
            }
            EntryKind::AssistantTurn {
                parts,
                usage,
                finish_reason,
            } => {
                if let Some(u) = usage {
                    self.total_usage = self.total_usage.saturating_add(*u);
                }
                let mut thought_text = String::new();
                let mut body_text = String::new();
                let mut tool_calls = Vec::new();
                for part in parts {
                    match part {
                        AssistantPart::Thought { text, .. } => thought_text.push_str(text),
                        AssistantPart::Text { text, .. } => body_text.push_str(text),
                        AssistantPart::ExecutableCode { language, code, .. } => {
                            body_text.push_str(&epsilon_proto::render_executable_code_display(
                                language, code,
                            ));
                        }
                        AssistantPart::CodeExecutionResult {
                            outcome, output, ..
                        } => {
                            body_text.push_str(
                                &epsilon_proto::render_code_execution_result_display(
                                    outcome,
                                    output.as_deref(),
                                ),
                            );
                        }
                        AssistantPart::ToolCall(tc) => tool_calls.push(tc.clone()),
                    }
                }
                if !thought_text.is_empty() || !body_text.is_empty() || usage.is_some() {
                    let finalized = AssistantTurnView {
                        id: Some(entry.id.clone()),
                        thought: if thought_text.is_empty() {
                            None
                        } else {
                            Some(ThoughtBlockState {
                                text: thought_text,
                                collapsed: true,
                                user_toggled: false,
                            })
                        },
                        text: body_text,
                        streaming: false,
                        usage: *usage,
                        finish_reason: finish_reason.clone(),
                    };
                    if let Some(WebTranscriptItem::AssistantTurn(existing)) =
                        self.transcript.last_mut()
                        && existing.streaming
                    {
                        *existing = finalized;
                    } else {
                        self.auto_collapse_previous_successful_bash_blocks();
                        self.transcript
                            .push(WebTranscriptItem::AssistantTurn(finalized));
                    }
                }
                for tc in tool_calls {
                    self.push_tool_started(tc);
                }
            }
            EntryKind::ToolCall(tc) => self.push_tool_started(tc.clone()),
            EntryKind::ToolResult(tr) => self.apply_tool_completed(tr.clone()),
            EntryKind::SystemNotice {
                kind, source, body, ..
            } => {
                self.auto_collapse_previous_successful_bash_blocks();
                self.transcript.push(WebTranscriptItem::SystemNotice {
                    id: Some(entry.id.clone()),
                    kind: *kind,
                    source: source.clone(),
                    body: body.clone(),
                });
            }
            EntryKind::Compaction {
                summary,
                replaces_through_id,
            } => {
                self.auto_collapse_previous_successful_bash_blocks();
                self.transcript.push(WebTranscriptItem::Compaction {
                    id: Some(entry.id.clone()),
                    summary: summary.clone(),
                    replaces_through_id: replaces_through_id.clone(),
                });
            }
            EntryKind::BranchSummary {
                summary,
                abandoned_head_id,
            } => {
                self.auto_collapse_previous_successful_bash_blocks();
                self.transcript.push(WebTranscriptItem::BranchSummary {
                    id: Some(entry.id.clone()),
                    summary: summary.clone(),
                    abandoned_head_id: abandoned_head_id.clone(),
                });
            }
            EntryKind::ModelChange { model } => {
                self.auto_collapse_previous_successful_bash_blocks();
                self.model_config = model.clone();
                self.transcript.push(WebTranscriptItem::ModelChange {
                    id: Some(entry.id.clone()),
                    model: model.clone(),
                });
            }
            EntryKind::Cancelled { reason } => {
                self.clear_active_turn_indicators();
                self.auto_collapse_previous_successful_bash_blocks();
                self.transcript.push(WebTranscriptItem::Cancelled {
                    id: Some(entry.id.clone()),
                    reason: reason.clone(),
                });
            }
            EntryKind::CardRef {
                scope_id,
                card_id,
                tool_call_id,
                title,
                media_type,
                file_count,
                ..
            } => {
                self.upsert_turn_artifact_from_card_ref(
                    card_id,
                    scope_id.as_str(),
                    title.as_deref(),
                    media_type.as_deref(),
                    *file_count,
                    tool_call_id.as_deref(),
                    Some(entry.id.as_str()),
                );
            }
        }
    }

    /// Batch-insert board messages with deduplication by `seq` and a single `O(N log N)` sort (`WUI-P0-04`).
    fn insert_board_messages_batch(&mut self, messages: impl IntoIterator<Item = BoardMessage>) {
        let mut seen: BTreeSet<u64> = self.board_messages.iter().map(|m| m.seq).collect();
        let mut added = false;
        for msg in messages {
            if seen.insert(msg.seq) {
                self.board_message_views
                    .entry(msg.seq)
                    .or_insert_with(|| BoardMessageView::from(&msg));
                self.board_messages.push(msg);
                added = true;
            }
        }
        if added {
            self.board_messages.sort_by_key(|m| m.seq);
        }
    }

    fn insert_board_message(&mut self, message: BoardMessage) {
        if let Some(last) = self.board_messages.last() {
            if message.seq > last.seq {
                self.board_message_views
                    .entry(message.seq)
                    .or_insert_with(|| BoardMessageView::from(&message));
                self.board_messages.push(message);
                return;
            }
            if message.seq == last.seq {
                return;
            }
        }
        match self
            .board_messages
            .binary_search_by_key(&message.seq, |m| m.seq)
        {
            Ok(_) => {}
            Err(idx) => {
                self.board_message_views
                    .entry(message.seq)
                    .or_insert_with(|| BoardMessageView::from(&message));
                self.board_messages.insert(idx, message);
            }
        }
    }

    fn active_branch_id_set(&self, by_id: &BTreeMap<&EntryId, &SessionEntry>) -> BTreeSet<EntryId> {
        let mut set = BTreeSet::new();
        let mut cursor = self.head_id().cloned();
        while let Some(id) = cursor {
            if !set.insert(id.clone()) {
                break;
            }
            cursor = by_id.get(&id).and_then(|e| e.parent_id.clone());
        }
        set
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_tree_rows(
        &self,
        entry: &SessionEntry,
        children: &BTreeMap<Option<&EntryId>, Vec<&SessionEntry>>,
        active_set: &BTreeSet<EntryId>,
        head: Option<&EntryId>,
        depth: usize,
        ancestors_prefix: &str,
        is_last: bool,
        visited: &mut BTreeSet<EntryId>,
        rows: &mut Vec<TreeNodeRow>,
    ) {
        if !visited.insert(entry.id.clone()) {
            return;
        }
        let prefix = if depth == 0 {
            String::new()
        } else {
            let connector = if is_last { "└─ " } else { "├─ " };
            format!("{ancestors_prefix}{connector}")
        };
        let (kind_badge, label) = summarize_entry_kind(&entry.kind);
        let is_fork_point = children
            .get(&Some(&entry.id))
            .is_some_and(|kids| kids.len() > 1);
        rows.push(TreeNodeRow {
            entry_id: entry.id.clone(),
            parent_id: entry.parent_id.clone(),
            depth,
            prefix,
            kind_badge,
            label,
            is_active_branch: active_set.contains(&entry.id),
            is_head: head == Some(&entry.id),
            is_selected: self.selected_tree_entry.as_ref() == Some(&entry.id),
            is_fork_point,
        });

        let child_prefix = if depth == 0 {
            String::new()
        } else if is_last {
            format!("{ancestors_prefix}   ")
        } else {
            format!("{ancestors_prefix}│  ")
        };
        if let Some(kids) = children.get(&Some(&entry.id)) {
            for (idx, kid) in kids.iter().enumerate() {
                self.walk_tree_rows(
                    kid,
                    children,
                    active_set,
                    head,
                    depth + 1,
                    &child_prefix,
                    idx + 1 == kids.len(),
                    visited,
                    rows,
                );
            }
        }
    }

    /// Record a bounded RPC or connection error into `recent_rpc_errors` (`[D72]`).
    pub fn record_diagnostic_error(
        &mut self,
        source: impl Into<String>,
        code: Option<i32>,
        message: impl Into<String>,
    ) {
        let seq = self.next_diag_error_seq;
        self.next_diag_error_seq = self.next_diag_error_seq.saturating_add(1);
        while self.recent_rpc_errors.len() >= MAX_DIAGNOSTIC_ERRORS {
            self.recent_rpc_errors.pop_front();
        }
        self.recent_rpc_errors.push_back(DiagnosticErrorEntry {
            seq,
            source: source.into(),
            code,
            message: sanitize_error_message(&message.into()),
        });
    }

    fn update_diagnostics_loading_flag(&mut self) {
        let still_pending = self.pending_requests.values().any(|req| {
            matches!(
                req,
                PendingRequest::DaemonInfo
                    | PendingRequest::MeshStatus
                    | PendingRequest::PolicyGet
                    | PendingRequest::MeshBudgetSummary
            )
        });
        self.diagnostics_loading = still_pending;
    }

    /// Build a strictly redacted, deterministic JSON diagnostic snapshot for clipboard export.
    ///
    /// Never includes pairing URIs, capability tokens, private keys, or `SwarmKey` bytes.
    pub fn format_diagnostic_snapshot(&self) -> String {
        let nodes: Vec<Value> = self
            .mesh_nodes
            .iter()
            .map(|n| {
                json!({
                    "label": n.label,
                    "peer_id": n.peer_id.as_str(),
                    "trust_tier": n.trust_tier,
                    "is_local": n.is_local,
                    "online": n.online,
                    "projects": n.projects.len(),
                    "swarms": n.swarms.len(),
                    "last_refreshed_ms": n.last_refreshed_ms,
                    "health_state": self.effective_node_health(n),
                    "transport_path": n.transport_path,
                    "rtt_ms": n.rtt_ms,
                    "active_addr": n.active_addr,
                    "daemon_version": n.daemon_version,
                    "protocol_version": n.protocol_version,
                    "last_error_code": n.last_error_code,
                    "last_error": n.last_error,
                })
            })
            .collect();
        let peers: Vec<Value> = self
            .mesh_peers
            .iter()
            .map(|p| {
                json!({
                    "label": p.label,
                    "peer_id": p.peer_id.as_str(),
                    "trust_tier": p.trust_tier,
                    "can_enroll_ephemeral": p.can_enroll_ephemeral,
                    "revoked": p.revoked,
                    "relay_url": p.relay_url,
                    "direct_addrs": p.direct_addrs,
                })
            })
            .collect();
        let budgets = self
            .budget_summary
            .as_ref()
            .map(|b| &b.budgets)
            .unwrap_or(&self.cross_node_budgets);
        let errors: Vec<&DiagnosticErrorEntry> = self.recent_rpc_errors.iter().collect();
        let snapshot = json!({
            "connection": self.connection,
            "local_peer_id": self.local_peer_id,
            "trust_mode": self.effective_trust_mode(),
            "pwa_release": self.pwa_release,
            "pending_pwa_update": self.pending_pwa_update,
            "relay_failover": self.relay_failover,
            "daemon": self.daemon_info.as_ref().map(|d| json!({
                "pid": d.pid,
                "default_model": d.default_model,
                "model_configured": d.model_configured,
                "model_auth_error": d.model_auth_error,
                "iroh_relay_mode": d.iroh_relay_mode,
                "active_turns": d.active_turns,
                "running_tasks": d.running_tasks,
                "draining": d.draining,
                "sessions_count": d.sessions_count,
                "swarms_count": d.swarms_count,
                "tasks_count": d.tasks_count,
            })),
            "mesh_status": self.mesh_status.as_ref().map(|m| json!({
                "peer_id": m.peer_id.as_str(),
                "initialized": m.initialized,
                "has_root_ca": m.has_root_ca,
                "iroh_listening": m.iroh_listening,
                "iroh_relay_mode": m.iroh_relay_mode,
                "relay_url": m.relay_url,
                "bound_addrs": m.bound_addrs,
                "peer_count": m.peer_count,
                "revoked_count": m.revoked_count,
            })),
            "inbound_policy": self.inbound_policy.as_ref().map(|p| json!({
                "local_tier": p.local_tier,
                "default_unknown": p.policy.default_unknown,
                "default_dev_server": p.policy.default_dev_server,
                "default_ephemeral_vm": p.policy.default_ephemeral_vm,
                "max_dispatch_ttl_ms": p.policy.max_dispatch_ttl_ms,
                "max_concurrent_remote_workers": p.policy.max_concurrent_remote_workers,
                "per_project_overrides": p.policy.per_project.len(),
                "per_peer_overrides": p.policy.per_peer.len(),
            })),
            "nodes": nodes,
            "peers": peers,
            "budgets": budgets,
            "recent_rpc_errors": errors,
        });
        serde_json::to_string_pretty(&snapshot).unwrap_or_else(|_| "{}".to_owned())
    }

    // ---- File & Artifact Presentation Drawer / Turn Strip / Live Card Upsert ----

    fn find_cached_card(&self, card_id: &str) -> Option<&WebCardView> {
        self.inbox_cards
            .iter()
            .find(|c| c.card_id == card_id)
            .or_else(|| self.board_cards.iter().find(|c| c.card_id == card_id))
    }

    fn has_pending_artifact_read_for(&self, card_id: &str, request_gen: u64) -> bool {
        self.pending_requests.values().any(|pending| {
            matches!(
                pending,
                PendingRequest::ArtifactRead {
                    card_id: pending_id,
                    request_gen: pending_gen,
                    ..
                } if pending_id == card_id && *pending_gen == request_gen
            )
        })
    }

    fn active_workspace_file_root(&self) -> Option<FileRootRef> {
        if let Some(sid) = self.active_session_id.clone() {
            return Some(FileRootRef::SessionWorkspace { session_id: sid });
        }
        if let Some(slug) = self
            .swarm_roster
            .as_ref()
            .and_then(|r| r.project.clone())
            .or_else(|| self.projects.first().map(|p| p.slug.clone()))
        {
            return Some(FileRootRef::Project { slug });
        }
        None
    }

    fn handle_open_file_ref<T: WebTransport>(
        &mut self,
        uri: String,
        title: Option<String>,
        transport: &mut T,
    ) {
        match parse_epsilon_uri(&uri) {
            Err(err) => {
                self.bump_drawer_request_gen();
                self.artifact_drawer = ArtifactDrawerState {
                    open: true,
                    uri: Some(uri.clone()),
                    card_id: None,
                    scope_id: None,
                    title: title.unwrap_or(uri),
                    tabs: Vec::new(),
                    active_tab: 0,
                    mode: ArtifactPreviewMode::Rendered,
                    loading: false,
                    error: Some(format!("Invalid file/artifact URI: {err}")),
                    content_text: None,
                    content_data_uri: None,
                    truncated: false,
                    total_lines: None,
                    drift_status: None,
                };
            }
            Ok(EpsilonUri::Artifact {
                card_id,
                item_idx,
                scope_id,
                anchor,
            }) => {
                let tab_index = item_idx.map(|i| i.saturating_sub(1) as usize).unwrap_or(0);
                let line_range = extract_line_anchor(anchor.as_ref());
                self.open_artifact_card_in_drawer(
                    card_id,
                    scope_id.map(|s| s.as_str().to_owned()),
                    tab_index,
                    title,
                    Some(uri),
                    line_range,
                    transport,
                );
            }
            Ok(EpsilonUri::Workspace {
                rel_path,
                rev,
                anchor,
            }) => {
                let request_gen = self.bump_drawer_request_gen();
                let line_range = extract_line_anchor(anchor.as_ref());
                let Some(root) = self.active_workspace_file_root() else {
                    self.artifact_drawer = ArtifactDrawerState {
                        open: true,
                        uri: Some(uri.clone()),
                        card_id: None,
                        scope_id: None,
                        title: title.unwrap_or_else(|| rel_path.clone()),
                        tabs: Vec::new(),
                        active_tab: 0,
                        mode: ArtifactPreviewMode::Rendered,
                        loading: false,
                        error: Some(
                            "No active session or project workspace available to read live file."
                                .to_owned(),
                        ),
                        content_text: None,
                        content_data_uri: None,
                        truncated: false,
                        total_lines: None,
                        drift_status: None,
                    };
                    return;
                };

                let filename = rel_path
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&rel_path)
                    .to_owned();
                let media_type = infer_media_type_from_filename(&filename).to_owned();
                let file_url = build_files_api_url(&root, &rel_path, rev.as_deref());
                let tab = ArtifactTabItem {
                    title: title.clone().unwrap_or_else(|| filename.clone()),
                    filename: filename.clone(),
                    media_type,
                    size_bytes: None,
                    sha256: None,
                    rel_path: Some(rel_path.clone()),
                    node_label: self.local_node_label.clone(),
                    is_snapshot: false,
                    line_start: line_range.0,
                    line_end: line_range.1,
                    preview_url: None,
                    download_url: Some(file_url.clone()),
                    raw_url: Some(file_url),
                };

                self.artifact_drawer = ArtifactDrawerState {
                    open: true,
                    uri: Some(uri),
                    card_id: None,
                    scope_id: None,
                    title: title.unwrap_or_else(|| rel_path.clone()),
                    tabs: vec![tab],
                    active_tab: 0,
                    mode: ArtifactPreviewMode::Rendered,
                    loading: true,
                    error: None,
                    content_text: None,
                    content_data_uri: None,
                    truncated: false,
                    total_lines: None,
                    drift_status: None,
                };

                let snapshot_hint = rev.as_ref().map(|r| LiveFileSnapshotHint {
                    git_rev: Some(r.clone()),
                    ..Default::default()
                });
                let params = FileReadParams {
                    file: FileRef {
                        origin_peer: None,
                        node_label: self.local_node_label.clone(),
                        root,
                        rel_path: rel_path.clone(),
                        anchor,
                        snapshot_hint,
                    },
                    slice: ArtifactReadSlice::Bytes {
                        offset: 0,
                        max_bytes: 512 * 1024,
                    },
                    if_none_match: None,
                    allow_git_fallback: rev.is_some(),
                };
                if let Ok(params_val) = serde_json::to_value(params) {
                    let req = self.alloc_request(
                        "file.read",
                        params_val,
                        PendingRequest::FileRead {
                            rel_path,
                            tab_index: 0,
                            request_gen,
                        },
                    );
                    let _ = transport.enqueue_request(req);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_artifact_card_in_drawer<T: WebTransport>(
        &mut self,
        card_id: String,
        scope_id: Option<String>,
        tab_index: usize,
        title_override: Option<String>,
        uri_override: Option<String>,
        line_range: (Option<u32>, Option<u32>),
        transport: &mut T,
    ) {
        let request_gen = self.bump_drawer_request_gen();
        let cached = self.find_cached_card(&card_id).cloned();
        let mode = self.artifact_drawer.mode;
        let resolved_scope = scope_id.or_else(|| {
            cached
                .as_ref()
                .and_then(|c| c.swarm_id.as_ref().map(|s| s.as_str().to_owned()))
        });

        let (drawer_title, mut tabs) = if let Some(ref card) = cached {
            let t = title_override
                .or_else(|| (!card.title.is_empty()).then(|| card.title.clone()))
                .unwrap_or_else(|| card_id.clone());
            let built = build_artifact_tabs_from_card(card, resolved_scope.as_deref(), mode);
            (t, built)
        } else {
            let idx_1based = (tab_index + 1) as u32;
            let (dl, prev) =
                build_artifact_urls(&card_id, idx_1based, resolved_scope.as_deref(), mode);
            let placeholder = ArtifactTabItem {
                title: title_override.clone().unwrap_or_else(|| card_id.clone()),
                filename: format!("{card_id}.bin"),
                media_type: "application/octet-stream".to_owned(),
                size_bytes: None,
                sha256: None,
                rel_path: None,
                node_label: None,
                is_snapshot: true,
                line_start: line_range.0,
                line_end: line_range.1,
                preview_url: Some(prev),
                download_url: Some(dl.clone()),
                raw_url: Some(dl),
            };
            (
                title_override.unwrap_or_else(|| card_id.clone()),
                vec![placeholder],
            )
        };

        let clamped_tab = if tabs.is_empty() {
            0
        } else {
            tab_index.min(tabs.len() - 1)
        };
        if let Some(active) = tabs.get_mut(clamped_tab) {
            if line_range.0.is_some() {
                active.line_start = line_range.0;
            }
            if line_range.1.is_some() {
                active.line_end = line_range.1;
            }
        }

        // Preserve requested multi-file tab index until `card.show` returns real tabs.
        let effective_target_tab = if cached.is_none() {
            self.drawer_pending_tab = Some(tab_index);
            tab_index
        } else {
            self.drawer_pending_tab = None;
            clamped_tab
        };

        let canonical_uri = uri_override.unwrap_or_else(|| match resolved_scope.as_deref() {
            Some(scope) if !scope.is_empty() => {
                format!("epsilon://artifact/{card_id}?scope={scope}")
            }
            _ => format!("epsilon://artifact/{card_id}"),
        });

        self.artifact_drawer = ArtifactDrawerState {
            open: true,
            uri: Some(canonical_uri),
            card_id: Some(card_id.clone()),
            scope_id: resolved_scope.clone(),
            title: drawer_title,
            tabs,
            active_tab: clamped_tab,
            mode,
            loading: true,
            error: None,
            content_text: None,
            content_data_uri: None,
            truncated: false,
            total_lines: None,
            drift_status: None,
        };

        if cached.is_none() {
            let mut show_params = json!({ "card_id": card_id });
            if let Some(ref scope) = resolved_scope
                && let Some(obj) = show_params.as_object_mut()
            {
                obj.insert("scope_id".to_owned(), Value::String(scope.clone()));
            }
            let show_req = self.alloc_request(
                "card.show",
                show_params,
                PendingRequest::ArtifactCardShow {
                    card_id: card_id.clone(),
                    scope_id: resolved_scope.clone(),
                    request_gen,
                },
            );
            let _ = transport.enqueue_request(show_req);
        }

        self.enqueue_active_artifact_tab_read(effective_target_tab, request_gen, transport);
    }

    fn enqueue_active_artifact_tab_read<T: WebTransport>(
        &mut self,
        target_tab_index: usize,
        request_gen: u64,
        transport: &mut T,
    ) {
        let active_tab = self
            .artifact_drawer
            .tabs
            .get(target_tab_index)
            .or_else(|| self.artifact_drawer.active_item())
            .cloned();
        let scope_typed = self
            .artifact_drawer
            .scope_id
            .as_deref()
            .and_then(|s| ScopeId::new(s).ok());

        if let Some(card_id) = self.artifact_drawer.card_id.clone() {
            if let Some(sha) = active_tab
                .as_ref()
                .and_then(|t| t.sha256.as_deref())
                .and_then(|s| Sha256Digest::parse(s).ok())
            {
                let params = ArtifactReadParams {
                    sha256: sha,
                    slice: ArtifactReadSlice::Bytes {
                        offset: 0,
                        max_bytes: 512 * 1024,
                    },
                    scope_id: scope_typed,
                    project: None,
                    origin_peer: None,
                };
                if let Ok(params_val) = serde_json::to_value(params) {
                    let req = self.alloc_request(
                        "artifact.read",
                        params_val,
                        PendingRequest::ArtifactRead {
                            card_id,
                            tab_index: target_tab_index,
                            method: "artifact.read",
                            request_gen,
                        },
                    );
                    let _ = transport.enqueue_request(req);
                }
            } else {
                let item_idx = (target_tab_index + 1) as u32;
                let params = ArtifactGetParams {
                    sha256: None,
                    card_id: Some(card_id.clone()),
                    item_idx: Some(item_idx),
                    scope_id: scope_typed,
                    project: None,
                    origin_peer: None,
                    slice: Some(ArtifactReadSlice::Bytes {
                        offset: 0,
                        max_bytes: 512 * 1024,
                    }),
                };
                if let Ok(params_val) = serde_json::to_value(params) {
                    let req = self.alloc_request(
                        "artifact.get",
                        params_val,
                        PendingRequest::ArtifactRead {
                            card_id,
                            tab_index: target_tab_index,
                            method: "artifact.get",
                            request_gen,
                        },
                    );
                    let _ = transport.enqueue_request(req);
                }
            }
            return;
        }

        if let Some(tab) = active_tab
            && let Some(rel_path) = tab.rel_path
            && let Some(root) = self.active_workspace_file_root()
        {
            let params = FileReadParams {
                file: FileRef {
                    origin_peer: None,
                    node_label: self.local_node_label.clone(),
                    root,
                    rel_path: rel_path.clone(),
                    anchor: None,
                    snapshot_hint: None,
                },
                slice: ArtifactReadSlice::Bytes {
                    offset: 0,
                    max_bytes: 512 * 1024,
                },
                if_none_match: None,
                allow_git_fallback: false,
            };
            if let Ok(params_val) = serde_json::to_value(params) {
                let req = self.alloc_request(
                    "file.read",
                    params_val,
                    PendingRequest::FileRead {
                        rel_path,
                        tab_index: target_tab_index,
                        request_gen,
                    },
                );
                let _ = transport.enqueue_request(req);
            }
        }
    }

    fn handle_select_artifact_tab<T: WebTransport>(&mut self, index: usize, transport: &mut T) {
        if index >= self.artifact_drawer.tabs.len() {
            return;
        }
        let request_gen = self.bump_drawer_request_gen();
        self.artifact_drawer.active_tab = index;
        self.artifact_drawer.content_text = None;
        self.artifact_drawer.content_data_uri = None;
        self.artifact_drawer.error = None;
        self.artifact_drawer.drift_status = None;
        self.artifact_drawer.total_lines = None;
        self.artifact_drawer.truncated = false;
        self.artifact_drawer.loading = true;
        self.enqueue_active_artifact_tab_read(index, request_gen, transport);
    }

    fn refresh_artifact_tab_preview_urls(&mut self) {
        let Some(card_id) = self.artifact_drawer.card_id.clone() else {
            return;
        };
        let scope = self.artifact_drawer.scope_id.as_deref();
        let mode = self.artifact_drawer.mode;
        for (i, tab) in self.artifact_drawer.tabs.iter_mut().enumerate() {
            let (dl, prev) = build_artifact_urls(&card_id, (i + 1) as u32, scope, mode);
            tab.preview_url = Some(prev);
            if tab.download_url.is_none() {
                tab.download_url = Some(dl.clone());
            }
            if tab.raw_url.is_none() {
                tab.raw_url = Some(dl);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_turn_artifact_from_card_ref(
        &mut self,
        card_id: &str,
        scope_id: &str,
        title: Option<&str>,
        media_type: Option<&str>,
        file_count: Option<u32>,
        tool_call_id: Option<&str>,
        entry_id: Option<&str>,
    ) {
        let cached = self.find_cached_card(card_id).cloned();
        let mut is_snapshot = false;
        let mut short_sha = None;
        let mut node_label = None;
        let mut filename = title.unwrap_or(card_id).to_owned();
        let mut resolved_title = title.unwrap_or(card_id).to_owned();
        let mut resolved_media = media_type.unwrap_or("application/octet-stream").to_owned();
        let mut resolved_count = file_count.unwrap_or(1).max(1);

        if let Some(ref card) = cached {
            if !card.title.is_empty() && title.is_none() {
                resolved_title = card.title.clone();
            }
            if let WebCardKind::Artifact {
                ref artifact_kind,
                ref path,
                ref files,
                is_snapshot: snap,
                short_sha: ref sha,
                node_label: ref nl,
                ..
            } = card.kind
            {
                is_snapshot = snap;
                short_sha = sha.clone();
                node_label = nl.clone().or_else(|| card.node_label.clone());
                if media_type.is_none() && !artifact_kind.is_empty() {
                    resolved_media = artifact_kind.clone();
                }
                if !files.is_empty() {
                    resolved_count = resolved_count.max(files.len() as u32);
                    if !files[0].filename.is_empty() {
                        filename = files[0].filename.clone();
                    }
                } else if let Some(p) = path.as_deref()
                    && let Some(base) = p.rsplit('/').next().filter(|s| !s.is_empty())
                {
                    filename = base.to_owned();
                }
            }
        }

        let uri = format!("epsilon://artifact/{card_id}?scope={scope_id}");
        if let Some(existing) = self
            .turn_artifacts
            .iter_mut()
            .find(|item| item.card_id == card_id && item.scope_id == scope_id)
        {
            if !resolved_title.is_empty() {
                existing.title = resolved_title;
            }
            if !resolved_media.is_empty() {
                existing.media_type = resolved_media;
            }
            if !filename.is_empty() {
                existing.filename = filename;
            }
            existing.file_count = existing.file_count.max(resolved_count);
            if is_snapshot {
                existing.is_snapshot = true;
            }
            if short_sha.is_some() {
                existing.short_sha = short_sha;
            }
            if node_label.is_some() {
                existing.node_label = node_label;
            }
            if let Some(tc) = tool_call_id {
                existing.tool_call_id = Some(tc.to_owned());
            }
            if let Some(eid) = entry_id {
                existing.entry_id = Some(eid.to_owned());
            }
            existing.uri = uri;
        } else {
            self.turn_artifacts.push(TurnArtifactItem {
                card_id: card_id.to_owned(),
                scope_id: scope_id.to_owned(),
                title: resolved_title,
                media_type: resolved_media,
                filename,
                file_count: resolved_count,
                is_snapshot,
                node_label,
                short_sha,
                uri,
                tool_call_id: tool_call_id.map(str::to_owned),
                entry_id: entry_id.map(str::to_owned),
            });
        }
    }

    fn upsert_card_into_caches(&mut self, scope_id: Option<&str>, card: WebCardView) {
        if let Some(existing) = self
            .inbox_cards
            .iter_mut()
            .find(|c| c.card_id == card.card_id)
        {
            *existing = card.clone();
        } else {
            self.inbox_cards.push(card.clone());
        }

        let matches_active_swarm = scope_id.is_some_and(|scope| {
            self.active_swarm_id.as_ref().is_some_and(|sw| {
                sw.as_str() == scope
                    || format!("swarm-{}", sw.as_str()) == scope
                    || format!("swarm:{}", sw.as_str()) == scope
            })
        }) || card
            .swarm_id
            .as_ref()
            .is_some_and(|sw| self.active_swarm_id.as_ref() == Some(sw));

        if matches_active_swarm {
            if let Some(existing) = self
                .board_cards
                .iter_mut()
                .find(|c| c.card_id == card.card_id)
            {
                *existing = card;
            } else {
                self.board_cards.push(card);
            }
        }
    }

    fn handle_card_upserted(&mut self, scope_id: &str, card: &epsilon_proto::Card) {
        let Ok(val) = serde_json::to_value(card) else {
            return;
        };
        let Some(parsed) = parse_web_card_value(&val) else {
            return;
        };
        self.upsert_card_into_caches(Some(scope_id), parsed.clone());

        if let WebCardKind::Artifact {
            ref artifact_kind,
            ref path,
            ref files,
            is_snapshot,
            ref short_sha,
            ref node_label,
            ..
        } = parsed.kind
        {
            let matches_existing = self
                .turn_artifacts
                .iter()
                .any(|item| item.card_id == parsed.card_id);
            let matches_active_session = self.active_session_id.as_ref().is_some_and(|sid| {
                sid.as_str() == scope_id
                    || format!("session-{}", sid.as_str()) == scope_id
                    || format!("session:{}", sid.as_str()) == scope_id
            });
            let matches_active_swarm = self.active_swarm_id.as_ref().is_some_and(|sw| {
                sw.as_str() == scope_id
                    || format!("swarm-{}", sw.as_str()) == scope_id
                    || format!("swarm:{}", sw.as_str()) == scope_id
            });

            if matches_existing || matches_active_session || matches_active_swarm {
                let filename = files
                    .first()
                    .map(|f| f.filename.clone())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        path.as_deref()
                            .and_then(|p| p.rsplit('/').next())
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| {
                        if parsed.title.is_empty() {
                            parsed.card_id.clone()
                        } else {
                            parsed.title.clone()
                        }
                    });
                let file_count = (files.len() as u32).max(1);
                let uri = format!("epsilon://artifact/{}?scope={scope_id}", parsed.card_id);

                if let Some(existing) = self
                    .turn_artifacts
                    .iter_mut()
                    .find(|item| item.card_id == parsed.card_id)
                {
                    if !parsed.title.is_empty() {
                        existing.title = parsed.title.clone();
                    }
                    if !artifact_kind.is_empty() {
                        existing.media_type = artifact_kind.clone();
                    }
                    existing.filename = filename;
                    existing.file_count = existing.file_count.max(file_count);
                    existing.is_snapshot = is_snapshot;
                    existing.short_sha = short_sha.clone();
                    existing.node_label = node_label.clone().or_else(|| parsed.node_label.clone());
                } else {
                    self.turn_artifacts.push(TurnArtifactItem {
                        card_id: parsed.card_id.clone(),
                        scope_id: scope_id.to_owned(),
                        title: if parsed.title.is_empty() {
                            parsed.card_id.clone()
                        } else {
                            parsed.title.clone()
                        },
                        media_type: artifact_kind.clone(),
                        filename,
                        file_count,
                        is_snapshot,
                        node_label: node_label.clone().or_else(|| parsed.node_label.clone()),
                        short_sha: short_sha.clone(),
                        uri,
                        tool_call_id: None,
                        entry_id: None,
                    });
                }
            }

            if self.artifact_drawer.open
                && self.artifact_drawer.card_id.as_deref() == Some(parsed.card_id.as_str())
            {
                self.refresh_drawer_metadata_from_card(&parsed, Some(scope_id));
            }
        }

        self.upsert_card_into_inbox_projection(scope_id, card, &parsed, &val);
        self.dirty_mask |= DIRTY_WORKSPACE | DIRTY_SIDEBAR | DIRTY_SHELL;
    }

    /// Live `CardUpserted` -> `inbox_projection` refresh (`Upward Escalation Phase 1`):
    /// Immediately upserts/updates `self.inbox_projection` in-place for any card targeting `@user`
    /// or matching an existing inbox projection item, preserving canonical tier/metadata and
    /// marking `DIRTY_INBOX` so live frames update UI views and trigger `UiEffect::NotifyUser`
    /// without waiting for a manual refresh.
    fn upsert_card_into_inbox_projection(
        &mut self,
        scope_id: &str,
        card: &epsilon_proto::Card,
        parsed: &WebCardView,
        raw_val: &Value,
    ) {
        let approval_id = match &card.kind {
            epsilon_proto::CardKind::Approval { approval_id, .. } => Some(approval_id.clone()),
            _ => None,
        };
        let existing_idx = self.inbox_projection.items.iter().position(|item| {
            item.card_id.as_deref() == Some(card.card_id.as_str())
                || item.id == card.card_id
                || approval_id
                    .as_deref()
                    .is_some_and(|aid| item.approval_id.as_deref() == Some(aid) || item.id == aid)
        });
        let targets_user = card.to.iter().any(|recipient| {
            recipient
                .trim()
                .trim_start_matches('@')
                .eq_ignore_ascii_case("user")
        });
        if existing_idx.is_none() && !targets_user {
            return;
        }

        let existing = existing_idx.map(|idx| self.inbox_projection.items[idx].clone());
        let mut metadata = existing
            .as_ref()
            .map(|it| it.metadata.clone())
            .unwrap_or_default();

        match &card.kind {
            epsilon_proto::CardKind::Handoff { .. } => {
                metadata
                    .entry("quiet_handoff".to_owned())
                    .or_insert_with(|| "true".to_owned());
            }
            epsilon_proto::CardKind::Question { choices, .. } => {
                if !choices.is_empty()
                    && let Ok(serialized) = serde_json::to_string(choices)
                {
                    metadata.insert("choices_json".to_owned(), serialized);
                }
            }
            epsilon_proto::CardKind::Custom { actions, .. } => {
                if !actions.is_empty()
                    && let Ok(serialized) = serde_json::to_string(actions)
                {
                    metadata.insert("actions_json".to_owned(), serialized);
                }
            }
            epsilon_proto::CardKind::Alert {
                severity, details, ..
            } => {
                let sev_str = match severity {
                    epsilon_proto::AlertSeverity::Info => "info",
                    epsilon_proto::AlertSeverity::Warning => "warning",
                    epsilon_proto::AlertSeverity::Error => "error",
                    epsilon_proto::AlertSeverity::Critical => "critical",
                };
                metadata.insert("alert_severity".to_owned(), sev_str.to_owned());
                for key in ["dedup_key", "project_sealed", "quiet_handoff", "severity"] {
                    if let Some(val) = details.get(key)
                        && !val.trim().is_empty()
                    {
                        metadata.insert(key.to_owned(), val.trim().to_owned());
                    }
                }
            }
            _ => {}
        }

        if let Some(dk) = card
            .dedup_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            metadata.insert("dedup_key".to_owned(), dk.to_owned());
        }

        if let Some(resp_summary) = &parsed.response_summary
            && !resp_summary.trim().is_empty()
        {
            metadata.insert("response_summary".to_owned(), resp_summary.clone());
        }

        // Extract optional delivery_status / resumed_targets from latest typed CardResponse
        // (falling back to response.data_json / raw JSON for legacy payloads).
        if let Some(last_resp) = card.responses.last() {
            let last_resp_val = raw_val
                .get("responses")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last());
            let ds = last_resp
                .delivery_status
                .map(|s| s.as_str().to_owned())
                .or_else(|| {
                    last_resp
                        .data_json
                        .as_ref()
                        .and_then(|d| d.get("delivery_status"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_ascii_lowercase)
                })
                .or_else(|| {
                    last_resp_val
                        .and_then(|v| {
                            v.get("delivery_status").or_else(|| {
                                v.get("data_json").and_then(|d| d.get("delivery_status"))
                            })
                        })
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_ascii_lowercase)
                });
            if let Some(ds) = ds {
                metadata.insert("answer_delivery_status".to_owned(), ds);
            }

            let typed_targets: Vec<&str> = last_resp
                .resumed_targets
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if !typed_targets.is_empty() {
                metadata.insert("answer_resumed_targets".to_owned(), typed_targets.join(","));
            } else {
                let rt = last_resp
                    .data_json
                    .as_ref()
                    .and_then(|d| d.get("resumed_targets"))
                    .or_else(|| {
                        last_resp_val.and_then(|v| {
                            v.get("resumed_targets").or_else(|| {
                                v.get("data_json").and_then(|d| d.get("resumed_targets"))
                            })
                        })
                    });
                if let Some(rt_val) = rt {
                    let joined = match rt_val {
                        Value::Array(arr) => arr
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join(","),
                        Value::String(s) => s.trim().to_owned(),
                        _ => String::new(),
                    };
                    if !joined.is_empty() {
                        metadata.insert("answer_resumed_targets".to_owned(), joined);
                    }
                }
            }
        }

        // Resolve owning project slug (preserve existing, else infer from swarm/scope/author).
        let effective_peer_id = existing
            .as_ref()
            .and_then(|it| it.peer_id.as_ref())
            .or(parsed.peer_id.as_ref());
        let inferred_project = existing
            .as_ref()
            .and_then(|it| it.project_slug.clone())
            .or_else(|| {
                if !card.swarm_id.as_str().trim().is_empty() {
                    self.project_slug_for_swarm(&card.swarm_id, effective_peer_id)
                } else {
                    None
                }
            })
            .or_else(|| {
                let sc = card
                    .scope_id
                    .as_ref()
                    .map(ScopeId::as_str)
                    .unwrap_or(scope_id)
                    .trim();
                sc.strip_prefix("cos.")
                    .or_else(|| sc.strip_prefix("cos/"))
                    .or_else(|| sc.strip_prefix("project:"))
                    .filter(|s| !s.is_empty())
                    .map(ProjectSlug::from)
            })
            .or_else(|| {
                let author = card.from.trim();
                author
                    .strip_prefix("cos.")
                    .or_else(|| author.strip_prefix("cos/"))
                    .filter(|s| !s.is_empty())
                    .map(ProjectSlug::from)
            });

        if let Some(ref slug) = inferred_project
            && self.is_project_sealed(slug)
        {
            metadata.insert("project_sealed".to_owned(), "true".to_owned());
        }

        let active_tier_for_kind = match &card.kind {
            epsilon_proto::CardKind::Approval { .. } => InboxTier::NeedsApproval,
            epsilon_proto::CardKind::Question { .. } => InboxTier::Questions,
            _ => InboxTier::AlertsAndUpdates,
        };
        let is_recorded_undelivered = metadata
            .get("answer_delivery_status")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("recorded"));
        let latest_resp_ms = card
            .responses
            .iter()
            .map(|r| r.created_at_ms)
            .max()
            .unwrap_or(0);
        let updated_at_ms = card
            .created_at_ms
            .max(latest_resp_ms)
            .max(existing.as_ref().map_or(0, |it| it.updated_at_ms));

        let (tier, snoozed_until_ms) = match card.state {
            epsilon_proto::CardLifecycleState::Open => {
                if let Some(ref prev) = existing
                    && prev.tier == InboxTier::Snoozed
                    && prev.snoozed_until_ms.is_some()
                {
                    let has_new_activity = latest_resp_ms > prev.updated_at_ms;
                    if prev.wake_on_activity && has_new_activity {
                        (active_tier_for_kind, None)
                    } else {
                        (InboxTier::Snoozed, prev.snoozed_until_ms)
                    }
                } else {
                    (active_tier_for_kind, None)
                }
            }
            epsilon_proto::CardLifecycleState::Responded if is_recorded_undelivered => {
                // Keep recorded-but-not-resumed cards visible in active Inbox!
                let active_tier = existing
                    .as_ref()
                    .map(|it| it.tier)
                    .filter(|t| t.is_active())
                    .unwrap_or(active_tier_for_kind);
                (active_tier, None)
            }
            _ => (InboxTier::Resolved, None),
        };

        let item_kind = match &card.kind {
            epsilon_proto::CardKind::Approval { .. } => InboxItemKind::Approval,
            epsilon_proto::CardKind::Alert { .. } => InboxItemKind::Alert,
            _ => InboxItemKind::Card,
        };
        let title = card
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                let pt = parsed.title.trim();
                (!pt.is_empty()).then(|| pt.to_owned())
            })
            .or_else(|| existing.as_ref().map(|it| it.title.clone()))
            .unwrap_or_else(|| card.card_id.clone());
        let summary = {
            let s = card.kind.summary_text();
            if s.trim().is_empty() {
                existing
                    .as_ref()
                    .map(|it| it.summary.clone())
                    .unwrap_or_default()
            } else {
                s.to_owned()
            }
        };
        let effective_scope = card
            .scope_id
            .clone()
            .or_else(|| (!scope_id.trim().is_empty()).then(|| ScopeId::from(scope_id)))
            .or_else(|| existing.as_ref().and_then(|it| it.scope_id.clone()));
        let effective_swarm = if !card.swarm_id.as_str().trim().is_empty() {
            Some(card.swarm_id.clone())
        } else {
            existing.as_ref().and_then(|it| it.swarm_id.clone())
        };

        let updated_item = InboxProjectionItem {
            id: existing
                .as_ref()
                .map(|it| it.id.clone())
                .unwrap_or_else(|| card.card_id.clone()),
            card_id: Some(card.card_id.clone()),
            approval_id: approval_id
                .or_else(|| existing.as_ref().and_then(|it| it.approval_id.clone())),
            tier,
            item_kind: Some(item_kind),
            card_kind: Some(card.kind.kind_name().to_owned()),
            scope_id: effective_scope,
            swarm_id: effective_swarm,
            project_slug: inferred_project,
            peer_id: existing
                .as_ref()
                .and_then(|it| it.peer_id.clone())
                .or_else(|| parsed.peer_id.clone())
                .or_else(|| self.local_peer_id.clone()),
            node_label: existing
                .as_ref()
                .and_then(|it| it.node_label.clone())
                .or_else(|| parsed.node_label.clone())
                .or_else(|| self.local_node_label.clone()),
            title,
            summary,
            from: (!card.from.trim().is_empty())
                .then(|| card.from.clone())
                .or_else(|| existing.as_ref().and_then(|it| it.from.clone())),
            delegated_by: card
                .delegated_by
                .clone()
                .or_else(|| existing.as_ref().and_then(|it| it.delegated_by.clone())),
            thread_id: card
                .thread_id
                .clone()
                .or_else(|| existing.as_ref().and_then(|it| it.thread_id.clone())),
            target_op_id: existing.as_ref().and_then(|it| it.target_op_id.clone()),
            status: card.state.to_string(),
            snoozed_until_ms,
            wake_on_activity: existing.as_ref().is_some_and(|it| it.wake_on_activity),
            created_at_ms: existing
                .as_ref()
                .map(|it| it.created_at_ms)
                .filter(|&ts| ts > 0)
                .unwrap_or(card.created_at_ms),
            updated_at_ms,
            expires_at_ms: card
                .expires_at_ms
                .or_else(|| existing.as_ref().and_then(|it| it.expires_at_ms)),
            metadata,
        };

        if let Some(idx) = existing_idx {
            self.inbox_projection.items[idx] = updated_item;
        } else {
            self.inbox_projection.items.push(updated_item);
        }
        self.inbox_projection
            .items
            .sort_by(cmp_inbox_projection_items);
        self.inbox_projection.revision = self.inbox_projection.revision.saturating_add(1);
        self.recompute_inbox_pending_count();
        self.clamp_inbox_selection();
        self.dirty_mask |= DIRTY_INBOX;
    }

    fn refresh_drawer_metadata_from_card(&mut self, card: &WebCardView, scope_id: Option<&str>) {
        if !card.title.is_empty() {
            self.artifact_drawer.title = card.title.clone();
        }
        let scope = scope_id.or(self.artifact_drawer.scope_id.as_deref());
        let old_active_anchor = self
            .artifact_drawer
            .active_item()
            .map(|t| (t.line_start, t.line_end))
            .unwrap_or((None, None));
        let mut new_tabs = build_artifact_tabs_from_card(card, scope, self.artifact_drawer.mode);
        if !new_tabs.is_empty() {
            let desired_tab = self
                .drawer_pending_tab
                .take()
                .unwrap_or(self.artifact_drawer.active_tab);
            let clamped = desired_tab.min(new_tabs.len() - 1);
            if let Some(active) = new_tabs.get_mut(clamped) {
                if active.line_start.is_none() {
                    active.line_start = old_active_anchor.0;
                }
                if active.line_end.is_none() {
                    active.line_end = old_active_anchor.1;
                }
            }
            self.artifact_drawer.tabs = new_tabs;
            self.artifact_drawer.active_tab = clamped;
        }
    }

    fn apply_artifact_card_show_payload(
        &mut self,
        card_id: &str,
        scope_id: Option<&str>,
        request_gen: u64,
        val: &Value,
    ) {
        let card_val = val.get("card").unwrap_or(val);
        let Some(parsed) = parse_web_card_value(card_val) else {
            return;
        };
        self.upsert_card_into_caches(scope_id, parsed.clone());

        if request_gen == self.drawer_request_gen
            && self.artifact_drawer.open
            && self.artifact_drawer.card_id.as_deref() == Some(card_id)
        {
            self.refresh_drawer_metadata_from_card(&parsed, scope_id);
            // If no binary read is pending and drawer is still empty, fall back to inline preview.
            if self.artifact_drawer.content_text.is_none()
                && self.artifact_drawer.content_data_uri.is_none()
                && !self.has_pending_artifact_read_for(card_id, request_gen)
                && let WebCardKind::Artifact { ref preview, .. } = parsed.kind
                && !preview.is_empty()
            {
                self.artifact_drawer.content_text = Some(preview.clone());
                self.artifact_drawer.total_lines = Some(preview.lines().count() as u32);
                self.artifact_drawer.loading = false;
                self.artifact_drawer.error = None;
            }
        }
    }

    fn apply_artifact_read_payload(
        &mut self,
        card_id: &str,
        tab_index: usize,
        request_gen: u64,
        val: &Value,
    ) {
        let pending_placeholder = self.drawer_pending_tab == Some(tab_index);
        if request_gen != self.drawer_request_gen
            || !self.artifact_drawer.open
            || self.artifact_drawer.card_id.as_deref() != Some(card_id)
            || (!pending_placeholder && self.artifact_drawer.active_tab != tab_index)
        {
            return;
        }
        let Ok(resp) = serde_json::from_value::<ArtifactReadResponse>(val.clone()) else {
            self.artifact_drawer.loading = false;
            self.artifact_drawer.error =
                Some("Malformed artifact.read / artifact.get response.".to_owned());
            return;
        };

        let media_type = if !resp.meta.detected_media_type.trim().is_empty() {
            resp.meta.detected_media_type.clone()
        } else if !resp.meta.declared_media_type.trim().is_empty() {
            resp.meta.declared_media_type.clone()
        } else {
            infer_media_type_from_filename(&resp.meta.filename).to_owned()
        };
        let tab_slot = if pending_placeholder { 0 } else { tab_index };
        let filename = if resp.meta.filename.is_empty() {
            self.artifact_drawer
                .tabs
                .get(tab_slot)
                .map(|t| t.filename.clone())
                .unwrap_or_else(|| format!("{card_id}.bin"))
        } else {
            resp.meta.filename.clone()
        };

        let scope = self.artifact_drawer.scope_id.as_deref();
        let (dl_url, prev_url) = build_artifact_urls(
            card_id,
            (tab_index + 1) as u32,
            scope,
            self.artifact_drawer.mode,
        );
        if let Some(tab) = self.artifact_drawer.tabs.get_mut(tab_slot) {
            tab.filename = filename.clone();
            if tab.title.is_empty() || tab.title == card_id {
                tab.title = filename.clone();
            }
            tab.media_type = media_type.clone();
            tab.size_bytes = Some(resp.total_bytes.max(resp.meta.size_bytes));
            tab.sha256 = Some(resp.sha256.as_str().to_owned());
            tab.is_snapshot = true;
            tab.download_url = Some(dl_url.clone());
            tab.raw_url = Some(dl_url);
            tab.preview_url = Some(prev_url);
        }

        populate_drawer_content_from_b64(
            &mut self.artifact_drawer,
            &media_type,
            &filename,
            &resp.data_b64,
            !resp.eof,
            resp.total_lines,
        );
    }

    fn apply_file_read_payload(
        &mut self,
        rel_path: &str,
        tab_index: usize,
        request_gen: u64,
        val: &Value,
    ) {
        if request_gen != self.drawer_request_gen
            || !self.artifact_drawer.open
            || self.artifact_drawer.active_tab != tab_index
            || self
                .artifact_drawer
                .active_item()
                .and_then(|t| t.rel_path.as_deref())
                != Some(rel_path)
        {
            return;
        }
        let Ok(resp) = serde_json::from_value::<FileReadResponse>(val.clone()) else {
            self.artifact_drawer.loading = false;
            self.artifact_drawer.error = Some("Malformed file.read response.".to_owned());
            return;
        };

        self.artifact_drawer.drift_status = match &resp.status {
            LiveFileStatus::Fresh => None,
            LiveFileStatus::Drifted { .. } => Some("drifted".to_owned()),
            LiveFileStatus::HistoricalGit { resolved_git_rev } => {
                let short = resolved_git_rev.get(0..8).unwrap_or(resolved_git_rev);
                Some(format!("historical_git:{short}"))
            }
            LiveFileStatus::SnapshotFallback => Some("snapshot_fallback".to_owned()),
            LiveFileStatus::Missing => {
                self.artifact_drawer.loading = false;
                self.artifact_drawer.error =
                    Some(format!("File '{rel_path}' is missing in workspace."));
                self.artifact_drawer.drift_status = Some("missing".to_owned());
                return;
            }
        };

        let filename = rel_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(rel_path)
            .to_owned();
        let media_type = resp
            .media_type
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| infer_media_type_from_filename(&filename).to_owned());

        if let Some(tab) = self.artifact_drawer.tabs.get_mut(tab_index) {
            tab.media_type = media_type.clone();
            tab.size_bytes = Some(resp.total_bytes);
            if let Some(ref sha) = resp.sha256 {
                tab.sha256 = Some(sha.as_str().to_owned());
            }
        }

        if resp.not_modified {
            self.artifact_drawer.loading = false;
            self.artifact_drawer.error = None;
            return;
        }

        populate_drawer_content_from_b64(
            &mut self.artifact_drawer,
            &media_type,
            &filename,
            &resp.data_b64,
            !resp.eof,
            resp.total_lines,
        );
    }
}

fn extract_line_anchor(anchor: Option<&FileAnchor>) -> (Option<u32>, Option<u32>) {
    match anchor {
        Some(FileAnchor::LineRange {
            start_line,
            end_line,
            ..
        }) => (Some(*start_line), Some(*end_line)),
        _ => (None, None),
    }
}

fn percent_encode_query_component(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn build_files_api_url(root: &FileRootRef, rel_path: &str, rev: Option<&str>) -> String {
    let mut url = match root {
        FileRootRef::Project { slug } => format!(
            "/api/files?root_kind=project&slug={}&path={}",
            percent_encode_query_component(slug.as_str()),
            percent_encode_query_component(rel_path)
        ),
        FileRootRef::SwarmWorktree { swarm_id, member } => format!(
            "/api/files?root_kind=swarm_worktree&swarm_id={}&member={}&path={}",
            percent_encode_query_component(swarm_id.as_str()),
            percent_encode_query_component(member),
            percent_encode_query_component(rel_path)
        ),
        FileRootRef::SessionWorkspace { session_id } => format!(
            "/api/files?root_kind=session_workspace&session_id={}&path={}",
            percent_encode_query_component(session_id.as_str()),
            percent_encode_query_component(rel_path)
        ),
    };
    if let Some(r) = rev {
        url.push_str("&rev=");
        url.push_str(&percent_encode_query_component(r));
    }
    url
}

fn build_artifact_urls(
    card_id: &str,
    idx_1based: u32,
    scope_id: Option<&str>,
    mode: ArtifactPreviewMode,
) -> (String, String) {
    let enc_card = percent_encode_query_component(card_id);
    let scope_suffix = scope_id
        .filter(|s| !s.is_empty())
        .map(|s| format!("scope={}", percent_encode_query_component(s)));
    let download_url = match &scope_suffix {
        Some(sc) => format!("/api/artifacts/{enc_card}/{idx_1based}?{sc}"),
        None => format!("/api/artifacts/{enc_card}/{idx_1based}"),
    };
    let mode_param = if mode == ArtifactPreviewMode::SandboxedInteractive {
        "interactive"
    } else {
        "static"
    };
    let preview_url = match &scope_suffix {
        Some(sc) => {
            format!("/api/artifacts/{enc_card}/{idx_1based}/preview?mode={mode_param}&{sc}")
        }
        None => format!("/api/artifacts/{enc_card}/{idx_1based}/preview?mode={mode_param}"),
    };
    (download_url, preview_url)
}

fn infer_media_type_from_filename(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "md" | "markdown" => "text/markdown",
        "org" => "text/org",
        "html" | "htm" => "text/html",
        "csv" => "text/csv",
        "tsv" => "text/tab-separated-values",
        "diff" | "patch" => "text/x-diff",
        "json" => "application/json",
        "toml" => "application/toml",
        "xml" => "application/xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "go" | "c" | "h" | "cpp" | "hpp" | "sh"
        | "yaml" | "yml" | "css" | "sql" | "nix" | "txt" | "log" => "text/plain",
        _ => "application/octet-stream",
    }
}

fn build_artifact_tabs_from_card(
    card: &WebCardView,
    scope_id: Option<&str>,
    mode: ArtifactPreviewMode,
) -> Vec<ArtifactTabItem> {
    let WebCardKind::Artifact {
        ref artifact_kind,
        ref path,
        ref files,
        is_snapshot,
        ref node_label,
        ..
    } = card.kind
    else {
        return Vec::new();
    };

    if !files.is_empty() {
        return files
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let (dl, prev) = build_artifact_urls(&card.card_id, (i + 1) as u32, scope_id, mode);
                ArtifactTabItem {
                    title: if f.title.is_empty() {
                        f.filename.clone()
                    } else {
                        f.title.clone()
                    },
                    filename: f.filename.clone(),
                    media_type: if f.media_type.is_empty() {
                        infer_media_type_from_filename(&f.filename).to_owned()
                    } else {
                        f.media_type.clone()
                    },
                    size_bytes: f.size_bytes,
                    sha256: f.sha256.clone(),
                    rel_path: f.rel_path.clone(),
                    node_label: f
                        .node_label
                        .clone()
                        .or_else(|| node_label.clone())
                        .or_else(|| card.node_label.clone()),
                    is_snapshot: f.is_snapshot,
                    line_start: f.line_start,
                    line_end: f.line_end,
                    preview_url: Some(prev),
                    download_url: Some(dl.clone()),
                    raw_url: Some(dl),
                }
            })
            .collect();
    }

    let filename = path
        .as_deref()
        .and_then(|p| p.rsplit('/').next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if card.title.is_empty() {
                format!("{}.bin", card.card_id)
            } else {
                card.title.clone()
            }
        });
    let (dl, prev) = build_artifact_urls(&card.card_id, 1, scope_id, mode);
    vec![ArtifactTabItem {
        title: if card.title.is_empty() {
            filename.clone()
        } else {
            card.title.clone()
        },
        filename: filename.clone(),
        media_type: if artifact_kind.is_empty() || artifact_kind == "preview" {
            infer_media_type_from_filename(&filename).to_owned()
        } else {
            artifact_kind.clone()
        },
        size_bytes: None,
        sha256: None,
        rel_path: path.clone(),
        node_label: node_label.clone().or_else(|| card.node_label.clone()),
        is_snapshot,
        line_start: None,
        line_end: None,
        preview_url: Some(prev),
        download_url: Some(dl.clone()),
        raw_url: Some(dl),
    }]
}

fn populate_drawer_content_from_b64(
    drawer: &mut ArtifactDrawerState,
    media_type: &str,
    filename: &str,
    data_b64: &str,
    truncated: bool,
    total_lines: Option<u32>,
) {
    let decoded = match crate::sanitize::decode_base64(data_b64) {
        Ok(bytes) => bytes,
        Err(err) => {
            drawer.loading = false;
            drawer.error = Some(format!("Failed to decode base64 payload: {err}"));
            return;
        }
    };

    drawer.truncated = truncated;
    drawer.loading = false;
    drawer.error = None;

    match detect_preview_kind(media_type, filename) {
        ArtifactFormatKind::Image => {
            let effective_mime = if media_type.starts_with("image/") {
                media_type
            } else {
                infer_media_type_from_filename(filename)
            };
            if let Some(data_uri) = build_safe_image_data_uri(effective_mime, data_b64) {
                drawer.content_data_uri = Some(data_uri);
                drawer.content_text = None;
                drawer.total_lines = None;
            } else {
                drawer.content_data_uri = None;
                drawer.content_text = None;
                drawer.error = Some("Unsupported or unsafe raster image payload.".to_owned());
            }
        }
        ArtifactFormatKind::Binary => {
            if !decoded.contains(&0)
                && let Ok(text) = String::from_utf8(decoded)
            {
                drawer.total_lines = total_lines.or_else(|| Some(text.lines().count() as u32));
                drawer.content_text = Some(text);
                drawer.content_data_uri = None;
            } else {
                drawer.content_text = None;
                drawer.content_data_uri = None;
                drawer.total_lines = total_lines;
            }
        }
        _ => {
            let text = String::from_utf8(decoded)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            drawer.total_lines = total_lines.or_else(|| Some(text.lines().count() as u32));
            drawer.content_text = Some(text);
            drawer.content_data_uri = None;
        }
    }
}

fn summarize_entry_kind(kind: &EntryKind) -> (&'static str, String) {
    match kind {
        EntryKind::SessionMeta(meta) => (
            "meta",
            meta.title
                .clone()
                .unwrap_or_else(|| meta.session_id.as_str().to_owned()),
        ),
        EntryKind::UserMessage { text, .. } => ("user", truncate_single_line(text, 72)),
        EntryKind::AssistantTurn { parts, .. } => {
            let text = parts
                .iter()
                .find_map(|p| match p {
                    AssistantPart::Text { text, .. } if !text.trim().is_empty() => {
                        Some(text.clone())
                    }
                    AssistantPart::ExecutableCode { language, code, .. } => Some(
                        epsilon_proto::render_executable_code_display(language, code),
                    ),
                    AssistantPart::CodeExecutionResult {
                        outcome, output, ..
                    } => Some(epsilon_proto::render_code_execution_result_display(
                        outcome,
                        output.as_deref(),
                    )),
                    _ => None,
                })
                .unwrap_or_else(|| "(assistant turn)".to_owned());
            ("assistant", truncate_single_line(&text, 72))
        }
        EntryKind::ToolCall(tc) => ("tool", format!("{} ({})", tc.tool, tc.id)),
        EntryKind::ToolResult(tr) => ("result", format!("{} ({})", tr.tool, tr.call_id)),
        EntryKind::SystemNotice { source, body, .. } => (
            "notice",
            truncate_single_line(&format!("{source}: {body}"), 72),
        ),
        EntryKind::Compaction { summary, .. } => ("compact", truncate_single_line(summary, 72)),
        EntryKind::BranchSummary { summary, .. } => ("branch", truncate_single_line(summary, 72)),
        EntryKind::ModelChange { model } => ("model", model.model.clone()),
        EntryKind::Cancelled { reason } => (
            "cancelled",
            reason.clone().unwrap_or_else(|| "cancelled".to_owned()),
        ),
        EntryKind::CardRef { card_id, title, .. } => {
            ("artifact", title.clone().unwrap_or_else(|| card_id.clone()))
        }
    }
}

fn parse_card_status(raw: &str) -> WebCardStatus {
    match raw.trim().to_ascii_lowercase().as_str() {
        "responded" => WebCardStatus::Responded,
        "resolved" => WebCardStatus::Resolved,
        "expired" => WebCardStatus::Expired,
        "cancelled" | "canceled" => WebCardStatus::Cancelled,
        _ => WebCardStatus::Open,
    }
}

/// Forward-compatible additive JSON parser for `[D78]` Card objects on `inbox.list` / `board.tail`.
pub(crate) fn parse_web_card_value(val: &Value) -> Option<WebCardView> {
    let obj = val.as_object()?;
    let card_id = obj
        .get("card_id")
        .or_else(|| obj.get("id"))
        .and_then(Value::as_str)?
        .trim()
        .to_owned();
    if card_id.is_empty() {
        return None;
    }
    let parent_card_id = obj
        .get("parent_card_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let thread_id = obj
        .get("thread_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let swarm_id = obj
        .get("swarm_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(SwarmId::from);
    let peer_id = obj
        .get("peer_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PeerId::from);
    let node_label = obj
        .get("node_label")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let author = obj
        .get("author")
        .or_else(|| obj.get("from"))
        .and_then(Value::as_str)
        .unwrap_or("agent")
        .to_owned();
    let delegated_by = obj
        .get("delegated_by")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let created_at_ms = obj
        .get("created_at_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let updated_at_ms = obj
        .get("updated_at_ms")
        .and_then(Value::as_u64)
        .unwrap_or(created_at_ms);
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            obj.get("kind")
                .and_then(|k| k.get("title"))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_owned();
    let status = obj
        .get("state")
        .or_else(|| obj.get("status"))
        .and_then(Value::as_str)
        .map(parse_card_status)
        .unwrap_or(WebCardStatus::Open);
    let response_summary = obj
        .get("response_summary")
        .or_else(|| obj.get("resolution"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            obj.get("responses")
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(|r| {
                    r.get("text")
                        .or_else(|| r.get("action"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| {
                            r.get("selected_choices")
                                .and_then(Value::as_array)
                                .map(|cs| {
                                    cs.iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                })
                                .filter(|s| !s.is_empty())
                        })
                })
        });

    let kind_obj = obj.get("kind").and_then(Value::as_object).unwrap_or(obj);
    let kind_tag = kind_obj
        .get("card_kind")
        .or_else(|| kind_obj.get("type"))
        .or_else(|| kind_obj.get("kind"))
        .or_else(|| obj.get("card_kind"))
        .and_then(Value::as_str)
        .unwrap_or("question")
        .to_ascii_lowercase();

    let kind = match kind_tag.as_str() {
        "question" => {
            let prompt = kind_obj
                .get("prompt")
                .or_else(|| obj.get("prompt"))
                .or_else(|| obj.get("body"))
                .and_then(Value::as_str)
                .unwrap_or(&title)
                .to_owned();
            let choices = kind_obj
                .get("choices")
                .or_else(|| obj.get("choices"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| {
                            if let Some(s) = v.as_str() {
                                let trimmed = s.trim();
                                if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(WebCardChoice::new(trimmed, trimmed))
                                }
                            } else {
                                let id_opt = v
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                                let label_opt = v
                                    .get("label")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                                let (id, label) = match (id_opt, label_opt) {
                                    (Some(id), Some(lbl)) => (id, lbl),
                                    (Some(id), None) => (id, id),
                                    (None, Some(lbl)) => (lbl, lbl),
                                    (None, None) => return None,
                                };
                                let description = v
                                    .get("description")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned);
                                Some(WebCardChoice {
                                    id: id.to_owned(),
                                    label: label.to_owned(),
                                    description,
                                })
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            let multi_select = kind_obj
                .get("multi_select")
                .or_else(|| kind_obj.get("multi"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let allow_freeform = kind_obj
                .get("allow_freeform")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            WebCardKind::Question {
                prompt,
                choices,
                multi_select,
                allow_freeform,
            }
        }
        "approval" => WebCardKind::Approval {
            approval_id: kind_obj
                .get("approval_id")
                .and_then(Value::as_str)
                .unwrap_or(&card_id)
                .to_owned(),
            requester_label: kind_obj
                .get("requester_label")
                .and_then(Value::as_str)
                .unwrap_or(&author)
                .to_owned(),
            project: kind_obj
                .get("project")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            swarm_id: kind_obj
                .get("swarm_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            op_summary: kind_obj
                .get("op_summary")
                .or_else(|| kind_obj.get("summary"))
                .and_then(Value::as_str)
                .unwrap_or(&title)
                .to_owned(),
        },
        "handoff" => {
            let checks = kind_obj.get("checks").and_then(|v| {
                v.as_str().map(str::to_owned).or_else(|| {
                    v.as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .filter(|s| !s.is_empty())
                })
            });
            WebCardKind::Handoff {
                branch: kind_obj
                    .get("branch")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                commit: kind_obj
                    .get("commit")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                tree: kind_obj
                    .get("tree")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                checks,
                summary: kind_obj
                    .get("summary")
                    .or_else(|| obj.get("summary"))
                    .and_then(Value::as_str)
                    .unwrap_or(&title)
                    .to_owned(),
            }
        }
        "review" => {
            let findings = kind_obj
                .get("findings")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            WebCardKind::Review {
                target_card_id: kind_obj
                    .get("target_card_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                verdict: kind_obj
                    .get("verdict")
                    .and_then(Value::as_str)
                    .unwrap_or("PENDING")
                    .to_owned(),
                findings,
            }
        }
        "artifact" => {
            let primary_ref = kind_obj
                .get("reference")
                .map(parse_presentation_ref_summary);
            let files = kind_obj
                .get("files")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(parse_web_artifact_file_summary)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();

            // GAP-3: always preserve `path` even when `preview` is present; fall back to
            // `reference.rel_path` or `files[0].rel_path` when top-level `path` is absent.
            let path = kind_obj
                .get("path")
                .or_else(|| obj.get("path"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| primary_ref.as_ref().and_then(|r| r.rel_path.clone()))
                .or_else(|| files.first().and_then(|f| f.rel_path.clone()));

            let artifact_kind = kind_obj
                .get("artifact_kind")
                .or_else(|| kind_obj.get("media_type"))
                .or_else(|| kind_obj.get("format"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    primary_ref
                        .as_ref()
                        .map(|r| r.media_type.clone())
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| {
                    files
                        .first()
                        .map(|f| f.media_type.clone())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| "preview".to_owned());

            let preview = kind_obj
                .get("preview")
                .or_else(|| kind_obj.get("body"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            let full_sha = kind_obj
                .get("sha256")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| primary_ref.as_ref().and_then(|r| r.sha256.clone()))
                .or_else(|| files.first().and_then(|f| f.sha256.clone()));

            let short_sha = kind_obj
                .get("short_sha")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    full_sha
                        .as_deref()
                        .and_then(|s| s.get(0..6))
                        .map(str::to_owned)
                });

            let is_snapshot = kind_obj
                .get("is_snapshot")
                .and_then(Value::as_bool)
                .or_else(|| primary_ref.as_ref().map(|r| r.is_snapshot))
                .or_else(|| files.first().map(|f| f.is_snapshot))
                .unwrap_or(full_sha.is_some());

            let artifact_node_label = kind_obj
                .get("node_label")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .or_else(|| primary_ref.as_ref().and_then(|r| r.node_label.clone()))
                .or_else(|| files.first().and_then(|f| f.node_label.clone()))
                .or_else(|| node_label.clone());

            let pinned = kind_obj
                .get("pinned")
                .or_else(|| obj.get("pinned"))
                .and_then(Value::as_bool)
                .unwrap_or(false);

            WebCardKind::Artifact {
                artifact_kind,
                preview,
                path,
                files,
                is_snapshot,
                short_sha,
                node_label: artifact_node_label,
                pinned,
            }
        }
        "alert" => WebCardKind::Alert {
            severity: kind_obj
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("warning")
                .to_owned(),
            message: kind_obj
                .get("summary")
                .or_else(|| kind_obj.get("message"))
                .or_else(|| kind_obj.get("body"))
                .and_then(Value::as_str)
                .unwrap_or(&title)
                .to_owned(),
        },
        _ => {
            let actions = kind_obj
                .get("actions")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            WebCardKind::Custom {
                type_tag: kind_obj
                    .get("type_tag")
                    .and_then(Value::as_str)
                    .unwrap_or(&kind_tag)
                    .to_owned(),
                body_md: kind_obj
                    .get("body_md")
                    .or_else(|| kind_obj.get("body"))
                    .and_then(Value::as_str)
                    .unwrap_or(&title)
                    .to_owned(),
                actions,
            }
        }
    };

    Some(WebCardView {
        card_id,
        parent_card_id,
        thread_id,
        swarm_id,
        peer_id,
        node_label,
        author,
        delegated_by,
        title,
        status,
        kind,
        response_summary,
        created_at_ms,
        updated_at_ms,
    })
}

fn parse_anchor_lines(val: Option<&Value>) -> (Option<u32>, Option<u32>) {
    let Some(obj) = val.and_then(Value::as_object) else {
        return (None, None);
    };
    let start = obj
        .get("start_line")
        .or_else(|| obj.get("line_start"))
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let end = obj
        .get("end_line")
        .or_else(|| obj.get("line_end"))
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    (start, end)
}

fn parse_presentation_ref_summary(val: &Value) -> WebArtifactFileSummary {
    let ref_kind = val
        .get("ref_kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();

    let live_obj = match ref_kind.as_str() {
        "live" => Some(val.get("file").unwrap_or(val)),
        "hybrid" => val.get("live").or_else(|| val.get("file")),
        _ => val.get("file").or_else(|| val.get("live")),
    };
    let snap_obj = match ref_kind.as_str() {
        "artifact" | "snapshot" => Some(val.get("artifact").unwrap_or(val)),
        "hybrid" => val.get("snapshot").or_else(|| val.get("artifact")),
        _ => val.get("artifact").or_else(|| val.get("snapshot")),
    };

    let rel_path = live_obj
        .and_then(|o| o.get("rel_path").or_else(|| o.get("path")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let sha256 = snap_obj
        .and_then(|o| o.get("sha256"))
        .or_else(|| val.get("sha256"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let size_bytes = snap_obj
        .and_then(|o| o.get("size_bytes"))
        .or_else(|| val.get("size_bytes"))
        .and_then(Value::as_u64);

    let media_type = snap_obj
        .and_then(|o| o.get("media_type"))
        .or_else(|| val.get("media_type"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let filename = snap_obj
        .and_then(|o| o.get("filename"))
        .or_else(|| val.get("filename"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            rel_path
                .as_deref()
                .and_then(|p| p.rsplit('/').next())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_default();

    let node_label = live_obj
        .and_then(|o| o.get("node_label"))
        .or_else(|| snap_obj.and_then(|o| o.get("node_label")))
        .or_else(|| val.get("node_label"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);

    let (line_start, line_end) = parse_anchor_lines(
        live_obj
            .and_then(|o| o.get("anchor"))
            .or_else(|| val.get("anchor")),
    );

    let is_snapshot =
        matches!(ref_kind.as_str(), "artifact" | "snapshot" | "hybrid") || sha256.is_some();

    WebArtifactFileSummary {
        title: filename.clone(),
        filename,
        media_type,
        size_bytes,
        sha256,
        rel_path,
        is_snapshot,
        node_label,
        line_start,
        line_end,
    }
}

fn parse_web_artifact_file_summary(val: &Value) -> Option<WebArtifactFileSummary> {
    let obj = val.as_object()?;
    if let Some(ref_val) = obj.get("reference") {
        let mut summary = parse_presentation_ref_summary(ref_val);
        if let Some(t) = obj
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            summary.title = t.to_owned();
        }
        if summary.filename.is_empty() {
            summary.filename = summary.title.clone();
        }
        if summary.title.is_empty() {
            summary.title = summary.filename.clone();
        }
        if summary.media_type.is_empty()
            && let Some(mt) = obj
                .get("media_type")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        {
            summary.media_type = mt.trim().to_owned();
        }
        if summary.media_type.is_empty() && !summary.filename.is_empty() {
            summary.media_type = infer_media_type_from_filename(&summary.filename).to_owned();
        }
        return Some(summary);
    }

    // Flat summary object fallback
    let rel_path = obj
        .get("rel_path")
        .or_else(|| obj.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let filename = obj
        .get("filename")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            rel_path
                .as_deref()
                .and_then(|p| p.rsplit('/').next())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            obj.get("title")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })?;
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| filename.clone());
    let media_type = obj
        .get("media_type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| infer_media_type_from_filename(&filename).to_owned());
    let sha256 = obj
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let is_snapshot = obj
        .get("is_snapshot")
        .and_then(Value::as_bool)
        .unwrap_or(sha256.is_some());
    let node_label = obj
        .get("node_label")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let (line_start, line_end) = parse_anchor_lines(Some(val));

    Some(WebArtifactFileSummary {
        title,
        filename,
        media_type,
        size_bytes: obj.get("size_bytes").and_then(Value::as_u64),
        sha256,
        rel_path,
        is_snapshot,
        node_label,
        line_start,
        line_end,
    })
}

fn normalize_skill_tags(skills: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in skills {
        for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            let trimmed = tok.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

fn parse_divergent_branch_notice(val: &Value) -> Option<DivergentBranchNotice> {
    let obj = val
        .get("divergent_branch")
        .or_else(|| val.get("offline_branch"))
        .or_else(|| val.get("conflict_branch"))
        .or_else(|| val.get("session").and_then(|s| s.get("divergent_branch")))
        .and_then(Value::as_object)?;
    let node_label = obj
        .get("node_label")
        .or_else(|| obj.get("node"))
        .or_else(|| obj.get("peer_label"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let peer_id = obj
        .get("peer_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PeerId::from);
    let local_head_id = obj
        .get("local_head_id")
        .and_then(|v| serde_json::from_value::<EntryId>(v.clone()).ok());
    let remote_head_id = obj
        .get("remote_head_id")
        .or_else(|| obj.get("branch_head_id"))
        .and_then(|v| serde_json::from_value::<EntryId>(v.clone()).ok());
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let remote_turn_count = obj
        .get("remote_turn_count")
        .or_else(|| obj.get("turn_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    Some(DivergentBranchNotice {
        node_label,
        peer_id,
        local_head_id,
        remote_head_id,
        summary,
        remote_turn_count,
    })
}

fn active_tier_for_item(item: &InboxProjectionItem) -> InboxTier {
    if item.item_kind == Some(InboxItemKind::Approval)
        || item.card_kind.as_deref() == Some("approval")
    {
        InboxTier::NeedsApproval
    } else if item.card_kind.as_deref() == Some("question") {
        InboxTier::Questions
    } else {
        InboxTier::AlertsAndUpdates
    }
}

/// PR-02 graceful fallback projection synthesizer when connecting to an older daemon whose
/// `inbox.list` response omits the canonical `"projection"` field.
fn synthesize_pr02_inbox_projection(
    approvals: &[ApprovalRecord],
    cards: &[WebCardView],
    local_peer_id: Option<&PeerId>,
    local_node_label: Option<&str>,
) -> InboxProjectionSnapshot {
    let mut items = Vec::with_capacity(approvals.len() + cards.len());
    let mut seen_approval_ids = BTreeSet::new();

    for rec in approvals {
        seen_approval_ids.insert(rec.approval_id.clone());
        let tier = if rec.status == ApprovalStatus::Pending {
            InboxTier::NeedsApproval
        } else {
            InboxTier::Resolved
        };
        items.push(InboxProjectionItem {
            id: rec.approval_id.clone(),
            card_id: None,
            approval_id: Some(rec.approval_id.clone()),
            tier,
            item_kind: Some(InboxItemKind::Approval),
            card_kind: Some("approval".to_owned()),
            scope_id: None,
            swarm_id: Some(rec.swarm_id.clone()),
            project_slug: Some(rec.project.clone()),
            peer_id: local_peer_id.cloned(),
            node_label: local_node_label.map(str::to_owned),
            title: format!("Dispatch approval from {}", rec.requester_label),
            summary: rec.op_summary.clone(),
            from: Some(rec.requester_label.clone()),
            delegated_by: None,
            thread_id: None,
            target_op_id: None,
            status: rec.status.as_str().to_owned(),
            snoozed_until_ms: None,
            wake_on_activity: false,
            created_at_ms: rec.created_at_ms,
            updated_at_ms: rec.decided_at_ms.unwrap_or(rec.created_at_ms),
            expires_at_ms: Some(rec.expires_at_ms),
            metadata: BTreeMap::new(),
        });
    }

    for card in cards {
        if let WebCardKind::Approval { approval_id, .. } = &card.kind
            && seen_approval_ids.contains(approval_id)
        {
            continue;
        }
        let is_open = card.status == WebCardStatus::Open;
        let (card_kind, summary, approval_id) = match &card.kind {
            WebCardKind::Question { prompt, .. } => ("question", prompt.clone(), None),
            WebCardKind::Approval {
                approval_id,
                op_summary,
                ..
            } => ("approval", op_summary.clone(), Some(approval_id.clone())),
            WebCardKind::Handoff { summary, .. } => ("handoff", summary.clone(), None),
            WebCardKind::Review { verdict, .. } => ("review", verdict.clone(), None),
            WebCardKind::Artifact { preview, .. } => ("artifact", preview.clone(), None),
            WebCardKind::Alert { message, .. } => ("alert", message.clone(), None),
            WebCardKind::Custom {
                type_tag, body_md, ..
            } => (type_tag.as_str(), body_md.clone(), None),
        };
        let tier = if !is_open {
            InboxTier::Resolved
        } else if card_kind == "approval" {
            InboxTier::NeedsApproval
        } else if card_kind == "question" {
            InboxTier::Questions
        } else {
            InboxTier::AlertsAndUpdates
        };
        let mut metadata = BTreeMap::new();
        if let Some(resp) = &card.response_summary {
            metadata.insert("response_summary".to_owned(), resp.clone());
        }
        items.push(InboxProjectionItem {
            id: card.card_id.clone(),
            card_id: Some(card.card_id.clone()),
            approval_id,
            tier,
            item_kind: Some(if card_kind == "approval" {
                InboxItemKind::Approval
            } else {
                InboxItemKind::Card
            }),
            card_kind: Some(card_kind.to_owned()),
            scope_id: None,
            swarm_id: card.swarm_id.clone(),
            project_slug: None,
            peer_id: card.peer_id.clone().or_else(|| local_peer_id.cloned()),
            node_label: card
                .node_label
                .clone()
                .or_else(|| local_node_label.map(str::to_owned)),
            title: card.title.clone(),
            summary,
            from: Some(card.author.clone()),
            delegated_by: card.delegated_by.clone(),
            thread_id: card.thread_id.clone(),
            target_op_id: None,
            status: match card.status {
                WebCardStatus::Open => "open",
                WebCardStatus::Responded => "responded",
                WebCardStatus::Resolved => "resolved",
                WebCardStatus::Expired => "expired",
                WebCardStatus::Cancelled => "cancelled",
            }
            .to_owned(),
            snoozed_until_ms: None,
            wake_on_activity: false,
            created_at_ms: card.created_at_ms,
            updated_at_ms: card.updated_at_ms,
            expires_at_ms: None,
            metadata,
        });
    }

    items.sort_by(cmp_inbox_projection_items);
    InboxProjectionSnapshot::from_items(items, 0, 0, None)
}

pub fn truncate_single_line(s: &str, max_chars: usize) -> String {
    let single: String = s
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(max_chars)
        .collect();
    if s.chars().count() > max_chars {
        format!("{single}...")
    } else {
        single
    }
}

/// Parse PR 2's canonical `agent.tree` / `agent.list` `"nodes"` payload:
/// - `{"nodes": [{"path": "/...", "node": AgentNode}, ...]}` (PR 2 daemon wire format)
/// - `{"nodes": [AgentNode, ...]}` (flat node array)
/// - `{"nodes": {"<id>": AgentNode, ...}}` (`AgentTreeSnapshot` map format)
fn parse_agent_nodes_payload(
    val: &Value,
) -> Option<(BTreeMap<AgentId, AgentNode>, BTreeMap<AgentId, String>)> {
    let raw_nodes = val.get("nodes")?;
    let mut nodes: BTreeMap<AgentId, AgentNode> = BTreeMap::new();
    let mut paths: BTreeMap<AgentId, String> = BTreeMap::new();

    match raw_nodes {
        Value::Array(items) => {
            for item in items {
                if let Some(node_val) = item.get("node")
                    && let Ok(node) = serde_json::from_value::<AgentNode>(node_val.clone())
                {
                    if let Some(p) = item.get("path").and_then(Value::as_str)
                        && !p.trim().is_empty()
                    {
                        paths.insert(node.id.clone(), p.trim().to_owned());
                    }
                    nodes.insert(node.id.clone(), node);
                } else if let Ok(node) = serde_json::from_value::<AgentNode>(item.clone()) {
                    nodes.insert(node.id.clone(), node);
                }
            }
            Some((nodes, paths))
        }
        Value::Object(map) => {
            for node_val in map.values() {
                if let Ok(node) = serde_json::from_value::<AgentNode>(node_val.clone()) {
                    nodes.insert(node.id.clone(), node);
                }
            }
            Some((nodes, paths))
        }
        _ => None,
    }
}

fn session_state_to_disposition(state: SessionState) -> AgentDisposition {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => {
            AgentDisposition::Working
        }
        SessionState::Waiting => AgentDisposition::Waiting {
            reason: WaitReason::ExternalEvent,
        },
        SessionState::Idle => AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    }
}

fn member_state_to_disposition(state: MemberState) -> AgentDisposition {
    match state {
        MemberState::Working => AgentDisposition::Working,
        MemberState::Waiting => AgentDisposition::Waiting {
            reason: WaitReason::ExternalEvent,
        },
        MemberState::Stopped => AgentDisposition::Stopped {
            reason: "stopped".to_owned(),
        },
        MemberState::Killed => AgentDisposition::Killed {
            reason: "killed".to_owned(),
        },
    }
}

pub(crate) fn sanitize_fallback_slug(raw: &str, default_slug: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut prev_dot = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        let mapped = if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            prev_dot = false;
            lower
        } else if matches!(lower, '.' | '_' | '-') {
            if lower == '.' && prev_dot {
                continue;
            }
            prev_dot = lower == '.';
            lower
        } else {
            prev_dot = false;
            '-'
        };
        if out.is_empty() && !(mapped.is_ascii_lowercase() || mapped.is_ascii_digit()) {
            continue;
        }
        out.push(mapped);
        if out.len() >= 64 {
            break;
        }
    }
    if out.is_empty() {
        default_slug.to_owned()
    } else {
        out
    }
}

pub(crate) fn sanitize_fallback_agent_id(raw: &str, default_prefix: &str) -> AgentId {
    if let Ok(id) = AgentId::new(raw) {
        return id;
    }
    let clean = sanitize_fallback_slug(raw, default_prefix);
    AgentId::new(&clean)
        .unwrap_or_else(|_| AgentId::new(default_prefix).expect("valid fallback id"))
}

#[cfg(test)]
mod state_engine_tests {
    use epsilon_proto::RpcError;

    use super::*;
    use crate::transport::QueueTransport;

    #[test]
    fn pinned_user_agent_and_session_open_share_cache_and_subscription() {
        let sid = SessionId::from("ua-1");
        let mut state = WebUiState::new();
        state.user_agent = Some(UserAgentRecord {
            session_id: sid.clone(),
            placement: epsilon_proto::UserAgentPlacement::Pinned {
                server_id: "home".to_owned(),
            },
            epoch: 1,
            home_dir: "/work/ua".to_owned(),
            model: ModelConfig::new(DEFAULT_MODEL_NAME),
            created_at_ms: 1,
            updated_at_ms: 1,
        });
        for cached in [None, Some(0), Some(7)] {
            let mut initial = state.clone();
            if let Some(seq) = cached {
                initial.hydrate_session(test_meta("ua-1", None), SessionState::Idle, vec![], seq);
                initial.save_active_session_to_cache();
            }
            initial.hydrate_session(test_meta("source", None), SessionState::Idle, vec![], 0);
            initial.transcript.push(WebTranscriptItem::UserMessage {
                id: None,
                text: "Source only".to_owned(),
                mode: PromptMode::Normal,
                from: None,
                delegated_by: None,
            });
            let open = |event| {
                let mut ui = initial.clone();
                let mut transport = QueueTransport::default();
                ui.handle_ui_event(event, &mut transport);
                assert_eq!(ui.active_session_id.as_ref(), Some(&sid));
                assert_eq!(ui.active_view, WebView::Transcript);
                assert!(ui.transcript.is_empty());
                assert_eq!(ui.session_loading, cached.is_none());
                assert_eq!(
                    ui.pending_session_title.as_deref(),
                    cached.is_none().then_some("Chief of Staff")
                );
                assert_eq!(
                    ui.session_meta.as_ref().map(|m| &m.session_id),
                    cached.map(|_| &sid)
                );
                transport.drain_outgoing_requests()
            };
            let requests = open(UiEvent::OpenUserAgent);
            assert_eq!(
                requests,
                open(UiEvent::OpenSession {
                    session_id: "ua-1".to_owned()
                })
            );
            assert_eq!(requests.len(), if cached.is_some() { 1 } else { 2 });
            if cached.is_none() {
                assert_eq!(requests[0].method, "session.open");
                assert_eq!(requests[0].params["session_id"], "ua-1");
            }
            let sub = requests.last().unwrap();
            assert_eq!(sub.method, "events.subscribe");
            assert_eq!(sub.params["scope"], json!(EventScope::Session(sid.clone())));
            assert_eq!(sub.params["after_seq"].as_u64(), cached);
        }
    }

    #[test]
    fn card_handoff_waits_for_matching_chief_of_staff_and_never_submits() {
        let mut state = WebUiState::new();
        state.projects.push(ProjectRecord {
            slug: ProjectSlug::from("self-host"),
            title: "Self Host".to_owned(),
            repo_path: "/work/self-host".to_owned(),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: vec![],
            reflection_policy: epsilon_proto::ReflectionPolicy::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        });
        state.swarms.push(WebSwarmSummary {
            swarm_id: SwarmId::from("self-host"),
            title: "Self Host".to_owned(),
            member_count: 1,
            project: Some(ProjectSlug::from("self-host")),
            host_peer: None,
        });
        state.hydrate_session(test_meta("source", None), SessionState::Idle, vec![], 0);
        state.composer_text = "Source draft".to_owned();
        let version = state.composer_text_version;
        state.active_view = WebView::Inbox;
        state.apply_inbox_list_payload(&json!({
            "approvals": [],
            "open_cards": [{
                "card_id":"card-cos", "swarm_id":"self-host", "state":"open",
                "from":"planner", "title":"Release",
                "kind":{"card_kind":"question", "prompt":"Should we deploy?"}
            }]
        }));
        let mut transport = QueueTransport::default();
        state.handle_ui_event(
            UiEvent::DiscussCardWithCos {
                card_id: "card-cos".to_owned(),
                is_approval: false,
            },
            &mut transport,
        );
        let requests = transport.drain_outgoing_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "user_agent.init");
        let id = requests[0].id.clone();
        let success = RpcResponse::ok(
            id.clone(),
            json!({
                "user_agent": {
                    "session_id":"ua-1", "placement":{"kind":"pinned","server_id":"local"},
                    "model":{"model":"gemini-4-neon"}, "epoch":1, "home_dir":"/work/ua",
                    "created_at_ms":1, "updated_at_ms":1
                }
            }),
        );
        let assert_preserved = |s: &WebUiState| {
            assert_eq!(s.composer_text, "Source draft");
            assert_eq!(s.composer_text_version, version);
            assert!(s.pending_cos_prompts.is_empty());
        };
        assert_preserved(&state);
        assert_eq!(state.active_view, WebView::Inbox);
        for cancel in [
            UiEvent::DismissBanner,
            UiEvent::OpenSession {
                session_id: "other".to_owned(),
            },
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Disconnected {
                    reason: "offline".to_owned(),
                },
            },
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Reconnecting { attempt: 1 },
            },
        ] {
            let mut cancelled = state.clone();
            cancelled.handle_ui_event(cancel, &mut transport);
            let selected = cancelled.active_session_id.clone();
            cancelled.apply_rpc_response(success.clone());
            assert_preserved(&cancelled);
            assert_eq!(cancelled.active_session_id, selected);
        }
        for reply in [
            RpcResponse::err(
                id.clone(),
                RpcError::new(RpcError::INTERNAL_ERROR, "failed"),
            ),
            RpcResponse::ok(id.clone(), json!({"user_agent":null})),
        ] {
            let mut failed = state.clone();
            failed.apply_rpc_response(reply);
            failed.apply_rpc_response(success.clone());
            assert_preserved(&failed);
            assert_eq!(failed.active_view, WebView::Inbox);
        }
        state.apply_rpc_response(success);
        assert_eq!(state.active_session_id, Some(SessionId::from("ua-1")));
        assert!(state.composer_text.contains("Should we deploy?"));
        assert_ne!(state.composer_text_version, version);
        assert!(
            state
                .pending_followups
                .iter()
                .all(|action| !matches!(action, WebAction::SendPrompt { .. }))
        );
    }

    fn test_meta(id: &str, head: Option<&str>) -> SessionMeta {
        SessionMeta {
            session_id: SessionId::from(id),
            project_key: "test-proj".to_owned(),
            workspace_path: "/tmp/test".to_owned(),
            title: Some(format!("Title {id}")),
            model: ModelConfig::new(DEFAULT_MODEL_NAME),
            created_at_ms: 100,
            head_id: head.map(EntryId::from),
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        }
    }

    fn test_roster(swarm_id: &str, members: &[(&str, &str, MemberState)]) -> SwarmRoster {
        let mut map = BTreeMap::new();
        for &(name, sid, state) in members {
            map.insert(
                name.to_owned(),
                SwarmMember {
                    name: name.to_owned(),
                    session_id: SessionId::from(sid),
                    model: ModelConfig::new(DEFAULT_MODEL_NAME),
                    state,
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: "/tmp/repo".to_owned(),
                    branch: None,
                    parent: None,
                    spawned_by: None,
                    depth: 0,
                    last_board_seq: 0,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: Default::default(),
                    disposition: None,
                },
            );
        }
        SwarmRoster {
            swarm_id: SwarmId::from(swarm_id),
            title: format!("Swarm {swarm_id}"),
            base_repo_path: "/tmp/repo".to_owned(),
            project: None,
            created_at_ms: 10,
            stall_timeout_ms: None,
            archived: false,
            archived_at_ms: None,
            members: map,
        }
    }

    #[test]
    fn p0_15_global_subscribe_sent_exactly_once_across_boot_and_connect() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        state.bootstrap(&mut transport);
        // Initial Connecting -> Connected MUST NOT re-subscribe Global!
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Connected,
            },
            &mut transport,
        );
        // Even an explicit duplicate Subscribe(Global) on the same connection is deduplicated.
        let _ = state.dispatch_action(
            WebAction::Subscribe {
                scope: EventScope::Global,
                after_seq: None,
            },
            &mut transport,
        );

        let reqs = transport.drain_outgoing_requests();
        let global_subs: Vec<_> = reqs
            .iter()
            .filter(|r| {
                r.method == "events.subscribe"
                    && r.params.get("scope").and_then(|s| s.get("kind"))
                        == Some(&Value::String("global".to_owned()))
            })
            .collect();
        assert_eq!(
            global_subs.len(),
            1,
            "boot + connect must emit exactly 1 Global events.subscribe"
        );

        // After a real disconnect + reconnect, exactly 1 fresh Global subscribe is emitted.
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Disconnected {
                    reason: "ws closed".to_owned(),
                },
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Connected,
            },
            &mut transport,
        );
        let reconn_reqs = transport.drain_outgoing_requests();
        let reconn_global_subs: Vec<_> = reconn_reqs
            .iter()
            .filter(|r| {
                r.method == "events.subscribe"
                    && r.params.get("scope").and_then(|s| s.get("kind"))
                        == Some(&Value::String("global".to_owned()))
            })
            .collect();
        assert_eq!(reconn_global_subs.len(), 1);
    }

    #[test]
    fn p0_15_board_list_entries_parse_kind_thread_delegated_by_and_batch_sort() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        let sw = SwarmId::from("sw-v2");
        state.switch_active_swarm(sw.clone());
        let _ = state.dispatch_action(
            WebAction::ListBoard {
                swarm_id: sw.clone(),
                since_seq: 0,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "board.list");

        // Respond with out-of-order + duplicate Board v2 `entries`
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            json!({
                "swarm_id": "sw-v2",
                "last_seq": 3,
                "entries": [
                    {
                        "entry": {
                            "seq": 3,
                            "swarm_id": "sw-v2",
                            "from": "reviewer",
                            "delegated_by": "coordinator",
                            "mentions": ["maker"],
                            "body": "LGTM",
                            "ts_ms": 3000,
                            "kind": "review_verdict",
                            "thread_id": "th-42"
                        },
                        "is_resolved": true
                    },
                    {
                        "entry": {
                            "seq": 1,
                            "swarm_id": "sw-v2",
                            "from": "maker",
                            "body": "Opening slice",
                            "ts_ms": 1000,
                            "kind": "handoff",
                            "thread_id": "th-42"
                        },
                        "is_resolved": false
                    },
                    {
                        "entry": {
                            "seq": 3,
                            "swarm_id": "sw-v2",
                            "from": "reviewer",
                            "body": "duplicate seq 3",
                            "ts_ms": 3000,
                            "kind": "review_verdict"
                        },
                        "is_resolved": true
                    }
                ]
            }),
        )));

        assert_eq!(state.board_messages.len(), 2);
        assert_eq!(state.board_messages[0].seq, 1);
        assert_eq!(state.board_messages[1].seq, 3);
        let v3 = state.board_message_view(3).expect("view for seq 3");
        assert_eq!(v3.kind, BoardEntryKind::ReviewVerdict);
        assert_eq!(v3.thread_id.as_deref(), Some("th-42"));
        assert_eq!(v3.delegated_by.as_deref(), Some("coordinator"));
        assert_eq!(v3.ts_ms, 3000);
        assert!(v3.is_resolved);
    }

    #[test]
    fn p0_04_board_visible_limit_windowing_and_reset_on_swarm_switch() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        assert_eq!(state.board_visible_limit, DEFAULT_BOARD_VISIBLE_LIMIT);

        let _ = state.take_dirty_mask();
        state.handle_ui_event(UiEvent::LoadMoreBoard, &mut transport);
        assert_eq!(state.board_visible_limit, 80);
        assert_eq!(state.take_dirty_mask(), DIRTY_WORKSPACE);

        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "sw-other".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert_eq!(state.board_visible_limit, DEFAULT_BOARD_VISIBLE_LIMIT);
    }

    #[test]
    fn p0_06_stale_session_open_and_tree_dropped_and_cross_swarm_chat_tab_isolated() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // (a) Rapid click sess-old -> sess-new: late session.open & session.tree for sess-old MUST NOT clobber sess-new!
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-old".to_owned(),
            },
            &mut transport,
        );
        let _ = state.dispatch_action(
            WebAction::OpenTree {
                session_id: SessionId::from("sess-old"),
            },
            &mut transport,
        );
        let old_reqs = transport.drain_outgoing_requests();
        let old_open_id = old_reqs
            .iter()
            .find(|r| r.method == "session.open")
            .expect("old open")
            .id
            .clone();
        let old_tree_id = old_reqs
            .iter()
            .find(|r| r.method == "session.tree")
            .expect("old tree")
            .id
            .clone();

        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-new".to_owned(),
            },
            &mut transport,
        );
        assert!(state.session_loading);
        let new_reqs = transport.drain_outgoing_requests();
        let new_open_id = new_reqs
            .iter()
            .find(|r| r.method == "session.open")
            .expect("new open")
            .id
            .clone();

        // Newer session arrives first
        let new_entry = SessionEntry {
            id: EntryId::from("e-new-1"),
            parent_id: None,
            ts_ms: 20,
            kind: EntryKind::UserMessage {
                text: "Hello from NEW session".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            new_open_id,
            json!({
                "meta": test_meta("sess-new", Some("e-new-1")),
                "entries": [new_entry],
                "state": "idle",
                "latest_seq": 2
            }),
        )));
        assert!(!state.session_loading);
        assert_eq!(state.active_session_id, Some(SessionId::from("sess-new")));

        // Late response for sess-old arrives -> MUST NOT clobber active_session_id or transcript!
        let old_entry = SessionEntry {
            id: EntryId::from("e-old-1"),
            parent_id: None,
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "Stale OLD session".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            old_open_id,
            json!({
                "meta": test_meta("sess-old", Some("e-old-1")),
                "entries": [old_entry.clone()],
                "state": "idle",
                "latest_seq": 1
            }),
        )));
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            old_tree_id,
            json!({
                "entries": [old_entry],
                "head_id": "e-old-1"
            }),
        )));
        assert_eq!(state.active_session_id, Some(SessionId::from("sess-new")));
        assert_eq!(state.head_id(), Some(&EntryId::from("e-new-1")));
        assert!(state.transcript.iter().all(|item| !matches!(
            item,
            WebTranscriptItem::UserMessage { text, .. } if text == "Stale OLD session"
        )));

        // (b) Cross-swarm Chat tab: Swarm A agent -> open Swarm B -> SwitchSwarmTab::Chat opens Swarm B coordinator!
        let roster_a = test_roster(
            "swarm-a",
            &[("coordinator", "sess-a-coord", MemberState::Working)],
        );
        let roster_b = test_roster(
            "swarm-b",
            &[
                ("coordinator", "sess-b-coord", MemberState::Waiting),
                ("maker", "sess-b-maker", MemberState::Working),
            ],
        );
        state
            .swarm_rosters
            .insert(SwarmKey::local(SwarmId::from("swarm-a")), roster_a);
        state
            .swarm_rosters
            .insert(SwarmKey::local(SwarmId::from("swarm-b")), roster_b);

        // Focus Swarm A coordinator
        state.handle_ui_event(
            UiEvent::JumpToWorker {
                name: "coordinator".to_owned(),
                swarm_id: Some("swarm-a".to_owned()),
                host_peer: None,
            },
            &mut transport,
        );
        assert_eq!(
            state.active_session_id,
            Some(SessionId::from("sess-a-coord"))
        );
        let _ = transport.drain_outgoing_requests();

        // Click Swarm B -> Chat-first default MUST switch immediately to Swarm B's coordinator (NOT Swarm A!)
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "swarm-b".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Transcript);
        assert_eq!(state.swarm_tab, SwarmTab::Chat);
        assert_eq!(
            state.active_session_id,
            Some(SessionId::from("sess-b-coord"))
        );
        let open_reqs = transport.drain_outgoing_requests();
        assert!(
            open_reqs
                .iter()
                .any(|r| r.method == "session.open" && r.params["session_id"] == "sess-b-coord")
        );

        // Switching to Board then back to Chat keeps Swarm B's coordinator active cleanly.
        state.handle_ui_event(
            UiEvent::SwitchSwarmTab {
                tab: SwarmTab::Board,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Swarm);
        let _ = transport.drain_outgoing_requests();

        state.handle_ui_event(
            UiEvent::SwitchSwarmTab {
                tab: SwarmTab::Chat,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Transcript);
        assert_eq!(
            state.active_session_id,
            Some(SessionId::from("sess-b-coord"))
        );
    }

    #[test]
    fn p0_13_remote_read_only_guards_block_all_local_mutations_and_local_switch_clears_banner() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let remote_peer = PeerId::from("peer-mac-ro");

        // Enter remote swarm + remote session view (peer not in writable mesh_nodes -> read-only)
        state.active_swarm_id = Some(SwarmId::from("self-host"));
        state.active_swarm_host_peer = Some(remote_peer.clone());
        state.active_session_id = Some(SessionId::from("sess-remote-1"));
        state.remote_session_view = Some(RemoteSessionContext {
            peer_id: remote_peer,
            node_label: "mac".to_owned(),
            session_id: SessionId::from("sess-remote-1"),
        });
        assert!(state.is_viewing_remote());
        assert!(state.is_remote_swarm());

        // Every local mutation MUST emit ZERO RPCs
        state.handle_ui_event(
            UiEvent::SpawnAgent {
                kind: AgentKind::SwarmMember,
                name: Some("intruder".to_owned()),
                swarm_id: Some("self-host".to_owned()),
                workspace_path: "/tmp".to_owned(),
                workspace_mode: None,
                skills: Vec::new(),
                title: None,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "mutate remote".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SetModelName {
                model: "gemini-2.5-pro".to_owned(),
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SetThinkingLevel {
                level: ThinkingLevel::Low,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::ToggleToolFlag {
                tool: "search".to_owned(),
            },
            &mut transport,
        );
        state.handle_ui_event(UiEvent::CompactSession { focus: None }, &mut transport);
        state.handle_ui_event(
            UiEvent::PostBoard {
                from: "user".to_owned(),
                body: "blocked board post".to_owned(),
                urgent: false,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::CreateSwarm {
                title: "Blocked".to_owned(),
                base_repo_path: "/tmp".to_owned(),
                swarm_id: None,
                project: None,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::PromoteSession {
                session_id: SessionId::from("sess-remote-1"),
                swarm_id: SwarmId::from("sw-x"),
                title: None,
                project: None,
            },
            &mut transport,
        );
        assert!(
            transport.drain_outgoing_requests().is_empty(),
            "remote read-only view must emit ZERO mutating RPCs"
        );

        // Agents tab on remote swarm MUST NOT emit local agent.tree
        state.handle_ui_event(
            UiEvent::SwitchSwarmTab {
                tab: SwarmTab::Agents,
            },
            &mut transport,
        );
        let agent_tab_reqs = transport.drain_outgoing_requests();
        assert!(
            !agent_tab_reqs.iter().any(|r| r.method == "agent.tree"),
            "remote swarm Agents tab must not call local agent.tree"
        );

        // Switching to a local swarm clears remote_session_view!
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "local-sw".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert!(state.remote_session_view.is_none());
        assert!(!state.is_viewing_remote());
    }

    #[test]
    fn p1_02_p1_06_p1_14_p1_20_background_board_thought_toggle_dirty_hygiene_and_error_sanitization()
     {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // WUI-P1-06: background BoardPosted must NEVER hijack active_swarm_id when None
        assert!(state.active_swarm_id.is_none());
        state.apply_server_frame(ServerFrame::Event(Box::new(EventEnvelope {
            seq: 1,
            scope: EventScope::Global,
            event: DaemonEvent::BoardPosted {
                message: BoardMessage {
                    seq: 5,
                    swarm_id: SwarmId::from("bg-swarm"),
                    from: "worker".to_owned(),
                    delegated_by: None,
                    mentions: Vec::new(),
                    body: "hello".to_owned(),
                    ts_ms: 100,
                    op_id: None,
                    origin_peer: None,
                    lamport_ts: None,
                },
            },
        })));
        assert!(
            state.active_swarm_id.is_none(),
            "background BoardPosted must never set active_swarm_id"
        );

        // WUI-P0-01: background BoardPosted while modal is open must NOT dirty DIRTY_MODAL or DIRTY_DIAGNOSTICS
        state.active_modal = ActiveModal::CommandPalette;
        let _ = state.take_dirty_mask();
        state.apply_server_frame(ServerFrame::Event(Box::new(EventEnvelope {
            seq: 2,
            scope: EventScope::Global,
            event: DaemonEvent::BoardPosted {
                message: BoardMessage {
                    seq: 6,
                    swarm_id: SwarmId::from("bg-swarm"),
                    from: "worker".to_owned(),
                    delegated_by: None,
                    mentions: Vec::new(),
                    body: "ping".to_owned(),
                    ts_ms: 200,
                    op_id: None,
                    origin_peer: None,
                    lamport_ts: None,
                },
            },
        })));
        let mask = state.take_dirty_mask();
        assert_eq!(mask & DIRTY_MODAL, 0);
        assert_eq!(mask & DIRTY_DIAGNOSTICS, 0);
        assert_eq!(state.active_modal_slug(), "palette");

        // WUI-P1-14: user-toggled ThoughtBlockState is NOT force-collapsed by clear_active_turn_indicators()
        state
            .transcript
            .push(WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: None,
                thought: Some(ThoughtBlockState {
                    text: "deep reasoning".to_owned(),
                    collapsed: true,
                    user_toggled: false,
                }),
                text: "answer".to_owned(),
                streaming: true,
                usage: None,
                finish_reason: None,
            }));
        state.handle_ui_event(UiEvent::ToggleThought { turn_index: 0 }, &mut transport);
        state.clear_active_turn_indicators();
        match &state.transcript[0] {
            WebTranscriptItem::AssistantTurn(t) => {
                let thought = t.thought.as_ref().expect("thought");
                assert!(thought.user_toggled);
                assert!(!thought.collapsed, "user-expanded thought must stay open");
            }
            _ => panic!("expected AssistantTurn"),
        }

        // WUI-P1-06 & WUI-P1-20: error sanitization strips HTML, truncates 64-hex PeerId, removes rpcpx-*
        assert_eq!(
            sanitize_error_message("HTTP 404 <!DOCTYPE html><html><body>Not Found</body></html>"),
            "Provider HTTP error (HTML response omitted)"
        );
        let peer_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let sanitized = sanitize_error_message(&format!(
            "proxy rpcpx-9f8e7d6c failed contacting peer {peer_hex} (timeout)"
        ));
        assert!(!sanitized.contains("rpcpx-"));
        assert!(!sanitized.contains(peer_hex));
        assert!(sanitized.contains("a1b2c3d4…"));
        assert!(sanitized.contains("timeout"));

        // Verify record_diagnostic_error sanitizes automatically
        state.record_diagnostic_error(
            "models.list",
            Some(-32000),
            "<html><body>404 Not Found</body></html>",
        );
        assert_eq!(
            state.recent_rpc_errors.back().unwrap().message,
            "Provider HTTP error (HTML response omitted)"
        );

        // Verify loading flags clear on error
        state.inbox_loading = true;
        let _ = state.dispatch_action(WebAction::RefreshInbox, &mut transport);
        let req = transport.drain_outgoing_requests().pop().unwrap();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            req.id,
            RpcError::new(-32000, "offline"),
        )));
        assert!(!state.inbox_loading);

        // Verify Wave B UI state toggles & filters
        state.handle_ui_event(UiEvent::ToggleReflections, &mut transport);
        assert!(state.show_reflections);
        state.handle_ui_event(UiEvent::ToggleAgentsRetired, &mut transport);
        assert!(state.agents_show_retired);
        state.handle_ui_event(
            UiEvent::SetAgentsFilter {
                query: "maker".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.agents_filter, "maker");
        state.handle_ui_event(
            UiEvent::SetAgentsStatusFilter {
                status: "working".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.agents_status_filter, "working");
        state.handle_ui_event(UiEvent::SetBoardUrgent { urgent: true }, &mut transport);
        assert!(state.board_urgent);
        state.handle_ui_event(UiEvent::SetModelPopoverOpen { open: true }, &mut transport);
        assert!(state.model_popover_open);
        state.handle_ui_event(
            UiEvent::SetPromptMode {
                mode: PromptMode::Steer,
            },
            &mut transport,
        );
        assert_eq!(state.pending_prompt_mode, PromptMode::Steer);
        assert!(
            transport.drain_outgoing_requests().is_empty(),
            "SetPromptMode must NOT auto-submit"
        );
        state.tasks.push(TaskInfo {
            id: TaskId::from("task-done-1"),
            session_id: SessionId::from("s1"),
            command: "echo hi".to_owned(),
            cwd: "/tmp".to_owned(),
            state: TaskState::Exited { exit_code: 0 },
            started_at_ms: 1,
            finished_at_ms: Some(2),
            log_path: Some("/tmp/t.log".to_owned()),
        });
        state.tasks.push(TaskInfo {
            id: TaskId::from("task-run-1"),
            session_id: SessionId::from("s1"),
            command: "sleep 10".to_owned(),
            cwd: "/tmp".to_owned(),
            state: TaskState::Running,
            started_at_ms: 1,
            finished_at_ms: None,
            log_path: Some("/tmp/r.log".to_owned()),
        });
        state.handle_ui_event(UiEvent::DismissCompletedTasks, &mut transport);
        assert!(state.dismissed_task_ids.contains("task-done-1"));
        assert!(!state.dismissed_task_ids.contains("task-run-1"));
        state.handle_ui_event(
            UiEvent::SetTasksFilter {
                filter: "failed".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.tasks_filter, "failed");
        state.handle_ui_event(
            UiEvent::ToggleTaskLog {
                task_id: "task-done-1".to_owned(),
            },
            &mut transport,
        );
        assert!(state.expanded_task_log_ids.contains("task-done-1"));
    }

    #[test]
    fn fix_round_1_inbox_clears_remote_view_and_tree_cancel_create_session_guarded() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        let peer_a = PeerId::from("peer-a");
        let peer_b = PeerId::from("peer-b");

        // Enter remote swarm view with active_session_id set (simulating stale local session)
        state.active_swarm_id = Some(SwarmId::from("sw-remote-a"));
        state.active_swarm_host_peer = Some(peer_a.clone());
        state.active_session_id = Some(SessionId::from("sess-stale-local"));

        // SwitchView(Tree), SwitchInspectorTab(Tree), CancelTurn, and CreateSession MUST emit ZERO local RPCs!
        state.handle_ui_event(
            UiEvent::SwitchView {
                view: WebView::Tree,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::SwitchInspectorTab {
                tab: InspectorTab::Tree,
            },
            &mut transport,
        );
        state.handle_ui_event(UiEvent::CancelTurn, &mut transport);
        state.handle_ui_event(
            UiEvent::CreateSession {
                workspace_path: "/tmp".to_owned(),
                title: Some("blocked".to_owned()),
                skills: Vec::new(),
                workspace_mode: None,
                project: None,
            },
            &mut transport,
        );
        assert!(
            transport.drain_outgoing_requests().is_empty(),
            "remote view must block Tree, CancelTurn, and CreateSession local RPCs"
        );

        // Switching to another remote swarm board clears Peer A's remote_session_view banner
        state.remote_session_view = Some(RemoteSessionContext {
            peer_id: peer_a.clone(),
            node_label: "mac-a".to_owned(),
            session_id: SessionId::from("sess-peer-a"),
        });
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "sw-remote-b".to_owned(),
                host_peer: Some(peer_b),
            },
            &mut transport,
        );
        assert!(
            state.remote_session_view.is_none(),
            "opening remote swarm B must clear Peer A remote_session_view banner"
        );
        let _ = transport.drain_outgoing_requests();

        // Navigating to Inbox via OpenInbox, SwitchView(Inbox), or SwitchInspectorTab(Inbox)
        // clears both remote_session_view and active_swarm_host_peer so global actions work.
        state.remote_session_view = Some(RemoteSessionContext {
            peer_id: peer_a.clone(),
            node_label: "mac-a".to_owned(),
            session_id: SessionId::from("sess-peer-a"),
        });
        state.active_swarm_host_peer = Some(peer_a.clone());
        state.handle_ui_event(UiEvent::OpenInbox, &mut transport);
        assert!(state.remote_session_view.is_none());
        assert!(state.active_swarm_host_peer.is_none());
        assert!(!state.is_viewing_remote());
        let _ = transport.drain_outgoing_requests();

        state.remote_session_view = Some(RemoteSessionContext {
            peer_id: peer_a.clone(),
            node_label: "mac-a".to_owned(),
            session_id: SessionId::from("sess-peer-a"),
        });
        state.active_swarm_host_peer = Some(peer_a.clone());
        state.handle_ui_event(
            UiEvent::SwitchView {
                view: WebView::Inbox,
            },
            &mut transport,
        );
        assert!(state.remote_session_view.is_none());
        assert!(state.active_swarm_host_peer.is_none());
        let _ = transport.drain_outgoing_requests();

        state.remote_session_view = Some(RemoteSessionContext {
            peer_id: peer_a.clone(),
            node_label: "mac-a".to_owned(),
            session_id: SessionId::from("sess-peer-a"),
        });
        state.active_swarm_host_peer = Some(peer_a);
        state.handle_ui_event(
            UiEvent::SwitchInspectorTab {
                tab: InspectorTab::Inbox,
            },
            &mut transport,
        );
        assert!(state.remote_session_view.is_none());
        assert!(state.active_swarm_host_peer.is_none());
    }

    #[test]
    fn fix_round_1_board_entry_overwrites_legacy_stub_and_32601_falls_back_to_board_tail() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // Open local swarm -> emits board.list
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "sw-meta".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        let list_req = reqs
            .iter()
            .find(|r| r.method == "board.list")
            .expect("local OpenSwarm emits board.list");

        // Legacy live BoardPosted arrives first with seq 7 -> inserts default stub (Message, thread_id: None, is_resolved: false)
        state.apply_server_frame(ServerFrame::Event(Box::new(EventEnvelope {
            seq: 1,
            scope: EventScope::Swarm(SwarmId::from("sw-meta")),
            event: DaemonEvent::BoardPosted {
                message: BoardMessage {
                    seq: 7,
                    swarm_id: SwarmId::from("sw-meta"),
                    from: "coord".to_owned(),
                    delegated_by: None,
                    mentions: Vec::new(),
                    body: "Approve rollout?".to_owned(),
                    ts_ms: 500,
                    op_id: None,
                    origin_peer: None,
                    lamport_ts: None,
                },
            },
        })));
        let stub = state.board_message_view(7).expect("stub created");
        assert_eq!(stub.kind, BoardEntryKind::Message);
        assert_eq!(stub.thread_id, None);
        assert!(!stub.is_resolved);

        // Enriched board.list response arrives -> MUST overwrite legacy stub with kind/thread_id/is_resolved!
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            list_req.id.clone(),
            json!({
                "swarm_id": "sw-meta",
                "last_seq": 7,
                "entries": [{
                    "entry": {
                        "seq": 7,
                        "swarm_id": "sw-meta",
                        "from": "coord",
                        "body": "Approve rollout?",
                        "ts_ms": 500,
                        "kind": "decision_request",
                        "thread_id": "th-rollout"
                    },
                    "is_resolved": false
                }]
            }),
        )));
        let enriched = state.board_message_view(7).expect("enriched view");
        assert_eq!(enriched.kind, BoardEntryKind::DecisionRequest);
        assert_eq!(enriched.thread_id.as_deref(), Some("th-rollout"));
        assert!(!enriched.is_resolved);

        // Subsequent board.list refresh transitions is_resolved -> true
        let _ = state.dispatch_action(
            WebAction::ListBoard {
                swarm_id: SwarmId::from("sw-meta"),
                since_seq: 0,
            },
            &mut transport,
        );
        let list_req2 = transport.drain_outgoing_requests().pop().unwrap();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            list_req2.id,
            json!({
                "swarm_id": "sw-meta",
                "last_seq": 7,
                "entries": [{
                    "entry": {
                        "seq": 7,
                        "swarm_id": "sw-meta",
                        "from": "coord",
                        "body": "Approve rollout?",
                        "ts_ms": 500,
                        "kind": "decision_request",
                        "thread_id": "th-rollout"
                    },
                    "is_resolved": true
                }]
            }),
        )));
        assert!(state.board_message_view(7).unwrap().is_resolved);

        // Drain any earlier background followups (e.g., ListSwarms from BoardPosted) before testing -32601 fallback.
        state.flush_followups(&mut transport);
        let _ = transport.drain_outgoing_requests();

        // PR-02 fallback: -32601 on board.list MUST enqueue direct `board.tail` (NOT OpenSwarm loop!)
        let _ = state.dispatch_action(
            WebAction::ListBoard {
                swarm_id: SwarmId::from("sw-meta"),
                since_seq: 7,
            },
            &mut transport,
        );
        let list_req3 = transport.drain_outgoing_requests().pop().unwrap();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            list_req3.id,
            RpcError::new(-32601, "method not found"),
        )));
        state.flush_followups(&mut transport);
        let fallback_reqs = transport.drain_outgoing_requests();
        assert_eq!(fallback_reqs.len(), 1);
        assert_eq!(fallback_reqs[0].method, "board.tail");
        assert_eq!(fallback_reqs[0].params["since_seq"], json!(7));
    }

    #[test]
    fn fix_round_1_rpc_errors_set_dirty_masks_and_guard_stale_loading_and_reconnect_via_connecting()
    {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // 1. RespondCard error marks DIRTY_WORKSPACE so inline card error renders immediately
        let _ = state.dispatch_action(
            WebAction::RespondCard {
                card_id: "card-err-1".to_owned(),
                swarm_id: None,
                peer_id: None,
                choice: Some("yes".to_owned()),
                card_action: None,
                text: None,
                delegated_by: None,
            },
            &mut transport,
        );
        let card_req = transport.drain_outgoing_requests().pop().unwrap();
        let _ = state.take_dirty_mask();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            card_req.id,
            RpcError::new(-32000, "card expired"),
        )));
        assert!(state.inbox_card_errors.contains_key("card-err-1"));
        assert_ne!(
            state.take_dirty_mask() & DIRTY_WORKSPACE,
            0,
            "RespondCard error must dirty DIRTY_WORKSPACE"
        );

        // 2. SessionOpen error clears session_loading and marks DIRTY_TRANSCRIPT | DIRTY_HEADER,
        //    while a stale req_seq error does NOT clear a newer session's loading indicator!
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-retry".to_owned(),
            },
            &mut transport,
        );
        let stale_open_id = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .unwrap()
            .id;
        // User clicks again (bumps session_open_seq)
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-retry".to_owned(),
            },
            &mut transport,
        );
        let fresh_open_id = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .unwrap()
            .id;
        assert!(state.session_loading);
        // Stale error arrives -> MUST NOT clear session_loading
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            stale_open_id,
            RpcError::new(-32000, "stale timeout"),
        )));
        assert!(
            state.session_loading,
            "stale req_seq error must not clear newer session_loading"
        );
        // Current error arrives -> clears session_loading and dirties DIRTY_TRANSCRIPT | DIRTY_HEADER
        let _ = state.take_dirty_mask();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            fresh_open_id,
            RpcError::new(-32000, "session error"),
        )));
        assert!(!state.session_loading);
        let sess_err_mask = state.take_dirty_mask();
        assert_ne!(sess_err_mask & DIRTY_TRANSCRIPT, 0);
        assert_ne!(sess_err_mask & DIRTY_HEADER, 0);

        // 3. SwarmStatus error clears swarm_loading and marks DIRTY_WORKSPACE
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "sw-err".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert!(state.swarm_loading);
        let sw_status_id = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "swarm.status")
            .unwrap()
            .id;
        let _ = state.take_dirty_mask();
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            sw_status_id,
            RpcError::new(-32000, "swarm gone"),
        )));
        assert!(!state.swarm_loading);
        assert_ne!(
            state.take_dirty_mask() & DIRTY_WORKSPACE,
            0,
            "SwarmStatus error must dirty DIRTY_WORKSPACE"
        );

        // 4. Disconnected -> Connecting -> Connected MUST still trigger resubscribe (needs_resubscribe),
        //    and when viewing a remote session it must NOT subscribe locally to that remote session_id!
        state.remote_session_view = Some(RemoteSessionContext {
            peer_id: PeerId::from("peer-r"),
            node_label: "remote".to_owned(),
            session_id: SessionId::from("sess-remote-only"),
        });
        state.active_session_id = Some(SessionId::from("sess-remote-only"));
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Disconnected {
                    reason: "drop".to_owned(),
                },
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Connecting,
            },
            &mut transport,
        );
        state.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Connected,
            },
            &mut transport,
        );
        let reconn_reqs = transport.drain_outgoing_requests();
        assert!(
            reconn_reqs.iter().any(|r| {
                r.method == "events.subscribe"
                    && r.params.get("scope").and_then(|s| s.get("kind"))
                        == Some(&Value::String("global".to_owned()))
            }),
            "Disconnected -> Connecting -> Connected must still resubscribe Global"
        );
        assert!(
            !reconn_reqs.iter().any(|r| {
                r.method == "events.subscribe"
                    && r.params.get("scope").and_then(|s| s.get("kind"))
                        == Some(&Value::String("session".to_owned()))
            }),
            "resubscribe_after_reconnect must not locally subscribe a remote session_id"
        );
    }

    #[test]
    fn parse_web_card_value_artifact_v2_preserves_path_and_parses_presented_files() {
        let sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        // GAP-3: path preserved even when preview is present, plus hybrid PresentedFile bundle
        let val = json!({
            "card_id": "art_gap3test",
            "author": "agent-1",
            "title": "Design Spec",
            "state": "open",
            "kind": {
                "card_kind": "artifact",
                "title": "Design Spec",
                "media_type": "text/markdown",
                "path": "docs/spec.md",
                "preview": "# Summary\nAll good.",
                "pinned": true,
                "files": [
                    {
                        "title": "spec.md",
                        "disposition": "primary",
                        "reference": {
                            "ref_kind": "hybrid",
                            "live": {
                                "node_label": "orcrist",
                                "root": { "root_kind": "project", "slug": "epsilon" },
                                "rel_path": "docs/spec.md",
                                "anchor": { "anchor_kind": "line_range", "start_line": 10, "end_line": 20 }
                            },
                            "snapshot": {
                                "sha256": sha,
                                "size_bytes": 2048,
                                "media_type": "text/markdown",
                                "filename": "spec.md"
                            }
                        }
                    },
                    {
                        "title": "metrics.csv",
                        "filename": "metrics.csv",
                        "media_type": "text/csv",
                        "size_bytes": 512,
                        "rel_path": "out/metrics.csv",
                        "is_snapshot": false
                    }
                ]
            }
        });

        let parsed = parse_web_card_value(&val).expect("parsed artifact v2 card");
        let WebCardKind::Artifact {
            artifact_kind,
            preview,
            path,
            files,
            is_snapshot,
            short_sha,
            node_label,
            pinned,
        } = parsed.kind
        else {
            panic!("expected WebCardKind::Artifact");
        };
        assert_eq!(artifact_kind, "text/markdown");
        assert_eq!(preview, "# Summary\nAll good.");
        assert_eq!(path.as_deref(), Some("docs/spec.md"));
        assert!(is_snapshot);
        assert_eq!(short_sha.as_deref(), Some("a1b2c3"));
        assert_eq!(node_label.as_deref(), Some("orcrist"));
        assert!(pinned);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].filename, "spec.md");
        assert_eq!(files[0].sha256.as_deref(), Some(sha));
        assert_eq!(files[0].line_start, Some(10));
        assert_eq!(files[0].line_end, Some(20));
        assert_eq!(files[1].filename, "metrics.csv");
        assert_eq!(files[1].rel_path.as_deref(), Some("out/metrics.csv"));
        assert!(!files[1].is_snapshot);

        // Also verifies fallback path extraction from nested `reference.file.rel_path` when top-level path absent
        let nested_ref = json!({
            "card_id": "art_nested",
            "kind": {
                "card_kind": "artifact",
                "title": "Live Code",
                "media_type": "text/plain",
                "preview": "fn main() {}",
                "reference": {
                    "ref_kind": "live",
                    "file": {
                        "rel_path": "src/main.rs",
                        "node_label": "local"
                    }
                }
            }
        });
        let parsed2 = parse_web_card_value(&nested_ref).expect("parsed nested ref card");
        let WebCardKind::Artifact {
            path: p2,
            is_snapshot: snap2,
            ..
        } = parsed2.kind
        else {
            panic!("expected artifact");
        };
        assert_eq!(p2.as_deref(), Some("src/main.rs"));
        assert!(!snap2);
    }

    #[test]
    fn card_ref_folds_deduplicated_turn_artifacts_and_clears_on_session_switch() {
        let mut state = WebUiState::new();
        // Pre-seed inbox card so CardRef enriches metadata from inbox_cards.
        let sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        state.inbox_cards.push(
            parse_web_card_value(&json!({
                "card_id": "art_turn1",
                "title": "Audit Report",
                "kind": {
                    "card_kind": "artifact",
                    "title": "Audit Report",
                    "media_type": "text/markdown",
                    "reference": {
                        "ref_kind": "artifact",
                        "sha256": sha,
                        "size_bytes": 100,
                        "media_type": "text/markdown",
                        "filename": "audit.md"
                    }
                }
            }))
            .unwrap(),
        );

        let make_card_ref = |id: &str, tc: Option<&str>| SessionEntry {
            id: EntryId::from(id),
            parent_id: None,
            ts_ms: 100,
            kind: EntryKind::CardRef {
                scope_id: ScopeId::new("session-s1").unwrap(),
                card_id: "art_turn1".to_owned(),
                role: Default::default(),
                tool_call_id: tc.map(str::to_owned),
                title: Some("Audit Report".to_owned()),
                media_type: Some("text/markdown".to_owned()),
                file_count: Some(2),
            },
            idempotency_key: None,
        };

        let meta1 = SessionMeta {
            session_id: SessionId::from("s1"),
            project_key: "proj".to_owned(),
            workspace_path: "/tmp/ws".to_owned(),
            title: Some("S1".to_owned()),
            model: ModelConfig::new(DEFAULT_MODEL_NAME),
            created_at_ms: 1,
            head_id: None,
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        };
        // Duplicate CardRef for same (card_id, scope_id) deduplicates cleanly.
        state.hydrate_session(
            meta1,
            SessionState::Idle,
            vec![
                make_card_ref("e1", Some("tc-1")),
                make_card_ref("e2", Some("tc-1")),
            ],
            2,
        );
        assert_eq!(state.turn_artifacts.len(), 1);
        let item = &state.turn_artifacts[0];
        assert_eq!(item.card_id, "art_turn1");
        assert_eq!(item.scope_id, "session-s1");
        assert_eq!(item.uri, "epsilon://artifact/art_turn1?scope=session-s1");
        assert_eq!(item.tool_call_id.as_deref(), Some("tc-1"));
        assert_eq!(item.file_count, 2);
        assert!(item.is_snapshot);
        assert_eq!(item.short_sha.as_deref(), Some("a1b2c3"));

        // Switching to a new session clears turn_artifacts.
        let meta2 = SessionMeta {
            session_id: SessionId::from("s2"),
            project_key: "proj".to_owned(),
            workspace_path: "/tmp/ws".to_owned(),
            title: Some("S2".to_owned()),
            model: ModelConfig::new(DEFAULT_MODEL_NAME),
            created_at_ms: 2,
            head_id: None,
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        };
        state.hydrate_session(meta2, SessionState::Idle, Vec::new(), 1);
        assert!(state.turn_artifacts.is_empty());
    }

    #[test]
    fn card_upserted_updates_inbox_turn_artifacts_and_open_drawer() {
        let mut state = WebUiState::new();
        state.active_session_id = Some(SessionId::from("sess-live"));
        state.artifact_drawer.open = true;
        state.artifact_drawer.card_id = Some("art_live1".to_owned());

        let sha =
            Sha256Digest::parse("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
                .unwrap();
        let card = epsilon_proto::Card {
            card_id: "art_live1".to_owned(),
            swarm_id: SwarmId::from("sw-1"),
            scope_id: Some(ScopeId::new("sess-live").unwrap()),
            seq: 1,
            thread_id: None,
            parent_card_id: None,
            from: "worker-1".to_owned(),
            to: Vec::new(),
            title: Some("Updated Dashboard".to_owned()),
            kind: epsilon_proto::CardKind::Artifact {
                title: "Updated Dashboard".to_owned(),
                media_type: "text/html".to_owned(),
                path: Some("out/dash.html".to_owned()),
                preview: None,
                reference: Some(epsilon_proto::FilePresentationRef::artifact(
                    epsilon_proto::ArtifactRef {
                        sha256: sha,
                        size_bytes: 512,
                        media_type: "text/html".to_owned(),
                        filename: "dash.html".to_owned(),
                        origin_peer: None,
                        preview_sha256: None,
                        preview_media_type: None,
                    },
                )),
                files: Vec::new(),
                source_session_id: None,
                source_entry_id: None,
                pinned: false,
            },
            state: epsilon_proto::CardLifecycleState::Open,
            responses: Vec::new(),
            created_at_ms: 100,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            delegated_by: None,
        };

        let env = EventEnvelope {
            scope: EventScope::Global,
            seq: 1,
            event: DaemonEvent::CardUpserted {
                scope_id: ScopeId::new("sess-live").unwrap(),
                card: Box::new(card),
            },
        };
        assert!(state.apply_event_envelope(env));
        assert!(state.inbox_cards.iter().any(|c| c.card_id == "art_live1"));
        assert_eq!(state.turn_artifacts.len(), 1);
        assert_eq!(state.turn_artifacts[0].title, "Updated Dashboard");
        assert_eq!(state.artifact_drawer.title, "Updated Dashboard");
        assert_eq!(state.artifact_drawer.tabs.len(), 1);
        assert_eq!(state.artifact_drawer.tabs[0].filename, "dash.html");
    }

    #[test]
    fn drawer_ui_events_emit_typed_rpcs_fail_closed_on_bad_uri_and_fold_responses() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // 1. Malformed URI -> fail-closed error, ZERO RPCs emitted.
        state.handle_ui_event(
            UiEvent::OpenFileRef {
                uri: "epsilon://ws/../etc/passwd".to_owned(),
                title: Some("Evil".to_owned()),
            },
            &mut transport,
        );
        assert!(state.artifact_drawer.open);
        assert!(!state.artifact_drawer.loading);
        assert!(state.artifact_drawer.error.is_some());
        assert!(transport.drain_outgoing_requests().is_empty());

        // 2. Workspace URI with no active session/project -> fail-closed error, ZERO RPCs.
        state.handle_ui_event(
            UiEvent::OpenFileRef {
                uri: "epsilon://ws/src/main.rs#L10-L20".to_owned(),
                title: None,
            },
            &mut transport,
        );
        assert!(!state.artifact_drawer.loading);
        assert!(state.artifact_drawer.error.is_some());
        assert!(transport.drain_outgoing_requests().is_empty());

        // 3. Workspace URI with active session -> emits file.read RPC and folds FileReadResponse.
        state.active_session_id = Some(SessionId::from("sess-42"));
        state.handle_ui_event(
            UiEvent::OpenFileRef {
                uri: "epsilon://ws/src/main.rs#L10-L20".to_owned(),
                title: Some("main.rs".to_owned()),
            },
            &mut transport,
        );
        assert!(state.artifact_drawer.loading);
        assert_eq!(state.artifact_drawer.tabs[0].preview_url, None);
        assert_eq!(
            state.artifact_drawer.tabs[0].download_url.as_deref(),
            Some("/api/files?root_kind=session_workspace&session_id=sess-42&path=src%2Fmain.rs")
        );
        assert_eq!(state.artifact_drawer.tabs[0].line_start, Some(10));
        assert_eq!(state.artifact_drawer.tabs[0].line_end, Some(20));

        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "file.read");

        let file_resp = FileReadResponse {
            status: LiveFileStatus::Drifted {
                current_sha256: Sha256Digest::parse(
                    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
                )
                .unwrap(),
                current_git_rev: None,
            },
            not_modified: false,
            media_type: Some("text/plain".to_owned()),
            is_binary: false,
            etag: Some("\"etag-1\"".to_owned()),
            sha256: None,
            data_b64: "Zm4gbWFpbigpIHt9Cg==".to_owned(), // "fn main() {}\n"
            offset: 0,
            total_bytes: 13,
            eof: true,
            total_lines: Some(1),
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            serde_json::to_value(file_resp).unwrap(),
        )));
        assert!(!state.artifact_drawer.loading);
        assert_eq!(state.artifact_drawer.error, None);
        assert_eq!(
            state.artifact_drawer.content_text.as_deref(),
            Some("fn main() {}\n")
        );
        assert_eq!(
            state.artifact_drawer.drift_status.as_deref(),
            Some("drifted")
        );

        // 4. OpenArtifactCard (uncached) -> emits card.show + artifact.get, folds raster image + preview mode toggle.
        state.handle_ui_event(
            UiEvent::OpenArtifactCard {
                card_id: "art_img1".to_owned(),
                scope_id: Some("sw-1".to_owned()),
                item_idx: Some(0),
            },
            &mut transport,
        );
        let art_reqs = transport.drain_outgoing_requests();
        assert_eq!(art_reqs.len(), 2);
        assert_eq!(art_reqs[0].method, "card.show");
        assert_eq!(art_reqs[1].method, "artifact.get");

        // Switch preview mode -> updates preview_url query parameter
        state.handle_ui_event(
            UiEvent::SetArtifactPreviewMode {
                mode: "interactive".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(
            state.artifact_drawer.mode,
            ArtifactPreviewMode::SandboxedInteractive
        );
        assert!(
            state.artifact_drawer.tabs[0]
                .preview_url
                .as_deref()
                .unwrap()
                .contains("?mode=interactive")
        );

        // Fold artifact.get raster PNG payload (1x1 transparent PNG)
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";
        let sha =
            Sha256Digest::parse("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff")
                .unwrap();
        let art_resp = ArtifactReadResponse {
            sha256: sha.clone(),
            meta: epsilon_proto::ArtifactBlobMeta {
                sha256: sha,
                size_bytes: 67,
                declared_media_type: "image/png".to_owned(),
                detected_media_type: "image/png".to_owned(),
                filename: "pixel.png".to_owned(),
                created_at_ms: 1,
                retention: Default::default(),
                provenance: Default::default(),
                chunk_hashes: Vec::new(),
                preview_sha256: None,
                preview_media_type: None,
                labels: BTreeMap::new(),
            },
            data_b64: png_b64.to_owned(),
            offset: 0,
            total_bytes: 67,
            eof: true,
            total_lines: None,
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            art_reqs[1].id.clone(),
            serde_json::to_value(art_resp).unwrap(),
        )));
        assert!(!state.artifact_drawer.loading);
        assert!(
            state
                .artifact_drawer
                .content_data_uri
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/png;base64,"))
        );

        // 5. SelectArtifactTab + CloseArtifactDrawer + SetBoardArtifactFilter
        state.artifact_drawer.tabs.push(ArtifactTabItem {
            title: "second.md".to_owned(),
            filename: "second.md".to_owned(),
            media_type: "text/markdown".to_owned(),
            ..Default::default()
        });
        state.handle_ui_event(UiEvent::SelectArtifactTab { index: 1 }, &mut transport);
        assert_eq!(state.artifact_drawer.active_tab, 1);
        assert!(state.artifact_drawer.loading);
        assert_eq!(state.artifact_drawer.content_data_uri, None);
        let tab_reqs = transport.drain_outgoing_requests();
        assert_eq!(tab_reqs.len(), 1);
        assert_eq!(tab_reqs[0].method, "artifact.get");

        state.handle_ui_event(
            UiEvent::SetBoardArtifactFilter {
                filter: "artifacts".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.board_artifact_filter, ArtifactBoardFilter::Artifacts);

        state.handle_ui_event(UiEvent::CloseArtifactDrawer, &mut transport);
        assert!(!state.artifact_drawer.open);
        assert!(!state.artifact_drawer.loading);
    }

    #[test]
    fn uncached_multifile_artifact_uri_preserves_target_item_index_and_rejects_stale_responses() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.active_session_id = Some(SessionId::from("sess-race"));

        // 1. Open uncached multi-file bundle at 1-based index `/2` (tab 1)
        state.handle_ui_event(
            UiEvent::OpenFileRef {
                uri: "epsilon://artifact/art_bundle01/2?scope=swarm-1#L5-L9".to_owned(),
                title: None,
            },
            &mut transport,
        );
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].method, "card.show");
        assert_eq!(reqs[1].method, "artifact.get");
        assert_eq!(
            reqs[1].params["item_idx"].as_u64(),
            Some(2),
            "uncached /2 URI must request item_idx=2, not 1"
        );

        // card.show returns 2-file bundle including a Live entry with explicit media_type
        let sha1 = "1111111111111111111111111111111111111111111111111111111111111111";
        let sha2 = "2222222222222222222222222222222222222222222222222222222222222222";
        let show_payload = json!({
            "card": {
                "card_id": "art_bundle01",
                "swarm_id": "swarm-1",
                "from": "agent",
                "title": "Build Bundle",
                "status": "open",
                "created_at_ms": 10,
                "updated_at_ms": 10,
                "kind": {
                    "kind": "artifact",
                    "artifact_kind": "text/plain",
                    "preview": "bundle",
                    "files": [
                        {
                            "title": "Makefile",
                            "media_type": "text/x-makefile",
                            "reference": {
                                "ref_kind": "live",
                                "file": {
                                    "root": { "root_kind": "project", "slug": "demo" },
                                    "rel_path": "Makefile"
                                }
                            }
                        },
                        {
                            "title": "report.md",
                            "media_type": "text/markdown",
                            "reference": {
                                "ref_kind": "artifact",
                                "artifact": {
                                    "sha256": sha2,
                                    "size_bytes": 12,
                                    "media_type": "text/markdown",
                                    "filename": "report.md"
                                }
                            }
                        }
                    ]
                }
            }
        });
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            show_payload,
        )));
        assert_eq!(state.artifact_drawer.tabs.len(), 2);
        assert_eq!(
            state.artifact_drawer.active_tab, 1,
            "drawer must activate requested tab 1 after card.show"
        );
        assert_eq!(
            state.artifact_drawer.tabs[0].media_type, "text/x-makefile",
            "PresentedFile::media_type must be preserved for Live references"
        );
        assert_eq!(state.artifact_drawer.tabs[1].line_start, Some(5));
        assert_eq!(state.artifact_drawer.tabs[1].line_end, Some(9));

        // artifact.get for item 2 completes cleanly into tab 1
        let item2_resp = ArtifactReadResponse {
            sha256: Sha256Digest::parse(sha2).unwrap(),
            meta: epsilon_proto::ArtifactBlobMeta {
                sha256: Sha256Digest::parse(sha2).unwrap(),
                size_bytes: 12,
                declared_media_type: "text/markdown".to_owned(),
                detected_media_type: "text/markdown".to_owned(),
                filename: "report.md".to_owned(),
                created_at_ms: 1,
                retention: Default::default(),
                provenance: Default::default(),
                chunk_hashes: Vec::new(),
                preview_sha256: None,
                preview_media_type: None,
                labels: BTreeMap::new(),
            },
            data_b64: crate::sanitize::encode_base64(b"# Report Item 2"),
            offset: 0,
            total_bytes: 15,
            eof: true,
            total_lines: Some(1),
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[1].id.clone(),
            serde_json::to_value(item2_resp).unwrap(),
        )));
        assert_eq!(
            state.artifact_drawer.content_text.as_deref(),
            Some("# Report Item 2")
        );

        // 2. Stale file.read race: open same rel_path at old rev, then reopen at HEAD;
        //    stale old-rev response & error must NOT overwrite HEAD content.
        let old_rev = sha1;
        state.handle_ui_event(
            UiEvent::OpenFileRef {
                uri: format!("epsilon://ws/src/lib.rs?rev={old_rev}"),
                title: None,
            },
            &mut transport,
        );
        let stale_req = transport.drain_outgoing_requests().pop().unwrap();

        state.handle_ui_event(
            UiEvent::OpenFileRef {
                uri: "epsilon://ws/src/lib.rs".to_owned(),
                title: None,
            },
            &mut transport,
        );
        let fresh_req = transport.drain_outgoing_requests().pop().unwrap();

        let fresh_resp = FileReadResponse {
            status: LiveFileStatus::Fresh,
            not_modified: false,
            media_type: Some("text/x-rust".to_owned()),
            is_binary: false,
            etag: None,
            sha256: None,
            data_b64: crate::sanitize::encode_base64(b"// HEAD content"),
            offset: 0,
            total_bytes: 15,
            eof: true,
            total_lines: Some(1),
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            fresh_req.id.clone(),
            serde_json::to_value(fresh_resp).unwrap(),
        )));
        assert_eq!(
            state.artifact_drawer.content_text.as_deref(),
            Some("// HEAD content")
        );

        // Late arrival of stale old-rev response must be ignored!
        let stale_resp = FileReadResponse {
            status: LiveFileStatus::HistoricalGit {
                resolved_git_rev: old_rev.to_owned(),
            },
            not_modified: false,
            media_type: Some("text/x-rust".to_owned()),
            is_binary: false,
            etag: None,
            sha256: None,
            data_b64: crate::sanitize::encode_base64(b"// STALE old rev"),
            offset: 0,
            total_bytes: 16,
            eof: true,
            total_lines: Some(1),
        };
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            stale_req.id.clone(),
            serde_json::to_value(stale_resp).unwrap(),
        )));
        assert_eq!(
            state.artifact_drawer.content_text.as_deref(),
            Some("// HEAD content"),
            "stale file.read response must not overwrite newer drawer request"
        );
        assert_eq!(state.artifact_drawer.drift_status, None);
    }

    fn pending_cos_bootstrap() -> (WebUiState, QueueTransport, RpcId, RpcId) {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.bootstrap(&mut transport);
        let status = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "user_agent.status")
            .unwrap()
            .id;
        for (text, mode) in [("First", PromptMode::Normal), ("Second", PromptMode::Steer)] {
            state.handle_ui_event(
                UiEvent::SubmitPrompt {
                    text: text.to_owned(),
                    mode,
                },
                &mut transport,
            );
        }
        let requests = transport.drain_outgoing_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "user_agent.init");
        assert_eq!(state.pending_cos_prompts.len(), 2);
        state.take_dirty_mask();
        (state, transport, status, requests[0].id.clone())
    }

    fn cos_record() -> Value {
        json!({"user_agent": UserAgentRecord {
            session_id: SessionId::from("cos-live"),
            placement: epsilon_proto::UserAgentPlacement::Pinned {server_id: "local".to_owned()},
            epoch: 1,
            home_dir: "/work/cos".to_owned(),
            model: ModelConfig::new(DEFAULT_MODEL_NAME),
            created_at_ms: 1,
            updated_at_ms: 1,
        }})
    }

    fn cos_already_initialized(id: RpcId) -> RpcResponse {
        RpcResponse::err(
            id,
            RpcError::new(
                -32010,
                "CoS 'mesh' is already initialized; use migrate to change home server",
            ),
        )
    }

    fn assert_queued_cos_sends(requests: &[RpcRequest]) {
        assert_eq!(requests.len(), 2, "{requests:?}");
        for (req, (text, mode)) in requests
            .iter()
            .zip([("First", "normal"), ("Second", "steer")])
        {
            assert_eq!(req.method, "session.prompt");
            assert_eq!(req.params["session_id"], "cos-live");
            assert_eq!(req.params["mode"], mode);
            assert_eq!(req.params["text"], text);
        }
    }

    #[test]
    fn cos_bootstrap_routes_prompts_once_in_either_reply_order() {
        let (initial, _, status, init) = pending_cos_bootstrap();
        let null = RpcResponse::ok(status.clone(), json!({"user_agent": null}));
        let existing = RpcResponse::ok(status.clone(), cos_record());
        let created = RpcResponse::ok(init.clone(), cos_record());
        let conflict = cos_already_initialized(init);
        for (early, binding, late) in [
            (Some(null.clone()), created.clone(), None),
            (Some(conflict.clone()), existing.clone(), None),
            (None, existing.clone(), Some(created.clone())),
            (None, existing.clone(), Some(conflict)),
            (None, created.clone(), Some(null)),
            (None, created, Some(existing)),
        ] {
            let mut state = initial.clone();
            let mut transport = QueueTransport::default();
            if let Some(reply) = early {
                state.apply_rpc_response(reply);
                state.flush_followups(&mut transport);
                assert!(transport.drain_outgoing_requests().is_empty());
                assert_eq!(state.pending_cos_prompts.len(), 2);
                state.take_dirty_mask();
            }
            state.apply_rpc_response(binding);
            state.flush_followups(&mut transport);
            let outgoing = transport.drain_outgoing_requests();
            assert_eq!(outgoing.len(), 4, "{outgoing:?}");
            assert_eq!(outgoing[0].method, "session.open");
            assert_eq!(outgoing[0].params["session_id"], "cos-live");
            assert_eq!(outgoing[1].method, "events.subscribe");
            assert_queued_cos_sends(&outgoing[2..]);
            assert!(state.pending_cos_prompts.is_empty());
            let mask = state.take_dirty_mask();
            for region in [DIRTY_SIDEBAR, DIRTY_WORKSPACE, DIRTY_HEADER, DIRTY_COMPOSER] {
                assert_ne!(mask & region, 0);
            }

            let sid = SessionId::from("cos-live");
            for (seq, event) in [
                (
                    1,
                    DaemonEvent::TurnStarted {
                        session_id: sid.clone(),
                        turn_entry_id: None,
                    },
                ),
                (
                    2,
                    DaemonEvent::TurnTextDelta {
                        session_id: sid.clone(),
                        delta: "Live reply".to_owned(),
                    },
                ),
            ] {
                state.apply_event_envelope(EventEnvelope {
                    seq,
                    scope: EventScope::Session(sid.clone()),
                    event,
                });
            }
            assert_eq!(state.session_state, SessionState::Streaming);
            let live = state.transcript.clone();
            assert_eq!(live.len(), 1);
            if let Some(reply) = late {
                state.apply_rpc_response(reply);
                state.flush_followups(&mut transport);
                assert!(transport.drain_outgoing_requests().is_empty());
            }
            assert!(state.is_user_agent_session(&sid));
            assert_eq!(state.active_session_id.as_ref(), Some(&sid));
            assert_eq!(state.session_state, SessionState::Streaming);
            assert_eq!(state.transcript, live);
            assert!(state.status_banner.is_none());
            for text in ["Third", "Fourth"] {
                state.handle_ui_event(
                    UiEvent::SubmitPrompt {
                        text: text.to_owned(),
                        mode: PromptMode::Normal,
                    },
                    &mut transport,
                );
                let sent = transport.drain_outgoing_requests();
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].method, "session.prompt");
                assert_eq!(sent[0].params["session_id"], "cos-live");
                assert_eq!(sent[0].params["text"], text);
                assert_eq!(sent[0].params["mode"], "follow_up");
            }
        }
    }

    #[test]
    fn cos_bootstrap_old_connection_cannot_claim_a_new_prompt() {
        for close in [
            ConnectionStatus::Reconnecting { attempt: 1 },
            ConnectionStatus::Disconnected {
                reason: "closed".to_owned(),
            },
        ] {
            let (mut state, mut transport, status, init) = pending_cos_bootstrap();
            state.handle_ui_event(UiEvent::ConnectionChanged { status: close }, &mut transport);
            assert!(state.pending_cos_prompts.is_empty());
            assert!(!state.has_in_flight_user_agent_init());
            state.handle_ui_event(
                UiEvent::ConnectionChanged {
                    status: ConnectionStatus::Connected,
                },
                &mut transport,
            );
            let reconnect = transport.drain_outgoing_requests();
            assert!(
                !reconnect
                    .iter()
                    .any(|r| matches!(r.method.as_str(), "session.prompt" | "user_agent.init"))
            );
            let lookup = reconnect
                .iter()
                .find(|r| r.method == "user_agent.status")
                .unwrap();
            assert_ne!(lookup.id, status);
            state.handle_ui_event(
                UiEvent::SubmitPrompt {
                    text: "After reconnect".to_owned(),
                    mode: PromptMode::Normal,
                },
                &mut transport,
            );
            let fresh = transport.drain_outgoing_requests();
            assert_eq!(fresh.len(), 1);
            assert_eq!(fresh[0].method, "user_agent.init");
            for old in [status, init] {
                state.apply_rpc_response(RpcResponse::ok(old, cos_record()));
                state.flush_followups(&mut transport);
                assert!(transport.drain_outgoing_requests().is_empty());
                assert!(state.user_agent.is_none());
                assert_eq!(state.pending_cos_prompts.len(), 1);
            }
            let mut current = cos_record();
            current["user_agent"]["session_id"] = json!("fresh");
            let existing = RpcResponse::ok(lookup.id.clone(), current.clone());
            let conflict = cos_already_initialized(fresh[0].id.clone());
            for replies in [
                [conflict.clone(), existing.clone()],
                [existing, conflict],
                [
                    RpcResponse::ok(lookup.id.clone(), json!({"user_agent":null})),
                    RpcResponse::ok(fresh[0].id.clone(), current),
                ],
            ] {
                let mut connected = state.clone();
                for response in replies {
                    connected.apply_rpc_response(response);
                    connected.flush_followups(&mut transport);
                }
                let sent = transport.drain_outgoing_requests();
                assert_eq!(sent.len(), 3);
                assert_eq!(sent[0].method, "session.open");
                assert_eq!(sent[1].method, "events.subscribe");
                assert_eq!(sent[2].method, "session.prompt");
                assert_eq!(sent[2].params["session_id"], "fresh");
                assert_eq!(sent[2].params["text"], "After reconnect");
                assert!(connected.pending_cos_prompts.is_empty());
            }
        }
    }

    #[test]
    fn cos_bootstrap_pinned_loading_never_clears_a_newer_chat_or_survives_disconnect() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.hydrate_session(test_meta("a", None), SessionState::Idle, vec![], 0);
        state.handle_ui_event(UiEvent::OpenUserAgent, &mut transport);
        let init = transport.drain_outgoing_requests().remove(0);
        assert!(state.pinned_session_loading());
        let mut disconnected = state.clone();
        disconnected.handle_ui_event(
            UiEvent::ConnectionChanged {
                status: ConnectionStatus::Reconnecting { attempt: 1 },
            },
            &mut transport,
        );
        assert!(!disconnected.session_loading);
        assert!(disconnected.pending_session_title.is_none());
        assert_eq!(disconnected.active_session_id, Some(SessionId::from("a")));
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "b".to_owned(),
            },
            &mut transport,
        );
        transport.drain_outgoing_requests();
        assert!(state.session_loading);
        assert!(!state.pinned_session_loading());
        let title = state.pending_session_title.clone();
        for response in [
            RpcResponse::ok(init.id.clone(), cos_record()),
            RpcResponse::ok(init.id.clone(), json!({"user_agent":null})),
            RpcResponse::err(
                init.id.clone(),
                RpcError::new(RpcError::INTERNAL_ERROR, "failed"),
            ),
        ] {
            let mut selected = state.clone();
            selected.apply_rpc_response(response);
            selected.flush_followups(&mut transport);
            assert!(transport.drain_outgoing_requests().is_empty());
            assert_eq!(selected.active_session_id, Some(SessionId::from("b")));
            assert!(selected.session_loading);
            assert_eq!(selected.pending_session_title, title);
        }
    }

    #[test]
    fn cos_bootstrap_preserves_explicit_navigation_before_or_between_replies() {
        let (initial, _, status, init) = pending_cos_bootstrap();
        for first in [status.clone(), init.clone()] {
            let second = if first == status {
                init.clone()
            } else {
                status.clone()
            };
            for navigate_before_binding in [true, false] {
                for nav in [
                    UiEvent::OpenSession {
                        session_id: "other".to_owned(),
                    },
                    UiEvent::OpenInbox,
                ] {
                    let mut state = initial.clone();
                    let mut transport = QueueTransport::default();
                    let respond = |s: &mut WebUiState, t: &mut QueueTransport, id: &RpcId| {
                        s.apply_rpc_response(RpcResponse::ok(id.clone(), cos_record()));
                        s.flush_followups(t);
                        t.drain_outgoing_requests()
                    };
                    if !navigate_before_binding {
                        let sent = respond(&mut state, &mut transport, &first);
                        assert_queued_cos_sends(&sent[2..]);
                    }
                    state.handle_ui_event(nav, &mut transport);
                    transport.drain_outgoing_requests();
                    state.composer_text = "A different draft".to_owned();
                    let selected = state.active_session_id.clone();
                    let view = state.active_view;
                    let loading = state.session_loading;
                    if navigate_before_binding {
                        let sent = respond(&mut state, &mut transport, &first);
                        assert_queued_cos_sends(&sent);
                    }
                    assert!(respond(&mut state, &mut transport, &second).is_empty());
                    assert!(state.is_user_agent_session(&SessionId::from("cos-live")));
                    assert_eq!(state.active_session_id, selected);
                    assert_eq!(state.active_view, view);
                    assert_eq!(state.session_loading, loading);
                    assert_eq!(state.composer_text, "A different draft");
                }
            }
        }
    }

    #[test]
    fn bounded_snapshot_catchup_preserves_pagination_and_loads_older_entries_cleanly() {
        let sid_active = SessionId::from("sess-bounded-active");
        let sid_cached = SessionId::from("sess-bounded-cached");
        let make_meta = |sid: &SessionId, title: &str| SessionMeta {
            session_id: sid.clone(),
            project_key: "proj-test".to_owned(),
            workspace_path: "/tmp/ws".to_owned(),
            created_at_ms: 1000,
            title: Some(title.to_owned()),
            model: ModelConfig::new("gemini-2.5-pro"),
            head_id: None,
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        };
        let make_user = |id: &str, parent: Option<&str>, text: &str, ts: u64| SessionEntry {
            id: EntryId::from(id),
            parent_id: parent.map(EntryId::from),
            ts_ms: ts,
            kind: EntryKind::UserMessage {
                text: text.to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        };

        let meta_active = make_meta(&sid_active, "Active Bounded CoS");
        let e1 = SessionEntry {
            id: EntryId::from("e1"),
            parent_id: None,
            ts_ms: 1000,
            kind: EntryKind::SessionMeta(meta_active.clone()),
            idempotency_key: None,
        };
        let e2 = make_user("e2", Some("e1"), "older msg 1", 1001);
        let e3 = make_user("e3", Some("e2"), "older msg 2", 1002);
        let e4 = make_user("e4", Some("e3"), "recent msg 1", 1003);
        let e5 = make_user("e5", Some("e4"), "recent msg 2", 1004);

        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // 1. Active session receives a byte-bounded SnapshotCatchUp (only [e4, e5] out of 5).
        let catchup_env = EventEnvelope {
            seq: 80,
            scope: EventScope::Session(sid_active.clone()),
            event: DaemonEvent::SnapshotCatchUp {
                scope: EventScope::Session(sid_active.clone()),
                latest_seq: 80,
                snapshot: json!({
                    "found": true,
                    "session": {
                        "session_id": sid_active.as_str(),
                        "project_key": "proj-test",
                        "workspace_path": "/tmp/ws",
                        "session_path": "/tmp/ws/sess.jsonl",
                        "title": "Active Bounded CoS",
                        "model": ModelConfig::new("gemini-2.5-pro"),
                        "state": "idle",
                        "head_id": "e5",
                        "created_at_ms": 1000,
                        "entries_count": 5
                    },
                    "meta": meta_active,
                    "entries": [e4.clone(), e5.clone()],
                    "active_branch_ids": ["e4", "e5"],
                    "total_entries": 5,
                    "returned_entries": 2,
                    "has_more": true,
                    "next_before_id": "e4",
                    "truncated_by_bytes": true,
                    "latest_seq": 80,
                }),
            },
        };
        assert!(state.apply_event_envelope(catchup_env));
        assert_eq!(state.active_session_id.as_ref(), Some(&sid_active));
        assert_eq!(
            state.session_meta.as_ref().and_then(|m| m.title.as_deref()),
            Some("Active Bounded CoS")
        );
        assert!(state.has_older_entries);
        assert_eq!(state.oldest_entry_id, Some(EntryId::from("e4")));
        assert_eq!(state.session_total_entries, 5);
        assert_eq!(
            state
                .tree_entries
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            vec!["e4", "e5"]
        );

        // 2. Trigger `UiEvent::LoadOlderEntries` and verify the outgoing `session.open` cursor.
        state.handle_ui_event(UiEvent::LoadOlderEntries, &mut transport);
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "session.open");
        assert_eq!(reqs[0].params["before_entry_id"], json!("e4"));
        assert_eq!(reqs[0].params["include_active_branch"], json!(false));

        // 3. Apply older page response -> exact chronological order [e1, e2, e3, e4, e5], zero dups.
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            json!({
                "entries": [e1, e2, e3],
                "returned_entries": 3,
                "total_entries": 5,
                "has_more": false,
                "truncated_by_bytes": false,
            }),
        )));
        assert!(!state.has_older_entries);
        assert_eq!(state.oldest_entry_id, None);
        assert_eq!(
            state
                .tree_entries
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            vec!["e1", "e2", "e3", "e4", "e5"]
        );

        // 4. Inactive (cached) session receives a bounded SnapshotCatchUp after daemon restart
        //    (latest_seq resets downward from 200 -> 12 and window is smaller than prior cache).
        let meta_cached = make_meta(&sid_cached, "Cached Bounded Session");
        let c4 = make_user("c4", Some("c3"), "cached tail 1", 3003);
        let c5 = make_user("c5", Some("c4"), "cached tail 2", 3004);
        state.cache_session_open_payload(
            sid_cached.clone(),
            &json!({
                "found": true,
                "meta": meta_cached,
                "entries": [
                    make_user("c1", None, "old 1", 3000),
                    make_user("c2", Some("c1"), "old 2", 3001),
                    make_user("c3", Some("c2"), "old 3", 3002),
                ],
                "state": "idle",
                "total_entries": 3,
                "has_more": false,
                "latest_seq": 200,
            }),
            None,
        );
        let inactive_catchup = EventEnvelope {
            seq: 12,
            scope: EventScope::Session(sid_cached.clone()),
            event: DaemonEvent::SnapshotCatchUp {
                scope: EventScope::Session(sid_cached.clone()),
                latest_seq: 12,
                snapshot: json!({
                    "found": true,
                    "meta": meta_cached,
                    "entries": [c4, c5],
                    "active_branch_ids": ["c4", "c5"],
                    "state": "idle",
                    "total_entries": 5,
                    "returned_entries": 2,
                    "has_more": true,
                    "next_before_id": "c4",
                    "truncated_by_bytes": true,
                    "latest_seq": 12,
                }),
            },
        };
        assert!(state.apply_event_envelope(inactive_catchup));
        let cached = state
            .session_cache
            .get(&sid_cached)
            .expect("cached session updated by bounded SnapshotCatchUp");
        assert_eq!(cached.latest_seq, 12);
        assert!(cached.has_older_entries);
        assert_eq!(cached.oldest_entry_id, Some(EntryId::from("c4")));
        assert_eq!(cached.total_entries, 5);
        assert_eq!(
            cached
                .tree_entries
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            vec!["c4", "c5"]
        );
    }

    #[test]
    fn calm_redesign_open_swarm_async_coordinator_chat_preserves_board_mentions_and_keeps_swarm_collapsed()
     {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        assert_eq!(state.swarm_tab, SwarmTab::Chat);
        assert_eq!(state.sidebar_filter_mode, SidebarFilterMode::All);

        let sw_id = SwarmId::from("sw-cold");
        let sw_key = SwarmKey::local(sw_id.clone());
        state.swarms.push(WebSwarmSummary {
            swarm_id: sw_id.clone(),
            title: "Cold Swarm".to_owned(),
            member_count: 2,
            project: None,
            host_peer: None,
        });
        state
            .unread_mentions_by_swarm
            .entry(sw_key.clone())
            .or_default()
            .insert("user".to_owned(), 3);

        // Swarm starts collapsed by default
        assert!(state.is_swarm_collapsed(&sw_key));

        // Clicking a Swarm before roster loads: lands on Chat tab, preserves Board mentions,
        // keeps swarm collapsed, and fetches swarm.status.
        state.handle_ui_event(
            UiEvent::OpenSwarm {
                swarm_id: "sw-cold".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Transcript);
        assert_eq!(state.swarm_tab, SwarmTab::Chat);
        assert!(state.is_swarm_collapsed(&sw_key));
        assert!(state.session_loading);
        assert_eq!(
            state
                .unread_mentions_by_swarm
                .get(&sw_key)
                .and_then(|m| m.get("user"))
                .copied(),
            Some(3),
            "opening coordinator chat must preserve Board unread mention badge"
        );

        let reqs = transport.drain_outgoing_requests();
        let status_id = reqs
            .iter()
            .find(|r| r.method == "swarm.status")
            .expect("OpenSwarm emits swarm.status")
            .id
            .clone();

        // Deliver swarm.status roster -> automatically opens `coordinator` chat via followup!
        let roster = test_roster(
            "sw-cold",
            &[
                ("coordinator", "sess-cold-coord", MemberState::Waiting),
                ("maker-1", "sess-cold-maker", MemberState::Working),
            ],
        );
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            status_id,
            json!({ "roster": roster }),
        )));
        state.flush_followups(&mut transport);

        assert_eq!(
            state.active_session_id,
            Some(SessionId::from("sess-cold-coord"))
        );
        assert_eq!(state.selected_swarm_member.as_deref(), Some("coordinator"));
        let followups = transport.drain_outgoing_requests();
        assert!(
            followups
                .iter()
                .any(|r| r.method == "session.open" && r.params["session_id"] == "sess-cold-coord"),
            "roster arrival must open coordinator session automatically"
        );

        // Switching to Board tab clears unread mentions for the swarm
        state.handle_ui_event(
            UiEvent::SwitchSwarmTab {
                tab: SwarmTab::Board,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Swarm);
        assert_eq!(state.swarm_tab, SwarmTab::Board);
        assert!(!state.unread_mentions_by_swarm.contains_key(&sw_key));
    }

    #[test]
    fn calm_redesign_toggle_swarm_group_expands_and_fetches_missing_roster_without_hijacking_active_swarm()
     {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        let active_key = SwarmKey::local(SwarmId::from("sw-active"));
        let other_key = SwarmKey::local(SwarmId::from("sw-other"));
        state.hydrate_swarm(
            test_roster(
                "sw-active",
                &[("coordinator", "sess-act-c", MemberState::Working)],
            ),
            vec![],
            1,
        );
        state.swarms.push(WebSwarmSummary {
            swarm_id: SwarmId::from("sw-other"),
            title: "Other Swarm".to_owned(),
            member_count: 3,
            project: None,
            host_peer: None,
        });

        assert!(state.is_swarm_collapsed(&active_key));
        assert!(state.is_swarm_collapsed(&other_key));

        // Expanding `sw-other` (missing roster) expands it and dispatches lightweight `swarm.status`
        state.handle_ui_event(
            UiEvent::ToggleSwarmGroup {
                swarm_id: "sw-other".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert!(!state.is_swarm_collapsed(&other_key));
        assert!(state.is_swarm_collapsed(&active_key));
        let reqs = transport.drain_outgoing_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "swarm.status");
        assert_eq!(reqs[0].params["swarm_id"], "sw-other");

        // Response caches `sw-other` roster WITHOUT hijacking `active_swarm_id`!
        let other_roster = test_roster(
            "sw-other",
            &[
                ("coordinator", "sess-oth-c", MemberState::Waiting),
                ("worker-1", "sess-oth-w1", MemberState::Working),
                ("worker-2", "sess-oth-w2", MemberState::Stopped),
            ],
        );
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            reqs[0].id.clone(),
            json!({ "roster": other_roster }),
        )));
        assert_eq!(state.active_swarm_id, Some(SwarmId::from("sw-active")));
        assert!(state.swarm_rosters.contains_key(&other_key));

        // Clicking chevron again collapses `sw-other` without extra RPCs
        state.handle_ui_event(
            UiEvent::ToggleSwarmGroup {
                swarm_id: "sw-other".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert!(state.is_swarm_collapsed(&other_key));
        assert!(transport.drain_outgoing_requests().is_empty());
    }

    #[test]
    fn calm_redesign_partition_keeps_working_selected_and_blocking_attention_with_ancestors() {
        assert!(is_member_active(MemberState::Working));
        assert!(!is_member_active(MemberState::Waiting));
        assert!(!is_member_active(MemberState::Stopped));
        assert!(!is_member_active(MemberState::Killed));

        assert!(is_session_active(SessionState::Streaming));
        assert!(is_session_active(SessionState::RunningTool));
        assert!(is_session_active(SessionState::Compacting));
        assert!(!is_session_active(SessionState::Waiting));
        assert!(!is_session_active(SessionState::Idle));

        let mut state = WebUiState::new();
        let sw_id = SwarmId::from("sw-attn");
        let sw_key = SwarmKey::local(sw_id.clone());

        let mk = |name: &str, sid: &str, st: MemberState, parent: Option<&str>| SwarmMember {
            name: name.to_owned(),
            session_id: SessionId::from(sid),
            model: ModelConfig::new("gemini-4-neon"),
            state: st,
            workspace_mode: WorkspaceMode::Inherit,
            workspace_path: "/tmp".to_owned(),
            branch: None,
            parent: parent.map(str::to_owned),
            spawned_by: parent.map(str::to_owned),
            depth: 0,
            last_board_seq: 0,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        };

        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            mk("coordinator", "s-coord", MemberState::Waiting, None),
        );
        members.insert(
            "dir-waiting".to_owned(),
            mk(
                "dir-waiting",
                "s-dir",
                MemberState::Waiting,
                Some("coordinator"),
            ),
        );
        members.insert(
            "w-working".to_owned(),
            mk(
                "w-working",
                "s-work",
                MemberState::Working,
                Some("coordinator"),
            ),
        );
        members.insert(
            "w-selected".to_owned(),
            mk(
                "w-selected",
                "s-sel",
                MemberState::Stopped,
                Some("coordinator"),
            ),
        );
        members.insert(
            "w-question".to_owned(),
            mk(
                "w-question",
                "s-q",
                MemberState::Waiting,
                Some("dir-waiting"),
            ),
        );
        members.insert(
            "w-card".to_owned(),
            mk(
                "w-card",
                "s-card",
                MemberState::Waiting,
                Some("coordinator"),
            ),
        );
        members.insert(
            "w-snoozed".to_owned(),
            mk(
                "w-snoozed",
                "s-snz",
                MemberState::Waiting,
                Some("coordinator"),
            ),
        );
        members.insert(
            "w-idle".to_owned(),
            mk(
                "w-idle",
                "s-idle",
                MemberState::Waiting,
                Some("coordinator"),
            ),
        );

        let roster = SwarmRoster {
            swarm_id: sw_id.clone(),
            title: "Attention Test".to_owned(),
            base_repo_path: "/tmp".to_owned(),
            project: None,
            created_at_ms: 1,
            stall_timeout_ms: None,
            archived: false,
            archived_at_ms: None,
            members,
        };
        state.active_session_id = Some(SessionId::from("s-sel"));
        state.inbox_projection.items.push(InboxProjectionItem {
            id: "q-open".to_owned(),
            tier: InboxTier::Questions,
            swarm_id: Some(sw_id.clone()),
            from: Some("w-question".to_owned()),
            status: "open".to_owned(),
            ..InboxProjectionItem::default()
        });
        state.inbox_projection.items.push(InboxProjectionItem {
            id: "q-snoozed".to_owned(),
            tier: InboxTier::Snoozed,
            swarm_id: Some(sw_id.clone()),
            from: Some("w-snoozed".to_owned()),
            status: "snoozed".to_owned(),
            ..InboxProjectionItem::default()
        });
        state.inbox_cards.push(WebCardView {
            card_id: "card-open".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: Some(sw_id),
            peer_id: None,
            node_label: None,
            author: "w-card".to_owned(),
            delegated_by: None,
            title: "Need decision".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Alert {
                severity: "warning".to_owned(),
                message: "Blocked".to_owned(),
            },
            response_summary: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        });

        let rows = state.build_swarm_tree_rows_for_key(&sw_key, &roster);
        // Coordinator MUST NOT be emitted; direct children are at depth 0, w-question at depth 1
        assert!(!rows.iter().any(|r| r.name == "coordinator"));
        assert_eq!(
            rows.iter().find(|r| r.name == "dir-waiting").unwrap().depth,
            0
        );
        assert_eq!(
            rows.iter().find(|r| r.name == "w-question").unwrap().depth,
            1
        );

        let (visible, hidden) = state.partition_swarm_tree_rows_for_key(&sw_key, &rows);
        let vis_names: Vec<&str> = visible.iter().map(|r| r.name.as_str()).collect();
        let hid_names: Vec<&str> = hidden.iter().map(|r| r.name.as_str()).collect();

        // Kept: w-working (Working), dir-waiting (ancestor of w-question), w-question (open inbox projection),
        //       w-card (open inbox card), w-selected (active_session_id)
        assert!(vis_names.contains(&"w-working"));
        assert!(vis_names.contains(&"dir-waiting"));
        assert!(vis_names.contains(&"w-question"));
        assert!(vis_names.contains(&"w-card"));
        assert!(vis_names.contains(&"w-selected"));

        // Hidden: w-snoozed (snoozed only) + w-idle (plain Waiting)
        assert_eq!(hid_names, vec!["w-idle", "w-snoozed"]);
    }

    #[test]
    fn calm_redesign_quiet_rpc_and_turn_errors_route_to_diagnostics_not_banner() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // 1. Trigger a normal RPC and fail it -> logged to Diagnostics, NO status_banner!
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-err".to_owned(),
            },
            &mut transport,
        );
        let open_id = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "session.open")
            .unwrap()
            .id;
        state.dirty_mask = DIRTY_NONE;
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            open_id,
            RpcError {
                code: -32000,
                message: "daemon internal hiccup".to_owned(),
                data: None,
            },
        )));
        assert!(
            state.status_banner.is_none(),
            "internal RPC error must NOT show noisy status_banner"
        );
        assert_eq!(state.recent_rpc_errors.len(), 1);
        assert_eq!(state.recent_rpc_errors[0].code, Some(-32000));
        assert_ne!(state.dirty_mask & DIRTY_DIAGNOSTICS, 0);
        assert_ne!(state.dirty_mask & DIRTY_SIDEBAR, 0);

        // 2. TurnError -> keeps WebTranscriptItem::TurnError AND logs to Diagnostics, NO status_banner!
        state.active_session_id = Some(SessionId::from("sess-err"));
        state.dirty_mask = DIRTY_NONE;
        state.apply_event_envelope(EventEnvelope {
            seq: 1,
            scope: EventScope::Session(SessionId::from("sess-err")),
            event: DaemonEvent::TurnError {
                session_id: SessionId::from("sess-err"),
                message: "provider timeout".to_owned(),
            },
        });
        assert!(
            state.status_banner.is_none(),
            "TurnError must NOT duplicate into status_banner"
        );
        assert_eq!(state.recent_rpc_errors.len(), 2);
        assert_eq!(state.recent_rpc_errors[1].source, "turn.error");
        assert!(state.transcript.iter().any(|item| matches!(
            item,
            WebTranscriptItem::TurnError { message } if message == "provider timeout"
        )));
        assert_ne!(state.dirty_mask & DIRTY_DIAGNOSTICS, 0);
        assert_ne!(state.dirty_mask & DIRTY_SIDEBAR, 0);
    }

    #[test]
    fn calm_redesign_nodes_modal_and_project_scoped_create_swarm_and_session() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.connection = ConnectionStatus::Connected;
        state.projects.push(
            serde_json::from_value(json!({
                "slug": "epsilon",
                "title": "Epsilon Core",
                "repo_path": "/srv/epsilon",
                "created_at_ms": 1,
                "updated_at_ms": 1
            }))
            .expect("project record"),
        );

        // 1. ActiveModal::Nodes triggers lightweight refresh when connected & switches cleanly to/from PairMobile
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::Nodes,
                project: None,
            },
            &mut transport,
        );
        assert_eq!(state.active_modal, ActiveModal::Nodes);
        assert_eq!(state.active_modal_slug(), "nodes");
        let node_reqs = transport.drain_outgoing_requests();
        assert!(
            node_reqs
                .iter()
                .any(|r| r.method == "mesh.gateway.snapshot")
        );
        assert!(node_reqs.iter().any(|r| r.method == "mesh.status"));

        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::PairMobile,
                project: None,
            },
            &mut transport,
        );
        assert_eq!(state.active_modal, ActiveModal::PairMobile);
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::Nodes,
                project: None,
            },
            &mut transport,
        );
        assert_eq!(state.active_modal, ActiveModal::Nodes);
        let _ = transport.drain_outgoing_requests();

        // 2. Project-scoped New Swarm modal pre-selects project & CreateSwarm resolves repo_path from project
        state.handle_ui_event(
            UiEvent::OpenModal {
                modal: ActiveModal::NewSwarm,
                project: Some("epsilon".to_owned()),
            },
            &mut transport,
        );
        assert_eq!(state.active_modal, ActiveModal::NewSwarm);
        assert_eq!(state.modal_project_slug, Some(ProjectSlug::from("epsilon")));

        state.handle_ui_event(
            UiEvent::CreateSwarm {
                title: "Calm UI".to_owned(),
                base_repo_path: String::new(), // resolved automatically from project!
                swarm_id: Some("sw-calm".to_owned()),
                project: Some("epsilon".to_owned()),
            },
            &mut transport,
        );
        assert_eq!(state.active_modal, ActiveModal::None);
        assert_eq!(state.modal_project_slug, None);
        let create_reqs = transport.drain_outgoing_requests();
        let sw_create = create_reqs
            .iter()
            .find(|r| r.method == "swarm.create")
            .expect("swarm.create emitted");
        assert_eq!(sw_create.params["base_repo_path"], "/srv/epsilon");
        assert_eq!(sw_create.params["project"], "epsilon");

        // Completing swarm.create lands directly in coordinator chat!
        let created_roster = test_roster(
            "sw-calm",
            &[("coordinator", "sess-calm-coord", MemberState::Waiting)],
        );
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            sw_create.id.clone(),
            json!({ "roster": created_roster }),
        )));
        state.flush_followups(&mut transport);
        assert_eq!(state.active_view, WebView::Transcript);
        assert_eq!(state.swarm_tab, SwarmTab::Chat);
        assert_eq!(
            state.active_session_id,
            Some(SessionId::from("sess-calm-coord"))
        );
        let sw_followups = transport.drain_outgoing_requests();
        assert!(
            sw_followups
                .iter()
                .any(|r| r.method == "session.open" && r.params["session_id"] == "sess-calm-coord")
        );

        // 3. Project-scoped CreateSession resolves repo_path and lands directly in Chat!
        state.active_view = WebView::Inbox;
        state.handle_ui_event(
            UiEvent::CreateSession {
                workspace_path: String::new(),
                title: Some("Quick Note".to_owned()),
                skills: Vec::new(),
                workspace_mode: None,
                project: Some("epsilon".to_owned()),
            },
            &mut transport,
        );
        let sess_reqs = transport.drain_outgoing_requests();
        let sess_create = sess_reqs
            .iter()
            .find(|r| r.method == "session.create")
            .expect("session.create emitted");
        assert_eq!(sess_create.params["workspace_path"], "/srv/epsilon");
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            sess_create.id.clone(),
            json!({
                "session_id": "sess-note-1",
                "title": "Quick Note",
                "workspace_path": "/srv/epsilon",
                "state": "idle"
            }),
        )));
        assert_eq!(state.active_view, WebView::Transcript);
        assert_eq!(
            state.active_session_id,
            Some(SessionId::from("sess-note-1"))
        );
    }

    #[test]
    fn calm_redesign_expanding_cold_swarm_while_viewing_cos_or_solo_never_hijacks_chat() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        // User is viewing Chief of Staff (no active swarm: `active_swarm_id.is_none()`).
        state.user_agent = Some(UserAgentRecord {
            session_id: SessionId::from("sess-cos"),
            placement: epsilon_proto::UserAgentPlacement::Pinned {
                server_id: "local".to_owned(),
            },
            epoch: 1,
            home_dir: "/work/cos".to_owned(),
            model: ModelConfig::new(DEFAULT_MODEL_NAME),
            created_at_ms: 1,
            updated_at_ms: 1,
        });
        state.hydrate_session(test_meta("sess-cos", None), SessionState::Idle, vec![], 1);
        assert!(state.active_swarm_id.is_none());

        let cold_key = SwarmKey::local(SwarmId::from("sw-cold-expand"));
        state.swarms.push(WebSwarmSummary {
            swarm_id: SwarmId::from("sw-cold-expand"),
            title: "Cold Expand".to_owned(),
            member_count: 2,
            project: None,
            host_peer: None,
        });

        // Click expand chevron on collapsed cold swarm -> emits lightweight `swarm.status`
        state.handle_ui_event(
            UiEvent::ToggleSwarmGroup {
                swarm_id: "sw-cold-expand".to_owned(),
                host_peer: None,
            },
            &mut transport,
        );
        assert!(!state.is_swarm_collapsed(&cold_key));
        let status_req = transport
            .drain_outgoing_requests()
            .into_iter()
            .find(|r| r.method == "swarm.status")
            .expect("expanding cold swarm emits swarm.status");

        // Deliver `swarm.status` reply -> MUST cache roster & keep swarm expanded,
        // WITHOUT overwriting `active_swarm_id` or hijacking Chief of Staff chat!
        let cold_roster = test_roster(
            "sw-cold-expand",
            &[
                ("coordinator", "sess-cold-coord", MemberState::Waiting),
                ("worker-1", "sess-cold-w1", MemberState::Working),
            ],
        );
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            status_req.id,
            json!({ "roster": cold_roster }),
        )));
        state.flush_followups(&mut transport);

        assert!(state.swarm_rosters.contains_key(&cold_key));
        assert!(!state.is_swarm_collapsed(&cold_key));
        assert_eq!(state.active_swarm_id, None);
        assert_eq!(state.swarm_roster, None);
        assert_eq!(state.active_session_id, Some(SessionId::from("sess-cos")));
        assert!(
            transport.drain_outgoing_requests().is_empty(),
            "expanding a cold swarm while viewing CoS must not emit session.open"
        );
    }

    #[test]
    fn calm_redesign_switching_from_swarm_to_cos_or_solo_clears_swarm_context_and_ignores_late_status()
     {
        for target_is_cos in [true, false] {
            let mut state = WebUiState::new();
            let mut transport = QueueTransport::default();
            state.user_agent = Some(UserAgentRecord {
                session_id: SessionId::from("sess-cos"),
                placement: epsilon_proto::UserAgentPlacement::Pinned {
                    server_id: "local".to_owned(),
                },
                epoch: 1,
                home_dir: "/work/cos".to_owned(),
                model: ModelConfig::new(DEFAULT_MODEL_NAME),
                created_at_ms: 1,
                updated_at_ms: 1,
            });
            state.sessions.push(WebSessionSummary {
                session_id: SessionId::from("sess-solo"),
                title: Some("Solo Chat".to_owned()),
                workspace_path: "/tmp".to_owned(),
                state: SessionState::Idle,
                model: None,
                swarm_id: None,
                agent_name: None,
                project_key: None,
                host_peer: None,
            });

            // 1. User clicks cold Swarm A (`OpenSwarm`) -> `swarm.status` in flight
            state.handle_ui_event(
                UiEvent::OpenSwarm {
                    swarm_id: "sw-a".to_owned(),
                    host_peer: None,
                },
                &mut transport,
            );
            assert_eq!(state.active_swarm_id, Some(SwarmId::from("sw-a")));
            let late_status_id = transport
                .drain_outgoing_requests()
                .into_iter()
                .find(|r| r.method == "swarm.status")
                .expect("OpenSwarm emits swarm.status")
                .id;

            // 2. Before `sw-a` status returns, user switches to Chief of Staff or Solo Chat
            if target_is_cos {
                state.handle_ui_event(UiEvent::OpenUserAgent, &mut transport);
            } else {
                state.handle_ui_event(
                    UiEvent::OpenSession {
                        session_id: "sess-solo".to_owned(),
                    },
                    &mut transport,
                );
            }
            let expected_sid = if target_is_cos {
                SessionId::from("sess-cos")
            } else {
                SessionId::from("sess-solo")
            };
            assert_eq!(state.active_session_id, Some(expected_sid.clone()));
            assert_eq!(state.active_swarm_id, None);
            assert_eq!(state.active_swarm_host_peer, None);
            assert_eq!(state.swarm_roster, None);
            assert_eq!(state.selected_swarm_member, None);
            let _ = transport.drain_outgoing_requests();

            // 3. Late `swarm.status` for `sw-a` arrives -> caches roster, MUST NOT hijack CoS/Solo!
            let late_roster = test_roster(
                "sw-a",
                &[
                    ("coordinator", "sess-a-coord", MemberState::Working),
                    ("worker-a", "sess-a-w1", MemberState::Working),
                ],
            );
            state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
                late_status_id,
                json!({ "roster": late_roster }),
            )));
            state.flush_followups(&mut transport);

            assert!(
                state
                    .swarm_rosters
                    .contains_key(&SwarmKey::local(SwarmId::from("sw-a")))
            );
            assert_eq!(state.active_swarm_id, None);
            assert_eq!(state.active_session_id, Some(expected_sid));
            assert!(
                transport.drain_outgoing_requests().is_empty(),
                "late swarm.status must not hijack CoS or Solo Chat"
            );
        }
    }

    #[test]
    fn slice_b_cos_hydration_dedup_scoped_inbox_sealed_fail_closed_and_offline_readonly() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();
        state.bootstrap(&mut transport);
        let reqs = transport.drain_outgoing_requests();
        let cos_list_id = reqs
            .iter()
            .find(|r| r.method == "cos.list")
            .expect("bootstrap requests cos.list")
            .id
            .clone();
        let gw_id = reqs
            .iter()
            .find(|r| r.method == "mesh.gateway.snapshot")
            .expect("gateway")
            .id
            .clone();

        // Hydrate projects: Standard `atlas`, Sealed `finances` (Area), Standard `sandbox` (no CoS),
        // and Sealed `vault` (CoS disabled -> Discuss MUST fail closed!).
        state.projects = serde_json::from_value(json!([
            {
                "slug": "atlas",
                "title": "Atlas",
                "kind": "repo",
                "repo_path": "/work/atlas",
                "created_at_ms": 1,
                "updated_at_ms": 1
            },
            {
                "slug": "finances",
                "title": "Finances",
                "kind": "area",
                "repo_path": "",
                "area_uuid": "area-fin",
                "inherit_global_mcp": false,
                "cos": {
                    "enabled": true,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only"
                },
                "created_at_ms": 1,
                "updated_at_ms": 1
            },
            {
                "slug": "vault",
                "title": "Vault",
                "kind": "area",
                "repo_path": "",
                "area_uuid": "area-vault",
                "inherit_global_mcp": false,
                "cos": {
                    "enabled": false,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only"
                },
                "created_at_ms": 1,
                "updated_at_ms": 1
            }
        ]))
        .expect("projects fixture");

        // 1. Hydrate from `cos.list` AND `GatewayNodeSnapshot.cos_agents`.
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            cos_list_id,
            json!({
                "cos_agents": [
                    {
                        "cos_id": "cos.atlas",
                        "project": "atlas",
                        "label": "Atlas CoS",
                        "boundary": "standard",
                        "replication_scope": "mesh_wide",
                        "enabled": true,
                        "session_id": "sess-cos-atlas",
                        "pinned_node": null,
                        "epoch": 1
                    }
                ]
            }),
        )));
        state.apply_server_frame(ServerFrame::Response(RpcResponse::ok(
            gw_id,
            json!({
                "local_peer_id": "peer-local",
                "nodes": [
                    {
                        "peer_id": "peer-local",
                        "label": "MacBook",
                        "trust_tier": "owner_device",
                        "is_local": true,
                        "online": true,
                        "cos_agents": [{
                            "cos_id": "cos.finances",
                            "project": "finances",
                            "label": "Finances CoS",
                            "boundary": "sealed",
                            "replication_scope": "owner_devices_only",
                            "enabled": true,
                            "session_id": "sess-cos-finances",
                            "pinned_node": "peer-offline-box",
                            "epoch": 2
                        }]
                    },
                    {
                        "peer_id": "peer-offline-box",
                        "label": "Studio Box",
                        "trust_tier": "owner_device",
                        "is_local": false,
                        "online": false
                    }
                ],
                "budgets": [],
                "pending_approvals_count": 0
            }),
        )));
        assert_eq!(state.cos_instances.len(), 2);

        // 2. Deduplication: cos.<slug> session must NEVER appear in proj.sessions or solo_sessions.
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-cos-atlas"),
            title: Some("Atlas CoS".to_owned()),
            workspace_path: "/work/atlas".to_owned(),
            state: SessionState::Streaming,
            swarm_id: None,
            agent_name: Some("cos/atlas".to_owned()),
            model: None,
            project_key: None,
            host_peer: None,
        });
        let mut model =
            crate::model::UiModel::new(crate::capabilities::SurfaceCapabilities::web(), 0);
        *model.state_mut() = state.clone();
        let tree = model.sidebar_tree_view();
        assert!(tree.solo_sessions.is_empty());
        let atlas_group = tree
            .projects
            .iter()
            .find(|p| p.slug.as_str() == "atlas")
            .unwrap();
        assert!(atlas_group.sessions.is_empty());
        assert!(atlas_group.cos_enabled);
        assert!(atlas_group.cos_active);
        assert!(!atlas_group.is_idle);

        // 3. Project-scoped inbox & extract_cos_triage.
        let mut atlas_meta = BTreeMap::new();
        atlas_meta.insert("project".to_owned(), "atlas".to_owned());
        atlas_meta.insert("cos_triage_by".to_owned(), "cos.atlas".to_owned());
        atlas_meta.insert(
            "cos_triage_recommendation".to_owned(),
            "Safe to approve once after green tests.".to_owned(),
        );
        atlas_meta.insert("cos_triage_ts_ms".to_owned(), "1700000000000".to_owned());

        let mut vault_meta = BTreeMap::new();
        vault_meta.insert("project".to_owned(), "vault".to_owned());

        let mut fin_meta = BTreeMap::new();
        fin_meta.insert("project".to_owned(), "finances".to_owned());

        state.inbox_projection = serde_json::from_value(json!({
            "generated_at_ms": 100,
            "revision": 1,
            "counts": { "needs_approval": 3 },
            "items": [
                {
                    "id": "card-atlas",
                    "tier": "needs_approval",
                    "item_kind": "approval",
                    "card_id": "card-atlas",
                    "approval_id": "appr-atlas",
                    "project_slug": "atlas",
                    "card_kind": "approval",
                    "title": "Deploy Atlas",
                    "summary": "Deploy release build",
                    "from": "coordinator",
                    "delegated_by": "user->chief-of-staff",
                    "status": "pending",
                    "created_at_ms": 1,
                    "updated_at_ms": 1,
                    "metadata": atlas_meta
                },
                {
                    "id": "card-vault",
                    "tier": "needs_approval",
                    "item_kind": "approval",
                    "card_id": "card-vault",
                    "approval_id": "appr-vault",
                    "project_slug": "vault",
                    "card_kind": "approval",
                    "title": "Sealed Vault Secret",
                    "summary": "Confidential action",
                    "from": "worker",
                    "status": "pending",
                    "created_at_ms": 2,
                    "updated_at_ms": 2,
                    "metadata": vault_meta
                },
                {
                    "id": "card-fin",
                    "tier": "needs_approval",
                    "item_kind": "approval",
                    "card_id": "card-fin",
                    "approval_id": "appr-fin",
                    "project_slug": "finances",
                    "card_kind": "approval",
                    "title": "Finances Wire",
                    "summary": "Transfer approval",
                    "from": "cos/finances",
                    "status": "pending",
                    "created_at_ms": 3,
                    "updated_at_ms": 3,
                    "metadata": fin_meta
                }
            ]
        }))
        .expect("inbox projection");
        let triage = extract_cos_triage(&atlas_meta).expect("triage extracted");
        assert_eq!(triage.by, "cos.atlas");
        assert_eq!(
            triage.recommendation,
            "Safe to approve once after green tests."
        );
        assert_eq!(triage.ts_ms, Some(1_700_000_000_000));
        assert_eq!(
            state
                .visible_inbox_items_for(Some(&ProjectSlug::from("atlas")))
                .len(),
            1
        );
        assert_eq!(
            state
                .inbox_filter_counts_for(Some(&ProjectSlug::from("atlas")))
                .approvals,
            1
        );

        // 4. Fail-closed Sealed containment in DiscussCardWithCos!
        state.user_agent = Some(UserAgentRecord {
            session_id: SessionId::from("ua-global"),
            placement: UserAgentPlacement::Pinned {
                server_id: "peer-local".to_owned(),
            },
            epoch: 1,
            home_dir: "/ua".to_owned(),
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1,
            updated_at_ms: 1,
        });
        state.active_view = WebView::Inbox;
        state.composer_text = "Global CoS private draft".to_owned();
        // Sealed project with cos disabled -> MUST fail closed and NEVER touch Global CoS composer!
        state.handle_ui_event(
            UiEvent::DiscussCardWithCos {
                card_id: "card-vault".to_owned(),
                is_approval: true,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Inbox);
        assert_eq!(state.composer_text, "Global CoS private draft");
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|b| b.contains("Sealed"))
        );

        // Sealed project with pinned node offline -> MUST ALSO fail closed!
        state.handle_ui_event(
            UiEvent::DiscussCardWithCos {
                card_id: "card-fin".to_owned(),
                is_approval: true,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Inbox);
        assert_eq!(state.composer_text, "Global CoS private draft");
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|b| b.contains("offline"))
        );

        // Standard project with enabled online cos.atlas -> routes directly to cos.atlas!
        state.handle_ui_event(
            UiEvent::DiscussCardWithCos {
                card_id: "card-atlas".to_owned(),
                is_approval: true,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Project);
        assert_eq!(state.active_project_slug, Some(ProjectSlug::from("atlas")));
        assert_eq!(state.project_tab, ProjectTab::Chat);
        assert_eq!(
            state.active_session_id,
            Some(SessionId::from("sess-cos-atlas"))
        );
        assert!(state.composer_text.contains("Deploy Atlas"));

        // 5. Offline pinned-node read-only guard preserves unsent draft!
        state.handle_ui_event(
            UiEvent::OpenProject {
                slug: ProjectSlug::from("finances"),
            },
            &mut transport,
        );
        assert!(matches!(
            state.active_project_cos_writability(),
            WritabilityCheck::ReadOnly {
                reason: ReadOnlyReason::PinnedNodeOffline { ref node_label }
            } if node_label == "Studio Box"
        ));
        let _ = transport.drain_outgoing_requests();
        state.handle_ui_event(
            UiEvent::SubmitPrompt {
                text: "Unsent finances draft".to_owned(),
                mode: PromptMode::Normal,
            },
            &mut transport,
        );
        assert!(transport.drain_outgoing_requests().is_empty());
        assert_eq!(state.composer_text, "Unsent finances draft");
    }

    #[test]
    fn non_swarm_cos_sealed_scope_card_appears_in_project_inbox_and_fails_closed_on_discuss() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        state.projects = serde_json::from_value(json!([{
            "slug": "vault",
            "title": "Vault",
            "kind": "area",
            "repo_path": "",
            "area_uuid": "area-vault",
            "inherit_global_mcp": false,
            "cos": {
                "enabled": false,
                "boundary": "sealed",
                "replication_scope": "owner_devices_only"
            },
            "created_at_ms": 1,
            "updated_at_ms": 1
        }]))
        .expect("projects");

        // Non-swarm card posted to scope `cos.vault` with project_slug=None, swarm_id=None,
        // and non-CoS sender `solo-worker` (exact shape produced by `crates/epsilon-core/src/inbox.rs`).
        let mut meta = BTreeMap::new();
        meta.insert("scope_id".to_owned(), "cos.vault".to_owned());
        state.inbox_projection = serde_json::from_value(json!({
            "items": [{
                "id": "card:cos.vault:c-secret",
                "card_id": "c-secret",
                "scope_id": "cos.vault",
                "tier": "needs_approval",
                "item_kind": "card",
                "title": "Rotate vault root key",
                "summary": "Sensitive Sealed payload",
                "from": "solo-worker",
                "status": "pending",
                "created_at_ms": 10,
                "updated_at_ms": 10,
                "metadata": meta
            }]
        }))
        .expect("projection");

        let vault = ProjectSlug::from("vault");
        let item = &state.inbox_projection.items[0];
        assert_eq!(state.inbox_item_project_slug(item), Some(vault.clone()));
        assert_eq!(
            state.visible_inbox_items_for(Some(&vault)).len(),
            1,
            "non-swarm cos.<sealed> card must appear in Project Inbox"
        );
        assert_eq!(
            state.resolve_card_project_slug("c-secret"),
            Some(vault.clone())
        );

        // Also test board_cards with swarm_id: None falling back to active_swarm_id / card.author.
        state.swarms.push(WebSwarmSummary {
            swarm_id: SwarmId::from("sw-vault"),
            title: "Vault Swarm".to_owned(),
            member_count: 1,
            project: Some(vault.clone()),
            host_peer: None,
        });
        state.active_swarm_id = Some(SwarmId::from("sw-vault"));
        state.board_cards.push(WebCardView {
            card_id: "c-board-unscoped".to_owned(),
            parent_card_id: None,
            thread_id: None,
            swarm_id: None,
            peer_id: None,
            node_label: None,
            author: "worker-1".to_owned(),
            delegated_by: None,
            title: "Board card".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Sensitive".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: false,
            },
            response_summary: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        });
        assert_eq!(
            state.resolve_card_project_slug("c-board-unscoped"),
            Some(vault.clone())
        );

        // DiscussCardWithCos on the disabled Sealed non-swarm card MUST fail closed and NEVER
        // route into Global CoS (`user-agent`) or populate Global CoS composer!
        state.active_view = WebView::Inbox;
        state.composer_text.clear();
        state.handle_ui_event(
            UiEvent::DiscussCardWithCos {
                card_id: "c-secret".to_owned(),
                is_approval: false,
            },
            &mut transport,
        );
        assert_eq!(state.active_view, WebView::Inbox);
        assert!(state.composer_text.is_empty());
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|b| b.contains("Sealed") || b.contains("vault"))
        );
    }

    #[test]
    fn cos_drafts_never_leak_across_worker_sessions_and_loading_cos_target_clears_on_jump_and_remote_error()
     {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::default();

        state.projects = serde_json::from_value(json!([{
            "slug": "vault",
            "title": "Vault",
            "kind": "area",
            "repo_path": "",
            "area_uuid": "area-vault",
            "inherit_global_mcp": false,
            "cos": {
                "enabled": true,
                "boundary": "sealed",
                "replication_scope": "owner_devices_only"
            },
            "created_at_ms": 1,
            "updated_at_ms": 1
        }]))
        .expect("projects");
        state.local_peer_id = Some(PeerId::from("peer-local"));
        state.cos_instances.insert(
            ScopeId::from("cos.vault"),
            serde_json::from_value(json!({
                "cos_id": "cos.vault",
                "project": "vault",
                "label": "Vault CoS",
                "boundary": "sealed",
                "replication_scope": "owner_devices_only",
                "enabled": true,
                "session_id": "sess-cos-vault",
                "pinned_node": "peer-remote-1",
                "epoch": 1
            }))
            .expect("cos summary"),
        );
        state.mesh_nodes = serde_json::from_value(json!([{
            "peer_id": "peer-remote-1",
            "label": "Remote Box",
            "trust_tier": "owner_device",
            "is_local": false,
            "online": true
        }]))
        .expect("mesh nodes");
        state.swarms.push(WebSwarmSummary {
            swarm_id: SwarmId::from("sw-1"),
            title: "Swarm 1".to_owned(),
            member_count: 1,
            project: Some(ProjectSlug::from("vault")),
            host_peer: None,
        });
        let roster: SwarmRoster = serde_json::from_value(json!({
            "swarm_id": "sw-1",
            "title": "Swarm 1",
            "base_repo_path": "/tmp/vault",
            "project": "vault",
            "members": {
                "worker-a": {
                    "name": "worker-a",
                    "session_id": "sess-worker-a",
                    "model": { "model": "gemini-4-neon" },
                    "workspace_path": "/tmp/vault",
                    "workspace_mode": "worktree",
                    "state": "waiting",
                    "parent": "coordinator",
                    "spawned_by": "coordinator",
                    "depth": 1,
                    "last_board_seq": 0
                }
            },
            "created_at_ms": 1
        }))
        .expect("roster");
        let sw_key = SwarmKey::local(SwarmId::from("sw-1"));
        state.swarm_rosters.insert(sw_key.clone(), roster.clone());
        state.swarm_roster = Some(roster);

        // 1. Open cos.vault -> triggers remote ProxyRemoteRpc session.open and sets loading_cos_target.
        state.handle_ui_event(
            UiEvent::OpenProject {
                slug: ProjectSlug::from("vault"),
            },
            &mut transport,
        );
        assert_eq!(state.loading_cos_target, Some(ScopeId::from("cos.vault")));
        let reqs = transport.drain_outgoing_requests();
        let proxy_req_id = reqs
            .iter()
            .find(|r| r.method == "mesh.gateway.proxy")
            .expect("proxy session.open request")
            .id
            .clone();

        // 2. Simulate ProxyRemoteRpc session.open error -> MUST clear loading_cos_target!
        state.apply_server_frame(ServerFrame::Response(RpcResponse::err(
            proxy_req_id,
            RpcError::new(-32000, "remote session open failed"),
        )));
        assert_eq!(
            state.loading_cos_target, None,
            "ProxyRemoteRpc session.open error must clear loading_cos_target"
        );

        // 3. Type a Sealed draft in cos.vault, then OpenSession to a solo worker ->
        //    draft MUST be saved in cos_drafts and cleared from composer_text (no leak!).
        state.composer_text = "TOP SECRET VAULT DRAFT".to_owned();
        state.handle_ui_event(
            UiEvent::OpenSession {
                session_id: "sess-solo-1".to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.composer_text, "");
        assert_eq!(
            state
                .cos_drafts
                .get(&ScopeId::from("cos.vault"))
                .map(String::as_str),
            Some("TOP SECRET VAULT DRAFT")
        );

        // 4. Type a worker draft, clear session cache so cos.vault open is in-flight,
        //    switch into cos.vault (which restores its draft and sets loading_cos_target),
        //    then JumpToWorker -> MUST clear loading_cos_target, active_project_slug, and composer_text!
        state.session_cache.clear();
        state.composer_text = "Worker scratch".to_owned();
        state.handle_ui_event(
            UiEvent::OpenProject {
                slug: ProjectSlug::from("vault"),
            },
            &mut transport,
        );
        assert_eq!(state.composer_text, "TOP SECRET VAULT DRAFT");
        assert_eq!(state.loading_cos_target, Some(ScopeId::from("cos.vault")));

        state.handle_ui_event(
            UiEvent::JumpToWorker {
                name: "worker-a".to_owned(),
                swarm_id: Some("sw-1".to_owned()),
                host_peer: None,
            },
            &mut transport,
        );
        assert_eq!(state.loading_cos_target, None);
        assert_eq!(state.active_project_slug, None);
        assert_eq!(state.composer_text, "");
        assert_eq!(
            state
                .cos_drafts
                .get(&ScopeId::from("cos.vault"))
                .map(String::as_str),
            Some("TOP SECRET VAULT DRAFT")
        );
    }
}
