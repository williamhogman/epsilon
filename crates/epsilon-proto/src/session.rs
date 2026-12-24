use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::agent::{BlockReason, TerminalKind};
use crate::artifact::CardRefRole;
use crate::health::FaultClass;
use crate::model::{ModelConfig, PromptMode, TokenUsage};
use crate::project::DirenvMode;
use crate::scope::ScopeId;
use crate::swarm::SwarmId;
use crate::tool::{ToolCall, ToolResult};

/// Unique identifier for a session JSONL tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub String);

impl SessionId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for SessionId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SessionId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl AsRef<str> for SessionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Unique identifier for one entry node in an append-only JSONL session tree (ADR 0004).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntryId(pub String);

impl EntryId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for EntryId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for EntryId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl AsRef<str> for EntryId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Deterministic state machine states for an active session (ADR 0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SessionState {
    #[default]
    Idle,
    Streaming,
    RunningTool,
    Compacting,
    Waiting,
}

/// Root metadata stored in a session's `SessionMeta` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionMeta {
    pub session_id: SessionId,
    pub project_key: String,
    pub workspace_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub model: ModelConfig,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_id: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    /// Persisted hard zero-recursion guard (`[D79]`, `PR-08`): when `true`, this session is a
    /// post-session reflector and MUST NEVER emit telemetry recursion or spawn another reflector.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_reflector: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direnv_mode: Option<DirenvMode>,
}

/// Source category for a daemon-injected `SystemNotice` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemNoticeKind {
    TaskCompleted,
    ScheduleTriggered,
    SwarmMention,
    StallCheck,
    Info,
    /// Post-drain resume notice injected after Phase-2 interrupt & `[D35]` salvage (`#7 §4.2`).
    DrainResumed,
}

/// Settled outcome latched for one branch of a monotone `(member, dispatch_epoch)` barrier
/// (`#7 §1.2B`, `F2-C2`, `PR-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum BranchOutcome {
    Succeeded {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
    },
    Faulted {
        class: FaultClass,
        summary: String,
        fault_epoch: u64,
    },
    Blocked {
        reason: BlockReason,
    },
    Terminated {
        disposition: TerminalKind,
    },
    CardUpdated {
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
    },
    ExternalMatched {
        payload_digest: String,
    },
    TimedOut,
}

impl BranchOutcome {
    /// Returns `true` iff this branch outcome counts as a succeeded branch toward `AllOf` / `Quorum`.
    pub const fn is_succeeded(&self) -> bool {
        matches!(
            self,
            Self::Succeeded { .. } | Self::CardUpdated { .. } | Self::ExternalMatched { .. }
        )
    }

    /// Returns `true` iff this branch outcome represents a failure/fault/timeout/termination.
    pub const fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Faulted { .. } | Self::Terminated { .. } | Self::TimedOut
        )
    }
}

/// One ordered content part produced by the model inside an `AssistantTurn` (ADR 0009, PR-07).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AssistantPart {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    Thought {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    ToolCall(ToolCall),
    ExecutableCode {
        language: String,
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
    CodeExecutionResult {
        outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thought_signature: Option<String>,
    },
}

/// Render a native Gemini `executableCode` part as fenced Markdown for human display surfaces.
pub fn render_executable_code_display(language: &str, code: &str) -> String {
    let lang = language.trim().to_ascii_lowercase();
    let code = code.trim_end_matches('\n');
    if lang.is_empty() || lang == "language_unspecified" {
        format!("```\n{code}\n```\n")
    } else {
        format!("```{lang}\n{code}\n```\n")
    }
}

/// Render a native Gemini `codeExecutionResult` part for human display surfaces.
pub fn render_code_execution_result_display(outcome: &str, output: Option<&str>) -> String {
    let outcome = outcome.trim();
    let output = output.unwrap_or("").trim_end();
    match (outcome.is_empty(), output.is_empty()) {
        (false, false) => format!("[code_execution:{outcome}]\n{output}\n"),
        (false, true) => format!("[code_execution:{outcome}]\n"),
        (true, false) => format!("[code_execution]\n{output}\n"),
        (true, true) => "[code_execution]\n".to_owned(),
    }
}

/// Payload variants of an append-only JSONL session entry (ADR 0004, ADR 0009).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EntryKind {
    SessionMeta(SessionMeta),
    UserMessage {
        text: String,
        #[serde(default)]
        mode: PromptMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegated_by: Option<String>,
    },
    AssistantTurn {
        #[serde(default)]
        parts: Vec<AssistantPart>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<TokenUsage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finish_reason: Option<String>,
    },
    ToolCall(ToolCall),
    ToolResult(ToolResult),
    SystemNotice {
        kind: SystemNoticeKind,
        source: String,
        body: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        metadata: BTreeMap<String, String>,
    },
    Compaction {
        summary: String,
        replaces_through_id: EntryId,
    },
    BranchSummary {
        summary: String,
        abandoned_head_id: EntryId,
    },
    ModelChange {
        model: ModelConfig,
    },
    Cancelled {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Pointer-only anchor linking a 1:1 / CoS session turn to a Scope `CardKind::Artifact`
    /// without duplicating artifact bytes in `session.jsonl` (`PR-02` additive).
    CardRef {
        scope_id: ScopeId,
        card_id: String,
        #[serde(default)]
        role: CardRefRole,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_count: Option<u32>,
    },
}

/// One self-contained JSONL entry in an append-only session tree (ADR 0004).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionEntry {
    pub id: EntryId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<EntryId>,
    pub ts_ms: u64,
    pub kind: EntryKind,
    /// Deterministic idempotency key for replicated wake-ups & drain revives (`#7 §1.3`, `F2-C3`,
    /// `F2-C8`, `PR-02` additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_session_meta_defaults_is_reflector_false_and_persists_true() {
        let legacy = r#"{
            "session_id": "sess-1",
            "project_key": "0123456789abcdef",
            "workspace_path": "/work/repo",
            "model": { "model": "gemini-4-neon" },
            "created_at_ms": 42
        }"#;
        let parsed: SessionMeta =
            serde_json::from_str(legacy).expect("deserialize legacy SessionMeta");
        assert!(!parsed.is_reflector);
        assert_eq!(parsed.direnv_mode, None);

        let mut refl = parsed.clone();
        refl.is_reflector = true;
        refl.direnv_mode = Some(DirenvMode::Off);
        let encoded = serde_json::to_string(&refl).expect("serialize reflector SessionMeta");
        assert!(encoded.contains("\"is_reflector\":true"));
        assert!(encoded.contains("\"direnv_mode\":\"off\""));
        let decoded: SessionMeta =
            serde_json::from_str(&encoded).expect("roundtrip reflector SessionMeta");
        assert!(decoded.is_reflector);
        assert_eq!(decoded.direnv_mode, Some(DirenvMode::Off));

        let invalid = r#"{
            "session_id": "sess-1",
            "project_key": "0123456789abcdef",
            "workspace_path": "/work/repo",
            "model": { "model": "gemini-4-neon" },
            "created_at_ms": 42,
            "direnv_mode": "invalid_mode"
        }"#;
        assert!(
            serde_json::from_str::<SessionMeta>(invalid).is_err(),
            "invalid direnv_mode must fail closed on SessionMeta deserialization"
        );
    }

    #[test]
    fn user_message_provenance_fields_are_pr02_backward_compatible() {
        let legacy = r#"{"type":"user_message","text":"hello"}"#;
        let parsed: EntryKind =
            serde_json::from_str(legacy).expect("deserialize legacy UserMessage");
        assert_eq!(
            parsed,
            EntryKind::UserMessage {
                text: "hello".to_owned(),
                mode: PromptMode::Normal,
                from: None,
                delegated_by: None,
            }
        );
        let serialized_direct = serde_json::to_string(&parsed).expect("serialize direct");
        assert!(!serialized_direct.contains("from"));
        assert!(!serialized_direct.contains("delegated_by"));

        let cascaded = EntryKind::UserMessage {
            text: "check PR".to_owned(),
            mode: PromptMode::Normal,
            from: Some("chief-of-staff".to_owned()),
            delegated_by: Some("user".to_owned()),
        };
        let encoded = serde_json::to_string(&cascaded).expect("serialize cascaded");
        assert!(encoded.contains("\"from\":\"chief-of-staff\""));
        assert!(encoded.contains("\"delegated_by\":\"user\""));
        let decoded: EntryKind = serde_json::from_str(&encoded).expect("roundtrip cascaded");
        assert_eq!(decoded, cascaded);
    }
}
