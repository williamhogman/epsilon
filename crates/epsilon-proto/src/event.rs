use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::card::Card;
use crate::health::{
    AgentHealthSnapshot, FaultClass, ForensicCaptureStatus, StuckRecoveryStage,
    SubprocessStuckReport,
};
use crate::model::TokenUsage;
use crate::rpc::EventScope;
use crate::scope::ScopeId;
use crate::session::{EntryId, SessionEntry, SessionId, SessionState};
use crate::swarm::{BoardMessage, MemberState, SwarmId};
use crate::task::{ScheduleId, TaskId, TaskInfo};
use crate::tool::{ToolCall, ToolResult};

/// Output stream channel for live `bash` output chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamChannel {
    Stdout,
    Stderr,
}

/// Wire `"type"` tags for all known [`DaemonEvent`] variants.
///
/// Known tags still deserialize strictly (failing closed on malformed/missing required fields);
/// unrecognized future tags fall back cleanly to [`DaemonEvent::Unknown`] (ADR 0024).
const KNOWN_DAEMON_EVENT_TYPES: &[&str] = &[
    "turn_started",
    "turn_text_delta",
    "thought_delta",
    "turn_completed",
    "turn_error",
    "tool_started",
    "bash_output_chunk",
    "tool_completed",
    "task_exited",
    "schedule_fired",
    "board_posted",
    "member_state_changed",
    "branch_switched",
    "session_state_changed",
    "session_entry_appended",
    "snapshot_catch_up",
    "agent_health_updated",
    "forensic_captured",
    "subprocess_stuck_detected",
    "stuck_recovery_stage_changed",
    "turn_retry_scheduled",
    "card_upserted",
];

/// Typed real-time events streamed by the daemon over RPC (ADR 0005, ADR 0010, ADR 0024).
#[derive(Debug, Clone, PartialEq)]
pub enum DaemonEvent {
    TurnStarted {
        session_id: SessionId,
        turn_entry_id: Option<EntryId>,
    },
    TurnTextDelta {
        session_id: SessionId,
        delta: String,
    },
    ThoughtDelta {
        session_id: SessionId,
        delta: String,
    },
    TurnCompleted {
        session_id: SessionId,
        entry_id: EntryId,
        usage: Option<TokenUsage>,
    },
    TurnError {
        session_id: SessionId,
        message: String,
    },
    ToolStarted {
        session_id: SessionId,
        call: ToolCall,
    },
    BashOutputChunk {
        session_id: SessionId,
        call_id: String,
        task_id: Option<TaskId>,
        channel: StreamChannel,
        chunk: String,
    },
    ToolCompleted {
        session_id: SessionId,
        result: ToolResult,
    },
    TaskExited {
        task: TaskInfo,
    },
    ScheduleFired {
        schedule_id: ScheduleId,
        session_id: SessionId,
        prompt: String,
    },
    BoardPosted {
        message: BoardMessage,
    },
    MemberStateChanged {
        swarm_id: SwarmId,
        member: String,
        state: MemberState,
    },
    BranchSwitched {
        session_id: SessionId,
        previous_head_id: Option<EntryId>,
        new_head_id: EntryId,
    },
    SessionStateChanged {
        session_id: SessionId,
        state: SessionState,
    },
    SessionEntryAppended {
        session_id: SessionId,
        entry: SessionEntry,
    },
    SnapshotCatchUp {
        scope: EventScope,
        latest_seq: u64,
        snapshot: Value,
    },
    AgentHealthUpdated {
        session_id: SessionId,
        swarm_id: Option<SwarmId>,
        member: Option<String>,
        health: AgentHealthSnapshot,
    },
    ForensicCaptured {
        session_id: SessionId,
        bundle_id: String,
        status: ForensicCaptureStatus,
        bundle_path: Option<String>,
        bundle_sha256: Option<String>,
        fault_class: FaultClass,
        summary: String,
    },
    SubprocessStuckDetected {
        session_id: SessionId,
        task_id: Option<TaskId>,
        report: SubprocessStuckReport,
    },
    StuckRecoveryStageChanged {
        session_id: SessionId,
        recovery_id: String,
        op_id: String,
        dedup_key: Option<String>,
        stage: StuckRecoveryStage,
        outcome: String,
    },
    TurnRetryScheduled {
        session_id: SessionId,
        fault_class: FaultClass,
        attempt: u32,
        backoff_ms: u64,
        clear_partial_draft: bool,
    },
    CardUpserted {
        scope_id: ScopeId,
        card: Box<Card>,
    },
    /// Forward-compatible fallback for unrecognized future daemon event variants (ADR 0024).
    Unknown {
        event_type: String,
        payload: Value,
    },
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum KnownDaemonEventRef<'a> {
    TurnStarted {
        session_id: &'a SessionId,
        #[serde(skip_serializing_if = "Option::is_none")]
        turn_entry_id: &'a Option<EntryId>,
    },
    TurnTextDelta {
        session_id: &'a SessionId,
        delta: &'a String,
    },
    ThoughtDelta {
        session_id: &'a SessionId,
        delta: &'a String,
    },
    TurnCompleted {
        session_id: &'a SessionId,
        entry_id: &'a EntryId,
        #[serde(skip_serializing_if = "Option::is_none")]
        usage: &'a Option<TokenUsage>,
    },
    TurnError {
        session_id: &'a SessionId,
        message: &'a String,
    },
    ToolStarted {
        session_id: &'a SessionId,
        call: &'a ToolCall,
    },
    BashOutputChunk {
        session_id: &'a SessionId,
        call_id: &'a String,
        #[serde(skip_serializing_if = "Option::is_none")]
        task_id: &'a Option<TaskId>,
        channel: &'a StreamChannel,
        chunk: &'a String,
    },
    ToolCompleted {
        session_id: &'a SessionId,
        result: &'a ToolResult,
    },
    TaskExited {
        task: &'a TaskInfo,
    },
    ScheduleFired {
        schedule_id: &'a ScheduleId,
        session_id: &'a SessionId,
        prompt: &'a String,
    },
    BoardPosted {
        message: &'a BoardMessage,
    },
    MemberStateChanged {
        swarm_id: &'a SwarmId,
        member: &'a String,
        state: &'a MemberState,
    },
    BranchSwitched {
        session_id: &'a SessionId,
        #[serde(skip_serializing_if = "Option::is_none")]
        previous_head_id: &'a Option<EntryId>,
        new_head_id: &'a EntryId,
    },
    SessionStateChanged {
        session_id: &'a SessionId,
        state: &'a SessionState,
    },
    SessionEntryAppended {
        session_id: &'a SessionId,
        entry: &'a SessionEntry,
    },
    SnapshotCatchUp {
        scope: &'a EventScope,
        latest_seq: &'a u64,
        snapshot: &'a Value,
    },
    AgentHealthUpdated {
        session_id: &'a SessionId,
        #[serde(skip_serializing_if = "Option::is_none")]
        swarm_id: &'a Option<SwarmId>,
        #[serde(skip_serializing_if = "Option::is_none")]
        member: &'a Option<String>,
        health: &'a AgentHealthSnapshot,
    },
    ForensicCaptured {
        session_id: &'a SessionId,
        bundle_id: &'a String,
        status: &'a ForensicCaptureStatus,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_path: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_sha256: &'a Option<String>,
        fault_class: &'a FaultClass,
        summary: &'a String,
    },
    SubprocessStuckDetected {
        session_id: &'a SessionId,
        #[serde(skip_serializing_if = "Option::is_none")]
        task_id: &'a Option<TaskId>,
        report: &'a SubprocessStuckReport,
    },
    StuckRecoveryStageChanged {
        session_id: &'a SessionId,
        recovery_id: &'a String,
        op_id: &'a String,
        #[serde(skip_serializing_if = "Option::is_none")]
        dedup_key: &'a Option<String>,
        stage: &'a StuckRecoveryStage,
        outcome: &'a String,
    },
    TurnRetryScheduled {
        session_id: &'a SessionId,
        fault_class: &'a FaultClass,
        attempt: &'a u32,
        backoff_ms: &'a u64,
        clear_partial_draft: &'a bool,
    },
    CardUpserted {
        scope_id: &'a ScopeId,
        card: &'a Card,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum KnownDaemonEvent {
    TurnStarted {
        session_id: SessionId,
        #[serde(default)]
        turn_entry_id: Option<EntryId>,
    },
    TurnTextDelta {
        session_id: SessionId,
        delta: String,
    },
    ThoughtDelta {
        session_id: SessionId,
        delta: String,
    },
    TurnCompleted {
        session_id: SessionId,
        entry_id: EntryId,
        #[serde(default)]
        usage: Option<TokenUsage>,
    },
    TurnError {
        session_id: SessionId,
        message: String,
    },
    ToolStarted {
        session_id: SessionId,
        call: ToolCall,
    },
    BashOutputChunk {
        session_id: SessionId,
        call_id: String,
        #[serde(default)]
        task_id: Option<TaskId>,
        channel: StreamChannel,
        chunk: String,
    },
    ToolCompleted {
        session_id: SessionId,
        result: ToolResult,
    },
    TaskExited {
        task: TaskInfo,
    },
    ScheduleFired {
        schedule_id: ScheduleId,
        session_id: SessionId,
        prompt: String,
    },
    BoardPosted {
        message: BoardMessage,
    },
    MemberStateChanged {
        swarm_id: SwarmId,
        member: String,
        state: MemberState,
    },
    BranchSwitched {
        session_id: SessionId,
        #[serde(default)]
        previous_head_id: Option<EntryId>,
        new_head_id: EntryId,
    },
    SessionStateChanged {
        session_id: SessionId,
        state: SessionState,
    },
    SessionEntryAppended {
        session_id: SessionId,
        entry: SessionEntry,
    },
    SnapshotCatchUp {
        scope: EventScope,
        latest_seq: u64,
        snapshot: Value,
    },
    AgentHealthUpdated {
        session_id: SessionId,
        #[serde(default)]
        swarm_id: Option<SwarmId>,
        #[serde(default)]
        member: Option<String>,
        health: AgentHealthSnapshot,
    },
    ForensicCaptured {
        session_id: SessionId,
        bundle_id: String,
        status: ForensicCaptureStatus,
        #[serde(default)]
        bundle_path: Option<String>,
        #[serde(default)]
        bundle_sha256: Option<String>,
        fault_class: FaultClass,
        summary: String,
    },
    SubprocessStuckDetected {
        session_id: SessionId,
        #[serde(default)]
        task_id: Option<TaskId>,
        report: SubprocessStuckReport,
    },
    StuckRecoveryStageChanged {
        session_id: SessionId,
        recovery_id: String,
        op_id: String,
        #[serde(default)]
        dedup_key: Option<String>,
        stage: StuckRecoveryStage,
        outcome: String,
    },
    TurnRetryScheduled {
        session_id: SessionId,
        fault_class: FaultClass,
        attempt: u32,
        backoff_ms: u64,
        #[serde(default)]
        clear_partial_draft: bool,
    },
    CardUpserted {
        scope_id: ScopeId,
        card: Box<Card>,
    },
}

impl From<KnownDaemonEvent> for DaemonEvent {
    fn from(known: KnownDaemonEvent) -> Self {
        match known {
            KnownDaemonEvent::TurnStarted {
                session_id,
                turn_entry_id,
            } => Self::TurnStarted {
                session_id,
                turn_entry_id,
            },
            KnownDaemonEvent::TurnTextDelta { session_id, delta } => {
                Self::TurnTextDelta { session_id, delta }
            }
            KnownDaemonEvent::ThoughtDelta { session_id, delta } => {
                Self::ThoughtDelta { session_id, delta }
            }
            KnownDaemonEvent::TurnCompleted {
                session_id,
                entry_id,
                usage,
            } => Self::TurnCompleted {
                session_id,
                entry_id,
                usage,
            },
            KnownDaemonEvent::TurnError {
                session_id,
                message,
            } => Self::TurnError {
                session_id,
                message,
            },
            KnownDaemonEvent::ToolStarted { session_id, call } => {
                Self::ToolStarted { session_id, call }
            }
            KnownDaemonEvent::BashOutputChunk {
                session_id,
                call_id,
                task_id,
                channel,
                chunk,
            } => Self::BashOutputChunk {
                session_id,
                call_id,
                task_id,
                channel,
                chunk,
            },
            KnownDaemonEvent::ToolCompleted { session_id, result } => {
                Self::ToolCompleted { session_id, result }
            }
            KnownDaemonEvent::TaskExited { task } => Self::TaskExited { task },
            KnownDaemonEvent::ScheduleFired {
                schedule_id,
                session_id,
                prompt,
            } => Self::ScheduleFired {
                schedule_id,
                session_id,
                prompt,
            },
            KnownDaemonEvent::BoardPosted { message } => Self::BoardPosted { message },
            KnownDaemonEvent::MemberStateChanged {
                swarm_id,
                member,
                state,
            } => Self::MemberStateChanged {
                swarm_id,
                member,
                state,
            },
            KnownDaemonEvent::BranchSwitched {
                session_id,
                previous_head_id,
                new_head_id,
            } => Self::BranchSwitched {
                session_id,
                previous_head_id,
                new_head_id,
            },
            KnownDaemonEvent::SessionStateChanged { session_id, state } => {
                Self::SessionStateChanged { session_id, state }
            }
            KnownDaemonEvent::SessionEntryAppended { session_id, entry } => {
                Self::SessionEntryAppended { session_id, entry }
            }
            KnownDaemonEvent::SnapshotCatchUp {
                scope,
                latest_seq,
                snapshot,
            } => Self::SnapshotCatchUp {
                scope,
                latest_seq,
                snapshot,
            },
            KnownDaemonEvent::AgentHealthUpdated {
                session_id,
                swarm_id,
                member,
                health,
            } => Self::AgentHealthUpdated {
                session_id,
                swarm_id,
                member,
                health,
            },
            KnownDaemonEvent::ForensicCaptured {
                session_id,
                bundle_id,
                status,
                bundle_path,
                bundle_sha256,
                fault_class,
                summary,
            } => Self::ForensicCaptured {
                session_id,
                bundle_id,
                status,
                bundle_path,
                bundle_sha256,
                fault_class,
                summary,
            },
            KnownDaemonEvent::SubprocessStuckDetected {
                session_id,
                task_id,
                report,
            } => Self::SubprocessStuckDetected {
                session_id,
                task_id,
                report,
            },
            KnownDaemonEvent::StuckRecoveryStageChanged {
                session_id,
                recovery_id,
                op_id,
                dedup_key,
                stage,
                outcome,
            } => Self::StuckRecoveryStageChanged {
                session_id,
                recovery_id,
                op_id,
                dedup_key,
                stage,
                outcome,
            },
            KnownDaemonEvent::TurnRetryScheduled {
                session_id,
                fault_class,
                attempt,
                backoff_ms,
                clear_partial_draft,
            } => Self::TurnRetryScheduled {
                session_id,
                fault_class,
                attempt,
                backoff_ms,
                clear_partial_draft,
            },
            KnownDaemonEvent::CardUpserted { scope_id, card } => {
                Self::CardUpserted { scope_id, card }
            }
        }
    }
}

impl Serialize for DaemonEvent {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::TurnStarted {
                session_id,
                turn_entry_id,
            } => KnownDaemonEventRef::TurnStarted {
                session_id,
                turn_entry_id,
            }
            .serialize(serializer),
            Self::TurnTextDelta { session_id, delta } => {
                KnownDaemonEventRef::TurnTextDelta { session_id, delta }.serialize(serializer)
            }
            Self::ThoughtDelta { session_id, delta } => {
                KnownDaemonEventRef::ThoughtDelta { session_id, delta }.serialize(serializer)
            }
            Self::TurnCompleted {
                session_id,
                entry_id,
                usage,
            } => KnownDaemonEventRef::TurnCompleted {
                session_id,
                entry_id,
                usage,
            }
            .serialize(serializer),
            Self::TurnError {
                session_id,
                message,
            } => KnownDaemonEventRef::TurnError {
                session_id,
                message,
            }
            .serialize(serializer),
            Self::ToolStarted { session_id, call } => {
                KnownDaemonEventRef::ToolStarted { session_id, call }.serialize(serializer)
            }
            Self::BashOutputChunk {
                session_id,
                call_id,
                task_id,
                channel,
                chunk,
            } => KnownDaemonEventRef::BashOutputChunk {
                session_id,
                call_id,
                task_id,
                channel,
                chunk,
            }
            .serialize(serializer),
            Self::ToolCompleted { session_id, result } => {
                KnownDaemonEventRef::ToolCompleted { session_id, result }.serialize(serializer)
            }
            Self::TaskExited { task } => {
                KnownDaemonEventRef::TaskExited { task }.serialize(serializer)
            }
            Self::ScheduleFired {
                schedule_id,
                session_id,
                prompt,
            } => KnownDaemonEventRef::ScheduleFired {
                schedule_id,
                session_id,
                prompt,
            }
            .serialize(serializer),
            Self::BoardPosted { message } => {
                KnownDaemonEventRef::BoardPosted { message }.serialize(serializer)
            }
            Self::MemberStateChanged {
                swarm_id,
                member,
                state,
            } => KnownDaemonEventRef::MemberStateChanged {
                swarm_id,
                member,
                state,
            }
            .serialize(serializer),
            Self::BranchSwitched {
                session_id,
                previous_head_id,
                new_head_id,
            } => KnownDaemonEventRef::BranchSwitched {
                session_id,
                previous_head_id,
                new_head_id,
            }
            .serialize(serializer),
            Self::SessionStateChanged { session_id, state } => {
                KnownDaemonEventRef::SessionStateChanged { session_id, state }.serialize(serializer)
            }
            Self::SessionEntryAppended { session_id, entry } => {
                KnownDaemonEventRef::SessionEntryAppended { session_id, entry }
                    .serialize(serializer)
            }
            Self::SnapshotCatchUp {
                scope,
                latest_seq,
                snapshot,
            } => KnownDaemonEventRef::SnapshotCatchUp {
                scope,
                latest_seq,
                snapshot,
            }
            .serialize(serializer),
            Self::AgentHealthUpdated {
                session_id,
                swarm_id,
                member,
                health,
            } => KnownDaemonEventRef::AgentHealthUpdated {
                session_id,
                swarm_id,
                member,
                health,
            }
            .serialize(serializer),
            Self::ForensicCaptured {
                session_id,
                bundle_id,
                status,
                bundle_path,
                bundle_sha256,
                fault_class,
                summary,
            } => KnownDaemonEventRef::ForensicCaptured {
                session_id,
                bundle_id,
                status,
                bundle_path,
                bundle_sha256,
                fault_class,
                summary,
            }
            .serialize(serializer),
            Self::SubprocessStuckDetected {
                session_id,
                task_id,
                report,
            } => KnownDaemonEventRef::SubprocessStuckDetected {
                session_id,
                task_id,
                report,
            }
            .serialize(serializer),
            Self::StuckRecoveryStageChanged {
                session_id,
                recovery_id,
                op_id,
                dedup_key,
                stage,
                outcome,
            } => KnownDaemonEventRef::StuckRecoveryStageChanged {
                session_id,
                recovery_id,
                op_id,
                dedup_key,
                stage,
                outcome,
            }
            .serialize(serializer),
            Self::TurnRetryScheduled {
                session_id,
                fault_class,
                attempt,
                backoff_ms,
                clear_partial_draft,
            } => KnownDaemonEventRef::TurnRetryScheduled {
                session_id,
                fault_class,
                attempt,
                backoff_ms,
                clear_partial_draft,
            }
            .serialize(serializer),
            Self::CardUpserted { scope_id, card } => KnownDaemonEventRef::CardUpserted {
                scope_id,
                card: card.as_ref(),
            }
            .serialize(serializer),
            Self::Unknown {
                event_type,
                payload,
            } => {
                let mut obj = match payload {
                    Value::Object(map) => map.clone(),
                    other => {
                        let mut map = Map::new();
                        map.insert("payload".to_owned(), other.clone());
                        map
                    }
                };
                obj.insert("type".to_owned(), Value::String(event_type.clone()));
                Value::Object(obj).serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for DaemonEvent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Value::deserialize(deserializer)?;
        let Some(obj) = raw.as_object() else {
            return Err(de::Error::custom(
                "daemon event must be a JSON object with a 'type' field",
            ));
        };
        let Some(event_type) = obj.get("type").and_then(Value::as_str) else {
            return Err(de::Error::missing_field("type"));
        };
        if KNOWN_DAEMON_EVENT_TYPES.contains(&event_type) {
            let known: KnownDaemonEvent = serde_json::from_value(raw).map_err(de::Error::custom)?;
            Ok(known.into())
        } else {
            Ok(Self::Unknown {
                event_type: event_type.to_owned(),
                payload: raw,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_error_event_round_trips_as_snake_case_tag() {
        let ev = DaemonEvent::TurnError {
            session_id: SessionId::from("sess-err"),
            message: "Gemini authentication is not configured".to_owned(),
        };
        let encoded = serde_json::to_value(&ev).expect("serialize TurnError");
        assert_eq!(encoded["type"], serde_json::json!("turn_error"));
        assert_eq!(encoded["session_id"], serde_json::json!("sess-err"));
        assert_eq!(
            encoded["message"],
            serde_json::json!("Gemini authentication is not configured")
        );
        let decoded: DaemonEvent = serde_json::from_value(encoded).expect("deserialize TurnError");
        assert_eq!(decoded, ev);
    }

    #[test]
    fn unknown_future_event_variant_deserializes_forward_compatibly_and_known_fails_closed() {
        let future = serde_json::json!({
            "type": "peer_telemetry_updated_v3",
            "peer_id": "abc",
            "rtt_ms": 7
        });
        let decoded: DaemonEvent =
            serde_json::from_value(future.clone()).expect("decode unknown event");
        assert_eq!(
            decoded,
            DaemonEvent::Unknown {
                event_type: "peer_telemetry_updated_v3".to_owned(),
                payload: future.clone(),
            }
        );
        let reencoded = serde_json::to_value(&decoded).expect("re-encode unknown event");
        assert_eq!(reencoded, future);

        // Missing 'type' tag must still fail closed.
        assert!(serde_json::from_value::<DaemonEvent>(serde_json::json!({"foo": 1})).is_err());
        // Known variant missing required fields must still fail closed.
        assert!(
            serde_json::from_value::<DaemonEvent>(serde_json::json!({"type": "turn_error"}))
                .is_err()
        );
    }
}
