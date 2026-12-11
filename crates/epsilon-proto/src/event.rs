use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::TokenUsage;
use crate::rpc::EventScope;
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

/// Typed real-time events streamed by the daemon over RPC (ADR 0005, ADR 0010).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonEvent {
    TurnStarted {
        session_id: SessionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<TokenUsage>,
    },
    ToolStarted {
        session_id: SessionId,
        call: ToolCall,
    },
    BashOutputChunk {
        session_id: SessionId,
        call_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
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
}
