use serde::{Deserialize, Serialize};

pub use mesh_wire::rpc::{RpcError, RpcId, RpcOutcome, RpcRequest, RpcResponse};

use crate::event::DaemonEvent;
use crate::scope::ScopeId;
use crate::session::SessionId;
use crate::swarm::SwarmId;

/// Subscription scope for sequenced daemon events (ADR 0005, PR-05).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum EventScope {
    Global,
    Session(SessionId),
    Swarm(SwarmId),
    Scope(ScopeId),
}

/// Monotonically sequenced event envelope supporting reconnect replay (ADR 0005, PR-05, ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub seq: u64,
    pub scope: EventScope,
    pub event: DaemonEvent,
}

/// Multiplexed server-to-client newline-delimited frame shared across local Unix
/// socket, TUI, headless CLI, and `epsilon ssh` stdio bridges (ADR 0005, PR-05).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum ServerFrame {
    Response(RpcResponse),
    Event(Box<EventEnvelope>),
}

impl ServerFrame {
    pub fn response(response: RpcResponse) -> Self {
        Self::Response(response)
    }

    pub fn event(envelope: EventEnvelope) -> Self {
        Self::Event(Box::new(envelope))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::session::SessionState;

    #[test]
    fn event_envelope_and_daemon_event_ignore_unknown_fields_forward_compat() {
        let frame: ServerFrame = serde_json::from_str(
            r#"{"frame":"event","seq":5,"scope":{"kind":"global"},"future_meta":true,"event":{"type":"future_event_v9","x":1}}"#,
        )
        .expect("EventEnvelope and DaemonEvent ignore unknown fields/variants");
        match frame {
            ServerFrame::Event(env) => {
                assert_eq!(env.seq, 5);
                assert_eq!(env.scope, EventScope::Global);
                assert!(matches!(
                    env.event,
                    DaemonEvent::Unknown { ref event_type, .. } if event_type == "future_event_v9"
                ));
            }
            other => panic!("expected event frame, got {other:?}"),
        }
    }

    #[test]
    fn server_frame_multiplexes_responses_and_events_fail_closed() {
        let resp_frame = ServerFrame::Response(RpcResponse::ok(9u64, Value::Null));
        let resp_wire = serde_json::to_string(&resp_frame).expect("serialize response frame");
        assert_eq!(resp_wire, r#"{"frame":"response","id":9,"result":null}"#);
        let decoded_resp: ServerFrame =
            serde_json::from_str(&resp_wire).expect("deserialize response frame");
        assert_eq!(decoded_resp, resp_frame);

        let event_frame = ServerFrame::event(EventEnvelope {
            seq: 11,
            scope: EventScope::Session(SessionId::from("sess-1")),
            event: DaemonEvent::SessionStateChanged {
                session_id: SessionId::from("sess-1"),
                state: SessionState::Streaming,
            },
        });
        let event_wire = serde_json::to_string(&event_frame).expect("serialize event frame");
        let decoded_event: ServerFrame =
            serde_json::from_str(&event_wire).expect("deserialize event frame");
        assert_eq!(decoded_event, event_frame);

        // Fail closed on malformed response wrapped inside ServerFrame.
        assert!(serde_json::from_str::<ServerFrame>(r#"{"frame":"response","id":1}"#).is_err());
        assert!(
            serde_json::from_str::<ServerFrame>(
                r#"{"frame":"response","id":1,"result":null,"error":{"code":-1,"message":"x"}}"#
            )
            .is_err()
        );
        // Fail closed on unknown frame tag.
        assert!(serde_json::from_str::<ServerFrame>(r#"{"frame":"unknown","id":1}"#).is_err());
    }
}
