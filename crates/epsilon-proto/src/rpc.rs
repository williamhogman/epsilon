use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::event::DaemonEvent;
use crate::scope::ScopeId;
use crate::session::SessionId;
use crate::swarm::SwarmId;

/// JSON-RPC request/response correlation identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    Number(u64),
    String(String),
}

impl From<u64> for RpcId {
    fn from(value: u64) -> Self {
        Self::Number(value)
    }
}

impl From<String> for RpcId {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for RpcId {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

/// Newline-delimited JSON-RPC request frame (ADR 0005, ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: RpcId,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl RpcRequest {
    pub fn new(id: impl Into<RpcId>, method: impl Into<String>, params: Value) -> Self {
        Self {
            id: id.into(),
            method: method.into(),
            params,
        }
    }

    /// Extract any `_must_understand` modifier keys from `params` (`ADR 0024`).
    ///
    /// Returns an empty list when `_must_understand` is absent; fails closed if the field is
    /// present with a non-array value or contains non-string/empty entries.
    pub fn must_understand(&self) -> Result<Vec<String>, String> {
        let Some(raw) = self
            .params
            .as_object()
            .and_then(|m| m.get("_must_understand"))
        else {
            return Ok(Vec::new());
        };
        let Some(items) = raw.as_array() else {
            return Err("'_must_understand' must be a JSON array of strings".to_owned());
        };
        let mut keys = Vec::with_capacity(items.len());
        for item in items {
            let Some(key) = item.as_str() else {
                return Err("'_must_understand' entries must be strings".to_owned());
            };
            if key.trim().is_empty() {
                return Err("'_must_understand' entries must be non-empty".to_owned());
            }
            keys.push(key.to_owned());
        }
        Ok(keys)
    }
}

/// Structured JSON-RPC error payload (ADR 0005, ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }
}

/// Mutually exclusive JSON-RPC response outcome (ADR 0005, PR-05, PR-08).
#[derive(Debug, Clone, PartialEq)]
pub enum RpcOutcome {
    Ok(Value),
    Err(RpcError),
}

/// Newline-delimited JSON-RPC response frame (ADR 0005, PR-05, PR-08).
///
/// Guarantees mutually exclusive `result` vs `error` fields on the wire and
/// preserves `result: null` losslessly as `RpcOutcome::Ok(Value::Null)`.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcResponse {
    pub id: RpcId,
    pub outcome: RpcOutcome,
}

impl RpcResponse {
    pub fn ok(id: impl Into<RpcId>, result: Value) -> Self {
        Self {
            id: id.into(),
            outcome: RpcOutcome::Ok(result),
        }
    }

    pub fn err(id: impl Into<RpcId>, error: RpcError) -> Self {
        Self {
            id: id.into(),
            outcome: RpcOutcome::Err(error),
        }
    }

    pub fn result(&self) -> Option<&Value> {
        match &self.outcome {
            RpcOutcome::Ok(value) => Some(value),
            RpcOutcome::Err(_) => None,
        }
    }

    pub fn error(&self) -> Option<&RpcError> {
        match &self.outcome {
            RpcOutcome::Ok(_) => None,
            RpcOutcome::Err(err) => Some(err),
        }
    }
}

impl Serialize for RpcResponse {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("RpcResponse", 2)?;
        state.serialize_field("id", &self.id)?;
        match &self.outcome {
            RpcOutcome::Ok(result) => state.serialize_field("result", result)?,
            RpcOutcome::Err(error) => state.serialize_field("error", error)?,
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for RpcResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Id,
            Result,
            Error,
            #[serde(other)]
            Ignore,
        }

        struct RpcResponseVisitor;

        impl<'de> Visitor<'de> for RpcResponseVisitor {
            type Value = RpcResponse;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a JSON-RPC response object with 'id' and exactly one of 'result' or 'error'",
                )
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut id: Option<RpcId> = None;
                let mut result: Option<Value> = None;
                let mut error: Option<RpcError> = None;

                while let Some(key) = map.next_key::<Field>()? {
                    match key {
                        Field::Id => {
                            if id.is_some() {
                                return Err(de::Error::duplicate_field("id"));
                            }
                            id = Some(map.next_value()?);
                        }
                        Field::Result => {
                            if result.is_some() {
                                return Err(de::Error::duplicate_field("result"));
                            }
                            result = Some(map.next_value::<Value>()?);
                        }
                        Field::Error => {
                            if error.is_some() {
                                return Err(de::Error::duplicate_field("error"));
                            }
                            error = Some(map.next_value::<RpcError>()?);
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                let id = id.ok_or_else(|| de::Error::missing_field("id"))?;
                let outcome = match (result, error) {
                    (Some(value), None) => RpcOutcome::Ok(value),
                    (None, Some(err)) => RpcOutcome::Err(err),
                    (None, None) => {
                        return Err(de::Error::custom(
                            "JSON-RPC response must contain either 'result' or 'error'",
                        ));
                    }
                    (Some(_), Some(_)) => {
                        return Err(de::Error::custom(
                            "JSON-RPC response must not contain both 'result' and 'error'",
                        ));
                    }
                };

                Ok(RpcResponse { id, outcome })
            }
        }

        deserializer.deserialize_struct(
            "RpcResponse",
            &["id", "result", "error"],
            RpcResponseVisitor,
        )
    }
}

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
    use serde_json::{Value, json};

    use super::*;
    use crate::session::SessionState;

    #[test]
    fn rpc_response_ok_null_round_trip_verbatim() {
        let resp = RpcResponse::ok(42u64, Value::Null);
        let wire = serde_json::to_string(&resp).expect("serialize ok(null)");
        assert_eq!(wire, r#"{"id":42,"result":null}"#);

        let decoded: RpcResponse = serde_json::from_str(&wire).expect("deserialize ok(null)");
        assert_eq!(decoded, resp);
        assert_eq!(decoded.result(), Some(&Value::Null));
        assert_eq!(decoded.error(), None);
    }

    #[test]
    fn rpc_response_err_round_trip() {
        let resp = RpcResponse::err(
            "req-7",
            RpcError::new(RpcError::METHOD_NOT_FOUND, "unknown method")
                .with_data(json!({ "method": "nope" })),
        );
        let wire = serde_json::to_string(&resp).expect("serialize err");
        let decoded: RpcResponse = serde_json::from_str(&wire).expect("deserialize err");
        assert_eq!(decoded, resp);
        assert_eq!(decoded.result(), None);
        assert_eq!(decoded.error().unwrap().code, RpcError::METHOD_NOT_FOUND);
    }

    #[test]
    fn rpc_response_rejects_missing_both_result_and_error() {
        let err = serde_json::from_str::<RpcResponse>(r#"{"id":1}"#).unwrap_err();
        assert!(err.to_string().contains("either 'result' or 'error'"));
    }

    #[test]
    fn rpc_response_rejects_having_both_result_and_error() {
        let err = serde_json::from_str::<RpcResponse>(
            r#"{"id":1,"result":{"ok":true},"error":{"code":-32600,"message":"bad"}}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("both 'result' and 'error'"));

        let err_null = serde_json::from_str::<RpcResponse>(
            r#"{"id":1,"result":null,"error":{"code":-32600,"message":"bad"}}"#,
        )
        .unwrap_err();
        assert!(err_null.to_string().contains("both 'result' and 'error'"));
    }

    #[test]
    fn rpc_response_rejects_null_error_and_ignores_unknown_fields_forward_compat() {
        assert!(serde_json::from_str::<RpcResponse>(r#"{"id":1,"error":null}"#).is_err());

        // Forward-compatible wire envelopes ignore unknown additive keys (ADR 0024).
        let resp: RpcResponse =
            serde_json::from_str(r#"{"id":1,"result":true,"extra":{"nested":2}}"#)
                .expect("RpcResponse ignores unknown fields");
        assert_eq!(resp, RpcResponse::ok(1u64, json!(true)));

        let err_resp: RpcResponse = serde_json::from_str(
            r#"{"id":"r2","error":{"code":-32044,"message":"skew","future_hint":"v3"},"meta":9}"#,
        )
        .expect("RpcError and RpcResponse ignore unknown fields");
        assert_eq!(err_resp.error().unwrap().code, -32044);

        let req: RpcRequest = serde_json::from_str(
            r#"{"id":7,"method":"daemon.info","params":{"_must_understand":["strict_v3"]},"trace_id":"abc"}"#,
        )
        .expect("RpcRequest ignores unknown fields");
        assert_eq!(req.must_understand().unwrap(), vec!["strict_v3".to_owned()]);

        let bad_req = RpcRequest::new(
            1u64,
            "daemon.info",
            json!({"_must_understand": "not-array"}),
        );
        assert!(bad_req.must_understand().is_err());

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
