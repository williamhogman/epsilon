//! Wire types for `[D79]` / `[D82]` zero-token session telemetry and reflection policy
//! (`PR-01`, `PR-08`).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{ProjectSlug, SessionId, SwarmId};

/// Maximum UTF-8 byte length for a git commit reference (`PR-08`).
pub const MAX_COMMIT_REF_LEN: usize = 64;

/// Default bounded query limit for `telemetry.sessions` (`PR-08`).
pub const DEFAULT_TELEMETRY_QUERY_LIMIT: usize = 100;

/// Hard upper bound for `telemetry.sessions` query `limit` (`PR-08`).
pub const MAX_TELEMETRY_QUERY_LIMIT: usize = 1000;

/// Per-project policy controlling gated post-session self-reflection (`[D79]`).
///
/// Zero-token [`SessionMetrics`] are always recorded regardless of policy.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReflectionPolicy {
    /// Zero-token metrics only; never spawn an automatic post-session reflector.
    Off,
    /// Spawn a fresh-context `builtin:self-reflect` session only when zero-token metrics detect
    /// an anomaly (default, `[D79]`).
    #[default]
    OnAnomaly,
    /// Spawn a fresh-context `builtin:self-reflect` session after every completed non-reflector
    /// session.
    Always,
}

impl ReflectionPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::OnAnomaly => "on_anomaly",
            Self::Always => "always",
        }
    }
}

impl fmt::Display for ReflectionPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReflectionPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" | "none" => Ok(Self::Off),
            "on_anomaly" | "on-anomaly" | "anomaly" => Ok(Self::OnAnomaly),
            "always" | "on" => Ok(Self::Always),
            other => Err(format!(
                "invalid reflection policy '{other}' (expected off, on_anomaly, or always)"
            )),
        }
    }
}

/// Terminal outcome classification for a recorded session (`[D79]`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SessionOutcome {
    Completed,
    Error,
    Aborted,
    #[default]
    Unknown,
}

impl SessionOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Error => "error",
            Self::Aborted => "aborted",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for SessionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic zero-token per-session telemetry appended to `<home>/telemetry/sessions.jsonl`
/// (`[D79]`, `PR-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionMetrics {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    pub recorded_at_ms: u64,
    pub turns: u32,
    pub tool_calls: u32,
    pub tool_errors: u32,
    pub repeated_failed_cmds: u32,
    pub cache_hit_ratio: f64,
    pub sleep_calls: u32,
    pub compactions: u32,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub wall_ms: u64,
    #[serde(default)]
    pub outcome: SessionOutcome,
}

/// Zero-token telemetry & reflection health summary returned by `telemetry.status` (`[D79]`,
/// `[D82]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryStatus {
    pub total_unique_sessions_audited: u32,
    pub anomalous_sessions: u32,
    #[serde(default)]
    pub total_tool_errors: u32,
    #[serde(default)]
    pub total_repeated_failed_cmds: u32,
    #[serde(default)]
    pub total_sleep_calls: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_cache_hit_ratio: Option<f64>,
    #[serde(default)]
    pub project_policies: BTreeMap<String, ReflectionPolicy>,
    pub auto_reflection_enabled: bool,
    pub in_flight_reflectors: u32,
}

/// Backwards-compatible alias for [`TelemetryStatus`].
pub type FlywheelHealthStatus = TelemetryStatus;

/// Fail-closed validation for git commit references (`PR-08`):
/// `1..=64` trimmed non-whitespace printable ASCII characters with no control chars.
pub fn is_valid_commit_ref(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_COMMIT_REF_LEN {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflection_policy_parse_and_roundtrip() {
        assert_eq!(ReflectionPolicy::default(), ReflectionPolicy::OnAnomaly);
        assert_eq!(
            "off".parse::<ReflectionPolicy>().unwrap(),
            ReflectionPolicy::Off
        );
        assert_eq!(
            "on-anomaly".parse::<ReflectionPolicy>().unwrap(),
            ReflectionPolicy::OnAnomaly
        );
        assert_eq!(
            "always".parse::<ReflectionPolicy>().unwrap(),
            ReflectionPolicy::Always
        );
        assert!("bogus".parse::<ReflectionPolicy>().is_err());

        for policy in [
            ReflectionPolicy::Off,
            ReflectionPolicy::OnAnomaly,
            ReflectionPolicy::Always,
        ] {
            let json = serde_json::to_string(&policy).unwrap();
            let parsed: ReflectionPolicy = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, policy);
        }
    }

    #[test]
    fn session_metrics_and_telemetry_status_roundtrip() {
        let metrics = SessionMetrics {
            session_id: SessionId::from("sess-1"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: Some("solo".to_owned()),
            recorded_at_ms: 1_700_000_000_000,
            turns: 4,
            tool_calls: 6,
            tool_errors: 1,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.85,
            sleep_calls: 0,
            compactions: 0,
            prompt_tokens: 10_000,
            cached_tokens: 8_500,
            output_tokens: 1_200,
            total_tokens: 11_200,
            wall_ms: 4_500,
            outcome: SessionOutcome::Completed,
        };
        let encoded = serde_json::to_string(&metrics).unwrap();
        let decoded: SessionMetrics = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, metrics);

        let mut policies = BTreeMap::new();
        policies.insert("epsilon".to_owned(), ReflectionPolicy::OnAnomaly);
        let status = TelemetryStatus {
            total_unique_sessions_audited: 5,
            anomalous_sessions: 1,
            total_tool_errors: 3,
            total_repeated_failed_cmds: 1,
            total_sleep_calls: 0,
            avg_cache_hit_ratio: Some(0.82),
            project_policies: policies,
            auto_reflection_enabled: true,
            in_flight_reflectors: 0,
        };
        let enc_status = serde_json::to_string(&status).unwrap();
        let dec_status: TelemetryStatus = serde_json::from_str(&enc_status).unwrap();
        assert_eq!(dec_status, status);
    }

    #[test]
    fn commit_ref_validation_fails_closed() {
        assert!(is_valid_commit_ref("deadbeef1234"));
        assert!(is_valid_commit_ref("v0.1.0-rc1"));
        assert!(!is_valid_commit_ref(""));
        assert!(!is_valid_commit_ref("bad ref"));
        assert!(!is_valid_commit_ref("bad\nref"));
        assert!(!is_valid_commit_ref(&"a".repeat(MAX_COMMIT_REF_LEN + 1)));
    }
}
