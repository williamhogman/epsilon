//! Pure-Rust Full-Duplex Realtime Audio Voice Seam (`[Q-VOICE-PROVIDER-BOUNDARY]`, ADR 0025).
//!
//! Designed around full-duplex realtime model audio providers (OpenAI Realtime / Gemini Live
//! duplex) rather than OS `Speech`/`AVSpeechSynthesizer` glue. Performs zero audio I/O and
//! strictly uses quantized `u8` (`0..=100`) audio levels for deterministic replay (`PR-01`).

use epsilon_proto::{PeerId, SessionId, SwarmId};
use serde::{Deserialize, Serialize};

/// Destination context bound to an active duplex realtime audio session.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VoiceTarget {
    #[default]
    ActiveDestination,
    ChiefOfStaff {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
    },
    SwarmBoard {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        swarm_id: SwarmId,
    },
    Session {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        session_id: SessionId,
    },
    InboxCardReply {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        card_id: String,
    },
}

impl VoiceTarget {
    pub fn peer_id(&self) -> Option<&PeerId> {
        match self {
            Self::ActiveDestination => None,
            Self::ChiefOfStaff { peer_id }
            | Self::SwarmBoard { peer_id, .. }
            | Self::Session { peer_id, .. }
            | Self::InboxCardReply { peer_id, .. } => peer_id.as_ref(),
        }
    }
}

/// Full-duplex realtime voice session state machine.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum VoiceSessionPhase {
    #[default]
    Idle,
    Connecting {
        target: VoiceTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_hint: Option<String>,
        started_at_ms: u64,
    },
    Live {
        target: VoiceTarget,
        session_id: String,
        provider: String,
        sample_rate_hz: u32,
        mic_muted: bool,
        user_speaking: bool,
        model_speaking: bool,
        /// Quantized mic input level `0..=100` (deterministic, zero float NaN).
        input_level: u8,
        /// Quantized model audio output level `0..=100`.
        output_level: u8,
        partial_user_transcript: String,
        partial_model_transcript: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_response_id: Option<String>,
        started_at_ms: u64,
        turn_count: u32,
    },
    AwaitingToolConfirmation {
        target: VoiceTarget,
        session_id: String,
        call_id: String,
        summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
    },
    Reconnecting {
        target: VoiceTarget,
        attempt: u32,
        reason: String,
    },
    Error {
        code: String,
        message: String,
        recoverable: bool,
    },
}

/// Events fed into `UiModel` by a host duplex realtime audio provider adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum VoiceHostEvent {
    SessionReady {
        session_id: String,
        sample_rate_hz: u32,
        provider: String,
    },
    AudioLevels {
        input_level: u8,
        output_level: u8,
    },
    UserSpeechStarted,
    UserSpeechStopped,
    UserTranscriptDelta {
        text: String,
        is_final: bool,
    },
    ModelAudioStarted {
        response_id: String,
    },
    ModelAudioStopped {
        response_id: String,
    },
    ModelTranscriptDelta {
        response_id: String,
        text: String,
        is_final: bool,
    },
    BargeInDetected {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interrupted_response_id: Option<String>,
    },
    ToolCallPendingConfirmation {
        call_id: String,
        summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
    },
    Disconnected {
        reason: String,
        recoverable: bool,
    },
    Error {
        code: String,
        message: String,
        recoverable: bool,
    },
}

/// Effects emitted by `UiModel` (`UiEffect::Voice`) for the host duplex audio adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum VoiceEffect {
    OpenDuplexSession {
        target: VoiceTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_context_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_id: Option<PeerId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_hint: Option<String>,
    },
    CloseDuplexSession {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
    SetMicMuted {
        muted: bool,
    },
    InterruptModelAudio {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
    },
    SendTextTurn {
        text: String,
    },
    ResolveToolConfirmation {
        call_id: String,
        approved: bool,
    },
}

/// Pure voice bar state inside `UiModel`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VoiceBarState {
    pub phase: VoiceSessionPhase,
    pub preferred_provider: Option<String>,
}

impl VoiceBarState {
    pub fn is_active(&self) -> bool {
        !matches!(
            self.phase,
            VoiceSessionPhase::Idle | VoiceSessionPhase::Error { .. }
        )
    }

    pub fn active_session_id(&self) -> Option<&str> {
        match &self.phase {
            VoiceSessionPhase::Live { session_id, .. }
            | VoiceSessionPhase::AwaitingToolConfirmation { session_id, .. } => {
                Some(session_id.as_str())
            }
            _ => None,
        }
    }

    /// Start connecting a full-duplex realtime session; emits [`VoiceEffect::OpenDuplexSession`].
    pub fn start_session(
        &mut self,
        target: VoiceTarget,
        session_context_id: Option<String>,
        peer_id: Option<PeerId>,
        provider_hint: Option<String>,
        now_ms: u64,
    ) -> Vec<VoiceEffect> {
        let mut effects = Vec::new();
        if let Some(prev_id) = self.active_session_id().map(str::to_owned) {
            effects.push(VoiceEffect::CloseDuplexSession {
                session_id: Some(prev_id),
            });
        }
        let provider = provider_hint.or_else(|| self.preferred_provider.clone());
        self.phase = VoiceSessionPhase::Connecting {
            target: target.clone(),
            provider_hint: provider.clone(),
            started_at_ms: now_ms,
        };
        effects.push(VoiceEffect::OpenDuplexSession {
            target,
            session_context_id,
            peer_id,
            provider_hint: provider,
        });
        effects
    }

    /// Stop the current voice session cleanly.
    pub fn stop_session(&mut self) -> Vec<VoiceEffect> {
        let session_id = self.active_session_id().map(str::to_owned);
        let was_idle = matches!(self.phase, VoiceSessionPhase::Idle);
        self.phase = VoiceSessionPhase::Idle;
        if was_idle {
            Vec::new()
        } else {
            vec![VoiceEffect::CloseDuplexSession { session_id }]
        }
    }

    /// Toggle microphone mute while live.
    pub fn set_mic_muted(&mut self, muted: bool) -> Vec<VoiceEffect> {
        if let VoiceSessionPhase::Live { mic_muted, .. } = &mut self.phase {
            *mic_muted = muted;
            vec![VoiceEffect::SetMicMuted { muted }]
        } else {
            Vec::new()
        }
    }

    /// Trigger explicit barge-in interruption of model speech.
    pub fn barge_in(&mut self) -> Vec<VoiceEffect> {
        if let VoiceSessionPhase::Live {
            model_speaking,
            active_response_id,
            output_level,
            ..
        } = &mut self.phase
        {
            let response_id = active_response_id.take();
            *model_speaking = false;
            *output_level = 0;
            vec![VoiceEffect::InterruptModelAudio { response_id }]
        } else {
            Vec::new()
        }
    }

    /// Resolve a pending voice-initiated tool confirmation.
    pub fn resolve_tool_confirmation(
        &mut self,
        call_id: &str,
        approved: bool,
        now_ms: u64,
    ) -> Vec<VoiceEffect> {
        let next = match &self.phase {
            VoiceSessionPhase::AwaitingToolConfirmation {
                target,
                session_id,
                call_id: pending_id,
                ..
            } if pending_id == call_id => Some((target.clone(), session_id.clone())),
            _ => None,
        };
        if let Some((target, session_id)) = next {
            self.phase = VoiceSessionPhase::Live {
                target,
                session_id,
                provider: self
                    .preferred_provider
                    .clone()
                    .unwrap_or_else(|| "realtime".to_owned()),
                sample_rate_hz: 24_000,
                mic_muted: false,
                user_speaking: false,
                model_speaking: false,
                input_level: 0,
                output_level: 0,
                partial_user_transcript: String::new(),
                partial_model_transcript: String::new(),
                active_response_id: None,
                started_at_ms: now_ms,
                turn_count: 0,
            };
            vec![VoiceEffect::ResolveToolConfirmation {
                call_id: call_id.to_owned(),
                approved,
            }]
        } else {
            Vec::new()
        }
    }

    /// Apply an inbound [`VoiceHostEvent`] from the host duplex realtime provider.
    pub fn apply_host_event(&mut self, event: VoiceHostEvent, now_ms: u64) -> Vec<VoiceEffect> {
        match event {
            VoiceHostEvent::SessionReady {
                session_id,
                sample_rate_hz,
                provider,
            } => {
                let target = match &self.phase {
                    VoiceSessionPhase::Connecting { target, .. }
                    | VoiceSessionPhase::Reconnecting { target, .. }
                    | VoiceSessionPhase::Live { target, .. } => target.clone(),
                    _ => VoiceTarget::ActiveDestination,
                };
                self.preferred_provider = Some(provider.clone());
                self.phase = VoiceSessionPhase::Live {
                    target,
                    session_id,
                    provider,
                    sample_rate_hz,
                    mic_muted: false,
                    user_speaking: false,
                    model_speaking: false,
                    input_level: 0,
                    output_level: 0,
                    partial_user_transcript: String::new(),
                    partial_model_transcript: String::new(),
                    active_response_id: None,
                    started_at_ms: now_ms,
                    turn_count: 0,
                };
                Vec::new()
            }
            VoiceHostEvent::AudioLevels {
                input_level,
                output_level,
            } => {
                if let VoiceSessionPhase::Live {
                    input_level: il,
                    output_level: ol,
                    ..
                } = &mut self.phase
                {
                    *il = input_level.min(100);
                    *ol = output_level.min(100);
                }
                Vec::new()
            }
            VoiceHostEvent::UserSpeechStarted => {
                if let VoiceSessionPhase::Live {
                    user_speaking,
                    model_speaking,
                    active_response_id,
                    ..
                } = &mut self.phase
                {
                    *user_speaking = true;
                    if *model_speaking {
                        let response_id = active_response_id.take();
                        *model_speaking = false;
                        return vec![VoiceEffect::InterruptModelAudio { response_id }];
                    }
                }
                Vec::new()
            }
            VoiceHostEvent::UserSpeechStopped => {
                if let VoiceSessionPhase::Live { user_speaking, .. } = &mut self.phase {
                    *user_speaking = false;
                }
                Vec::new()
            }
            VoiceHostEvent::UserTranscriptDelta { text, is_final } => {
                if let VoiceSessionPhase::Live {
                    partial_user_transcript,
                    turn_count,
                    ..
                } = &mut self.phase
                {
                    if is_final {
                        *partial_user_transcript = text;
                        *turn_count = turn_count.saturating_add(1);
                    } else {
                        partial_user_transcript.push_str(&text);
                    }
                }
                Vec::new()
            }
            VoiceHostEvent::ModelAudioStarted { response_id } => {
                if let VoiceSessionPhase::Live {
                    model_speaking,
                    active_response_id,
                    partial_model_transcript,
                    ..
                } = &mut self.phase
                {
                    *model_speaking = true;
                    *active_response_id = Some(response_id);
                    partial_model_transcript.clear();
                }
                Vec::new()
            }
            VoiceHostEvent::ModelAudioStopped { response_id } => {
                if let VoiceSessionPhase::Live {
                    model_speaking,
                    active_response_id,
                    output_level,
                    ..
                } = &mut self.phase
                    && active_response_id.as_deref() == Some(response_id.as_str())
                {
                    *model_speaking = false;
                    *active_response_id = None;
                    *output_level = 0;
                }
                Vec::new()
            }
            VoiceHostEvent::ModelTranscriptDelta {
                response_id,
                text,
                is_final,
            } => {
                if let VoiceSessionPhase::Live {
                    active_response_id,
                    partial_model_transcript,
                    ..
                } = &mut self.phase
                {
                    if active_response_id.is_none() {
                        *active_response_id = Some(response_id);
                    }
                    if is_final {
                        *partial_model_transcript = text;
                    } else {
                        partial_model_transcript.push_str(&text);
                    }
                }
                Vec::new()
            }
            VoiceHostEvent::BargeInDetected {
                interrupted_response_id,
            } => {
                if let VoiceSessionPhase::Live {
                    model_speaking,
                    active_response_id,
                    output_level,
                    ..
                } = &mut self.phase
                {
                    *model_speaking = false;
                    *output_level = 0;
                    let rid = interrupted_response_id.or_else(|| active_response_id.take());
                    *active_response_id = None;
                    return vec![VoiceEffect::InterruptModelAudio { response_id: rid }];
                }
                Vec::new()
            }
            VoiceHostEvent::ToolCallPendingConfirmation {
                call_id,
                summary,
                expires_at_ms,
            } => {
                if let VoiceSessionPhase::Live {
                    target, session_id, ..
                } = &self.phase
                {
                    self.phase = VoiceSessionPhase::AwaitingToolConfirmation {
                        target: target.clone(),
                        session_id: session_id.clone(),
                        call_id,
                        summary,
                        expires_at_ms,
                    };
                }
                Vec::new()
            }
            VoiceHostEvent::Disconnected {
                reason,
                recoverable,
            } => {
                if recoverable {
                    let (target, attempt) = match &self.phase {
                        VoiceSessionPhase::Live { target, .. }
                        | VoiceSessionPhase::Connecting { target, .. } => (target.clone(), 1),
                        VoiceSessionPhase::Reconnecting {
                            target, attempt, ..
                        } => (target.clone(), attempt.saturating_add(1)),
                        _ => (VoiceTarget::ActiveDestination, 1),
                    };
                    self.phase = VoiceSessionPhase::Reconnecting {
                        target,
                        attempt,
                        reason,
                    };
                } else {
                    self.phase = VoiceSessionPhase::Error {
                        code: "disconnected".to_owned(),
                        message: reason,
                        recoverable: false,
                    };
                }
                Vec::new()
            }
            VoiceHostEvent::Error {
                code,
                message,
                recoverable,
            } => {
                self.phase = VoiceSessionPhase::Error {
                    code,
                    message,
                    recoverable,
                };
                Vec::new()
            }
        }
    }
}

/// Sectional pull projection of the duplex Voice Mode Bar (`DirtySections::VOICE_BAR`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VoiceBarView {
    pub visible: bool,
    pub active: bool,
    pub phase: VoiceSessionPhase,
}
