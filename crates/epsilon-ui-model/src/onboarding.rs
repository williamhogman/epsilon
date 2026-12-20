//! Canonical Pure Layer-5 Onboarding Stage 0–3 State Machine & Calm Empty-State Projections
//! shared identically across Web (WASM), macOS (SwiftUI), iOS (SwiftUI), and TUI (`ratatui`)
//! (`ADR 0025`, `ADR 0011`, `PR-01`, `PR-08`).
//!
//! Security & Correctness Invariants:
//! - Strictly pure L5 (`BTreeMap`/`BTreeSet` only, zero I/O, zero async, zero wall-clock).
//! - NEVER stores raw API keys or credentials; only tracks non-secret readiness booleans,
//!   provider diagnostic messages, and ephemeral pairing session views.
//! - Eliminates false-green offline states: `EmptyStateKind::InboxAllClear` / `"All clear"`
//!   is NEVER emitted unless `daemon_connected && (!is_ios || device_paired)`.

use serde::{Deserialize, Serialize};

use crate::capabilities::{SurfaceCapabilities, SurfaceKind};
use crate::state::WebUiState;
use crate::transport::{ActiveModal, ConnectionStatus, WebView};

/// Total canonical onboarding stages (`0..=3`).
pub const ONBOARDING_TOTAL_STEPS: u8 = 4;

/// Canonical 4-stage progressive onboarding state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStage {
    /// Stage 0: Daemon offline/connecting/error, or iOS surface with 0 paired peers.
    Stage0ConnectionHealth,
    /// Stage 1: Connected (and paired on iOS), but no model provider is configured yet.
    Stage1ProviderSetup,
    /// Stage 2: Connected and model provider ready, but 0 projects and 0 swarms exist.
    Stage2FirstWorkspace,
    /// Stage 3: Connected, model configured, >= 1 project/workspace (pairing & Day-1 CoS launch).
    Stage3PairAndLaunch,
}

impl OnboardingStage {
    #[must_use]
    pub const fn stage_index(self) -> u8 {
        match self {
            Self::Stage0ConnectionHealth => 0,
            Self::Stage1ProviderSetup => 1,
            Self::Stage2FirstWorkspace => 2,
            Self::Stage3PairAndLaunch => 3,
        }
    }
}

/// Visual status for each ordered onboarding step in Stages 0–3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStepStatus {
    Done,
    ActionNeeded,
    Ready,
    Locked,
}

/// One step in the canonical 4-step onboarding checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingStepView {
    pub stage_index: u8,
    pub status: OnboardingStepStatus,
    pub title: String,
    pub detail: String,
    pub action_id: String,
}

/// Live provider readiness snapshot derived from `daemon.info`, `daemon.reload_config`, and
/// `daemon.configure_provider` (STRICTLY ZERO secret material).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingReadinessView {
    pub default_model: String,
    pub default_provider: String,
    pub model_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_auth_error: Option<String>,
    pub gemini_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_error: Option<String>,
    pub openai_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openai_error: Option<String>,
    pub env_file_path: String,
    pub env_file_loaded: bool,
    pub reload_in_flight: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reload_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reload_error: Option<String>,
}

/// Actionable offline recovery metadata rendered whenever the daemon is unreachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonOfflineRecoveryView {
    pub socket_path: String,
    pub reconnect_attempt: u32,
    pub starting_local_daemon: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub cli_hint: String,
}

/// Canonical calm empty-state classifier (eliminates false-green `"All clear"` when offline/unpaired).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyStateKind {
    DaemonOffline,
    DeviceUnpaired,
    ProviderNotConfigured,
    DayOneChiefOfStaff,
    InboxDayOneEmpty,
    InboxAllClear,
}

/// State-tailored quick action button / starter chip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterAction {
    pub id: String,
    pub label: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    pub primary: bool,
}

/// Canonical calm empty-state projection for Inbox, Chat, and Chief of Staff views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyStateView {
    pub kind: EmptyStateKind,
    pub title: String,
    pub subtitle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_meta: Option<String>,
    pub actions: Vec<StarterAction>,
}

/// Live 1-way ephemeral v3 mobile pairing view (`epsilon-pair://v3#`, QR SVG & UTF-8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingV3View {
    pub in_flight: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_svg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_utf8: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Non-secret mutable onboarding runtime state held inside `UiModel`.
#[derive(Debug, Clone, Default)]
pub struct OnboardingState {
    pub dismissed: bool,
    pub reload_in_flight: bool,
    pub last_reload_status: Option<String>,
    pub last_reload_error: Option<String>,
    pub starting_local_daemon: bool,
    pub pairing: PairingV3View,
}

/// Canonical sectional projection serialized for `DirtySections::ONBOARDING` (`1 << 18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingView {
    pub stage: OnboardingStage,
    pub stage_index: u8,
    pub completed_steps: u8,
    pub total_steps: u8,
    pub visible: bool,
    pub dismissed: bool,
    pub onboarding_complete: bool,
    pub daemon_connected: bool,
    pub device_paired: bool,
    pub ready_for_turns: bool,
    pub healthy: bool,
    pub readiness: OnboardingReadinessView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_recovery: Option<DaemonOfflineRecoveryView>,
    pub steps: Vec<OnboardingStepView>,
    pub empty_state: EmptyStateView,
    pub pairing: PairingV3View,
    pub starter_actions: Vec<StarterAction>,
}

/// Pure helper: returns `true` when at least one non-revoked peer is paired.
#[must_use]
pub fn has_paired_device(state: &WebUiState) -> bool {
    state.mesh_peers.iter().any(|p| !p.revoked)
        || state.mesh_nodes.iter().any(|n| !n.is_local)
        || state
            .mesh_status
            .as_ref()
            .map(|m| m.peer_count > 0)
            .unwrap_or(false)
}

/// Pure helper: returns `true` when connection & pairing health guarantees live data (never false-green).
#[must_use]
pub fn is_surface_healthy(state: &WebUiState, caps: SurfaceCapabilities) -> bool {
    let daemon_connected = matches!(state.connection, ConnectionStatus::Connected);
    if !daemon_connected {
        return false;
    }
    if caps.surface == SurfaceKind::Ios {
        has_paired_device(state)
    } else {
        true
    }
}

/// Deterministically derive the canonical [`OnboardingView`] from pure [`WebUiState`],
/// [`SurfaceCapabilities`], and [`OnboardingState`].
#[must_use]
pub fn derive_onboarding_view(
    state: &WebUiState,
    caps: SurfaceCapabilities,
    ob: &OnboardingState,
) -> OnboardingView {
    let is_ios = caps.surface == SurfaceKind::Ios;
    let daemon_connected = matches!(state.connection, ConnectionStatus::Connected);
    let device_paired = if is_ios {
        has_paired_device(state)
    } else {
        // On desktop/Web/TUI, local daemon connection satisfies Stage 0; `device_paired` tracks
        // whether an additional mesh peer/mobile device is paired.
        has_paired_device(state)
    };
    let healthy = daemon_connected && (!is_ios || device_paired);

    let readiness = build_readiness_view(state, ob);
    let model_configured = readiness.model_configured;
    let ready_for_turns = healthy && model_configured;

    let projects_count = state.projects.len().max(
        state
            .daemon_info
            .as_ref()
            .map(|d| d.projects_count)
            .unwrap_or(0),
    );
    let swarms_count = state.swarms.len().max(
        state
            .daemon_info
            .as_ref()
            .map(|d| d.swarms_count)
            .unwrap_or(0),
    );
    let daemon_sessions_count = state
        .daemon_info
        .as_ref()
        .map(|d| d.sessions_count)
        .unwrap_or(0);
    let has_workspace = projects_count > 0 || swarms_count > 0;
    let has_launched_cos_or_session = state.user_agent.is_some()
        || !state.sessions.is_empty()
        || daemon_sessions_count > 0
        || swarms_count > 0;

    let awaiting_initial_info = healthy && state.daemon_info.is_none();

    let stage = if !healthy {
        OnboardingStage::Stage0ConnectionHealth
    } else if !model_configured {
        OnboardingStage::Stage1ProviderSetup
    } else if !has_workspace {
        OnboardingStage::Stage2FirstWorkspace
    } else {
        OnboardingStage::Stage3PairAndLaunch
    };

    let stage_index = stage.stage_index();
    let stage3_done = stage == OnboardingStage::Stage3PairAndLaunch
        && (ob.dismissed || device_paired || has_launched_cos_or_session);
    let completed_steps: u8 = match stage {
        OnboardingStage::Stage0ConnectionHealth => 0,
        OnboardingStage::Stage1ProviderSetup => 1,
        OnboardingStage::Stage2FirstWorkspace => 2,
        OnboardingStage::Stage3PairAndLaunch => {
            if stage3_done {
                4
            } else {
                3
            }
        }
    };

    let onboarding_complete = stage3_done;
    let visible = state.active_modal == ActiveModal::Onboarding
        || (!ob.dismissed && !onboarding_complete && !awaiting_initial_info);

    let offline_recovery = if !daemon_connected {
        let (reconnect_attempt, last_error) = match &state.connection {
            ConnectionStatus::Connecting => (0, None),
            ConnectionStatus::Reconnecting { attempt } => (*attempt, None),
            ConnectionStatus::Disconnected { reason } => (
                0,
                if reason.trim().is_empty() {
                    None
                } else {
                    Some(reason.clone())
                },
            ),
            ConnectionStatus::Connected => (0, None),
        };
        let socket_path = state
            .daemon_info
            .as_ref()
            .map(|d| d.socket_path.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "~/.epsilon/daemon.sock".to_owned());
        Some(DaemonOfflineRecoveryView {
            socket_path,
            reconnect_attempt,
            starting_local_daemon: ob.starting_local_daemon,
            last_error,
            cli_hint: "epsilon daemon".to_owned(),
        })
    } else {
        None
    };

    let steps = build_steps(
        stage,
        is_ios,
        daemon_connected,
        device_paired,
        &readiness,
        projects_count,
        swarms_count,
        stage3_done,
    );

    let starter_actions = build_starter_actions(stage, is_ios, &readiness);
    let empty_state = build_empty_state(
        state,
        stage,
        is_ios,
        daemon_connected,
        device_paired,
        &readiness,
        &starter_actions,
    );

    OnboardingView {
        stage,
        stage_index,
        completed_steps,
        total_steps: ONBOARDING_TOTAL_STEPS,
        visible,
        dismissed: ob.dismissed,
        onboarding_complete,
        daemon_connected,
        device_paired,
        ready_for_turns,
        healthy,
        readiness,
        offline_recovery,
        steps,
        empty_state,
        pairing: ob.pairing.clone(),
        starter_actions,
    }
}

fn build_readiness_view(state: &WebUiState, ob: &OnboardingState) -> OnboardingReadinessView {
    if let Some(info) = &state.daemon_info {
        let default_model = if !info.default_model_name.is_empty() {
            info.default_model_name.clone()
        } else {
            info.default_model.clone()
        };
        let default_provider = if !info.default_provider.is_empty() {
            info.default_provider.clone()
        } else if default_model.starts_with("gpt-")
            || default_model.starts_with("o1")
            || default_model.starts_with("o3")
            || default_model.starts_with("o4")
        {
            "openai".to_owned()
        } else if !default_model.is_empty() {
            "gemini".to_owned()
        } else {
            String::new()
        };
        let gemini_configured = info.providers.gemini.configured
            || (info.model_configured && default_provider == "gemini");
        let openai_configured = info.providers.openai.configured
            || (info.model_configured && default_provider == "openai");
        OnboardingReadinessView {
            default_model,
            default_provider,
            model_configured: info.model_configured,
            model_auth_error: info.model_auth_error.clone(),
            gemini_configured,
            gemini_error: if gemini_configured {
                None
            } else {
                info.providers.gemini.error.clone()
            },
            openai_configured,
            openai_error: if openai_configured {
                None
            } else {
                info.providers.openai.error.clone()
            },
            env_file_path: info.env_file_path.clone(),
            env_file_loaded: info.env_file_loaded,
            reload_in_flight: ob.reload_in_flight,
            last_reload_status: ob.last_reload_status.clone(),
            last_reload_error: ob.last_reload_error.clone(),
        }
    } else {
        OnboardingReadinessView {
            default_model: state.model_config.model.clone(),
            default_provider: String::new(),
            model_configured: false,
            model_auth_error: None,
            gemini_configured: false,
            gemini_error: None,
            openai_configured: false,
            openai_error: None,
            env_file_path: "~/.epsilon/daemon.env".to_owned(),
            env_file_loaded: false,
            reload_in_flight: ob.reload_in_flight,
            last_reload_status: ob.last_reload_status.clone(),
            last_reload_error: ob.last_reload_error.clone(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_steps(
    stage: OnboardingStage,
    is_ios: bool,
    daemon_connected: bool,
    device_paired: bool,
    readiness: &OnboardingReadinessView,
    projects_count: usize,
    swarms_count: usize,
    stage3_done: bool,
) -> Vec<OnboardingStepView> {
    let step0 = OnboardingStepView {
        stage_index: 0,
        status: if stage == OnboardingStage::Stage0ConnectionHealth {
            OnboardingStepStatus::ActionNeeded
        } else {
            OnboardingStepStatus::Done
        },
        title: if is_ios {
            "Connect to your computer".to_owned()
        } else {
            "Connect to Epsilon daemon".to_owned()
        },
        detail: if !daemon_connected {
            "Daemon is offline or reconnecting.".to_owned()
        } else if is_ios && !device_paired {
            "Scan a pairing QR code or paste an epsilon-pair://v3 link.".to_owned()
        } else {
            "Connected and healthy.".to_owned()
        },
        action_id: if is_ios {
            "pair_device".to_owned()
        } else {
            "reconnect_daemon".to_owned()
        },
    };

    let step1_status = if stage == OnboardingStage::Stage0ConnectionHealth {
        OnboardingStepStatus::Locked
    } else if stage == OnboardingStage::Stage1ProviderSetup {
        OnboardingStepStatus::ActionNeeded
    } else {
        OnboardingStepStatus::Done
    };
    let step1 = OnboardingStepView {
        stage_index: 1,
        status: step1_status,
        title: "Connect a model provider".to_owned(),
        detail: if readiness.model_configured {
            format!("Ready with {}.", readiness.default_model)
        } else if let Some(err) = &readiness.model_auth_error {
            err.clone()
        } else {
            "Add a Gemini or OpenAI API key to start agent turns.".to_owned()
        },
        action_id: "configure_provider".to_owned(),
    };

    let step2_status = match stage {
        OnboardingStage::Stage0ConnectionHealth | OnboardingStage::Stage1ProviderSetup => {
            OnboardingStepStatus::Locked
        }
        OnboardingStage::Stage2FirstWorkspace => OnboardingStepStatus::ActionNeeded,
        OnboardingStage::Stage3PairAndLaunch => OnboardingStepStatus::Done,
    };
    let step2 = OnboardingStepView {
        stage_index: 2,
        status: step2_status,
        title: "Register your first workspace".to_owned(),
        detail: if projects_count > 0 || swarms_count > 0 {
            format!("{projects_count} project(s), {swarms_count} active swarm(s) ready.")
        } else {
            "Register a local repository or start a Chief of Staff session.".to_owned()
        },
        action_id: "register_project".to_owned(),
    };

    let step3_status = match stage {
        OnboardingStage::Stage3PairAndLaunch => {
            if stage3_done {
                OnboardingStepStatus::Done
            } else {
                OnboardingStepStatus::Ready
            }
        }
        _ => OnboardingStepStatus::Locked,
    };
    let step3 = OnboardingStepView {
        stage_index: 3,
        status: step3_status,
        title: "Launch Chief of Staff & pair mobile".to_owned(),
        detail: if device_paired {
            "Companion device paired and workspace ready.".to_owned()
        } else {
            "Start working with Chief of Staff or pair an iOS companion via QR.".to_owned()
        },
        action_id: "launch_cos".to_owned(),
    };

    vec![step0, step1, step2, step3]
}

fn build_starter_actions(
    stage: OnboardingStage,
    is_ios: bool,
    readiness: &OnboardingReadinessView,
) -> Vec<StarterAction> {
    match stage {
        OnboardingStage::Stage0ConnectionHealth => {
            if is_ios {
                vec![
                    StarterAction {
                        id: "scan_qr_v3".to_owned(),
                        label: "Scan Pairing QR".to_owned(),
                        description: "Pair this device with your Mac or Linux daemon.".to_owned(),
                        prompt: None,
                        primary: true,
                    },
                    StarterAction {
                        id: "paste_pair_uri".to_owned(),
                        label: "Paste Pairing Link".to_owned(),
                        description: "Enter an epsilon-pair://v3 link manually.".to_owned(),
                        prompt: None,
                        primary: false,
                    },
                ]
            } else {
                vec![
                    StarterAction {
                        id: "reconnect_daemon".to_owned(),
                        label: "Retry Connection".to_owned(),
                        description: "Reconnect to the local Epsilon daemon socket.".to_owned(),
                        prompt: None,
                        primary: true,
                    },
                    StarterAction {
                        id: "start_local_daemon".to_owned(),
                        label: "Start Local Daemon".to_owned(),
                        description: "Launch `epsilon daemon` locally.".to_owned(),
                        prompt: None,
                        primary: false,
                    },
                ]
            }
        }
        OnboardingStage::Stage1ProviderSetup => vec![
            StarterAction {
                id: "configure_provider".to_owned(),
                label: "Add API Key".to_owned(),
                description: format!(
                    "Save Gemini or OpenAI credentials to {} (mode 0600).",
                    if readiness.env_file_path.is_empty() {
                        "~/.epsilon/daemon.env"
                    } else {
                        readiness.env_file_path.as_str()
                    }
                ),
                prompt: None,
                primary: true,
            },
            StarterAction {
                id: "reload_daemon_config".to_owned(),
                label: "Reload Config".to_owned(),
                description: "Hot-reload credentials already written to daemon.env.".to_owned(),
                prompt: None,
                primary: false,
            },
        ],
        OnboardingStage::Stage2FirstWorkspace => vec![
            StarterAction {
                id: "register_project".to_owned(),
                label: "Add First Project".to_owned(),
                description: "Register a local repository to unlock swarms and worktrees."
                    .to_owned(),
                prompt: None,
                primary: true,
            },
            StarterAction {
                id: "launch_cos_audit".to_owned(),
                label: "Meet Chief of Staff".to_owned(),
                description: "Ask Chief of Staff to inspect your environment and suggest setup."
                    .to_owned(),
                prompt: Some(
                    "Inspect my current Epsilon setup and help me register my first project."
                        .to_owned(),
                ),
                primary: false,
            },
        ],
        OnboardingStage::Stage3PairAndLaunch => vec![
            StarterAction {
                id: "launch_cos".to_owned(),
                label: "Open Chief of Staff".to_owned(),
                description: "Plan work, spin up swarms, or audit a repository.".to_owned(),
                prompt: Some(
                    "Give me a quick overview of my registered projects and active work."
                        .to_owned(),
                ),
                primary: true,
            },
            StarterAction {
                id: "pair_mobile_v3".to_owned(),
                label: "Pair Mobile Device".to_owned(),
                description: "Generate a single-use epsilon-pair://v3 QR code.".to_owned(),
                prompt: None,
                primary: false,
            },
        ],
    }
}

fn build_empty_state(
    state: &WebUiState,
    stage: OnboardingStage,
    is_ios: bool,
    daemon_connected: bool,
    device_paired: bool,
    readiness: &OnboardingReadinessView,
    starter_actions: &[StarterAction],
) -> EmptyStateView {
    // CRITICAL INVARIANT: NEVER emit `InboxAllClear` / "All clear" when offline or unpaired!
    if !daemon_connected {
        let reason = match &state.connection {
            ConnectionStatus::Disconnected { reason } if !reason.trim().is_empty() => {
                Some(reason.clone())
            }
            ConnectionStatus::Reconnecting { attempt } => {
                Some(format!("Reconnecting (attempt {attempt})..."))
            }
            ConnectionStatus::Connecting => Some("Connecting to daemon...".to_owned()),
            _ => None,
        };
        return EmptyStateView {
            kind: EmptyStateKind::DaemonOffline,
            title: "Daemon offline".to_owned(),
            subtitle:
                "Epsilon cannot reach your daemon. Start it locally or check your connection."
                    .to_owned(),
            secondary_meta: reason,
            actions: starter_actions.to_vec(),
        };
    }

    if is_ios && !device_paired {
        return EmptyStateView {
            kind: EmptyStateKind::DeviceUnpaired,
            title: "Pair your computer".to_owned(),
            subtitle: "Scan a QR code from your Mac or Linux daemon to connect over Personal Mesh."
                .to_owned(),
            secondary_meta: Some("Zero devices paired yet".to_owned()),
            actions: starter_actions.to_vec(),
        };
    }

    if !readiness.model_configured {
        return EmptyStateView {
            kind: EmptyStateKind::ProviderNotConfigured,
            title: "Connect a model provider".to_owned(),
            subtitle: "Configure a Gemini or OpenAI API key to run agent turns and Chief of Staff."
                .to_owned(),
            secondary_meta: readiness.model_auth_error.clone(),
            actions: starter_actions.to_vec(),
        };
    }

    if stage == OnboardingStage::Stage2FirstWorkspace && state.sessions.is_empty() {
        if state.active_view == WebView::Inbox {
            return EmptyStateView {
                kind: EmptyStateKind::InboxDayOneEmpty,
                title: "Your inbox is ready".to_owned(),
                subtitle: "Approvals, questions, and agent handoffs will appear here once you add a project or start a turn.".to_owned(),
                secondary_meta: Some(format!("Default model: {}", readiness.default_model)),
                actions: starter_actions.to_vec(),
            };
        }
        return EmptyStateView {
            kind: EmptyStateKind::DayOneChiefOfStaff,
            title: "Ready to build".to_owned(),
            subtitle: "Register your first repository or start typing to wake Chief of Staff."
                .to_owned(),
            secondary_meta: Some(format!("Default model: {}", readiness.default_model)),
            actions: starter_actions.to_vec(),
        };
    }

    // Only reachable when `daemon_connected && (!is_ios || device_paired) && model_configured`.
    EmptyStateView {
        kind: EmptyStateKind::InboxAllClear,
        title: "All clear".to_owned(),
        subtitle: "No pending approvals or questions need your attention right now.".to_owned(),
        secondary_meta: if readiness.default_model.is_empty() {
            None
        } else {
            Some(format!("Connected · {}", readiness.default_model))
        },
        actions: starter_actions.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::DaemonInfoSnapshot;

    #[test]
    fn offline_and_unpaired_never_emit_all_clear() {
        let mut state = WebUiState::new();
        state.connection = ConnectionStatus::Disconnected {
            reason: "socket closed".to_owned(),
        };
        let ob = OnboardingState::default();
        let v_mac = derive_onboarding_view(&state, SurfaceCapabilities::macos(), &ob);
        assert_eq!(v_mac.stage, OnboardingStage::Stage0ConnectionHealth);
        assert!(!v_mac.healthy);
        assert_eq!(v_mac.empty_state.kind, EmptyStateKind::DaemonOffline);
        assert_ne!(v_mac.empty_state.title, "All clear");
        assert!(v_mac.offline_recovery.is_some());

        // Connected iOS with 0 paired peers -> DeviceUnpaired (NOT All clear!).
        state.connection = ConnectionStatus::Connected;
        let v_ios = derive_onboarding_view(&state, SurfaceCapabilities::ios(), &ob);
        assert_eq!(v_ios.stage, OnboardingStage::Stage0ConnectionHealth);
        assert!(!v_ios.healthy);
        assert!(!v_ios.device_paired);
        assert_eq!(v_ios.empty_state.kind, EmptyStateKind::DeviceUnpaired);
        assert_ne!(v_ios.empty_state.title, "All clear");
        assert!(
            v_ios.visible,
            "unpaired iOS Stage 0 must remain visible even when daemon_info is None"
        );
    }

    #[test]
    fn stage_progression_0_to_3_and_all_clear_only_when_healthy() {
        let mut state = WebUiState::new();
        let ob = OnboardingState::default();
        let caps = SurfaceCapabilities::web();

        // Stage 0: connecting
        state.connection = ConnectionStatus::Connecting;
        assert_eq!(
            derive_onboarding_view(&state, caps, &ob).stage,
            OnboardingStage::Stage0ConnectionHealth
        );

        // Stage 1: connected, model unconfigured
        state.connection = ConnectionStatus::Connected;
        state.daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gemini-2.5-pro".to_owned(),
            model_configured: false,
            model_auth_error: Some("missing GEMINI_API_KEY".to_owned()),
            ..DaemonInfoSnapshot::default()
        });
        let s1 = derive_onboarding_view(&state, caps, &ob);
        assert_eq!(s1.stage, OnboardingStage::Stage1ProviderSetup);
        assert_eq!(s1.completed_steps, 1);
        assert_eq!(s1.empty_state.kind, EmptyStateKind::ProviderNotConfigured);

        // Stage 2: model configured, 0 projects/swarms
        state.daemon_info.as_mut().unwrap().model_configured = true;
        state.daemon_info.as_mut().unwrap().model_auth_error = None;
        let s2 = derive_onboarding_view(&state, caps, &ob);
        assert_eq!(s2.stage, OnboardingStage::Stage2FirstWorkspace);
        assert_eq!(s2.completed_steps, 2);
        assert!(s2.ready_for_turns);

        // Stage 3: workspace registered -> InboxAllClear permitted
        state.daemon_info.as_mut().unwrap().projects_count = 1;
        let s3 = derive_onboarding_view(&state, caps, &ob);
        assert_eq!(s3.stage, OnboardingStage::Stage3PairAndLaunch);
        assert_eq!(s3.empty_state.kind, EmptyStateKind::InboxAllClear);
        assert_eq!(s3.empty_state.title, "All clear");
    }

    #[test]
    fn dismissing_in_early_stage_hides_panel_without_claiming_onboarding_complete() {
        let mut state = WebUiState::new();
        state.connection = ConnectionStatus::Connected;
        state.daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gemini-2.5-pro".to_owned(),
            model_configured: false,
            ..DaemonInfoSnapshot::default()
        });
        let ob = OnboardingState {
            dismissed: true,
            ..OnboardingState::default()
        };
        let view = derive_onboarding_view(&state, SurfaceCapabilities::macos(), &ob);
        assert_eq!(view.stage, OnboardingStage::Stage1ProviderSetup);
        assert!(view.dismissed);
        assert!(!view.visible);
        assert!(
            !view.onboarding_complete,
            "dismissing in Stage 1 must NOT falsely claim onboarding_complete == true"
        );
    }

    #[test]
    fn no_premature_setup_guide_flash_before_daemon_info_arrives() {
        let mut state = WebUiState::new();
        state.connection = ConnectionStatus::Connected;
        state.daemon_info = None;
        let ob = OnboardingState::default();
        let view = derive_onboarding_view(&state, SurfaceCapabilities::macos(), &ob);
        assert!(
            !view.visible,
            "connected surface awaiting initial daemon.info must not flash Setup Guide"
        );

        // Explicit manual open via QR/Setup toolbar button still works.
        state.active_modal = ActiveModal::Onboarding;
        let manual = derive_onboarding_view(&state, SurfaceCapabilities::macos(), &ob);
        assert!(manual.visible);
    }

    #[test]
    fn gcloud_adc_daemon_info_without_providers_marks_gemini_configured_and_onboarding_complete() {
        let mut state = WebUiState::new();
        state.connection = ConnectionStatus::Connected;
        // Mirrors live macOS daemon authenticated via gcloud ADC with empty daemon.env
        // and no `providers` object in `daemon.info`.
        state.daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gemini-4-neon".to_owned(),
            model_configured: true,
            model_auth_error: None,
            sessions_count: 12,
            swarms_count: 19,
            projects_count: 3,
            env_file_loaded: false,
            ..DaemonInfoSnapshot::default()
        });
        let ob = OnboardingState::default();
        let view = derive_onboarding_view(&state, SurfaceCapabilities::macos(), &ob);
        assert_eq!(view.stage, OnboardingStage::Stage3PairAndLaunch);
        assert!(view.readiness.model_configured);
        assert!(view.readiness.gemini_configured);
        assert_eq!(view.readiness.default_provider, "gemini");
        assert!(view.onboarding_complete);
        assert!(
            !view.visible,
            "existing gcloud ADC workspace must NOT show Setup Guide automatically"
        );
        assert_eq!(view.completed_steps, ONBOARDING_TOTAL_STEPS);

        // Manual reopen via toolbar still opens the Setup / QR sheet cleanly.
        state.active_modal = ActiveModal::Onboarding;
        let manual = derive_onboarding_view(&state, SurfaceCapabilities::macos(), &ob);
        assert!(manual.visible);
    }

    #[test]
    fn openai_default_model_without_providers_object_derives_openai_configured() {
        let mut state = WebUiState::new();
        state.connection = ConnectionStatus::Connected;
        state.daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gpt-5".to_owned(),
            model_configured: true,
            projects_count: 1,
            sessions_count: 2,
            ..DaemonInfoSnapshot::default()
        });
        let view = derive_onboarding_view(
            &state,
            SurfaceCapabilities::macos(),
            &OnboardingState::default(),
        );
        assert!(view.readiness.openai_configured);
        assert_eq!(view.readiness.default_provider, "openai");
        assert!(view.onboarding_complete);
        assert!(!view.visible);
    }
}
