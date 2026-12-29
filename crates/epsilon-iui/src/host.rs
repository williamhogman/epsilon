//! Epsilon Host Bridge adapter and `CardKind::Interactive` builder over [`iui::host`]
//! (ADR 0026 + ADR 0011 + `PR-01` + `PR-08`).
//!
//! No extra secret-scan ceremony is performed inside IUI (`[Q-IUI-SECRET-SCAN-POLICY]: skip`).
//! All host interactions are restricted to exactly 5 bounded [`HostAction`] variants
//! validated fail-closed by [`HostBridgeValidator`].

use epsilon_proto::artifact::parse_epsilon_uri;
use epsilon_proto::card::{
    CardKind, MAX_CARD_BODY_BYTES, MAX_CARD_CHOICES, MAX_CARD_DATA_JSON_BYTES,
    MAX_CARD_INTERACTIVE_SOURCE_BYTES,
};
use epsilon_proto::session::{EntryId, SessionId};

use crate::ast::IuiTree;
use crate::parser::parse_iui_oneshot;
use crate::runtime::{IuiRuntime, RenderedIuiTree};

pub use iui::host::{
    HostAction, HostBridgeError, HostCardLimits, MAX_CARD_ID_BYTES, MAX_CLIPBOARD_BYTES,
    MAX_PREFILL_PROMPT_BYTES, MAX_RESPOND_ACTION_BYTES, generate_fallback_markdown_with_limit,
    infer_interactive_tier,
};

pub(crate) const fn epsilon_card_limits() -> HostCardLimits {
    HostCardLimits {
        max_card_body_bytes: MAX_CARD_BODY_BYTES,
        max_card_choices: MAX_CARD_CHOICES,
        max_card_data_json_bytes: MAX_CARD_DATA_JSON_BYTES,
    }
}

/// Stateless, deterministic, fail-closed validator for Epsilon IUI Host Bridge actions (`PR-08`).
pub struct HostBridgeValidator;

impl HostBridgeValidator {
    /// Explicitly rejects silent shell execution, arbitrary RPC/network calls, and
    /// approval auto-signing action names fail-closed.
    pub fn validate_action_name(name: &str) -> Result<(), HostBridgeError> {
        iui::host::HostBridgeValidator::validate_action_name(name)
    }

    /// Validates a single [`HostAction`] against Epsilon card limits and strict
    /// `epsilon://` URI invariants fail-closed.
    pub fn validate_action(action: &HostAction) -> Result<(), HostBridgeError> {
        let limits = epsilon_card_limits();
        iui::host::HostBridgeValidator::validate_action_with(action, &limits, |uri| {
            parse_epsilon_uri(uri).map(|_| ())
        })
    }

    /// Validates a [`HostAction::RespondToCard`] against the target card's [`CardKind`].
    ///
    /// **HARD-REJECTS [`CardKind::Approval`]** with
    /// [`HostBridgeError::ApprovalAutoSignForbidden`] so IUI code can never auto-sign
    /// an owner approval decision.
    pub fn validate_respond_to_card(
        action: &HostAction,
        target_kind: &CardKind,
    ) -> Result<(), HostBridgeError> {
        Self::validate_action(action)?;
        let limits = epsilon_card_limits();
        iui::host::HostBridgeValidator::validate_respond_to_card_with(
            action,
            matches!(target_kind, CardKind::Approval { .. }),
            &limits,
        )
    }
}

/// Generates a clean, human-readable `PR-02` Markdown fallback for older/text/TUI clients.
///
/// The returned string is guaranteed to be non-empty, bounded by [`MAX_CARD_BODY_BYTES`],
/// and includes `[o] Open in Web/Desktop` cues for Tier 2 and Tier 3 blocks.
#[must_use]
pub fn generate_fallback_markdown(tree: &IuiTree, rendered: Option<&RenderedIuiTree>) -> String {
    generate_fallback_markdown_with_limit(tree, rendered, MAX_CARD_BODY_BYTES)
}

/// Parses `source_iui`, renders `PR-02` `fallback_md`, captures deterministic
/// `state_snapshot`, infers `interactive_tier`, constructs a validated
/// [`CardKind::Interactive`] (canonical wire tag `0x09`), and verifies `.validate()`.
pub fn build_interactive_card(
    title: impl Into<String>,
    source_iui: impl Into<String>,
    runtime: Option<&IuiRuntime>,
    source_session_id: Option<SessionId>,
    source_entry_id: Option<EntryId>,
) -> Result<CardKind, String> {
    let title = title.into();
    let source_iui = source_iui.into();

    if source_iui.trim().is_empty() {
        return Err("interactive card 'source_iui' must not be empty".to_string());
    }
    if source_iui.len() > MAX_CARD_INTERACTIVE_SOURCE_BYTES {
        return Err(format!(
            "interactive card 'source_iui' exceeds max {MAX_CARD_INTERACTIVE_SOURCE_BYTES} bytes"
        ));
    }

    let tree = parse_iui_oneshot(&source_iui);
    let interactive_tier = infer_interactive_tier(&tree);

    let (fallback_md, state_snapshot) = if let Some(rt) = runtime {
        let rendered = rt.render(&tree);
        let md = generate_fallback_markdown(&tree, Some(&rendered));
        let snap = if rt.slots().is_empty() {
            None
        } else {
            Some(rt.snapshot_state_json())
        };
        (md, snap)
    } else {
        let mut tmp_rt = IuiRuntime::new();
        let _ = tmp_rt.sync_from_tree(&tree);
        let rendered = tmp_rt.render(&tree);
        let md = generate_fallback_markdown(&tree, Some(&rendered));
        let snap = if tmp_rt.slots().is_empty() {
            None
        } else {
            Some(tmp_rt.snapshot_state_json())
        };
        (md, snap)
    };

    let card = CardKind::Interactive {
        title,
        source_iui,
        fallback_md,
        state_snapshot,
        interactive_tier,
        source_session_id,
        source_entry_id,
    };
    card.validate()?;
    Ok(card)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn host_bridge_open_file_ref_validates_epsilon_uri_strictly() {
        let valid_art = HostAction::OpenFileRef {
            uri: "epsilon://artifact/art_7f3a9c21/1#L10-L20".to_string(),
        };
        assert!(HostBridgeValidator::validate_action(&valid_art).is_ok());

        let valid_ws = HostAction::OpenFileRef {
            uri: "epsilon://ws/crates/epsilon-iui/src/host.rs#L1-L10".to_string(),
        };
        assert!(HostBridgeValidator::validate_action(&valid_ws).is_ok());

        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://example.com/secret",
            "https://example.com/secret",
            "epsilon://ws/../etc/passwd",
            "epsilon://artifact/",
            "data:text/html,<script>alert(1)</script>",
        ] {
            let err = HostBridgeValidator::validate_action(&HostAction::OpenFileRef {
                uri: bad.to_string(),
            })
            .expect_err("non-epsilon or unsafe URI must be rejected");
            assert!(
                matches!(err, HostBridgeError::InvalidFileUri { .. }),
                "expected InvalidFileUri for {bad}, got {err:?}"
            );
        }
    }

    #[test]
    fn host_bridge_hard_rejects_approval_auto_signing() {
        let respond = HostAction::RespondToCard {
            card_id: "card-approval-42".to_string(),
            action: Some("approve".to_string()),
            selected_choices: vec![],
            text: None,
            data_json: None,
        };
        let approval_card = CardKind::Approval {
            approval_id: "appr-1".to_string(),
            dispatch_id: "disp-1".to_string(),
            payload_sha256: "a".repeat(64),
            target_peer_id: None,
            expires_at_ms: 1_900_000_000_000,
            summary: "Deploy to prod".to_string(),
        };
        let err = HostBridgeValidator::validate_respond_to_card(&respond, &approval_card)
            .expect_err("CardKind::Approval auto-signing must fail closed");
        assert_eq!(
            err,
            HostBridgeError::ApprovalAutoSignForbidden {
                card_id: "card-approval-42".to_string()
            }
        );

        // Non-approval cards (e.g., Question) are permitted.
        let question_card = CardKind::Question {
            prompt: "Choose option".to_string(),
            choices: vec![],
            multi_select: false,
            allow_freeform: true,
        };
        assert!(HostBridgeValidator::validate_respond_to_card(&respond, &question_card).is_ok());
    }

    #[test]
    fn host_bridge_enforces_epsilon_data_json_cap() {
        let oversized_data = HostAction::RespondToCard {
            card_id: "card-1".to_string(),
            action: Some("submit".to_string()),
            selected_choices: vec![],
            text: None,
            data_json: Some(json!({ "blob": "x".repeat(MAX_CARD_DATA_JSON_BYTES + 10) })),
        };
        assert!(matches!(
            HostBridgeValidator::validate_action(&oversized_data),
            Err(HostBridgeError::PayloadTooLarge {
                max_bytes: MAX_CARD_DATA_JSON_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn build_interactive_card_produces_valid_tag_0x09_and_pr02_fallback() {
        let src = r#":::ui title="Replica Calculator"
---js
const [replicas, setReplicas] = useState(3);
const cost = replicas * 12;
---
<Card title="Estimate">
  <Metric label="Replicas" value={replicas} />
  <Metric label="Monthly Cost" value={"$" + cost} />
</Card>
:::"#;

        let card = build_interactive_card(
            "Replica Calculator",
            src,
            None,
            Some(SessionId::from("sess-iui-1")),
            Some(EntryId::from("entry-iui-1")),
        )
        .expect("build valid CardKind::Interactive");

        assert!(card.validate().is_ok());
        let mut canonical = Vec::new();
        card.write_canonical_into(&mut canonical);
        assert_eq!(
            canonical[0], 0x09,
            "CardKind::Interactive MUST have canonical wire tag 0x09"
        );

        match card {
            CardKind::Interactive {
                title,
                fallback_md,
                state_snapshot,
                interactive_tier,
                ..
            } => {
                assert_eq!(title, "Replica Calculator");
                assert_eq!(interactive_tier, 1);
                assert!(fallback_md.contains("Replicas"));
                assert!(fallback_md.contains("$36"));
                assert!(state_snapshot.is_some());
            }
            other => panic!("expected CardKind::Interactive, got {other:?}"),
        }
    }
}
