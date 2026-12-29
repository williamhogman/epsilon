//! Epsilon Tier-1 deterministic reactive runtime adapter over [`iui::runtime`].
//!
//! Wraps [`iui::runtime::IuiRuntime`] so [`IuiRuntime::dispatch_event`] enforces
//! Epsilon's strict `epsilon://` URI parser (`epsilon_proto::artifact::parse_epsilon_uri`)
//! and Epsilon card limits before committing any reactive state mutations, preserving
//! atomic rollback on rejected `OpenFileRef` or oversized host actions.

use std::collections::BTreeMap;

use epsilon_proto::artifact::parse_epsilon_uri;
use serde::{Deserialize, Serialize};

use crate::ast::{IuiDiagnostic, IuiTree, StateSlotKey};
use crate::host::{HostAction, HostCardLimits, epsilon_card_limits};

pub use iui::runtime::{
    DEFAULT_MAX_ARRAY_LEN, DEFAULT_MAX_FUEL, DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_OBJECT_KEYS,
    DEFAULT_MAX_RECURSION_DEPTH, DEFAULT_MAX_RENDERED_NODES, DEFAULT_MAX_STRING_BYTES,
    FORBIDDEN_IDENTIFIERS, IuiValue, RenderedIuiBlock, RenderedIuiNode, RenderedIuiTree,
    RenderedPropValue, RenderedUiBlock, RuntimeError, RuntimeLimits, StateSlot, eval_expr,
    eval_expr_with_fuel, is_forbidden_identifier,
};

/// Pure-Rust deterministic reactive state & rendering runtime wired to Epsilon's
/// fail-closed `epsilon://` URI validator and card limits.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IuiRuntime(iui::runtime::IuiRuntime);

impl IuiRuntime {
    /// Creates a new [`IuiRuntime`] using default [`RuntimeLimits`].
    #[must_use]
    pub fn new() -> Self {
        Self(iui::runtime::IuiRuntime::new())
    }

    /// Creates a new [`IuiRuntime`] with custom [`RuntimeLimits`].
    #[must_use]
    pub fn with_limits(limits: RuntimeLimits) -> Self {
        Self(iui::runtime::IuiRuntime::with_limits(limits))
    }

    /// Returns the active [`RuntimeLimits`].
    #[must_use]
    pub const fn limits(&self) -> &RuntimeLimits {
        self.0.limits()
    }

    /// Synchronizes state slot declarations, setters, derived bindings, and handlers from
    /// a streamed or sealed [`IuiTree`].
    pub fn sync_from_tree(&mut self, tree: &IuiTree) -> Vec<IuiDiagnostic> {
        self.0.sync_from_tree(tree)
    }

    /// Directly mutates a state slot on behalf of user interaction, validating size/memory
    /// caps, setting `user_dirty = true`, and incrementing `revision`.
    pub fn set_user_state(
        &mut self,
        slot: StateSlotKey,
        value: IuiValue,
    ) -> Result<(), RuntimeError> {
        self.0.set_user_state(slot, value)
    }

    /// Looks up a single reactive [`StateSlot`] by key.
    #[must_use]
    pub fn get_state(&self, slot: &StateSlotKey) -> Option<&StateSlot> {
        self.0.get_state(slot)
    }

    /// Returns all reactive state slots in deterministic `BTreeMap` order.
    #[must_use]
    pub const fn slots(&self) -> &BTreeMap<StateSlotKey, StateSlot> {
        self.0.slots()
    }

    /// Dispatches a bounded event handler or inline action expression for `block_id`,
    /// validating every emitted [`HostAction`] against Epsilon card limits and strict
    /// `epsilon://` URI invariants before committing state mutations.
    ///
    /// Executes atomically so rejected `OpenFileRef` URIs or any other validation failure
    /// roll back all prior state mutations in the same handler.
    pub fn dispatch_event(
        &mut self,
        block_id: &str,
        expr_or_handler: &str,
        event_value: Option<IuiValue>,
    ) -> Result<Vec<HostAction>, RuntimeError> {
        let limits = epsilon_card_limits();
        self.0
            .dispatch_event_with(block_id, expr_or_handler, event_value, &limits, |uri| {
                parse_epsilon_uri(uri).map(|_| ())
            })
    }

    /// Dispatches a bounded event handler or inline action expression with explicit
    /// host card limits and custom `uri_validator`.
    pub fn dispatch_event_with<F>(
        &mut self,
        block_id: &str,
        expr_or_handler: &str,
        event_value: Option<IuiValue>,
        limits: &HostCardLimits,
        uri_validator: F,
    ) -> Result<Vec<HostAction>, RuntimeError>
    where
        F: Fn(&str) -> Result<(), String>,
    {
        self.0.dispatch_event_with(
            block_id,
            expr_or_handler,
            event_value,
            limits,
            uri_validator,
        )
    }

    /// Evaluates all derived bindings, `{expr}` props, and `ExprText` nodes across `tree`
    /// with bounded per-block fuel.
    #[must_use]
    pub fn render(&self, tree: &IuiTree) -> RenderedIuiTree {
        self.0.render(tree)
    }

    /// Exports all reactive state slots as a canonical `BTreeMap`-ordered JSON snapshot.
    #[must_use]
    pub fn snapshot_state_json(&self) -> serde_json::Value {
        self.0.snapshot_state_json()
    }

    /// Restores reactive state slots atomically from a canonical JSON snapshot.
    pub fn restore_state_json(&mut self, val: &serde_json::Value) -> Result<(), RuntimeError> {
        self.0.restore_state_json(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::IuiBlock;
    use crate::host::HostBridgeError;
    use crate::parser::parse_iui_oneshot;

    #[test]
    fn dispatch_event_rejects_invalid_epsilon_uris_and_rolls_back_state_atomically() {
        let tree = parse_iui_oneshot(
            r#":::ui id="atomic-uri"
---js
const [count, setCount] = useState(10);
const badSsh = () => { setCount(count + 1); openFile("ssh://evil.example/x"); };
const badArt = () => { setCount(count + 2); openFile("epsilon://artifact/"); };
const badTraversal = () => { setCount(count + 3); openFile("epsilon://ws/%2e%2e/etc/passwd"); };
const goodWs = () => { setCount(count + 5); openFile("epsilon://ws/crates/epsilon-iui/src/host.rs#L1-L10"); };
---
<Card title="URI Check">
  <Metric label="Count" value={count} />
</Card>
:::"#,
        );
        let mut rt = IuiRuntime::new();
        rt.sync_from_tree(&tree);
        let block_id = match &tree.blocks[0] {
            IuiBlock::Ui(ui) => ui.id.clone(),
            _ => unreachable!(),
        };
        let slot_key = StateSlotKey::new(&block_id, "count");

        for (handler, bad_uri) in [
            ("badSsh", "ssh://evil.example/x"),
            ("badArt", "epsilon://artifact/"),
            ("badTraversal", "epsilon://ws/%2e%2e/etc/passwd"),
        ] {
            let err = rt
                .dispatch_event(&block_id, handler, None)
                .expect_err("invalid epsilon URI must fail closed");
            assert!(
                matches!(
                    err,
                    RuntimeError::HostBridge(HostBridgeError::InvalidFileUri { ref uri, .. })
                        if uri == bad_uri
                ),
                "expected InvalidFileUri for {handler} ({bad_uri}), got {err:?}"
            );
            let slot = rt.get_state(&slot_key).expect("state slot exists");
            assert_eq!(
                slot.value,
                IuiValue::number(10.0).unwrap(),
                "state mutation in {handler} must roll back atomically"
            );
            assert!(
                !slot.user_dirty,
                "rolled-back slot must not be marked dirty"
            );
            assert_eq!(slot.revision, 0, "rolled-back slot revision must remain 0");
        }

        // Valid epsilon:// URI succeeds and commits the state mutation atomically.
        let actions = rt
            .dispatch_event(&block_id, "goodWs", None)
            .expect("valid epsilon:// URI must succeed");
        assert_eq!(
            actions,
            vec![
                HostAction::SetState {
                    slot: slot_key.clone(),
                    value: IuiValue::number(15.0).unwrap(),
                },
                HostAction::OpenFileRef {
                    uri: "epsilon://ws/crates/epsilon-iui/src/host.rs#L1-L10".to_string(),
                },
            ]
        );
        let committed = rt.get_state(&slot_key).expect("state slot exists");
        assert_eq!(committed.value, IuiValue::number(15.0).unwrap());
        assert!(committed.user_dirty);
        assert_eq!(committed.revision, 1);
    }
}
