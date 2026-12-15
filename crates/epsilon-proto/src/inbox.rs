//! Canonical Attention Inbox projection wire types shared across CLI, TUI, WebUI, and Mobile
//! (`OPP-07`, `[D83]`, `[D85]`, `PR-01`, `PR-02`, ADR 0021).
//!
//! Replaces divergent per-surface Inbox rankers with one canonical five-tier priority hierarchy
//! preserving durable snooze metadata and non-impersonating `delegated_by` provenance.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::agent::InboxItemKind;
use crate::bus::PeerId;
use crate::project::ProjectSlug;
use crate::scope::ScopeId;
use crate::swarm::SwarmId;

/// Five canonical Attention Inbox priority tiers (`OPP-07`, `[D83]`, `[D85]`, ADR 0021).
///
/// Variant declaration order defines the canonical `Ord` / `PartialOrd` priority ranking
/// (`NeedsApproval < Questions < AlertsAndUpdates < Snoozed < Resolved`):
/// - `0` (`needs_approval`): non-snoozed pending governance approvals and `CardKind::Approval` cards.
/// - `1` (`questions`): non-snoozed open `CardKind::Question` cards.
/// - `2` (`alerts_and_updates`): non-snoozed open `Alert`, `Handoff`, `Review`, `Artifact`, and
///   `Custom` cards (plus open legacy `DecisionRequest` / `SystemAlert` entries).
/// - `3` (`snoozed`): snoozed open cards and pending approvals.
/// - `4` (`resolved`): `Responded`, `Resolved`, `Expired`, and `Cancelled` cards and decided
///   approvals.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum InboxTier {
    NeedsApproval,
    Questions,
    #[default]
    AlertsAndUpdates,
    Snoozed,
    Resolved,
}

impl InboxTier {
    /// All five canonical tiers in strict priority order (`0..=4`).
    pub const ALL: &'static [Self] = &[
        Self::NeedsApproval,
        Self::Questions,
        Self::AlertsAndUpdates,
        Self::Snoozed,
        Self::Resolved,
    ];

    /// Numeric priority rank (`0` = highest urgency, `4` = resolved).
    pub const fn rank(self) -> u8 {
        match self {
            Self::NeedsApproval => 0,
            Self::Questions => 1,
            Self::AlertsAndUpdates => 2,
            Self::Snoozed => 3,
            Self::Resolved => 4,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NeedsApproval => "needs_approval",
            Self::Questions => "questions",
            Self::AlertsAndUpdates => "alerts_and_updates",
            Self::Snoozed => "snoozed",
            Self::Resolved => "resolved",
        }
    }

    /// Returns `true` for active non-snoozed open tiers (`NeedsApproval`, `Questions`,
    /// `AlertsAndUpdates`).
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::NeedsApproval | Self::Questions | Self::AlertsAndUpdates
        )
    }
}

impl fmt::Display for InboxTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InboxTier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "needs_approval" => Ok(Self::NeedsApproval),
            "questions" => Ok(Self::Questions),
            "alerts_and_updates" => Ok(Self::AlertsAndUpdates),
            "snoozed" => Ok(Self::Snoozed),
            "resolved" => Ok(Self::Resolved),
            other => Err(format!(
                "unknown inbox tier '{other}' (expected needs_approval, questions, alerts_and_updates, snoozed, or resolved)"
            )),
        }
    }
}

/// Deterministic per-tier counts for an [`InboxProjectionSnapshot`] (`OPP-07`, `[D83]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxTierCounts {
    #[serde(default)]
    pub needs_approval: usize,
    #[serde(default)]
    pub questions: usize,
    #[serde(default)]
    pub alerts_and_updates: usize,
    #[serde(default)]
    pub snoozed: usize,
    #[serde(default)]
    pub resolved: usize,
}

impl InboxTierCounts {
    /// Compute exact per-tier counts from a slice of [`InboxProjectionItem`]s (`PR-01`).
    pub fn from_items(items: &[InboxProjectionItem]) -> Self {
        let mut counts = Self::default();
        for item in items {
            counts.increment(item.tier);
        }
        counts
    }

    /// Increment the counter for `tier`.
    pub fn increment(&mut self, tier: InboxTier) {
        match tier {
            InboxTier::NeedsApproval => self.needs_approval += 1,
            InboxTier::Questions => self.questions += 1,
            InboxTier::AlertsAndUpdates => self.alerts_and_updates += 1,
            InboxTier::Snoozed => self.snoozed += 1,
            InboxTier::Resolved => self.resolved += 1,
        }
    }

    /// Return the item count for `tier`.
    pub const fn count_for(self, tier: InboxTier) -> usize {
        match tier {
            InboxTier::NeedsApproval => self.needs_approval,
            InboxTier::Questions => self.questions,
            InboxTier::AlertsAndUpdates => self.alerts_and_updates,
            InboxTier::Snoozed => self.snoozed,
            InboxTier::Resolved => self.resolved,
        }
    }

    /// Total non-snoozed active open items (`needs_approval + questions + alerts_and_updates`).
    pub const fn all_open(self) -> usize {
        self.needs_approval + self.questions + self.alerts_and_updates
    }

    /// Total items across all five tiers.
    pub const fn total(self) -> usize {
        self.all_open() + self.snoozed + self.resolved
    }
}

/// Canonical Attention Inbox item projected identically for CLI, TUI, WebUI, and Mobile (`OPP-07`,
/// `[D83]`, `[D85]`, `PR-01`, `PR-02`, ADR 0021).
///
/// Locked delegation polarity (`[D83]`, `PR-08`): `from` is always the acting agent identity and
/// `delegated_by` is the authorizing principal (e.g. `from = Some("chief-of-staff")`,
/// `delegated_by = Some("user")`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxProjectionItem {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub tier: InboxTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_kind: Option<InboxItemKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_label: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`,
    /// `[D83]`, `PR-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_op_id: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_until_ms: Option<u64>,
    #[serde(default)]
    pub wake_on_activity: bool,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl InboxProjectionItem {
    /// Deterministic canonical sort key `(tier, Reverse(updated_at_ms), Reverse(created_at_ms), id)`
    /// (`PR-01`): highest-priority tier first, newest activity first within a tier, tie-broken
    /// lexicographically by `id`.
    pub fn canonical_sort_key(&self) -> (InboxTier, Reverse<u64>, Reverse<u64>, &str) {
        (
            self.tier,
            Reverse(self.updated_at_ms),
            Reverse(self.created_at_ms),
            self.id.as_str(),
        )
    }
}

/// Root canonical Attention Inbox snapshot returned by `inbox.list` (`OPP-07`, `[D83]`, `[D85]`,
/// `PR-01`, `PR-02`, ADR 0021).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxProjectionSnapshot {
    #[serde(default)]
    pub items: Vec<InboxProjectionItem>,
    #[serde(default)]
    pub generated_at_ms: u64,
    #[serde(default)]
    pub counts: InboxTierCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default)]
    pub revision: u64,
}

impl InboxProjectionSnapshot {
    /// Construct a snapshot from `items`, automatically computing deterministic [`InboxTierCounts`].
    pub fn from_items(
        items: Vec<InboxProjectionItem>,
        generated_at_ms: u64,
        revision: u64,
        cursor: Option<String>,
    ) -> Self {
        let counts = InboxTierCounts::from_items(&items);
        Self {
            items,
            generated_at_ms,
            counts,
            cursor,
            revision,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbox_tier_priority_order_and_wire_names_align_with_d83() {
        let expected = [
            (InboxTier::NeedsApproval, 0, "needs_approval", true),
            (InboxTier::Questions, 1, "questions", true),
            (InboxTier::AlertsAndUpdates, 2, "alerts_and_updates", true),
            (InboxTier::Snoozed, 3, "snoozed", false),
            (InboxTier::Resolved, 4, "resolved", false),
        ];
        assert_eq!(InboxTier::ALL.len(), 5);
        for (idx, (tier, rank, wire, active)) in expected.into_iter().enumerate() {
            assert_eq!(InboxTier::ALL[idx], tier);
            assert_eq!(tier.rank(), rank);
            assert_eq!(tier.as_str(), wire);
            assert_eq!(tier.to_string(), wire);
            assert_eq!(tier.is_active(), active);
            assert_eq!(wire.parse::<InboxTier>().unwrap(), tier);
            let json = serde_json::to_string(&tier).unwrap();
            assert_eq!(json, format!("\"{wire}\""));
            let back: InboxTier = serde_json::from_str(&json).unwrap();
            assert_eq!(back, tier);
        }

        // Strict Ord priority ordering.
        assert!(InboxTier::NeedsApproval < InboxTier::Questions);
        assert!(InboxTier::Questions < InboxTier::AlertsAndUpdates);
        assert!(InboxTier::AlertsAndUpdates < InboxTier::Snoozed);
        assert!(InboxTier::Snoozed < InboxTier::Resolved);
        assert!("urgent".parse::<InboxTier>().is_err());
    }

    #[test]
    fn inbox_projection_snapshot_roundtrips_and_computes_tier_counts() {
        let approval = InboxProjectionItem {
            id: "appr-1".to_owned(),
            card_id: Some("card-appr-1".to_owned()),
            approval_id: Some("appr-1".to_owned()),
            tier: InboxTier::NeedsApproval,
            item_kind: Some(InboxItemKind::Approval),
            card_kind: Some("approval".to_owned()),
            scope_id: Some(ScopeId::new("proj-epsilon").unwrap()),
            swarm_id: Some(SwarmId::from("sw-1")),
            project_slug: Some(ProjectSlug::from("epsilon")),
            peer_id: Some(PeerId::from("peer-dev")),
            node_label: Some("dev-server".to_owned()),
            title: "Approve remote spawn".to_owned(),
            summary: "Spawn worker-1 in worktree".to_owned(),
            from: Some("chief-of-staff".to_owned()),
            delegated_by: Some("user".to_owned()),
            thread_id: Some("thr-1".to_owned()),
            target_op_id: Some("op-10".to_owned()),
            status: "pending".to_owned(),
            snoozed_until_ms: None,
            wake_on_activity: false,
            created_at_ms: 1_000,
            updated_at_ms: 1_100,
            expires_at_ms: Some(61_000),
            metadata: BTreeMap::new(),
        };
        let snoozed = InboxProjectionItem {
            id: "card-q-2".to_owned(),
            card_id: Some("card-q-2".to_owned()),
            tier: InboxTier::Snoozed,
            item_kind: Some(InboxItemKind::Card),
            card_kind: Some("question".to_owned()),
            title: "Choose release window".to_owned(),
            summary: "Ship today or tomorrow?".to_owned(),
            from: Some("director".to_owned()),
            status: "open".to_owned(),
            snoozed_until_ms: Some(9_000),
            wake_on_activity: true,
            created_at_ms: 900,
            updated_at_ms: 1_200,
            ..InboxProjectionItem::default()
        };

        let snapshot = InboxProjectionSnapshot::from_items(
            vec![approval.clone(), snoozed.clone()],
            2_000,
            7,
            Some("cur-7".to_owned()),
        );
        assert_eq!(snapshot.counts.needs_approval, 1);
        assert_eq!(snapshot.counts.snoozed, 1);
        assert_eq!(snapshot.counts.all_open(), 1);
        assert_eq!(snapshot.counts.total(), 2);
        assert!(approval.canonical_sort_key() < snoozed.canonical_sort_key());

        let json = serde_json::to_string(&snapshot).expect("serialize snapshot");
        assert!(json.contains("\"tier\":\"needs_approval\""));
        assert!(json.contains("\"delegated_by\":\"user\""));
        assert!(json.contains("\"snoozed_until_ms\":9000"));
        assert!(!json.contains("metadata"));
        let back: InboxProjectionSnapshot =
            serde_json::from_str(&json).expect("deserialize snapshot");
        assert_eq!(back, snapshot);
    }

    #[test]
    fn inbox_projection_pr02_legacy_minimal_json_deserializes_cleanly() {
        let minimal_item = r#"{"id":"card-legacy-1"}"#;
        let item: InboxProjectionItem =
            serde_json::from_str(minimal_item).expect("deserialize minimal item");
        assert_eq!(item.id, "card-legacy-1");
        assert_eq!(item.tier, InboxTier::AlertsAndUpdates);
        assert!(item.delegated_by.is_none());
        assert!(item.snoozed_until_ms.is_none());
        assert!(!item.wake_on_activity);
        assert!(item.metadata.is_empty());

        let minimal_snap = r#"{}"#;
        let snap: InboxProjectionSnapshot =
            serde_json::from_str(minimal_snap).expect("deserialize minimal snapshot");
        assert!(snap.items.is_empty());
        assert_eq!(snap.counts.total(), 0);
        assert_eq!(snap.revision, 0);
        assert!(snap.cursor.is_none());
    }
}
