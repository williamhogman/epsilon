//! Pure deterministic bidirectional route multiplexer (`NoiseRouteMux`) for
//! make-before-break `LocalLoopback` / `DirectQuic` / `RelayWss` transitions,
//! multi-coordinator failover, transient migration grace windows, in-flight RPC
//! drain gating, monotonic per-scope `after_seq` watermarks, and idempotent
//! mutating RPC retry tracking (ADR 0024, ADR 0029).
//!
//! Enforces `#![forbid(unsafe_code)]`, `BTreeMap`-only deterministic iteration,
//! zero wall-clock or RNG calls, and full `wasm32-unknown-unknown` compatibility.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::TransportPath;

/// Default silent migration grace window (2.5 seconds) during which transient
/// Wi-Fi <-> 5G or loopback drops suppress `Disconnected` UI flicker (ADR 0029).
pub const DEFAULT_MIGRATING_GRACE_MS: u64 = 2_500;

/// Maximum tracked in-flight RPC IDs per peer mux.
pub const MAX_IN_FLIGHT_RPCS: usize = 1_024;

/// Maximum tracked per-scope `after_seq` watermarks per peer mux.
pub const MAX_SCOPE_WATERMARKS: usize = 512;

/// Maximum tracked retryable idempotent mutating RPC intents per peer mux.
pub const MAX_IDEMPOTENT_RPCS: usize = 256;

/// Transport route kind managed by [`NoiseRouteMux`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteKind {
    /// Local loopback WebSocket / Unix socket transport.
    LocalLoopback,
    /// Direct peer-to-peer QUIC transport (`iroh` direct UDP).
    DirectQuic,
    /// Blind WSS or relay-tunneled transport via coordinator `coord_index`.
    RelayWss { coord_index: u8 },
}

impl RouteKind {
    /// Return `true` when this route is direct (`LocalLoopback` or `DirectQuic`).
    pub const fn is_direct(self) -> bool {
        matches!(self, Self::LocalLoopback | Self::DirectQuic)
    }

    /// Return `true` when this route traverses a blind relay coordinator.
    pub const fn is_relay(self) -> bool {
        matches!(self, Self::RelayWss { .. })
    }

    /// Deterministic preference order (lower is faster / preferred).
    pub const fn priority_rank(self) -> u8 {
        match self {
            Self::LocalLoopback => 0,
            Self::DirectQuic => 1,
            Self::RelayWss { coord_index } => 2u8.saturating_add(coord_index),
        }
    }

    /// Map into canonical [`TransportPath`] telemetry.
    pub const fn transport_path(self) -> TransportPath {
        match self {
            Self::LocalLoopback => TransportPath::Local,
            Self::DirectQuic => TransportPath::DirectQuic,
            Self::RelayWss { .. } => TransportPath::Relay,
        }
    }
}

/// UI-facing connection state projected by [`NoiseRouteMux`] to eliminate transient
/// `Disconnected` flicker during make-before-break route handoffs (ADR 0029).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MuxUiState {
    Connected {
        route: RouteKind,
    },
    Migrating {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<RouteKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<RouteKind>,
        since_ms: u64,
    },
    Disconnected,
}

/// Monotonic per-scope `after_seq` replay cursor returned on route cutover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeWatermark {
    pub scope_key: String,
    pub after_seq: u64,
}

/// Client-side retryable mutating RPC intent keyed by a 128-bit lowercase hex
/// `idempotency_key` (e.g. `epsilon send`, `card.reply`) so transient route
/// migrations never drop or double-apply mutations (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdempotentRpcIntent {
    /// Strict 128-bit (32 lowercase hex char) client-generated idempotency key.
    pub idempotency_key: String,
    /// Wire RPC request identifier currently associated with this intent.
    pub rpc_id: String,
    /// JSON-RPC method name (e.g. `"agent.send"`, `"card.reply"`).
    pub method: String,
    /// Serialized canonical JSON params payload for deterministic replay.
    pub payload_json: String,
    /// Monotonic client timestamp (ms) when first queued.
    pub created_at_ms: u64,
    /// Number of transmission attempts made so far.
    pub attempts: u32,
}

/// Return `true` iff `s` is a strict 128-bit (32 lowercase hex char) idempotency key.
pub fn is_strict_128_bit_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Structured transition plan emitted by [`NoiseRouteMux::activate_route`] and
/// [`NoiseRouteMux::on_route_lost`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTransitionOutcome {
    pub effective_route: Option<RouteKind>,
    pub retiring_route: Option<RouteKind>,
    pub retiring_route_can_close: bool,
    pub pending_retiring_rpcs: usize,
    pub resubscribe_watermarks: Vec<ScopeWatermark>,
    pub retryable_intents: Vec<IdempotentRpcIntent>,
}

/// Deterministic bidirectional route multiplexer supporting:
/// - Promotion (`RelayWss -> DirectQuic / LocalLoopback`)
/// - Silent reverse demotion (`DirectQuic / LocalLoopback -> RelayWss`)
/// - Multi-coordinator failover (`RelayWss { coord_index: A } <-> RelayWss { coord_index: B }`)
/// - Transient `Migrating` grace window suppressing `Disconnected` UI flicker
/// - Per-route in-flight RPC drain gating before closing a superseded route
/// - Per-scope monotonic `after_seq` watermarks (`BTreeMap<String, u64>`)
/// - 128-bit idempotency-keyed retryable RPC intent tracking
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseRouteMux {
    pub active_route: Option<RouteKind>,
    pub candidate_route: Option<RouteKind>,
    pub retiring_route: Option<RouteKind>,
    pub migrating_since_ms: Option<u64>,
    pub migrating_grace_ms: u64,
    pub in_flight_rpcs: BTreeMap<String, RouteKind>,
    pub scope_watermarks: BTreeMap<String, u64>,
    pub retryable_idempotent_rpcs: BTreeMap<String, IdempotentRpcIntent>,
}

impl Default for NoiseRouteMux {
    fn default() -> Self {
        Self::new()
    }
}

impl NoiseRouteMux {
    /// Construct a fresh [`NoiseRouteMux`] with [`DEFAULT_MIGRATING_GRACE_MS`] (2,500 ms).
    pub fn new() -> Self {
        Self::with_grace_ms(DEFAULT_MIGRATING_GRACE_MS)
    }

    /// Construct a [`NoiseRouteMux`] with an explicit migration grace window (ms).
    pub fn with_grace_ms(migrating_grace_ms: u64) -> Self {
        Self {
            active_route: None,
            candidate_route: None,
            retiring_route: None,
            migrating_since_ms: None,
            migrating_grace_ms,
            in_flight_rpcs: BTreeMap::new(),
            scope_watermarks: BTreeMap::new(),
            retryable_idempotent_rpcs: BTreeMap::new(),
        }
    }

    /// Begin dialing/probing `candidate` while preserving any current `active_route`
    /// (make-before-break). Records `migrating_since_ms` if no migration is already active.
    pub fn begin_candidate(&mut self, candidate: RouteKind, now_ms: u64) {
        if self.active_route == Some(candidate) {
            return;
        }
        self.candidate_route = Some(candidate);
        if self.migrating_since_ms.is_none() {
            self.migrating_since_ms = Some(now_ms);
        }
    }

    /// Cut over to `new_route` (supports initial connect, promotion, silent reverse demotion,
    /// and multi-coordinator failover `CoordA <-> CoordB`).
    ///
    /// If the superseded `active_route` still has in-flight RPCs, it is marked as
    /// `retiring_route` with `retiring_route_can_close = false` so its responses drain cleanly
    /// while all new RPCs immediately flow on `new_route`.
    pub fn activate_route(&mut self, new_route: RouteKind, _now_ms: u64) -> RouteTransitionOutcome {
        let prev_active = self.active_route;
        self.active_route = Some(new_route);
        if self.candidate_route == Some(new_route) {
            self.candidate_route = None;
        }
        self.migrating_since_ms = None;

        let (retiring_route, retiring_route_can_close, pending_retiring_rpcs) = match prev_active {
            Some(old) if old != new_route => {
                let pending = self.in_flight_count_for(old);
                if pending == 0 {
                    if self.retiring_route == Some(old) {
                        self.retiring_route = None;
                    }
                    (Some(old), true, 0)
                } else {
                    self.retiring_route = Some(old);
                    (Some(old), false, pending)
                }
            }
            _ => {
                if self.retiring_route == Some(new_route) {
                    self.retiring_route = None;
                }
                (None, false, 0)
            }
        };

        RouteTransitionOutcome {
            effective_route: Some(new_route),
            retiring_route,
            retiring_route_can_close,
            pending_retiring_rpcs,
            resubscribe_watermarks: self.all_scope_watermarks(),
            retryable_intents: self.retryable_idempotent_rpcs.values().cloned().collect(),
        }
    }

    /// Handle unexpected transport loss on `lost` route.
    ///
    /// - Drops in-flight RPC tracking strictly belonging to `lost`.
    /// - If `lost` was the active route, clears `active_route` and opens the silent
    ///   `Migrating` grace window (`migrating_since_ms = Some(now_ms)`) so callers do not
    ///   flash `Disconnected` while failing over to another route/coordinator.
    /// - Returns all retryable idempotent intents whose RPC was on `lost` (or unacked).
    pub fn on_route_lost(&mut self, lost: RouteKind, now_ms: u64) -> RouteTransitionOutcome {
        let mut dropped_rpc_ids = Vec::new();
        self.in_flight_rpcs.retain(|rpc_id, route| {
            if *route == lost {
                dropped_rpc_ids.push(rpc_id.clone());
                false
            } else {
                true
            }
        });

        if self.candidate_route == Some(lost) {
            self.candidate_route = None;
        }
        if self.retiring_route == Some(lost) {
            self.retiring_route = None;
        }

        let mut retiring_route = None;
        let mut retiring_route_can_close = false;
        if self.active_route == Some(lost) {
            self.active_route = None;
            retiring_route = Some(lost);
            retiring_route_can_close = true;
            if self.migrating_since_ms.is_none() {
                self.migrating_since_ms = Some(now_ms);
            }
        }

        let retryable_intents = self
            .retryable_idempotent_rpcs
            .values()
            .filter(|intent| {
                dropped_rpc_ids.is_empty() || dropped_rpc_ids.iter().any(|id| id == &intent.rpc_id)
            })
            .cloned()
            .collect();

        RouteTransitionOutcome {
            effective_route: self.active_route,
            retiring_route,
            retiring_route_can_close,
            pending_retiring_rpcs: self
                .retiring_route
                .map_or(0, |r| self.in_flight_count_for(r)),
            resubscribe_watermarks: self.all_scope_watermarks(),
            retryable_intents,
        }
    }

    /// Compute the honest UI connection state at `now_ms`.
    ///
    /// While `active_route` is `None` and `now_ms - migrating_since_ms < migrating_grace_ms`,
    /// emits [`MuxUiState::Migrating`] to suppress transient `Disconnected` UI flicker.
    /// Once the grace window elapses without re-establishing a route, emits
    /// [`MuxUiState::Disconnected`].
    pub fn ui_state(&self, now_ms: u64) -> MuxUiState {
        if let Some(route) = self.active_route {
            return MuxUiState::Connected { route };
        }
        if let Some(since_ms) = self.migrating_since_ms
            && now_ms.saturating_sub(since_ms) < self.migrating_grace_ms
        {
            return MuxUiState::Migrating {
                from: self.retiring_route,
                to: self.candidate_route,
                since_ms,
            };
        }
        MuxUiState::Disconnected
    }

    /// Advance time to `now_ms`, clearing an expired migration grace window and returning the
    /// resulting [`MuxUiState`].
    pub fn tick(&mut self, now_ms: u64) -> MuxUiState {
        if let Some(retiring) = self.retiring_route
            && self.in_flight_count_for(retiring) == 0
        {
            self.retiring_route = None;
        }
        if self.active_route.is_none()
            && let Some(since_ms) = self.migrating_since_ms
            && now_ms.saturating_sub(since_ms) >= self.migrating_grace_ms
        {
            self.migrating_since_ms = None;
            self.candidate_route = None;
        }
        self.ui_state(now_ms)
    }

    /// Return the number of tracked in-flight RPCs currently bound to `route`.
    pub fn in_flight_count_for(&self, route: RouteKind) -> usize {
        self.in_flight_rpcs
            .values()
            .filter(|&&r| r == route)
            .count()
    }

    /// Track an outbound in-flight RPC on `route`.
    pub fn track_in_flight_rpc(
        &mut self,
        rpc_id: impl Into<String>,
        route: RouteKind,
    ) -> Result<(), String> {
        let rpc_id = rpc_id.into();
        if rpc_id.is_empty() {
            return Err("rpc_id must not be empty".to_owned());
        }
        if !self.in_flight_rpcs.contains_key(&rpc_id)
            && self.in_flight_rpcs.len() >= MAX_IN_FLIGHT_RPCS
        {
            return Err(format!(
                "in-flight RPC table reached cap of {MAX_IN_FLIGHT_RPCS}"
            ));
        }
        self.in_flight_rpcs.insert(rpc_id, route);
        Ok(())
    }

    /// Mark `rpc_id` complete. Returns `true` iff a draining `retiring_route` just reached
    /// zero remaining in-flight RPCs and can now be closed safely.
    pub fn complete_in_flight_rpc(&mut self, rpc_id: &str) -> bool {
        let removed_route = self.in_flight_rpcs.remove(rpc_id);
        if let Some(retiring) = self.retiring_route
            && removed_route == Some(retiring)
            && self.in_flight_count_for(retiring) == 0
        {
            self.retiring_route = None;
            return true;
        }
        false
    }

    /// Force-drain a timed-out `retiring_route`, purging its remaining in-flight RPC entries
    /// and returning the route so the caller can close its transport cleanly.
    pub fn drain_timed_out_retiring_route(&mut self) -> Option<RouteKind> {
        let retiring = self.retiring_route.take()?;
        self.in_flight_rpcs.retain(|_, route| *route != retiring);
        Some(retiring)
    }

    /// Record a monotonic event sequence number for `scope_key`.
    ///
    /// Returns `true` when `seq` strictly advances the watermark (new event to deliver) or
    /// `false` when `seq <= current` (duplicate/stale event to deduplicate across route cutover).
    pub fn record_scope_watermark(
        &mut self,
        scope_key: impl Into<String>,
        seq: u64,
    ) -> Result<bool, String> {
        let scope_key = scope_key.into();
        if scope_key.is_empty() {
            return Err("scope_key must not be empty".to_owned());
        }
        if let Some(existing) = self.scope_watermarks.get_mut(&scope_key) {
            if seq > *existing {
                *existing = seq;
                return Ok(true);
            }
            return Ok(false);
        }
        if self.scope_watermarks.len() >= MAX_SCOPE_WATERMARKS {
            return Err(format!(
                "scope watermark table reached cap of {MAX_SCOPE_WATERMARKS}"
            ));
        }
        self.scope_watermarks.insert(scope_key, seq);
        Ok(true)
    }

    /// Unconditionally reset `scope_key`'s watermark to `seq` (used on `SnapshotCatchUp`
    /// when a daemon restart lowers sequence numbers).
    pub fn reset_scope_watermark(
        &mut self,
        scope_key: impl Into<String>,
        seq: u64,
    ) -> Result<(), String> {
        let scope_key = scope_key.into();
        if scope_key.is_empty() {
            return Err("scope_key must not be empty".to_owned());
        }
        if !self.scope_watermarks.contains_key(&scope_key)
            && self.scope_watermarks.len() >= MAX_SCOPE_WATERMARKS
        {
            return Err(format!(
                "scope watermark table reached cap of {MAX_SCOPE_WATERMARKS}"
            ));
        }
        self.scope_watermarks.insert(scope_key, seq);
        Ok(())
    }

    /// Read the watermark for a specific `scope_key`.
    pub fn scope_watermark(&self, scope_key: &str) -> Option<u64> {
        self.scope_watermarks.get(scope_key).copied()
    }

    /// Return the maximum watermark across all tracked scopes (backward-compatible aggregate).
    pub fn max_scope_watermark(&self) -> Option<u64> {
        self.scope_watermarks.values().copied().max()
    }

    /// Deterministic snapshot of all per-scope watermarks ordered lexicographically by `scope_key`.
    pub fn all_scope_watermarks(&self) -> Vec<ScopeWatermark> {
        self.scope_watermarks
            .iter()
            .map(|(scope_key, &after_seq)| ScopeWatermark {
                scope_key: scope_key.clone(),
                after_seq,
            })
            .collect()
    }

    /// Register a retryable mutating RPC intent keyed by its 128-bit hex `idempotency_key`.
    pub fn register_idempotent_rpc(&mut self, intent: IdempotentRpcIntent) -> Result<(), String> {
        if !is_strict_128_bit_hex(&intent.idempotency_key) {
            return Err(
                "idempotency_key must be exactly 32 lowercase hex characters (128-bit)".to_owned(),
            );
        }
        if intent.rpc_id.is_empty() || intent.method.is_empty() {
            return Err("idempotent RPC rpc_id and method must not be empty".to_owned());
        }
        if !self
            .retryable_idempotent_rpcs
            .contains_key(&intent.idempotency_key)
            && self.retryable_idempotent_rpcs.len() >= MAX_IDEMPOTENT_RPCS
        {
            return Err(format!(
                "retryable idempotent RPC table reached cap of {MAX_IDEMPOTENT_RPCS}"
            ));
        }
        self.retryable_idempotent_rpcs
            .insert(intent.idempotency_key.clone(), intent);
        Ok(())
    }

    /// Acknowledge and remove a completed idempotent RPC intent by `idempotency_key`.
    pub fn ack_idempotent_rpc(&mut self, idempotency_key: &str) -> Option<IdempotentRpcIntent> {
        self.retryable_idempotent_rpcs.remove(idempotency_key)
    }

    /// Acknowledge and remove any idempotent RPC intent matching wire `rpc_id`.
    pub fn ack_idempotent_rpc_by_rpc_id(&mut self, rpc_id: &str) -> Option<IdempotentRpcIntent> {
        let key = self
            .retryable_idempotent_rpcs
            .iter()
            .find(|(_, intent)| intent.rpc_id == rpc_id)
            .map(|(k, _)| k.clone())?;
        self.retryable_idempotent_rpcs.remove(&key)
    }

    /// Collect all pending unacknowledged idempotent RPC intents for replay after a route cutover,
    /// incrementing each intent's attempt counter.
    pub fn take_idempotent_rpcs_for_replay(&mut self) -> Vec<IdempotentRpcIntent> {
        let mut out = Vec::with_capacity(self.retryable_idempotent_rpcs.len());
        for intent in self.retryable_idempotent_rpcs.values_mut() {
            intent.attempts = intent.attempts.saturating_add(1);
            out.push(intent.clone());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str = "0123456789abcdef0123456789abcdef";
    const KEY_B: &str = "fedcba9876543210fedcba9876543210";

    #[test]
    fn promotion_relay_to_direct_quic_gates_old_route_close_on_in_flight_rpc_drain() {
        let mut mux = NoiseRouteMux::new();
        let relay0 = RouteKind::RelayWss { coord_index: 0 };

        let init = mux.activate_route(relay0, 1_000);
        assert_eq!(init.effective_route, Some(relay0));
        assert_eq!(mux.ui_state(1_000), MuxUiState::Connected { route: relay0 });

        // Track two in-flight RPCs on RelayWss and two distinct scope watermarks.
        mux.track_in_flight_rpc("rpc-1", relay0).unwrap();
        mux.track_in_flight_rpc("rpc-2", relay0).unwrap();
        assert!(mux.record_scope_watermark("session:s1", 10).unwrap());
        assert!(mux.record_scope_watermark("swarm:sw1", 42).unwrap());

        // Promote to DirectQuic while relay0 still has 2 RPCs draining.
        mux.begin_candidate(RouteKind::DirectQuic, 1_200);
        let promo = mux.activate_route(RouteKind::DirectQuic, 1_300);
        assert_eq!(promo.effective_route, Some(RouteKind::DirectQuic));
        assert_eq!(promo.retiring_route, Some(relay0));
        assert!(!promo.retiring_route_can_close);
        assert_eq!(promo.pending_retiring_rpcs, 2);
        assert_eq!(
            promo.resubscribe_watermarks,
            vec![
                ScopeWatermark {
                    scope_key: "session:s1".to_owned(),
                    after_seq: 10
                },
                ScopeWatermark {
                    scope_key: "swarm:sw1".to_owned(),
                    after_seq: 42
                },
            ]
        );

        // New RPCs go on DirectQuic while relay0 finishes draining.
        mux.track_in_flight_rpc("rpc-3", RouteKind::DirectQuic)
            .unwrap();
        assert!(!mux.complete_in_flight_rpc("rpc-1"));
        assert_eq!(mux.retiring_route, Some(relay0));
        assert!(mux.complete_in_flight_rpc("rpc-2"));
        assert_eq!(mux.retiring_route, None);
        assert_eq!(mux.in_flight_count_for(RouteKind::DirectQuic), 1);
    }

    #[test]
    fn silent_demotion_direct_to_relay_suppresses_disconnected_flicker_within_grace_window() {
        let mut mux = NoiseRouteMux::with_grace_ms(2_500);
        let relay0 = RouteKind::RelayWss { coord_index: 0 };

        mux.activate_route(RouteKind::DirectQuic, 10_000);
        assert_eq!(
            mux.ui_state(10_000),
            MuxUiState::Connected {
                route: RouteKind::DirectQuic
            }
        );

        // DirectQuic drops (e.g. Wi-Fi -> 5G handoff); mux enters silent Migrating grace window.
        let lost = mux.on_route_lost(RouteKind::DirectQuic, 10_500);
        assert_eq!(lost.effective_route, None);
        assert_eq!(
            mux.ui_state(10_500),
            MuxUiState::Migrating {
                from: None,
                to: None,
                since_ms: 10_500
            }
        );
        // Still Migrating at +2499ms (never flashes Disconnected!).
        mux.begin_candidate(relay0, 11_000);
        assert_eq!(
            mux.ui_state(12_999),
            MuxUiState::Migrating {
                from: None,
                to: Some(relay0),
                since_ms: 10_500
            }
        );

        // Relay establishes before grace expires -> seamless Connected transition.
        let demoted = mux.activate_route(relay0, 12_000);
        assert_eq!(demoted.effective_route, Some(relay0));
        assert_eq!(
            mux.ui_state(12_000),
            MuxUiState::Connected { route: relay0 }
        );
        assert_eq!(mux.migrating_since_ms, None);
    }

    #[test]
    fn grace_window_expiry_emits_disconnected() {
        let mut mux = NoiseRouteMux::with_grace_ms(2_500);
        mux.activate_route(RouteKind::DirectQuic, 5_000);
        mux.on_route_lost(RouteKind::DirectQuic, 6_000);

        assert!(matches!(mux.tick(8_499), MuxUiState::Migrating { .. }));
        assert_eq!(mux.tick(8_500), MuxUiState::Disconnected);
        assert_eq!(mux.migrating_since_ms, None);
    }

    #[test]
    fn multi_coordinator_failover_coord_a_to_coord_b() {
        let mut mux = NoiseRouteMux::new();
        let coord_a = RouteKind::RelayWss { coord_index: 0 };
        let coord_b = RouteKind::RelayWss { coord_index: 1 };

        mux.activate_route(coord_a, 100);
        mux.track_in_flight_rpc("rpc-a1", coord_a).unwrap();
        mux.begin_candidate(coord_b, 200);
        let outcome = mux.activate_route(coord_b, 250);
        assert_eq!(outcome.effective_route, Some(coord_b));
        assert_eq!(outcome.retiring_route, Some(coord_a));
        assert!(!outcome.retiring_route_can_close);

        // If coord_a hangs and times out, force-drain cleanly clears it.
        assert_eq!(mux.drain_timed_out_retiring_route(), Some(coord_a));
        assert_eq!(mux.in_flight_count_for(coord_a), 0);
        assert_eq!(mux.retiring_route, None);
    }

    #[test]
    fn per_scope_watermarks_deduplicate_and_support_snapshot_reset() {
        let mut mux = NoiseRouteMux::new();
        assert!(mux.record_scope_watermark("session:alpha", 5).unwrap());
        assert!(!mux.record_scope_watermark("session:alpha", 5).unwrap());
        assert!(!mux.record_scope_watermark("session:alpha", 3).unwrap());
        assert!(mux.record_scope_watermark("session:alpha", 9).unwrap());
        assert!(mux.record_scope_watermark("swarm:beta", 2).unwrap());

        assert_eq!(mux.scope_watermark("session:alpha"), Some(9));
        assert_eq!(mux.scope_watermark("swarm:beta"), Some(2));
        assert_eq!(mux.max_scope_watermark(), Some(9));

        // SnapshotCatchUp lowers watermark cleanly on daemon restart without touching other scopes.
        mux.reset_scope_watermark("session:alpha", 1).unwrap();
        assert_eq!(mux.scope_watermark("session:alpha"), Some(1));
        assert_eq!(mux.scope_watermark("swarm:beta"), Some(2));
    }

    #[test]
    fn idempotent_mutating_rpcs_survive_route_loss_and_validate_128bit_key() {
        let mut mux = NoiseRouteMux::new();
        let relay0 = RouteKind::RelayWss { coord_index: 0 };
        mux.activate_route(relay0, 1_000);

        // Reject malformed non-128-bit hex keys.
        assert!(
            mux.register_idempotent_rpc(IdempotentRpcIntent {
                idempotency_key: "too-short".to_owned(),
                rpc_id: "r1".to_owned(),
                method: "agent.send".to_owned(),
                payload_json: "{}".to_owned(),
                created_at_ms: 1_000,
                attempts: 1,
            })
            .is_err()
        );

        mux.register_idempotent_rpc(IdempotentRpcIntent {
            idempotency_key: KEY_A.to_owned(),
            rpc_id: "r1".to_owned(),
            method: "agent.send".to_owned(),
            payload_json: r#"{"text":"hello"}"#.to_owned(),
            created_at_ms: 1_000,
            attempts: 1,
        })
        .unwrap();
        mux.register_idempotent_rpc(IdempotentRpcIntent {
            idempotency_key: KEY_B.to_owned(),
            rpc_id: "r2".to_owned(),
            method: "card.reply".to_owned(),
            payload_json: r#"{"card_id":"c1"}"#.to_owned(),
            created_at_ms: 1_001,
            attempts: 1,
        })
        .unwrap();
        mux.track_in_flight_rpc("r1", relay0).unwrap();
        mux.track_in_flight_rpc("r2", relay0).unwrap();

        let lost = mux.on_route_lost(relay0, 1_500);
        assert_eq!(lost.retryable_intents.len(), 2);

        let replayed = mux.take_idempotent_rpcs_for_replay();
        assert_eq!(replayed.len(), 2);
        assert_eq!(replayed[0].attempts, 2);
        assert_eq!(replayed[1].attempts, 2);

        assert!(mux.ack_idempotent_rpc(KEY_A).is_some());
        assert!(mux.ack_idempotent_rpc_by_rpc_id("r2").is_some());
        assert!(mux.take_idempotent_rpcs_for_replay().is_empty());
    }
}
