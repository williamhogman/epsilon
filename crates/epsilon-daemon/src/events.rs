//! Monotonically sequenced daemon event hub and bounded reconnect replay ring (ADR 0005, PR-05).

use std::collections::VecDeque;
use std::sync::Mutex;

use epsilon_proto::{DaemonEvent, EventEnvelope, EventScope};
use tokio::sync::broadcast;

/// Default bounded replay ring capacity sized to absorb concurrent streaming bursts without lag storms.
pub const DEFAULT_EVENT_RING_CAPACITY: usize = 8192;

/// Subscription handle returned by [`EventHub::subscribe`].
pub struct EventSubscription {
    pub scope: EventScope,
    /// Highest global sequence number committed at the moment of subscription.
    pub latest_seq: u64,
    /// Missed events with `seq > after_seq` matching `scope`, in strict ascending `seq` order.
    pub replay_events: Vec<EventEnvelope>,
    /// True when `after_seq` fell behind the replay ring (or exceeded `latest_seq`) and the
    /// client must receive a `DaemonEvent::SnapshotCatchUp` before live events.
    pub snapshot_required: bool,
    /// Live broadcast stream yielding all events with `seq > latest_seq`.
    pub rx: broadcast::Receiver<EventEnvelope>,
}

/// Returns `true` when an event published with `event_scope` matches `subscription_scope`.
pub fn scope_matches(subscription_scope: &EventScope, event_scope: &EventScope) -> bool {
    match subscription_scope {
        EventScope::Global => true,
        EventScope::Session(sid) => {
            matches!(event_scope, EventScope::Session(other) if other == sid)
        }
        EventScope::Swarm(swid) => {
            matches!(event_scope, EventScope::Swarm(other) if other == swid)
        }
        EventScope::Scope(scope_id) => {
            matches!(event_scope, EventScope::Scope(other) if other == scope_id)
        }
    }
}

struct HubInner {
    last_seq: u64,
    evicted_through_seq: u64,
    capacity: usize,
    ring: VecDeque<EventEnvelope>,
    broadcast_tx: broadcast::Sender<EventEnvelope>,
}

/// Thread-safe sequenced event hub providing gap-free, duplicate-free reconnect replay (`PR-05`).
pub struct EventHub {
    inner: Mutex<HubInner>,
}

impl EventHub {
    /// Create a new `EventHub` with the specified replay ring capacity (clamped to `>= 1`).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let broadcast_capacity = capacity.max(256);
        let (broadcast_tx, _) = broadcast::channel(broadcast_capacity);
        Self {
            inner: Mutex::new(HubInner {
                last_seq: 0,
                evicted_through_seq: 0,
                capacity,
                ring: VecDeque::with_capacity(capacity),
                broadcast_tx,
            }),
        }
    }

    /// Configured maximum number of envelopes retained in the replay ring.
    pub fn ring_capacity(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .capacity
    }

    /// Highest published global sequence number (`0` if no events have been published yet).
    pub fn latest_seq(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last_seq
    }

    /// Publish an event under `scope`, assigning the next monotonic `seq` and notifying live
    /// subscribers atomically.
    pub fn publish(&self, scope: EventScope, event: DaemonEvent) -> EventEnvelope {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let seq = inner.last_seq.saturating_add(1);
        inner.last_seq = seq;

        let envelope = EventEnvelope { seq, scope, event };

        if inner.ring.len() == inner.capacity
            && let Some(evicted) = inner.ring.pop_front()
        {
            inner.evicted_through_seq = evicted.seq;
        }
        inner.ring.push_back(envelope.clone());

        // Ignore SendError when there are currently zero active subscribers.
        let _ = inner.broadcast_tx.send(envelope.clone());
        envelope
    }

    /// Subscribe to events matching `scope`, optionally replaying all missed events strictly
    /// after `after_seq`.
    ///
    /// Subscribes to the live broadcast channel while holding the same lock as `publish`,
    /// guaranteeing zero gaps and zero duplicates across the replay-to-live boundary (`PR-05`).
    pub fn subscribe(&self, scope: EventScope, after_seq: Option<u64>) -> EventSubscription {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rx = inner.broadcast_tx.subscribe();
        let latest_seq = inner.last_seq;

        let (replay_events, snapshot_required) = match after_seq {
            None => (Vec::new(), false),
            Some(cursor) => {
                if cursor > latest_seq || cursor < inner.evicted_through_seq {
                    (Vec::new(), true)
                } else {
                    let replay = inner
                        .ring
                        .iter()
                        .filter(|env| env.seq > cursor && scope_matches(&scope, &env.scope))
                        .cloned()
                        .collect();
                    (replay, false)
                }
            }
        };

        EventSubscription {
            scope,
            latest_seq,
            replay_events,
            snapshot_required,
            rx,
        }
    }
}

#[cfg(test)]
mod tests {
    use epsilon_proto::{SessionId, SessionState, SwarmId};

    use super::*;

    fn state_event(sid: &str, state: SessionState) -> DaemonEvent {
        DaemonEvent::SessionStateChanged {
            session_id: SessionId::from(sid),
            state,
        }
    }

    #[test]
    fn monotonic_seq_replay_and_scope_filtering_no_gaps_or_dups() {
        let hub = EventHub::new(8);
        let s1 = SessionId::from("s1");
        let s2 = SessionId::from("s2");

        let e1 = hub.publish(
            EventScope::Session(s1.clone()),
            state_event("s1", SessionState::Streaming),
        );
        let e2 = hub.publish(
            EventScope::Session(s2.clone()),
            state_event("s2", SessionState::Streaming),
        );
        let e3 = hub.publish(
            EventScope::Session(s1.clone()),
            state_event("s1", SessionState::Idle),
        );

        assert_eq!((e1.seq, e2.seq, e3.seq), (1, 2, 3));

        // Reconnect for s1 after seq 1 -> replays only seq 3 (s2 at seq 2 filtered out).
        let mut sub = hub.subscribe(EventScope::Session(s1.clone()), Some(1));
        assert!(!sub.snapshot_required);
        assert_eq!(sub.latest_seq, 3);
        assert_eq!(sub.replay_events.len(), 1);
        assert_eq!(sub.replay_events[0].seq, 3);

        // New live event arrives at seq 4.
        let e4 = hub.publish(
            EventScope::Session(s1.clone()),
            state_event("s1", SessionState::Waiting),
        );
        assert_eq!(e4.seq, 4);
        let live = sub.rx.try_recv().expect("live event 4");
        assert_eq!(live.seq, 4);

        // Global scope sees all 4 events from after_seq = 0.
        let global_sub = hub.subscribe(EventScope::Global, Some(0));
        assert!(!global_sub.snapshot_required);
        let seqs: Vec<u64> = global_sub.replay_events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4]);

        // Unrelated swarm scope sees none.
        let swarm_sub = hub.subscribe(EventScope::Swarm(SwarmId::from("sw-1")), Some(0));
        assert!(!swarm_sub.snapshot_required);
        assert!(swarm_sub.replay_events.is_empty());
    }

    #[test]
    fn ring_overflow_and_future_cursor_require_snapshot_catch_up() {
        let hub = EventHub::new(3);
        let scope = EventScope::Session(SessionId::from("s1"));
        for _ in 0..5 {
            hub.publish(scope.clone(), state_event("s1", SessionState::Streaming));
        }
        // Ring holds [3, 4, 5], evicted_through_seq == 2.
        let exact_boundary = hub.subscribe(scope.clone(), Some(2));
        assert!(!exact_boundary.snapshot_required);
        let seqs: Vec<u64> = exact_boundary.replay_events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![3, 4, 5]);

        let behind = hub.subscribe(scope.clone(), Some(1));
        assert!(behind.snapshot_required);
        assert_eq!(behind.latest_seq, 5);
        assert!(behind.replay_events.is_empty());

        let ahead = hub.subscribe(scope, Some(99));
        assert!(ahead.snapshot_required);
        assert_eq!(ahead.latest_seq, 5);
    }
}
