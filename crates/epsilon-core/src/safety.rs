//! Shared deterministic resource-lifecycle and rollback primitives (`ADR 0011`, `PR-01`, `PR-08`).
//!
//! These primitives eliminate recurring concurrency, leak, and DoS defects across `epsilon`
//! crates without using ambient clocks (`SystemTime`/`Instant`) or nondeterministic maps.

use std::borrow::Borrow;
use std::collections::BTreeMap;

use thiserror::Error;

use crate::error::CoreError;

/// Fail-closed error returned by [`BoundedSlotTable::insert`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SlotTableError {
    /// Table is still at capacity after pruning all idle-expired slots.
    #[error("slot table is at capacity ({max_slots} active slots)")]
    Full { max_slots: usize },

    /// Key already identifies an active (non-expired) slot.
    #[error("slot key is already active")]
    DuplicateKey,
}

impl From<SlotTableError> for CoreError {
    fn from(err: SlotTableError) -> Self {
        CoreError::InvalidState(err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SlotEntry<V> {
    value: V,
    last_active_ms: u64,
}

/// Deterministic bounded slot table with `Clock`-based idle-TTL eviction (`ADR 0011`, `PR-01`).
///
/// Callers pass timestamps obtained from an injected [`crate::Clock`]. Every capacity check
/// prunes idle-expired slots first and fails closed with [`SlotTableError::Full`] if the table
/// remains full, preventing unbounded memory or handle leaks from abandoned operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedSlotTable<K: Ord, V> {
    max_slots: usize,
    idle_timeout_ms: u64,
    entries: BTreeMap<K, SlotEntry<V>>,
}

impl<K: Ord, V> BoundedSlotTable<K, V> {
    /// Create a new bounded slot table holding at most `max_slots` active entries with an
    /// idle eviction timeout of `idle_timeout_ms` milliseconds.
    ///
    /// A slot is considered expired when `now_ms.saturating_sub(last_active_ms) >= idle_timeout_ms`.
    pub fn new(max_slots: usize, idle_timeout_ms: u64) -> Self {
        Self {
            max_slots,
            idle_timeout_ms,
            entries: BTreeMap::new(),
        }
    }

    /// Configured hard upper bound on active slots.
    pub fn max_slots(&self) -> usize {
        self.max_slots
    }

    /// Configured idle eviction timeout in milliseconds.
    pub fn idle_timeout_ms(&self) -> u64 {
        self.idle_timeout_ms
    }

    /// Number of currently stored entries (prior to any lazy pruning).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` if `key` is currently stored (without pruning).
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries.contains_key(key)
    }

    fn is_expired(&self, last_active_ms: u64, now_ms: u64) -> bool {
        now_ms.saturating_sub(last_active_ms) >= self.idle_timeout_ms
    }

    /// Evict all slots whose idle duration has reached `idle_timeout_ms` at `now_ms`, returning
    /// the evicted `(key, value)` pairs in deterministic ascending key order.
    pub fn prune_expired(&mut self, now_ms: u64) -> Vec<(K, V)> {
        let mut evicted = Vec::new();
        let previous = std::mem::take(&mut self.entries);
        for (key, entry) in previous {
            if self.is_expired(entry.last_active_ms, now_ms) {
                evicted.push((key, entry.value));
            } else {
                self.entries.insert(key, entry);
            }
        }
        evicted
    }

    /// Prune expired slots at `now_ms` and insert `(key, value)` if capacity remains.
    ///
    /// Fails closed with [`SlotTableError::DuplicateKey`] if `key` is still active or
    /// [`SlotTableError::Full`] if the table is still at `max_slots` after pruning.
    pub fn insert(&mut self, key: K, value: V, now_ms: u64) -> Result<(), SlotTableError> {
        let _ = self.prune_expired(now_ms);
        if self.entries.contains_key(&key) {
            return Err(SlotTableError::DuplicateKey);
        }
        if self.entries.len() >= self.max_slots {
            return Err(SlotTableError::Full {
                max_slots: self.max_slots,
            });
        }
        self.entries.insert(
            key,
            SlotEntry {
                value,
                last_active_ms: now_ms,
            },
        );
        Ok(())
    }

    /// Refresh the activity timestamp of an active slot at `now_ms`.
    ///
    /// Returns `false` if the slot is absent or already expired (evicting it on expiry so an
    /// expired slot can never be resurrected).
    pub fn touch<Q>(&mut self, key: &Q, now_ms: u64) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| self.is_expired(entry.last_active_ms, now_ms));
        if expired {
            let _ = self.entries.remove(key);
            return false;
        }
        if let Some(entry) = self.entries.get_mut(key) {
            entry.last_active_ms = entry.last_active_ms.max(now_ms);
            true
        } else {
            false
        }
    }

    /// Inspect an active slot without mutating or refreshing it; returns `None` if absent or expired.
    pub fn get<Q>(&self, key: &Q, now_ms: u64) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries
            .get(key)
            .filter(|entry| !self.is_expired(entry.last_active_ms, now_ms))
            .map(|entry| &entry.value)
    }

    /// Mutably borrow an active slot and refresh its activity timestamp to `now_ms`.
    ///
    /// If the slot has already expired at `now_ms`, it is evicted and `None` is returned.
    pub fn get_mut<Q>(&mut self, key: &Q, now_ms: u64) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| self.is_expired(entry.last_active_ms, now_ms));
        if expired {
            let _ = self.entries.remove(key);
            return None;
        }
        let entry = self.entries.get_mut(key)?;
        entry.last_active_ms = entry.last_active_ms.max(now_ms);
        Some(&mut entry.value)
    }

    /// Explicitly remove and return the slot value for `key`, if present.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries.remove(key).map(|entry| entry.value)
    }
}

/// Lightweight RAII guard that runs a rollback closure ONLY on panic unwind or explicit
/// [`PanicRollbackGuard::rollback`].
///
/// Normal scope exit or async future cancellation drops the guard without executing rollback
/// (preserving fail-closed accounting when an in-flight external operation may have committed),
/// while a panic across an `.await` point triggers deterministic rollback instead of leaking
/// reserved budget or slots.
pub struct PanicRollbackGuard<F: FnOnce()> {
    on_rollback: Option<F>,
}

impl<F: FnOnce()> PanicRollbackGuard<F> {
    /// Arm a new panic-rollback guard with `on_rollback`.
    pub fn new(on_rollback: F) -> Self {
        Self {
            on_rollback: Some(on_rollback),
        }
    }

    /// Returns `true` while the guard is still armed.
    pub fn is_armed(&self) -> bool {
        self.on_rollback.is_some()
    }

    /// Disarm the guard so neither drop-on-panic nor a later [`Self::rollback`] runs the closure.
    pub fn disarm(&mut self) {
        self.on_rollback = None;
    }

    /// Execute the rollback closure immediately (at most once) and disarm the guard.
    pub fn rollback(&mut self) {
        if let Some(on_rollback) = self.on_rollback.take() {
            on_rollback();
        }
    }
}

impl<F: FnOnce()> Drop for PanicRollbackGuard<F> {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(on_rollback) = self.on_rollback.take()
        {
            on_rollback();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use super::*;
    use crate::seams::Clock;

    struct TestClock {
        now_ms: AtomicU64,
    }

    impl TestClock {
        fn new(start_ms: u64) -> Self {
            Self {
                now_ms: AtomicU64::new(start_ms),
            }
        }

        fn advance(&self, delta_ms: u64) -> u64 {
            self.now_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
        }
    }

    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.now_ms.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn bounded_slot_table_enforces_capacity_and_fails_closed_when_full() {
        let clock = TestClock::new(1_000);
        let mut table: BoundedSlotTable<String, u32> = BoundedSlotTable::new(2, 5_000);

        assert_eq!(table.max_slots(), 2);
        assert_eq!(table.idle_timeout_ms(), 5_000);
        assert!(table.is_empty());

        table
            .insert("slot-a".to_owned(), 10, clock.now_ms())
            .expect("insert slot-a");
        table
            .insert("slot-b".to_owned(), 20, clock.now_ms())
            .expect("insert slot-b");
        assert_eq!(table.len(), 2);

        // Active duplicate fails closed without clobbering existing state.
        assert_eq!(
            table.insert("slot-a".to_owned(), 99, clock.now_ms()),
            Err(SlotTableError::DuplicateKey)
        );
        assert_eq!(table.get("slot-a", clock.now_ms()), Some(&10));

        // Full table with active slots fails closed.
        assert_eq!(
            table.insert("slot-c".to_owned(), 30, clock.now_ms()),
            Err(SlotTableError::Full { max_slots: 2 })
        );
        assert_eq!(table.len(), 2);

        // Removing a slot frees capacity immediately.
        assert_eq!(table.remove("slot-a"), Some(10));
        assert_eq!(table.remove("slot-a"), None);
        table
            .insert("slot-c".to_owned(), 30, clock.now_ms())
            .expect("insert slot-c after remove");
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn bounded_slot_table_zero_capacity_always_fails_closed() {
        let mut table: BoundedSlotTable<&str, u32> = BoundedSlotTable::new(0, 1_000);
        assert_eq!(
            table.insert("only", 1, 100),
            Err(SlotTableError::Full { max_slots: 0 })
        );
        assert!(table.is_empty());
    }

    #[test]
    fn bounded_slot_table_prunes_expired_deterministically_and_reclaims_slots() {
        let clock = TestClock::new(10_000);
        let mut table: BoundedSlotTable<String, String> = BoundedSlotTable::new(2, 1_000);

        table
            .insert("z-slot".to_owned(), "v1".to_owned(), clock.now_ms())
            .unwrap();
        clock.advance(400); // t = 10_400
        table
            .insert("a-slot".to_owned(), "v2".to_owned(), clock.now_ms())
            .unwrap();

        // At t = 10_999 (999ms elapsed for z-slot), neither slot has expired -> still full.
        clock.advance(599); // t = 10_999
        assert!(table.prune_expired(clock.now_ms()).is_empty());
        assert_eq!(
            table.insert("m-slot".to_owned(), "v3".to_owned(), clock.now_ms()),
            Err(SlotTableError::Full { max_slots: 2 })
        );

        // At t = 11_000 (1_000ms elapsed for z-slot), z-slot expires; insert prunes and succeeds.
        clock.advance(1); // t = 11_000
        table
            .insert("m-slot".to_owned(), "v3".to_owned(), clock.now_ms())
            .expect("insert succeeds once expired z-slot is pruned");
        assert!(!table.contains_key("z-slot"));
        assert!(table.contains_key("a-slot"));
        assert!(table.contains_key("m-slot"));

        // Advance past both remaining slots; prune_expired returns deterministic ascending key order.
        clock.advance(1_500); // t = 12_500
        let evicted = table.prune_expired(clock.now_ms());
        assert_eq!(
            evicted,
            vec![
                ("a-slot".to_owned(), "v2".to_owned()),
                ("m-slot".to_owned(), "v3".to_owned()),
            ]
        );
        assert!(table.is_empty());
    }

    #[test]
    fn bounded_slot_table_touch_and_get_mut_refresh_active_and_reject_expired() {
        let clock = TestClock::new(5_000);
        let mut table: BoundedSlotTable<String, u64> = BoundedSlotTable::new(2, 1_000);

        table.insert("s1".to_owned(), 1, clock.now_ms()).unwrap();
        table.insert("s2".to_owned(), 2, clock.now_ms()).unwrap();

        // Touch s1 and mutate s2 via get_mut at t = 5_800.
        clock.advance(800); // t = 5_800
        assert!(table.touch("s1", clock.now_ms()));
        assert!(!table.touch("missing", clock.now_ms()));
        {
            let v2 = table.get_mut("s2", clock.now_ms()).expect("s2 active");
            *v2 += 10;
        }

        // At t = 6_500 (700ms after refresh), both are still alive.
        clock.advance(700); // t = 6_500
        assert_eq!(table.get("s1", clock.now_ms()), Some(&1));
        assert_eq!(table.get("s2", clock.now_ms()), Some(&12));

        // Backward clock skew (t = 5_200 < last_active_ms = 5_800) must neither evict nor rewind last_active_ms.
        assert!(table.touch("s1", 5_200));
        assert_eq!(table.get("s1", 6_799), Some(&1));

        // Advance past s1/s2 expiry (t = 6_800 == 5_800 + 1_000): touch & get_mut evict and fail closed.
        assert!(!table.touch("s1", 6_800));
        assert!(!table.contains_key("s1"));
        assert!(table.get_mut("s2", 6_800).is_none());
        assert!(!table.contains_key("s2"));
        assert!(table.is_empty());
    }

    #[test]
    fn bounded_slot_table_reinsert_expired_same_key_succeeds() {
        let mut table: BoundedSlotTable<&str, u32> = BoundedSlotTable::new(1, 500);
        table.insert("k", 1, 100).unwrap();
        table.insert("k", 2, 600).expect("expired key replaced");
        assert_eq!(table.get("k", 600), Some(&2));
    }

    #[test]
    fn panic_rollback_guard_runs_only_on_panic_unwind_or_explicit_rollback() {
        let rollbacks = AtomicUsize::new(0);

        // 1. Normal scope exit without disarm does NOT execute rollback (fail-closed async cancel).
        {
            let guard = PanicRollbackGuard::new(|| {
                rollbacks.fetch_add(1, Ordering::SeqCst);
            });
            assert!(guard.is_armed());
        }
        assert_eq!(rollbacks.load(Ordering::SeqCst), 0);

        // 2. Disarmed guard does NOT execute rollback even when a panic unwinds.
        let disarmed_unwind = catch_unwind(AssertUnwindSafe(|| {
            let mut guard = PanicRollbackGuard::new(|| {
                rollbacks.fetch_add(1, Ordering::SeqCst);
            });
            guard.disarm();
            assert!(!guard.is_armed());
            panic!("simulated panic after commit");
        }));
        assert!(disarmed_unwind.is_err());
        assert_eq!(rollbacks.load(Ordering::SeqCst), 0);

        // 3. Armed guard DOES execute rollback exactly once on panic unwind.
        let armed_unwind = catch_unwind(AssertUnwindSafe(|| {
            let _guard = PanicRollbackGuard::new(|| {
                rollbacks.fetch_add(1, Ordering::SeqCst);
            });
            panic!("simulated panic across await");
        }));
        assert!(armed_unwind.is_err());
        assert_eq!(rollbacks.load(Ordering::SeqCst), 1);

        // 4. Explicit rollback runs once immediately and does NOT double-run on subsequent rollback or panic.
        let explicit_unwind = catch_unwind(AssertUnwindSafe(|| {
            let mut guard = PanicRollbackGuard::new(|| {
                rollbacks.fetch_add(1, Ordering::SeqCst);
            });
            guard.rollback();
            assert!(!guard.is_armed());
            guard.rollback(); // idempotent no-op
            panic!("simulated panic after explicit rollback");
        }));
        assert!(explicit_unwind.is_err());
        assert_eq!(rollbacks.load(Ordering::SeqCst), 2);
    }
}
