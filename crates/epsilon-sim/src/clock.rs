use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{Clock, RngSource};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// Recorded OS suspend / VM freeze monotonic sleep-gap jump on [`VirtualClock`] (ADR 0021, `PR-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SleepGapEvent {
    pub from_ms: u64,
    pub to_ms: u64,
    pub gap_ms: u64,
}

/// Deterministic virtual clock backed by an atomic millisecond counter (`PR-01`).
#[derive(Debug, Default)]
pub struct VirtualClock {
    now_ms: AtomicU64,
    sleep_gaps: Mutex<Vec<SleepGapEvent>>,
}

impl VirtualClock {
    pub fn new(start_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(start_ms),
            sleep_gaps: Mutex::new(Vec::new()),
        }
    }

    /// Advance the virtual clock by `delta_ms` saturating at `u64::MAX`, returning the new timestamp.
    pub fn advance(&self, delta_ms: u64) -> u64 {
        let mut next = 0;
        let _ = self
            .now_ms
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |curr| {
                next = curr.saturating_add(delta_ms);
                Some(next)
            });
        next
    }

    /// Simulate an abrupt OS suspend / laptop lid-close / VM freeze monotonic jump by `gap_ms`
    /// without delivering intermediate timer ticks (ADR 0021, `PR-01`).
    ///
    /// Records a [`SleepGapEvent`] and returns the new monotonic timestamp.
    pub fn simulate_sleep_gap(&self, gap_ms: u64) -> u64 {
        let mut from_ms = 0;
        let mut to_ms = 0;
        let _ = self
            .now_ms
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |curr| {
                from_ms = curr;
                to_ms = curr.saturating_add(gap_ms);
                Some(to_ms)
            });
        let mut guard = self
            .sleep_gaps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(SleepGapEvent {
            from_ms,
            to_ms,
            gap_ms: to_ms.saturating_sub(from_ms),
        });
        to_ms
    }

    /// Inspect all recorded monotonic sleep-gap jumps in occurrence order.
    pub fn sleep_gaps(&self) -> Vec<SleepGapEvent> {
        self.sleep_gaps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Set the virtual clock to an exact timestamp.
    pub fn set(&self, ts_ms: u64) {
        self.now_ms.store(ts_ms, Ordering::SeqCst);
    }
}

impl Clock for VirtualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

/// Deterministic seeded PRNG backed by `ChaCha8Rng` (`PR-01`).
#[derive(Debug)]
pub struct SeededRng {
    inner: Mutex<ChaCha8Rng>,
}

impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self {
            inner: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
        }
    }
}

impl RngSource for SeededRng {
    fn next_u64(&self) -> u64 {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.next_u64()
    }
}
