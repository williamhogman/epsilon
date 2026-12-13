use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{Clock, ComputeProvider, CoreError, CoreResult, RngSource};
use epsilon_proto::{VmHandle, VmSpec, VmState};

use crate::clock::{SeededRng, VirtualClock};

#[derive(Debug, Default)]
struct FakeComputeState {
    instances: BTreeMap<String, VmHandle>,
    provision_calls: u64,
    status_calls: u64,
    destroy_calls: u64,
    list_calls: u64,
    fail_next_provision: bool,
    fail_next_destroy: bool,
}

/// Deterministic in-memory [`ComputeProvider`] driven by [`VirtualClock`] and [`SeededRng`]
/// (`PR-01`, `[D50]`, ADR 0018).
#[derive(Debug)]
pub struct FakeComputeProvider {
    provider_name: String,
    clock: Arc<VirtualClock>,
    rng: Arc<SeededRng>,
    state: Mutex<FakeComputeState>,
}

impl FakeComputeProvider {
    /// Construct a new simulated provider with default name `"fake"`.
    pub fn new(clock: Arc<VirtualClock>, rng: Arc<SeededRng>) -> Self {
        Self::with_provider_name("fake", clock, rng)
    }

    /// Construct a new simulated provider reporting an explicit provider name (for example `"gcp"`).
    pub fn with_provider_name(
        provider_name: impl Into<String>,
        clock: Arc<VirtualClock>,
        rng: Arc<SeededRng>,
    ) -> Self {
        Self {
            provider_name: provider_name.into(),
            clock,
            rng,
            state: Mutex::new(FakeComputeState::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeComputeState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Fault-injection toggle: when `true`, the next `provision` call fails closed and resets the flag.
    pub fn fail_next_provision(&self, enabled: bool) {
        self.lock().fail_next_provision = enabled;
    }

    /// Fault-injection toggle: when `true`, the next `destroy` call fails closed and resets the flag.
    pub fn fail_next_destroy(&self, enabled: bool) {
        self.lock().fail_next_destroy = enabled;
    }

    /// Number of times `provision` reached the underlying provider.
    pub fn provision_calls(&self) -> u64 {
        self.lock().provision_calls
    }

    /// Number of times `status` reached the underlying provider.
    pub fn status_calls(&self) -> u64 {
        self.lock().status_calls
    }

    /// Number of times `destroy` reached the underlying provider.
    pub fn destroy_calls(&self) -> u64 {
        self.lock().destroy_calls
    }

    /// Number of times `list` reached the underlying provider.
    pub fn list_calls(&self) -> u64 {
        self.lock().list_calls
    }

    /// Manually transition a tracked VM's simulated lifecycle state.
    pub fn set_state(&self, id: &str, state: VmState) -> CoreResult<()> {
        let mut guard = self.lock();
        let handle = guard
            .instances
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("vm '{id}'")))?;
        handle.state = state;
        Ok(())
    }
}

#[async_trait]
impl ComputeProvider for FakeComputeProvider {
    fn provider_name(&self) -> &str {
        &self.provider_name
    }

    async fn provision(&self, spec: &VmSpec) -> CoreResult<VmHandle> {
        let mut guard = self.lock();
        guard.provision_calls = guard.provision_calls.saturating_add(1);
        if guard.fail_next_provision {
            guard.fail_next_provision = false;
            return Err(CoreError::Process(
                "simulated compute provider provision failure".to_owned(),
            ));
        }

        let id = self.rng.next_id("vm");
        let host_octet = ((self.rng.next_u64() % 250) + 2) as u8;
        let handle = VmHandle {
            id: id.clone(),
            name: spec.name.clone(),
            provider: spec.provider.clone(),
            address: format!("203.0.113.{host_octet}"),
            state: VmState::Running,
            estimated_cost_cents: spec.estimated_cost_cents,
            created_at_ms: self.clock.now_ms(),
        };
        guard.instances.insert(id, handle.clone());
        Ok(handle)
    }

    async fn status(&self, id: &str) -> CoreResult<VmHandle> {
        let mut guard = self.lock();
        guard.status_calls = guard.status_calls.saturating_add(1);
        guard
            .instances
            .get(id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("vm '{id}'")))
    }

    async fn destroy(&self, id: &str) -> CoreResult<()> {
        let mut guard = self.lock();
        guard.destroy_calls = guard.destroy_calls.saturating_add(1);
        if guard.fail_next_destroy {
            guard.fail_next_destroy = false;
            return Err(CoreError::Process(
                "simulated compute provider destroy failure".to_owned(),
            ));
        }
        let handle = guard
            .instances
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("vm '{id}'")))?;
        if handle.state == VmState::Destroyed {
            return Err(CoreError::InvalidState(format!(
                "vm '{id}' is already destroyed"
            )));
        }
        handle.state = VmState::Destroyed;
        Ok(())
    }

    async fn list(&self) -> CoreResult<Vec<VmHandle>> {
        let mut guard = self.lock();
        guard.list_calls = guard.list_calls.saturating_add(1);
        Ok(guard.instances.values().cloned().collect())
    }
}
