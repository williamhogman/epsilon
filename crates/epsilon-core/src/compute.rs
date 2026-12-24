use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_proto::{
    BootstrapCommandPlan, ComputeBudget, ProviderCapabilities, SandboxExecChunk,
    SandboxExecRequest, SandboxExecResult, SandboxHandle, SandboxSalvageFormat,
    SandboxSalvageResult, SandboxSignal, SandboxSpec, SandboxState, VmHandle, VmSpec,
};
use futures::channel::mpsc::UnboundedSender;

use crate::error::{CoreError, CoreResult};
use crate::seams::Clock;

const MAX_SLUG_LEN: usize = 64;
const MAX_VM_NAME_LEN: usize = 63;
const MAX_SANDBOX_SLUG_LEN: usize = 63;
const MAX_HOST_LEN: usize = 253;
const MAX_PATH_LEN: usize = 512;
const MAX_IMAGE_REF_LEN: usize = 512;
const MAX_ENV_KEY_LEN: usize = 128;
const MAX_ENV_VAL_LEN: usize = 16 * 1024;

/// Async compute infrastructure seam for infrequent single-VM lifecycle operations
/// (`[D50]`, `[D60]`, ADR 0018).
///
/// Implementations live outside `epsilon-core` (simulation fakes in `epsilon-sim` and concrete
/// cloud/CLI adapters in outer crates).
#[async_trait]
pub trait ComputeProvider: Send + Sync {
    /// Stable lowercase identifier for this provider (for example `"gcp"`, `"fake"`).
    fn provider_name(&self) -> &str;

    /// Provision a new VM instance according to `spec`.
    async fn provision(&self, spec: &VmSpec) -> CoreResult<VmHandle>;

    /// Query the current lifecycle state of an existing VM instance.
    async fn status(&self, id: &str) -> CoreResult<VmHandle>;

    /// Destroy an existing VM instance.
    async fn destroy(&self, id: &str) -> CoreResult<()>;

    /// List VM instances known to this provider.
    async fn list(&self) -> CoreResult<Vec<VmHandle>>;
}

#[derive(Debug)]
struct BudgetState {
    budget: ComputeBudget,
    tracked_active_ids: BTreeSet<String>,
    destroyed_ids: BTreeSet<String>,
    preexisting_untracked: u32,
    last_updated_ms: u64,
}

struct ProvisionReservationGuard<'a> {
    manager: &'a BudgetedComputeManager,
    reserved_cost_cents: u64,
    armed: bool,
}

impl<'a> ProvisionReservationGuard<'a> {
    fn new(manager: &'a BudgetedComputeManager, reserved_cost_cents: u64) -> Self {
        Self {
            manager,
            reserved_cost_cents,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn rollback(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut guard = self.manager.lock_state();
        guard.budget.active_instances = guard.budget.active_instances.saturating_sub(1);
        guard.budget.spent_cents = guard
            .budget
            .spent_cents
            .saturating_sub(self.reserved_cost_cents);
        guard.last_updated_ms = self.manager.clock.now_ms();
    }
}

impl Drop for ProvisionReservationGuard<'_> {
    fn drop(&mut self) {
        // Roll back on panic unwind, but NOT on normal async cancellation where an
        // in-flight cloud VM may already have been created (fail-closed [D8]).
        if self.armed && std::thread::panicking() {
            self.rollback();
        }
    }
}

/// Fail-closed budget and validation wrapper around [`ComputeProvider`]
/// (`[D8]`, `[D50]`, `[D60]`, `PR-01`, `PR-08`, ADR 0018).
///
/// Enforces owner approval, instance caps, checked spend caps, and strict `VmSpec` validation
/// before any provider call is made. Reservations are applied atomically before awaiting the
/// provider so concurrent `provision` calls cannot race past caps, and provider failures roll
/// back the reserved slot and spend cleanly.
pub struct BudgetedComputeManager {
    provider: Arc<dyn ComputeProvider>,
    clock: Arc<dyn Clock>,
    state: Mutex<BudgetState>,
}

impl BudgetedComputeManager {
    /// Create a new manager wrapping `provider` with initial `budget` and deterministic `clock`.
    pub fn new(
        provider: Arc<dyn ComputeProvider>,
        budget: ComputeBudget,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let now_ms = clock.now_ms();
        let preexisting_untracked = budget.active_instances;
        Self {
            provider,
            clock,
            state: Mutex::new(BudgetState {
                budget,
                tracked_active_ids: BTreeSet::new(),
                destroyed_ids: BTreeSet::new(),
                preexisting_untracked,
                last_updated_ms: now_ms,
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BudgetState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Return the underlying provider's name.
    pub fn provider_name(&self) -> &str {
        self.provider.provider_name()
    }

    /// Return a deterministic snapshot of the current [`ComputeBudget`].
    pub fn budget(&self) -> ComputeBudget {
        self.lock_state().budget.clone()
    }

    /// Explicitly toggle owner approval for external compute spend (`[D8]`).
    pub fn set_owner_approved(&self, approved: bool) {
        let mut guard = self.lock_state();
        guard.budget.owner_approved = approved;
        guard.last_updated_ms = self.clock.now_ms();
    }

    /// Return the timestamp (`Clock::now_ms`) of the last budget state mutation.
    pub fn last_updated_ms(&self) -> u64 {
        self.lock_state().last_updated_ms
    }

    /// Validate budget, owner approval, and `spec`, then provision a VM via the underlying provider.
    ///
    /// Fails closed before calling `provider.provision` if:
    /// 1. `!budget.owner_approved` (`[D8]`),
    /// 2. `budget.active_instances >= budget.max_instances`,
    /// 3. `budget.spent_cents + spec.estimated_cost_cents` overflows `u64` or exceeds `max_spend_cents`,
    /// 4. `spec` fails strict slug/path/injection validation.
    pub async fn provision(&self, spec: &VmSpec) -> CoreResult<VmHandle> {
        // Atomically check all invariants and reserve budget before releasing the lock.
        let mut reservation = {
            let mut guard = self.lock_state();
            if !guard.budget.owner_approved {
                return Err(CoreError::InvalidState(
                    "owner approval required for external compute spend ([D8])".to_owned(),
                ));
            }
            if guard.budget.active_instances >= guard.budget.max_instances {
                return Err(CoreError::InvalidState(format!(
                    "compute instance cap reached ({} >= {})",
                    guard.budget.active_instances, guard.budget.max_instances
                )));
            }
            let next_active = guard
                .budget
                .active_instances
                .checked_add(1)
                .ok_or_else(|| {
                    CoreError::InvalidState("active_instances counter overflow".to_owned())
                })?;
            let next_spent = guard
                .budget
                .spent_cents
                .checked_add(spec.estimated_cost_cents)
                .ok_or_else(|| {
                    CoreError::InvalidState(
                        "compute spend arithmetic overflow; failing closed ([D8])".to_owned(),
                    )
                })?;
            if next_spent > guard.budget.max_spend_cents {
                return Err(CoreError::InvalidState(format!(
                    "compute spend cap exceeded ({next_spent} > {} cents)",
                    guard.budget.max_spend_cents
                )));
            }

            validate_vm_spec(spec)?;

            guard.budget.active_instances = next_active;
            guard.budget.spent_cents = next_spent;
            guard.last_updated_ms = self.clock.now_ms();
            ProvisionReservationGuard::new(self, spec.estimated_cost_cents)
        };

        match self.provider.provision(spec).await {
            Ok(handle) => {
                reservation.disarm();
                let mut guard = self.lock_state();
                if !handle.id.is_empty() {
                    guard.destroyed_ids.remove(&handle.id);
                    guard.tracked_active_ids.insert(handle.id.clone());
                }
                guard.last_updated_ms = self.clock.now_ms();
                Ok(handle)
            }
            Err(err) => {
                reservation.rollback();
                Err(err)
            }
        }
    }

    /// Query status for a validated VM identifier.
    pub async fn status(&self, id: &str) -> CoreResult<VmHandle> {
        validate_vm_id(id)?;
        self.provider.status(id).await
    }

    /// Destroy a VM instance and release its instance slot without refunding `spent_cents`.
    ///
    /// Guards against both underflow and duplicate decrements if an idempotent provider succeeds
    /// on repeated `destroy` calls for the same VM identifier.
    pub async fn destroy(&self, id: &str) -> CoreResult<()> {
        validate_vm_id(id)?;
        self.provider.destroy(id).await?;

        let mut guard = self.lock_state();
        if guard.tracked_active_ids.remove(id) {
            guard.destroyed_ids.insert(id.to_owned());
            guard.budget.active_instances = guard.budget.active_instances.saturating_sub(1);
        } else if !guard.destroyed_ids.contains(id) && guard.preexisting_untracked > 0 {
            guard.destroyed_ids.insert(id.to_owned());
            guard.preexisting_untracked -= 1;
            guard.budget.active_instances = guard.budget.active_instances.saturating_sub(1);
        }
        guard.last_updated_ms = self.clock.now_ms();
        Ok(())
    }

    /// List VM instances from the underlying provider in deterministic sorted order (`PR-01`).
    pub async fn list(&self) -> CoreResult<Vec<VmHandle>> {
        let mut handles = self.provider.list().await?;
        handles.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(handles)
    }
}

// =============================================================================
// Generalized Vendor-Neutral Sandbox Provider Seam (`epsilon-compute-v1`)
// =============================================================================

/// Pure async lifecycle seam for generic ephemeral sandbox providers (`epsilon-compute-v1`,
/// `[D8]`, `[D59]`, `PR-01`, `PR-08`, `PR-09`).
///
/// Implementations live outside `epsilon-core` (simulation fakes in `epsilon-sim`, local and
/// external stdio JSON-RPC providers in `epsilon-compute`).
#[async_trait]
pub trait SandboxProvider: Send + Sync {
    /// Stable lowercase identifier for this provider (for example `"docker-local"`, `"local"`).
    fn provider_name(&self) -> &str;

    /// Query provider capabilities reported via `provider.hello`.
    async fn capabilities(&self) -> CoreResult<ProviderCapabilities>;

    /// Provision a new sandbox instance according to `spec`.
    async fn provision(&self, spec: &SandboxSpec) -> CoreResult<SandboxHandle>;

    /// Query the current lifecycle state of an existing sandbox.
    async fn status(&self, id: &str) -> CoreResult<SandboxHandle>;

    /// Destroy an existing sandbox. When `force` is `false`, providers that detect dirty
    /// uncommitted work must fail closed with [`CoreError::DirtyWorkspace`] (`PR-09`).
    async fn destroy(&self, id: &str, force: bool) -> CoreResult<()>;

    /// List sandboxes known to this provider.
    async fn list(&self) -> CoreResult<Vec<SandboxHandle>>;

    /// Optional: pause a running sandbox (when `capabilities.pause_resume == true`).
    async fn pause(&self, id: &str) -> CoreResult<SandboxHandle> {
        Err(CoreError::InvalidState(format!(
            "provider '{}' does not support pause for sandbox '{id}'",
            self.provider_name()
        )))
    }

    /// Optional: resume a paused sandbox (when `capabilities.pause_resume == true`).
    async fn resume(&self, id: &str) -> CoreResult<SandboxHandle> {
        Err(CoreError::InvalidState(format!(
            "provider '{}' does not support resume for sandbox '{id}'",
            self.provider_name()
        )))
    }

    /// Optional: inspect dirty state and export a salvage archive (`PR-09`, when
    /// `capabilities.salvage_export == true`).
    async fn salvage(
        &self,
        id: &str,
        _workspace_path: &str,
        _format: SandboxSalvageFormat,
    ) -> CoreResult<SandboxSalvageResult> {
        Err(CoreError::InvalidState(format!(
            "provider '{}' does not support salvage export for sandbox '{id}'",
            self.provider_name()
        )))
    }
}

/// Pure async execution and workspace file I/O seam for `RemoteExec` sandboxes
/// (`epsilon-compute-v1`, `PR-01`, `PR-04`, `PR-08`).
#[async_trait]
pub trait SandboxExecTransport: Send + Sync {
    /// Execute a command inside the sandbox, streaming optional `stdout`/`stderr` chunks.
    async fn exec(
        &self,
        req: SandboxExecRequest,
        output_tx: Option<UnboundedSender<SandboxExecChunk>>,
    ) -> CoreResult<SandboxExecResult>;

    /// Send input bytes (and/or EOF) to an in-flight `exec_id`.
    async fn exec_stdin(
        &self,
        sandbox_id: &str,
        exec_id: &str,
        data: &[u8],
        eof: bool,
    ) -> CoreResult<()>;

    /// Deliver `TERM` or `KILL` to an in-flight `exec_id`.
    async fn exec_cancel(
        &self,
        sandbox_id: &str,
        exec_id: &str,
        signal: SandboxSignal,
    ) -> CoreResult<bool>;

    /// Read a file inside the sandbox up to `max_bytes` bytes (`PR-08`).
    async fn read_file(&self, sandbox_id: &str, path: &str, max_bytes: u64) -> CoreResult<Vec<u8>>;

    /// Write a file inside the sandbox with POSIX file mode `mode` (`PR-08`).
    async fn write_file(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        mode: u32,
    ) -> CoreResult<u64>;
}

/// Outcome of [`BudgetedSandboxManager::reconcile`] when reconciling pre-existing sandboxes on
/// daemon startup (`[D8]`, RFC §6.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxReconcileReport {
    pub total_live: usize,
    pub tracked_live: usize,
    pub orphan_ids: Vec<String>,
}

/// Outcome of [`BudgetedSandboxManager::salvage_and_destroy`] (`PR-09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDestroyOutcome {
    pub destroyed: bool,
    pub salvage: Option<SandboxSalvageResult>,
}

#[derive(Debug)]
struct SharedBudgetInner {
    budget: ComputeBudget,
    /// `(provider_name, sandbox_id)` keys currently tracked as active.
    tracked_active: BTreeSet<(String, String)>,
    /// `(provider_name, sandbox_id)` keys already destroyed (prevents duplicate decrements).
    destroyed: BTreeSet<(String, String)>,
    /// `(provider_name, sandbox_id)` keys discovered as untracked orphans via `reconcile`.
    orphan_live: BTreeSet<(String, String)>,
    /// Count of conservatively retained instance reservations per provider resulting from
    /// uncertain allocations (malformed/spoofed accepted response, timeout, transport crash/EOF).
    uncertain_reservations: BTreeMap<String, u32>,
    preexisting_untracked: u32,
    last_updated_ms: u64,
}

/// Return `true` only when a `provision` error represents a definite pre-allocation rejection
/// (meaning no remote sandbox could have been created, so releasing the budget reservation is safe).
///
/// Malformed/spoofed accepted responses, timeouts (`Process`), transport crashes/EOF
/// (`ComputeProviderUnavailable`), and I/O faults (`Io`) are uncertain allocations and MUST retain
/// their reservation fail-closed (`[D8]`).
pub fn is_definite_pre_allocation_rejection(err: &CoreError) -> bool {
    matches!(
        err,
        CoreError::InvalidState(_)
            | CoreError::NotFound(_)
            | CoreError::AuthRequired(_)
            | CoreError::DirtyWorkspace { .. }
            | CoreError::InvalidEntry(_)
    )
}

/// Thread-safe, deterministic shared compute budget enforced across one or more
/// [`BudgetedSandboxManager`] instances (`[D8]`, `PR-01`).
pub struct SharedComputeBudget {
    clock: Arc<dyn Clock>,
    inner: Mutex<SharedBudgetInner>,
}

impl SharedComputeBudget {
    /// Construct a new shared budget with deterministic `clock`.
    pub fn new(budget: ComputeBudget, clock: Arc<dyn Clock>) -> Self {
        let now_ms = clock.now_ms();
        let preexisting_untracked = budget.active_instances;
        Self {
            clock,
            inner: Mutex::new(SharedBudgetInner {
                budget,
                tracked_active: BTreeSet::new(),
                destroyed: BTreeSet::new(),
                orphan_live: BTreeSet::new(),
                uncertain_reservations: BTreeMap::new(),
                preexisting_untracked,
                last_updated_ms: now_ms,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SharedBudgetInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Return a deterministic snapshot of the current [`ComputeBudget`].
    pub fn snapshot(&self) -> ComputeBudget {
        self.lock().budget.clone()
    }

    /// Explicitly toggle owner approval for external compute spend (`[D8]`).
    pub fn set_owner_approved(&self, approved: bool) {
        let mut guard = self.lock();
        guard.budget.owner_approved = approved;
        guard.last_updated_ms = self.clock.now_ms();
    }

    /// Return the timestamp (`Clock::now_ms`) of the last budget mutation.
    pub fn last_updated_ms(&self) -> u64 {
        self.lock().last_updated_ms
    }

    /// Return currently recorded untracked orphan IDs for a given provider in sorted order.
    pub fn orphan_ids_for(&self, provider: &str) -> Vec<String> {
        self.lock()
            .orphan_live
            .iter()
            .filter(|(p, _)| p == provider)
            .map(|(_, id)| id.clone())
            .collect()
    }
}

struct SandboxReservationGuard<'a> {
    budget: &'a SharedComputeBudget,
    reserved_cost_cents: u64,
    armed: bool,
}

impl<'a> SandboxReservationGuard<'a> {
    fn new(budget: &'a SharedComputeBudget, reserved_cost_cents: u64) -> Self {
        Self {
            budget,
            reserved_cost_cents,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn rollback(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut guard = self.budget.lock();
        guard.budget.active_instances = guard.budget.active_instances.saturating_sub(1);
        guard.budget.spent_cents = guard
            .budget
            .spent_cents
            .saturating_sub(self.reserved_cost_cents);
        guard.last_updated_ms = self.budget.clock.now_ms();
    }
}

impl Drop for SandboxReservationGuard<'_> {
    fn drop(&mut self) {
        // Roll back on panic unwind, but NOT on normal async cancellation where an
        // in-flight remote sandbox may already have been created (fail-closed [D8]).
        if self.armed && std::thread::panicking() {
            self.rollback();
        }
    }
}

/// Fail-closed budget, validation, orphan reconciliation, and `PR-09` dirty-workspace salvage
/// wrapper around [`SandboxProvider`] (`epsilon-compute-v1`, `[D8]`, `PR-01`, `PR-08`, `PR-09`).
pub struct BudgetedSandboxManager {
    provider: Arc<dyn SandboxProvider>,
    budget: Arc<SharedComputeBudget>,
}

impl BudgetedSandboxManager {
    /// Construct a standalone manager with its own [`SharedComputeBudget`].
    pub fn new(
        provider: Arc<dyn SandboxProvider>,
        budget: ComputeBudget,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::with_shared_budget(provider, Arc::new(SharedComputeBudget::new(budget, clock)))
    }

    /// Construct a manager enforcing a shared [`SharedComputeBudget`] across multiple providers.
    pub fn with_shared_budget(
        provider: Arc<dyn SandboxProvider>,
        budget: Arc<SharedComputeBudget>,
    ) -> Self {
        Self { provider, budget }
    }

    /// Return the underlying provider's stable name.
    pub fn provider_name(&self) -> &str {
        self.provider.provider_name()
    }

    /// Return the underlying [`SandboxProvider`].
    pub fn provider(&self) -> &Arc<dyn SandboxProvider> {
        &self.provider
    }

    /// Return a deterministic snapshot of the current [`ComputeBudget`].
    pub fn budget(&self) -> ComputeBudget {
        self.budget.snapshot()
    }

    /// Explicitly toggle owner approval for external compute spend (`[D8]`).
    pub fn set_owner_approved(&self, approved: bool) {
        self.budget.set_owner_approved(approved);
    }

    /// Return the timestamp (`Clock::now_ms`) of the last budget mutation.
    pub fn last_updated_ms(&self) -> u64 {
        self.budget.last_updated_ms()
    }

    /// Query capabilities from the underlying provider.
    pub async fn capabilities(&self) -> CoreResult<ProviderCapabilities> {
        self.provider.capabilities().await
    }

    /// Validate budget, owner approval, and `spec`, then provision a sandbox.
    pub async fn provision(&self, spec: &SandboxSpec) -> CoreResult<SandboxHandle> {
        self.provision_with_approval(spec, false).await
    }

    /// Provision a sandbox with optional explicit per-call owner approval (for example
    /// `--approve-budget`). Still enforces instance caps, checked spend caps, and strict
    /// `SandboxSpec` validation (`[D8]`, `PR-08`).
    pub async fn provision_with_approval(
        &self,
        spec: &SandboxSpec,
        explicit_owner_approval: bool,
    ) -> CoreResult<SandboxHandle> {
        let mut reservation = {
            let mut guard = self.budget.lock();
            if !guard.budget.owner_approved && !explicit_owner_approval {
                return Err(CoreError::InvalidState(
                    "owner approval required for external compute spend ([D8])".to_owned(),
                ));
            }
            if guard.budget.active_instances >= guard.budget.max_instances {
                return Err(CoreError::InvalidState(format!(
                    "compute instance cap reached ({} >= {})",
                    guard.budget.active_instances, guard.budget.max_instances
                )));
            }
            let next_active = guard
                .budget
                .active_instances
                .checked_add(1)
                .ok_or_else(|| {
                    CoreError::InvalidState("active_instances counter overflow".to_owned())
                })?;
            let next_spent = guard
                .budget
                .spent_cents
                .checked_add(spec.estimated_cost_cents)
                .ok_or_else(|| {
                    CoreError::InvalidState(
                        "compute spend arithmetic overflow; failing closed ([D8])".to_owned(),
                    )
                })?;
            if next_spent > guard.budget.max_spend_cents {
                return Err(CoreError::InvalidState(format!(
                    "compute spend cap exceeded ({next_spent} > {} cents)",
                    guard.budget.max_spend_cents
                )));
            }

            validate_sandbox_spec(spec)?;
            if spec.provider != self.provider.provider_name() {
                return Err(CoreError::InvalidEntry(format!(
                    "sandbox spec provider '{}' does not match target provider '{}'",
                    spec.provider,
                    self.provider.provider_name()
                )));
            }

            guard.budget.active_instances = next_active;
            guard.budget.spent_cents = next_spent;
            guard.last_updated_ms = self.budget.clock.now_ms();
            SandboxReservationGuard::new(&self.budget, spec.estimated_cost_cents)
        };

        match self.provider.provision(spec).await {
            Ok(handle) => {
                if let Err(err) = validate_sandbox_handle(
                    &handle,
                    self.provider.provider_name(),
                    None,
                    Some(&spec.name),
                ) {
                    // Accepted provision returned an invalid/spoofed handle: treat as an uncertain
                    // allocation and retain the reservation fail-closed (`[D8]`).
                    reservation.disarm();
                    let mut guard = self.budget.lock();
                    *guard
                        .uncertain_reservations
                        .entry(self.provider.provider_name().to_owned())
                        .or_insert(0) += 1;
                    guard.last_updated_ms = self.budget.clock.now_ms();
                    return Err(CoreError::Process(format!(
                        "provider '{}' accepted sandbox.provision with invalid/mismatched SandboxHandle (retaining budget reservation fail-closed): {err}",
                        self.provider.provider_name()
                    )));
                }
                reservation.disarm();
                let mut guard = self.budget.lock();
                let key = (self.provider.provider_name().to_owned(), handle.id.clone());
                guard.destroyed.remove(&key);
                guard.orphan_live.remove(&key);
                guard.tracked_active.insert(key);
                guard.last_updated_ms = self.budget.clock.now_ms();
                Ok(handle)
            }
            Err(err) => {
                if is_definite_pre_allocation_rejection(&err) {
                    reservation.rollback();
                } else {
                    // Uncertain outcome (lost reply, crash/EOF, timeout, or malformed accepted
                    // response): retain budget reservation fail-closed (`[D8]`).
                    reservation.disarm();
                    let mut guard = self.budget.lock();
                    *guard
                        .uncertain_reservations
                        .entry(self.provider.provider_name().to_owned())
                        .or_insert(0) += 1;
                    guard.last_updated_ms = self.budget.clock.now_ms();
                }
                Err(err)
            }
        }
    }

    /// Query status for a validated sandbox identifier, failing closed on provider/ID/path mismatch.
    pub async fn status(&self, id: &str) -> CoreResult<SandboxHandle> {
        validate_sandbox_id(id)?;
        let handle = self.provider.status(id).await?;
        validate_sandbox_handle(&handle, self.provider.provider_name(), Some(id), None)?;
        Ok(handle)
    }

    /// Pause a running sandbox when supported by the provider.
    pub async fn pause(&self, id: &str) -> CoreResult<SandboxHandle> {
        validate_sandbox_id(id)?;
        let handle = self.provider.pause(id).await?;
        validate_sandbox_handle(&handle, self.provider.provider_name(), Some(id), None)?;
        Ok(handle)
    }

    /// Resume a paused sandbox when supported by the provider.
    pub async fn resume(&self, id: &str) -> CoreResult<SandboxHandle> {
        validate_sandbox_id(id)?;
        let handle = self.provider.resume(id).await?;
        validate_sandbox_handle(&handle, self.provider.provider_name(), Some(id), None)?;
        Ok(handle)
    }

    /// Export a salvage archive from a sandbox without destroying it (`PR-09`).
    pub async fn salvage(
        &self,
        id: &str,
        format: SandboxSalvageFormat,
    ) -> CoreResult<SandboxSalvageResult> {
        validate_sandbox_id(id)?;
        let handle = self.status(id).await?;
        self.provider
            .salvage(id, &handle.workspace_path, format)
            .await
    }

    /// Destroy a sandbox with fail-closed `PR-09` dirty-workspace protection.
    ///
    /// When `force == false`:
    /// - If the provider advertises `capabilities.salvage_export`, queries dirty status via
    ///   `salvage` first and refuses with [`CoreError::DirtyWorkspace`] if `dirty == true`
    ///   (preserving the instance budget slot until cleaned, salvaged, or force-destroyed).
    /// - Otherwise delegates to `provider.destroy(id, false)`, which must also fail closed on
    ///   uncommitted changes.
    pub async fn destroy(&self, id: &str, force: bool) -> CoreResult<()> {
        validate_sandbox_id(id)?;
        if !force {
            let caps = self.provider.capabilities().await?;
            if caps.salvage_export {
                let handle = self.status(id).await?;
                let salvage = self
                    .provider
                    .salvage(id, &handle.workspace_path, SandboxSalvageFormat::GitBundle)
                    .await?;
                if salvage.dirty {
                    let reason = if salvage.summary.trim().is_empty() {
                        "uncommitted workspace changes detected; salvage first or pass --force"
                            .to_owned()
                    } else {
                        salvage.summary
                    };
                    return Err(CoreError::DirtyWorkspace {
                        path: handle.workspace_path,
                        reason,
                    });
                }
            }
        }

        self.provider.destroy(id, force).await?;
        self.release_destroyed_slot(id);
        Ok(())
    }

    /// Export a salvage archive and then destroy the sandbox (`PR-09`).
    ///
    /// Fails closed with [`CoreError::DirtyWorkspace`] if:
    /// - the workspace is reported dirty yet `artifact_b64` is missing, malformed base64, or
    ///   decodes to zero bytes; OR
    /// - the workspace was reported clean during `salvage` and transitioned to dirty before
    ///   `destroy` (clean-to-dirty race: we pass `force = false` unless verified dirty salvage
    ///   bytes were captured).
    pub async fn salvage_and_destroy(
        &self,
        id: &str,
        format: SandboxSalvageFormat,
    ) -> CoreResult<SandboxDestroyOutcome> {
        validate_sandbox_id(id)?;
        let caps = self.provider.capabilities().await?;
        let mut verified_dirty_salvage = false;
        let salvage = if caps.salvage_export {
            let handle = self.status(id).await?;
            let report = self
                .provider
                .salvage(id, &handle.workspace_path, format)
                .await?;
            if report.dirty {
                let _decoded = decode_verified_salvage_artifact(&handle.workspace_path, &report)?;
                verified_dirty_salvage = true;
            }
            Some(report)
        } else {
            None
        };

        // Pass `force = true` ONLY when dirty work was verified and validly exported as non-empty
        // base64 bytes. If salvage reported clean (`dirty == false`) or salvage_export is unsupported,
        // pass `force = false` so a clean-to-dirty race still fails closed (`PR-09`).
        self.provider.destroy(id, verified_dirty_salvage).await?;
        self.release_destroyed_slot(id);
        Ok(SandboxDestroyOutcome {
            destroyed: true,
            salvage,
        })
    }

    fn release_destroyed_slot(&self, id: &str) {
        let key = (self.provider.provider_name().to_owned(), id.to_owned());
        let mut guard = self.budget.lock();
        if guard.tracked_active.remove(&key) {
            guard.destroyed.insert(key);
            guard.budget.active_instances = guard.budget.active_instances.saturating_sub(1);
        } else if guard.orphan_live.remove(&key) {
            guard.destroyed.insert(key);
            guard.preexisting_untracked = guard.preexisting_untracked.saturating_sub(1);
            guard.budget.active_instances = guard.budget.active_instances.saturating_sub(1);
        } else if !guard.destroyed.contains(&key) && guard.preexisting_untracked > 0 {
            guard.destroyed.insert(key);
            guard.preexisting_untracked -= 1;
            guard.budget.active_instances = guard.budget.active_instances.saturating_sub(1);
        }
        guard.last_updated_ms = self.budget.clock.now_ms();
    }

    /// List sandboxes from the underlying provider in deterministic sorted order (`PR-01`),
    /// failing closed on invalid handles, provider mismatches, or duplicate sandbox IDs.
    pub async fn list(&self) -> CoreResult<Vec<SandboxHandle>> {
        let mut handles = self.provider.list().await?;
        validate_sandbox_inventory(&handles, self.provider.provider_name())?;
        handles.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(handles)
    }

    /// Reconcile live sandboxes reported by `provider.list()` on startup, conservatively counting
    /// any untracked live sandboxes toward `preexisting_untracked` and `budget.active_instances`
    /// (`[D8]`, RFC §6.4 & §9.2).
    pub async fn reconcile(&self) -> CoreResult<SandboxReconcileReport> {
        let handles = self.list().await?;
        let provider_name = self.provider.provider_name().to_owned();
        let mut guard = self.budget.lock();
        let mut report = SandboxReconcileReport::default();

        for handle in handles {
            if matches!(handle.state, SandboxState::Destroyed | SandboxState::Failed) {
                continue;
            }
            report.total_live += 1;
            let key = (provider_name.clone(), handle.id.clone());
            if guard.tracked_active.contains(&key) {
                report.tracked_live += 1;
            } else {
                report.orphan_ids.push(handle.id.clone());
                if guard.orphan_live.insert(key) {
                    guard.preexisting_untracked = guard.preexisting_untracked.saturating_add(1);
                    // If this provider has a conservatively retained uncertain reservation from a
                    // malformed/lost provision reply, absorb it into this concrete orphan instead
                    // of double-counting `active_instances`.
                    if let Some(pending) = guard.uncertain_reservations.get_mut(&provider_name)
                        && *pending > 0
                    {
                        *pending -= 1;
                    } else {
                        guard.budget.active_instances =
                            guard.budget.active_instances.saturating_add(1);
                    }
                }
            }
        }
        guard.last_updated_ms = self.budget.clock.now_ms();
        Ok(report)
    }

    /// Return currently recorded untracked orphan IDs for this provider.
    pub fn orphan_ids(&self) -> Vec<String> {
        self.budget.orphan_ids_for(self.provider.provider_name())
    }
}

/// Fail-closed validation and base64 decoding of a dirty sandbox salvage artifact (`PR-09`, `BOX-01`).
///
/// Rejects missing, malformed base64, empty decoded payloads, and filename-only status placeholders
/// (`# untracked files...`) so callers never destroy a dirty sandbox without recoverable bytes.
pub fn decode_verified_salvage_artifact(
    workspace_path: &str,
    report: &SandboxSalvageResult,
) -> CoreResult<Vec<u8>> {
    let raw_b64 = report.artifact_b64.as_deref().map(str::trim).unwrap_or("");
    if raw_b64.is_empty() {
        return Err(CoreError::DirtyWorkspace {
            path: workspace_path.to_owned(),
            reason: if report.summary.trim().is_empty() {
                "sandbox reported dirty workspace without returning salvage artifact".to_owned()
            } else {
                report.summary.clone()
            },
        });
    }
    let decoded =
        crate::base64::decode_base64(raw_b64).map_err(|err| CoreError::DirtyWorkspace {
            path: workspace_path.to_owned(),
            reason: format!("sandbox salvage returned malformed base64 artifact: {err}"),
        })?;
    if decoded.is_empty() {
        return Err(CoreError::DirtyWorkspace {
            path: workspace_path.to_owned(),
            reason: "sandbox salvage returned empty decoded artifact for dirty workspace"
                .to_owned(),
        });
    }
    if decoded.starts_with(b"# untracked files") {
        return Err(CoreError::DirtyWorkspace {
            path: workspace_path.to_owned(),
            reason: "sandbox salvage returned a filename-only status placeholder instead of recoverable file bytes"
                .to_owned(),
        });
    }
    Ok(decoded)
}

/// Strictly validate a sandbox slug matching `[a-z0-9][a-z0-9_-]{0,62}` (`PR-08`).
pub fn validate_sandbox_slug(field: &str, value: &str) -> CoreResult<()> {
    reject_common_bad_chars(field, value, MAX_SANDBOX_SLUG_LEN)?;
    let bytes = value.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(CoreError::InvalidEntry(format!(
            "{field} '{value}' must start with a lowercase ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(CoreError::InvalidEntry(format!(
            "{field} '{value}' must match [a-z0-9][a-z0-9_-]{{0,62}}"
        )));
    }
    Ok(())
}

/// Strictly validate a sandbox ID (`[a-z0-9][a-z0-9_-]{0,62}`, `PR-08`).
pub fn validate_sandbox_id(id: &str) -> CoreResult<()> {
    validate_sandbox_slug("sandbox id", id)
}

/// Strictly validate a sandbox workspace path: non-empty, absolute, no NUL/control bytes, and no
/// parent-directory (`..`) traversal components (`PR-08`).
pub fn validate_sandbox_workspace_path(path: &str) -> CoreResult<()> {
    reject_common_bad_chars("sandbox workspace_path", path, 1024)?;
    let p = std::path::Path::new(path);
    if !p.is_absolute() {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox workspace_path '{path}' must be an absolute path"
        )));
    }
    if path.trim_end_matches('/').is_empty() {
        return Err(CoreError::InvalidEntry(
            "sandbox workspace_path must not be filesystem root '/'".to_owned(),
        ));
    }
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox workspace_path '{path}' must not contain parent-directory traversal ('..')"
        )));
    }
    Ok(())
}

/// Strictly validate a provider-returned [`SandboxHandle`] before binding or returning it to
/// callers (`PR-08`). Fails closed on invalid IDs/names/workspace paths or mismatched
/// `provider`, `id`, or `name` to prevent cross-provider execution spoofing.
pub fn validate_sandbox_handle(
    handle: &SandboxHandle,
    expected_provider: &str,
    expected_id: Option<&str>,
    expected_name: Option<&str>,
) -> CoreResult<()> {
    validate_sandbox_id(&handle.id)?;
    validate_sandbox_slug("sandbox name", &handle.name)?;
    validate_sandbox_slug("sandbox provider", &handle.provider)?;
    if handle.provider != expected_provider {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox handle provider mismatch: expected '{expected_provider}', got '{}'",
            handle.provider
        )));
    }
    if let Some(id) = expected_id
        && handle.id != id
    {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox handle id mismatch for provider '{expected_provider}': expected '{id}', got '{}'",
            handle.id
        )));
    }
    if let Some(name) = expected_name
        && handle.name != name
    {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox handle name mismatch for provider '{expected_provider}': expected '{name}', got '{}'",
            handle.name
        )));
    }
    validate_sandbox_workspace_path(&handle.workspace_path)?;
    Ok(())
}

/// Strictly validate a provider inventory snapshot (`sandbox.list`): every handle must belong to
/// `expected_provider`, carry valid fields, and have a unique sandbox ID (no contradictory duplicates).
pub fn validate_sandbox_inventory(
    handles: &[SandboxHandle],
    expected_provider: &str,
) -> CoreResult<()> {
    let mut seen_ids = BTreeSet::new();
    for handle in handles {
        validate_sandbox_handle(handle, expected_provider, None, None)?;
        if !seen_ids.insert(handle.id.as_str()) {
            return Err(CoreError::InvalidEntry(format!(
                "provider '{expected_provider}' returned duplicate sandbox id '{}' in inventory",
                handle.id
            )));
        }
    }
    Ok(())
}

/// Strictly validate an absolute POSIX sandbox workdir outside `/nix/store` (`PR-08`).
pub fn validate_sandbox_workdir(workdir: &str) -> CoreResult<()> {
    reject_common_bad_chars("sandbox workdir", workdir, MAX_PATH_LEN)?;
    if workdir.contains('\\') {
        return Err(CoreError::InvalidEntry(
            "sandbox workdir must not contain backslashes".to_owned(),
        ));
    }
    if !workdir.starts_with('/') {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox workdir '{workdir}' must be an absolute POSIX path"
        )));
    }
    if workdir.trim_end_matches('/').is_empty() {
        return Err(CoreError::InvalidEntry(
            "sandbox workdir must not be filesystem root '/'".to_owned(),
        ));
    }
    let without_trailing = workdir.strip_suffix('/').unwrap_or(workdir);
    if without_trailing.is_empty() || without_trailing.ends_with('/') {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox workdir '{workdir}' contains empty path segment"
        )));
    }
    let trimmed = without_trailing
        .strip_prefix('/')
        .unwrap_or(without_trailing);
    validate_path_segments_outside_nix_store("sandbox workdir", trimmed)
}

/// Strictly validate an environment variable name (`[A-Za-z_][A-Za-z0-9_]*`, `PR-08`).
pub fn validate_sandbox_env_key(key: &str) -> CoreResult<()> {
    reject_common_bad_chars("sandbox env key", key, MAX_ENV_KEY_LEN)?;
    let bytes = key.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox env key '{key}' must start with an ASCII letter or '_'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(CoreError::InvalidEntry(format!(
            "sandbox env key '{key}' contains invalid characters"
        )));
    }
    Ok(())
}

/// Strictly validate a [`SandboxSpec`] against injection, traversal, and malformed metadata
/// (`epsilon-compute-v1`, `PR-08`).
pub fn validate_sandbox_spec(spec: &SandboxSpec) -> CoreResult<()> {
    validate_sandbox_slug("sandbox name", &spec.name)?;
    validate_sandbox_slug("sandbox provider", &spec.provider)?;
    if let Some(ref profile) = spec.profile {
        validate_sandbox_slug("sandbox profile", profile)?;
    }
    if let Some(ref image) = spec.image {
        reject_common_bad_chars("sandbox image", image, MAX_IMAGE_REF_LEN)?;
        if image.contains("..") {
            return Err(CoreError::InvalidEntry(format!(
                "sandbox image '{image}' must not contain '..'"
            )));
        }
        if image
            .bytes()
            .any(|b| matches!(b, b';' | b'|' | b'$' | b'`' | b'\'' | b'"' | b'<' | b'>'))
        {
            return Err(CoreError::InvalidEntry(format!(
                "sandbox image '{image}' contains disallowed shell metacharacters"
            )));
        }
    }
    if let Some(ref workdir) = spec.workdir {
        validate_sandbox_workdir(workdir)?;
    }
    for (k, v) in &spec.env {
        validate_sandbox_env_key(k)?;
        if v.len() > MAX_ENV_VAL_LEN || v.contains('\0') {
            return Err(CoreError::InvalidEntry(format!(
                "sandbox env value for '{k}' is oversized or contains NUL"
            )));
        }
    }
    if !spec.provider_options.is_null() && !spec.provider_options.is_object() {
        return Err(CoreError::InvalidEntry(
            "sandbox provider_options must be null or a JSON object".to_owned(),
        ));
    }
    Ok(())
}

/// Strictly validate a [`VmSpec`] against flag injection, control characters, path traversal,
/// and `/nix/store` secret leakage (`PR-08`, ADR 0018).
pub fn validate_vm_spec(spec: &VmSpec) -> CoreResult<()> {
    validate_lowercase_slug("vm name", &spec.name, MAX_VM_NAME_LEN)?;
    validate_lowercase_slug("vm provider", &spec.provider, MAX_SLUG_LEN)?;
    validate_machine_type(&spec.machine_type)?;
    validate_lowercase_slug("vm region", &spec.region, MAX_SLUG_LEN)?;
    validate_nix_flake_ref(&spec.nix_flake_ref)?;
    validate_ssh_user(&spec.ssh_user)?;
    validate_secret_path("ssh_key_path", &spec.ssh_key_path, false)?;
    validate_secret_path("join_cert_runtime_path", &spec.join_cert_runtime_path, true)?;
    Ok(())
}

/// Build a pure, shell-free argv bootstrap plan for optional GCP OS Login VM creation and
/// `nixos-anywhere` remote deployment (`[D60]`, `PR-08`, ADR 0018).
///
/// Fails closed on any invalid `VmSpec` field, leading `-` flag injection, whitespace, newline,
/// control character, path traversal, or `/nix/store` secret path.
pub fn build_nixos_anywhere_bootstrap_plan(
    spec: &VmSpec,
    target_host: &str,
    extra_files_dir: &str,
) -> CoreResult<BootstrapCommandPlan> {
    validate_vm_spec(spec)?;
    validate_target_host(target_host)?;
    let clean_extra_files_dir = validate_extra_files_dir(extra_files_dir)?;

    let mut argv = Vec::new();
    if spec.provider == "gcp" && spec.enable_gcp_oslogin {
        argv.push(vec![
            "gcloud".to_owned(),
            "compute".to_owned(),
            "instances".to_owned(),
            "create".to_owned(),
            spec.name.clone(),
            "--zone".to_owned(),
            spec.region.clone(),
            "--machine-type".to_owned(),
            spec.machine_type.clone(),
            "--metadata=enable-oslogin=TRUE".to_owned(),
        ]);
    }

    argv.push(vec![
        "nixos-anywhere".to_owned(),
        "--flake".to_owned(),
        spec.nix_flake_ref.clone(),
        "--build-on".to_owned(),
        "remote".to_owned(),
        "--extra-files".to_owned(),
        clean_extra_files_dir,
        "--ssh-option".to_owned(),
        "BatchMode=yes".to_owned(),
        "--ssh-option".to_owned(),
        "IdentitiesOnly=yes".to_owned(),
        "-i".to_owned(),
        spec.ssh_key_path.clone(),
        format!("{}@{target_host}", spec.ssh_user),
    ]);

    let rel_join_cert = spec
        .join_cert_runtime_path
        .trim_start_matches('/')
        .to_owned();
    let mut extra_files_rel_paths = BTreeMap::new();
    extra_files_rel_paths.insert("join_cert".to_owned(), rel_join_cert);

    Ok(BootstrapCommandPlan {
        argv,
        extra_files_rel_paths,
    })
}

fn reject_common_bad_chars(field: &str, value: &str, max_len: usize) -> CoreResult<()> {
    if value.is_empty() || value.len() > max_len {
        return Err(CoreError::InvalidEntry(format!(
            "{field} must be 1..={max_len} ASCII bytes"
        )));
    }
    if value.starts_with('-') {
        return Err(CoreError::InvalidEntry(format!(
            "{field} '{value}' must not start with '-' (flag injection)"
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(format!(
            "{field} must not contain NUL or control characters"
        )));
    }
    if value.chars().any(char::is_whitespace) {
        return Err(CoreError::InvalidEntry(format!(
            "{field} must not contain whitespace"
        )));
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(CoreError::InvalidEntry(format!(
            "{field} must contain only printable ASCII characters"
        )));
    }
    Ok(())
}

fn validate_lowercase_slug(field: &str, value: &str, max_len: usize) -> CoreResult<()> {
    reject_common_bad_chars(field, value, max_len)?;
    let bytes = value.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(CoreError::InvalidEntry(format!(
            "{field} '{value}' must start with a lowercase ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(CoreError::InvalidEntry(format!(
            "{field} '{value}' must contain only lowercase ASCII letters, digits, '-', or '_'"
        )));
    }
    Ok(())
}

fn validate_machine_type(value: &str) -> CoreResult<()> {
    reject_common_bad_chars("vm machine_type", value, MAX_SLUG_LEN)?;
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CoreError::InvalidEntry(format!(
            "vm machine_type '{value}' must start with an ASCII letter or digit"
        )));
    }
    if value.contains("..") {
        return Err(CoreError::InvalidEntry(format!(
            "vm machine_type '{value}' must not contain '..'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.')
    {
        return Err(CoreError::InvalidEntry(format!(
            "vm machine_type '{value}' contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_ssh_user(value: &str) -> CoreResult<()> {
    reject_common_bad_chars("ssh_user", value, MAX_SLUG_LEN)?;
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CoreError::InvalidEntry(format!(
            "ssh_user '{value}' must start with an ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(CoreError::InvalidEntry(format!(
            "ssh_user '{value}' must contain only ASCII letters, digits, '-', or '_'"
        )));
    }
    Ok(())
}

fn validate_vm_id(id: &str) -> CoreResult<()> {
    reject_common_bad_chars("vm id", id, 128)?;
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CoreError::InvalidEntry(format!(
            "vm id '{id}' must start with an ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(CoreError::InvalidEntry(format!(
            "vm id '{id}' contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_nix_flake_ref(value: &str) -> CoreResult<()> {
    reject_common_bad_chars("nix_flake_ref", value, MAX_PATH_LEN)?;
    if value.contains('\\') {
        return Err(CoreError::InvalidEntry(
            "nix_flake_ref must not contain backslashes".to_owned(),
        ));
    }
    if value.contains("..") {
        return Err(CoreError::InvalidEntry(format!(
            "nix_flake_ref '{value}' must not contain '..' path traversal"
        )));
    }
    if value
        .bytes()
        .any(|b| matches!(b, b';' | b'|' | b'$' | b'`' | b'\'' | b'"' | b'<' | b'>'))
    {
        return Err(CoreError::InvalidEntry(format!(
            "nix_flake_ref '{value}' contains disallowed shell metacharacters"
        )));
    }
    Ok(())
}

fn validate_target_host(host: &str) -> CoreResult<()> {
    reject_common_bad_chars("target_host", host, MAX_HOST_LEN)?;
    if host.contains(':') {
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(CoreError::InvalidEntry(format!(
                "target_host '{host}' with ':' must be a valid bare IPv6 address"
            )));
        }
        return Ok(());
    }
    let bytes = host.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CoreError::InvalidEntry(format!(
            "target_host '{host}' must start with an ASCII letter or digit"
        )));
    }
    if host.contains("..") {
        return Err(CoreError::InvalidEntry(format!(
            "target_host '{host}' must not contain '..'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'-')
    {
        return Err(CoreError::InvalidEntry(format!(
            "target_host '{host}' contains invalid hostname or IP characters"
        )));
    }
    Ok(())
}

fn validate_path_segments_outside_nix_store(field: &str, trimmed: &str) -> CoreResult<()> {
    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() {
            return Err(CoreError::InvalidEntry(format!(
                "{field} contains empty path segment"
            )));
        }
        if segment == "." || segment == ".." {
            return Err(CoreError::InvalidEntry(format!(
                "{field} must not contain '.' or '..' traversal segments"
            )));
        }
        if segment.starts_with('-') {
            return Err(CoreError::InvalidEntry(format!(
                "{field} path segment '{segment}' must not start with '-'"
            )));
        }
        segments.push(segment);
    }

    if segments.len() >= 2
        && segments[0].eq_ignore_ascii_case("nix")
        && segments[1].eq_ignore_ascii_case("store")
    {
        return Err(CoreError::InvalidEntry(format!(
            "{field} must not point inside /nix/store (PR-08, ADR 0018)"
        )));
    }
    Ok(())
}

fn validate_secret_path(field: &str, path: &str, require_absolute: bool) -> CoreResult<()> {
    reject_common_bad_chars(field, path, MAX_PATH_LEN)?;
    if path.contains('\\') {
        return Err(CoreError::InvalidEntry(format!(
            "{field} must not contain backslashes"
        )));
    }
    if require_absolute && !path.starts_with('/') {
        return Err(CoreError::InvalidEntry(format!(
            "{field} '{path}' must be an absolute POSIX path"
        )));
    }
    if path == "/" || path.ends_with('/') {
        return Err(CoreError::InvalidEntry(format!(
            "{field} '{path}' must refer to a file path, not a directory"
        )));
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    validate_path_segments_outside_nix_store(field, trimmed)
}

fn validate_extra_files_dir(dir: &str) -> CoreResult<String> {
    reject_common_bad_chars("extra_files_dir", dir, MAX_PATH_LEN)?;
    if dir.contains('\\') {
        return Err(CoreError::InvalidEntry(
            "extra_files_dir must not contain backslashes".to_owned(),
        ));
    }
    if dir == "/" {
        return Err(CoreError::InvalidEntry(
            "extra_files_dir must not be root '/'".to_owned(),
        ));
    }
    let without_trailing = dir.strip_suffix('/').unwrap_or(dir);
    if without_trailing.is_empty() || without_trailing.ends_with('/') {
        return Err(CoreError::InvalidEntry(format!(
            "extra_files_dir '{dir}' contains empty path segment"
        )));
    }
    let trimmed = without_trailing
        .strip_prefix('/')
        .unwrap_or(without_trailing);
    validate_path_segments_outside_nix_store("extra_files_dir", trimmed)?;
    Ok(without_trailing.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_spec() -> VmSpec {
        VmSpec {
            name: "worker-vm-01".to_owned(),
            provider: "gcp".to_owned(),
            machine_type: "e2-standard-4".to_owned(),
            region: "us-central1-a".to_owned(),
            nix_flake_ref: "/home/operator/nixos-config#worker-vm".to_owned(),
            ssh_user: "nixos".to_owned(),
            ssh_key_path: "/home/operator/.ssh/id_ed25519".to_owned(),
            join_cert_runtime_path: "/var/lib/epsilon/join-cert.json".to_owned(),
            estimated_cost_cents: 150,
            enable_gcp_oslogin: true,
        }
    }

    #[test]
    fn bootstrap_plan_emits_exact_gcp_and_nixos_anywhere_argv() {
        let spec = valid_spec();
        let plan = build_nixos_anywhere_bootstrap_plan(&spec, "203.0.113.10", "/tmp/extra-files")
            .expect("valid plan");

        assert_eq!(plan.argv.len(), 2);
        assert_eq!(
            plan.argv[0],
            vec![
                "gcloud",
                "compute",
                "instances",
                "create",
                "worker-vm-01",
                "--zone",
                "us-central1-a",
                "--machine-type",
                "e2-standard-4",
                "--metadata=enable-oslogin=TRUE",
            ]
        );
        assert_eq!(
            plan.argv[1],
            vec![
                "nixos-anywhere",
                "--flake",
                "/home/operator/nixos-config#worker-vm",
                "--build-on",
                "remote",
                "--extra-files",
                "/tmp/extra-files",
                "--ssh-option",
                "BatchMode=yes",
                "--ssh-option",
                "IdentitiesOnly=yes",
                "-i",
                "/home/operator/.ssh/id_ed25519",
                "nixos@203.0.113.10",
            ]
        );
        assert_eq!(
            plan.extra_files_rel_paths
                .get("join_cert")
                .map(String::as_str),
            Some("var/lib/epsilon/join-cert.json")
        );
    }

    #[test]
    fn bootstrap_plan_omits_gcloud_when_oslogin_disabled_or_non_gcp() {
        let mut no_oslogin = valid_spec();
        no_oslogin.enable_gcp_oslogin = false;
        let plan =
            build_nixos_anywhere_bootstrap_plan(&no_oslogin, "203.0.113.11", "/tmp/extra-files")
                .expect("plan without oslogin");
        assert_eq!(plan.argv.len(), 1);
        assert_eq!(plan.argv[0][0], "nixos-anywhere");

        let mut other_provider = valid_spec();
        other_provider.provider = "hetzner".to_owned();
        other_provider.enable_gcp_oslogin = true;
        let plan = build_nixos_anywhere_bootstrap_plan(
            &other_provider,
            "203.0.113.12",
            "/tmp/extra-files",
        )
        .expect("plan for non-gcp provider");
        assert_eq!(plan.argv.len(), 1);
        assert_eq!(plan.argv[0][0], "nixos-anywhere");
    }

    #[test]
    fn validate_vm_spec_rejects_flag_injection_control_chars_and_nix_store_paths() {
        let mut bad = valid_spec();
        bad.name = "-evil-flag".to_owned();
        assert!(validate_vm_spec(&bad).is_err());

        let mut bad = valid_spec();
        bad.machine_type = "--metadata=evil".to_owned();
        assert!(validate_vm_spec(&bad).is_err());

        let mut bad = valid_spec();
        bad.region = "us-central1-a\n--evil".to_owned();
        assert!(validate_vm_spec(&bad).is_err());

        let mut bad = valid_spec();
        bad.ssh_user = "root --evil".to_owned();
        assert!(validate_vm_spec(&bad).is_err());

        let mut bad = valid_spec();
        bad.nix_flake_ref = "-oProxyCommand=id".to_owned();
        assert!(validate_vm_spec(&bad).is_err());

        for nix_store_path in [
            "/nix/store/000000-secret",
            "/NIX/STORE/000000-secret",
            "//nix/store/000000-secret",
            "/nix/./store/000000-secret",
            "/tmp/../nix/store/000000-secret",
            "/nix/store",
            "nix/store/000000-secret",
        ] {
            let mut bad_key = valid_spec();
            bad_key.ssh_key_path = nix_store_path.to_owned();
            assert!(
                validate_vm_spec(&bad_key).is_err(),
                "expected ssh_key_path '{nix_store_path}' to be rejected"
            );

            let mut bad_cert = valid_spec();
            bad_cert.join_cert_runtime_path = nix_store_path.to_owned();
            assert!(
                validate_vm_spec(&bad_cert).is_err(),
                "expected join_cert_runtime_path '{nix_store_path}' to be rejected"
            );
        }

        // Reject relative join_cert_runtime_path
        let mut bad_rel_cert = valid_spec();
        bad_rel_cert.join_cert_runtime_path = "var/lib/epsilon/join-cert.json".to_owned();
        assert!(validate_vm_spec(&bad_rel_cert).is_err());

        // Reject target_host and extra_files_dir injections
        let spec = valid_spec();
        assert!(
            build_nixos_anywhere_bootstrap_plan(&spec, "-oProxyCommand=id", "/tmp/ef").is_err()
        );
        assert!(build_nixos_anywhere_bootstrap_plan(&spec, "host\nid", "/tmp/ef").is_err());
        assert!(build_nixos_anywhere_bootstrap_plan(&spec, "user@host", "/tmp/ef").is_err());
        assert!(
            build_nixos_anywhere_bootstrap_plan(&spec, "203.0.113.10", "/nix/store/ef").is_err()
        );
        assert!(build_nixos_anywhere_bootstrap_plan(&spec, "203.0.113.10", "-evil").is_err());
        assert!(build_nixos_anywhere_bootstrap_plan(&spec, "203.0.113.10", "/").is_err());

        // MUST-3: reject non-IPv6 colon hosts, allow valid bare IPv6 addresses.
        for bad_colon_host in ["203.0.113.10:2222", "example.com:evil", "a:::::", "[::1]"] {
            assert!(
                build_nixos_anywhere_bootstrap_plan(&spec, bad_colon_host, "/tmp/ef").is_err(),
                "expected target_host '{bad_colon_host}' to be rejected"
            );
        }
        for valid_ipv6 in ["::1", "2001:db8::1"] {
            let plan = build_nixos_anywhere_bootstrap_plan(&spec, valid_ipv6, "/tmp/ef")
                .expect("valid bare IPv6 target_host must succeed");
            assert_eq!(
                plan.argv[1].last().map(String::as_str),
                Some(format!("nixos@{valid_ipv6}").as_str())
            );
        }

        // MUST-4: reject '..' path traversal in nix_flake_ref.
        for bad_flake_ref in ["/home/operator/../../etc#vm", "path:/tmp/../etc#vm"] {
            let mut bad_flake = valid_spec();
            bad_flake.nix_flake_ref = bad_flake_ref.to_owned();
            assert!(
                validate_vm_spec(&bad_flake).is_err(),
                "expected nix_flake_ref '{bad_flake_ref}' to be rejected"
            );
            assert!(
                build_nixos_anywhere_bootstrap_plan(&bad_flake, "203.0.113.10", "/tmp/ef").is_err(),
                "expected planner to reject nix_flake_ref '{bad_flake_ref}'"
            );
        }
    }

    #[test]
    fn validate_sandbox_spec_enforces_strict_slugs_paths_and_env_keys() {
        let mut env = BTreeMap::new();
        env.insert("RUST_LOG".to_owned(), "debug".to_owned());
        let valid = SandboxSpec {
            name: "sbx_worker-01".to_owned(),
            provider: "docker-local".to_owned(),
            profile: Some("medium_4x".to_owned()),
            image: Some("ghcr.io/example/dev:24.04".to_owned()),
            workdir: Some("/workspace/repo".to_owned()),
            attachment: Some(epsilon_proto::AttachmentMode::RemoteExec),
            ttl_secs: Some(3600),
            idle_timeout_secs: Some(300),
            env,
            provider_options: serde_json::json!({"cpus": 4}),
            estimated_cost_cents: 100,
        };
        validate_sandbox_spec(&valid).expect("valid SandboxSpec");

        for bad_name in [
            "",
            "-leading",
            "UpperCase",
            "has space",
            "a/b",
            &"a".repeat(64),
        ] {
            let mut s = valid.clone();
            s.name = bad_name.to_owned();
            assert!(validate_sandbox_spec(&s).is_err(), "bad name: {bad_name}");
        }
        for bad_workdir in [
            "relative/path",
            "/workspace/../etc",
            "/nix/store/abc-secret",
            "/workspace\0evil",
            "/workspace\\sub",
        ] {
            let mut s = valid.clone();
            s.workdir = Some(bad_workdir.to_owned());
            assert!(
                validate_sandbox_spec(&s).is_err(),
                "bad workdir: {bad_workdir}"
            );
        }
        for bad_image in ["ubuntu;rm -rf /", "img$(id)", "a/../b"] {
            let mut s = valid.clone();
            s.image = Some(bad_image.to_owned());
            assert!(validate_sandbox_spec(&s).is_err(), "bad image: {bad_image}");
        }
        let mut bad_env = valid.clone();
        bad_env.env.insert("BAD-KEY".to_owned(), "val".to_owned());
        assert!(validate_sandbox_spec(&bad_env).is_err());

        let mut bad_opts = valid.clone();
        bad_opts.provider_options = serde_json::json!(["not", "object"]);
        assert!(validate_sandbox_spec(&bad_opts).is_err());
    }
}
