use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{
    Clock, ComputeProvider, CoreError, CoreResult, RngSource, SandboxExecTransport,
    SandboxProvider, encode_base64,
};
use epsilon_proto::{
    AttachmentMode, COMPUTE_PROTOCOL_VERSION_V1, ProviderCapabilities, SandboxExecChunk,
    SandboxExecOutputStream, SandboxExecRequest, SandboxExecResult, SandboxHandle,
    SandboxSalvageFormat, SandboxSalvageResult, SandboxSignal, SandboxSpec, SandboxState, VmHandle,
    VmSpec, VmState,
};
use futures::channel::mpsc::UnboundedSender;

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

// =============================================================================
// Deterministic FakeSandboxProvider (`epsilon-compute-v1`, `PR-01`)
// =============================================================================

#[derive(Debug, Default)]
struct FakeSandboxState {
    capabilities: ProviderCapabilities,
    sandboxes: BTreeMap<String, SandboxHandle>,
    files: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    dirty_sandboxes: BTreeMap<String, Option<String>>,
    recorded_execs: Vec<SandboxExecRequest>,
    provision_calls: u64,
    destroy_calls: u64,
    salvage_calls: u64,
    exec_calls: u64,
    fail_next_provision: bool,
    crash_next_exec: bool,
    hang_next_provision: bool,
    /// When set for a sandbox ID, `salvage` reports clean (`dirty = false`) and immediately flips
    /// the sandbox dirty before `destroy` runs, simulating a clean-to-dirty race (`PR-09`).
    race_dirty_after_salvage: BTreeMap<String, Option<String>>,
}

/// Deterministic in-memory [`SandboxProvider`] + [`SandboxExecTransport`] driven strictly by
/// [`VirtualClock`] and [`SeededRng`] (`PR-01`, `PR-04`, `PR-09`).
#[derive(Debug)]
pub struct FakeSandboxProvider {
    provider_name: String,
    clock: Arc<VirtualClock>,
    rng: Arc<SeededRng>,
    state: Mutex<FakeSandboxState>,
}

impl FakeSandboxProvider {
    /// Construct a new simulated sandbox provider with full `RemoteExec` + `file_io` + `salvage_export`.
    pub fn new(
        provider_name: impl Into<String>,
        clock: Arc<VirtualClock>,
        rng: Arc<SeededRng>,
    ) -> Self {
        let state = FakeSandboxState {
            capabilities: ProviderCapabilities {
                protocol_version: COMPUTE_PROTOCOL_VERSION_V1,
                remote_exec: true,
                mesh_peer: false,
                pause_resume: true,
                file_io: true,
                git_sync: false,
                salvage_export: true,
                control_callback: false,
                supported_profiles: vec!["small".to_owned(), "medium".to_owned()],
            },
            ..Default::default()
        };
        Self {
            provider_name: provider_name.into(),
            clock,
            rng,
            state: Mutex::new(state),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeSandboxState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Override advertised [`ProviderCapabilities`].
    pub fn set_capabilities(&self, caps: ProviderCapabilities) {
        self.lock().capabilities = caps;
    }

    /// Fault-injection: next `provision` call fails with an error and resets the toggle.
    pub fn fail_next_provision(&self, enabled: bool) {
        self.lock().fail_next_provision = enabled;
    }

    /// Fault-injection: next `provision` call pends forever (tests async-cancel reservation retention).
    pub fn hang_next_provision(&self, enabled: bool) {
        self.lock().hang_next_provision = enabled;
    }

    /// Fault-injection: next `exec` call simulates an unexpected provider crash (`PR-04`).
    pub fn crash_next_exec(&self, enabled: bool) {
        self.lock().crash_next_exec = enabled;
    }

    /// Mark a sandbox workspace dirty with an optional base64 salvage artifact (`PR-09`).
    pub fn set_dirty(&self, sandbox_id: &str, artifact_b64: Option<String>) {
        self.lock()
            .dirty_sandboxes
            .insert(sandbox_id.to_owned(), artifact_b64);
    }

    /// Clear dirty marker for a sandbox.
    pub fn clear_dirty(&self, sandbox_id: &str) {
        self.lock().dirty_sandboxes.remove(sandbox_id);
    }

    /// Fault-injection: report clean on the next `salvage(sandbox_id)` and immediately flip
    /// `sandbox_id` dirty right afterwards to test clean-to-dirty race protection (`PR-09`).
    pub fn arm_clean_to_dirty_race(&self, sandbox_id: &str, artifact_b64: Option<String>) {
        let mut guard = self.lock();
        guard.dirty_sandboxes.remove(sandbox_id);
        guard
            .race_dirty_after_salvage
            .insert(sandbox_id.to_owned(), artifact_b64);
    }

    /// Pre-populate an untracked live orphan sandbox to test startup reconciliation (`[D8]`).
    pub fn prepopulate_orphan(&self, id: &str, name: &str, workspace_path: &str) {
        let handle = SandboxHandle {
            id: id.to_owned(),
            name: name.to_owned(),
            provider: self.provider_name.clone(),
            state: SandboxState::Running,
            attachment: AttachmentMode::RemoteExec,
            workspace_path: workspace_path.to_owned(),
            peer_id: None,
            metadata: BTreeMap::new(),
            estimated_cost_cents: 0,
            created_at_ms: self.clock.now_ms(),
        };
        self.lock().sandboxes.insert(id.to_owned(), handle);
    }

    /// Seed a virtual file inside a simulated sandbox workspace.
    pub fn seed_file(&self, sandbox_id: &str, path: &str, bytes: Vec<u8>) {
        self.lock()
            .files
            .entry(sandbox_id.to_owned())
            .or_default()
            .insert(path.to_owned(), bytes);
    }

    /// Read a virtual file currently stored inside a simulated sandbox workspace.
    pub fn inspect_file(&self, sandbox_id: &str, path: &str) -> Option<Vec<u8>> {
        self.lock()
            .files
            .get(sandbox_id)
            .and_then(|m| m.get(path))
            .cloned()
    }

    /// Return all recorded [`SandboxExecRequest`] calls in order.
    pub fn recorded_execs(&self) -> Vec<SandboxExecRequest> {
        self.lock().recorded_execs.clone()
    }

    pub fn provision_calls(&self) -> u64 {
        self.lock().provision_calls
    }

    pub fn destroy_calls(&self) -> u64 {
        self.lock().destroy_calls
    }

    pub fn salvage_calls(&self) -> u64 {
        self.lock().salvage_calls
    }

    pub fn exec_calls(&self) -> u64 {
        self.lock().exec_calls
    }
}

#[async_trait]
impl SandboxProvider for FakeSandboxProvider {
    fn provider_name(&self) -> &str {
        &self.provider_name
    }

    async fn capabilities(&self) -> CoreResult<ProviderCapabilities> {
        Ok(self.lock().capabilities.clone())
    }

    async fn provision(&self, spec: &SandboxSpec) -> CoreResult<SandboxHandle> {
        let should_hang = {
            let mut guard = self.lock();
            guard.provision_calls = guard.provision_calls.saturating_add(1);
            if guard.hang_next_provision {
                guard.hang_next_provision = false;
                true
            } else if guard.fail_next_provision {
                guard.fail_next_provision = false;
                return Err(CoreError::InvalidState(
                    "simulated sandbox provider pre-allocation rejection".to_owned(),
                ));
            } else {
                false
            }
        };

        if should_hang {
            futures::future::pending::<()>().await;
        }

        let mut guard = self.lock();
        let id = self.rng.next_id("sbx");
        let handle = SandboxHandle {
            id: id.clone(),
            name: spec.name.clone(),
            provider: self.provider_name.clone(),
            state: SandboxState::Running,
            attachment: spec.attachment.unwrap_or(AttachmentMode::RemoteExec),
            workspace_path: spec
                .workdir
                .clone()
                .unwrap_or_else(|| "/workspace".to_owned()),
            peer_id: None,
            metadata: BTreeMap::new(),
            estimated_cost_cents: spec.estimated_cost_cents,
            created_at_ms: self.clock.now_ms(),
        };
        guard.sandboxes.insert(id, handle.clone());
        Ok(handle)
    }

    async fn status(&self, id: &str) -> CoreResult<SandboxHandle> {
        self.lock()
            .sandboxes
            .get(id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("sandbox '{id}'")))
    }

    async fn destroy(&self, id: &str, force: bool) -> CoreResult<()> {
        let mut guard = self.lock();
        guard.destroy_calls = guard.destroy_calls.saturating_add(1);
        let workspace_path = guard
            .sandboxes
            .get(id)
            .map(|h| h.workspace_path.clone())
            .ok_or_else(|| CoreError::NotFound(format!("sandbox '{id}'")))?;
        if !force && guard.dirty_sandboxes.contains_key(id) {
            return Err(CoreError::DirtyWorkspace {
                path: workspace_path,
                reason: "simulated uncommitted workspace changes".to_owned(),
            });
        }
        let handle = guard
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("sandbox '{id}'")))?;
        if handle.state == SandboxState::Destroyed {
            return Err(CoreError::InvalidState(format!(
                "sandbox '{id}' is already destroyed"
            )));
        }
        handle.state = SandboxState::Destroyed;
        Ok(())
    }

    async fn list(&self) -> CoreResult<Vec<SandboxHandle>> {
        Ok(self.lock().sandboxes.values().cloned().collect())
    }

    async fn pause(&self, id: &str) -> CoreResult<SandboxHandle> {
        let mut guard = self.lock();
        let handle = guard
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("sandbox '{id}'")))?;
        handle.state = SandboxState::Paused;
        Ok(handle.clone())
    }

    async fn resume(&self, id: &str) -> CoreResult<SandboxHandle> {
        let mut guard = self.lock();
        let handle = guard
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("sandbox '{id}'")))?;
        handle.state = SandboxState::Running;
        Ok(handle.clone())
    }

    async fn salvage(
        &self,
        id: &str,
        _workspace_path: &str,
        _format: SandboxSalvageFormat,
    ) -> CoreResult<SandboxSalvageResult> {
        let mut guard = self.lock();
        guard.salvage_calls = guard.salvage_calls.saturating_add(1);
        if !guard.sandboxes.contains_key(id) {
            return Err(CoreError::NotFound(format!("sandbox '{id}'")));
        }
        if let Some(artifact_b64) = guard.dirty_sandboxes.get(id).cloned() {
            Ok(SandboxSalvageResult {
                dirty: true,
                artifact_b64,
                summary: "simulated dirty workspace".to_owned(),
            })
        } else {
            if let Some(race_artifact) = guard.race_dirty_after_salvage.remove(id) {
                guard.dirty_sandboxes.insert(id.to_owned(), race_artifact);
            }
            Ok(SandboxSalvageResult {
                dirty: false,
                artifact_b64: None,
                summary: "clean".to_owned(),
            })
        }
    }
}

#[async_trait]
impl SandboxExecTransport for FakeSandboxProvider {
    async fn exec(
        &self,
        req: SandboxExecRequest,
        output_tx: Option<UnboundedSender<SandboxExecChunk>>,
    ) -> CoreResult<SandboxExecResult> {
        let mut guard = self.lock();
        guard.exec_calls = guard.exec_calls.saturating_add(1);
        guard.recorded_execs.push(req.clone());
        if !guard.sandboxes.contains_key(&req.id) {
            return Err(CoreError::NotFound(format!("sandbox '{}'", req.id)));
        }
        if guard.crash_next_exec {
            guard.crash_next_exec = false;
            return Err(CoreError::ComputeProviderUnavailable(
                "simulated mid-exec provider crash".to_owned(),
            ));
        }
        if let Some(tx) = output_tx {
            let _ = tx.unbounded_send(SandboxExecChunk {
                exec_id: req.exec_id,
                stream: SandboxExecOutputStream::Stdout,
                data_b64: encode_base64(format!("sim-ok:{}\n", req.command).as_bytes()),
            });
        }
        Ok(SandboxExecResult {
            exit_code: 0,
            signal: None,
            timed_out: false,
        })
    }

    async fn exec_stdin(
        &self,
        sandbox_id: &str,
        _exec_id: &str,
        _data: &[u8],
        _eof: bool,
    ) -> CoreResult<()> {
        if !self.lock().sandboxes.contains_key(sandbox_id) {
            return Err(CoreError::NotFound(format!("sandbox '{sandbox_id}'")));
        }
        Ok(())
    }

    async fn exec_cancel(
        &self,
        sandbox_id: &str,
        _exec_id: &str,
        _signal: SandboxSignal,
    ) -> CoreResult<bool> {
        if !self.lock().sandboxes.contains_key(sandbox_id) {
            return Err(CoreError::NotFound(format!("sandbox '{sandbox_id}'")));
        }
        Ok(true)
    }

    async fn read_file(&self, sandbox_id: &str, path: &str, max_bytes: u64) -> CoreResult<Vec<u8>> {
        let guard = self.lock();
        let data = guard
            .files
            .get(sandbox_id)
            .and_then(|m| m.get(path))
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("sandbox file '{sandbox_id}:{path}'")))?;
        if data.len() as u64 > max_bytes {
            return Err(CoreError::InvalidEntry(format!(
                "file '{path}' exceeds max_bytes ({max_bytes})"
            )));
        }
        Ok(data)
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        _mode: u32,
    ) -> CoreResult<u64> {
        let mut guard = self.lock();
        if !guard.sandboxes.contains_key(sandbox_id) {
            return Err(CoreError::NotFound(format!("sandbox '{sandbox_id}'")));
        }
        guard
            .files
            .entry(sandbox_id.to_owned())
            .or_default()
            .insert(path.to_owned(), data.to_vec());
        Ok(data.len() as u64)
    }
}
