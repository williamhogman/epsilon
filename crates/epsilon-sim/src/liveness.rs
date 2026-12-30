//! Deterministic simulation fakes for [`ProcessTelemetrySampler`] and [`ProcessInspector`]
//! (`PR-01`, Proposed ADR 0026).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreError, CoreResult, PipeLeakCheckOutcome, ProcessIdentity, ProcessInspector,
    ProcessTelemetrySampler, ProcessTreeSample, RngSource, SignalDeliveryOutcome, SignalTarget,
    WorktreeLivenessInspector, forensic_bundle_sha256_hex, sha256_hex,
};
use epsilon_proto::{
    FaultClass, ForensicBundle, ForensicCaptureStatus, SessionId, WorktreeLivenessCheck,
};

use crate::{SeededRng, VirtualClock};

/// One recorded invocation of [`ProcessTelemetrySampler::sample_tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleCallRecord {
    pub session_id: SessionId,
    pub root: ProcessIdentity,
    pub tier2_deep: bool,
}

/// Deterministic scripted implementation of [`ProcessTelemetrySampler`].
#[derive(Debug, Default)]
pub struct FakeProcessTelemetrySampler {
    queues: Mutex<BTreeMap<(SessionId, ProcessIdentity), VecDeque<ProcessTreeSample>>>,
    calls: Mutex<Vec<SampleCallRecord>>,
}

impl FakeProcessTelemetrySampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_sample(
        &self,
        session_id: SessionId,
        root: ProcessIdentity,
        sample: ProcessTreeSample,
    ) {
        self.queues
            .lock()
            .expect("sampler lock")
            .entry((session_id, root))
            .or_default()
            .push_back(sample);
    }

    pub fn push_samples(
        &self,
        session_id: SessionId,
        root: ProcessIdentity,
        samples: impl IntoIterator<Item = ProcessTreeSample>,
    ) {
        let mut guard = self.queues.lock().expect("sampler lock");
        let q = guard.entry((session_id, root)).or_default();
        for s in samples {
            q.push_back(s);
        }
    }

    pub fn calls(&self) -> Vec<SampleCallRecord> {
        self.calls.lock().expect("calls lock").clone()
    }
}

#[async_trait]
impl ProcessTelemetrySampler for FakeProcessTelemetrySampler {
    async fn sample_tree(
        &self,
        session_id: &SessionId,
        root: ProcessIdentity,
        tier2_deep: bool,
    ) -> CoreResult<ProcessTreeSample> {
        self.calls
            .lock()
            .expect("calls lock")
            .push(SampleCallRecord {
                session_id: session_id.clone(),
                root,
                tier2_deep,
            });
        let mut guard = self.queues.lock().expect("sampler lock");
        let Some(q) = guard.get_mut(&(session_id.clone(), root)) else {
            return Err(CoreError::InvalidState(format!(
                "no scripted telemetry samples for ({}, pid={})",
                session_id.as_str(),
                root.pid
            )));
        };
        q.pop_front().ok_or_else(|| {
            CoreError::InvalidState(format!(
                "exhausted scripted telemetry samples for ({}, pid={})",
                session_id.as_str(),
                root.pid
            ))
        })
    }
}

/// Recorded signal-delivery invocation on [`FakeProcessInspector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSignalCall {
    pub signal: &'static str,
    pub root: ProcessIdentity,
    pub targets: Vec<SignalTarget>,
    pub send_sigcont: bool,
}

/// Deterministic scripted implementation of [`ProcessInspector`] supporting fault injection
/// (including **F1-C5** `ENOSPC` degraded forensics and **F1-H6** `STAT D` survivors).
#[derive(Debug)]
pub struct FakeProcessInspector {
    clock: Arc<VirtualClock>,
    rng: Arc<SeededRng>,
    degraded_forensic_reason: Mutex<Option<String>>,
    sigterm_outcomes: Mutex<VecDeque<SignalDeliveryOutcome>>,
    sigkill_outcomes: Mutex<VecDeque<SignalDeliveryOutcome>>,
    pipe_leak_outcomes: Mutex<VecDeque<PipeLeakCheckOutcome>>,
    captured_bundles: Mutex<Vec<ForensicBundle>>,
    signal_calls: Mutex<Vec<RecordedSignalCall>>,
    pipe_leak_checks: Mutex<Vec<(SessionId, ProcessIdentity)>>,
}

impl FakeProcessInspector {
    pub fn new(clock: Arc<VirtualClock>, rng: Arc<SeededRng>) -> Self {
        Self {
            clock,
            rng,
            degraded_forensic_reason: Mutex::new(None),
            sigterm_outcomes: Mutex::new(VecDeque::new()),
            sigkill_outcomes: Mutex::new(VecDeque::new()),
            pipe_leak_outcomes: Mutex::new(VecDeque::new()),
            captured_bundles: Mutex::new(Vec::new()),
            signal_calls: Mutex::new(Vec::new()),
            pipe_leak_checks: Mutex::new(Vec::new()),
        }
    }

    /// Inject a Stage-3 forensic persistence fault (e.g., `"ENOSPC"`, **F1-C5**).
    pub fn inject_forensic_degraded(&self, reason: Option<String>) {
        *self.degraded_forensic_reason.lock().expect("degraded lock") = reason;
    }

    pub fn push_sigterm_outcome(&self, outcome: SignalDeliveryOutcome) {
        self.sigterm_outcomes
            .lock()
            .expect("sigterm lock")
            .push_back(outcome);
    }

    pub fn push_sigkill_outcome(&self, outcome: SignalDeliveryOutcome) {
        self.sigkill_outcomes
            .lock()
            .expect("sigkill lock")
            .push_back(outcome);
    }

    pub fn push_pipe_leak_outcome(&self, outcome: PipeLeakCheckOutcome) {
        self.pipe_leak_outcomes
            .lock()
            .expect("pipe leak lock")
            .push_back(outcome);
    }

    pub fn captured_bundles(&self) -> Vec<ForensicBundle> {
        self.captured_bundles.lock().expect("bundles lock").clone()
    }

    pub fn signal_calls(&self) -> Vec<RecordedSignalCall> {
        self.signal_calls.lock().expect("signals lock").clone()
    }

    pub fn pipe_leak_checks(&self) -> Vec<(SessionId, ProcessIdentity)> {
        self.pipe_leak_checks.lock().expect("pipe lock").clone()
    }
}

#[async_trait]
impl ProcessInspector for FakeProcessInspector {
    async fn capture_forensics(
        &self,
        session_id: &SessionId,
        root: ProcessIdentity,
        fault_class: FaultClass,
        deduplicated_tail: &str,
    ) -> CoreResult<ForensicBundle> {
        let bundle_id = self.rng.next_id("for");
        let now_ms = self.clock.now_ms();
        let degraded = self
            .degraded_forensic_reason
            .lock()
            .expect("degraded lock")
            .clone();

        let summary = format!(
            "root_pid={} fault={} tail_bytes={}",
            root.pid,
            fault_class.short_label(),
            deduplicated_tail.len()
        );

        let (status, bundle_path, bundle_sha256) = match degraded {
            Some(reason) => (ForensicCaptureStatus::Degraded { reason }, None, None),
            None => {
                let path = format!("/sim/forensics/{}/{}.json", session_id.as_str(), bundle_id);
                let digest = sha256_hex(
                    format!("{bundle_id}:{}:{summary}:{deduplicated_tail}", root.pid).as_bytes(),
                );
                (ForensicCaptureStatus::Committed, Some(path), Some(digest))
            }
        };

        let mut bundle = ForensicBundle {
            bundle_id,
            session_id: session_id.clone(),
            target_peer_id: None,
            project_slug: None,
            incident_epoch: 0,
            captured_at_ms: now_ms,
            status,
            fault_class,
            enforcement_track: None,
            bundle_path,
            bundle_sha256,
            summary,
            process_tree: Vec::new(),
            deduplicated_tail: deduplicated_tail.to_owned(),
            lock_holder_summary: None,
            pressure_summary: None,
            platform_tracking_mode: Some("sim_deterministic".to_owned()),
            extra_notes: BTreeMap::new(),
        };
        if bundle.bundle_sha256.is_none() {
            bundle.bundle_sha256 = Some(forensic_bundle_sha256_hex(&bundle));
        }
        self.captured_bundles
            .lock()
            .expect("bundles lock")
            .push(bundle.clone());
        Ok(bundle)
    }

    async fn send_sigterm_tree(
        &self,
        root: ProcessIdentity,
        targets: &[SignalTarget],
        send_sigcont: bool,
    ) -> CoreResult<SignalDeliveryOutcome> {
        self.signal_calls
            .lock()
            .expect("signals lock")
            .push(RecordedSignalCall {
                signal: "SIGTERM",
                root,
                targets: targets.to_vec(),
                send_sigcont,
            });
        Ok(self
            .sigterm_outcomes
            .lock()
            .expect("sigterm lock")
            .pop_front()
            .unwrap_or_else(|| SignalDeliveryOutcome {
                signaled_pids: targets.iter().map(|t| t.identity.pid).collect(),
                skipped_reused_pids: Vec::new(),
                surviving_pids: Vec::new(),
                d_state_survivor_pids: Vec::new(),
            }))
    }

    async fn send_sigkill_tree(
        &self,
        root: ProcessIdentity,
        targets: &[SignalTarget],
    ) -> CoreResult<SignalDeliveryOutcome> {
        self.signal_calls
            .lock()
            .expect("signals lock")
            .push(RecordedSignalCall {
                signal: "SIGKILL",
                root,
                targets: targets.to_vec(),
                send_sigcont: false,
            });
        Ok(self
            .sigkill_outcomes
            .lock()
            .expect("sigkill lock")
            .pop_front()
            .unwrap_or_else(|| SignalDeliveryOutcome {
                signaled_pids: targets.iter().map(|t| t.identity.pid).collect(),
                skipped_reused_pids: Vec::new(),
                surviving_pids: Vec::new(),
                d_state_survivor_pids: Vec::new(),
            }))
    }

    async fn check_pipe_leak(
        &self,
        session_id: &SessionId,
        root: ProcessIdentity,
    ) -> CoreResult<PipeLeakCheckOutcome> {
        self.pipe_leak_checks
            .lock()
            .expect("pipe lock")
            .push((session_id.clone(), root));
        Ok(self
            .pipe_leak_outcomes
            .lock()
            .expect("pipe leak lock")
            .pop_front()
            .unwrap_or(PipeLeakCheckOutcome {
                drained_cleanly: true,
                leaked_pipe_pids: Vec::new(),
            }))
    }
}

/// Deterministic simulation fake for [`WorktreeLivenessInspector`] (`SIM-18`, `#11 §1.2`).
#[derive(Debug, Default)]
pub struct FakeWorktreeLivenessInspector {
    responses: Mutex<BTreeMap<String, VecDeque<WorktreeLivenessCheck>>>,
    calls: Mutex<Vec<(String, SessionId)>>,
}

impl FakeWorktreeLivenessInspector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_response(&self, worktree_root: impl Into<String>, check: WorktreeLivenessCheck) {
        self.responses
            .lock()
            .expect("worktree responses lock")
            .entry(worktree_root.into())
            .or_default()
            .push_back(check);
    }

    pub fn recorded_calls(&self) -> Vec<(String, SessionId)> {
        self.calls.lock().expect("worktree calls lock").clone()
    }
}

impl WorktreeLivenessInspector for FakeWorktreeLivenessInspector {
    type Error = CoreError;

    fn check_worktree_in_use_str(
        &self,
        worktree_root: &str,
        session_id: &str,
    ) -> CoreResult<WorktreeLivenessCheck> {
        self.calls
            .lock()
            .expect("worktree calls lock")
            .push((worktree_root.to_owned(), SessionId::from(session_id)));
        let mut guard = self.responses.lock().expect("worktree responses lock");
        Ok(guard
            .get_mut(worktree_root)
            .and_then(VecDeque::pop_front)
            .unwrap_or(WorktreeLivenessCheck::Clear))
    }
}
