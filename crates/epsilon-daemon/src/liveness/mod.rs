//! Real OS process containment, dedicated sampler thread, forensic capture, graduated
//! teardown, and watchdog registry (`#6`, `#11`, Proposed ADR 0026 Rev-2).
//!
//! Thin Epsilon adapter re-exporting `proc_liveness::os` bound to Epsilon identity keys
//! (`SessionId`, `TaskId`, `PeerId`, `ProjectSlug`), plus daemon JSON-RPC handlers (`rpc`).

#[cfg(test)]
mod health_tests;
pub mod rpc;

use std::io;
use std::path::Path;

use epsilon_core::ProcessTreeSample;
use epsilon_proto::{
    FaultClass, FaultEnforcementTrack, ForensicBundle, PeerId, ProjectSlug, SessionId, TaskId,
};

#[cfg(target_os = "linux")]
pub use proc_liveness::os::linux_proc;
#[cfg(target_os = "macos")]
pub use proc_liveness::os::macos_libproc;
pub use proc_liveness::os::{
    ACTIVE_TASKS_FILENAME, BootReapReport, CgroupV2Manager, ContainmentMode,
    DEFAULT_FORENSIC_CAPTURE_TIMEOUT_MS, DEFAULT_FORENSIC_MAX_BYTES, DEFAULT_SAMPLER_TICK_MS,
    EnabledControllers, GraduatedTeardownEngine, KillGuardRefused, KillSafetyGuard,
    PreExecCgroupTarget, SamplerShmSlot, TeardownOutcome, cgroup_v2, forensics,
    query_daemon_stdin_pipe_endpoint, read_process_start_token, redact_secrets, teardown,
};

/// Registration metadata for one supervised Epsilon foreground/background subprocess.
pub type SupervisedTaskRegistration =
    proc_liveness::os::SupervisedTaskRegistration<SessionId, TaskId>;

/// Persisted record for one live supervised Epsilon `bash` process tree.
pub type ActiveTaskRecord = proc_liveness::os::ActiveTaskRecord<SessionId, TaskId>;

/// Atomic `<home>/active_tasks.json` persistence store bound to Epsilon identity keys.
pub type ActiveTasksStore = proc_liveness::os::ActiveTasksStore<SessionId, TaskId>;

/// Process-tree watchdog supervisor registry bound to Epsilon identity keys.
pub type ProcessWatchdogRegistry =
    proc_liveness::os::ProcessWatchdogRegistry<SessionId, TaskId, PeerId, ProjectSlug>;

/// Build a canonical Epsilon [`ForensicBundle`] strictly in memory from a live [`ProcessTreeSample`].
#[allow(clippy::too_many_arguments)]
pub fn build_forensic_bundle_in_memory(
    bundle_id: String,
    session_id: SessionId,
    target_peer_id: Option<PeerId>,
    project_slug: Option<ProjectSlug>,
    incident_epoch: u64,
    captured_at_ms: u64,
    fault_class: FaultClass,
    enforcement_track: Option<FaultEnforcementTrack>,
    summary: String,
    sample: Option<&ProcessTreeSample>,
    deduplicated_tail: &str,
    platform_tracking_mode: &str,
    max_bytes: usize,
) -> ForensicBundle {
    proc_liveness::os::build_forensic_bundle_in_memory(
        bundle_id,
        session_id,
        target_peer_id,
        project_slug,
        incident_epoch,
        captured_at_ms,
        fault_class,
        enforcement_track,
        summary,
        sample,
        deduplicated_tail,
        platform_tracking_mode,
        max_bytes,
    )
}

/// Persist an Epsilon [`ForensicBundle`] atomically or degrade cleanly on I/O failure (`F1-C5`).
pub fn persist_forensic_bundle_or_degrade(
    forensics_root: &Path,
    bundle: ForensicBundle,
) -> ForensicBundle {
    proc_liveness::os::persist_forensic_bundle_or_degrade(forensics_root, bundle)
}

/// Load a persisted Epsilon [`ForensicBundle`] from disk.
pub fn load_forensic_bundle(
    forensics_root: &Path,
    session_id: &SessionId,
    bundle_id: Option<&str>,
) -> io::Result<Option<ForensicBundle>> {
    proc_liveness::os::load_forensic_bundle(forensics_root, session_id, bundle_id)
}
