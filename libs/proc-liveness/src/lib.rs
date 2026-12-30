//! Deterministic zero-false-positive process-tree liveness classifier, subprocess watchdog FSM,
//! and optional Unix OS process-tree supervisor (`os` feature: Linux cgroup v2, `/proc`,
//! `NETLINK_SOCK_DIAG`, `pidfd`, macOS `libproc`, pre-kill forensics, and graduated teardown).
//!
//! With default features (`default = []`), this crate is 100% pure, deterministic,
//! `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown`-clean, and depends ONLY on `serde` and
//! `serde_json`.

#![cfg_attr(not(feature = "os"), forbid(unsafe_code))]

pub mod classifier;
#[cfg(feature = "os")]
#[allow(clippy::disallowed_methods)]
pub mod os;
pub mod sha256;
pub mod types;
pub mod watchdog;

pub use classifier::{
    ExternalUnixIpc, ExternalWaitReason, FileLockWait, LivenessClassification, LivenessClassifier,
    LivenessConfig, LivenessVerdict, LockHolderState, PipeEndpoint, PressureSample, PressureScope,
    ProcessNodeSample, ProcessTreeSample, ResourceStarvationCause, SocketEndpoint, ThreadRunState,
    ThreadSample, WorktreeLivenessInspector, canonical_forensic_json_bytes,
    forensic_bundle_sha256_hex,
};
pub use types::{
    AgentHealthSnapshot, AgentStatusBadge, BadgeTone, DescendantForensicRow, DrainEvictOutcome,
    EnforcementMode, EscalationLevel, ExplicitWaitHint, FaultClass, FaultEnforcementTrack,
    ForensicBundle, ForensicCaptureStatus, GraceSnooze, LivenessConfidence, LivenessError,
    LivenessTier, PipeLeakCheckOutcome, ProcessIdentity, ProcessWorktreeHold, Sampled,
    SignalCompleteness, SignalDeliveryOutcome, SignalTarget, StuckRecoveryStage,
    SubprocessStuckCause, SubprocessStuckReport, UnavailableReason, WatchdogMode, WorktreeHoldKind,
    WorktreeLivenessCheck,
};
pub use watchdog::{
    OutputActivityTracker, SubprocessWatchdogConfig, SubprocessWatchdogFsm, WatchdogAction,
    WatchdogState, format_compact_duration_ms, format_subprocess_stuck_report,
    is_pure_cr_spinner_line, is_wrapper_heartbeat_line, parse_nextest_slow_heartbeat,
};

#[cfg(test)]
mod macos_abi_fallback_tests {
    include!("../macos_libproc_abi_fallback.rs");

    /// Verify that the cross-compilation static macOS `libproc` ABI table emitted by `build.rs`
    /// defines every `EXPECTED_SIZE_*` and `EXPECTED_OFFSET_*` constant referenced by
    /// `src/os/macos_libproc.rs`.
    #[test]
    fn macos_abi_fallback_table_is_complete() {
        let required_constants = [
            "EXPECTED_SIZE_PROC_BSDINFO",
            "EXPECTED_OFFSET_PROC_BSDINFO_FLAGS",
            "EXPECTED_OFFSET_PROC_BSDINFO_STATUS",
            "EXPECTED_OFFSET_PROC_BSDINFO_PID",
            "EXPECTED_OFFSET_PROC_BSDINFO_PPID",
            "EXPECTED_OFFSET_PROC_BSDINFO_UID",
            "EXPECTED_OFFSET_PROC_BSDINFO_PGID",
            "EXPECTED_OFFSET_PROC_BSDINFO_COMM",
            "EXPECTED_OFFSET_PROC_BSDINFO_START_TVSEC",
            "EXPECTED_OFFSET_PROC_BSDINFO_START_TVUSEC",
            "EXPECTED_SIZE_PROC_TASKINFO",
            "EXPECTED_OFFSET_PROC_TASKINFO_RESIDENT_SIZE",
            "EXPECTED_OFFSET_PROC_TASKINFO_TOTAL_USER",
            "EXPECTED_OFFSET_PROC_TASKINFO_TOTAL_SYSTEM",
            "EXPECTED_OFFSET_PROC_TASKINFO_FAULTS",
            "EXPECTED_OFFSET_PROC_TASKINFO_THREADNUM",
            "EXPECTED_SIZE_PROC_THREADINFO",
            "EXPECTED_OFFSET_PROC_THREADINFO_USER_TIME",
            "EXPECTED_OFFSET_PROC_THREADINFO_SYSTEM_TIME",
            "EXPECTED_OFFSET_PROC_THREADINFO_RUN_STATE",
            "EXPECTED_OFFSET_PROC_THREADINFO_FLAGS",
            "EXPECTED_SIZE_RUSAGE_INFO_V4",
            "EXPECTED_OFFSET_RUSAGE_INFO_V4_USER_TIME",
            "EXPECTED_OFFSET_RUSAGE_INFO_V4_SYSTEM_TIME",
            "EXPECTED_OFFSET_RUSAGE_INFO_V4_CHILD_USER_TIME",
            "EXPECTED_OFFSET_RUSAGE_INFO_V4_CHILD_SYSTEM_TIME",
            "EXPECTED_OFFSET_RUSAGE_INFO_V4_DISKIO_READ",
            "EXPECTED_OFFSET_RUSAGE_INFO_V4_DISKIO_WRITE",
            "EXPECTED_SIZE_PROC_FDINFO",
            "EXPECTED_OFFSET_PROC_FDINFO_FD",
            "EXPECTED_OFFSET_PROC_FDINFO_FDTYPE",
            "EXPECTED_SIZE_PIPE_FDINFO",
            "EXPECTED_OFFSET_PIPE_FDINFO_HANDLE",
            "EXPECTED_OFFSET_PIPE_FDINFO_PEERHANDLE",
            "EXPECTED_SIZE_SOCKET_FDINFO",
            "EXPECTED_OFFSET_SOCKET_FDINFO_FAMILY",
            "EXPECTED_OFFSET_SOCKET_FDINFO_KIND",
            "EXPECTED_OFFSET_SOCKET_FDINFO_SOI_PCB",
            "EXPECTED_OFFSET_SOCKET_FDINFO_UNSI_CONN_PCB",
            "EXPECTED_OFFSET_SOCKET_FDINFO_UNSI_CADDR",
            "EXPECTED_OFFSET_SOCKET_FDINFO_UNSI_CADDR_SUN_PATH",
            "EXPECTED_SIZE_VNODE_FDINFOWITHPATH",
            "EXPECTED_OFFSET_VNODE_FDINFOWITHPATH_PATH",
            "EXPECTED_SIZE_PROC_VNODEPATHINFO",
            "EXPECTED_OFFSET_PROC_VNODEPATHINFO_CWD_PATH",
        ];

        for name in required_constants {
            let needle = format!("pub const {name}: usize = ");
            assert!(
                MACOS_LIBPROC_ABI_FALLBACK.contains(&needle),
                "missing macOS ABI fallback constant: {name}"
            );
        }

        // Darwin LP64 `offsetof(struct socket_fdinfo, psi.soi_kind)` is 256.
        assert!(
            MACOS_LIBPROC_ABI_FALLBACK
                .contains("pub const EXPECTED_OFFSET_SOCKET_FDINFO_KIND: usize = 256;"),
            "EXPECTED_OFFSET_SOCKET_FDINFO_KIND must be 256 for Darwin LP64"
        );

        // Cross-check against every `abi::EXPECTED_*` reference in `src/os/macos_libproc.rs`.
        let macos_src = include_str!("os/macos_libproc.rs");
        let mut cursor = macos_src;
        while let Some(idx) = cursor.find("abi::EXPECTED_") {
            let after = &cursor[idx + "abi::".len()..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let ident = &after[..end];
            let needle = format!("pub const {ident}: usize = ");
            assert!(
                MACOS_LIBPROC_ABI_FALLBACK.contains(&needle),
                "macos_libproc.rs references abi::{ident} which is missing from fallback table"
            );
            cursor = &after[end..];
        }
    }
}
