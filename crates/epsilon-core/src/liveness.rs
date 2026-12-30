//! Pure deterministic zero-false-positive OS liveness classifier (Proposed ADR 0026).
//!
//! Thin backwards-compatible re-export of `proc_liveness::classifier` (`PR-01`, ADR 0011).

pub use proc_liveness::classifier::{
    ExplicitWaitHint, ExternalUnixIpc, ExternalWaitReason, FileLockWait, LivenessClassification,
    LivenessClassifier, LivenessConfig, LivenessVerdict, LockHolderState, PipeEndpoint,
    PressureSample, PressureScope, ProcessIdentity, ProcessNodeSample, ProcessTreeSample,
    ResourceStarvationCause, SocketEndpoint, ThreadRunState, ThreadSample,
    WorktreeLivenessInspector, canonical_forensic_json_bytes, forensic_bundle_sha256_hex,
};
