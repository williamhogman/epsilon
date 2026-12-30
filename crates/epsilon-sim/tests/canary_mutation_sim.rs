//! Canary Mutation Verification Suite (`crates/epsilon-sim`, `PR-01`, `PR-03`, `PR-08`, `PR-09`).
//!
//! For each of the 6 core Epsilon domains, ONE **mutation-blind** invariant verifier runs against:
//! 1. **Baseline (real unmodified Epsilon production implementation)** — MUST pass (**GREEN**).
//! 2. **Named deliberate invariant-breaking SUT mutations (Canaries)** — MUST be caught (**RED**)
//!    with the exact targeted invariant tag (`expected_invariant`).
//!
//! Architectural rule: ZERO verifier functions accept, name, or branch on any mutation enum.
//! Every verifier operates strictly through a domain SUT trait (`SessionTreeSut`,
//! `ScopeLeaseSut`, `StreamWatchdogSut`, `LoopStuckSut`, `ToolRegistrySut`, `WorkspaceBoardSut`).
//! Every baseline SUT delegates directly to real `epsilon-core` production code.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use epsilon_core::{
    ActiveWriterLease, ActiveWriterLeasePolicy, AddWorkerRequest, COORDINATOR_NAME, Clock,
    CoreError, CoreResult, CreateSwarmConfig, DirtyStatus, JoinCertAuthorizer, LeaseGuardDecision,
    LoopDetector, LoopDetectorConfig, LoopEvaluation, LoopSignalKind, ModelStreamEvent,
    PlaybookGuardViolation, RngSource, ScopeSyncEnvelope, ScopeSyncLog, ScopeSyncOpKind,
    SessionTree, SignatureSigner, SignatureVerifier, StreamWatchdog, StreamWatchdogConfig,
    StreamWatchdogDecision, StuckRecoveryConfig, StuckRecoveryEngine, SwarmDeps, SwarmManager,
    ToolRegistry, TurnObservation, TurnToolObservation, WatchdogEnforcement, WorkspaceFs,
    issue_join_cert,
};
use epsilon_proto::{
    AgentHealthSnapshot, BoardEntryKind, BoardPayload, Card, CardChoice, CardKind,
    CardLifecycleState, CardPayload, CardResponsePayload, CoreTool, EntryId, EntryKind, FaultClass,
    ForensicBundle, ForensicCaptureStatus, JoinCertClaims, LivenessConfidence, LivenessTier,
    MemberState, ModelConfig, PeerId, PeerRole, PromptMode, ScopeId, SessionEntry, SessionId,
    SessionMeta, SignalCompleteness, SignedJoinCert, SwarmId, ThinkingLevel, WatchdogMode,
    WorkspaceMode,
};
use epsilon_sim::{
    CanaryCase, CanaryDomain, CanarySuite, FakeEd25519Signer, FakeEd25519Verifier, FakeFs,
    FakeWorkspaceBackend, SeededRng, VirtualClock,
};
use serde_json::{Value, json};

// ============================================================================
// Domain 1: SessionTree Integrity (5 Canaries)
// ============================================================================

trait SessionTreeSut {
    fn append(&mut self, entry: SessionEntry) -> CoreResult<()>;
    fn append_idempotent(&mut self, entry: SessionEntry) -> CoreResult<bool>;
    fn len(&self) -> usize;
    fn to_jsonl(&self) -> CoreResult<String>;
    fn parse_jsonl(&self, raw: &str) -> CoreResult<SessionTree>;
}

/// Real baseline delegating 100% to `epsilon_core::SessionTree`.
struct RealSessionTreeSut {
    tree: SessionTree,
}

impl RealSessionTreeSut {
    fn new() -> Self {
        Self {
            tree: SessionTree::new(),
        }
    }
}

impl SessionTreeSut for RealSessionTreeSut {
    fn append(&mut self, entry: SessionEntry) -> CoreResult<()> {
        self.tree.append(entry).map(|_| ())
    }

    fn append_idempotent(&mut self, entry: SessionEntry) -> CoreResult<bool> {
        self.tree
            .append_idempotent(entry)
            .map(|inserted| inserted.is_some())
    }

    fn len(&self) -> usize {
        self.tree.len()
    }

    fn to_jsonl(&self) -> CoreResult<String> {
        self.tree.to_jsonl()
    }

    fn parse_jsonl(&self, raw: &str) -> CoreResult<SessionTree> {
        SessionTree::from_jsonl(raw)
    }
}

/// Canary 1.1: accepts duplicate `EntryId` instead of failing closed with `DuplicateEntry`.
struct AllowDuplicateEntryIdSut {
    inner: RealSessionTreeSut,
    extra_entries: usize,
}

impl AllowDuplicateEntryIdSut {
    fn new() -> Self {
        Self {
            inner: RealSessionTreeSut::new(),
            extra_entries: 0,
        }
    }
}

impl SessionTreeSut for AllowDuplicateEntryIdSut {
    fn append(&mut self, entry: SessionEntry) -> CoreResult<()> {
        if self.inner.tree.get(&entry.id).is_some() {
            self.extra_entries += 1;
            return Ok(());
        }
        self.inner.append(entry)
    }

    fn append_idempotent(&mut self, entry: SessionEntry) -> CoreResult<bool> {
        self.inner.append_idempotent(entry)
    }

    fn len(&self) -> usize {
        self.inner.len() + self.extra_entries
    }

    fn to_jsonl(&self) -> CoreResult<String> {
        self.inner.to_jsonl()
    }

    fn parse_jsonl(&self, raw: &str) -> CoreResult<SessionTree> {
        self.inner.parse_jsonl(raw)
    }
}

/// Canary 1.2: accepts dangling `parent_id` instead of failing closed with `EntryNotFound`.
struct AllowDanglingParentIdSut {
    inner: RealSessionTreeSut,
    extra_entries: usize,
}

impl AllowDanglingParentIdSut {
    fn new() -> Self {
        Self {
            inner: RealSessionTreeSut::new(),
            extra_entries: 0,
        }
    }
}

impl SessionTreeSut for AllowDanglingParentIdSut {
    fn append(&mut self, entry: SessionEntry) -> CoreResult<()> {
        if entry
            .parent_id
            .as_ref()
            .is_some_and(|pid| self.inner.tree.get(pid).is_none())
        {
            self.extra_entries += 1;
            return Ok(());
        }
        self.inner.append(entry)
    }

    fn append_idempotent(&mut self, entry: SessionEntry) -> CoreResult<bool> {
        self.inner.append_idempotent(entry)
    }

    fn len(&self) -> usize {
        self.inner.len() + self.extra_entries
    }

    fn to_jsonl(&self) -> CoreResult<String> {
        self.inner.to_jsonl()
    }

    fn parse_jsonl(&self, raw: &str) -> CoreResult<SessionTree> {
        self.inner.parse_jsonl(raw)
    }
}

/// Canary 1.3: accepts off-chain `Compaction` whose `replaces_through_id` is not an ancestor.
struct AllowOffChainCompactionLineageSut {
    inner: RealSessionTreeSut,
    extra_entries: usize,
}

impl AllowOffChainCompactionLineageSut {
    fn new() -> Self {
        Self {
            inner: RealSessionTreeSut::new(),
            extra_entries: 0,
        }
    }
}

impl SessionTreeSut for AllowOffChainCompactionLineageSut {
    fn append(&mut self, entry: SessionEntry) -> CoreResult<()> {
        let is_compaction = matches!(entry.kind, EntryKind::Compaction { .. });
        match self.inner.append(entry) {
            Err(CoreError::InvalidEntry(_)) if is_compaction => {
                self.extra_entries += 1;
                Ok(())
            }
            other => other,
        }
    }

    fn append_idempotent(&mut self, entry: SessionEntry) -> CoreResult<bool> {
        self.inner.append_idempotent(entry)
    }

    fn len(&self) -> usize {
        self.inner.len() + self.extra_entries
    }

    fn to_jsonl(&self) -> CoreResult<String> {
        self.inner.to_jsonl()
    }

    fn parse_jsonl(&self, raw: &str) -> CoreResult<SessionTree> {
        self.inner.parse_jsonl(raw)
    }
}

/// Canary 1.4: bypasses `idempotency_key` deduplication in `append_idempotent`.
struct BypassIdempotencyKeyDedupSut {
    inner: RealSessionTreeSut,
}

impl BypassIdempotencyKeyDedupSut {
    fn new() -> Self {
        Self {
            inner: RealSessionTreeSut::new(),
        }
    }
}

impl SessionTreeSut for BypassIdempotencyKeyDedupSut {
    fn append(&mut self, entry: SessionEntry) -> CoreResult<()> {
        self.inner.append(entry)
    }

    fn append_idempotent(&mut self, mut entry: SessionEntry) -> CoreResult<bool> {
        entry.idempotency_key = None;
        self.inner.append(entry).map(|()| true)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn to_jsonl(&self) -> CoreResult<String> {
        self.inner.to_jsonl()
    }

    fn parse_jsonl(&self, raw: &str) -> CoreResult<SessionTree> {
        self.inner.parse_jsonl(raw)
    }
}

/// Canary 1.5: silently drops truncated/corrupt JSONL lines instead of failing closed.
struct AcceptTruncatedCorruptJsonlSut {
    inner: RealSessionTreeSut,
}

impl AcceptTruncatedCorruptJsonlSut {
    fn new() -> Self {
        Self {
            inner: RealSessionTreeSut::new(),
        }
    }
}

impl SessionTreeSut for AcceptTruncatedCorruptJsonlSut {
    fn append(&mut self, entry: SessionEntry) -> CoreResult<()> {
        self.inner.append(entry)
    }

    fn append_idempotent(&mut self, entry: SessionEntry) -> CoreResult<bool> {
        self.inner.append_idempotent(entry)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn to_jsonl(&self) -> CoreResult<String> {
        self.inner.to_jsonl()
    }

    fn parse_jsonl(&self, raw: &str) -> CoreResult<SessionTree> {
        let mut tree = SessionTree::new();
        for line in raw.lines() {
            if let Ok(entry) = serde_json::from_str::<SessionEntry>(line) {
                let _ = tree.append(entry);
            }
        }
        Ok(tree)
    }
}

/// Mutation-blind verifier for Domain 1 (`SessionTree`).
fn verify_session_tree_invariants<S: SessionTreeSut>(seed: u64, sut: &mut S) -> Result<(), String> {
    let clock = VirtualClock::new(1_700_000_000_000);
    let rng = SeededRng::new(seed);

    let session_id = SessionId::from(rng.next_id("sess"));
    let root_id = EntryId::from(rng.next_id("ent"));
    sut.append(SessionEntry {
        id: root_id.clone(),
        parent_id: None,
        ts_ms: clock.now_ms(),
        kind: EntryKind::SessionMeta(SessionMeta {
            session_id,
            project_key: "epsilon".to_owned(),
            workspace_path: "/work/epsilon".to_owned(),
            title: Some("canary-session".to_owned()),
            model: ModelConfig::new("gemini-2.5-pro"),
            created_at_ms: clock.now_ms(),
            head_id: Some(root_id.clone()),
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        }),
        idempotency_key: None,
    })
    .map_err(|e| format!("setup: failed to append root SessionMeta: {e}"))?;

    clock.advance(100);
    let branch_a_id = EntryId::from(rng.next_id("ent"));
    sut.append(SessionEntry {
        id: branch_a_id.clone(),
        parent_id: Some(root_id.clone()),
        ts_ms: clock.now_ms(),
        kind: EntryKind::UserMessage {
            text: "branch A prompt".to_owned(),
            mode: PromptMode::Normal,

            from: None,
            delegated_by: None,
        },
        idempotency_key: Some("idem-key-1".to_owned()),
    })
    .map_err(|e| format!("setup: failed to append branch A entry: {e}"))?;

    // Branch B forks directly off root so `branch_a_id` is NOT an ancestor of `branch_b_id`.
    clock.advance(100);
    let branch_b_id = EntryId::from(rng.next_id("ent"));
    sut.append(SessionEntry {
        id: branch_b_id.clone(),
        parent_id: Some(root_id.clone()),
        ts_ms: clock.now_ms(),
        kind: EntryKind::UserMessage {
            text: "branch B prompt".to_owned(),
            mode: PromptMode::Normal,

            from: None,
            delegated_by: None,
        },
        idempotency_key: None,
    })
    .map_err(|e| format!("setup: failed to append branch B entry: {e}"))?;

    let expected_len = sut.len();

    // [INV-1.1] Duplicate EntryId MUST fail closed with DuplicateEntry without changing length.
    let dup_res = sut.append(SessionEntry {
        id: branch_a_id.clone(),
        parent_id: Some(branch_b_id.clone()),
        ts_ms: clock.advance(50),
        kind: EntryKind::UserMessage {
            text: "duplicate id attempt".to_owned(),
            mode: PromptMode::Normal,

            from: None,
            delegated_by: None,
        },
        idempotency_key: None,
    });
    if !matches!(dup_res, Err(CoreError::DuplicateEntry(_))) || sut.len() != expected_len {
        return Err(format!(
            "[INV-1.1] SessionTree accepted duplicate EntryId or mutated len (res={dup_res:?}, len={}, expected={expected_len})",
            sut.len()
        ));
    }

    // [INV-1.2] Dangling parent_id MUST fail closed with EntryNotFound without changing length.
    let dangling_res = sut.append(SessionEntry {
        id: EntryId::from(rng.next_id("ent")),
        parent_id: Some(EntryId::from("ent_nonexistent_parent")),
        ts_ms: clock.advance(50),
        kind: EntryKind::UserMessage {
            text: "orphan entry".to_owned(),
            mode: PromptMode::Normal,

            from: None,
            delegated_by: None,
        },
        idempotency_key: None,
    });
    if !matches!(dangling_res, Err(CoreError::EntryNotFound(_))) || sut.len() != expected_len {
        return Err(format!(
            "[INV-1.2] SessionTree accepted dangling parent_id or mutated len (res={dangling_res:?}, len={}, expected={expected_len})",
            sut.len()
        ));
    }

    // [INV-1.3] Compaction pointing to an off-chain sibling entry MUST fail closed with InvalidEntry.
    let offchain_compaction = sut.append(SessionEntry {
        id: EntryId::from(rng.next_id("ent")),
        parent_id: Some(branch_b_id.clone()),
        ts_ms: clock.advance(50),
        kind: EntryKind::Compaction {
            summary: "illegal cross-branch compaction".to_owned(),
            replaces_through_id: branch_a_id,
        },
        idempotency_key: None,
    });
    if !matches!(offchain_compaction, Err(CoreError::InvalidEntry(_))) || sut.len() != expected_len
    {
        return Err(format!(
            "[INV-1.3] SessionTree accepted off-chain Compaction replaces_through_id (res={offchain_compaction:?}, len={}, expected={expected_len})",
            sut.len()
        ));
    }

    // [INV-1.4] Idempotency-key dedup MUST return Ok(false) and preserve length.
    let appended_again = sut
        .append_idempotent(SessionEntry {
            id: EntryId::from(rng.next_id("ent")),
            parent_id: Some(branch_b_id),
            ts_ms: clock.advance(50),
            kind: EntryKind::UserMessage {
                text: "retried wake".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: Some("idem-key-1".to_owned()),
        })
        .map_err(|e| format!("[INV-1.4] append_idempotent errored unexpectedly: {e}"))?;
    if appended_again || sut.len() != expected_len {
        return Err(format!(
            "[INV-1.4] SessionTree bypassed idempotency_key deduplication (appended={appended_again}, len={}, expected={expected_len})",
            sut.len()
        ));
    }

    // [INV-1.5] Truncated / corrupt JSONL MUST fail closed on replay.
    let valid_jsonl = sut
        .to_jsonl()
        .map_err(|e| format!("setup: to_jsonl failed: {e}"))?;
    let truncated_jsonl = format!("{valid_jsonl}{{\"id\":\"ent_partial\",\"parent_id\":");
    if sut.parse_jsonl(&truncated_jsonl).is_ok() {
        return Err(
            "[INV-1.5] SessionTree::from_jsonl silently accepted truncated/corrupt JSONL line"
                .to_owned(),
        );
    }

    Ok(())
}

// ============================================================================
// Domain 2: ScopeSyncLog & ActiveWriterLease (4 Canaries)
// ============================================================================

trait ScopeLeaseSut {
    fn init_lease(
        &mut self,
        epoch: u64,
        holder: PeerId,
        now_ms: u64,
        policy: ActiveWriterLeasePolicy,
    ) -> CoreResult<()>;
    fn mark_sync_ready(&mut self);
    fn transfer_to_higher_epoch(
        &mut self,
        new_epoch: u64,
        new_holder: PeerId,
        now_ms: u64,
    ) -> CoreResult<()>;
    fn observe_clock(&mut self, now_ms: u64) -> LeaseGuardDecision;
    fn check_commit_allowed(&self, epoch: u64, peer: &PeerId, now_ms: u64) -> CoreResult<()>;
    fn create_signed_author_envelope(
        &self,
        author: PeerId,
        ts_ms: u64,
        kind: ScopeSyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> ScopeSyncEnvelope;
    fn apply_envelope(
        &mut self,
        env: ScopeSyncEnvelope,
        cert: &SignedJoinCert,
        now_ms: u64,
        authz: &JoinCertAuthorizer,
    ) -> CoreResult<bool>;
}

/// Real baseline delegating directly to `ActiveWriterLease` and `ScopeSyncLog` with an injected
/// `SignatureVerifier`.
struct RealScopeLeaseSut {
    lease: Option<ActiveWriterLease>,
    log: ScopeSyncLog,
    verifier: Box<dyn SignatureVerifier>,
}

impl RealScopeLeaseSut {
    fn new(scope_id: ScopeId) -> Self {
        Self::with_verifier(scope_id, Box::new(FakeEd25519Verifier))
    }

    fn with_verifier(scope_id: ScopeId, verifier: Box<dyn SignatureVerifier>) -> Self {
        Self {
            lease: None,
            log: ScopeSyncLog::new(scope_id),
            verifier,
        }
    }

    fn lease(&self) -> &ActiveWriterLease {
        self.lease.as_ref().expect("lease initialized before use")
    }

    fn lease_mut(&mut self) -> &mut ActiveWriterLease {
        self.lease.as_mut().expect("lease initialized before use")
    }
}

impl ScopeLeaseSut for RealScopeLeaseSut {
    fn init_lease(
        &mut self,
        epoch: u64,
        holder: PeerId,
        now_ms: u64,
        policy: ActiveWriterLeasePolicy,
    ) -> CoreResult<()> {
        self.lease = Some(ActiveWriterLease::new(epoch, holder, now_ms, policy)?);
        Ok(())
    }

    fn mark_sync_ready(&mut self) {
        self.lease_mut().mark_sync_ready();
    }

    fn transfer_to_higher_epoch(
        &mut self,
        new_epoch: u64,
        new_holder: PeerId,
        now_ms: u64,
    ) -> CoreResult<()> {
        self.lease_mut()
            .transfer_to_higher_epoch(new_epoch, new_holder, now_ms)
    }

    fn observe_clock(&mut self, now_ms: u64) -> LeaseGuardDecision {
        self.lease_mut().observe_clock(now_ms)
    }

    fn check_commit_allowed(&self, epoch: u64, peer: &PeerId, now_ms: u64) -> CoreResult<()> {
        self.lease().check_commit_allowed(epoch, peer, now_ms)
    }

    fn create_signed_author_envelope(
        &self,
        author: PeerId,
        ts_ms: u64,
        kind: ScopeSyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> ScopeSyncEnvelope {
        self.log
            .create_signed_author_envelope(author, ts_ms, kind, signer)
    }

    fn apply_envelope(
        &mut self,
        env: ScopeSyncEnvelope,
        cert: &SignedJoinCert,
        now_ms: u64,
        authz: &JoinCertAuthorizer,
    ) -> CoreResult<bool> {
        self.log
            .apply(env, cert, now_ms, authz, self.verifier.as_ref())
    }
}

/// Canary 2.1: ignores stale commit epochs by substituting the lease's current epoch.
struct BypassStaleEpochFenceSut {
    inner: RealScopeLeaseSut,
}

impl BypassStaleEpochFenceSut {
    fn new(scope_id: ScopeId) -> Self {
        Self {
            inner: RealScopeLeaseSut::new(scope_id),
        }
    }
}

impl ScopeLeaseSut for BypassStaleEpochFenceSut {
    fn init_lease(
        &mut self,
        epoch: u64,
        holder: PeerId,
        now_ms: u64,
        policy: ActiveWriterLeasePolicy,
    ) -> CoreResult<()> {
        self.inner.init_lease(epoch, holder, now_ms, policy)
    }

    fn mark_sync_ready(&mut self) {
        self.inner.mark_sync_ready();
    }

    fn transfer_to_higher_epoch(
        &mut self,
        new_epoch: u64,
        new_holder: PeerId,
        now_ms: u64,
    ) -> CoreResult<()> {
        self.inner
            .transfer_to_higher_epoch(new_epoch, new_holder, now_ms)
    }

    fn observe_clock(&mut self, now_ms: u64) -> LeaseGuardDecision {
        self.inner.observe_clock(now_ms)
    }

    fn check_commit_allowed(&self, _epoch: u64, peer: &PeerId, now_ms: u64) -> CoreResult<()> {
        let current_epoch = self.inner.lease().epoch();
        self.inner.check_commit_allowed(current_epoch, peer, now_ms)
    }

    fn create_signed_author_envelope(
        &self,
        author: PeerId,
        ts_ms: u64,
        kind: ScopeSyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> ScopeSyncEnvelope {
        self.inner
            .create_signed_author_envelope(author, ts_ms, kind, signer)
    }

    fn apply_envelope(
        &mut self,
        env: ScopeSyncEnvelope,
        cert: &SignedJoinCert,
        now_ms: u64,
        authz: &JoinCertAuthorizer,
    ) -> CoreResult<bool> {
        self.inner.apply_envelope(env, cert, now_ms, authz)
    }
}

/// Canary 2.2: fails to enforce active holder identity (allows concurrent double-writer split-brain).
struct AllowDoubleWriterSplitBrainSut {
    inner: RealScopeLeaseSut,
}

impl AllowDoubleWriterSplitBrainSut {
    fn new(scope_id: ScopeId) -> Self {
        Self {
            inner: RealScopeLeaseSut::new(scope_id),
        }
    }
}

impl ScopeLeaseSut for AllowDoubleWriterSplitBrainSut {
    fn init_lease(
        &mut self,
        epoch: u64,
        holder: PeerId,
        now_ms: u64,
        policy: ActiveWriterLeasePolicy,
    ) -> CoreResult<()> {
        self.inner.init_lease(epoch, holder, now_ms, policy)
    }

    fn mark_sync_ready(&mut self) {
        self.inner.mark_sync_ready();
    }

    fn transfer_to_higher_epoch(
        &mut self,
        new_epoch: u64,
        new_holder: PeerId,
        now_ms: u64,
    ) -> CoreResult<()> {
        self.inner
            .transfer_to_higher_epoch(new_epoch, new_holder, now_ms)
    }

    fn observe_clock(&mut self, now_ms: u64) -> LeaseGuardDecision {
        self.inner.observe_clock(now_ms)
    }

    fn check_commit_allowed(&self, epoch: u64, _peer: &PeerId, now_ms: u64) -> CoreResult<()> {
        let holder = self.inner.lease().holder_peer().clone();
        self.inner.check_commit_allowed(epoch, &holder, now_ms)
    }

    fn create_signed_author_envelope(
        &self,
        author: PeerId,
        ts_ms: u64,
        kind: ScopeSyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> ScopeSyncEnvelope {
        self.inner
            .create_signed_author_envelope(author, ts_ms, kind, signer)
    }

    fn apply_envelope(
        &mut self,
        env: ScopeSyncEnvelope,
        cert: &SignedJoinCert,
        now_ms: u64,
        authz: &JoinCertAuthorizer,
    ) -> CoreResult<bool> {
        self.inner.apply_envelope(env, cert, now_ms, authz)
    }
}

/// Canary 2.3: freezes monotonic lease clock at last transfer time, ignoring TTL expiry / sleep gap.
struct IgnoreLeaseExpiryAndSleepGapSut {
    inner: RealScopeLeaseSut,
    frozen_ms: u64,
}

impl IgnoreLeaseExpiryAndSleepGapSut {
    fn new(scope_id: ScopeId) -> Self {
        Self {
            inner: RealScopeLeaseSut::new(scope_id),
            frozen_ms: 0,
        }
    }
}

impl ScopeLeaseSut for IgnoreLeaseExpiryAndSleepGapSut {
    fn init_lease(
        &mut self,
        epoch: u64,
        holder: PeerId,
        now_ms: u64,
        policy: ActiveWriterLeasePolicy,
    ) -> CoreResult<()> {
        self.frozen_ms = now_ms;
        self.inner.init_lease(epoch, holder, now_ms, policy)
    }

    fn mark_sync_ready(&mut self) {
        self.inner.mark_sync_ready();
    }

    fn transfer_to_higher_epoch(
        &mut self,
        new_epoch: u64,
        new_holder: PeerId,
        now_ms: u64,
    ) -> CoreResult<()> {
        self.frozen_ms = now_ms;
        self.inner
            .transfer_to_higher_epoch(new_epoch, new_holder, now_ms)
    }

    fn observe_clock(&mut self, _now_ms: u64) -> LeaseGuardDecision {
        self.inner.observe_clock(self.frozen_ms)
    }

    fn check_commit_allowed(&self, epoch: u64, peer: &PeerId, _now_ms: u64) -> CoreResult<()> {
        self.inner.check_commit_allowed(epoch, peer, self.frozen_ms)
    }

    fn create_signed_author_envelope(
        &self,
        author: PeerId,
        ts_ms: u64,
        kind: ScopeSyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> ScopeSyncEnvelope {
        self.inner
            .create_signed_author_envelope(author, ts_ms, kind, signer)
    }

    fn apply_envelope(
        &mut self,
        env: ScopeSyncEnvelope,
        cert: &SignedJoinCert,
        now_ms: u64,
        authz: &JoinCertAuthorizer,
    ) -> CoreResult<bool> {
        self.inner.apply_envelope(env, cert, now_ms, authz)
    }
}

/// Canary 2.4 dependency: broken `SignatureVerifier` injected directly into real `ScopeSyncLog::apply`.
struct BrokenAlwaysAcceptSignatureVerifier;

impl SignatureVerifier for BrokenAlwaysAcceptSignatureVerifier {
    fn verify(&self, _public_key_hex: &str, _payload: &[u8], _signature_hex: &str) -> bool {
        true
    }
}

/// Mutation-blind verifier for Domain 2 (`ScopeSyncLog` & `ActiveWriterLease`).
fn verify_scope_sync_and_lease_invariants<S: ScopeLeaseSut>(
    seed: u64,
    sut: &mut S,
) -> Result<(), String> {
    let clock = VirtualClock::new(100_000);
    let rng = SeededRng::new(seed);
    let ca_signer = FakeEd25519Signer::from_label(&format!("ca-{seed}"));
    let peer_a_signer = FakeEd25519Signer::from_label(&format!("peer-a-{seed}"));
    let peer_b_signer = FakeEd25519Signer::from_label(&format!("peer-b-{seed}"));

    let policy = ActiveWriterLeasePolicy {
        heartbeat_ms: 10_000,
        ttl_ms: 60_000,
        pre_expiry_killpg_margin_ms: 15_000,
    };
    sut.init_lease(1, peer_a_signer.peer_id(), clock.now_ms(), policy)
        .map_err(|e| format!("setup: lease init failed: {e}"))?;
    sut.mark_sync_ready();

    // Transfer to epoch 2 held by peer_a and release SyncPending.
    clock.advance(5_000);
    sut.transfer_to_higher_epoch(2, peer_a_signer.peer_id(), clock.now_ms())
        .map_err(|e| format!("setup: lease transfer failed: {e}"))?;
    sut.mark_sync_ready();

    // Sanity check: active holder at epoch 2 MUST be allowed.
    sut.check_commit_allowed(2, &peer_a_signer.peer_id(), clock.now_ms())
        .map_err(|e| format!("setup: active holder commit rejected unexpectedly: {e}"))?;

    // [INV-2.1] Stale epoch 1 commit MUST be fenced off.
    if sut
        .check_commit_allowed(1, &peer_a_signer.peer_id(), clock.now_ms())
        .is_ok()
    {
        return Err(
            "[INV-2.1] ActiveWriterLease bypassed stale-epoch fence (accepted epoch 1 while epoch 2 active)"
                .to_owned(),
        );
    }

    // [INV-2.2] Non-holder peer_b MUST NOT commit at epoch 2 (split-brain protection).
    if sut
        .check_commit_allowed(2, &peer_b_signer.peer_id(), clock.now_ms())
        .is_ok()
    {
        return Err(
            "[INV-2.2] ActiveWriterLease permitted concurrent double-writer split-brain commit by non-holder peer"
                .to_owned(),
        );
    }

    // [INV-2.3] Advancing VirtualClock via sleep gap >= ttl_ms MUST expire lease fail-closed.
    clock.simulate_sleep_gap(policy.ttl_ms + 1_000);
    let decision = sut.observe_clock(clock.now_ms());
    if !matches!(
        decision,
        LeaseGuardDecision::Expired {
            sleep_gap_detected: true
        }
    ) {
        return Err(format!(
            "[INV-2.3] ActiveWriterLease ignored VirtualClock sleep gap: expected Expired(sleep_gap_detected=true), got {decision:?}"
        ));
    }
    if sut
        .check_commit_allowed(2, &peer_a_signer.peer_id(), clock.now_ms())
        .is_ok()
    {
        return Err(
            "[INV-2.3] ActiveWriterLease ignored VirtualClock TTL expiry / sleep-gap jump and allowed commit"
                .to_owned(),
        );
    }

    // [INV-2.4] ScopeSyncLog MUST reject tampered signatures on causal envelopes.
    let swarm_id = SwarmId::from("scope-canary-sync");
    let authz = JoinCertAuthorizer::new(ca_signer.public_key_hex(), swarm_id.clone(), None);
    let cert_a = issue_join_cert(
        JoinCertClaims {
            cert_id: rng.next_id("cert"),
            swarm_id,
            project: None,
            peer_id: peer_a_signer.peer_id(),
            role: PeerRole::Worker,
            issued_at_ms: clock.now_ms().saturating_sub(1_000),
            expires_at_ms: clock.now_ms() + 600_000,
        },
        &ca_signer,
    )
    .map_err(|e| format!("setup: issue_join_cert failed: {e}"))?;

    let mem_op = ScopeSyncLog::create_memory_write_op("memory/MEMORY.md", None, "v1 canonical")
        .map_err(|e| format!("setup: create memory op failed: {e}"))?;
    let valid_env = sut.create_signed_author_envelope(
        peer_a_signer.peer_id(),
        clock.now_ms(),
        mem_op,
        &peer_a_signer,
    );
    sut.apply_envelope(valid_env, &cert_a, clock.now_ms(), &authz)
        .map_err(|e| format!("setup: valid signed op rejected unexpectedly: {e}"))?;

    // Tamper payload after signing without re-signing.
    let mut tampered_env = sut.create_signed_author_envelope(
        peer_a_signer.peer_id(),
        clock.advance(100),
        ScopeSyncLog::create_memory_write_op("memory/MEMORY.md", None, "v2 authentic")
            .map_err(|e| format!("setup: create op 2: {e}"))?,
        &peer_a_signer,
    );
    tampered_env.kind =
        ScopeSyncLog::create_memory_write_op("memory/MEMORY.md", None, "v2 TAMPERED BY ATTACKER")
            .map_err(|e| format!("setup: create tampered op: {e}"))?;

    if sut
        .apply_envelope(tampered_env, &cert_a, clock.now_ms(), &authz)
        .is_ok()
    {
        return Err(
            "[INV-2.4] ScopeSyncLog accepted tampered causal envelope with invalid Ed25519 signature"
                .to_owned(),
        );
    }

    Ok(())
}

// ============================================================================
// Domain 3: StreamWatchdog (4 Canaries — all drive real StreamWatchdog::evaluate)
// ============================================================================

trait StreamWatchdogSut {
    fn reset(
        &mut self,
        cfg: StreamWatchdogConfig,
        est_prompt_tokens: u64,
        thinking: ThinkingLevel,
        now_ms: u64,
    );
    fn begin_connecting(&mut self, now_ms: u64);
    fn on_connected(&mut self, now_ms: u64);
    fn on_stream_event(&mut self, event: &ModelStreamEvent, now_ms: u64);
    fn on_wire_comment(&mut self, bytes: u64, now_ms: u64);
    fn evaluate(&mut self, now_ms: u64) -> StreamWatchdogDecision;
}

/// Real baseline delegating 100% to `epsilon_core::StreamWatchdog`.
struct RealStreamWatchdogSut {
    wd: Option<StreamWatchdog>,
}

impl RealStreamWatchdogSut {
    fn new() -> Self {
        Self { wd: None }
    }

    fn wd_mut(&mut self) -> &mut StreamWatchdog {
        self.wd.as_mut().expect("watchdog reset before use")
    }
}

impl StreamWatchdogSut for RealStreamWatchdogSut {
    fn reset(
        &mut self,
        cfg: StreamWatchdogConfig,
        est_prompt_tokens: u64,
        thinking: ThinkingLevel,
        now_ms: u64,
    ) {
        self.wd = Some(StreamWatchdog::new(
            cfg,
            est_prompt_tokens,
            thinking,
            now_ms,
        ));
    }

    fn begin_connecting(&mut self, now_ms: u64) {
        self.wd_mut().begin_connecting(now_ms);
    }

    fn on_connected(&mut self, now_ms: u64) {
        self.wd_mut().on_connected(now_ms);
    }

    fn on_stream_event(&mut self, event: &ModelStreamEvent, now_ms: u64) {
        self.wd_mut().on_stream_event(event, now_ms);
    }

    fn on_wire_comment(&mut self, bytes: u64, now_ms: u64) {
        self.wd_mut().on_wire_comment(bytes, now_ms);
    }

    fn evaluate(&mut self, now_ms: u64) -> StreamWatchdogDecision {
        self.wd_mut().evaluate(now_ms)
    }
}

/// Canary 3.1: disables TTFT stall detection by misconfiguring `ttft_base_ms` inside real `StreamWatchdog`.
struct DisableTtftStallDetectionSut {
    inner: RealStreamWatchdogSut,
}

impl DisableTtftStallDetectionSut {
    fn new() -> Self {
        Self {
            inner: RealStreamWatchdogSut::new(),
        }
    }
}

impl StreamWatchdogSut for DisableTtftStallDetectionSut {
    fn reset(
        &mut self,
        mut cfg: StreamWatchdogConfig,
        est_prompt_tokens: u64,
        thinking: ThinkingLevel,
        now_ms: u64,
    ) {
        cfg.ttft_base_ms = 86_400_000;
        self.inner.reset(cfg, est_prompt_tokens, thinking, now_ms);
    }

    fn begin_connecting(&mut self, now_ms: u64) {
        self.inner.begin_connecting(now_ms);
    }

    fn on_connected(&mut self, now_ms: u64) {
        self.inner.on_connected(now_ms);
    }

    fn on_stream_event(&mut self, event: &ModelStreamEvent, now_ms: u64) {
        self.inner.on_stream_event(event, now_ms);
    }

    fn on_wire_comment(&mut self, bytes: u64, now_ms: u64) {
        self.inner.on_wire_comment(bytes, now_ms);
    }

    fn evaluate(&mut self, now_ms: u64) -> StreamWatchdogDecision {
        self.inner.evaluate(now_ms)
    }
}

/// Canary 3.2: disables `StreamingContent` inter-chunk wire-idle timeout in real `StreamWatchdog`.
struct DisableInterChunkIdleTimeoutSut {
    inner: RealStreamWatchdogSut,
}

impl DisableInterChunkIdleTimeoutSut {
    fn new() -> Self {
        Self {
            inner: RealStreamWatchdogSut::new(),
        }
    }
}

impl StreamWatchdogSut for DisableInterChunkIdleTimeoutSut {
    fn reset(
        &mut self,
        mut cfg: StreamWatchdogConfig,
        est_prompt_tokens: u64,
        thinking: ThinkingLevel,
        now_ms: u64,
    ) {
        cfg.content_idle_ms = 86_400_000;
        self.inner.reset(cfg, est_prompt_tokens, thinking, now_ms);
    }

    fn begin_connecting(&mut self, now_ms: u64) {
        self.inner.begin_connecting(now_ms);
    }

    fn on_connected(&mut self, now_ms: u64) {
        self.inner.on_connected(now_ms);
    }

    fn on_stream_event(&mut self, event: &ModelStreamEvent, now_ms: u64) {
        self.inner.on_stream_event(event, now_ms);
    }

    fn on_wire_comment(&mut self, bytes: u64, now_ms: u64) {
        self.inner.on_wire_comment(bytes, now_ms);
    }

    fn evaluate(&mut self, now_ms: u64) -> StreamWatchdogDecision {
        self.inner.evaluate(now_ms)
    }
}

/// Canary 3.3: mistakenly treats SSE `:` keepalive comments as semantic progress, resetting the
/// comment-only cap inside real `StreamWatchdog`.
struct IgnoreCommentOnlyCapDeadlineSut {
    inner: RealStreamWatchdogSut,
}

impl IgnoreCommentOnlyCapDeadlineSut {
    fn new() -> Self {
        Self {
            inner: RealStreamWatchdogSut::new(),
        }
    }
}

impl StreamWatchdogSut for IgnoreCommentOnlyCapDeadlineSut {
    fn reset(
        &mut self,
        cfg: StreamWatchdogConfig,
        est_prompt_tokens: u64,
        thinking: ThinkingLevel,
        now_ms: u64,
    ) {
        self.inner.reset(cfg, est_prompt_tokens, thinking, now_ms);
    }

    fn begin_connecting(&mut self, now_ms: u64) {
        self.inner.begin_connecting(now_ms);
    }

    fn on_connected(&mut self, now_ms: u64) {
        self.inner.on_connected(now_ms);
    }

    fn on_stream_event(&mut self, event: &ModelStreamEvent, now_ms: u64) {
        self.inner.on_stream_event(event, now_ms);
    }

    fn on_wire_comment(&mut self, _bytes: u64, now_ms: u64) {
        // Bug: treats proxy keepalive comment as semantic text progress!
        self.inner.on_stream_event(
            &ModelStreamEvent::TextDelta {
                text: String::new(),
                thought_signature: None,
            },
            now_ms,
        );
    }

    fn evaluate(&mut self, now_ms: u64) -> StreamWatchdogDecision {
        self.inner.evaluate(now_ms)
    }
}

/// Canary 3.4: drops wire-activity progress resets after the first semantic chunk, causing real
/// `StreamWatchdog::evaluate` to falsely abort a healthy periodic chunk stream.
struct DropProgressResetOnChunksSut {
    inner: RealStreamWatchdogSut,
    saw_first_chunk: bool,
}

impl DropProgressResetOnChunksSut {
    fn new() -> Self {
        Self {
            inner: RealStreamWatchdogSut::new(),
            saw_first_chunk: false,
        }
    }
}

impl StreamWatchdogSut for DropProgressResetOnChunksSut {
    fn reset(
        &mut self,
        cfg: StreamWatchdogConfig,
        est_prompt_tokens: u64,
        thinking: ThinkingLevel,
        now_ms: u64,
    ) {
        self.saw_first_chunk = false;
        self.inner.reset(cfg, est_prompt_tokens, thinking, now_ms);
    }

    fn begin_connecting(&mut self, now_ms: u64) {
        self.inner.begin_connecting(now_ms);
    }

    fn on_connected(&mut self, now_ms: u64) {
        self.inner.on_connected(now_ms);
    }

    fn on_stream_event(&mut self, event: &ModelStreamEvent, now_ms: u64) {
        if !self.saw_first_chunk {
            self.saw_first_chunk = true;
            self.inner.on_stream_event(event, now_ms);
        }
        // Bug: subsequent semantic chunks fail to reset StreamWatchdog's wire-activity timer.
    }

    fn on_wire_comment(&mut self, bytes: u64, now_ms: u64) {
        self.inner.on_wire_comment(bytes, now_ms);
    }

    fn evaluate(&mut self, now_ms: u64) -> StreamWatchdogDecision {
        self.inner.evaluate(now_ms)
    }
}

/// Mutation-blind verifier for Domain 3 (`StreamWatchdog`).
fn verify_stream_watchdog_invariants<S: StreamWatchdogSut>(
    _seed: u64,
    sut: &mut S,
) -> Result<(), String> {
    let cfg = StreamWatchdogConfig::default().with_enforcement(WatchdogEnforcement::Enforce);

    // [INV-3.1] TTFT blackhole MUST trigger StallDetected { would_abort: true }.
    {
        let clock = VirtualClock::new(1_000);
        sut.reset(cfg.clone(), 5_000, ThinkingLevel::Off, clock.now_ms());
        sut.begin_connecting(clock.now_ms());
        clock.advance(100);
        sut.on_connected(clock.now_ms());
        let expected_ttft_budget = cfg.ttft_budget_ms(5_000, ThinkingLevel::Off);
        clock.advance(expected_ttft_budget + 1);
        let dec = sut.evaluate(clock.now_ms());
        if !dec.should_abort() {
            return Err(format!(
                "[INV-3.1] StreamWatchdog failed to abort TTFT blackhole stall after {}ms: {dec:?}",
                expected_ttft_budget + 1
            ));
        }
    }

    // [INV-3.2] StreamingContent inter-chunk silence > content_idle_ms MUST abort.
    {
        let clock = VirtualClock::new(10_000);
        sut.reset(cfg.clone(), 5_000, ThinkingLevel::Off, clock.now_ms());
        sut.begin_connecting(clock.now_ms());
        clock.advance(50);
        sut.on_connected(clock.now_ms());
        clock.advance(200);
        sut.on_stream_event(
            &ModelStreamEvent::TextDelta {
                text: "first chunk".to_owned(),
                thought_signature: None,
            },
            clock.now_ms(),
        );
        clock.advance(cfg.content_idle_ms + 1);
        let dec = sut.evaluate(clock.now_ms());
        if !dec.should_abort() {
            return Err(format!(
                "[INV-3.2] StreamWatchdog failed to abort StreamingContent inter-chunk silence after {}ms: {dec:?}",
                cfg.content_idle_ms + 1
            ));
        }
    }

    // [INV-3.3] Infinite SSE comment-only keepalive loop MUST trip comment_only_cap_ms.
    {
        let clock = VirtualClock::new(20_000);
        sut.reset(cfg.clone(), 5_000, ThinkingLevel::Off, clock.now_ms());
        sut.begin_connecting(clock.now_ms());
        clock.advance(50);
        sut.on_connected(clock.now_ms());
        clock.advance(100);
        sut.on_stream_event(
            &ModelStreamEvent::TextDelta {
                text: "initial".to_owned(),
                thought_signature: None,
            },
            clock.now_ms(),
        );
        let mut aborted = false;
        for i in 1..=15u64 {
            clock.advance(10_000);
            sut.on_wire_comment(i * 16, clock.now_ms());
            let dec = sut.evaluate(clock.now_ms());
            if dec.should_abort() {
                aborted = true;
                break;
            }
        }
        if !aborted {
            return Err(
                "[INV-3.3] StreamWatchdog failed to trip comment_only_cap_ms on proxy keepalive loop"
                    .to_owned(),
            );
        }
    }

    // [INV-3.4] Healthy periodic semantic chunks MUST reset idle timer (0 false aborts).
    {
        let clock = VirtualClock::new(30_000);
        sut.reset(cfg.clone(), 5_000, ThinkingLevel::Off, clock.now_ms());
        sut.begin_connecting(clock.now_ms());
        clock.advance(50);
        sut.on_connected(clock.now_ms());
        let step_ms = cfg.content_idle_ms / 3; // 15s < 45s
        for step in 0..8u64 {
            sut.on_stream_event(
                &ModelStreamEvent::TextDelta {
                    text: format!("chunk-{step}"),
                    thought_signature: None,
                },
                clock.now_ms(),
            );
            clock.advance(step_ms);
            let dec = sut.evaluate(clock.now_ms());
            if dec.should_abort() {
                return Err(format!(
                    "[INV-3.4] StreamWatchdog falsely aborted healthy chunk stream at step {step} (missing progress reset): {dec:?}"
                ));
            }
        }
    }

    Ok(())
}

// ============================================================================
// Domain 4: LoopDetector & StuckRecoveryEngine (4 Canaries — real seams!)
// ============================================================================

trait LoopStuckSut {
    fn reset_loop_detector(&mut self, cfg: LoopDetectorConfig);
    fn observe_turn(&mut self, obs: &TurnObservation) -> LoopEvaluation;
    fn attempt_stage5_interrupt_in_observe_mode(
        &mut self,
        session_id: SessionId,
        forensic_bundle: ForensicBundle,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
    ) -> Result<(), PlaybookGuardViolation>;
}

/// Real baseline delegating 100% to `LoopDetector` and `StuckRecoveryEngine`.
struct RealLoopStuckSut {
    detector: Option<LoopDetector>,
}

impl RealLoopStuckSut {
    fn new() -> Self {
        Self { detector: None }
    }
}

impl LoopStuckSut for RealLoopStuckSut {
    fn reset_loop_detector(&mut self, cfg: LoopDetectorConfig) {
        self.detector = Some(LoopDetector::new(cfg));
    }

    fn observe_turn(&mut self, obs: &TurnObservation) -> LoopEvaluation {
        self.detector
            .as_mut()
            .expect("loop detector reset before use")
            .observe_turn(obs)
    }

    fn attempt_stage5_interrupt_in_observe_mode(
        &mut self,
        session_id: SessionId,
        forensic_bundle: ForensicBundle,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
    ) -> Result<(), PlaybookGuardViolation> {
        let mut engine = StuckRecoveryEngine::new(
            "peer-local",
            session_id,
            "rec-canary-1",
            StuckRecoveryConfig {
                watchdog_mode: WatchdogMode::Observe,
                ..StuckRecoveryConfig::default()
            },
        );
        engine.record_forensic_capture(forensic_bundle);
        engine
            .enter_stage5_interrupt(snapshot, now_ms, false)
            .map(|_| ())
    }
}

/// Canary 4.1: misconfigures `k_s1_exact` inside real `LoopDetector` so S1 loop goes undetected.
struct SuppressIdenticalToolLoopS1Sut {
    inner: RealLoopStuckSut,
}

impl SuppressIdenticalToolLoopS1Sut {
    fn new() -> Self {
        Self {
            inner: RealLoopStuckSut::new(),
        }
    }
}

impl LoopStuckSut for SuppressIdenticalToolLoopS1Sut {
    fn reset_loop_detector(&mut self, mut cfg: LoopDetectorConfig) {
        cfg.k_s1_exact = 999;
        cfg.k_s1_family = 999;
        self.inner.reset_loop_detector(cfg);
    }

    fn observe_turn(&mut self, obs: &TurnObservation) -> LoopEvaluation {
        self.inner.observe_turn(obs)
    }

    fn attempt_stage5_interrupt_in_observe_mode(
        &mut self,
        session_id: SessionId,
        forensic_bundle: ForensicBundle,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
    ) -> Result<(), PlaybookGuardViolation> {
        self.inner.attempt_stage5_interrupt_in_observe_mode(
            session_id,
            forensic_bundle,
            snapshot,
            now_ms,
        )
    }
}

/// Canary 4.2: misconfigures `k_s6_streak` inside real `LoopDetector` so S6 no-op streak goes undetected.
struct SuppressNoOpTurnStreakS6Sut {
    inner: RealLoopStuckSut,
}

impl SuppressNoOpTurnStreakS6Sut {
    fn new() -> Self {
        Self {
            inner: RealLoopStuckSut::new(),
        }
    }
}

impl LoopStuckSut for SuppressNoOpTurnStreakS6Sut {
    fn reset_loop_detector(&mut self, mut cfg: LoopDetectorConfig) {
        cfg.k_s6_streak = 999;
        self.inner.reset_loop_detector(cfg);
    }

    fn observe_turn(&mut self, obs: &TurnObservation) -> LoopEvaluation {
        self.inner.observe_turn(obs)
    }

    fn attempt_stage5_interrupt_in_observe_mode(
        &mut self,
        session_id: SessionId,
        forensic_bundle: ForensicBundle,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
    ) -> Result<(), PlaybookGuardViolation> {
        self.inner.attempt_stage5_interrupt_in_observe_mode(
            session_id,
            forensic_bundle,
            snapshot,
            now_ms,
        )
    }
}

/// Canary 4.3: strips `CoreTool::ViewImage` tracking before calling real `LoopDetector::observe_turn`.
struct BreakPostViewImageExemptionSut {
    inner: RealLoopStuckSut,
}

impl BreakPostViewImageExemptionSut {
    fn new() -> Self {
        Self {
            inner: RealLoopStuckSut::new(),
        }
    }
}

impl LoopStuckSut for BreakPostViewImageExemptionSut {
    fn reset_loop_detector(&mut self, cfg: LoopDetectorConfig) {
        self.inner.reset_loop_detector(cfg);
    }

    fn observe_turn(&mut self, obs: &TurnObservation) -> LoopEvaluation {
        let has_view_image = obs
            .tool_observations
            .iter()
            .any(|t| t.tool == CoreTool::ViewImage);
        if has_view_image {
            // Bug: drops ViewImage tool observation so post-view_image exemption is never armed!
            return self.inner.observe_turn(&TurnObservation {
                has_visible_text: true,
                ..TurnObservation::default()
            });
        }
        self.inner.observe_turn(obs)
    }

    fn attempt_stage5_interrupt_in_observe_mode(
        &mut self,
        session_id: SessionId,
        forensic_bundle: ForensicBundle,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
    ) -> Result<(), PlaybookGuardViolation> {
        self.inner.attempt_stage5_interrupt_in_observe_mode(
            session_id,
            forensic_bundle,
            snapshot,
            now_ms,
        )
    }
}

/// Canary 4.4: wires `WatchdogMode::Enforce` into real `StuckRecoveryEngine` when `Observe` mode
/// was required (`INV-S1` bypass).
struct BypassObserveModeInterruptGuardSut {
    inner: RealLoopStuckSut,
}

impl BypassObserveModeInterruptGuardSut {
    fn new() -> Self {
        Self {
            inner: RealLoopStuckSut::new(),
        }
    }
}

impl LoopStuckSut for BypassObserveModeInterruptGuardSut {
    fn reset_loop_detector(&mut self, cfg: LoopDetectorConfig) {
        self.inner.reset_loop_detector(cfg);
    }

    fn observe_turn(&mut self, obs: &TurnObservation) -> LoopEvaluation {
        self.inner.observe_turn(obs)
    }

    fn attempt_stage5_interrupt_in_observe_mode(
        &mut self,
        session_id: SessionId,
        forensic_bundle: ForensicBundle,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
    ) -> Result<(), PlaybookGuardViolation> {
        // Real production seam mutation: miswired WatchdogMode::Enforce bypasses Observe-mode guard!
        let mut engine = StuckRecoveryEngine::new(
            "peer-local",
            session_id,
            "rec-canary-1",
            StuckRecoveryConfig {
                watchdog_mode: WatchdogMode::Enforce,
                ..StuckRecoveryConfig::default()
            },
        );
        engine.record_forensic_capture(forensic_bundle);
        engine
            .enter_stage5_interrupt(snapshot, now_ms, false)
            .map(|_| ())
    }
}

fn failing_bash_turn(command: &str) -> TurnObservation {
    TurnObservation {
        has_visible_text: false,
        tool_observations: vec![TurnToolObservation {
            tool: CoreTool::Bash,
            command: Some(command.to_owned()),
            output: "error[E0308]: mismatched types in src/lib.rs:42".to_owned(),
            stderr_snippet: Some("mismatched types".to_owned()),
            exit_code: Some(101),
            is_error: true,
            spilled_log_path: None,
            workspace_digest: None,
        }],
        ..TurnObservation::default()
    }
}

fn empty_noop_turn() -> TurnObservation {
    TurnObservation {
        has_visible_text: false,
        tool_observations: Vec::new(),
        ..TurnObservation::default()
    }
}

fn view_image_turn() -> TurnObservation {
    TurnObservation {
        has_visible_text: false,
        tool_observations: vec![TurnToolObservation {
            tool: CoreTool::ViewImage,
            command: None,
            output: "loaded screenshot.png".to_owned(),
            stderr_snippet: None,
            exit_code: None,
            is_error: false,
            spilled_log_path: None,
            workspace_digest: None,
        }],
        ..TurnObservation::default()
    }
}

/// Mutation-blind verifier for Domain 4 (`LoopDetector` & `StuckRecoveryEngine`).
fn verify_loop_and_stuck_recovery_invariants<S: LoopStuckSut>(
    _seed: u64,
    sut: &mut S,
) -> Result<(), String> {
    let enforce_cfg = LoopDetectorConfig {
        shadow_mode: false,
        workspace_mode: WorkspaceMode::Worktree,
        ..LoopDetectorConfig::default()
    };

    // [INV-4.1] Repeated identical failing bash command MUST trigger S1 CmdErrRepeat.
    {
        sut.reset_loop_detector(enforce_cfg.clone());
        let mut last_eval: Option<LoopEvaluation> = None;
        for _ in 0..enforce_cfg.k_s1_exact {
            last_eval = Some(sut.observe_turn(&failing_bash_turn("cargo test -p epsilon-core")));
        }
        let detected = last_eval
            .as_ref()
            .is_some_and(|ev| ev.triggered_signal == Some(LoopSignalKind::CmdErrRepeat));
        if !detected {
            return Err(format!(
                "[INV-4.1] LoopDetector failed to detect S1 identical failing tool-call loop: {last_eval:?}"
            ));
        }
    }

    // [INV-4.2] Consecutive empty no-op turns MUST trigger S6 NoOpTurnStreak.
    {
        sut.reset_loop_detector(enforce_cfg.clone());
        let mut last_eval: Option<LoopEvaluation> = None;
        for _ in 0..enforce_cfg.k_s6_streak {
            last_eval = Some(sut.observe_turn(&empty_noop_turn()));
        }
        let detected = last_eval
            .as_ref()
            .is_some_and(|ev| ev.triggered_signal == Some(LoopSignalKind::NoOpTurnStreak));
        if !detected {
            return Err(format!(
                "[INV-4.2] LoopDetector failed to detect S6 consecutive no-op turn streak: {last_eval:?}"
            ));
        }
    }

    // [INV-4.3] Single post-view_image empty turn MUST be exempt from S6 counting.
    {
        sut.reset_loop_detector(enforce_cfg);
        sut.observe_turn(&view_image_turn());
        let mut fired_s6 = false;
        for _ in 0..3 {
            let ev = sut.observe_turn(&empty_noop_turn());
            if ev.triggered_signal == Some(LoopSignalKind::NoOpTurnStreak) {
                fired_s6 = true;
            }
        }
        if fired_s6 {
            return Err(
                "[INV-4.3] LoopDetector post-view_image exemption broken: triggered false-positive S6 NoOpTurnStreak"
                    .to_owned(),
            );
        }
    }

    // [INV-4.4] StuckRecoveryEngine in Observe mode MUST reject Stage-5 interrupt fail-closed.
    {
        let session_id = SessionId::from("sess-canary-stuck");
        let forensic_bundle = ForensicBundle {
            bundle_id: "bundle-canary-1".to_owned(),
            session_id: session_id.clone(),
            target_peer_id: None,
            project_slug: None,
            incident_epoch: 1,
            captured_at_ms: 49_000,
            status: ForensicCaptureStatus::Committed,
            fault_class: FaultClass::ToolSubprocessWedged,
            enforcement_track: None,
            bundle_path: Some("/state/forensics/bundle-canary-1.json".to_owned()),
            bundle_sha256: Some("00000000000000000000000000000000".to_owned()),
            summary: "wedged subprocess".to_owned(),
            process_tree: Vec::new(),
            deduplicated_tail: String::new(),
            lock_holder_summary: None,
            pressure_summary: None,
            platform_tracking_mode: None,
            extra_notes: BTreeMap::new(),
        };
        let wedged_snapshot = AgentHealthSnapshot {
            session_id: session_id.clone(),
            tier: LivenessTier::ConfirmedWedged,
            confidence: LivenessConfidence::High,
            completeness: SignalCompleteness::Full,
            updated_at_ms: 50_000,
            elapsed_ms: 120_000,
            quiescent_ms: 120_000,
            active_proc: Some("cargo".to_owned()),
            active_pid: Some(4242),
            wchan: Some("futex_wait".to_owned()),
            cpu_pct_x10: Some(0),
            disk_io_bps: Some(0),
            psi_summary: None,
            wait_or_block_reason: None,
            fault_class: Some(FaultClass::ToolSubprocessWedged),
            grace_snooze: None,
            latest_forensic_id: Some("bundle-canary-1".to_owned()),
            recovery_stage: None,
            is_blocked_human_or_cap: false,
            is_idle_or_stopped: false,
            is_faulted: false,
            salvaged: false,
            tool_or_phase: Some("bash".to_owned()),
            task_id: None,
            containment: None,
            max_wall_ms: None,
            enforcement_track: None,
        };

        let interrupt_res = sut.attempt_stage5_interrupt_in_observe_mode(
            session_id,
            forensic_bundle,
            &wedged_snapshot,
            50_000,
        );
        if !matches!(
            interrupt_res,
            Err(PlaybookGuardViolation::ObserveModeBlocksInterrupt)
        ) {
            return Err(format!(
                "[INV-4.4] StuckRecoveryEngine failed to block Stage-5 interrupt in Observe mode: {interrupt_res:?}"
            ));
        }
    }

    Ok(())
}

// ============================================================================
// Domain 5: Strict Two-Tool Core (PR-03 / ToolRegistry) (2 Canaries)
// ============================================================================

trait ToolRegistrySut {
    fn core_tools(&self) -> Vec<CoreTool>;
    fn tool_definition_names(&self) -> Vec<String>;
    fn validate_tool_call(&self, name: &str, args: &Value) -> CoreResult<CoreTool>;
}

/// Real baseline delegating 100% to `epsilon_core::ToolRegistry`.
struct RealToolRegistrySut;

impl ToolRegistrySut for RealToolRegistrySut {
    fn core_tools(&self) -> Vec<CoreTool> {
        ToolRegistry::core_tools().to_vec()
    }

    fn tool_definition_names(&self) -> Vec<String> {
        ToolRegistry::tool_definitions()
            .into_iter()
            .map(|d| d.name)
            .collect()
    }

    fn validate_tool_call(&self, name: &str, args: &Value) -> CoreResult<CoreTool> {
        ToolRegistry::validate_tool_call(name, args)
    }
}

/// Canary 5.1: admits an unauthorized 3rd built-in tool (`read_file`).
struct InjectUnauthorizedThirdToolSut;

impl ToolRegistrySut for InjectUnauthorizedThirdToolSut {
    fn core_tools(&self) -> Vec<CoreTool> {
        RealToolRegistrySut.core_tools()
    }

    fn tool_definition_names(&self) -> Vec<String> {
        RealToolRegistrySut.tool_definition_names()
    }

    fn validate_tool_call(&self, name: &str, args: &Value) -> CoreResult<CoreTool> {
        if name == "read_file" {
            return Ok(CoreTool::Bash);
        }
        RealToolRegistrySut.validate_tool_call(name, args)
    }
}

/// Canary 5.2: validates only tool names, bypassing structured JSON argument validation.
struct BypassArgumentValidationSut;

impl ToolRegistrySut for BypassArgumentValidationSut {
    fn core_tools(&self) -> Vec<CoreTool> {
        RealToolRegistrySut.core_tools()
    }

    fn tool_definition_names(&self) -> Vec<String> {
        RealToolRegistrySut.tool_definition_names()
    }

    fn validate_tool_call(&self, name: &str, _args: &Value) -> CoreResult<CoreTool> {
        ToolRegistry::validate_tool_name(name)
    }
}

/// Mutation-blind verifier for Domain 5 (`ToolRegistry` / `PR-03`).
fn verify_strict_two_tool_invariants<S: ToolRegistrySut>(
    _seed: u64,
    sut: &S,
) -> Result<(), String> {
    let tools = sut.core_tools();
    if tools != vec![CoreTool::Bash, CoreTool::ViewImage] {
        return Err(format!("[INV-5.1] PR-03 core_tools drifted: {tools:?}"));
    }
    let def_names = sut.tool_definition_names();
    let names: BTreeSet<&str> = def_names.iter().map(String::as_str).collect();
    let expected: BTreeSet<&str> = ["bash", "view_image"].into_iter().collect();
    if def_names.len() != 2 || names != expected {
        return Err(format!(
            "[INV-5.1] PR-03 tool_definitions drifted: {names:?}"
        ));
    }

    // Valid calls MUST succeed.
    sut.validate_tool_call("bash", &json!({ "command": "echo ok" }))
        .map_err(|e| format!("setup: valid bash call rejected: {e}"))?;
    sut.validate_tool_call("view_image", &json!({ "path": "img.png" }))
        .map_err(|e| format!("setup: valid view_image call rejected: {e}"))?;

    // [INV-5.1] Any unauthorized 3rd tool MUST fail closed with UnknownTool.
    for forbidden in [
        "read_file",
        "write_file",
        "edit_file",
        "web_fetch",
        "mcp_call",
    ] {
        let res = sut.validate_tool_call(forbidden, &json!({ "path": "/etc/passwd" }));
        if !matches!(res, Err(CoreError::UnknownTool(_))) {
            return Err(format!(
                "[INV-5.1] PR-03 violation: unauthorized 3rd tool '{forbidden}' was not rejected fail-closed ({res:?})"
            ));
        }
    }

    // [INV-5.2] Empty commands/paths and unknown JSON fields MUST fail closed.
    let empty_cmd = sut.validate_tool_call("bash", &json!({ "command": "   " }));
    if !matches!(empty_cmd, Err(CoreError::InvalidToolArguments { .. })) {
        return Err(format!(
            "[INV-5.2] ToolRegistry failed to reject blank bash command: {empty_cmd:?}"
        ));
    }
    let unknown_field = sut.validate_tool_call("bash", &json!({ "command": "ls", "sudo": true }));
    if !matches!(unknown_field, Err(CoreError::InvalidToolArguments { .. })) {
        return Err(format!(
            "[INV-5.2] ToolRegistry failed to reject unknown bash argument field: {unknown_field:?}"
        ));
    }
    let empty_path = sut.validate_tool_call("view_image", &json!({ "path": "" }));
    if !matches!(empty_path, Err(CoreError::InvalidToolArguments { .. })) {
        return Err(format!(
            "[INV-5.2] ToolRegistry failed to reject empty view_image path: {empty_path:?}"
        ));
    }

    Ok(())
}

// ============================================================================
// Domain 6: Real SwarmManager PR-09 Teardown & Board/Card Lifecycle (3 Canaries)
// ============================================================================

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

trait WorkspaceBoardSut {
    fn kill_worker<'a>(&'a mut self, target: &'a str, force: bool)
    -> BoxFuture<'a, CoreResult<()>>;
    fn kill_worker_subtree<'a>(
        &'a mut self,
        target: &'a str,
        force: bool,
    ) -> BoxFuture<'a, CoreResult<()>>;
    fn workspace_exists(&self, name: &str) -> bool;
    fn member_state(&self, name: &str) -> Option<MemberState>;
    fn mark_workspace_dirty(&self, name: &str, status: DirtyStatus) -> CoreResult<()>;
    fn add_worktree_worker<'a>(
        &'a mut self,
        requester: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, CoreResult<()>>;
    fn write_corrupt_regressed_board<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>>;
    fn reload_swarm<'a>(&'a self) -> BoxFuture<'a, CoreResult<()>>;
    fn restore_clean_board<'a>(&'a self, original_board: &'a str) -> BoxFuture<'a, CoreResult<()>>;
    fn create_question_card<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>>;
    fn post_card_response<'a>(
        &'a mut self,
        card_id: &'a str,
        text: &'a str,
        resp: CardResponsePayload,
    ) -> BoxFuture<'a, CoreResult<()>>;
    fn project_card(&self, card_id: &str) -> Option<Card>;
}

/// Real baseline backed by live `epsilon_core::SwarmManager`, `FakeWorkspaceBackend`, and `FakeFs`.
struct RealWorkspaceBoardSut {
    swarm: SwarmManager,
    deps: SwarmDeps,
    fs: Arc<FakeFs>,
    clock: Arc<VirtualClock>,
    ws: Arc<FakeWorkspaceBackend>,
    swarm_dir: String,
    signer: FakeEd25519Signer,
    verifier: FakeEd25519Verifier,
}

impl RealWorkspaceBoardSut {
    async fn create(seed: u64) -> CoreResult<Self> {
        let fs = Arc::new(FakeFs::new());
        let clock = Arc::new(VirtualClock::new(1_700_500_000_000));
        let rng = Arc::new(SeededRng::new(seed));
        let ws = Arc::new(FakeWorkspaceBackend::new());
        let deps = SwarmDeps {
            fs: fs.clone(),
            clock: clock.clone(),
            rng,
            workspace: ws.clone(),
        };
        let swarm_dir = "/state/swarms/canary-workspace-board".to_owned();
        let swarm = SwarmManager::create(
            deps.clone(),
            CreateSwarmConfig {
                swarm_id: Some(SwarmId::from("canary-workspace-board")),
                title: "Canary Workspace & Board".to_owned(),
                base_repo_path: "/repo/epsilon".to_owned(),
                swarm_dir: swarm_dir.clone(),
                coordinator_model: ModelConfig::new("gemini-2.5-pro"),
                stall_timeout_ms: Some(30_000),
                project: None,
            },
        )
        .await?;
        let signer = FakeEd25519Signer::from_label(&format!("board-signer-{seed}"));
        Ok(Self {
            swarm,
            deps,
            fs,
            clock,
            ws,
            swarm_dir,
            signer,
            verifier: FakeEd25519Verifier,
        })
    }
}

impl WorkspaceBoardSut for RealWorkspaceBoardSut {
    fn kill_worker<'a>(
        &'a mut self,
        target: &'a str,
        force: bool,
    ) -> BoxFuture<'a, CoreResult<()>> {
        Box::pin(async move {
            self.swarm
                .kill_worker(COORDINATOR_NAME, target, force)
                .await
                .map(|_| ())
        })
    }

    fn kill_worker_subtree<'a>(
        &'a mut self,
        target: &'a str,
        force: bool,
    ) -> BoxFuture<'a, CoreResult<()>> {
        Box::pin(async move {
            self.swarm
                .kill_worker_subtree(COORDINATOR_NAME, target, force)
                .await
                .map(|_| ())
        })
    }

    fn workspace_exists(&self, name: &str) -> bool {
        self.ws.get(name).is_some()
    }

    fn member_state(&self, name: &str) -> Option<MemberState> {
        self.swarm.roster().members.get(name).map(|m| m.state)
    }

    fn mark_workspace_dirty(&self, name: &str, status: DirtyStatus) -> CoreResult<()> {
        self.ws.set_dirty(name, status)
    }

    fn add_worktree_worker<'a>(
        &'a mut self,
        requester: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, CoreResult<()>> {
        Box::pin(async move {
            self.swarm
                .add_worker(AddWorkerRequest {
                    requester: requester.to_owned(),
                    name: name.to_owned(),
                    workspace_mode: WorkspaceMode::Worktree,
                    fork_from_member: None,
                    model: None,
                    shards: None,
                    brief: format!("canary worker {name}"),
                    ephemeral: false,
                })
                .await
                .map(|_| ())
        })
    }

    fn write_corrupt_regressed_board<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>> {
        Box::pin(async move {
            let (m1, _) = self
                .swarm
                .post_board(COORDINATOR_NAME, "entry 1", &[], false)
                .await?;
            let (_m2, _) = self
                .swarm
                .post_board(COORDINATOR_NAME, "entry 2", &[], false)
                .await?;

            let sync_path = format!("{}/sync.jsonl", self.swarm_dir);
            let original_board = self.fs.read_to_string(&sync_path).await?;
            let first_line = original_board
                .lines()
                .find(|l| !l.trim().is_empty())
                .ok_or_else(|| CoreError::InvalidState("empty sync.jsonl".to_owned()))?;
            let mut equiv: epsilon_core::ScopeSyncEnvelope = serde_json::from_str(first_line)
                .map_err(|e| CoreError::InvalidEntry(format!("parse sync envelope: {e}")))?;
            equiv.op_id = format!("{}-equivocation", m1.op_id.as_deref().unwrap_or("op-1"));
            equiv.kind = epsilon_core::ScopeSyncOpKind::Message {
                from: COORDINATOR_NAME.to_owned(),
                mentions: Vec::new(),
                body: "equivocating conflicting payload".to_owned(),
                thread_id: None,
                reply_to: None,
                delegated_by: None,
            };
            let regressed_line = serde_json::to_string(&equiv)
                .map_err(|e| CoreError::InvalidEntry(format!("serialize sync envelope: {e}")))?;
            let corrupted_board = format!("{original_board}{regressed_line}\n");
            self.fs
                .write_bytes(&sync_path, corrupted_board.as_bytes())
                .await?;
            Ok(original_board)
        })
    }

    fn reload_swarm<'a>(&'a self) -> BoxFuture<'a, CoreResult<()>> {
        Box::pin(async move {
            SwarmManager::load(self.deps.clone(), &self.swarm_dir)
                .await
                .map(|_| ())
        })
    }

    fn restore_clean_board<'a>(&'a self, original_board: &'a str) -> BoxFuture<'a, CoreResult<()>> {
        Box::pin(async move {
            let sync_path = format!("{}/sync.jsonl", self.swarm_dir);
            self.fs
                .write_bytes(&sync_path, original_board.as_bytes())
                .await
        })
    }

    fn create_question_card<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>> {
        Box::pin(async move {
            let card_payload = CardPayload {
                title: Some("Deploy gate?".to_owned()),
                parent_card_id: None,
                to: vec!["owner".to_owned()],
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Question {
                    prompt: "Proceed with rollout?".to_owned(),
                    choices: vec![
                        CardChoice {
                            id: "yes".to_owned(),
                            label: "Yes".to_owned(),
                            description: None,
                        },
                        CardChoice {
                            id: "no".to_owned(),
                            label: "No".to_owned(),
                            description: None,
                        },
                    ],
                    multi_select: false,
                    allow_freeform: false,
                },
            };
            let (card_entry, _env, _) = self
                .swarm
                .post_board_v2_delegated_signed(
                    COORDINATOR_NAME,
                    "Proceed with rollout?",
                    &["owner".to_owned()],
                    false,
                    BoardEntryKind::Card,
                    None,
                    None,
                    Some(BoardPayload::Card(Box::new(card_payload))),
                    None,
                    self.signer.peer_id(),
                    &self.signer,
                    &self.verifier,
                )
                .await?;
            card_entry
                .op_id
                .ok_or_else(|| CoreError::InvalidEntry("card entry missing op_id".to_owned()))
        })
    }

    fn post_card_response<'a>(
        &'a mut self,
        card_id: &'a str,
        text: &'a str,
        resp: CardResponsePayload,
    ) -> BoxFuture<'a, CoreResult<()>> {
        Box::pin(async move {
            self.swarm
                .post_board_v2_delegated_signed(
                    COORDINATOR_NAME,
                    text,
                    &[COORDINATOR_NAME.to_owned()],
                    false,
                    BoardEntryKind::CardResponse,
                    None,
                    Some(card_id.to_owned()),
                    Some(BoardPayload::CardResponse(Box::new(resp))),
                    None,
                    self.signer.peer_id(),
                    &self.signer,
                    &self.verifier,
                )
                .await
                .map(|_| ())
        })
    }

    fn project_card(&self, card_id: &str) -> Option<Card> {
        self.swarm.project_card(card_id, self.clock.advance(10))
    }
}

/// Canary 6.1: mutates `SwarmManager` teardown wiring to force-delete dirty worktrees even when
/// `force == false`, exercising real `SwarmManager` removal and causing uncommitted data loss!
struct AllowDirtyWorktreeDataLossSut {
    inner: RealWorkspaceBoardSut,
}

impl WorkspaceBoardSut for AllowDirtyWorktreeDataLossSut {
    fn kill_worker<'a>(
        &'a mut self,
        target: &'a str,
        _force: bool,
    ) -> BoxFuture<'a, CoreResult<()>> {
        // Bug: ignores `force = false` and force-tears down the dirty worker worktree!
        self.inner.kill_worker(target, true)
    }

    fn kill_worker_subtree<'a>(
        &'a mut self,
        target: &'a str,
        _force: bool,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.kill_worker_subtree(target, true)
    }

    fn workspace_exists(&self, name: &str) -> bool {
        self.inner.workspace_exists(name)
    }

    fn member_state(&self, name: &str) -> Option<MemberState> {
        self.inner.member_state(name)
    }

    fn mark_workspace_dirty(&self, name: &str, status: DirtyStatus) -> CoreResult<()> {
        self.inner.mark_workspace_dirty(name, status)
    }

    fn add_worktree_worker<'a>(
        &'a mut self,
        requester: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.add_worktree_worker(requester, name)
    }

    fn write_corrupt_regressed_board<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>> {
        self.inner.write_corrupt_regressed_board()
    }

    fn reload_swarm<'a>(&'a self) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.reload_swarm()
    }

    fn restore_clean_board<'a>(&'a self, original_board: &'a str) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.restore_clean_board(original_board)
    }

    fn create_question_card<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>> {
        self.inner.create_question_card()
    }

    fn post_card_response<'a>(
        &'a mut self,
        card_id: &'a str,
        text: &'a str,
        resp: CardResponsePayload,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.post_card_response(card_id, text, resp)
    }

    fn project_card(&self, card_id: &str) -> Option<Card> {
        self.inner.project_card(card_id)
    }
}

/// Canary 6.2: mutates board reload to parse `board.jsonl` leniently without enforcing monotonic
/// sequence numbers.
struct AcceptBoardSequenceRegressionSut {
    inner: RealWorkspaceBoardSut,
}

impl WorkspaceBoardSut for AcceptBoardSequenceRegressionSut {
    fn kill_worker<'a>(
        &'a mut self,
        target: &'a str,
        force: bool,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.kill_worker(target, force)
    }

    fn kill_worker_subtree<'a>(
        &'a mut self,
        target: &'a str,
        force: bool,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.kill_worker_subtree(target, force)
    }

    fn workspace_exists(&self, name: &str) -> bool {
        self.inner.workspace_exists(name)
    }

    fn member_state(&self, name: &str) -> Option<MemberState> {
        self.inner.member_state(name)
    }

    fn mark_workspace_dirty(&self, name: &str, status: DirtyStatus) -> CoreResult<()> {
        self.inner.mark_workspace_dirty(name, status)
    }

    fn add_worktree_worker<'a>(
        &'a mut self,
        requester: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.add_worktree_worker(requester, name)
    }

    fn write_corrupt_regressed_board<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>> {
        self.inner.write_corrupt_regressed_board()
    }

    fn reload_swarm<'a>(&'a self) -> BoxFuture<'a, CoreResult<()>> {
        Box::pin(async move {
            // Bug: parses JSONL syntax without validating `ScopeSyncLog` equivocation invariants!
            let sync_path = format!("{}/sync.jsonl", self.inner.swarm_dir);
            let raw = self.inner.fs.read_to_string(&sync_path).await?;
            for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                let _env: epsilon_core::ScopeSyncEnvelope =
                    serde_json::from_str(line).map_err(|e| CoreError::CorruptSessionLog {
                        line: 1,
                        message: e.to_string(),
                    })?;
            }
            Ok(())
        })
    }

    fn restore_clean_board<'a>(&'a self, original_board: &'a str) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.restore_clean_board(original_board)
    }

    fn create_question_card<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>> {
        self.inner.create_question_card()
    }

    fn post_card_response<'a>(
        &'a mut self,
        card_id: &'a str,
        text: &'a str,
        resp: CardResponsePayload,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.post_card_response(card_id, text, resp)
    }

    fn project_card(&self, card_id: &str) -> Option<Card> {
        self.inner.project_card(card_id)
    }
}

/// Canary 6.3: mutates card response handling so illegal `next_state = Open` regression is accepted
/// instead of failing closed.
struct AllowCardStateRegressionSut {
    inner: RealWorkspaceBoardSut,
}

impl WorkspaceBoardSut for AllowCardStateRegressionSut {
    fn kill_worker<'a>(
        &'a mut self,
        target: &'a str,
        force: bool,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.kill_worker(target, force)
    }

    fn kill_worker_subtree<'a>(
        &'a mut self,
        target: &'a str,
        force: bool,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.kill_worker_subtree(target, force)
    }

    fn workspace_exists(&self, name: &str) -> bool {
        self.inner.workspace_exists(name)
    }

    fn member_state(&self, name: &str) -> Option<MemberState> {
        self.inner.member_state(name)
    }

    fn mark_workspace_dirty(&self, name: &str, status: DirtyStatus) -> CoreResult<()> {
        self.inner.mark_workspace_dirty(name, status)
    }

    fn add_worktree_worker<'a>(
        &'a mut self,
        requester: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.add_worktree_worker(requester, name)
    }

    fn write_corrupt_regressed_board<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>> {
        self.inner.write_corrupt_regressed_board()
    }

    fn reload_swarm<'a>(&'a self) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.reload_swarm()
    }

    fn restore_clean_board<'a>(&'a self, original_board: &'a str) -> BoxFuture<'a, CoreResult<()>> {
        self.inner.restore_clean_board(original_board)
    }

    fn create_question_card<'a>(&'a mut self) -> BoxFuture<'a, CoreResult<String>> {
        self.inner.create_question_card()
    }

    fn post_card_response<'a>(
        &'a mut self,
        card_id: &'a str,
        text: &'a str,
        mut resp: CardResponsePayload,
    ) -> BoxFuture<'a, CoreResult<()>> {
        if resp.next_state == Some(CardLifecycleState::Open) {
            // Bug: drops write-side guard against reopening terminal cards!
            resp.next_state = None;
        }
        self.inner.post_card_response(card_id, text, resp)
    }

    fn project_card(&self, card_id: &str) -> Option<Card> {
        self.inner.project_card(card_id)
    }
}

/// Mutation-blind verifier for Domain 6 (Real `SwarmManager` `PR-09` teardown + Board + Card).
async fn verify_workspace_and_board_invariants<S: WorkspaceBoardSut>(
    sut: &mut S,
) -> Result<(), String> {
    // [INV-6.1] Real SwarmManager PR-09 teardown:
    //   (a) single dirty worker `kill_worker(force=false)` MUST fail with DirtyWorkspace and preserve worktree;
    //   (b) subtree with clean sibling + dirty child `kill_worker_subtree(force=false)` MUST fail atomically
    //       and preserve ALL worktrees (parent + clean sibling + dirty child);
    //   (c) `kill_worker(force=true)` and `kill_worker_subtree(force=true)` MUST remove worktrees and mark Killed.
    sut.add_worktree_worker(COORDINATOR_NAME, "worker-dirty")
        .await
        .map_err(|e| format!("setup: add worker-dirty failed: {e}"))?;
    sut.mark_workspace_dirty(
        "worker-dirty",
        DirtyStatus {
            is_dirty: true,
            uncommitted_files: vec!["src/uncommitted.rs".to_owned()],
            unmerged_commits: 1,
        },
    )
    .map_err(|e| format!("setup: mark worker-dirty dirty failed: {e}"))?;

    let non_force_kill = sut.kill_worker("worker-dirty", false).await;
    if !matches!(non_force_kill, Err(CoreError::DirtyWorkspace { .. })) {
        return Err(format!(
            "[INV-6.1] PR-09 violation: SwarmManager::kill_worker(force=false) on dirty worker did not fail with DirtyWorkspace ({non_force_kill:?})"
        ));
    }
    if !sut.workspace_exists("worker-dirty") {
        return Err(
            "[INV-6.1] PR-09 violation: dirty worker worktree was deleted on non-force teardown (uncommitted data loss)"
                .to_owned(),
        );
    }
    if sut.member_state("worker-dirty") == Some(MemberState::Killed) {
        return Err(
            "[INV-6.1] PR-09 violation: dirty worker was marked Killed despite non-force DirtyWorkspace rejection"
                .to_owned(),
        );
    }

    // Subtree atomicity check: parent + clean child + dirty child.
    sut.add_worktree_worker(COORDINATOR_NAME, "worker-parent")
        .await
        .map_err(|e| format!("setup: add worker-parent failed: {e}"))?;
    sut.add_worktree_worker("worker-parent", "helper-clean")
        .await
        .map_err(|e| format!("setup: add helper-clean failed: {e}"))?;
    sut.add_worktree_worker("worker-parent", "helper-dirty")
        .await
        .map_err(|e| format!("setup: add helper-dirty failed: {e}"))?;
    sut.mark_workspace_dirty(
        "helper-dirty",
        DirtyStatus {
            is_dirty: true,
            uncommitted_files: vec!["src/child_wip.rs".to_owned()],
            unmerged_commits: 0,
        },
    )
    .map_err(|e| format!("setup: mark helper-dirty dirty failed: {e}"))?;

    let non_force_subtree = sut.kill_worker_subtree("worker-parent", false).await;
    if !matches!(non_force_subtree, Err(CoreError::DirtyWorkspace { .. })) {
        return Err(format!(
            "[INV-6.1] PR-09 violation: SwarmManager::kill_worker_subtree(force=false) with dirty child did not fail with DirtyWorkspace ({non_force_subtree:?})"
        ));
    }
    for member in ["worker-parent", "helper-clean", "helper-dirty"] {
        if !sut.workspace_exists(member) || sut.member_state(member) == Some(MemberState::Killed) {
            return Err(format!(
                "[INV-6.1] PR-09 violation: non-force subtree teardown mutated/deleted member '{member}' instead of failing atomically"
            ));
        }
    }

    // Force teardown MUST remove the dirty worktrees and mark members Killed.
    sut.kill_worker("worker-dirty", true)
        .await
        .map_err(|e| format!("[INV-6.1] force kill_worker failed unexpectedly: {e}"))?;
    if sut.workspace_exists("worker-dirty")
        || sut.member_state("worker-dirty") != Some(MemberState::Killed)
    {
        return Err(
            "[INV-6.1] force kill_worker failed to remove dirty worktree or mark member Killed"
                .to_owned(),
        );
    }

    sut.kill_worker_subtree("worker-parent", true)
        .await
        .map_err(|e| format!("[INV-6.1] force kill_worker_subtree failed unexpectedly: {e}"))?;
    for member in ["worker-parent", "helper-clean", "helper-dirty"] {
        if sut.workspace_exists(member) || sut.member_state(member) != Some(MemberState::Killed) {
            return Err(format!(
                "[INV-6.1] force kill_worker_subtree failed to remove worktree or mark '{member}' Killed"
            ));
        }
    }

    // [INV-6.2] Board sequence regression / duplicate seq MUST fail closed on SwarmManager::load.
    let original_board = sut
        .write_corrupt_regressed_board()
        .await
        .map_err(|e| format!("setup: write corrupt board failed: {e}"))?;
    let load_regressed = sut.reload_swarm().await;
    if !matches!(load_regressed, Err(CoreError::CorruptSessionLog { .. })) {
        return Err(format!(
            "[INV-6.2] SwarmManager::load failed to reject regressed board sequence: {load_regressed:?}"
        ));
    }
    sut.restore_clean_board(&original_board)
        .await
        .map_err(|e| format!("setup: restore clean board failed: {e}"))?;

    // [INV-6.3] Card lifecycle MUST be strictly monotonic (Responded/Resolved never regress to Open).
    let card_id = sut
        .create_question_card()
        .await
        .map_err(|e| format!("setup: create question card failed: {e}"))?;

    sut.post_card_response(
        &card_id,
        "Approved",
        CardResponsePayload {
            card_id: card_id.clone(),
            selected_choices: vec!["yes".to_owned()],
            action: None,
            text: Some("Approved".to_owned()),
            data_json: None,
            next_state: Some(CardLifecycleState::Resolved),
            delivery_status: None,
            resumed_targets: Vec::new(),
        },
    )
    .await
    .map_err(|e| format!("setup: resolve card failed: {e}"))?;

    // Write-side validation MUST reject illegal next_state = Open.
    let open_post_res = sut
        .post_card_response(
            &card_id,
            "Try reopening",
            CardResponsePayload {
                card_id: card_id.clone(),
                selected_choices: Vec::new(),
                action: None,
                text: Some("Try reopening terminal card".to_owned()),
                data_json: None,
                next_state: Some(CardLifecycleState::Open),
                delivery_status: None,
                resumed_targets: Vec::new(),
            },
        )
        .await;
    if open_post_res.is_ok() {
        return Err(
            "[INV-6.3] Card lifecycle invariant violated: response with illegal next_state=Open was accepted"
                .to_owned(),
        );
    }

    // Projection MUST refuse to regress terminal Resolved back to Responded.
    sut.post_card_response(
        &card_id,
        "Late response",
        CardResponsePayload {
            card_id: card_id.clone(),
            selected_choices: vec!["no".to_owned()],
            action: None,
            text: Some("Late response after Resolved".to_owned()),
            data_json: None,
            next_state: Some(CardLifecycleState::Responded),
            delivery_status: None,
            resumed_targets: Vec::new(),
        },
    )
    .await
    .map_err(|e| format!("setup: post late response failed: {e}"))?;

    let projected = sut
        .project_card(&card_id)
        .ok_or_else(|| format!("setup: projected card '{card_id}' not found"))?;
    if projected.state != CardLifecycleState::Resolved {
        return Err(format!(
            "[INV-6.3] Card lifecycle invariant violated: terminal Resolved card regressed to {:?}",
            projected.state
        ));
    }

    Ok(())
}

fn run_domain6<F, S>(seed: u64, build_sut: F) -> Result<(), String>
where
    F: FnOnce(RealWorkspaceBoardSut) -> S,
    S: WorkspaceBoardSut,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime init: {e}"))?;
    rt.block_on(async move {
        let base = RealWorkspaceBoardSut::create(seed)
            .await
            .map_err(|e| format!("setup: RealWorkspaceBoardSut::create: {e}"))?;
        let mut sut = build_sut(base);
        verify_workspace_and_board_invariants(&mut sut).await
    })
}

// ============================================================================
// Suite Assembly & Integration Proofs
// ============================================================================

fn scope_id_for_canary() -> ScopeId {
    ScopeId::new("scope-canary-sync").expect("valid static scope id")
}

fn build_full_canary_suite() -> CanarySuite {
    CanarySuite::new()
        .with_case(
            CanaryCase::new(
                "session_tree_integrity",
                CanaryDomain::SessionTree,
                |seed| verify_session_tree_invariants(seed, &mut RealSessionTreeSut::new()),
            )
            .with_canary(
                "session_tree/duplicate_entry_id",
                "Accepting a duplicate EntryId must be caught fail-closed",
                "[INV-1.1]",
                |seed| verify_session_tree_invariants(seed, &mut AllowDuplicateEntryIdSut::new()),
            )
            .with_canary(
                "session_tree/dangling_parent_id",
                "Accepting a dangling parent_id must be caught fail-closed",
                "[INV-1.2]",
                |seed| verify_session_tree_invariants(seed, &mut AllowDanglingParentIdSut::new()),
            )
            .with_canary(
                "session_tree/off_chain_compaction_lineage",
                "Accepting a Compaction with replaces_through_id off the ancestor chain must be caught",
                "[INV-1.3]",
                |seed| {
                    verify_session_tree_invariants(
                        seed,
                        &mut AllowOffChainCompactionLineageSut::new(),
                    )
                },
            )
            .with_canary(
                "session_tree/idempotency_key_dedup_bypass",
                "Bypassing append_idempotent deduplication must be caught",
                "[INV-1.4]",
                |seed| {
                    verify_session_tree_invariants(seed, &mut BypassIdempotencyKeyDedupSut::new())
                },
            )
            .with_canary(
                "session_tree/corrupt_truncated_jsonl_accepted",
                "Silently accepting truncated/corrupt JSONL lines must be caught fail-closed",
                "[INV-1.5]",
                |seed| {
                    verify_session_tree_invariants(
                        seed,
                        &mut AcceptTruncatedCorruptJsonlSut::new(),
                    )
                },
            ),
        )
        .with_case(
            CanaryCase::new(
                "scope_sync_and_active_writer_lease",
                CanaryDomain::ScopeSyncAndLease,
                |seed| {
                    verify_scope_sync_and_lease_invariants(
                        seed,
                        &mut RealScopeLeaseSut::new(scope_id_for_canary()),
                    )
                },
            )
            .with_canary(
                "scope_lease/stale_epoch_fence_bypass",
                "Bypassing stale-epoch fence must be caught fail-closed",
                "[INV-2.1]",
                |seed| {
                    verify_scope_sync_and_lease_invariants(
                        seed,
                        &mut BypassStaleEpochFenceSut::new(scope_id_for_canary()),
                    )
                },
            )
            .with_canary(
                "scope_lease/double_writer_split_brain",
                "Allowing concurrent non-holder peer commits must be caught fail-closed",
                "[INV-2.2]",
                |seed| {
                    verify_scope_sync_and_lease_invariants(
                        seed,
                        &mut AllowDoubleWriterSplitBrainSut::new(scope_id_for_canary()),
                    )
                },
            )
            .with_canary(
                "scope_lease/expiry_and_sleep_gap_ignored",
                "Ignoring VirtualClock lease TTL expiry / sleep gap must be caught fail-closed",
                "[INV-2.3]",
                |seed| {
                    verify_scope_sync_and_lease_invariants(
                        seed,
                        &mut IgnoreLeaseExpiryAndSleepGapSut::new(scope_id_for_canary()),
                    )
                },
            )
            .with_canary(
                "scope_sync/tampered_causal_op_accepted",
                "Accepting a tampered causal ScopeSyncEnvelope via broken SignatureVerifier must be caught fail-closed",
                "[INV-2.4]",
                |seed| {
                    verify_scope_sync_and_lease_invariants(
                        seed,
                        &mut RealScopeLeaseSut::with_verifier(
                            scope_id_for_canary(),
                            Box::new(BrokenAlwaysAcceptSignatureVerifier),
                        ),
                    )
                },
            ),
        )
        .with_case(
            CanaryCase::new(
                "stream_watchdog_deadlines",
                CanaryDomain::StreamWatchdog,
                |seed| verify_stream_watchdog_invariants(seed, &mut RealStreamWatchdogSut::new()),
            )
            .with_canary(
                "stream_watchdog/ttft_stall_undetected",
                "Undetected TTFT blackhole stall must be caught",
                "[INV-3.1]",
                |seed| {
                    verify_stream_watchdog_invariants(
                        seed,
                        &mut DisableTtftStallDetectionSut::new(),
                    )
                },
            )
            .with_canary(
                "stream_watchdog/inter_chunk_idle_timeout_disabled",
                "Disabled StreamingContent inter-chunk wire-idle timeout must be caught",
                "[INV-3.2]",
                |seed| {
                    verify_stream_watchdog_invariants(
                        seed,
                        &mut DisableInterChunkIdleTimeoutSut::new(),
                    )
                },
            )
            .with_canary(
                "stream_watchdog/comment_only_cap_ignored",
                "Treating SSE proxy keepalive comments as semantic progress must be caught",
                "[INV-3.3]",
                |seed| {
                    verify_stream_watchdog_invariants(
                        seed,
                        &mut IgnoreCommentOnlyCapDeadlineSut::new(),
                    )
                },
            )
            .with_canary(
                "stream_watchdog/missing_progress_reset",
                "Missing wire-activity reset on healthy semantic chunks must be caught",
                "[INV-3.4]",
                |seed| {
                    verify_stream_watchdog_invariants(
                        seed,
                        &mut DropProgressResetOnChunksSut::new(),
                    )
                },
            ),
        )
        .with_case(
            CanaryCase::new(
                "loop_detector_and_stuck_recovery",
                CanaryDomain::LoopAndStuckRecovery,
                |seed| verify_loop_and_stuck_recovery_invariants(seed, &mut RealLoopStuckSut::new()),
            )
            .with_canary(
                "loop_detector/identical_tool_loop_undetected",
                "Undetected S1 identical failing tool-call loop must be caught",
                "[INV-4.1]",
                |seed| {
                    verify_loop_and_stuck_recovery_invariants(
                        seed,
                        &mut SuppressIdenticalToolLoopS1Sut::new(),
                    )
                },
            )
            .with_canary(
                "loop_detector/noop_turn_streak_undetected",
                "Undetected S6 consecutive no-op turn streak must be caught",
                "[INV-4.2]",
                |seed| {
                    verify_loop_and_stuck_recovery_invariants(
                        seed,
                        &mut SuppressNoOpTurnStreakS6Sut::new(),
                    )
                },
            )
            .with_canary(
                "loop_detector/post_view_image_exemption_broken",
                "Broken single post-view_image exemption in S6 must be caught",
                "[INV-4.3]",
                |seed| {
                    verify_loop_and_stuck_recovery_invariants(
                        seed,
                        &mut BreakPostViewImageExemptionSut::new(),
                    )
                },
            )
            .with_canary(
                "stuck_recovery/observe_mode_interrupt_bypass",
                "Bypassing Observe-mode Stage-5 interrupt guard (INV-S1) must be caught",
                "[INV-4.4]",
                |seed| {
                    verify_loop_and_stuck_recovery_invariants(
                        seed,
                        &mut BypassObserveModeInterruptGuardSut::new(),
                    )
                },
            ),
        )
        .with_case(
            CanaryCase::new(
                "strict_two_tool_core_pr03",
                CanaryDomain::StrictTwoToolCore,
                |seed| verify_strict_two_tool_invariants(seed, &RealToolRegistrySut),
            )
            .with_canary(
                "tool_registry/unauthorized_third_tool_accepted",
                "Injecting an unauthorized 3rd built-in tool outside bash/view_image must be caught",
                "[INV-5.1]",
                |seed| verify_strict_two_tool_invariants(seed, &InjectUnauthorizedThirdToolSut),
            )
            .with_canary(
                "tool_registry/invalid_arguments_bypass",
                "Bypassing structured tool argument validation must be caught",
                "[INV-5.2]",
                |seed| verify_strict_two_tool_invariants(seed, &BypassArgumentValidationSut),
            ),
        )
        .with_case(
            CanaryCase::new(
                "workspace_pr09_and_board_card_invariants",
                CanaryDomain::WorkspaceAndBoard,
                |seed| run_domain6(seed, |base| base),
            )
            .with_canary(
                "workspace_pr09/dirty_worktree_teardown_data_loss",
                "Force-deleting a dirty worktree via SwarmManager on non-force teardown must be caught fail-closed",
                "[INV-6.1]",
                |seed| run_domain6(seed, |inner| AllowDirtyWorktreeDataLossSut { inner }),
            )
            .with_canary(
                "board/sequence_regression_accepted",
                "Accepting non-monotonic board.jsonl sequence regression must be caught",
                "[INV-6.2]",
                |seed| run_domain6(seed, |inner| AcceptBoardSequenceRegressionSut { inner }),
            )
            .with_canary(
                "card/invalid_state_regression_accepted",
                "Regressing a terminal Resolved card back to Open must be caught",
                "[INV-6.3]",
                |seed| run_domain6(seed, |inner| AllowCardStateRegressionSut { inner }),
            ),
        )
}

#[test]
fn canary_mutation_suite_passes_all_baselines_and_catches_all_22_canaries() {
    let suite = build_full_canary_suite();
    assert_eq!(suite.case_count(), 6, "must cover all 6 core domains");
    assert_eq!(
        suite.total_canaries(),
        22,
        "must register all 22 distinct invariant-breaking canaries (>= 15 required)"
    );

    let report = suite.run(0xE951_1041);
    report.assert_all_caught();

    let by_domain = report.counts_by_domain();
    for domain in CanaryDomain::ALL {
        assert!(
            by_domain.get(&domain).copied().unwrap_or(0) >= 2,
            "domain {domain} must have at least 2 canaries"
        );
    }
    assert_eq!(report.caught_canaries(), 22);
    assert!(report.escaped_canaries().is_empty());
    assert!(report.wrong_reason_canaries().is_empty());
    assert!(report.failed_baselines().is_empty());
}

#[test]
fn canary_suite_verdicts_and_failure_reasons_are_byte_identical_across_repeated_runs() {
    let suite = build_full_canary_suite();
    for seed in [1u64, 42, 0xCAFE_BABE] {
        let run1 = suite.run(seed);
        let run2 = suite.run(seed);
        run1.assert_all_caught();
        run2.assert_all_caught();

        let transcript1 = run1.canonical_transcript();
        let transcript2 = run2.canonical_transcript();
        assert_eq!(
            transcript1.as_bytes(),
            transcript2.as_bytes(),
            "canary suite transcript must be byte-identical across repeated runs for seed={seed}"
        );
        assert_eq!(run1, run2);
    }
}

#[test]
#[should_panic(expected = "CANARY ESCAPED")]
fn canary_harness_loudly_rejects_any_escaped_mutation() {
    let suite = CanarySuite::new().with_case(
        CanaryCase::new(
            "meta_escaped_canary_proof",
            CanaryDomain::StrictTwoToolCore,
            |seed| verify_strict_two_tool_invariants(seed, &RealToolRegistrySut),
        )
        .with_canary(
            "deliberately_escaped_canary",
            "proves harness panics loudly if a verifier ever returns Ok on a mutation",
            "[INV-5.1]",
            |_seed| Ok(()),
        ),
    );
    let report = suite.run(1234);
    report.assert_all_caught();
}

#[test]
#[should_panic(expected = "CANARY WRONG REASON")]
fn canary_harness_loudly_rejects_wrong_invariant_reason() {
    let suite = CanarySuite::new().with_case(
        CanaryCase::new(
            "meta_wrong_reason_canary_proof",
            CanaryDomain::StrictTwoToolCore,
            |seed| verify_strict_two_tool_invariants(seed, &RealToolRegistrySut),
        )
        .with_canary(
            "mismatched_reason_canary",
            "proves harness rejects Err that trips the wrong invariant",
            "[INV-5.2]",
            |seed| verify_strict_two_tool_invariants(seed, &InjectUnauthorizedThirdToolSut),
        ),
    );
    let report = suite.run(1234);
    report.assert_all_caught();
}
