use std::collections::{BTreeMap, BTreeSet};

pub use epsilon_crypto::{
    BusTransport, EnvelopeCipher, JoinCertAuthorizer, SignatureSigner, SignatureVerifier,
    canonical_join_cert_payload, constant_time_eq, decode_base64, encode_base64, hash_swarm_id,
    issue_join_cert, open_rendezvous_envelope, rendezvous_aad, seal_rendezvous_envelope, sha256,
    sha256_hex, verify_join_cert,
};
use epsilon_proto::{
    AlertSeverity, BoardPayload, CardKind, CardPayload, CardTriageOp, CausalClock, EntryId,
    EntryKind, FileTransferChunk, FileTransferHeader, PeerId, ScopeId, SessionEntry, SessionId,
    SignedJoinCert, SwarmId, SyncEnvelope, SyncOpKind,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::base64::exact_base64_decoded_len;
use crate::board_events::{
    BubbleSyncOp, CausalSnapshot, ScopeBoardEventPayload, SubscriptionSyncOp,
};
use crate::error::{CoreError, CoreResult};

const MAX_ID_LEN: usize = 128;
const INITIAL_TRANSFER_BUF_CAP: usize = 64 * 1024;

/// Causal happened-before boundary captured from a committed `RevokeCert` envelope (`PR-01`,
/// `PR-08`, ADR 0021). An op signed by a revoked certificate is considered a preserved historical
/// DAG ancestor iff it strictly happened-before at least one committed `RevokeCert` for that cert.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RevocationCutoff {
    rev_lamport_ts: u64,
    rev_author_peer: PeerId,
    rev_author_seq: u64,
    clock: CausalClock,
}

impl RevocationCutoff {
    fn op_strictly_precedes(
        &self,
        author_peer: &PeerId,
        author_seq: u64,
        op_lamport_ts: u64,
        op_clock: &CausalClock,
    ) -> bool {
        author_seq > 0
            && author_seq <= self.clock.get(author_peer)
            && op_lamport_ts < self.rev_lamport_ts
            && op_clock.get(&self.rev_author_peer) < self.rev_author_seq
    }
}

/// Deterministic offline multi-master causal/CRDT sync log (`[D40]`, `PR-01`, `PR-08`, ADR 0016).
///
/// Operations are keyed by total deterministic order `(lamport_ts, author_peer, op_id)` so all
/// peers converge to byte-identical board logs and causal clocks regardless of arrival order or
/// duplicate retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineSwarmSync {
    swarm_id: SwarmId,
    ops: BTreeMap<(u64, PeerId, String), SyncEnvelope>,
    seen_op_ids: BTreeSet<String>,
    op_digests: BTreeMap<String, [u8; 32]>,
    op_certs: BTreeMap<String, String>,
    author_seqs: BTreeMap<PeerId, BTreeMap<u64, String>>,
    clock: CausalClock,
    revoked_certs: BTreeSet<String>,
    revocation_cutoffs: BTreeMap<String, BTreeMap<(u64, PeerId, String), RevocationCutoff>>,
    max_lamport_ts: u64,
}

impl OfflineSwarmSync {
    pub fn new(swarm_id: SwarmId) -> Self {
        Self {
            swarm_id,
            ops: BTreeMap::new(),
            seen_op_ids: BTreeSet::new(),
            op_digests: BTreeMap::new(),
            op_certs: BTreeMap::new(),
            author_seqs: BTreeMap::new(),
            clock: CausalClock::new(),
            revoked_certs: BTreeSet::new(),
            revocation_cutoffs: BTreeMap::new(),
            max_lamport_ts: 0,
        }
    }

    pub fn swarm_id(&self) -> &SwarmId {
        &self.swarm_id
    }

    pub fn clock(&self) -> &CausalClock {
        &self.clock
    }

    pub fn seen_op_ids(&self) -> &BTreeSet<String> {
        &self.seen_op_ids
    }

    pub fn op_digests(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.op_digests
    }

    pub fn op_certs(&self) -> &BTreeMap<String, String> {
        &self.op_certs
    }

    pub fn revoked_certs(&self) -> &BTreeSet<String> {
        &self.revoked_certs
    }

    fn is_historical_under_revocation(
        &self,
        cert_id: &str,
        author_peer: &PeerId,
        author_seq: u64,
        op_lamport_ts: u64,
        op_clock: &CausalClock,
    ) -> bool {
        self.revocation_cutoffs.get(cert_id).is_some_and(|cutoffs| {
            !cutoffs.is_empty()
                && cutoffs.values().all(|c| {
                    c.op_strictly_precedes(author_peer, author_seq, op_lamport_ts, op_clock)
                })
        })
    }

    pub fn ops(&self) -> &BTreeMap<(u64, PeerId, String), SyncEnvelope> {
        &self.ops
    }

    pub fn max_lamport_ts(&self) -> u64 {
        self.max_lamport_ts
    }

    pub fn next_lamport_ts(&self) -> u64 {
        self.max_lamport_ts.saturating_add(1)
    }

    /// Propagate all revocations recorded in this sync log into `authz`.
    pub fn sync_revocations_to(&self, authz: &mut JoinCertAuthorizer) {
        for cert_id in &self.revoked_certs {
            authz.revoke_cert(cert_id.clone());
        }
    }

    /// Construct and sign a new [`SyncEnvelope`] advancing this peer's logical Lamport timestamp
    /// and causal clock without mutating `self`; callers should feed the result to [`Self::apply`].
    pub fn create_signed_envelope(
        &self,
        op_id: impl Into<String>,
        author_peer: PeerId,
        created_at_ms: u64,
        kind: SyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> SyncEnvelope {
        let mut next_clock = self.clock.clone();
        next_clock.tick(&author_peer);
        let mut env = SyncEnvelope {
            op_id: op_id.into(),
            swarm_id: self.swarm_id.clone(),
            author_peer,
            lamport_ts: self.next_lamport_ts(),
            clock: next_clock,
            created_at_ms,
            kind,
            signature_hex: String::new(),
        };
        let payload = env.canonical_bytes();
        env.signature_hex = signer.sign(&payload);
        env
    }

    /// Verify, authorize, deduplicate, and apply one signed [`SyncEnvelope`].
    ///
    /// Returns `Ok(true)` if newly applied, `Ok(false)` if an already-seen `op_id` was
    /// idempotently ignored, or `Err(_)` fail-closed on any auth, signature, role, or schema error.
    pub fn apply(
        &mut self,
        env: SyncEnvelope,
        cert: &SignedJoinCert,
        now_ms: u64,
        authz: &JoinCertAuthorizer,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<bool> {
        validate_non_empty_id("op_id", &env.op_id)?;
        PeerId::parse(env.author_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        if env.swarm_id != self.swarm_id {
            return Err(CoreError::InvalidState(format!(
                "sync envelope swarm_id '{}' does not match local swarm '{}'",
                env.swarm_id, self.swarm_id
            )));
        }
        if env.signature_hex.is_empty() {
            return Err(CoreError::InvalidState(
                "sync envelope missing signature".to_owned(),
            ));
        }
        for peer in env.clock.entries.keys() {
            PeerId::parse(peer.as_str()).map_err(CoreError::InvalidEntry)?;
        }
        let author_seq = env.clock.get(&env.author_peer);
        if author_seq == 0 {
            return Err(CoreError::InvalidState(format!(
                "sync envelope '{}' must have author_seq > 0 for author '{}'",
                env.op_id, env.author_peer
            )));
        }
        validate_sync_op_kind(&env.kind)?;

        // Causal-watermark tombstone revocation (ADR 0021, PR-01, PR-08):
        // Historical ops causally preceding a RevokeCert watermark remain valid even when
        // delivered out of order during anti-entropy; any op exceeding the watermark fails closed.
        let role = if self.revoked_certs.contains(&cert.claims.cert_id) {
            if !self.is_historical_under_revocation(
                &cert.claims.cert_id,
                &env.author_peer,
                author_seq,
                env.lamport_ts,
                &env.clock,
            ) {
                return Err(CoreError::InvalidState(format!(
                    "join cert '{}' is revoked in swarm sync state",
                    cert.claims.cert_id
                )));
            }
            let historical_authz = JoinCertAuthorizer::new(
                authz.ca_public_key_hex(),
                authz.swarm_id().clone(),
                authz.project().cloned(),
            );
            historical_authz.authorize(cert, &env.author_peer, now_ms, verifier)?
        } else {
            authz.authorize(cert, &env.author_peer, now_ms, verifier)?
        };
        if cert.claims.swarm_id != self.swarm_id {
            return Err(CoreError::InvalidState(format!(
                "join cert swarm_id '{}' does not match sync swarm '{}'",
                cert.claims.swarm_id, self.swarm_id
            )));
        }

        // Verify envelope signature against the author peer's Ed25519 identity.
        let payload = env.canonical_bytes();
        if !verifier.verify(env.author_peer.as_str(), &payload, &env.signature_hex) {
            return Err(CoreError::InvalidState(format!(
                "sync envelope '{}' failed author peer signature verification",
                env.op_id
            )));
        }

        // Enforce role capabilities per operation kind.
        match &env.kind {
            SyncOpKind::BoardPost { .. }
            | SyncOpKind::BoardPostV2 { .. }
            | SyncOpKind::BoardResolve { .. }
            | SyncOpKind::MemberStateUpdate { .. } => {
                if !role.can_post_board() {
                    return Err(CoreError::InvalidState(format!(
                        "peer role '{role:?}' is not authorized to post swarm operations"
                    )));
                }
            }
            SyncOpKind::RevokeCert { .. } => {
                if !role.can_admin_swarm() {
                    return Err(CoreError::InvalidState(format!(
                        "peer role '{role:?}' is not authorized to revoke certificates"
                    )));
                }
            }
        }

        self.dedup_and_commit_envelope(env, &payload, author_seq, Some(cert.claims.cert_id.clone()))
    }

    /// Verify, deduplicate, and apply a peer-signed [`SyncEnvelope`] when swarm membership is
    /// already authenticated by an outer layer (e.g. local signed post or AEAD `SwarmKey`
    /// rendezvous channel) without an explicit `JoinCertAuthorizer` (`[D40]`, `[D71]`, `PR-08`).
    ///
    /// Still strictly enforces structural validation, swarm scope match, author Ed25519 signature
    /// verification, canonical digest equivocation protection, and `(author_peer, author_seq)`
    /// equivocation protection fail-closed.
    pub fn apply_peer_signed(
        &mut self,
        env: SyncEnvelope,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<bool> {
        if matches!(env.kind, SyncOpKind::RevokeCert { .. }) {
            return Err(CoreError::InvalidState(
                "SyncOpKind::RevokeCert requires authorized JoinCertAuthorizer admin role via OfflineSwarmSync::apply"
                    .to_owned(),
            ));
        }
        let author_seq = self.validate_envelope_structure(&env)?;
        let payload = env.canonical_bytes();
        if !verifier.verify(env.author_peer.as_str(), &payload, &env.signature_hex) {
            return Err(CoreError::InvalidState(format!(
                "sync envelope '{}' failed author peer signature verification",
                env.op_id
            )));
        }
        self.dedup_and_commit_envelope(env, &payload, author_seq, None)
    }

    /// Replay a previously verified [`SyncEnvelope`] from durable local `<swarm_dir>/sync_log.jsonl`
    /// during daemon restart recovery without failing on expired historical join certs (`PR-01`,
    /// `PR-08`). Still enforces structural validation, swarm scope, and equivocation invariants.
    pub fn reload_persisted_envelope(&mut self, env: SyncEnvelope) -> CoreResult<bool> {
        let author_seq = self.validate_envelope_structure(&env)?;
        let payload = env.canonical_bytes();
        self.dedup_and_commit_envelope(env, &payload, author_seq, None)
    }

    fn validate_envelope_structure(&self, env: &SyncEnvelope) -> CoreResult<u64> {
        validate_non_empty_id("op_id", &env.op_id)?;
        PeerId::parse(env.author_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        if env.swarm_id != self.swarm_id {
            return Err(CoreError::InvalidState(format!(
                "sync envelope swarm_id '{}' does not match local swarm '{}'",
                env.swarm_id, self.swarm_id
            )));
        }
        if env.signature_hex.is_empty() {
            return Err(CoreError::InvalidState(
                "sync envelope missing signature".to_owned(),
            ));
        }
        for peer in env.clock.entries.keys() {
            PeerId::parse(peer.as_str()).map_err(CoreError::InvalidEntry)?;
        }
        let author_seq = env.clock.get(&env.author_peer);
        if author_seq == 0 {
            return Err(CoreError::InvalidState(format!(
                "sync envelope '{}' must have author_seq > 0 for author '{}'",
                env.op_id, env.author_peer
            )));
        }
        validate_sync_op_kind(&env.kind)?;
        Ok(author_seq)
    }

    fn dedup_and_commit_envelope(
        &mut self,
        env: SyncEnvelope,
        payload: &[u8],
        author_seq: u64,
        cert_id: Option<String>,
    ) -> CoreResult<bool> {
        // Idempotent deduplication by op_id with canonical digest check (rejects same-peer
        // equivocation and cross-peer op_id hijacking fail-closed).
        let incoming_digest = sha256(payload);
        if let Some(existing_digest) = self.op_digests.get(&env.op_id) {
            if constant_time_eq(existing_digest, &incoming_digest) {
                return Ok(false);
            }
            return Err(CoreError::InvalidState(format!(
                "sync envelope '{}' conflicts with existing operation digest (equivocation or op_id hijacking)",
                env.op_id
            )));
        }

        // Reject duplicate author_seq equivocation (different op_id claiming the same author sequence).
        if let Some(existing_op_id) = self
            .author_seqs
            .get(&env.author_peer)
            .and_then(|seqs| seqs.get(&author_seq))
            && existing_op_id != &env.op_id
        {
            return Err(CoreError::InvalidState(format!(
                "sync envelope '{}' equivocates on author '{}' sequence {} (already bound to '{}')",
                env.op_id, env.author_peer, author_seq, existing_op_id
            )));
        }

        // Commit atomically using causal-watermark tombstone cert revocation (ADR 0021, PR-01, PR-08):
        // Historical ops causally observed at or before `env.clock` are NEVER deleted; only ops
        // strictly exceeding the revocation watermark are excluded so out-of-order peers converge
        // 100% byte-identically.
        let newly_revoked_cert = if let SyncOpKind::RevokeCert { ref cert_id } = env.kind {
            self.revoked_certs.insert(cert_id.clone());
            self.revocation_cutoffs
                .entry(cert_id.clone())
                .or_default()
                .insert(
                    (env.lamport_ts, env.author_peer.clone(), env.op_id.clone()),
                    RevocationCutoff {
                        rev_lamport_ts: env.lamport_ts,
                        rev_author_peer: env.author_peer.clone(),
                        rev_author_seq: author_seq,
                        clock: env.clock.clone(),
                    },
                );
            Some(cert_id.clone())
        } else {
            None
        };

        self.seen_op_ids.insert(env.op_id.clone());
        self.op_digests.insert(env.op_id.clone(), incoming_digest);
        if let Some(cid) = cert_id {
            self.op_certs.insert(env.op_id.clone(), cid);
        }

        let seqs = self.author_seqs.entry(env.author_peer.clone()).or_default();
        seqs.insert(author_seq, env.op_id.clone());
        let prefix = contiguous_prefix(seqs);
        if prefix > 0 {
            self.clock.entries.insert(env.author_peer.clone(), prefix);
        } else {
            self.clock.entries.remove(&env.author_peer);
        }

        self.max_lamport_ts = self.max_lamport_ts.max(env.lamport_ts);
        let key = (env.lamport_ts, env.author_peer.clone(), env.op_id.clone());
        self.ops.insert(key, env);
        if newly_revoked_cert.is_some() {
            self.exclude_post_revocation_ops_fixpoint();
        }
        Ok(true)
    }

    /// Rebuild `revoked_certs` and `revocation_cutoffs` from surviving `ops` and exclude any
    /// non-historical ops signed by currently revoked certs until reaching fixpoint (`PR-01`,
    /// `PR-08`, ADR 0021). Iterating to fixpoint ensures an excluded `RevokeCert` authored by a
    /// revoked admin can never leave ghost revocations behind, while preserving all causally-
    /// preceding historical ancestors intact.
    fn exclude_post_revocation_ops_fixpoint(&mut self) {
        let mut any_excluded = false;
        loop {
            self.revoked_certs.clear();
            self.revocation_cutoffs.clear();
            for env in self.ops.values() {
                if let SyncOpKind::RevokeCert { ref cert_id } = env.kind {
                    let rev_seq = env.clock.get(&env.author_peer);
                    self.revoked_certs.insert(cert_id.clone());
                    self.revocation_cutoffs
                        .entry(cert_id.clone())
                        .or_default()
                        .insert(
                            (env.lamport_ts, env.author_peer.clone(), env.op_id.clone()),
                            RevocationCutoff {
                                rev_lamport_ts: env.lamport_ts,
                                rev_author_peer: env.author_peer.clone(),
                                rev_author_seq: rev_seq,
                                clock: env.clock.clone(),
                            },
                        );
                }
            }

            let mut excluded_op_ids = BTreeSet::new();
            for env in self.ops.values() {
                if let Some(cid) = self.op_certs.get(&env.op_id)
                    && self.revoked_certs.contains(cid)
                    && !self.is_historical_under_revocation(
                        cid,
                        &env.author_peer,
                        env.clock.get(&env.author_peer),
                        env.lamport_ts,
                        &env.clock,
                    )
                {
                    excluded_op_ids.insert(env.op_id.clone());
                }
            }
            if excluded_op_ids.is_empty() {
                break;
            }
            any_excluded = true;
            self.ops
                .retain(|_, env| !excluded_op_ids.contains(&env.op_id));
            for op_id in &excluded_op_ids {
                self.seen_op_ids.remove(op_id);
                self.op_digests.remove(op_id);
                self.op_certs.remove(op_id);
            }
        }

        if !any_excluded {
            return;
        }
        self.author_seqs.clear();
        self.clock = CausalClock::new();
        self.max_lamport_ts = 0;
        for env in self.ops.values() {
            let seq = env.clock.get(&env.author_peer);
            let seqs = self.author_seqs.entry(env.author_peer.clone()).or_default();
            seqs.insert(seq, env.op_id.clone());
            self.max_lamport_ts = self.max_lamport_ts.max(env.lamport_ts);
        }
        for (peer, seqs) in &self.author_seqs {
            let prefix = contiguous_prefix(seqs);
            if prefix > 0 {
                self.clock.entries.insert(peer.clone(), prefix);
            }
        }
    }

    /// Compute the exact missing operations that `remote_clock` has not yet observed, returned
    /// in deterministic total order `(lamport_ts, author_peer, op_id)`.
    pub fn diff_since(&self, remote_clock: &CausalClock) -> Vec<SyncEnvelope> {
        self.ops
            .values()
            .filter(|env| env.clock.get(&env.author_peer) > remote_clock.get(&env.author_peer))
            .cloned()
            .collect()
    }

    /// Compute exact missing operations against a remote peer's `seen_op_ids` set (useful for
    /// anti-entropy catch-up when transient packet drops create non-contiguous gaps).
    pub fn diff_missing_ops(&self, remote_seen_op_ids: &BTreeSet<String>) -> Vec<SyncEnvelope> {
        self.ops
            .values()
            .filter(|env| !remote_seen_op_ids.contains(&env.op_id))
            .cloned()
            .collect()
    }

    /// Return all board posts as a 1-indexed deterministic sequence guaranteed byte-identical
    /// across peers holding the same op set, regardless of arrival order (`PR-01`).
    pub fn ordered_board_posts(&self) -> Vec<(u64, &SyncEnvelope)> {
        self.ops
            .values()
            .filter(|env| {
                matches!(
                    env.kind,
                    SyncOpKind::BoardPost { .. }
                        | SyncOpKind::BoardPostV2 { .. }
                        | SyncOpKind::BoardResolve { .. }
                )
            })
            .enumerate()
            .map(|(idx, env)| ((idx as u64) + 1, env))
            .collect()
    }
}

fn contiguous_prefix(seqs: &BTreeMap<u64, String>) -> u64 {
    let mut expected: u64 = 1;
    for &seq in seqs.keys() {
        if seq == expected {
            if let Some(next) = expected.checked_add(1) {
                expected = next;
            } else {
                return u64::MAX;
            }
        } else if seq > expected {
            break;
        }
    }
    expected - 1
}

/// Strictly validate a relative file transfer path (`[D61]`, `PR-08`).
///
/// Rejects empty paths, absolute paths, `.` / `..` traversal segments, backslashes (`\`),
/// colons (`:`, blocking Windows drive letters, NTFS ADS, and `host:path` confusion),
/// consecutive or trailing slashes, NUL/control characters, and leading `-` (flag injection).
pub fn validate_transfer_rel_path(rel_path: &str) -> CoreResult<()> {
    if rel_path.is_empty() {
        return Err(CoreError::InvalidEntry(
            "file transfer rel_path must not be empty".to_owned(),
        ));
    }
    if rel_path.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(
            "file transfer rel_path contains NUL or control characters".to_owned(),
        ));
    }
    if rel_path.contains('\\') {
        return Err(CoreError::InvalidEntry(format!(
            "file transfer rel_path '{rel_path}' must not contain backslashes"
        )));
    }
    if rel_path.contains(':') {
        return Err(CoreError::InvalidEntry(format!(
            "file transfer rel_path '{rel_path}' must not contain colons"
        )));
    }
    if rel_path.starts_with('/') {
        return Err(CoreError::InvalidEntry(format!(
            "file transfer rel_path '{rel_path}' must be relative, not absolute"
        )));
    }
    if rel_path.starts_with('-') {
        return Err(CoreError::InvalidEntry(format!(
            "file transfer rel_path '{rel_path}' must not start with '-'"
        )));
    }
    for segment in rel_path.split('/') {
        if segment.is_empty() {
            return Err(CoreError::InvalidEntry(format!(
                "file transfer rel_path '{rel_path}' contains empty path segment"
            )));
        }
        if segment == "." || segment == ".." {
            return Err(CoreError::InvalidEntry(format!(
                "file transfer rel_path '{rel_path}' must not contain '.' or '..' segments"
            )));
        }
        if segment.starts_with('-') {
            return Err(CoreError::InvalidEntry(format!(
                "file transfer rel_path '{rel_path}' segment '{segment}' must not start with '-'"
            )));
        }
    }
    Ok(())
}

/// Split `data` into a validated [`FileTransferHeader`] and sequential [`FileTransferChunk`]s
/// (`[D61]`, ADR 0016).
pub fn chunk_file_for_transfer(
    transfer_id: impl Into<String>,
    rel_path: impl Into<String>,
    data: &[u8],
    chunk_size: usize,
) -> CoreResult<(FileTransferHeader, Vec<FileTransferChunk>)> {
    let transfer_id = transfer_id.into();
    let rel_path = rel_path.into();
    validate_non_empty_id("transfer_id", &transfer_id)?;
    validate_transfer_rel_path(&rel_path)?;
    if chunk_size == 0 {
        return Err(CoreError::InvalidEntry(
            "file transfer chunk_size must be > 0".to_owned(),
        ));
    }

    let header = FileTransferHeader {
        transfer_id: transfer_id.clone(),
        rel_path,
        total_bytes: data.len() as u64,
        sha256_hex: sha256_hex(data),
    };

    if data.is_empty() {
        return Ok((
            header,
            vec![FileTransferChunk {
                transfer_id,
                offset: 0,
                data_b64: String::new(),
                eof: true,
            }],
        ));
    }

    let total = data.len();
    let mut chunks = Vec::with_capacity(total.div_ceil(chunk_size));
    let mut offset = 0usize;
    while offset < total {
        let end = offset.saturating_add(chunk_size).min(total);
        chunks.push(FileTransferChunk {
            transfer_id: transfer_id.clone(),
            offset: offset as u64,
            data_b64: encode_base64(&data[offset..end]),
            eof: end == total,
        });
        offset = end;
    }

    Ok((header, chunks))
}

/// Fail-closed chunked file transfer assembler (`[D61]`, `PR-08`, ADR 0016).
#[derive(Debug, Clone)]
pub struct FileTransferReceiver {
    header: FileTransferHeader,
    max_bytes: u64,
    buffer: Vec<u8>,
    completed: bool,
}

impl FileTransferReceiver {
    /// Initialize a receiver after validating `header` and enforcing `max_bytes`.
    pub fn new(header: FileTransferHeader, max_bytes: u64) -> CoreResult<Self> {
        validate_non_empty_id("transfer_id", &header.transfer_id)?;
        validate_transfer_rel_path(&header.rel_path)?;
        validate_sha256_hex(&header.sha256_hex)?;
        if header.total_bytes > max_bytes {
            return Err(CoreError::InvalidState(format!(
                "file transfer '{}' total_bytes {} exceeds max_bytes {max_bytes}",
                header.transfer_id, header.total_bytes
            )));
        }
        let initial_cap = usize::try_from(header.total_bytes.min(INITIAL_TRANSFER_BUF_CAP as u64))
            .map_err(|_| {
                CoreError::InvalidState("file transfer size does not fit in memory".to_owned())
            })?;
        Ok(Self {
            header,
            max_bytes,
            buffer: Vec::with_capacity(initial_cap),
            completed: false,
        })
    }

    pub fn header(&self) -> &FileTransferHeader {
        &self.header
    }

    pub fn received_bytes(&self) -> u64 {
        self.buffer.len() as u64
    }

    pub fn is_complete(&self) -> bool {
        self.completed
    }

    /// Validate and append one sequential [`FileTransferChunk`].
    ///
    /// Returns `Ok(true)` when `chunk.eof` completes and verifies the transfer, or `Ok(false)`
    /// while additional chunks are expected.
    pub fn push_chunk(&mut self, chunk: &FileTransferChunk) -> CoreResult<bool> {
        if self.completed {
            return Err(CoreError::InvalidState(format!(
                "file transfer '{}' already completed; rejecting post-EOF chunk",
                self.header.transfer_id
            )));
        }
        if chunk.transfer_id != self.header.transfer_id {
            return Err(CoreError::InvalidState(format!(
                "chunk transfer_id '{}' does not match active transfer '{}'",
                chunk.transfer_id, self.header.transfer_id
            )));
        }
        let expected_offset = self.buffer.len() as u64;
        if chunk.offset != expected_offset {
            return Err(CoreError::InvalidState(format!(
                "file transfer '{}' chunk offset mismatch: expected {expected_offset}, got {}",
                self.header.transfer_id, chunk.offset
            )));
        }

        // Check decoded size bound before allocating decode buffer (PR-08 OOM defense).
        let decoded_len = exact_base64_decoded_len(chunk.data_b64.as_bytes())? as u64;
        let next_len = expected_offset
            .checked_add(decoded_len)
            .ok_or_else(|| CoreError::InvalidState("file transfer length overflow".to_owned()))?;
        if next_len > self.max_bytes {
            return Err(CoreError::InvalidState(format!(
                "file transfer '{}' would reach {next_len} bytes, exceeding max_bytes {}",
                self.header.transfer_id, self.max_bytes
            )));
        }
        if next_len > self.header.total_bytes {
            return Err(CoreError::InvalidState(format!(
                "file transfer '{}' chunk exceeds declared total_bytes {} (would reach {next_len})",
                self.header.transfer_id, self.header.total_bytes
            )));
        }

        if chunk.eof && next_len != self.header.total_bytes {
            return Err(CoreError::InvalidState(format!(
                "file transfer '{}' truncated at EOF: received {next_len} bytes, expected {}",
                self.header.transfer_id, self.header.total_bytes
            )));
        }

        let decoded = decode_base64(&chunk.data_b64)?;
        if decoded.is_empty() && !chunk.eof {
            return Err(CoreError::InvalidEntry(format!(
                "file transfer '{}' received empty non-EOF chunk",
                self.header.transfer_id
            )));
        }
        let prev_len = self.buffer.len();
        self.buffer.extend_from_slice(&decoded);

        if chunk.eof {
            let actual_sha = sha256_hex(&self.buffer);
            if !constant_time_eq(actual_sha.as_bytes(), self.header.sha256_hex.as_bytes()) {
                self.buffer.truncate(prev_len);
                return Err(CoreError::InvalidState(format!(
                    "file transfer '{}' SHA-256 mismatch: expected {}, got {actual_sha}",
                    self.header.transfer_id, self.header.sha256_hex
                )));
            }
            self.completed = true;
            return Ok(true);
        }

        Ok(false)
    }

    /// Consume the receiver and return the verified file payload once EOF has succeeded.
    pub fn finish(self) -> CoreResult<Vec<u8>> {
        if !self.completed {
            return Err(CoreError::InvalidState(format!(
                "file transfer '{}' has not reached verified EOF ({}/{} bytes)",
                self.header.transfer_id,
                self.buffer.len(),
                self.header.total_bytes
            )));
        }
        Ok(self.buffer)
    }
}

fn validate_non_empty_id(label: &str, value: &str) -> CoreResult<()> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(CoreError::InvalidEntry(format!(
            "invalid {label}: must be 1..={MAX_ID_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(format!(
            "invalid {label}: contains NUL or control characters"
        )));
    }
    Ok(())
}

fn validate_sha256_hex(hex: &str) -> CoreResult<()> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CoreError::InvalidEntry(
            "invalid sha256_hex: must be exactly 64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Maximum length in UTF-8 bytes/chars for `delegated_by` provenance (`PR-08`).
pub const MAX_DELEGATED_BY_LEN: usize = 128;

/// Maximum length in UTF-8 bytes/chars for a single hop inside `delegated_by` (`PR-08`).
pub const MAX_DELEGATION_HOP_LEN: usize = 64;

/// Maximum number of hops in a chained `delegated_by` provenance string (`PR-08`).
pub const MAX_DELEGATION_HOPS: usize = 4;

/// Canonical zero-whitespace delimiter separating hops in chained provenance (`PR-08`).
pub const DELEGATION_CHAIN_SEP: &str = "->";

/// Strongly-typed validated chained provenance (`PR-08`), serialized with `"->"` delimiter
/// (e.g. `"user"` or `"user->chief-of-staff"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationChain {
    hops: Vec<String>,
}

impl DelegationChain {
    /// Parse and validate a raw `delegated_by` string (single-hop `"user"` or chained
    /// `"user->chief-of-staff"`).
    pub fn parse(raw: &str) -> CoreResult<Self> {
        let trimmed = raw.trim();
        let cleaned = trimmed.strip_prefix('@').unwrap_or(trimmed);
        if cleaned.is_empty() {
            return Err(CoreError::InvalidEntry(
                "'delegated_by' must not be empty".to_owned(),
            ));
        }
        if cleaned.len() > MAX_DELEGATED_BY_LEN || cleaned.chars().count() > MAX_DELEGATED_BY_LEN {
            return Err(CoreError::InvalidEntry(format!(
                "'delegated_by' must be <= {MAX_DELEGATED_BY_LEN} characters"
            )));
        }
        if cleaned
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '@')
        {
            return Err(CoreError::InvalidEntry(format!(
                "'delegated_by' ('{cleaned}') contains invalid whitespace, '@', or control characters"
            )));
        }
        let hops: Vec<String> = cleaned
            .split(DELEGATION_CHAIN_SEP)
            .map(str::to_owned)
            .collect();
        Self::from_hops(hops)
    }

    /// Construct and validate a `DelegationChain` from individual hop strings.
    pub fn from_hops(hops: Vec<String>) -> CoreResult<Self> {
        if hops.is_empty() {
            return Err(CoreError::InvalidEntry(
                "'delegated_by' must contain at least one hop".to_owned(),
            ));
        }
        if hops.len() > MAX_DELEGATION_HOPS {
            return Err(CoreError::InvalidEntry(format!(
                "'delegated_by' exceeds maximum of {MAX_DELEGATION_HOPS} hops"
            )));
        }
        let mut seen_lower: Vec<String> = Vec::with_capacity(hops.len());
        for (idx, hop) in hops.iter().enumerate() {
            if hop.is_empty() {
                return Err(CoreError::InvalidEntry(
                    "'delegated_by' contains an empty hop".to_owned(),
                ));
            }
            if hop.len() > MAX_DELEGATION_HOP_LEN || hop.chars().count() > MAX_DELEGATION_HOP_LEN {
                return Err(CoreError::InvalidEntry(format!(
                    "'delegated_by' hop '{hop}' exceeds maximum of {MAX_DELEGATION_HOP_LEN} characters"
                )));
            }
            if hop
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '@')
            {
                return Err(CoreError::InvalidEntry(format!(
                    "'delegated_by' hop '{hop}' contains invalid whitespace, '@', or control characters"
                )));
            }
            if idx > 0 && hop.eq_ignore_ascii_case("user") {
                return Err(CoreError::InvalidEntry(
                    "'user' can only appear as the root principal (hop 0) in 'delegated_by'"
                        .to_owned(),
                ));
            }
            let lower = hop.to_ascii_lowercase();
            if seen_lower.contains(&lower) {
                return Err(CoreError::InvalidEntry(format!(
                    "duplicate hop '{hop}' in 'delegated_by' chain is not allowed"
                )));
            }
            seen_lower.push(lower);
        }
        let canonical = hops.join(DELEGATION_CHAIN_SEP);
        if canonical.len() > MAX_DELEGATED_BY_LEN
            || canonical.chars().count() > MAX_DELEGATED_BY_LEN
        {
            return Err(CoreError::InvalidEntry(format!(
                "'delegated_by' must be <= {MAX_DELEGATED_BY_LEN} characters"
            )));
        }
        Ok(Self { hops })
    }

    /// Parse and validate `raw` against acting sender `from`, enforcing hard anti-impersonation
    /// and cycle / self-delegation prevention (`PR-08`).
    pub fn validate_for_sender(from: &str, raw: &str) -> CoreResult<Self> {
        let from_norm = from.trim().trim_start_matches('@');
        if from_norm.is_empty() {
            return Err(CoreError::InvalidEntry(
                "board sender 'from' must not be empty".to_owned(),
            ));
        }
        let chain = Self::parse(raw)?;
        if from_norm.eq_ignore_ascii_case("user") {
            return Err(CoreError::InvalidEntry(
                "from: \"user\" cannot be forged via delegated_by; delegated agents must post under their own identity such as \"chief-of-staff\""
                    .to_owned(),
            ));
        }
        if chain
            .hops
            .iter()
            .any(|hop| hop.eq_ignore_ascii_case(from_norm))
        {
            return Err(CoreError::InvalidEntry(format!(
                "self-delegation or cycle is not allowed: sender 'from' ('{from_norm}') must not appear in 'delegated_by' ('{}')",
                chain.to_canonical_string()
            )));
        }
        Ok(chain)
    }

    pub fn hops(&self) -> &[String] {
        &self.hops
    }

    pub fn to_canonical_string(&self) -> String {
        self.hops.join(DELEGATION_CHAIN_SEP)
    }
}

impl std::fmt::Display for DelegationChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

/// Validate and normalize non-impersonating `delegated_by` provenance (`[D83]`, `PR-08`).
///
/// Supports lossless single-hop (`"user"`) and canonical `"->"`-delimited chains
/// (`"user->chief-of-staff"`, up to 4 hops, `<= 128` chars total, `<= 64` chars per hop):
/// - Rejects empty strings/hops, whitespace/`@`/control chars, lengths `> 128`.
/// - **Hard anti-impersonation (`PR-08`)**: rejects any `delegated_by` when `from` is `"user"`.
/// - Rejects `"user"` at any hop index `> 0` (owner can only be the root principal).
/// - Rejects duplicate hops in the chain and rejects `from` appearing anywhere in the chain.
pub fn validate_delegated_by(from: &str, delegated_by: Option<&str>) -> CoreResult<Option<String>> {
    let Some(raw) = delegated_by else {
        return Ok(None);
    };
    let chain = DelegationChain::validate_for_sender(from, raw)?;
    Ok(Some(chain.to_canonical_string()))
}

fn validate_sync_op_kind(kind: &SyncOpKind) -> CoreResult<()> {
    match kind {
        SyncOpKind::BoardPost { from, .. } => {
            if from.trim().is_empty() {
                return Err(CoreError::InvalidEntry(
                    "board post 'from' must not be empty".to_owned(),
                ));
            }
            Ok(())
        }
        SyncOpKind::BoardPostV2 {
            from,
            entry_kind,
            payload,
            delegated_by,
            ..
        } => {
            if from.trim().is_empty() {
                return Err(CoreError::InvalidEntry(
                    "board post 'from' must not be empty".to_owned(),
                ));
            }
            validate_delegated_by(from, delegated_by.as_deref())?;
            if let Some(p) = payload {
                if p.kind() != *entry_kind {
                    return Err(CoreError::InvalidEntry(format!(
                        "board post v2 payload kind '{}' does not match entry kind '{}'",
                        p.kind(),
                        entry_kind
                    )));
                }
                match p {
                    BoardPayload::Card(card) => {
                        card.validate().map_err(CoreError::InvalidEntry)?;
                    }
                    BoardPayload::CardResponse(resp) => {
                        resp.validate().map_err(CoreError::InvalidEntry)?;
                    }
                    _ => {}
                }
            }
            Ok(())
        }
        SyncOpKind::BoardResolve {
            from, target_op_id, ..
        } => {
            if from.trim().is_empty() {
                return Err(CoreError::InvalidEntry(
                    "board resolve 'from' must not be empty".to_owned(),
                ));
            }
            validate_non_empty_id("target_op_id", target_op_id)
        }
        SyncOpKind::MemberStateUpdate { member, .. } => {
            if member.trim().is_empty() {
                return Err(CoreError::InvalidEntry(
                    "member state update 'member' must not be empty".to_owned(),
                ));
            }
            Ok(())
        }
        SyncOpKind::RevokeCert { cert_id } => validate_non_empty_id("cert_id", cert_id),
    }
}

// ============================================================================
// Hardened Option 3 Persistence: ScopeSyncLog & Monotonic ActiveWriterLease
// (ADR 0021, OPP-11, PR-01, PR-02, PR-06, PR-08)
// ============================================================================

/// Candidate heartbeat renewal interval for [`ActiveWriterLease`]
/// (`proposed / TBD, measure first`; per scouts-next #6 live bash telemetry p99=120.1s / max=322.8s).
pub const DEFAULT_LEASE_HEARTBEAT_MS: u64 = 10_000;

/// Candidate monotonic TTL for [`ActiveWriterLease`]
/// (`proposed / TBD, measure first`; per scouts-next #6 live bash telemetry p99=120.1s / max=322.8s).
pub const DEFAULT_LEASE_TTL_MS: u64 = 60_000;

/// Candidate pre-expiry foreground `killpg` safety margin for [`ActiveWriterLease`]
/// (`proposed / TBD, measure first`; guarantees foreground child process groups terminate before
/// another peer can acquire `epoch + 1`).
pub const DEFAULT_LEASE_PRE_EXPIRY_KILLPG_MARGIN_MS: u64 = 15_000;

/// Timing policy for a heartbeat-renewed monotonic [`ActiveWriterLease`] (`ADR 0021`).
///
/// Default values are `proposed / TBD, measure first`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveWriterLeasePolicy {
    pub heartbeat_ms: u64,
    pub ttl_ms: u64,
    pub pre_expiry_killpg_margin_ms: u64,
}

impl Default for ActiveWriterLeasePolicy {
    fn default() -> Self {
        Self {
            heartbeat_ms: DEFAULT_LEASE_HEARTBEAT_MS,
            ttl_ms: DEFAULT_LEASE_TTL_MS,
            pre_expiry_killpg_margin_ms: DEFAULT_LEASE_PRE_EXPIRY_KILLPG_MARGIN_MS,
        }
    }
}

impl ActiveWriterLeasePolicy {
    /// Validate monotonic lease policy bounds fail-closed (`PR-08`).
    pub fn validate(&self) -> CoreResult<()> {
        if self.heartbeat_ms == 0 {
            return Err(CoreError::InvalidEntry(
                "lease heartbeat_ms must be > 0".to_owned(),
            ));
        }
        if self.ttl_ms == 0 {
            return Err(CoreError::InvalidEntry(
                "lease ttl_ms must be > 0".to_owned(),
            ));
        }
        if self.pre_expiry_killpg_margin_ms >= self.ttl_ms {
            return Err(CoreError::InvalidEntry(format!(
                "lease pre_expiry_killpg_margin_ms ({}) must be strictly less than ttl_ms ({})",
                self.pre_expiry_killpg_margin_ms, self.ttl_ms
            )));
        }
        let renewal_window = self.ttl_ms.saturating_sub(self.pre_expiry_killpg_margin_ms);
        if self.heartbeat_ms >= renewal_window {
            return Err(CoreError::InvalidEntry(format!(
                "lease heartbeat_ms ({}) must be strictly less than ttl_ms - pre_expiry_killpg_margin_ms ({renewal_window})",
                self.heartbeat_ms
            )));
        }
        Ok(())
    }
}

/// Fail-closed watchdog decision returned by [`ActiveWriterLease::evaluate`] (`ADR 0021`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum LeaseGuardDecision {
    /// Lease is sync-ready, valid, and safely outside the pre-expiry `killpg` margin.
    Active { epoch: u64, remaining_ms: u64 },
    /// Post-boot / post-upgrade `SyncPending` hold: autonomous turns and side-effecting commits
    /// are rejected fail-closed until anti-entropy finishes and `mark_sync_ready()` is called.
    SyncPendingHold,
    /// Remaining monotonic lifetime is `<= pre_expiry_killpg_margin_ms`: caller must immediately
    /// cancel foreground process groups (`killpg`) and stop committing.
    PreExpiryKillpg { remaining_ms: u64 },
    /// Lease expired or suffered a monotonic clock sleep/freeze jump `>= ttl_ms` (fail-closed).
    Expired { sleep_gap_detected: bool },
}

/// Heartbeat-renewed monotonic-clock active-writer lease (`ADR 0021`, `OPP-11`, `PR-01`, `PR-08`).
///
/// Uses strictly monotonic millisecond timestamps supplied by the caller (never `SystemTime`),
/// starts in post-boot `SyncPending` hold (`sync_ready = false`), detects OS sleep/freeze clock
/// jumps `>= ttl_ms`, enforces a pre-expiry `killpg` safety margin, and fails closed on stale
/// epoch, wrong holder, `SyncPending`, or expired state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveWriterLease {
    epoch: u64,
    holder_peer: PeerId,
    policy: ActiveWriterLeasePolicy,
    last_heartbeat_mono_ms: u64,
    last_observed_mono_ms: u64,
    sync_ready: bool,
    expired: bool,
    sleep_gap_tripped: bool,
}

impl ActiveWriterLease {
    /// Create a new active-writer lease starting in `SyncPending` hold (`sync_ready = false`).
    pub fn new(
        epoch: u64,
        holder_peer: PeerId,
        now_mono_ms: u64,
        policy: ActiveWriterLeasePolicy,
    ) -> CoreResult<Self> {
        if epoch == 0 {
            return Err(CoreError::InvalidEntry(
                "active-writer lease epoch must be >= 1".to_owned(),
            ));
        }
        PeerId::parse(holder_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        policy.validate()?;
        Ok(Self {
            epoch,
            holder_peer,
            policy,
            last_heartbeat_mono_ms: now_mono_ms,
            last_observed_mono_ms: now_mono_ms,
            sync_ready: false,
            expired: false,
            sleep_gap_tripped: false,
        })
    }

    /// Create a new active-writer lease with `ActiveWriterLeasePolicy::default()` (`proposed / TBD`).
    pub fn new_default(epoch: u64, holder_peer: PeerId, now_mono_ms: u64) -> CoreResult<Self> {
        Self::new(
            epoch,
            holder_peer,
            now_mono_ms,
            ActiveWriterLeasePolicy::default(),
        )
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn holder_peer(&self) -> &PeerId {
        &self.holder_peer
    }

    pub fn policy(&self) -> ActiveWriterLeasePolicy {
        self.policy
    }

    pub fn is_sync_ready(&self) -> bool {
        self.sync_ready
    }

    pub fn is_expired(&self) -> bool {
        self.expired
    }

    pub fn last_heartbeat_mono_ms(&self) -> u64 {
        self.last_heartbeat_mono_ms
    }

    pub fn expires_at_mono_ms(&self) -> u64 {
        self.last_heartbeat_mono_ms
            .saturating_add(self.policy.ttl_ms)
    }

    /// Release the post-boot / post-upgrade `SyncPending` hold once anti-entropy sync completes.
    pub fn mark_sync_ready(&mut self) {
        self.sync_ready = true;
    }

    /// Re-enter `SyncPending` hold (for example after restart, upgrade, or partition reconnect).
    pub fn enter_sync_pending(&mut self) {
        self.sync_ready = false;
    }

    /// Pure monotonic evaluation of the lease at `now_mono_ms`.
    pub fn evaluate(&self, now_mono_ms: u64) -> LeaseGuardDecision {
        if self.expired {
            return LeaseGuardDecision::Expired {
                sleep_gap_detected: self.sleep_gap_tripped,
            };
        }
        // Clock going backwards indicates a broken monotonic source -> fail closed.
        if now_mono_ms < self.last_heartbeat_mono_ms || now_mono_ms < self.last_observed_mono_ms {
            return LeaseGuardDecision::Expired {
                sleep_gap_detected: true,
            };
        }
        let jump_since_observed = now_mono_ms.saturating_sub(self.last_observed_mono_ms);
        if jump_since_observed >= self.policy.ttl_ms {
            return LeaseGuardDecision::Expired {
                sleep_gap_detected: true,
            };
        }
        let elapsed_since_heartbeat = now_mono_ms.saturating_sub(self.last_heartbeat_mono_ms);
        if elapsed_since_heartbeat >= self.policy.ttl_ms {
            return LeaseGuardDecision::Expired {
                sleep_gap_detected: false,
            };
        }
        if !self.sync_ready {
            return LeaseGuardDecision::SyncPendingHold;
        }
        let remaining_ms = self.policy.ttl_ms.saturating_sub(elapsed_since_heartbeat);
        if remaining_ms <= self.policy.pre_expiry_killpg_margin_ms {
            return LeaseGuardDecision::PreExpiryKillpg { remaining_ms };
        }
        LeaseGuardDecision::Active {
            epoch: self.epoch,
            remaining_ms,
        }
    }

    /// Observe monotonic clock progress, latching fail-closed expiration if TTL or a sleep gap
    /// is crossed, and return the resulting [`LeaseGuardDecision`].
    pub fn observe_clock(&mut self, now_mono_ms: u64) -> LeaseGuardDecision {
        let decision = self.evaluate(now_mono_ms);
        match decision {
            LeaseGuardDecision::Expired { sleep_gap_detected } => {
                self.expired = true;
                self.sleep_gap_tripped |= sleep_gap_detected;
            }
            _ => {
                self.last_observed_mono_ms = self.last_observed_mono_ms.max(now_mono_ms);
            }
        }
        decision
    }

    /// Renew the lease heartbeat at `now_mono_ms`, returning the new monotonic expiry timestamp.
    ///
    /// Fails closed if the lease is already expired or if elapsed time / sleep gap `>= ttl_ms`.
    pub fn renew(&mut self, now_mono_ms: u64) -> CoreResult<u64> {
        if self.expired {
            return Err(CoreError::InvalidState(format!(
                "cannot renew expired active-writer lease at epoch {}",
                self.epoch
            )));
        }
        if now_mono_ms < self.last_heartbeat_mono_ms || now_mono_ms < self.last_observed_mono_ms {
            self.expired = true;
            self.sleep_gap_tripped = true;
            return Err(CoreError::InvalidState(
                "monotonic clock regressed during lease renewal; failing closed".to_owned(),
            ));
        }
        let jump_since_observed = now_mono_ms.saturating_sub(self.last_observed_mono_ms);
        let elapsed_since_heartbeat = now_mono_ms.saturating_sub(self.last_heartbeat_mono_ms);
        if jump_since_observed >= self.policy.ttl_ms
            || elapsed_since_heartbeat >= self.policy.ttl_ms
        {
            self.expired = true;
            self.sleep_gap_tripped |= jump_since_observed >= self.policy.ttl_ms;
            return Err(CoreError::InvalidState(format!(
                "active-writer lease at epoch {} expired before renewal (elapsed={}ms, jump={}ms, ttl={}ms)",
                self.epoch, elapsed_since_heartbeat, jump_since_observed, self.policy.ttl_ms
            )));
        }
        self.last_heartbeat_mono_ms = now_mono_ms;
        self.last_observed_mono_ms = now_mono_ms;
        Ok(self.expires_at_mono_ms())
    }

    /// Fail-closed gate checked before any autonomous turn or side-effecting commit.
    ///
    /// Rejects stale/mismatched epoch, wrong holder peer, `SyncPending` hold, pre-expiry
    /// `killpg` margin, or expired/sleep-gap lease.
    pub fn check_commit_allowed(
        &self,
        epoch: u64,
        peer: &PeerId,
        now_mono_ms: u64,
    ) -> CoreResult<()> {
        if epoch != self.epoch {
            return Err(CoreError::InvalidState(format!(
                "commit rejected: stale or mismatched lease epoch {epoch} (active epoch is {})",
                self.epoch
            )));
        }
        if peer != &self.holder_peer {
            return Err(CoreError::InvalidState(format!(
                "commit rejected: peer '{peer}' does not hold active-writer lease (holder is '{}')",
                self.holder_peer
            )));
        }
        match self.evaluate(now_mono_ms) {
            LeaseGuardDecision::Active { .. } => Ok(()),
            LeaseGuardDecision::SyncPendingHold => Err(CoreError::InvalidState(
                "commit rejected: active-writer lease is in post-boot SyncPending hold until anti-entropy completes"
                    .to_owned(),
            )),
            LeaseGuardDecision::PreExpiryKillpg { remaining_ms } => Err(CoreError::InvalidState(
                format!(
                    "commit rejected: active-writer lease is within pre-expiry killpg margin ({remaining_ms}ms remaining)"
                ),
            )),
            LeaseGuardDecision::Expired { sleep_gap_detected } => Err(CoreError::InvalidState(
                format!(
                    "commit rejected: active-writer lease at epoch {} expired (sleep_gap_detected={sleep_gap_detected})",
                    self.epoch
                ),
            )),
        }
    }

    /// Monotonically transfer lease ownership to a strictly higher epoch and fresh holder peer,
    /// resetting the lease into `SyncPending` hold until anti-entropy completes.
    pub fn transfer_to_higher_epoch(
        &mut self,
        new_epoch: u64,
        new_holder: PeerId,
        now_mono_ms: u64,
    ) -> CoreResult<()> {
        if new_epoch <= self.epoch {
            return Err(CoreError::InvalidState(format!(
                "lease transfer epoch {new_epoch} must be strictly greater than current epoch {}",
                self.epoch
            )));
        }
        PeerId::parse(new_holder.as_str()).map_err(CoreError::InvalidEntry)?;
        self.epoch = new_epoch;
        self.holder_peer = new_holder;
        self.last_heartbeat_mono_ms = now_mono_ms;
        self.last_observed_mono_ms = now_mono_ms;
        self.sync_ready = false;
        self.expired = false;
        self.sleep_gap_tripped = false;
        Ok(())
    }
}

/// Operation kinds replicated inside a causal [`ScopeSyncLog`] (`ADR 0021`, `OPP-11`, `PR-02`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ScopeSyncOpKind {
    /// Bridges all legacy `OfflineSwarmSync` Board / MemberStateUpdate / RevokeCert operations (`PR-02`).
    BoardEntry(SyncOpKind),
    /// Append-only causal replication of a single [`SessionEntry`] into a session DAG.
    SessionAppend {
        session_id: SessionId,
        entry: SessionEntry,
    },
    /// Hash-checked durable memory file write (`memory/MEMORY.md`, etc.).
    /// Concurrent edits with conflicting `expected_prev_sha256` NEVER silently clobber with LWW;
    /// they materialize `memory/MEMORY.conflict-<node>.md` plus reconciliation `Card` metadata.
    MemoryWrite {
        rel_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_prev_sha256: Option<String>,
        content_utf8: String,
        content_sha256: String,
    },
    /// Durable Card snooze / triage operation with wake-on-activity (`OPP-06`, `[D83]`, `[D85]`).
    CardTriage(CardTriageOp),
    /// Monotonic active-writer lease grant or Personal Mesh Root-CA break-glass fresh-key takeover.
    LeaseGrant {
        epoch: u64,
        holder_peer: PeerId,
        ttl_ms: u64,
        #[serde(default)]
        break_glass_root_ca: bool,
    },
    /// Tombstone certificate revocation: rejects all future ops signed by `cert_id` while
    /// preserving all already-committed historical DAG ancestors (`PR-02`, `PR-08`, ADR 0021).
    RevokeCert { cert_id: String },
    /// Typed causal Board Event with optional semantic cross-peer `dedup_key` folded at
    /// projection time (`#7 §1.1`, `F2-C1`; NEVER placed in `envelope.op_id`!).
    BoardEvent {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        event: ScopeBoardEventPayload,
    },
    /// Typed causal Subscription / Barrier lifecycle op with optional semantic `dedup_key`
    /// (`#7 §1.1`, `F2-C1`).
    SubscriptionOp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        action: SubscriptionSyncOp,
    },
    /// Typed causal Bubble / durable fault-ack op with optional semantic `dedup_key`
    /// (`#7 §1.1`, `§3.1`, `F2-C1`, `F2-H1`).
    BubbleOp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dedup_key: Option<String>,
        action: BubbleSyncOp,
    },
}

impl ScopeSyncOpKind {
    /// Deterministic, domain-separated, length-prefixed canonical encoding for Ed25519 signing (`PR-01`).
    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::BoardEntry(inner) => {
                buf.push(1);
                let inner_bytes = canonical_json_bytes_from_serializable(inner);
                buf.extend_from_slice(&(inner_bytes.len() as u64).to_be_bytes());
                buf.extend_from_slice(&inner_bytes);
            }
            Self::SessionAppend { session_id, entry } => {
                buf.push(2);
                write_len_prefixed_str(buf, session_id.as_str());
                let entry_bytes = canonical_json_bytes_from_serializable(entry);
                buf.extend_from_slice(&(entry_bytes.len() as u64).to_be_bytes());
                buf.extend_from_slice(&entry_bytes);
            }
            Self::MemoryWrite {
                rel_path,
                expected_prev_sha256,
                content_utf8,
                content_sha256,
            } => {
                buf.push(3);
                write_len_prefixed_str(buf, rel_path);
                write_opt_str(buf, expected_prev_sha256.as_deref());
                write_len_prefixed_str(buf, content_utf8);
                write_len_prefixed_str(buf, content_sha256);
            }
            Self::CardTriage(op) => {
                buf.push(4);
                op.write_canonical_into(buf);
            }
            Self::LeaseGrant {
                epoch,
                holder_peer,
                ttl_ms,
                break_glass_root_ca,
            } => {
                buf.push(5);
                buf.extend_from_slice(&epoch.to_be_bytes());
                write_len_prefixed_str(buf, holder_peer.as_str());
                buf.extend_from_slice(&ttl_ms.to_be_bytes());
                buf.push(u8::from(*break_glass_root_ca));
            }
            Self::RevokeCert { cert_id } => {
                buf.push(6);
                write_len_prefixed_str(buf, cert_id);
            }
            Self::BoardEvent { dedup_key, event } => {
                buf.push(7);
                write_opt_str(buf, dedup_key.as_deref());
                let event_bytes = canonical_json_bytes_from_serializable(event);
                buf.extend_from_slice(&(event_bytes.len() as u64).to_be_bytes());
                buf.extend_from_slice(&event_bytes);
            }
            Self::SubscriptionOp { dedup_key, action } => {
                buf.push(8);
                write_opt_str(buf, dedup_key.as_deref());
                let op_bytes = canonical_json_bytes_from_serializable(action);
                buf.extend_from_slice(&(op_bytes.len() as u64).to_be_bytes());
                buf.extend_from_slice(&op_bytes);
            }
            Self::BubbleOp { dedup_key, action } => {
                buf.push(9);
                write_opt_str(buf, dedup_key.as_deref());
                let op_bytes = canonical_json_bytes_from_serializable(action);
                buf.extend_from_slice(&(op_bytes.len() as u64).to_be_bytes());
                buf.extend_from_slice(&op_bytes);
            }
        }
    }
}

/// Signed causal sync envelope stored and replicated by [`ScopeSyncLog`] (`ADR 0021`, `OPP-11`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeSyncEnvelope {
    pub op_id: String,
    pub scope_id: ScopeId,
    /// Optional `PR-02` backwards-compatible `swarm_id` shim when bridged from [`SyncEnvelope`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    pub author_peer: PeerId,
    pub lamport_ts: u64,
    pub clock: CausalClock,
    pub created_at_ms: u64,
    pub kind: ScopeSyncOpKind,
    pub signature_hex: String,
}

impl ScopeSyncEnvelope {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// every field except `signature_hex` (`PR-01`, `PR-08`).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon.bus.scope_sync_envelope.v1\0");
        write_len_prefixed_str(&mut buf, &self.op_id);
        write_len_prefixed_str(&mut buf, self.scope_id.as_str());
        write_opt_str(&mut buf, self.swarm_id.as_ref().map(SwarmId::as_str));
        write_len_prefixed_str(&mut buf, self.author_peer.as_str());
        buf.extend_from_slice(&self.lamport_ts.to_be_bytes());
        write_causal_clock_canonical(&self.clock, &mut buf);
        buf.extend_from_slice(&self.created_at_ms.to_be_bytes());
        self.kind.write_canonical_into(&mut buf);
        buf
    }

    /// Bridge a legacy `PR-02` [`SyncEnvelope`] into a [`ScopeSyncEnvelope`] preserving `swarm_id`.
    ///
    /// Note: legacy `SyncEnvelope` signatures were produced over `SyncEnvelope::canonical_bytes()`.
    /// Callers bridging into a new `ScopeSyncLog` envelope stream should re-sign or apply via
    /// `OfflineSwarmSync` when verifying legacy v1 signatures.
    pub fn from_sync_envelope(env: SyncEnvelope) -> CoreResult<Self> {
        let scope_id = ScopeId::new(env.swarm_id.as_str()).map_err(CoreError::InvalidEntry)?;
        Ok(Self {
            op_id: env.op_id,
            scope_id,
            swarm_id: Some(env.swarm_id),
            author_peer: env.author_peer,
            lamport_ts: env.lamport_ts,
            clock: env.clock,
            created_at_ms: env.created_at_ms,
            kind: ScopeSyncOpKind::BoardEntry(env.kind),
            signature_hex: env.signature_hex,
        })
    }
}

/// Deterministic conflict record and reconciliation Card metadata emitted by
/// [`ScopeSyncLog::materialize_memory`] when concurrent `MemoryWrite` edits diverge (`ADR 0021`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryConflict {
    pub rel_path: String,
    pub conflict_path: String,
    pub author_peer: PeerId,
    pub op_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_prev_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_head_sha256: Option<String>,
    pub content_sha256: String,
    pub content_utf8: String,
    /// Deterministic reconciliation Card title (`PR-01`).
    pub title: String,
    /// Deterministic reconciliation Card body (`PR-01`).
    pub body: String,
}

impl MemoryConflict {
    /// Materialize this conflict descriptor as a deterministic Board reconciliation [`CardPayload`]
    /// (`[D78]`, ADR 0021, `PR-01`).
    pub fn to_reconciliation_card(&self) -> CardPayload {
        let mut details = BTreeMap::new();
        details.insert("rel_path".to_owned(), self.rel_path.clone());
        details.insert("conflict_path".to_owned(), self.conflict_path.clone());
        details.insert(
            "author_peer".to_owned(),
            self.author_peer.as_str().to_owned(),
        );
        details.insert("op_id".to_owned(), self.op_id.clone());
        details.insert("content_sha256".to_owned(), self.content_sha256.clone());
        if let Some(expected) = &self.expected_prev_sha256 {
            details.insert("expected_prev_sha256".to_owned(), expected.clone());
        }
        if let Some(actual) = &self.actual_head_sha256 {
            details.insert("actual_head_sha256".to_owned(), actual.clone());
        }
        CardPayload {
            title: Some(self.title.clone()),
            parent_card_id: None,
            to: vec!["user".to_owned()],
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Alert {
                severity: AlertSeverity::Warning,
                code: "memory_conflict".to_owned(),
                summary: self.body.clone(),
                details,
            },
        }
    }
}

/// Deterministic projection of hash-checked `MemoryWrite` ops for one relative path (`ADR 0021`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryMaterialization {
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_op_id: Option<String>,
    /// Materialized conflict sidecar files (`conflict_path -> content_utf8`), e.g.
    /// `memory/MEMORY.conflict-<node>.md`.
    pub conflict_files: BTreeMap<String, String>,
    /// Deterministic reconciliation conflict metadata & Card descriptors in causal replay order.
    pub conflicts: Vec<MemoryConflict>,
}

/// Deterministic session DAG projection computed by [`ScopeSyncLog::project_session_heads`]
/// (`ADR 0021`, `PR-01`, `PR-02`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionDagProjection {
    pub session_id: SessionId,
    /// All entries belonging to `session_id` in deterministic causal total order
    /// `(lamport_ts, author_peer, op_id)`.
    pub ordered_entries: Vec<SessionEntry>,
    /// Unreconciled DAG tip `EntryId`s in deterministic order.
    pub active_heads: Vec<EntryId>,
    /// Heads explicitly reconciled by an `EntryKind::BranchSummary { abandoned_head_id, .. }`.
    pub reconciled_heads: BTreeSet<EntryId>,
    /// Any `parent_id` referenced by an entry that is not yet present in the log.
    pub missing_parent_ids: BTreeSet<EntryId>,
    /// Deterministic primary head (`active_heads.last().cloned()`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_head: Option<EntryId>,
    /// `true` iff `active_heads.len() > 1` (partition fork not yet reconciled by `BranchSummary`).
    pub has_unresolved_fork: bool,
    /// Fail-closed pause on autonomous turns when `has_unresolved_fork` or ancestors are missing.
    pub autonomous_turns_paused: bool,
}

/// Deterministic Card snooze/triage projection with wake-on-activity (`OPP-06`, ADR 0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardTriageState {
    pub card_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_until_ms: Option<u64>,
    pub wake_on_activity: bool,
    pub is_snoozed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub woken_by_op_id: Option<String>,
}

/// Committed monotonic active-writer lease grant metadata stored in [`ScopeSyncLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseGrantRecord {
    pub epoch: u64,
    pub holder_peer: PeerId,
    pub ttl_ms: u64,
    pub break_glass_root_ca: bool,
    pub granted_by: PeerId,
    pub op_id: String,
    pub created_at_ms: u64,
}

/// Generalized causal multi-master sync log keyed by [`ScopeId`] (`ADR 0021`, `OPP-11`, `PR-01`,
/// `PR-02`, `PR-06`, `PR-08`).
///
/// Replicates Board entries, session tree appends, hash-checked `MemoryWrite`s, durable
/// `CardTriage` snooze ops, monotonic `LeaseGrant`s (including Personal Mesh Root-CA break-glass
/// fresh-key takeovers), and tombstone `RevokeCert` ops while preserving historical DAG ancestors
/// and guaranteeing byte-identical replay regardless of delivery order or duplicates.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeSyncLog {
    scope_id: ScopeId,
    ops: BTreeMap<(u64, PeerId, String), ScopeSyncEnvelope>,
    seen_op_ids: BTreeSet<String>,
    op_digests: BTreeMap<String, [u8; 32]>,
    op_certs: BTreeMap<String, String>,
    author_seqs: BTreeMap<PeerId, BTreeMap<u64, String>>,
    clock: CausalClock,
    revoked_certs: BTreeSet<String>,
    revocation_cutoffs: BTreeMap<String, BTreeMap<(u64, PeerId, String), RevocationCutoff>>,
    root_ca_issuers: BTreeSet<PeerId>,
    retired_peers: BTreeSet<PeerId>,
    lease_grants_by_epoch: BTreeMap<u64, LeaseGrantRecord>,
    max_lamport_ts: u64,
}

impl ScopeSyncLog {
    pub fn new(scope_id: ScopeId) -> Self {
        Self {
            scope_id,
            ops: BTreeMap::new(),
            seen_op_ids: BTreeSet::new(),
            op_digests: BTreeMap::new(),
            op_certs: BTreeMap::new(),
            author_seqs: BTreeMap::new(),
            clock: CausalClock::new(),
            revoked_certs: BTreeSet::new(),
            revocation_cutoffs: BTreeMap::new(),
            root_ca_issuers: BTreeSet::new(),
            retired_peers: BTreeSet::new(),
            lease_grants_by_epoch: BTreeMap::new(),
            max_lamport_ts: 0,
        }
    }

    /// Construct a [`ScopeSyncLog`] from a legacy `PR-02` [`SwarmId`].
    pub fn from_swarm_id(swarm_id: &SwarmId) -> CoreResult<Self> {
        let scope_id = ScopeId::new(swarm_id.as_str()).map_err(CoreError::InvalidEntry)?;
        Ok(Self::new(scope_id))
    }

    pub fn scope_id(&self) -> &ScopeId {
        &self.scope_id
    }

    pub fn clock(&self) -> &CausalClock {
        &self.clock
    }

    pub fn seen_op_ids(&self) -> &BTreeSet<String> {
        &self.seen_op_ids
    }

    pub fn op_digests(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.op_digests
    }

    pub fn op_certs(&self) -> &BTreeMap<String, String> {
        &self.op_certs
    }

    pub fn revoked_certs(&self) -> &BTreeSet<String> {
        &self.revoked_certs
    }

    fn is_historical_under_revocation(
        &self,
        cert_id: &str,
        author_peer: &PeerId,
        author_seq: u64,
        op_lamport_ts: u64,
        op_clock: &CausalClock,
    ) -> bool {
        self.revocation_cutoffs.get(cert_id).is_some_and(|cutoffs| {
            !cutoffs.is_empty()
                && cutoffs.values().all(|c| {
                    c.op_strictly_precedes(author_peer, author_seq, op_lamport_ts, op_clock)
                })
        })
    }

    pub fn root_ca_issuers(&self) -> &BTreeSet<PeerId> {
        &self.root_ca_issuers
    }

    pub fn retired_peers(&self) -> &BTreeSet<PeerId> {
        &self.retired_peers
    }

    pub fn is_peer_retired(&self, peer: &PeerId) -> bool {
        self.retired_peers.contains(peer)
    }

    pub fn current_lease(&self) -> Option<&LeaseGrantRecord> {
        self.lease_grants_by_epoch.values().next_back()
    }

    pub fn ops(&self) -> &BTreeMap<(u64, PeerId, String), ScopeSyncEnvelope> {
        &self.ops
    }

    pub fn max_lamport_ts(&self) -> u64 {
        self.max_lamport_ts
    }

    pub fn next_lamport_ts(&self) -> u64 {
        self.max_lamport_ts.saturating_add(1)
    }

    /// Authorize a Personal Mesh Root-CA issuer [`PeerId`] to issue break-glass `LeaseGrant`
    /// takeovers bumping `epoch` to a newly enrolled fresh `PeerId` (`[D67]`, ADR 0021).
    pub fn authorize_root_ca_issuer(&mut self, issuer_peer: PeerId) -> CoreResult<()> {
        PeerId::parse(issuer_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        self.root_ca_issuers.insert(issuer_peer);
        Ok(())
    }

    /// Permanently retire a dead node's `PeerId` (`bus.key`) so a resurrected node reusing the
    /// old key fails closed on all future operations or lease grants (`ADR 0021`, `PR-08`).
    ///
    /// Historical operations already committed by `dead_peer` remain preserved in the DAG.
    pub fn retire_dead_peer(&mut self, dead_peer: PeerId) -> CoreResult<()> {
        PeerId::parse(dead_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        self.retired_peers.insert(dead_peer);
        Ok(())
    }

    /// Propagate all tombstoned revocations recorded in this sync log into `authz`.
    pub fn sync_revocations_to(&self, authz: &mut JoinCertAuthorizer) {
        for cert_id in &self.revoked_certs {
            authz.revoke_cert(cert_id.clone());
        }
    }

    /// Build a validated content-addressed [`ScopeSyncOpKind::MemoryWrite`] computing its SHA-256.
    pub fn create_memory_write_op(
        rel_path: impl Into<String>,
        expected_prev_sha256: Option<String>,
        content_utf8: impl Into<String>,
    ) -> CoreResult<ScopeSyncOpKind> {
        let rel_path = rel_path.into();
        validate_transfer_rel_path(&rel_path)?;
        if let Some(ref prev) = expected_prev_sha256 {
            validate_sha256_hex(prev)?;
        }
        let content_utf8 = content_utf8.into();
        let content_sha256 = sha256_hex(content_utf8.as_bytes());
        Ok(ScopeSyncOpKind::MemoryWrite {
            rel_path,
            expected_prev_sha256,
            content_utf8,
            content_sha256,
        })
    }

    /// Construct and sign a new [`ScopeSyncEnvelope`] advancing this peer's logical Lamport
    /// timestamp and causal clock without mutating `self`.
    pub fn create_signed_envelope(
        &self,
        op_id: impl Into<String>,
        author_peer: PeerId,
        created_at_ms: u64,
        kind: ScopeSyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> ScopeSyncEnvelope {
        let mut next_clock = self.clock.clone();
        next_clock.tick(&author_peer);
        let mut env = ScopeSyncEnvelope {
            op_id: op_id.into(),
            scope_id: self.scope_id.clone(),
            swarm_id: None,
            author_peer,
            lamport_ts: self.next_lamport_ts(),
            clock: next_clock,
            created_at_ms,
            kind,
            signature_hex: String::new(),
        };
        let payload = env.canonical_bytes();
        env.signature_hex = signer.sign(&payload);
        env
    }

    /// Format the canonical strictly-unique author operation ID `"{author_peer}:{author_seq}"`
    /// (`#7 §1.1`, `F2-C1`). Cross-peer deterministic `op_id`s are strictly forbidden!
    pub fn author_op_id(author_peer: &PeerId, author_seq: u64) -> String {
        format!("{}:{author_seq}", author_peer.as_str())
    }

    /// Next monotonic sequence number for `author_peer` strictly above all committed ops
    /// authored by `author_peer` (including any out-of-order ops above the contiguous prefix).
    pub fn next_author_seq(&self, author_peer: &PeerId) -> u64 {
        let max_seen = self
            .author_seqs
            .get(author_peer)
            .and_then(|seqs| seqs.keys().next_back().copied())
            .unwrap_or(0)
            .max(self.clock.get(author_peer));
        max_seen.saturating_add(1)
    }

    /// Construct and sign a [`ScopeSyncEnvelope`] with strictly author-unique
    /// `op_id = "{author_peer}:{author_seq}"` (`#7 §1.1`, `F2-C1`).
    pub fn create_signed_author_envelope(
        &self,
        author_peer: PeerId,
        created_at_ms: u64,
        kind: ScopeSyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> ScopeSyncEnvelope {
        let author_seq = self.next_author_seq(&author_peer);
        let op_id = Self::author_op_id(&author_peer, author_seq);
        let mut next_clock = self.clock.clone();
        next_clock.entries.insert(author_peer.clone(), author_seq);
        let mut env = ScopeSyncEnvelope {
            op_id,
            scope_id: self.scope_id.clone(),
            swarm_id: None,
            author_peer,
            lamport_ts: self.next_lamport_ts(),
            clock: next_clock,
            created_at_ms,
            kind,
            signature_hex: String::new(),
        };
        let payload = env.canonical_bytes();
        env.signature_hex = signer.sign(&payload);
        env
    }

    /// Apply a locally-created or already-verified [`ScopeSyncEnvelope`] directly into this log,
    /// enforcing full structural & equivocation checks (`F2-C1`, `F2-C3`).
    pub fn apply_verified_local_envelope(&mut self, env: ScopeSyncEnvelope) -> CoreResult<bool> {
        let author_seq = self.validate_envelope_structure(&env)?;
        self.check_live_peer_and_break_glass(&env)?;
        let payload = env.canonical_bytes();
        self.dedup_and_commit_envelope(env, &payload, author_seq, None)
    }

    /// Capture an exact [`CausalSnapshot`] (`clock` + any out-of-order `op_id`s strictly above
    /// `clock[peer]`) at subscription arming time (`#7 §1.2A`, `F2-C2`).
    pub fn capture_causal_snapshot(&self) -> CausalSnapshot {
        let mut above_watermark_ops = BTreeSet::new();
        for (peer, seqs) in &self.author_seqs {
            let wm = self.clock.get(peer);
            for (&seq, op_id) in seqs.range((wm.saturating_add(1))..) {
                if seq > wm {
                    above_watermark_ops.insert(op_id.clone());
                }
            }
        }
        CausalSnapshot {
            clock: self.clock.clone(),
            above_watermark_ops,
        }
    }

    /// Returns `true` iff any committed `ScopeSyncOpKind::SessionAppend` for `session_id` carries
    /// `entry.idempotency_key == Some(idempotency_key)` (`#7 §1.3`, `F2-C3`).
    pub fn has_session_append_key(&self, session_id: &SessionId, idempotency_key: &str) -> bool {
        if idempotency_key.is_empty() {
            return false;
        }
        self.ops.values().any(|env| {
            matches!(
                &env.kind,
                ScopeSyncOpKind::SessionAppend {
                    session_id: sid,
                    entry,
                } if sid == session_id && entry.idempotency_key.as_deref() == Some(idempotency_key)
            )
        })
    }

    /// Returns the lexicographically canonical committed `entry.idempotency_key` matching
    /// `prefix` for `session_id`, if any (`#7 §1.3`, `F2-C3`, MF-4).
    ///
    /// Used by one-shot (`once: true`) `AnyOf`/`Quorum`/`FailFast` barriers to prevent duplicate
    /// wakes across failover when additional branches settle after the first wake was committed.
    pub fn find_session_append_key_with_prefix(
        &self,
        session_id: &SessionId,
        prefix: &str,
    ) -> Option<String> {
        if prefix.is_empty() {
            return None;
        }
        self.ops
            .values()
            .filter_map(|env| match &env.kind {
                ScopeSyncOpKind::SessionAppend {
                    session_id: sid,
                    entry,
                } if sid == session_id => entry
                    .idempotency_key
                    .as_deref()
                    .filter(|k| k.starts_with(prefix))
                    .map(ToOwned::to_owned),
                _ => None,
            })
            .min()
    }

    /// Verify, authorize via `JoinCertAuthorizer`, deduplicate, and commit one signed
    /// [`ScopeSyncEnvelope`].
    pub fn apply(
        &mut self,
        env: ScopeSyncEnvelope,
        cert: &SignedJoinCert,
        now_ms: u64,
        authz: &JoinCertAuthorizer,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<bool> {
        let author_seq = self.validate_envelope_structure(&env)?;
        self.check_live_peer_and_break_glass(&env)?;

        // Causal-watermark tombstone revocation (ADR 0021, PR-01, PR-08):
        // Historical ops causally preceding a RevokeCert watermark remain valid even when
        // delivered out of order during anti-entropy; any op exceeding the watermark fails closed.
        let role = if self.revoked_certs.contains(&cert.claims.cert_id) {
            if !self.is_historical_under_revocation(
                &cert.claims.cert_id,
                &env.author_peer,
                author_seq,
                env.lamport_ts,
                &env.clock,
            ) {
                return Err(CoreError::InvalidState(format!(
                    "join cert '{}' is revoked in scope sync state",
                    cert.claims.cert_id
                )));
            }
            let historical_authz = JoinCertAuthorizer::new(
                authz.ca_public_key_hex(),
                authz.swarm_id().clone(),
                authz.project().cloned(),
            );
            historical_authz.authorize(cert, &env.author_peer, now_ms, verifier)?
        } else {
            authz.authorize(cert, &env.author_peer, now_ms, verifier)?
        };
        if cert.claims.swarm_id.as_str() != self.scope_id.as_str() {
            return Err(CoreError::InvalidState(format!(
                "join cert swarm_id '{}' does not match sync scope '{}'",
                cert.claims.swarm_id, self.scope_id
            )));
        }

        let payload = env.canonical_bytes();
        if !verifier.verify(env.author_peer.as_str(), &payload, &env.signature_hex) {
            return Err(CoreError::InvalidState(format!(
                "scope sync envelope '{}' failed author peer signature verification",
                env.op_id
            )));
        }

        match &env.kind {
            ScopeSyncOpKind::BoardEntry(SyncOpKind::RevokeCert { .. })
            | ScopeSyncOpKind::RevokeCert { .. } => {
                if !role.can_admin_swarm() {
                    return Err(CoreError::InvalidState(format!(
                        "peer role '{role:?}' is not authorized to revoke certificates"
                    )));
                }
            }
            ScopeSyncOpKind::LeaseGrant {
                break_glass_root_ca: false,
                ..
            } => {
                if !role.can_admin_swarm() {
                    return Err(CoreError::InvalidState(format!(
                        "peer role '{role:?}' is not authorized to grant active-writer leases"
                    )));
                }
            }
            ScopeSyncOpKind::LeaseGrant {
                break_glass_root_ca: true,
                ..
            } => {
                // Already enforced in check_live_peer_and_break_glass (author must be in root_ca_issuers).
            }
            ScopeSyncOpKind::BoardEntry(_)
            | ScopeSyncOpKind::SessionAppend { .. }
            | ScopeSyncOpKind::MemoryWrite { .. }
            | ScopeSyncOpKind::CardTriage(_)
            | ScopeSyncOpKind::BoardEvent { .. }
            | ScopeSyncOpKind::SubscriptionOp { .. }
            | ScopeSyncOpKind::BubbleOp { .. } => {
                if !role.can_post_board() {
                    return Err(CoreError::InvalidState(format!(
                        "peer role '{role:?}' is not authorized to append scope operations"
                    )));
                }
            }
        }

        self.dedup_and_commit_envelope(env, &payload, author_seq, Some(cert.claims.cert_id.clone()))
    }

    /// Verify, deduplicate, and commit a peer-signed [`ScopeSyncEnvelope`] on an authenticated
    /// channel without an explicit `JoinCertAuthorizer`.
    ///
    /// Rejects `RevokeCert` (requires admin `JoinCertAuthorizer` via [`Self::apply`]), enforces
    /// Root-CA issuer allowlist for `break_glass_root_ca: true`, rejects retired/dead peers,
    /// verifies Ed25519 signature, and enforces canonical digest & `(author_peer, author_seq)`
    /// equivocation checks fail-closed.
    pub fn apply_peer_signed(
        &mut self,
        env: ScopeSyncEnvelope,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<bool> {
        if matches!(
            env.kind,
            ScopeSyncOpKind::RevokeCert { .. }
                | ScopeSyncOpKind::BoardEntry(SyncOpKind::RevokeCert { .. })
        ) {
            return Err(CoreError::InvalidState(
                "RevokeCert requires authorized JoinCertAuthorizer admin role via ScopeSyncLog::apply"
                    .to_owned(),
            ));
        }
        if matches!(
            env.kind,
            ScopeSyncOpKind::LeaseGrant {
                break_glass_root_ca: false,
                ..
            }
        ) {
            return Err(CoreError::InvalidState(
                "non-break-glass LeaseGrant requires authorized JoinCertAuthorizer admin role via ScopeSyncLog::apply"
                    .to_owned(),
            ));
        }
        let author_seq = self.validate_envelope_structure(&env)?;
        self.check_live_peer_and_break_glass(&env)?;

        let payload = env.canonical_bytes();
        if !verifier.verify(env.author_peer.as_str(), &payload, &env.signature_hex) {
            return Err(CoreError::InvalidState(format!(
                "scope sync envelope '{}' failed author peer signature verification",
                env.op_id
            )));
        }

        self.dedup_and_commit_envelope(env, &payload, author_seq, None)
    }

    /// Apply a Personal Mesh Root-CA break-glass `LeaseGrant` bumping `epoch` to a newly enrolled
    /// fresh `PeerId` without requiring the destroyed node's key or join cert (`[D67]`, ADR 0021).
    pub fn apply_root_ca_break_glass(
        &mut self,
        env: ScopeSyncEnvelope,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<bool> {
        if !matches!(
            env.kind,
            ScopeSyncOpKind::LeaseGrant {
                break_glass_root_ca: true,
                ..
            }
        ) {
            return Err(CoreError::InvalidState(
                "apply_root_ca_break_glass strictly requires ScopeSyncOpKind::LeaseGrant { break_glass_root_ca: true, .. }"
                    .to_owned(),
            ));
        }
        let author_seq = self.validate_envelope_structure(&env)?;
        self.check_live_peer_and_break_glass(&env)?;

        let payload = env.canonical_bytes();
        if !verifier.verify(env.author_peer.as_str(), &payload, &env.signature_hex) {
            return Err(CoreError::InvalidState(format!(
                "root-CA break-glass envelope '{}' failed signature verification",
                env.op_id
            )));
        }

        self.dedup_and_commit_envelope(env, &payload, author_seq, None)
    }

    /// Replay a previously verified [`ScopeSyncEnvelope`] from durable local persistence during
    /// restart recovery without failing on expired historical join certs or later-retired peers
    /// (`PR-01`, `PR-08`). Still enforces structural validation and equivocation invariants.
    pub fn reload_persisted_envelope(&mut self, env: ScopeSyncEnvelope) -> CoreResult<bool> {
        let author_seq = self.validate_envelope_structure(&env)?;
        let payload = env.canonical_bytes();
        self.dedup_and_commit_envelope(env, &payload, author_seq, None)
    }

    fn check_live_peer_and_break_glass(&self, env: &ScopeSyncEnvelope) -> CoreResult<()> {
        if self.retired_peers.contains(&env.author_peer) {
            return Err(CoreError::InvalidState(format!(
                "author peer '{}' is retired/dead and must not be reused (enroll a fresh PeerId/bus.key)",
                env.author_peer
            )));
        }
        if let ScopeSyncOpKind::LeaseGrant {
            holder_peer,
            break_glass_root_ca,
            ..
        } = &env.kind
        {
            if self.retired_peers.contains(holder_peer) {
                return Err(CoreError::InvalidState(format!(
                    "cannot grant active-writer lease to retired/dead peer '{holder_peer}' (must use a freshly enrolled PeerId)"
                )));
            }
            if *break_glass_root_ca && !self.root_ca_issuers.contains(&env.author_peer) {
                return Err(CoreError::InvalidState(format!(
                    "break-glass LeaseGrant from '{}' rejected: peer is not an authorized Root-CA issuer",
                    env.author_peer
                )));
            }
        }
        Ok(())
    }

    fn validate_envelope_structure(&self, env: &ScopeSyncEnvelope) -> CoreResult<u64> {
        validate_non_empty_id("op_id", &env.op_id)?;
        ScopeId::new(env.scope_id.as_str()).map_err(CoreError::InvalidEntry)?;
        PeerId::parse(env.author_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        if env.scope_id != self.scope_id {
            return Err(CoreError::InvalidState(format!(
                "scope sync envelope scope_id '{}' does not match local scope '{}'",
                env.scope_id, self.scope_id
            )));
        }
        if let Some(ref sw) = env.swarm_id
            && sw.as_str() != self.scope_id.as_str()
        {
            return Err(CoreError::InvalidState(format!(
                "scope sync envelope swarm_id shim '{}' does not match scope '{}'",
                sw, self.scope_id
            )));
        }
        if env.signature_hex.is_empty() {
            return Err(CoreError::InvalidState(
                "scope sync envelope missing signature".to_owned(),
            ));
        }
        for peer in env.clock.entries.keys() {
            PeerId::parse(peer.as_str()).map_err(CoreError::InvalidEntry)?;
        }
        let author_seq = env.clock.get(&env.author_peer);
        if author_seq == 0 {
            return Err(CoreError::InvalidState(format!(
                "scope sync envelope '{}' must have author_seq > 0 for author '{}'",
                env.op_id, env.author_peer
            )));
        }
        validate_scope_sync_op_kind(&env.kind)?;
        Ok(author_seq)
    }

    fn dedup_and_commit_envelope(
        &mut self,
        env: ScopeSyncEnvelope,
        payload: &[u8],
        author_seq: u64,
        cert_id: Option<String>,
    ) -> CoreResult<bool> {
        // Idempotent deduplication by op_id with canonical digest check (rejects same-peer
        // equivocation and cross-peer op_id hijacking fail-closed).
        let incoming_digest = sha256(payload);
        if let Some(existing_digest) = self.op_digests.get(&env.op_id) {
            if constant_time_eq(existing_digest, &incoming_digest) {
                return Ok(false);
            }
            return Err(CoreError::InvalidState(format!(
                "scope sync envelope '{}' conflicts with existing operation digest (equivocation or op_id hijacking)",
                env.op_id
            )));
        }

        // Reject duplicate author_seq equivocation (different op_id claiming the same author seq).
        if let Some(existing_op_id) = self
            .author_seqs
            .get(&env.author_peer)
            .and_then(|seqs| seqs.get(&author_seq))
            && existing_op_id != &env.op_id
        {
            return Err(CoreError::InvalidState(format!(
                "scope sync envelope '{}' equivocates on author '{}' sequence {} (already bound to '{}')",
                env.op_id, env.author_peer, author_seq, existing_op_id
            )));
        }

        // Validate LeaseGrant epoch uniqueness / monotonicity before mutating state.
        if let ScopeSyncOpKind::LeaseGrant {
            epoch,
            ref holder_peer,
            ttl_ms,
            break_glass_root_ca,
        } = env.kind
        {
            if let Some(existing) = self.lease_grants_by_epoch.get(&epoch) {
                return Err(CoreError::InvalidState(format!(
                    "lease grant '{}' conflicts with already-committed epoch {} (held by '{}' via '{}')",
                    env.op_id, epoch, existing.holder_peer, existing.op_id
                )));
            }
            // Note (ADR 0021, PR-01): Out-of-order historical LeaseGrant epochs (`epoch < cur.epoch`)
            // are accepted during anti-entropy so `CausalClock` never stalls; `current_lease()`
            // deterministically projects the highest epoch (`BTreeMap::next_back()`).
            self.lease_grants_by_epoch.insert(
                epoch,
                LeaseGrantRecord {
                    epoch,
                    holder_peer: holder_peer.clone(),
                    ttl_ms,
                    break_glass_root_ca,
                    granted_by: env.author_peer.clone(),
                    op_id: env.op_id.clone(),
                    created_at_ms: env.created_at_ms,
                },
            );
        }

        // Causal-watermark tombstone cert revocation (ADR 0021, PR-01, PR-08): record cert_id
        // and causal watermark to block all future ops signed by that cert while NEVER deleting
        // causally-preceding historical DAG ancestors.
        let newly_revoked_cert = match &env.kind {
            ScopeSyncOpKind::RevokeCert { cert_id }
            | ScopeSyncOpKind::BoardEntry(SyncOpKind::RevokeCert { cert_id }) => {
                self.revoked_certs.insert(cert_id.clone());
                self.revocation_cutoffs
                    .entry(cert_id.clone())
                    .or_default()
                    .insert(
                        (env.lamport_ts, env.author_peer.clone(), env.op_id.clone()),
                        RevocationCutoff {
                            rev_lamport_ts: env.lamport_ts,
                            rev_author_peer: env.author_peer.clone(),
                            rev_author_seq: author_seq,
                            clock: env.clock.clone(),
                        },
                    );
                Some(cert_id.clone())
            }
            _ => None,
        };

        self.seen_op_ids.insert(env.op_id.clone());
        self.op_digests.insert(env.op_id.clone(), incoming_digest);
        if let Some(cid) = cert_id {
            self.op_certs.insert(env.op_id.clone(), cid);
        }

        let seqs = self.author_seqs.entry(env.author_peer.clone()).or_default();
        seqs.insert(author_seq, env.op_id.clone());
        let prefix = contiguous_prefix(seqs);
        if prefix > 0 {
            self.clock.entries.insert(env.author_peer.clone(), prefix);
        } else {
            self.clock.entries.remove(&env.author_peer);
        }

        self.max_lamport_ts = self.max_lamport_ts.max(env.lamport_ts);
        let key = (env.lamport_ts, env.author_peer.clone(), env.op_id.clone());
        self.ops.insert(key, env);
        if newly_revoked_cert.is_some() {
            self.exclude_post_revocation_ops_fixpoint();
        }
        Ok(true)
    }

    /// Rebuild `revoked_certs` and `revocation_cutoffs` from surviving `ops` and exclude any
    /// non-historical ops signed by currently revoked certs until reaching fixpoint (`PR-01`,
    /// `PR-08`, ADR 0021). Iterating to fixpoint guarantees that an excluded `RevokeCert`
    /// authored by a revoked admin can never leave ghost revocations behind, while preserving all
    /// causally-preceding historical DAG ancestors intact.
    fn exclude_post_revocation_ops_fixpoint(&mut self) {
        let mut any_excluded = false;
        loop {
            self.revoked_certs.clear();
            self.revocation_cutoffs.clear();
            for env in self.ops.values() {
                let rev_cert = match &env.kind {
                    ScopeSyncOpKind::RevokeCert { cert_id }
                    | ScopeSyncOpKind::BoardEntry(SyncOpKind::RevokeCert { cert_id }) => {
                        Some(cert_id)
                    }
                    _ => None,
                };
                if let Some(cert_id) = rev_cert {
                    let rev_seq = env.clock.get(&env.author_peer);
                    self.revoked_certs.insert(cert_id.clone());
                    self.revocation_cutoffs
                        .entry(cert_id.clone())
                        .or_default()
                        .insert(
                            (env.lamport_ts, env.author_peer.clone(), env.op_id.clone()),
                            RevocationCutoff {
                                rev_lamport_ts: env.lamport_ts,
                                rev_author_peer: env.author_peer.clone(),
                                rev_author_seq: rev_seq,
                                clock: env.clock.clone(),
                            },
                        );
                }
            }

            let mut excluded_op_ids = BTreeSet::new();
            for env in self.ops.values() {
                if let Some(cid) = self.op_certs.get(&env.op_id)
                    && self.revoked_certs.contains(cid)
                    && !self.is_historical_under_revocation(
                        cid,
                        &env.author_peer,
                        env.clock.get(&env.author_peer),
                        env.lamport_ts,
                        &env.clock,
                    )
                {
                    excluded_op_ids.insert(env.op_id.clone());
                }
            }
            if excluded_op_ids.is_empty() {
                break;
            }
            any_excluded = true;
            self.ops
                .retain(|_, env| !excluded_op_ids.contains(&env.op_id));
            for op_id in &excluded_op_ids {
                self.seen_op_ids.remove(op_id);
                self.op_digests.remove(op_id);
                self.op_certs.remove(op_id);
            }
        }

        if !any_excluded {
            return;
        }
        self.author_seqs.clear();
        self.clock = CausalClock::new();
        self.max_lamport_ts = 0;
        self.lease_grants_by_epoch.clear();
        for env in self.ops.values() {
            let seq = env.clock.get(&env.author_peer);
            let seqs = self.author_seqs.entry(env.author_peer.clone()).or_default();
            seqs.insert(seq, env.op_id.clone());
            self.max_lamport_ts = self.max_lamport_ts.max(env.lamport_ts);
            if let ScopeSyncOpKind::LeaseGrant {
                epoch,
                holder_peer,
                ttl_ms,
                break_glass_root_ca,
            } = &env.kind
            {
                self.lease_grants_by_epoch.insert(
                    *epoch,
                    LeaseGrantRecord {
                        epoch: *epoch,
                        holder_peer: holder_peer.clone(),
                        ttl_ms: *ttl_ms,
                        break_glass_root_ca: *break_glass_root_ca,
                        granted_by: env.author_peer.clone(),
                        op_id: env.op_id.clone(),
                        created_at_ms: env.created_at_ms,
                    },
                );
            }
        }
        for (peer, seqs) in &self.author_seqs {
            let prefix = contiguous_prefix(seqs);
            if prefix > 0 {
                self.clock.entries.insert(peer.clone(), prefix);
            }
        }
    }

    /// Compute missing operations that `remote_clock` has not yet observed, returned in
    /// deterministic total order `(lamport_ts, author_peer, op_id)`.
    pub fn diff_since(&self, remote_clock: &CausalClock) -> Vec<ScopeSyncEnvelope> {
        self.ops
            .values()
            .filter(|env| env.clock.get(&env.author_peer) > remote_clock.get(&env.author_peer))
            .cloned()
            .collect()
    }

    /// Compute missing operations against a remote peer's `seen_op_ids` set.
    pub fn diff_missing_ops(
        &self,
        remote_seen_op_ids: &BTreeSet<String>,
    ) -> Vec<ScopeSyncEnvelope> {
        self.ops
            .values()
            .filter(|env| !remote_seen_op_ids.contains(&env.op_id))
            .cloned()
            .collect()
    }

    /// Return all board entries in 1-indexed deterministic replay order (`PR-01`).
    pub fn ordered_board_entries(&self) -> Vec<(u64, &ScopeSyncEnvelope)> {
        self.ops
            .values()
            .filter(|env| {
                matches!(
                    env.kind,
                    ScopeSyncOpKind::BoardEntry(
                        SyncOpKind::BoardPost { .. }
                            | SyncOpKind::BoardPostV2 { .. }
                            | SyncOpKind::BoardResolve { .. }
                    )
                )
            })
            .enumerate()
            .map(|(idx, env)| ((idx as u64) + 1, env))
            .collect()
    }

    /// Materialize hash-checked `MemoryWrite` operations for `rel_path` without ever silently
    /// clobbering concurrent edits with LWW (`ADR 0021`, `OPP-11`, `PR-01`, `PR-02`).
    ///
    /// - A write whose `expected_prev_sha256` matches the current canonical head advances the
    ///   canonical content cleanly.
    /// - A concurrent edit with a conflicting `expected_prev_sha256` leaves the canonical head
    ///   untouched, materializes `memory/MEMORY.conflict-<node>.md` (path-safe sanitized `<node>`),
    ///   and emits deterministic reconciliation [`MemoryConflict`] / `Card` metadata.
    pub fn materialize_memory(&self, rel_path: &str) -> MemoryMaterialization {
        let mut canonical_content: Option<String> = None;
        let mut canonical_sha256: Option<String> = None;
        let mut canonical_op_id: Option<String> = None;
        let mut conflict_files: BTreeMap<String, String> = BTreeMap::new();
        let mut conflicts: Vec<MemoryConflict> = Vec::new();

        for env in self.ops.values() {
            let ScopeSyncOpKind::MemoryWrite {
                rel_path: op_path,
                expected_prev_sha256,
                content_utf8,
                content_sha256,
            } = &env.kind
            else {
                continue;
            };
            if op_path != rel_path {
                continue;
            }

            if expected_prev_sha256.as_deref() == canonical_sha256.as_deref() {
                canonical_content = Some(content_utf8.clone());
                canonical_sha256 = Some(content_sha256.clone());
                canonical_op_id = Some(env.op_id.clone());
            } else if canonical_sha256.as_deref() == Some(content_sha256.as_str()) {
                // Identical content already materialized; no text conflict.
                continue;
            } else {
                let conflict_path = build_unique_conflict_path(
                    rel_path,
                    env.author_peer.as_str(),
                    &env.op_id,
                    &conflict_files,
                );
                let title = format!(
                    "Memory conflict in {rel_path} from node {}",
                    env.author_peer
                );
                let expected_desc = expected_prev_sha256.as_deref().unwrap_or("<empty>");
                let actual_desc = canonical_sha256.as_deref().unwrap_or("<empty>");
                let body = format!(
                    "Concurrent edit op '{}' by peer '{}' for '{}' expected base sha256 '{}', but canonical head is '{}'. Conflicting content materialized at '{}' without overwriting '{}'. Reconcile and commit a follow-up MemoryWrite.",
                    env.op_id,
                    env.author_peer,
                    rel_path,
                    expected_desc,
                    actual_desc,
                    conflict_path,
                    rel_path
                );
                conflict_files.insert(conflict_path.clone(), content_utf8.clone());
                conflicts.push(MemoryConflict {
                    rel_path: rel_path.to_owned(),
                    conflict_path,
                    author_peer: env.author_peer.clone(),
                    op_id: env.op_id.clone(),
                    expected_prev_sha256: expected_prev_sha256.clone(),
                    actual_head_sha256: canonical_sha256.clone(),
                    content_sha256: content_sha256.clone(),
                    content_utf8: content_utf8.clone(),
                    title,
                    body,
                });
            }
        }

        MemoryMaterialization {
            rel_path: rel_path.to_owned(),
            canonical_content,
            canonical_sha256,
            canonical_op_id,
            conflict_files,
            conflicts,
        }
    }

    /// Project the causal session DAG for `session_id`, tracking multiple active heads on
    /// partition forks (`ADR 0021`, `PR-01`, `PR-02`).
    ///
    /// Whenever `> 1` unreconciled head exists, `has_unresolved_fork == true` and
    /// `autonomous_turns_paused == true` (fail-closed pause until an `EntryKind::BranchSummary`
    /// reconciles the abandoned head). Replay is guaranteed byte-identical regardless of network
    /// delivery order or duplicate deliveries.
    pub fn project_session_heads(&self, session_id: &SessionId) -> SessionDagProjection {
        let mut ordered_entries: Vec<SessionEntry> = Vec::new();
        let mut seen_entry_ids: BTreeSet<EntryId> = BTreeSet::new();
        let mut parent_ids: BTreeSet<EntryId> = BTreeSet::new();
        let mut reconciled_candidates: BTreeSet<EntryId> = BTreeSet::new();

        for env in self.ops.values() {
            let ScopeSyncOpKind::SessionAppend {
                session_id: op_session_id,
                entry,
            } = &env.kind
            else {
                continue;
            };
            if op_session_id != session_id {
                continue;
            }
            if !seen_entry_ids.insert(entry.id.clone()) {
                continue;
            }
            if let Some(ref parent) = entry.parent_id {
                parent_ids.insert(parent.clone());
            }
            if let EntryKind::BranchSummary {
                abandoned_head_id, ..
            } = &entry.kind
            {
                reconciled_candidates.insert(abandoned_head_id.clone());
            }
            ordered_entries.push(entry.clone());
        }

        let missing_parent_ids: BTreeSet<EntryId> = parent_ids
            .iter()
            .filter(|pid| !seen_entry_ids.contains(*pid))
            .cloned()
            .collect();

        let reconciled_heads: BTreeSet<EntryId> = reconciled_candidates
            .into_iter()
            .filter(|id| seen_entry_ids.contains(id))
            .collect();

        let active_heads: Vec<EntryId> = ordered_entries
            .iter()
            .filter(|entry| {
                !parent_ids.contains(&entry.id) && !reconciled_heads.contains(&entry.id)
            })
            .map(|entry| entry.id.clone())
            .collect();

        let primary_head = active_heads.last().cloned();
        let has_unresolved_fork = active_heads.len() > 1;
        let autonomous_turns_paused = has_unresolved_fork || !missing_parent_ids.is_empty();

        SessionDagProjection {
            session_id: session_id.clone(),
            ordered_entries,
            active_heads,
            reconciled_heads,
            missing_parent_ids,
            primary_head,
            has_unresolved_fork,
            autonomous_turns_paused,
        }
    }

    /// Deterministically project durable `CardTriage` snooze state for `card_id` at `now_ms`,
    /// honoring `wake_on_activity` whenever causal Board responses/replies/resolves target the card.
    pub fn project_card_triage(&self, card_id: &str, now_ms: u64) -> CardTriageState {
        let mut snoozed_until_ms: Option<u64> = None;
        let mut wake_on_activity = false;
        let mut last_actor: Option<String> = None;
        let mut updated_at_ms: Option<u64> = None;
        let mut woken_by_op_id: Option<String> = None;

        for env in self.ops.values() {
            match &env.kind {
                ScopeSyncOpKind::CardTriage(op) if op.card_id == card_id => {
                    if !op.is_recommend() {
                        snoozed_until_ms = op.snoozed_until_ms;
                        wake_on_activity = op.wake_on_activity;
                        last_actor = Some(op.actor.clone());
                        updated_at_ms = Some(op.updated_at_ms);
                        woken_by_op_id = None;
                    }
                }
                ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPostV2 {
                    thread_id,
                    reply_to,
                    payload,
                    ..
                }) if wake_on_activity && snoozed_until_ms.is_some() => {
                    let targets_card = reply_to.as_deref() == Some(card_id)
                        || thread_id.as_deref() == Some(card_id)
                        || matches!(
                            payload,
                            Some(BoardPayload::CardResponse(resp)) if resp.card_id == card_id
                        );
                    if targets_card {
                        snoozed_until_ms = None;
                        woken_by_op_id = Some(env.op_id.clone());
                    }
                }
                ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardResolve { target_op_id, .. })
                    if wake_on_activity
                        && snoozed_until_ms.is_some()
                        && target_op_id == card_id =>
                {
                    snoozed_until_ms = None;
                    woken_by_op_id = Some(env.op_id.clone());
                }
                _ => {}
            }
        }

        let is_snoozed = snoozed_until_ms.is_some_and(|until| now_ms < until);
        CardTriageState {
            card_id: card_id.to_owned(),
            snoozed_until_ms,
            wake_on_activity,
            is_snoozed,
            last_actor,
            updated_at_ms,
            woken_by_op_id,
        }
    }
}

fn sanitize_conflict_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_start_matches(['-', '.']);
    if trimmed.is_empty() {
        "node".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_conflict_path(rel_path: &str, suffix: &str) -> String {
    let (dir, filename) = match rel_path.rsplit_once('/') {
        Some((d, f)) => (Some(d), f),
        None => (None, rel_path),
    };
    let conflict_name = match filename.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{stem}.conflict-{suffix}.{ext}")
        }
        _ => format!("{filename}.conflict-{suffix}"),
    };
    match dir {
        Some(d) => format!("{d}/{conflict_name}"),
        None => conflict_name,
    }
}

fn build_unique_conflict_path(
    rel_path: &str,
    node: &str,
    op_id: &str,
    existing: &BTreeMap<String, String>,
) -> String {
    let safe_node = sanitize_conflict_component(node);
    let primary = format_conflict_path(rel_path, &safe_node);
    if !existing.contains_key(&primary) {
        return primary;
    }
    let safe_op = sanitize_conflict_component(op_id);
    format_conflict_path(rel_path, &format!("{safe_node}-{safe_op}"))
}

fn validate_scope_sync_op_kind(kind: &ScopeSyncOpKind) -> CoreResult<()> {
    match kind {
        ScopeSyncOpKind::BoardEntry(inner) => validate_sync_op_kind(inner),
        ScopeSyncOpKind::SessionAppend { session_id, entry } => {
            validate_non_empty_id("session_id", session_id.as_str())?;
            validate_non_empty_id("entry.id", entry.id.as_str())?;
            if let Some(ref parent_id) = entry.parent_id {
                validate_non_empty_id("entry.parent_id", parent_id.as_str())?;
            }
            Ok(())
        }
        ScopeSyncOpKind::MemoryWrite {
            rel_path,
            expected_prev_sha256,
            content_utf8,
            content_sha256,
        } => {
            validate_transfer_rel_path(rel_path)?;
            if let Some(prev) = expected_prev_sha256 {
                validate_sha256_hex(prev)?;
            }
            validate_sha256_hex(content_sha256)?;
            let actual = sha256_hex(content_utf8.as_bytes());
            if !constant_time_eq(actual.as_bytes(), content_sha256.as_bytes()) {
                return Err(CoreError::InvalidEntry(format!(
                    "MemoryWrite '{}' content_sha256 mismatch: declared {}, actual {actual}",
                    rel_path, content_sha256
                )));
            }
            Ok(())
        }
        ScopeSyncOpKind::CardTriage(op) => op.validate().map_err(CoreError::InvalidEntry),
        ScopeSyncOpKind::LeaseGrant {
            epoch,
            holder_peer,
            ttl_ms,
            ..
        } => {
            if *epoch == 0 {
                return Err(CoreError::InvalidEntry(
                    "LeaseGrant epoch must be >= 1".to_owned(),
                ));
            }
            PeerId::parse(holder_peer.as_str()).map_err(CoreError::InvalidEntry)?;
            if *ttl_ms == 0 {
                return Err(CoreError::InvalidEntry(
                    "LeaseGrant ttl_ms must be > 0".to_owned(),
                ));
            }
            Ok(())
        }
        ScopeSyncOpKind::RevokeCert { cert_id } => validate_non_empty_id("cert_id", cert_id),
        ScopeSyncOpKind::BoardEvent { dedup_key, .. } => {
            if let Some(key) = dedup_key {
                validate_non_empty_id("dedup_key", key)?;
            }
            Ok(())
        }
        ScopeSyncOpKind::SubscriptionOp { dedup_key, action } => {
            if let Some(key) = dedup_key {
                validate_non_empty_id("dedup_key", key)?;
            }
            let sub_id = match action {
                SubscriptionSyncOp::Arm {
                    subscription_id, ..
                }
                | SubscriptionSyncOp::SuspendBySteer {
                    subscription_id, ..
                }
                | SubscriptionSyncOp::Resume { subscription_id }
                | SubscriptionSyncOp::Satisfied {
                    subscription_id, ..
                }
                | SubscriptionSyncOp::Disarm {
                    subscription_id, ..
                } => subscription_id,
            };
            validate_non_empty_id("subscription_id", sub_id)
        }
        ScopeSyncOpKind::BubbleOp { dedup_key, .. } => {
            if let Some(key) = dedup_key {
                validate_non_empty_id("dedup_key", key)?;
            }
            Ok(())
        }
    }
}

fn write_causal_clock_canonical(clock: &CausalClock, buf: &mut Vec<u8>) {
    buf.extend_from_slice(&(clock.entries.len() as u64).to_be_bytes());
    for (peer, seq) in &clock.entries {
        write_len_prefixed_str(buf, peer.as_str());
        buf.extend_from_slice(&seq.to_be_bytes());
    }
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            buf.push(1);
            write_len_prefixed_str(buf, v);
        }
        None => buf.push(0),
    }
}

fn canonical_json_bytes_from_serializable<T: Serialize>(value: &T) -> Vec<u8> {
    match serde_json::to_value(value) {
        Ok(v) => {
            let mut out = Vec::new();
            write_canonical_json_value(&v, &mut out);
            out
        }
        Err(_) => Vec::new(),
    }
}

fn write_canonical_json_value(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Object(map) => {
            out.push(b'{');
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(ks) = serde_json::to_string(k) {
                    out.extend_from_slice(ks.as_bytes());
                }
                out.push(b':');
                write_canonical_json_value(v, out);
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_value(item, out);
            }
            out.push(b']');
        }
        other => {
            if let Ok(s) = serde_json::to_string(other) {
                out.extend_from_slice(s.as_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn decode_base64_round_trips_and_fails_closed_on_malformed_input() {
        for sample in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
        ] {
            let encoded = encode_base64(sample);
            let decoded = decode_base64(&encoded).expect("valid base64");
            assert_eq!(decoded, sample);
        }

        // Bad length
        assert!(decode_base64("abc").is_err());
        // Invalid character / whitespace
        assert!(decode_base64("ab c").is_err());
        assert!(decode_base64("ab!c").is_err());
        // Misplaced padding
        assert!(decode_base64("=AAA").is_err());
        assert!(decode_base64("AA=A").is_err());
        assert!(decode_base64("AA==AAAA").is_err());
        // Non-zero canonical trailing padding bits (e.g. 'f' = 0x66 -> "Zg==", "Zh==" has trailing bit set)
        assert!(decode_base64("Zh==").is_err());
        // 'fo' = "Zm8=", "Zm9=" has trailing bit set
        assert!(decode_base64("Zm9=").is_err());
    }

    #[test]
    fn validate_transfer_rel_path_rejects_traversal_and_option_injection() {
        assert!(validate_transfer_rel_path("artifact.tar.gz").is_ok());
        assert!(validate_transfer_rel_path("dir/sub-1/file_2.txt").is_ok());

        for bad in [
            "",
            "/etc/passwd",
            "../secret",
            "a/../b",
            ".",
            "./a",
            "a/./b",
            "a\\b",
            "a//b",
            "a/",
            "-flag",
            "sub/-flag",
            "bad\0nul",
            "bad\nnewline",
            "C:/Windows/evil",
            "C:evil.txt",
            "foo:bar",
            "dir/file:stream",
        ] {
            assert!(
                validate_transfer_rel_path(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn validate_delegated_by_enforces_anti_impersonation_and_bounds() {
        assert_eq!(validate_delegated_by("chief-of-staff", None).unwrap(), None);
        assert_eq!(
            validate_delegated_by("chief-of-staff", Some(" @user ")).unwrap(),
            Some("user".to_owned())
        );

        // Hard anti-impersonation: never allow forging from: "user" via delegated_by.
        for forged_from in ["user", "USER", "@user", " @User "] {
            let err = validate_delegated_by(forged_from, Some("chief-of-staff"))
                .expect_err("forging from: user must fail closed");
            assert!(
                err.to_string().contains("cannot be forged"),
                "unexpected error: {err}"
            );
        }

        // Self-delegation must fail closed.
        assert!(validate_delegated_by("chief-of-staff", Some("chief-of-staff")).is_err());
        assert!(validate_delegated_by("chief-of-staff", Some("@CHIEF-OF-STAFF")).is_err());

        // Chained provenance ("->") up to 4 hops is accepted losslessly.
        assert_eq!(
            validate_delegated_by("cos/alpha", Some("user->chief-of-staff")).unwrap(),
            Some("user->chief-of-staff".to_owned())
        );
        let chain = DelegationChain::validate_for_sender("cos/alpha", "user->chief-of-staff")
            .expect("valid 2-hop chain");
        assert_eq!(chain.hops(), &["user", "chief-of-staff"]);
        assert_eq!(chain.to_canonical_string(), "user->chief-of-staff");
        assert_eq!(
            validate_delegated_by(
                "worker-1",
                Some("user->chief-of-staff->cos/alpha->coordinator")
            )
            .unwrap(),
            Some("user->chief-of-staff->cos/alpha->coordinator".to_owned())
        );

        // >4 hops must fail closed.
        assert!(
            validate_delegated_by("worker-1", Some("user->a->b->c->d")).is_err(),
            "5-hop chain must fail closed"
        );

        // "user" at hop index > 0 must fail closed.
        assert!(
            validate_delegated_by("cos/alpha", Some("chief-of-staff->user")).is_err(),
            "user at hop > 0 must fail closed"
        );
        assert!(
            validate_delegated_by("cos/alpha", Some("a->USER->b")).is_err(),
            "USER at hop > 0 must fail closed"
        );

        // Duplicate hops and sender cycles must fail closed.
        assert!(
            validate_delegated_by("cos/alpha", Some("user->chief-of-staff->chief-of-staff"))
                .is_err(),
            "duplicate hop must fail closed"
        );
        assert!(
            validate_delegated_by("cos/alpha", Some("user->cos/alpha->chief-of-staff")).is_err(),
            "sender appearing in chain must fail closed"
        );
        assert!(
            validate_delegated_by("COS/ALPHA", Some("user->cos/alpha")).is_err(),
            "case-insensitive sender cycle must fail closed"
        );

        // Empty, control, whitespace, empty hops, >64 hop, or >128 total must fail closed.
        let too_long_total = "a".repeat(MAX_DELEGATED_BY_LEN + 1);
        let too_long_hop = format!("user->{}", "b".repeat(MAX_DELEGATION_HOP_LEN + 1));
        for bad in [
            "",
            "   ",
            "@",
            "bad name",
            "user -> chief-of-staff",
            "bad\nname",
            "bad\0name",
            "@@user",
            "user->@chief-of-staff",
            "user->",
            "->user",
            "user->->chief-of-staff",
            &too_long_hop,
            &too_long_total,
        ] {
            assert!(
                validate_delegated_by("chief-of-staff", Some(bad)).is_err(),
                "expected delegated_by='{bad}' to fail"
            );
        }
    }

    struct TestSigner {
        peer_id: String,
    }

    impl SignatureSigner for TestSigner {
        fn public_key_hex(&self) -> String {
            self.peer_id.clone()
        }

        fn sign(&self, payload: &[u8]) -> String {
            let mut combined = Vec::with_capacity(self.peer_id.len() + 1 + payload.len());
            combined.extend_from_slice(self.peer_id.as_bytes());
            combined.push(b':');
            combined.extend_from_slice(payload);
            sha256_hex(&combined)
        }
    }

    struct TestVerifier;

    impl SignatureVerifier for TestVerifier {
        fn verify(&self, public_key_id: &str, payload: &[u8], signature_hex: &str) -> bool {
            let expected = TestSigner {
                peer_id: public_key_id.to_owned(),
            }
            .sign(payload);
            constant_time_eq(expected.as_bytes(), signature_hex.as_bytes())
        }
    }

    fn make_session_entry(
        id: &str,
        parent_id: Option<&str>,
        ts_ms: u64,
        kind: EntryKind,
    ) -> SessionEntry {
        SessionEntry {
            id: EntryId::from(id),
            parent_id: parent_id.map(EntryId::from),
            ts_ms,
            kind,
            idempotency_key: None,
        }
    }

    #[test]
    fn active_writer_lease_enforces_sync_pending_heartbeat_killpg_and_sleep_gap() {
        assert_eq!(DEFAULT_LEASE_HEARTBEAT_MS, 10_000);
        assert_eq!(DEFAULT_LEASE_TTL_MS, 60_000);
        assert_eq!(DEFAULT_LEASE_PRE_EXPIRY_KILLPG_MARGIN_MS, 15_000);

        let peer_a = PeerId::from("peer-a");
        let peer_b = PeerId::from("peer-b");

        let mut lease =
            ActiveWriterLease::new_default(1, peer_a.clone(), 1_000).expect("create default lease");

        // Post-boot SyncPending hold rejects commits until mark_sync_ready().
        assert!(!lease.is_sync_ready());
        assert_eq!(lease.evaluate(5_000), LeaseGuardDecision::SyncPendingHold);
        assert!(lease.check_commit_allowed(1, &peer_a, 5_000).is_err());

        // Lift SyncPending hold after anti-entropy completes.
        lease.mark_sync_ready();
        assert_eq!(
            lease.evaluate(11_000),
            LeaseGuardDecision::Active {
                epoch: 1,
                remaining_ms: 50_000,
            }
        );
        assert!(lease.check_commit_allowed(1, &peer_a, 11_000).is_ok());

        // Wrong holder or stale epoch fails closed even while active.
        assert!(lease.check_commit_allowed(0, &peer_a, 11_000).is_err());
        assert!(lease.check_commit_allowed(2, &peer_a, 11_000).is_err());
        assert!(lease.check_commit_allowed(1, &peer_b, 11_000).is_err());

        // Heartbeat renewal extends monotonic expiry cleanly.
        let next_exp = lease.renew(11_000).expect("renew within ttl");
        assert_eq!(next_exp, 71_000);

        // Entering pre-expiry killpg margin (<= 15_000ms remaining) triggers PreExpiryKillpg & blocks commits.
        assert_eq!(
            lease.observe_clock(56_000),
            LeaseGuardDecision::PreExpiryKillpg {
                remaining_ms: 15_000
            }
        );
        assert!(lease.check_commit_allowed(1, &peer_a, 56_000).is_err());

        // Monotonic sleep-gap jump >= TTL triggers Expired { sleep_gap_detected: true } and fails renew closed.
        let mut sleep_lease = ActiveWriterLease::new_default(1, peer_a.clone(), 1_000).unwrap();
        sleep_lease.mark_sync_ready();
        assert_eq!(
            sleep_lease.observe_clock(61_000),
            LeaseGuardDecision::Expired {
                sleep_gap_detected: true
            }
        );
        assert!(sleep_lease.is_expired());
        assert!(sleep_lease.renew(61_000).is_err());
        assert!(
            sleep_lease
                .check_commit_allowed(1, &peer_a, 61_000)
                .is_err()
        );

        // Transfer to strictly higher epoch resets into SyncPending hold.
        sleep_lease
            .transfer_to_higher_epoch(2, peer_b.clone(), 62_000)
            .expect("transfer to epoch 2");
        assert_eq!(sleep_lease.epoch(), 2);
        assert_eq!(sleep_lease.holder_peer(), &peer_b);
        assert!(!sleep_lease.is_sync_ready());
        assert_eq!(
            sleep_lease.evaluate(62_500),
            LeaseGuardDecision::SyncPendingHold
        );
        assert!(
            sleep_lease
                .transfer_to_higher_epoch(2, peer_a, 63_000)
                .is_err()
        );
    }

    #[test]
    fn scope_sync_memory_write_materializes_conflict_without_lww_clobber() {
        let scope = ScopeId::new("scope-mem").unwrap();
        let peer_a = PeerId::from("laptop-a");
        let peer_b = PeerId::from("server-b");
        let signer_a = TestSigner {
            peer_id: peer_a.as_str().to_owned(),
        };
        let signer_b = TestSigner {
            peer_id: peer_b.as_str().to_owned(),
        };
        let verifier = TestVerifier;

        let mut log_a = ScopeSyncLog::new(scope.clone());
        let mut log_b = ScopeSyncLog::new(scope);

        // Initial shared base write on peer A.
        let base_op =
            ScopeSyncLog::create_memory_write_op("memory/MEMORY.md", None, "# Memory\nBase fact\n")
                .unwrap();
        let base_sha = sha256_hex(b"# Memory\nBase fact\n");
        let env_base =
            log_a.create_signed_envelope("op-base", peer_a.clone(), 100, base_op, &signer_a);
        log_a
            .apply_peer_signed(env_base.clone(), &verifier)
            .unwrap();
        log_b.apply_peer_signed(env_base, &verifier).unwrap();

        // Partition: both peers edit memory/MEMORY.md concurrently from base_sha.
        let edit_a = ScopeSyncLog::create_memory_write_op(
            "memory/MEMORY.md",
            Some(base_sha.clone()),
            "# Memory\nBase fact\nLaptop edit\n",
        )
        .unwrap();
        let env_a = log_a.create_signed_envelope("op-a2", peer_a.clone(), 200, edit_a, &signer_a);
        log_a.apply_peer_signed(env_a.clone(), &verifier).unwrap();

        let edit_b = ScopeSyncLog::create_memory_write_op(
            "memory/MEMORY.md",
            Some(base_sha),
            "# Memory\nBase fact\nServer edit\n",
        )
        .unwrap();
        let env_b = log_b.create_signed_envelope("op-b2", peer_b.clone(), 205, edit_b, &signer_b);
        log_b.apply_peer_signed(env_b.clone(), &verifier).unwrap();

        // Heal partition in opposite arrival orders!
        log_a.apply_peer_signed(env_b, &verifier).unwrap();
        log_b.apply_peer_signed(env_a, &verifier).unwrap();

        let mat_a = log_a.materialize_memory("memory/MEMORY.md");
        let mat_b = log_b.materialize_memory("memory/MEMORY.md");
        assert_eq!(
            mat_a, mat_b,
            "materialization must converge byte-identically"
        );

        // Canonical content stays laptop-a (sorted first by (lamport=2, "laptop-a", "op-a2")),
        // and server-b's concurrent edit is preserved in memory/MEMORY.conflict-server-b.md!
        assert_eq!(
            mat_a.canonical_content.as_deref(),
            Some("# Memory\nBase fact\nLaptop edit\n")
        );
        assert_eq!(
            mat_a
                .conflict_files
                .get("memory/MEMORY.conflict-server-b.md")
                .map(String::as_str),
            Some("# Memory\nBase fact\nServer edit\n")
        );
        assert_eq!(mat_a.conflicts.len(), 1);
        let conflict = &mat_a.conflicts[0];
        assert_eq!(conflict.conflict_path, "memory/MEMORY.conflict-server-b.md");
        assert_eq!(conflict.author_peer, peer_b);
        assert_eq!(conflict.op_id, "op-b2");
        assert!(conflict.title.contains("memory/MEMORY.md"));
        assert!(conflict.body.contains("memory/MEMORY.conflict-server-b.md"));
        let card = conflict.to_reconciliation_card();
        assert!(card.validate().is_ok());

        // Mismatched content_sha256 fails closed at apply time.
        let bad_hash_env = log_a.create_signed_envelope(
            "op-bad-sha",
            peer_a,
            300,
            ScopeSyncOpKind::MemoryWrite {
                rel_path: "memory/MEMORY.md".to_owned(),
                expected_prev_sha256: mat_a.canonical_sha256.clone(),
                content_utf8: "tampered".to_owned(),
                content_sha256: "0".repeat(64),
            },
            &signer_a,
        );
        assert!(log_a.apply_peer_signed(bad_hash_env, &verifier).is_err());
    }

    #[test]
    fn scope_sync_session_dag_pauses_autonomous_turns_on_fork_until_branch_summary() {
        let scope = ScopeId::new("scope-sess").unwrap();
        let sess_id = SessionId::from("sess-1");
        let peer_a = PeerId::from("peer-a");
        let peer_b = PeerId::from("peer-b");
        let signer_a = TestSigner {
            peer_id: peer_a.as_str().to_owned(),
        };
        let signer_b = TestSigner {
            peer_id: peer_b.as_str().to_owned(),
        };
        let verifier = TestVerifier;

        let mut log_a = ScopeSyncLog::new(scope.clone());
        let mut log_b = ScopeSyncLog::new(scope);

        let e0 = make_session_entry(
            "e0",
            None,
            10,
            EntryKind::UserMessage {
                text: "root".to_owned(),
                mode: epsilon_proto::PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
        );
        let env0 = log_a.create_signed_envelope(
            "op-0",
            peer_a.clone(),
            10,
            ScopeSyncOpKind::SessionAppend {
                session_id: sess_id.clone(),
                entry: e0,
            },
            &signer_a,
        );
        log_a.apply_peer_signed(env0.clone(), &verifier).unwrap();
        log_b.apply_peer_signed(env0.clone(), &verifier).unwrap();

        let proj_initial = log_a.project_session_heads(&sess_id);
        assert_eq!(proj_initial.active_heads, vec![EntryId::from("e0")]);
        assert!(!proj_initial.has_unresolved_fork);
        assert!(!proj_initial.autonomous_turns_paused);

        // Partition fork: both peers append children to e0.
        let ea1 = make_session_entry(
            "ea1",
            Some("e0"),
            20,
            EntryKind::UserMessage {
                text: "branch A".to_owned(),
                mode: epsilon_proto::PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
        );
        let env_a1 = log_a.create_signed_envelope(
            "op-a1",
            peer_a.clone(),
            20,
            ScopeSyncOpKind::SessionAppend {
                session_id: sess_id.clone(),
                entry: ea1,
            },
            &signer_a,
        );
        log_a.apply_peer_signed(env_a1.clone(), &verifier).unwrap();

        let eb1 = make_session_entry(
            "eb1",
            Some("e0"),
            25,
            EntryKind::UserMessage {
                text: "branch B".to_owned(),
                mode: epsilon_proto::PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
        );
        let env_b1 = log_b.create_signed_envelope(
            "op-b1",
            peer_b.clone(),
            25,
            ScopeSyncOpKind::SessionAppend {
                session_id: sess_id.clone(),
                entry: eb1,
            },
            &signer_b,
        );
        log_b.apply_peer_signed(env_b1.clone(), &verifier).unwrap();

        // Sync in opposite orders + duplicate delivery -> byte-identical fork projection.
        log_a.apply_peer_signed(env_b1.clone(), &verifier).unwrap();
        assert!(!log_a.apply_peer_signed(env_b1, &verifier).unwrap());
        log_b.apply_peer_signed(env_a1.clone(), &verifier).unwrap();
        assert!(!log_b.apply_peer_signed(env_a1, &verifier).unwrap());
        assert!(!log_b.apply_peer_signed(env0, &verifier).unwrap());

        let fork_a = log_a.project_session_heads(&sess_id);
        let fork_b = log_b.project_session_heads(&sess_id);
        assert_eq!(fork_a, fork_b);
        assert_eq!(fork_a.active_heads.len(), 2);
        assert!(fork_a.has_unresolved_fork);
        assert!(fork_a.autonomous_turns_paused);

        // Append BranchSummary reconciling abandoned head eb1 onto ea1 -> fork clears!
        let summary = make_session_entry(
            "esum",
            Some("ea1"),
            30,
            EntryKind::BranchSummary {
                summary: "Folded branch B findings into branch A".to_owned(),
                abandoned_head_id: EntryId::from("eb1"),
            },
        );
        let env_sum = log_a.create_signed_envelope(
            "op-sum",
            peer_a,
            30,
            ScopeSyncOpKind::SessionAppend {
                session_id: sess_id.clone(),
                entry: summary,
            },
            &signer_a,
        );
        log_a.apply_peer_signed(env_sum.clone(), &verifier).unwrap();
        log_b.apply_peer_signed(env_sum, &verifier).unwrap();

        let healed_a = log_a.project_session_heads(&sess_id);
        let healed_b = log_b.project_session_heads(&sess_id);
        assert_eq!(healed_a, healed_b);
        assert_eq!(healed_a.active_heads, vec![EntryId::from("esum")]);
        assert!(healed_a.reconciled_heads.contains(&EntryId::from("eb1")));
        assert!(!healed_a.has_unresolved_fork);
        assert!(!healed_a.autonomous_turns_paused);
    }

    #[test]
    fn scope_sync_card_triage_snoozes_and_wakes_on_activity() {
        let scope = ScopeId::new("scope-card").unwrap();
        let peer_a = PeerId::from("peer-a");
        let signer_a = TestSigner {
            peer_id: peer_a.as_str().to_owned(),
        };
        let verifier = TestVerifier;
        let mut log = ScopeSyncLog::new(scope);

        let snooze_env = log.create_signed_envelope(
            "op-snooze",
            peer_a.clone(),
            1_000,
            ScopeSyncOpKind::CardTriage(CardTriageOp {
                card_id: "card-7".to_owned(),
                actor: "user".to_owned(),
                snoozed_until_ms: Some(10_000),
                wake_on_activity: true,
                updated_at_ms: 1_000,

                recommendation: None,
            }),
            &signer_a,
        );
        log.apply_peer_signed(snooze_env, &verifier).unwrap();

        let s1 = log.project_card_triage("card-7", 5_000);
        assert!(s1.is_snoozed);
        assert!(s1.wake_on_activity);

        // Activity (CardResponse targeting card-7) wakes the snoozed card immediately.
        let resp_env = log.create_signed_envelope(
            "op-resp",
            peer_a,
            6_000,
            ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPostV2 {
                from: "worker".to_owned(),
                mentions: vec![],
                body: "answered".to_owned(),
                entry_kind: epsilon_proto::BoardEntryKind::CardResponse,
                thread_id: None,
                reply_to: Some("card-7".to_owned()),
                payload: None,
                delegated_by: None,
            }),
            &signer_a,
        );
        log.apply_peer_signed(resp_env, &verifier).unwrap();

        let s2 = log.project_card_triage("card-7", 7_000);
        assert!(!s2.is_snoozed);
        assert_eq!(s2.woken_by_op_id.as_deref(), Some("op-resp"));
    }

    #[test]
    fn tombstone_cert_revocation_preserves_historical_dag_ancestors_and_blocks_future_ops() {
        let ca_signer = TestSigner {
            peer_id: "ca-root".to_owned(),
        };
        let owner = PeerId::from("owner-1");
        let worker = PeerId::from("worker-1");
        let owner_signer = TestSigner {
            peer_id: owner.as_str().to_owned(),
        };
        let worker_signer = TestSigner {
            peer_id: worker.as_str().to_owned(),
        };
        let verifier = TestVerifier;

        let swarm_id = SwarmId::from("sw-tomb");
        let scope_id = ScopeId::new("sw-tomb").unwrap();
        let owner_cert = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-owner".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: owner.clone(),
                role: epsilon_proto::PeerRole::Owner,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let worker_cert = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-worker".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: worker.clone(),
                role: epsilon_proto::PeerRole::Worker,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let authz = JoinCertAuthorizer::new("ca-root", swarm_id.clone(), None);

        // 1. OfflineSwarmSync tombstone revocation keeps historical board posts intact.
        let mut legacy = OfflineSwarmSync::new(swarm_id);
        let w_post1 = legacy.create_signed_envelope(
            "op-w1",
            worker.clone(),
            100,
            SyncOpKind::BoardPost {
                from: "worker".to_owned(),
                mentions: vec![],
                body: "historical post".to_owned(),
            },
            &worker_signer,
        );
        legacy
            .apply(w_post1, &worker_cert, 100, &authz, &verifier)
            .unwrap();
        assert_eq!(legacy.ordered_board_posts().len(), 1);

        let rev_legacy = legacy.create_signed_envelope(
            "op-rev",
            owner.clone(),
            200,
            SyncOpKind::RevokeCert {
                cert_id: "cert-worker".to_owned(),
            },
            &owner_signer,
        );
        legacy
            .apply(rev_legacy, &owner_cert, 200, &authz, &verifier)
            .unwrap();
        // Historical post MUST remain intact (no destructive purge!).
        assert_eq!(legacy.ordered_board_posts().len(), 1);
        assert!(legacy.revoked_certs().contains("cert-worker"));

        // Future op signed by revoked cert fails closed.
        let w_post2 = legacy.create_signed_envelope(
            "op-w2",
            worker.clone(),
            300,
            SyncOpKind::BoardPost {
                from: "worker".to_owned(),
                mentions: vec![],
                body: "post after revocation".to_owned(),
            },
            &worker_signer,
        );
        assert!(
            legacy
                .apply(w_post2, &worker_cert, 300, &authz, &verifier)
                .is_err()
        );

        // 2. ScopeSyncLog tombstone revocation preserves SessionEntry.parent_id chains!
        let sess_id = SessionId::from("sess-tomb");
        let mut log = ScopeSyncLog::new(scope_id);
        let e0 = make_session_entry(
            "e0",
            None,
            100,
            EntryKind::UserMessage {
                text: "worker ancestor".to_owned(),
                mode: epsilon_proto::PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
        );
        let w_e0 = log.create_signed_envelope(
            "op-e0",
            worker.clone(),
            100,
            ScopeSyncOpKind::SessionAppend {
                session_id: sess_id.clone(),
                entry: e0,
            },
            &worker_signer,
        );
        log.apply(w_e0, &worker_cert, 100, &authz, &verifier)
            .unwrap();

        let rev_op = log.create_signed_envelope(
            "op-rev-scope",
            owner.clone(),
            200,
            ScopeSyncOpKind::RevokeCert {
                cert_id: "cert-worker".to_owned(),
            },
            &owner_signer,
        );
        log.apply(rev_op, &owner_cert, 200, &authz, &verifier)
            .unwrap();

        // Descendant entry authored by owner referencing worker's e0 is NOT orphaned!
        let e1 = make_session_entry(
            "e1",
            Some("e0"),
            250,
            EntryKind::UserMessage {
                text: "owner child".to_owned(),
                mode: epsilon_proto::PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
        );
        let o_e1 = log.create_signed_envelope(
            "op-e1",
            owner,
            250,
            ScopeSyncOpKind::SessionAppend {
                session_id: sess_id.clone(),
                entry: e1,
            },
            &owner_signer,
        );
        log.apply(o_e1, &owner_cert, 250, &authz, &verifier)
            .unwrap();

        let proj = log.project_session_heads(&sess_id);
        assert!(proj.missing_parent_ids.is_empty());
        assert_eq!(proj.ordered_entries.len(), 2);
        assert_eq!(proj.active_heads, vec![EntryId::from("e1")]);

        // Future op from revoked worker cert fails closed.
        let w_e2 = log.create_signed_envelope(
            "op-e2",
            worker,
            300,
            ScopeSyncOpKind::SessionAppend {
                session_id: sess_id,
                entry: make_session_entry(
                    "e2",
                    Some("e1"),
                    300,
                    EntryKind::UserMessage {
                        text: "unauthorized".to_owned(),
                        mode: epsilon_proto::PromptMode::Normal,

                        from: None,
                        delegated_by: None,
                    },
                ),
            },
            &worker_signer,
        );
        assert!(
            log.apply(w_e2, &worker_cert, 300, &authz, &verifier)
                .is_err()
        );
    }

    #[test]
    fn root_ca_break_glass_takeover_and_retire_dead_peer_fail_closed() {
        let scope = ScopeId::new("scope-mesh").unwrap();
        let root_ca = PeerId::from("mesh-root-ca");
        let dead_peer = PeerId::from("vm-old");
        let fresh_peer = PeerId::from("vm-new");
        let rogue_peer = PeerId::from("rogue");

        let root_signer = TestSigner {
            peer_id: root_ca.as_str().to_owned(),
        };
        let dead_signer = TestSigner {
            peer_id: dead_peer.as_str().to_owned(),
        };
        let fresh_signer = TestSigner {
            peer_id: fresh_peer.as_str().to_owned(),
        };
        let rogue_signer = TestSigner {
            peer_id: rogue_peer.as_str().to_owned(),
        };
        let verifier = TestVerifier;

        let mut log = ScopeSyncLog::new(scope);
        log.authorize_root_ca_issuer(root_ca.clone()).unwrap();

        // Initial epoch 1 lease held by vm-old + one historical op.
        let lease1 = log.create_signed_envelope(
            "op-lease-1",
            root_ca.clone(),
            100,
            ScopeSyncOpKind::LeaseGrant {
                epoch: 1,
                holder_peer: dead_peer.clone(),
                ttl_ms: DEFAULT_LEASE_TTL_MS,
                break_glass_root_ca: true,
            },
            &root_signer,
        );
        log.apply_root_ca_break_glass(lease1, &verifier).unwrap();

        let old_op = log.create_signed_envelope(
            "op-old-1",
            dead_peer.clone(),
            110,
            ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPost {
                from: "vm-old".to_owned(),
                mentions: vec![],
                body: "before vm death".to_owned(),
            }),
            &dead_signer,
        );
        log.apply_peer_signed(old_op, &verifier).unwrap();

        // Rogue peer cannot issue break-glass LeaseGrant.
        let rogue_takeover = log.create_signed_envelope(
            "op-rogue-lease",
            rogue_peer,
            150,
            ScopeSyncOpKind::LeaseGrant {
                epoch: 2,
                holder_peer: fresh_peer.clone(),
                ttl_ms: DEFAULT_LEASE_TTL_MS,
                break_glass_root_ca: true,
            },
            &rogue_signer,
        );
        assert!(
            log.apply_root_ca_break_glass(rogue_takeover, &verifier)
                .is_err()
        );

        // Retire dead peer and issue Root-CA break-glass takeover to freshly enrolled vm-new!
        log.retire_dead_peer(dead_peer.clone()).unwrap();

        // Granting lease to retired dead_peer fails closed.
        let bad_regrant = log.create_signed_envelope(
            "op-bad-regrant",
            root_ca.clone(),
            180,
            ScopeSyncOpKind::LeaseGrant {
                epoch: 2,
                holder_peer: dead_peer.clone(),
                ttl_ms: DEFAULT_LEASE_TTL_MS,
                break_glass_root_ca: true,
            },
            &root_signer,
        );
        assert!(
            log.apply_root_ca_break_glass(bad_regrant, &verifier)
                .is_err()
        );

        // Valid Root-CA break-glass takeover to fresh_peer bumps epoch to 2.
        let takeover = log.create_signed_envelope(
            "op-lease-2",
            root_ca,
            200,
            ScopeSyncOpKind::LeaseGrant {
                epoch: 2,
                holder_peer: fresh_peer.clone(),
                ttl_ms: DEFAULT_LEASE_TTL_MS,
                break_glass_root_ca: true,
            },
            &root_signer,
        );
        log.apply_root_ca_break_glass(takeover, &verifier).unwrap();
        let cur = log.current_lease().expect("current lease");
        assert_eq!(cur.epoch, 2);
        assert_eq!(cur.holder_peer, fresh_peer);
        assert!(cur.break_glass_root_ca);

        // Resurrected vm-old reusing dead PeerId fails closed even with new op_id/seq.
        let resurrected = log.create_signed_envelope(
            "op-old-resurrected",
            dead_peer.clone(),
            210,
            ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPost {
                from: "vm-old".to_owned(),
                mentions: vec![],
                body: "resurrected key".to_owned(),
            }),
            &dead_signer,
        );
        assert!(log.apply_peer_signed(resurrected, &verifier).is_err());

        // Fresh peer continues cleanly, and equivocating author_seq under a different op_id fails closed.
        let fresh_op = log.create_signed_envelope(
            "op-fresh-1",
            fresh_peer.clone(),
            220,
            ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPost {
                from: "vm-new".to_owned(),
                mentions: vec![],
                body: "fresh continuation".to_owned(),
            }),
            &fresh_signer,
        );
        let equiv_clock = fresh_op.clock.clone();
        log.apply_peer_signed(fresh_op, &verifier).unwrap();

        let mut equiv = ScopeSyncEnvelope {
            op_id: "op-fresh-equiv".to_owned(),
            scope_id: ScopeId::new("scope-mesh").unwrap(),
            swarm_id: None,
            author_peer: fresh_peer,
            lamport_ts: log.next_lamport_ts(),
            clock: equiv_clock,
            created_at_ms: 230,
            kind: ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPost {
                from: "vm-new".to_owned(),
                mentions: vec![],
                body: "equivocation".to_owned(),
            }),
            signature_hex: String::new(),
        };
        equiv.signature_hex = fresh_signer.sign(&equiv.canonical_bytes());
        assert!(log.apply_peer_signed(equiv, &verifier).is_err());
    }

    #[test]
    fn out_of_order_lease_grants_converge_byte_identically_without_clock_stall() {
        let ca_signer = TestSigner {
            peer_id: "ca-root".to_owned(),
        };
        let owner = PeerId::from("owner-1");
        let holder_a = PeerId::from("vm-a");
        let holder_b = PeerId::from("vm-b");
        let owner_signer = TestSigner {
            peer_id: owner.as_str().to_owned(),
        };
        let verifier = TestVerifier;
        let swarm_id = SwarmId::from("scope-lease-ooo");
        let scope_id = ScopeId::new("scope-lease-ooo").unwrap();
        let owner_cert = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-owner".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: owner.clone(),
                role: epsilon_proto::PeerRole::Owner,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let authz = JoinCertAuthorizer::new("ca-root", swarm_id, None);

        let mut producer = ScopeSyncLog::new(scope_id.clone());
        let l1 = producer.create_signed_envelope(
            "op-l1",
            owner.clone(),
            100,
            ScopeSyncOpKind::LeaseGrant {
                epoch: 1,
                holder_peer: holder_a,
                ttl_ms: DEFAULT_LEASE_TTL_MS,
                break_glass_root_ca: false,
            },
            &owner_signer,
        );
        producer
            .apply(l1.clone(), &owner_cert, 100, &authz, &verifier)
            .unwrap();
        let l2 = producer.create_signed_envelope(
            "op-l2",
            owner.clone(),
            200,
            ScopeSyncOpKind::LeaseGrant {
                epoch: 2,
                holder_peer: holder_b.clone(),
                ttl_ms: DEFAULT_LEASE_TTL_MS,
                break_glass_root_ca: false,
            },
            &owner_signer,
        );
        producer
            .apply(l2.clone(), &owner_cert, 200, &authz, &verifier)
            .unwrap();

        // Replica receives L2 FIRST, then historical L1 SECOND during shuffled anti-entropy.
        let mut ooo = ScopeSyncLog::new(scope_id);
        ooo.apply(l2, &owner_cert, 200, &authz, &verifier).unwrap();
        assert_eq!(ooo.current_lease().map(|l| l.epoch), Some(2));
        ooo.apply(l1, &owner_cert, 200, &authz, &verifier)
            .expect("historical LeaseGrant epoch 1 must not stall anti-entropy");

        assert_eq!(ooo.clock().get(&owner), 2, "CausalClock must not stall");
        assert_eq!(ooo.current_lease().map(|l| l.epoch), Some(2));
        assert_eq!(
            ooo.current_lease().map(|l| l.holder_peer.clone()),
            Some(holder_b)
        );
        assert_eq!(producer, ooo, "L1->L2 and L2->L1 must converge identically");

        // Duplicate-epoch conflict still fails closed.
        let dup_epoch2 = producer.create_signed_envelope(
            "op-l2-dup",
            owner,
            300,
            ScopeSyncOpKind::LeaseGrant {
                epoch: 2,
                holder_peer: PeerId::from("vm-c"),
                ttl_ms: DEFAULT_LEASE_TTL_MS,
                break_glass_root_ca: false,
            },
            &owner_signer,
        );
        assert!(
            ooo.apply(dup_epoch2, &owner_cert, 300, &authz, &verifier)
                .is_err()
        );
    }

    #[test]
    fn apply_peer_signed_rejects_unprivileged_lease_grant_fail_closed() {
        let worker = PeerId::from("worker-unpriv");
        let worker_signer = TestSigner {
            peer_id: worker.as_str().to_owned(),
        };
        let verifier = TestVerifier;
        let mut log = ScopeSyncLog::new(ScopeId::new("scope-priv").unwrap());

        let lease_op = log.create_signed_envelope(
            "op-unpriv-lease",
            worker.clone(),
            100,
            ScopeSyncOpKind::LeaseGrant {
                epoch: 1,
                holder_peer: worker,
                ttl_ms: DEFAULT_LEASE_TTL_MS,
                break_glass_root_ca: false,
            },
            &worker_signer,
        );
        let err = log
            .apply_peer_signed(lease_op, &verifier)
            .expect_err("non-break-glass LeaseGrant must fail closed in apply_peer_signed");
        assert!(matches!(
            err,
            CoreError::InvalidState(ref msg) if msg.contains("LeaseGrant")
        ));
        assert!(log.current_lease().is_none());
    }

    #[test]
    fn concurrent_multi_revocation_converges_byte_identically_via_monotonic_intersection() {
        let ca_signer = TestSigner {
            peer_id: "ca-root".to_owned(),
        };
        let admin_a = PeerId::from("admin-a");
        let admin_b = PeerId::from("admin-b");
        let worker = PeerId::from("worker-1");
        let signer_a = TestSigner {
            peer_id: admin_a.as_str().to_owned(),
        };
        let signer_b = TestSigner {
            peer_id: admin_b.as_str().to_owned(),
        };
        let signer_w = TestSigner {
            peer_id: worker.as_str().to_owned(),
        };
        let verifier = TestVerifier;
        let swarm_id = SwarmId::from("scope-multirev");
        let scope_id = ScopeId::new("scope-multirev").unwrap();

        let cert_a = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-admin-a".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: admin_a.clone(),
                role: epsilon_proto::PeerRole::Owner,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let cert_b = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-admin-b".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: admin_b.clone(),
                role: epsilon_proto::PeerRole::Coordinator,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let cert_w = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-worker".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: worker.clone(),
                role: epsilon_proto::PeerRole::Worker,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let authz = JoinCertAuthorizer::new("ca-root", swarm_id, None);

        // Worker emits w1 (seq 1) and w2 (seq 2).
        let mut src = ScopeSyncLog::new(scope_id.clone());
        let w1 = src.create_signed_envelope(
            "op-w1",
            worker.clone(),
            10,
            ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPost {
                from: "worker".to_owned(),
                mentions: vec![],
                body: "one".to_owned(),
            }),
            &signer_w,
        );
        src.apply(w1.clone(), &cert_w, 10, &authz, &verifier)
            .unwrap();
        let w2 = src.create_signed_envelope(
            "op-w2",
            worker,
            20,
            ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPost {
                from: "worker".to_owned(),
                mentions: vec![],
                body: "two".to_owned(),
            }),
            &signer_w,
        );
        src.apply(w2.clone(), &cert_w, 20, &authz, &verifier)
            .unwrap();

        // Admin A observed w1 & w2 before revoking; Admin B observed ONLY w1 before revoking!
        let rev_a = src.create_signed_envelope(
            "op-rev-a",
            admin_a,
            30,
            ScopeSyncOpKind::RevokeCert {
                cert_id: "cert-worker".to_owned(),
            },
            &signer_a,
        );
        let mut src_b = ScopeSyncLog::new(scope_id.clone());
        src_b
            .apply(w1.clone(), &cert_w, 10, &authz, &verifier)
            .unwrap();
        let rev_b = src_b.create_signed_envelope(
            "op-rev-b",
            admin_b,
            35,
            ScopeSyncOpKind::RevokeCert {
                cert_id: "cert-worker".to_owned(),
            },
            &signer_b,
        );

        // Peer 1 order: w1, w2, rev_a, rev_b
        let mut p1 = ScopeSyncLog::new(scope_id.clone());
        p1.apply(w1.clone(), &cert_w, 50, &authz, &verifier)
            .unwrap();
        p1.apply(w2.clone(), &cert_w, 50, &authz, &verifier)
            .unwrap();
        p1.apply(rev_a.clone(), &cert_a, 50, &authz, &verifier)
            .unwrap();
        p1.apply(rev_b.clone(), &cert_b, 50, &authz, &verifier)
            .unwrap();

        // Peer 2 order: rev_b, rev_a, w1 (accepted: precedes BOTH), w2 (rejected: does not precede rev_b)
        let mut p2 = ScopeSyncLog::new(scope_id);
        p2.apply(rev_b, &cert_b, 50, &authz, &verifier).unwrap();
        p2.apply(rev_a, &cert_a, 50, &authz, &verifier).unwrap();
        p2.apply(w1, &cert_w, 50, &authz, &verifier).unwrap();
        assert!(p2.apply(w2, &cert_w, 50, &authz, &verifier).is_err());

        // Intersection preserves w1 and excludes w2 identically on both peers!
        assert_eq!(p1.ordered_board_entries().len(), 1);
        assert_eq!(p1, p2);
    }

    #[test]
    fn revoked_admin_revocation_fixpoint_eliminates_ghost_revocations() {
        let ca_signer = TestSigner {
            peer_id: "ca-root".to_owned(),
        };
        let owner = PeerId::from("owner-1");
        let coord = PeerId::from("coord-1");
        let worker = PeerId::from("worker-1");
        let signer_o = TestSigner {
            peer_id: owner.as_str().to_owned(),
        };
        let signer_c = TestSigner {
            peer_id: coord.as_str().to_owned(),
        };
        let signer_w = TestSigner {
            peer_id: worker.as_str().to_owned(),
        };
        let verifier = TestVerifier;
        let swarm_id = SwarmId::from("scope-ghost");
        let scope_id = ScopeId::new("scope-ghost").unwrap();

        let cert_o = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-owner".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: owner.clone(),
                role: epsilon_proto::PeerRole::Owner,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let cert_c = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-coord".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: coord.clone(),
                role: epsilon_proto::PeerRole::Coordinator,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let cert_w = issue_join_cert(
            epsilon_proto::JoinCertClaims {
                cert_id: "cert-worker".to_owned(),
                swarm_id: swarm_id.clone(),
                project: None,
                peer_id: worker.clone(),
                role: epsilon_proto::PeerRole::Worker,
                issued_at_ms: 0,
                expires_at_ms: 100_000,
            },
            &ca_signer,
        )
        .unwrap();
        let authz = JoinCertAuthorizer::new("ca-root", swarm_id.clone(), None);

        // Rogue coordinator revokes worker; concurrently, owner revokes coordinator (not observing coord).
        let coord_rev = ScopeSyncLog::new(scope_id.clone()).create_signed_envelope(
            "op-coord-rev-worker",
            coord,
            10,
            ScopeSyncOpKind::RevokeCert {
                cert_id: "cert-worker".to_owned(),
            },
            &signer_c,
        );
        let owner_rev = ScopeSyncLog::new(scope_id.clone()).create_signed_envelope(
            "op-owner-rev-coord",
            owner,
            20,
            ScopeSyncOpKind::RevokeCert {
                cert_id: "cert-coord".to_owned(),
            },
            &signer_o,
        );
        let worker_post = ScopeSyncLog::new(scope_id.clone()).create_signed_envelope(
            "op-worker-ok",
            worker,
            30,
            ScopeSyncOpKind::BoardEntry(SyncOpKind::BoardPost {
                from: "worker".to_owned(),
                mentions: vec![],
                body: "still authorized".to_owned(),
            }),
            &signer_w,
        );

        // Peer X receives coord_rev BEFORE owner_rev -> fixpoint must purge ghost revocation of cert-worker!
        let mut peer_x = ScopeSyncLog::new(scope_id.clone());
        peer_x
            .apply(coord_rev.clone(), &cert_c, 50, &authz, &verifier)
            .unwrap();
        assert!(peer_x.revoked_certs().contains("cert-worker"));
        peer_x
            .apply(owner_rev.clone(), &cert_o, 50, &authz, &verifier)
            .unwrap();
        assert!(
            !peer_x.revoked_certs().contains("cert-worker"),
            "excluded admin's RevokeCert must not leave ghost revocation"
        );
        peer_x
            .apply(worker_post.clone(), &cert_w, 50, &authz, &verifier)
            .expect("worker post succeeds once rogue coord's revocation is purged");

        // Peer Y receives owner_rev FIRST, rejects coord_rev, accepts worker_post.
        let mut peer_y = ScopeSyncLog::new(scope_id);
        peer_y
            .apply(owner_rev, &cert_o, 50, &authz, &verifier)
            .unwrap();
        assert!(
            peer_y
                .apply(coord_rev, &cert_c, 50, &authz, &verifier)
                .is_err()
        );
        peer_y
            .apply(worker_post, &cert_w, 50, &authz, &verifier)
            .unwrap();
        assert_eq!(peer_x, peer_y);

        // Verify OfflineSwarmSync fixpoint matches identically.
        let mut leg_x = OfflineSwarmSync::new(swarm_id.clone());
        let leg_c = leg_x.create_signed_envelope(
            "op-leg-c",
            cert_c.claims.peer_id.clone(),
            10,
            SyncOpKind::RevokeCert {
                cert_id: "cert-worker".to_owned(),
            },
            &signer_c,
        );
        let leg_o = OfflineSwarmSync::new(swarm_id.clone()).create_signed_envelope(
            "op-leg-o",
            cert_o.claims.peer_id.clone(),
            20,
            SyncOpKind::RevokeCert {
                cert_id: "cert-coord".to_owned(),
            },
            &signer_o,
        );
        leg_x
            .apply(leg_c.clone(), &cert_c, 50, &authz, &verifier)
            .unwrap();
        leg_x
            .apply(leg_o.clone(), &cert_o, 50, &authz, &verifier)
            .unwrap();
        assert!(!leg_x.revoked_certs().contains("cert-worker"));

        let mut leg_y = OfflineSwarmSync::new(swarm_id);
        leg_y.apply(leg_o, &cert_o, 50, &authz, &verifier).unwrap();
        assert!(leg_y.apply(leg_c, &cert_c, 50, &authz, &verifier).is_err());
        assert_eq!(leg_x, leg_y);
    }
}
