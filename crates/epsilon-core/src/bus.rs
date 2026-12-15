use std::collections::{BTreeMap, BTreeSet};

pub use epsilon_crypto::{
    BusTransport, EnvelopeCipher, JoinCertAuthorizer, SignatureSigner, SignatureVerifier,
    canonical_join_cert_payload, constant_time_eq, decode_base64, encode_base64, hash_swarm_id,
    issue_join_cert, open_rendezvous_envelope, rendezvous_aad, seal_rendezvous_envelope, sha256,
    sha256_hex, verify_join_cert,
};
use epsilon_proto::{
    BoardPayload, CausalClock, FileTransferChunk, FileTransferHeader, PeerId, SignedJoinCert,
    SwarmId, SyncEnvelope, SyncOpKind,
};

use crate::base64::exact_base64_decoded_len;
use crate::error::{CoreError, CoreResult};

const MAX_ID_LEN: usize = 128;
const INITIAL_TRANSFER_BUF_CAP: usize = 64 * 1024;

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

        // Check local propagated revocations first (fail closed even before caller syncs authz).
        if self.revoked_certs.contains(&cert.claims.cert_id) {
            return Err(CoreError::InvalidState(format!(
                "join cert '{}' is revoked in swarm sync state",
                cert.claims.cert_id
            )));
        }

        // Verify author peer join certificate against CA, swarm, project, validity window, and revocations.
        let role = authz.authorize(cert, &env.author_peer, now_ms, verifier)?;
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

        // Commit atomically.
        if let SyncOpKind::RevokeCert { ref cert_id } = env.kind {
            self.revoked_certs.insert(cert_id.clone());
            self.purge_ops_for_cert(cert_id);
        }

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
        Ok(true)
    }

    fn purge_ops_for_cert(&mut self, revoked_cert_id: &str) {
        let doomed_op_ids: BTreeSet<String> = self
            .op_certs
            .iter()
            .filter(|&(_, cert_id)| cert_id == revoked_cert_id)
            .map(|(op_id, _)| op_id.clone())
            .collect();
        if doomed_op_ids.is_empty() {
            return;
        }

        self.ops
            .retain(|(_ts, _author, op_id), _env| !doomed_op_ids.contains(op_id));
        for op_id in &doomed_op_ids {
            self.seen_op_ids.remove(op_id);
            self.op_digests.remove(op_id);
            self.op_certs.remove(op_id);
        }

        self.author_seqs.retain(|_author, seqs| {
            seqs.retain(|_seq, op_id| !doomed_op_ids.contains(op_id));
            !seqs.is_empty()
        });

        self.clock.entries.clear();
        for (author, seqs) in &self.author_seqs {
            let prefix = contiguous_prefix(seqs);
            if prefix > 0 {
                self.clock.entries.insert(author.clone(), prefix);
            }
        }
        self.max_lamport_ts = self.ops.keys().next_back().map_or(0, |(ts, _, _)| *ts);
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
pub const MAX_DELEGATED_BY_LEN: usize = 64;

/// Validate and normalize non-impersonating `delegated_by` provenance (`[D83]`, `PR-08`).
///
/// - Trims whitespace and strips optional leading `@`.
/// - Rejects empty strings, lengths `> 64`, control characters, or embedded whitespace.
/// - **Hard anti-impersonation (`PR-08`)**: rejects any `delegated_by` when `from` is `"user"`
///   (case-insensitive, ignoring optional leading `@`), because delegated agents must post under
///   their own identity (e.g. `"chief-of-staff"`) and may never forge `from: "user"`.
/// - Rejects self-delegation (`delegated_by == from`, case-insensitive).
pub fn validate_delegated_by(from: &str, delegated_by: Option<&str>) -> CoreResult<Option<String>> {
    let Some(raw) = delegated_by else {
        return Ok(None);
    };
    let from_norm = from.trim().trim_start_matches('@');
    if from_norm.is_empty() {
        return Err(CoreError::InvalidEntry(
            "board sender 'from' must not be empty".to_owned(),
        ));
    }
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
    if from_norm.eq_ignore_ascii_case("user") {
        return Err(CoreError::InvalidEntry(
            "from: \"user\" cannot be forged via delegated_by; delegated agents must post under their own identity such as \"chief-of-staff\""
                .to_owned(),
        ));
    }
    if cleaned.eq_ignore_ascii_case(from_norm) {
        return Err(CoreError::InvalidEntry(format!(
            "self-delegation is not allowed: 'delegated_by' ('{cleaned}') must differ from 'from' ('{from_norm}')"
        )));
    }
    Ok(Some(cleaned.to_owned()))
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

        // Empty, control, whitespace, or >64 chars must fail closed.
        let too_long = "a".repeat(MAX_DELEGATED_BY_LEN + 1);
        for bad in [
            "",
            "   ",
            "@",
            "bad name",
            "bad\nname",
            "bad\0name",
            "@@user",
            &too_long,
        ] {
            assert!(
                validate_delegated_by("chief-of-staff", Some(bad)).is_err(),
                "expected delegated_by='{bad}' to fail"
            );
        }
    }
}
