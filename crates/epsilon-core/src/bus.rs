use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use epsilon_proto::{
    BoardPayload, CausalClock, FileTransferChunk, FileTransferHeader, JoinCertClaims, PeerId,
    PeerRole, ProjectSlug, RendezvousEnvelope, SignedJoinCert, SwarmId, SyncEnvelope, SyncOpKind,
    TransportLayer,
};

use crate::agent_loop::encode_base64;
use crate::error::{CoreError, CoreResult};

const MAX_ID_LEN: usize = 128;
const INITIAL_TRANSFER_BUF_CAP: usize = 64 * 1024;

/// Constant-time byte slice equality check for cryptographic keys, digests, and MAC tags.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust FIPS 180-4 SHA-256 returning the 32-byte digest (`PR-01`, zero ambient I/O).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust SHA-256 returning a 64-character lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Strict RFC 4648 standard base64 decoder (`PR-08`).
///
/// Fails closed on non-multiple-of-4 lengths, non-alphabet bytes (including whitespace),
/// misplaced `=` padding, or non-zero canonical padding bits.
pub fn decode_base64(input: &str) -> CoreResult<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(CoreError::InvalidEntry(
            "invalid base64 length: must be a multiple of 4".to_owned(),
        ));
    }

    let decoded_len = exact_base64_decoded_len(bytes)?;
    let mut out = Vec::with_capacity(decoded_len);

    let (quads, _) = bytes.as_chunks::<4>();
    let total_quads = quads.len();
    for (idx, quad) in quads.iter().enumerate() {
        let is_last = idx + 1 == total_quads;
        let a = decode_b64_char(quad[0])?;
        let b = decode_b64_char(quad[1])?;

        if quad[2] == b'=' {
            if !is_last || quad[3] != b'=' {
                return Err(CoreError::InvalidEntry(
                    "invalid base64 padding placement".to_owned(),
                ));
            }
            if (b & 0x0f) != 0 {
                return Err(CoreError::InvalidEntry(
                    "non-canonical non-zero base64 padding bits".to_owned(),
                ));
            }
            out.push((a << 2) | (b >> 4));
        } else if quad[3] == b'=' {
            if !is_last {
                return Err(CoreError::InvalidEntry(
                    "invalid base64 padding placement".to_owned(),
                ));
            }
            let c = decode_b64_char(quad[2])?;
            if (c & 0x03) != 0 {
                return Err(CoreError::InvalidEntry(
                    "non-canonical non-zero base64 padding bits".to_owned(),
                ));
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = decode_b64_char(quad[2])?;
            let d = decode_b64_char(quad[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }

    Ok(out)
}

fn exact_base64_decoded_len(bytes: &[u8]) -> CoreResult<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(CoreError::InvalidEntry(
            "invalid base64 length: must be a multiple of 4".to_owned(),
        ));
    }
    let groups = bytes.len() / 4;
    let raw = groups * 3;
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    Ok(raw - pad)
}

fn decode_b64_char(b: u8) -> CoreResult<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(CoreError::InvalidEntry(format!(
            "invalid base64 byte 0x{b:02x}"
        ))),
    }
}

/// Pure signature verification seam keeping `epsilon-core` crypto-library agnostic (`[D39]` `[D50]`).
pub trait SignatureVerifier: Send + Sync {
    fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool;
}

/// Pure signature generation seam keeping `epsilon-core` crypto-library agnostic (`[D39]` `[D50]`).
pub trait SignatureSigner: Send + Sync {
    fn public_key_hex(&self) -> String;
    fn sign(&self, payload: &[u8]) -> String;
}

/// Issue a signed join certificate using `ca_signer`, validating all claim invariants first.
pub fn issue_join_cert(
    claims: JoinCertClaims,
    ca_signer: &dyn SignatureSigner,
) -> CoreResult<SignedJoinCert> {
    validate_non_empty_id("cert_id", &claims.cert_id)?;
    validate_non_empty_id("swarm_id", claims.swarm_id.as_str())?;
    PeerId::parse(claims.peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
    if let Some(ref project) = claims.project {
        ProjectSlug::parse(project.as_str()).map_err(CoreError::InvalidEntry)?;
    }
    if claims.issued_at_ms >= claims.expires_at_ms {
        return Err(CoreError::InvalidEntry(format!(
            "join cert '{}' must have issued_at_ms ({}) < expires_at_ms ({})",
            claims.cert_id, claims.issued_at_ms, claims.expires_at_ms
        )));
    }
    let ca_public_key_hex = ca_signer.public_key_hex();
    if ca_public_key_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
            "CA public key hex must not be empty".to_owned(),
        ));
    }
    let payload = claims.canonical_bytes_for_ca(&ca_public_key_hex);
    let signature_hex = ca_signer.sign(&payload);
    if signature_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
            "CA signature hex must not be empty".to_owned(),
        ));
    }
    Ok(SignedJoinCert {
        claims,
        ca_public_key_hex,
        signature_hex,
    })
}

/// Fail-closed zero-trust join certificate authorizer (`[D39]` `[D50]` `[D58]`, `PR-08`, ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinCertAuthorizer {
    ca_public_key_hex: String,
    swarm_id: SwarmId,
    project: Option<ProjectSlug>,
    revoked_cert_ids: BTreeSet<String>,
}

impl JoinCertAuthorizer {
    pub fn new(
        ca_public_key_hex: impl Into<String>,
        swarm_id: SwarmId,
        project: Option<ProjectSlug>,
    ) -> Self {
        Self {
            ca_public_key_hex: ca_public_key_hex.into(),
            swarm_id,
            project,
            revoked_cert_ids: BTreeSet::new(),
        }
    }

    pub fn ca_public_key_hex(&self) -> &str {
        &self.ca_public_key_hex
    }

    pub fn swarm_id(&self) -> &SwarmId {
        &self.swarm_id
    }

    pub fn project(&self) -> Option<&ProjectSlug> {
        self.project.as_ref()
    }

    pub fn revoked_cert_ids(&self) -> &BTreeSet<String> {
        &self.revoked_cert_ids
    }

    pub fn revoke_cert(&mut self, cert_id: impl Into<String>) {
        self.revoked_cert_ids.insert(cert_id.into());
    }

    pub fn is_revoked(&self, cert_id: &str) -> bool {
        self.revoked_cert_ids.contains(cert_id)
    }

    /// Authorize `cert` presented by an authenticated transport peer `transport_peer_id` at `now_ms`.
    ///
    /// Fails closed (`CoreError`) on ANY violation:
    /// 1. Untrusted or mismatched `ca_public_key_hex` (constant-time comparison).
    /// 2. Mismatched `cert.claims.peer_id != transport_peer_id` (prevents stolen cert replay).
    /// 3. Mismatched `swarm_id`.
    /// 4. Mismatched `project` scope boundary (`[D58]`).
    /// 5. Invalid validity window (`issued_at_ms > expires_at_ms`, `now_ms < issued_at_ms`,
    ///    or `now_ms >= expires_at_ms`).
    /// 6. Revoked `cert_id`.
    /// 7. Invalid cryptographic signature over `cert.canonical_bytes()`.
    pub fn authorize(
        &self,
        cert: &SignedJoinCert,
        transport_peer_id: &PeerId,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<PeerRole> {
        if self.ca_public_key_hex.is_empty() || cert.ca_public_key_hex.is_empty() {
            return Err(CoreError::InvalidState(
                "missing CA public key for join cert authorization".to_owned(),
            ));
        }
        if cert.signature_hex.is_empty() {
            return Err(CoreError::InvalidState(
                "missing signature on join cert".to_owned(),
            ));
        }
        validate_non_empty_id("cert_id", &cert.claims.cert_id)?;
        validate_non_empty_id("swarm_id", self.swarm_id.as_str())?;
        PeerId::parse(transport_peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
        PeerId::parse(cert.claims.peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
        if let Some(ref project) = self.project {
            ProjectSlug::parse(project.as_str()).map_err(CoreError::InvalidEntry)?;
        }
        if let Some(ref project) = cert.claims.project {
            ProjectSlug::parse(project.as_str()).map_err(CoreError::InvalidEntry)?;
        }

        // (1) Trusted CA public key match (constant-time).
        if !constant_time_eq(
            cert.ca_public_key_hex.as_bytes(),
            self.ca_public_key_hex.as_bytes(),
        ) {
            return Err(CoreError::InvalidState(
                "join cert CA public key does not match trusted swarm CA".to_owned(),
            ));
        }

        // (2) Transport PeerId binding (prevents stolen cert replay by another TLS peer).
        if cert.claims.peer_id != *transport_peer_id {
            return Err(CoreError::InvalidState(format!(
                "join cert peer_id '{}' does not match transport peer '{}'",
                cert.claims.peer_id, transport_peer_id
            )));
        }

        // (3) Swarm scope match.
        if cert.claims.swarm_id != self.swarm_id {
            return Err(CoreError::InvalidState(format!(
                "join cert swarm_id '{}' does not match expected swarm '{}'",
                cert.claims.swarm_id, self.swarm_id
            )));
        }

        // (4) Project scope boundary match ([D58]).
        if cert.claims.project != self.project {
            return Err(CoreError::InvalidState(format!(
                "join cert project scope {:?} does not match expected project {:?}",
                cert.claims.project, self.project
            )));
        }

        // (5) Validity window: issued_at_ms <= expires_at_ms and now_ms in [issued_at_ms, expires_at_ms).
        if cert.claims.issued_at_ms > cert.claims.expires_at_ms {
            return Err(CoreError::InvalidState(format!(
                "join cert '{}' has inverted validity window ({} > {})",
                cert.claims.cert_id, cert.claims.issued_at_ms, cert.claims.expires_at_ms
            )));
        }
        if now_ms < cert.claims.issued_at_ms {
            return Err(CoreError::InvalidState(format!(
                "join cert '{}' is not yet valid at {}ms (valid from {}ms)",
                cert.claims.cert_id, now_ms, cert.claims.issued_at_ms
            )));
        }
        if now_ms >= cert.claims.expires_at_ms {
            return Err(CoreError::InvalidState(format!(
                "join cert '{}' expired at {}ms (now={}ms)",
                cert.claims.cert_id, cert.claims.expires_at_ms, now_ms
            )));
        }

        // (6) Revocation list check.
        if self.revoked_cert_ids.contains(&cert.claims.cert_id) {
            return Err(CoreError::InvalidState(format!(
                "join cert '{}' has been revoked",
                cert.claims.cert_id
            )));
        }

        // (7) Cryptographic signature check over canonical payload.
        let payload = cert.canonical_bytes();
        if !verifier.verify(&self.ca_public_key_hex, &payload, &cert.signature_hex) {
            return Err(CoreError::InvalidState(format!(
                "join cert '{}' failed CA signature verification",
                cert.claims.cert_id
            )));
        }

        Ok(cert.claims.role)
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

/// Pure symmetric AEAD cipher seam for zero-knowledge [`RendezvousEnvelope`]s (`[D52]`, ADR 0016).
pub trait EnvelopeCipher: Send + Sync {
    fn encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CoreResult<Vec<u8>>;
    fn decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CoreResult<Vec<u8>>;
}

/// Compute the deterministic domain-separated SHA-256 routing tag for a swarm (`[D52]`).
pub fn hash_swarm_id(swarm_id: &SwarmId) -> String {
    let mut input = Vec::with_capacity(64 + swarm_id.as_str().len());
    input.extend_from_slice(b"epsilon.bus.rendezvous.swarm_id.v1\0");
    input.extend_from_slice(swarm_id.as_str().as_bytes());
    sha256_hex(&input)
}

/// Seal `plaintext` into a zero-knowledge [`RendezvousEnvelope`] with authenticated metadata AAD.
pub fn seal_rendezvous_envelope(
    swarm_id: &SwarmId,
    sender_peer: PeerId,
    nonce: &[u8],
    created_at_ms: u64,
    plaintext: &[u8],
    swarm_key: &[u8; 32],
    cipher: &dyn EnvelopeCipher,
) -> CoreResult<RendezvousEnvelope> {
    validate_non_empty_id("swarm_id", swarm_id.as_str())?;
    PeerId::parse(sender_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    if nonce.is_empty() {
        return Err(CoreError::InvalidEntry(
            "rendezvous envelope nonce must not be empty".to_owned(),
        ));
    }
    let swarm_id_hash = hash_swarm_id(swarm_id);
    let aad = rendezvous_aad(&swarm_id_hash, &sender_peer, created_at_ms);
    let ciphertext = cipher.encrypt(swarm_key, nonce, &aad, plaintext)?;
    let env = RendezvousEnvelope {
        swarm_id_hash,
        sender_peer,
        nonce_b64: encode_base64(nonce),
        ciphertext_b64: encode_base64(&ciphertext),
        created_at_ms,
    };
    env.validate().map_err(CoreError::InvalidEntry)?;
    Ok(env)
}

/// Verify and decrypt a zero-knowledge [`RendezvousEnvelope`] fail-closed (`[D52]`, `PR-08`).
pub fn open_rendezvous_envelope(
    env: &RendezvousEnvelope,
    expected_swarm_id: &SwarmId,
    swarm_key: &[u8; 32],
    cipher: &dyn EnvelopeCipher,
) -> CoreResult<Vec<u8>> {
    env.validate().map_err(CoreError::InvalidEntry)?;
    let expected_hash = hash_swarm_id(expected_swarm_id);
    if !constant_time_eq(env.swarm_id_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err(CoreError::InvalidState(
            "rendezvous envelope swarm_id_hash does not match expected swarm".to_owned(),
        ));
    }
    let nonce = decode_base64(&env.nonce_b64)?;
    let ciphertext = decode_base64(&env.ciphertext_b64)?;
    let aad = rendezvous_aad(&env.swarm_id_hash, &env.sender_peer, env.created_at_ms);
    cipher.decrypt(swarm_key, &nonce, &aad, &ciphertext)
}

fn rendezvous_aad(swarm_id_hash: &str, sender_peer: &PeerId, created_at_ms: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128);
    aad.extend_from_slice(b"epsilon.bus.rendezvous.aad.v1\0");
    aad.extend_from_slice(&(swarm_id_hash.len() as u64).to_be_bytes());
    aad.extend_from_slice(swarm_id_hash.as_bytes());
    aad.extend_from_slice(&(sender_peer.as_str().len() as u64).to_be_bytes());
    aad.extend_from_slice(sender_peer.as_str().as_bytes());
    aad.extend_from_slice(&created_at_ms.to_be_bytes());
    aad
}

/// Layered peer bus transport seam unifying local Unix sockets, `epsilon ssh`, `iroh` QUIC,
/// and deterministic `FakeBusTransport` (ADR 0016, `[D42]` `[D43]`, `PR-01`).
#[async_trait]
pub trait BusTransport: Send + Sync {
    fn layer(&self) -> TransportLayer;
    fn local_peer_id(&self) -> &PeerId;
    async fn send_frame(&self, peer: &PeerId, alpn: &str, payload: Vec<u8>) -> CoreResult<()>;
    async fn recv_frame(&self) -> CoreResult<Option<(PeerId, String, Vec<u8>)>>;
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
