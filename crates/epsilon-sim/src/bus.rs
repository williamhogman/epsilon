use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{
    BusTransport, Clock, CoreError, CoreResult, CryptoError, CryptoResult, EnvelopeCipher,
    RngSource, SignatureSigner, SignatureVerifier, constant_time_eq, sha256, sha256_hex,
};
use epsilon_proto::{PeerId, TransportLayer};

use crate::clock::{SeededRng, VirtualClock};

/// Deterministic simulation-only Ed25519 signer (`PR-01`, zero OS RNG).
///
/// NOTE: For simulation and replay harnesses only; real Ed25519 cryptography lives in
/// `epsilon-bus` (Wave 3b). Produces 64-char lowercase hex public keys (valid `PeerId`s) and
/// 128-char lowercase hex signatures that catch any key mismatch or 1-bit payload tamper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeEd25519Signer {
    public_key_hex: String,
}

impl FakeEd25519Signer {
    pub fn from_label(label: &str) -> Self {
        let mut input = Vec::with_capacity(32 + label.len());
        input.extend_from_slice(b"epsilon.sim.fake_ed25519.pk.v1\0");
        input.extend_from_slice(label.as_bytes());
        Self {
            public_key_hex: sha256_hex(&input),
        }
    }

    pub fn from_seed(seed: u64) -> Self {
        Self::from_label(&format!("seed:{seed:016x}"))
    }

    pub fn from_rng(rng: &dyn RngSource) -> Self {
        let a = rng.next_u64();
        let b = rng.next_u64();
        Self::from_label(&format!("rng:{a:016x}:{b:016x}"))
    }

    /// Return this signer's public key formatted as a validated [`PeerId`].
    pub fn peer_id(&self) -> PeerId {
        PeerId(self.public_key_hex.clone())
    }
}

impl SignatureSigner for FakeEd25519Signer {
    fn public_key_hex(&self) -> String {
        self.public_key_hex.clone()
    }

    fn sign(&self, payload: &[u8]) -> String {
        compute_fake_ed25519_sig(&self.public_key_hex, payload)
    }
}

/// Deterministic simulation-only Ed25519 verifier matching [`FakeEd25519Signer`] (`PR-01`).
#[derive(Debug, Default, Clone, Copy)]
pub struct FakeEd25519Verifier;

impl SignatureVerifier for FakeEd25519Verifier {
    fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
        if !is_lowercase_hex_len(public_key_hex, 64) || !is_lowercase_hex_len(signature_hex, 128) {
            return false;
        }
        let expected = compute_fake_ed25519_sig(public_key_hex, payload);
        constant_time_eq(expected.as_bytes(), signature_hex.as_bytes())
    }
}

fn compute_fake_ed25519_sig(public_key_hex: &str, payload: &[u8]) -> String {
    let mut r_in = Vec::with_capacity(64 + public_key_hex.len() + payload.len());
    r_in.extend_from_slice(b"epsilon.sim.fake_ed25519.sig_r.v1\0");
    r_in.extend_from_slice(public_key_hex.as_bytes());
    r_in.push(0);
    r_in.extend_from_slice(payload);

    let mut s_in = Vec::with_capacity(64 + public_key_hex.len() + payload.len());
    s_in.extend_from_slice(b"epsilon.sim.fake_ed25519.sig_s.v1\0");
    s_in.extend_from_slice(public_key_hex.as_bytes());
    s_in.push(0);
    s_in.extend_from_slice(payload);

    format!("{}{}", sha256_hex(&r_in), sha256_hex(&s_in))
}

fn is_lowercase_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Deterministic simulation-only Encrypt-then-MAC cipher implementing [`EnvelopeCipher`] (`PR-01`).
///
/// NOTE: For simulation harnesses only; real AEAD (XChaCha20-Poly1305 / AES-GCM) lives in
/// `epsilon-bus` (Wave 3b). Fails closed on wrong key, wrong nonce, tampered ciphertext, or
/// tampered AAD metadata.
#[derive(Debug, Default, Clone, Copy)]
pub struct FakeEnvelopeCipher;

impl FakeEnvelopeCipher {
    fn keystream_block(key: &[u8; 32], nonce: &[u8], counter: u64) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64 + nonce.len());
        buf.extend_from_slice(b"epsilon.sim.fake_aead.stream.v1\0");
        buf.extend_from_slice(key);
        buf.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(&counter.to_be_bytes());
        sha256(&buf)
    }

    fn compute_mac(key: &[u8; 32], nonce: &[u8], aad: &[u8], body: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(96 + nonce.len() + aad.len() + body.len());
        buf.extend_from_slice(b"epsilon.sim.fake_aead.mac.v1\0");
        buf.extend_from_slice(key);
        buf.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(&(aad.len() as u64).to_be_bytes());
        buf.extend_from_slice(aad);
        buf.extend_from_slice(&(body.len() as u64).to_be_bytes());
        buf.extend_from_slice(body);
        sha256(&buf)
    }

    fn xor_keystream(key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for (block_idx, chunk) in data.chunks(32).enumerate() {
            let ks = Self::keystream_block(key, nonce, block_idx as u64);
            for (b, k) in chunk.iter().zip(ks.iter()) {
                out.push(b ^ k);
            }
        }
        out
    }
}

impl EnvelopeCipher for FakeEnvelopeCipher {
    fn encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        if nonce.is_empty() {
            return Err(CryptoError::InvalidEntry(
                "cipher nonce must not be empty".to_owned(),
            ));
        }
        let body = Self::xor_keystream(key, nonce, plaintext);
        let mac = Self::compute_mac(key, nonce, aad, &body);
        let mut out = Vec::with_capacity(body.len() + 32);
        out.extend_from_slice(&body);
        out.extend_from_slice(&mac);
        Ok(out)
    }

    fn decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        if nonce.is_empty() {
            return Err(CryptoError::InvalidEntry(
                "cipher nonce must not be empty".to_owned(),
            ));
        }
        if ciphertext.len() < 32 {
            return Err(CryptoError::InvalidState(
                "ciphertext truncated (missing authentication tag)".to_owned(),
            ));
        }
        let split = ciphertext.len() - 32;
        let (body, tag) = ciphertext.split_at(split);
        let expected_mac = Self::compute_mac(key, nonce, aad, body);
        if !constant_time_eq(&expected_mac, tag) {
            return Err(CryptoError::InvalidState(
                "envelope authentication tag mismatch (tampered payload, AAD, or wrong key)"
                    .to_owned(),
            ));
        }
        Ok(Self::xor_keystream(key, nonce, body))
    }
}

/// Fault injection parameters controlling deterministic [`FakeBusNetwork`] delivery (`PR-01`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FaultProfile {
    /// Drop probability in permille (`0..=1000`).
    pub drop_permille: u16,
    /// Duplicate delivery probability in permille (`0..=1000`).
    pub duplicate_permille: u16,
    /// Minimum virtual delivery latency in milliseconds.
    pub min_latency_ms: u64,
    /// Maximum additional virtual delivery jitter in milliseconds (produces deterministic
    /// out-of-order delivery when `> 0`).
    pub max_jitter_ms: u64,
}

/// Observable deterministic delivery counters for [`FakeBusNetwork`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FakeBusStats {
    pub sent_frames: u64,
    pub delivered_frames: u64,
    pub dropped_frames: u64,
    pub duplicated_frames: u64,
    pub partition_blocked_frames: u64,
}

#[derive(Debug, Clone)]
struct QueuedFrame {
    from: PeerId,
    alpn: String,
    payload: Vec<u8>,
}

#[derive(Debug, Default)]
struct NetworkState {
    /// Registered peer inboxes keyed by `(deliver_at_ms, delivery_seq)` for deterministic order.
    inboxes: BTreeMap<PeerId, BTreeMap<(u64, u64), QueuedFrame>>,
    /// Symmetric partitioned peer pairs normalized as `(min, max)`.
    partitions: BTreeSet<(PeerId, PeerId)>,
    /// Deterministic per-destination forced drop countdown (`drop_next_frames`).
    forced_drops: BTreeMap<PeerId, usize>,
    /// Deterministic per-destination forced duplicate countdown (`duplicate_next_frames`).
    forced_duplicates: BTreeMap<PeerId, usize>,
    fault_profile: FaultProfile,
    next_seq: u64,
    stats: FakeBusStats,
}

/// Deterministic in-memory peer bus network supporting partitions, drops, duplicates, and
/// out-of-order delivery driven strictly by [`VirtualClock`] and [`SeededRng`] (`PR-01`).
#[derive(Debug, Clone)]
pub struct FakeBusNetwork {
    clock: Arc<VirtualClock>,
    rng: Arc<SeededRng>,
    state: Arc<Mutex<NetworkState>>,
}

impl FakeBusNetwork {
    pub fn new(clock: Arc<VirtualClock>, rng: Arc<SeededRng>) -> Self {
        Self {
            clock,
            rng,
            state: Arc::new(Mutex::new(NetworkState::default())),
        }
    }

    pub fn clock(&self) -> &Arc<VirtualClock> {
        &self.clock
    }

    pub fn register_peer(
        &self,
        peer_id: PeerId,
        layer: TransportLayer,
    ) -> CoreResult<FakeBusTransport> {
        PeerId::parse(peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
        let mut guard = self.lock();
        if guard.inboxes.contains_key(&peer_id) {
            return Err(CoreError::InvalidState(format!(
                "peer '{peer_id}' is already registered on FakeBusNetwork"
            )));
        }
        guard.inboxes.insert(peer_id.clone(), BTreeMap::new());
        drop(guard);
        Ok(FakeBusTransport {
            peer_id,
            layer,
            network: self.clone(),
        })
    }

    pub fn set_fault_profile(&self, profile: FaultProfile) {
        self.lock().fault_profile = profile;
    }

    pub fn fault_profile(&self) -> FaultProfile {
        self.lock().fault_profile
    }

    /// Sever bidirectional connectivity between `a` and `b`.
    pub fn partition(&self, a: &PeerId, b: &PeerId) {
        self.lock().partitions.insert(canonical_pair(a, b));
    }

    /// Restore bidirectional connectivity between `a` and `b`.
    pub fn heal(&self, a: &PeerId, b: &PeerId) {
        self.lock().partitions.remove(&canonical_pair(a, b));
    }

    /// Restore all partitioned links.
    pub fn heal_all(&self) {
        self.lock().partitions.clear();
    }

    /// Isolate `peer` from every other currently registered peer (simulating offline mode or
    /// permanent VM loss, ADR 0021, `PR-01`).
    pub fn isolate_peer(&self, peer: &PeerId) {
        let mut guard = self.lock();
        let others: Vec<PeerId> = guard
            .inboxes
            .keys()
            .filter(|id| *id != peer)
            .cloned()
            .collect();
        for other in others {
            guard.partitions.insert(canonical_pair(peer, &other));
        }
    }

    /// Heal all partitioned links between `peer` and every other currently registered peer.
    pub fn rejoin_peer(&self, peer: &PeerId) {
        let mut guard = self.lock();
        let others: Vec<PeerId> = guard
            .inboxes
            .keys()
            .filter(|id| *id != peer)
            .cloned()
            .collect();
        for other in others {
            guard.partitions.remove(&canonical_pair(peer, &other));
        }
    }

    /// Sever all bidirectional links between `group_a` and `group_b` (ADR 0021, `PR-01`).
    pub fn partition_group(&self, group_a: &[PeerId], group_b: &[PeerId]) {
        let mut guard = self.lock();
        for a in group_a {
            for b in group_b {
                if a != b {
                    guard.partitions.insert(canonical_pair(a, b));
                }
            }
        }
    }

    /// Restore all bidirectional links between `group_a` and `group_b`.
    pub fn heal_group(&self, group_a: &[PeerId], group_b: &[PeerId]) {
        let mut guard = self.lock();
        for a in group_a {
            for b in group_b {
                if a != b {
                    guard.partitions.remove(&canonical_pair(a, b));
                }
            }
        }
    }

    /// Deterministically drop the next `count` frames addressed to `to` (counted in
    /// `FakeBusStats::dropped_frames`, ADR 0021, `PR-01`).
    pub fn drop_next_frames(&self, to: &PeerId, count: usize) {
        if count == 0 {
            return;
        }
        let mut guard = self.lock();
        let entry = guard.forced_drops.entry(to.clone()).or_insert(0);
        *entry = entry.saturating_add(count);
    }

    /// Deterministically duplicate the next `count` frames addressed to `to` (counted in
    /// `FakeBusStats::duplicated_frames`, ADR 0021, `PR-01`).
    pub fn duplicate_next_frames(&self, to: &PeerId, count: usize) {
        if count == 0 {
            return;
        }
        let mut guard = self.lock();
        let entry = guard.forced_duplicates.entry(to.clone()).or_insert(0);
        *entry = entry.saturating_add(count);
    }

    /// Deterministically shuffle every registered peer inbox in sorted `PeerId` order using
    /// `SeededRng` (ADR 0021, `PR-01`).
    pub fn shuffle_all_inboxes(&self) {
        let peers: Vec<PeerId> = self.lock().inboxes.keys().cloned().collect();
        for peer in peers {
            self.shuffle_inbox(&peer);
        }
    }

    pub fn is_partitioned(&self, a: &PeerId, b: &PeerId) -> bool {
        self.lock().partitions.contains(&canonical_pair(a, b))
    }

    /// Deterministically reorder all currently queued frames in `peer`'s inbox using `SeededRng`.
    pub fn shuffle_inbox(&self, peer: &PeerId) {
        let mut guard = self.lock();
        let Some(inbox) = guard.inboxes.remove(peer) else {
            return;
        };
        let mut items: Vec<(u64, QueuedFrame)> = inbox
            .into_iter()
            .map(|((deliver_at, _seq), frame)| (deliver_at, frame))
            .collect();
        // Fisher-Yates shuffle driven solely by SeededRng.
        if items.len() > 1 {
            for i in (1..items.len()).rev() {
                let j = (self.rng.next_u64() as usize) % (i + 1);
                items.swap(i, j);
            }
        }
        let mut rebuilt = BTreeMap::new();
        for (deliver_at, frame) in items {
            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            rebuilt.insert((deliver_at, seq), frame);
        }
        guard.inboxes.insert(peer.clone(), rebuilt);
    }

    pub fn pending_count(&self, peer: &PeerId) -> usize {
        self.lock().inboxes.get(peer).map_or(0, |inbox| inbox.len())
    }

    pub fn total_pending(&self) -> usize {
        self.lock().inboxes.values().map(BTreeMap::len).sum()
    }

    pub fn stats(&self) -> FakeBusStats {
        self.lock().stats
    }

    fn send_frame_inner(
        &self,
        from: &PeerId,
        to: &PeerId,
        alpn: &str,
        payload: Vec<u8>,
    ) -> CryptoResult<()> {
        if alpn.is_empty() {
            return Err(CryptoError::InvalidEntry(
                "bus frame ALPN must not be empty".to_owned(),
            ));
        }
        let mut guard = self.lock();
        if !guard.inboxes.contains_key(from) {
            return Err(CryptoError::NotFound(format!("local bus peer '{from}'")));
        }
        if !guard.inboxes.contains_key(to) {
            return Err(CryptoError::NotFound(format!("remote bus peer '{to}'")));
        }
        if guard.partitions.contains(&canonical_pair(from, to)) {
            guard.stats.partition_blocked_frames =
                guard.stats.partition_blocked_frames.saturating_add(1);
            return Err(CryptoError::Io(format!(
                "network partition between '{from}' and '{to}'"
            )));
        }

        guard.stats.sent_frames = guard.stats.sent_frames.saturating_add(1);
        let profile = guard.fault_profile;

        // Targeted deterministic forced drop injection (takes priority over probabilistic drop).
        if let Some(remaining) = guard.forced_drops.get_mut(to)
            && *remaining > 0
        {
            *remaining -= 1;
            if *remaining == 0 {
                guard.forced_drops.remove(to);
            }
            guard.stats.dropped_frames = guard.stats.dropped_frames.saturating_add(1);
            return Ok(());
        }

        // Transient in-flight packet drop simulation.
        if profile.drop_permille > 0
            && (self.rng.next_u64() % 1000) < u64::from(profile.drop_permille)
        {
            guard.stats.dropped_frames = guard.stats.dropped_frames.saturating_add(1);
            return Ok(());
        }

        let now = self.clock.now_ms();
        let deliver_at = compute_deliver_at(now, profile, &self.rng);
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);

        let frame = QueuedFrame {
            from: from.clone(),
            alpn: alpn.to_owned(),
            payload: payload.clone(),
        };
        if let Some(inbox) = guard.inboxes.get_mut(to) {
            inbox.insert((deliver_at, seq), frame);
        }

        // Targeted or probabilistic duplicate delivery simulation.
        let forced_dup = if let Some(remaining) = guard.forced_duplicates.get_mut(to)
            && *remaining > 0
        {
            *remaining -= 1;
            if *remaining == 0 {
                guard.forced_duplicates.remove(to);
            }
            true
        } else {
            false
        };
        if forced_dup
            || (profile.duplicate_permille > 0
                && (self.rng.next_u64() % 1000) < u64::from(profile.duplicate_permille))
        {
            let dup_deliver_at = compute_deliver_at(now, profile, &self.rng);
            let dup_seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            let dup_frame = QueuedFrame {
                from: from.clone(),
                alpn: alpn.to_owned(),
                payload,
            };
            if let Some(inbox) = guard.inboxes.get_mut(to) {
                inbox.insert((dup_deliver_at, dup_seq), dup_frame);
            }
            guard.stats.duplicated_frames = guard.stats.duplicated_frames.saturating_add(1);
        }

        Ok(())
    }

    fn recv_frame_inner(&self, peer: &PeerId) -> CryptoResult<Option<(PeerId, String, Vec<u8>)>> {
        let mut guard = self.lock();
        let now = self.clock.now_ms();
        let ready_key = {
            let inbox = guard
                .inboxes
                .get(peer)
                .ok_or_else(|| CryptoError::NotFound(format!("local bus peer '{peer}'")))?;
            inbox
                .keys()
                .next()
                .copied()
                .filter(|(deliver_at, _)| *deliver_at <= now)
        };
        let Some(key) = ready_key else {
            return Ok(None);
        };
        let frame = guard
            .inboxes
            .get_mut(peer)
            .and_then(|inbox| inbox.remove(&key));
        if let Some(frame) = frame {
            guard.stats.delivered_frames = guard.stats.delivered_frames.saturating_add(1);
            return Ok(Some((frame.from, frame.alpn, frame.payload)));
        }
        Ok(None)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, NetworkState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn canonical_pair(a: &PeerId, b: &PeerId) -> (PeerId, PeerId) {
    if a <= b {
        (a.clone(), b.clone())
    } else {
        (b.clone(), a.clone())
    }
}

fn compute_deliver_at(now_ms: u64, profile: FaultProfile, rng: &SeededRng) -> u64 {
    let jitter = if profile.max_jitter_ms > 0 {
        rng.next_u64() % profile.max_jitter_ms.saturating_add(1)
    } else {
        0
    };
    now_ms
        .saturating_add(profile.min_latency_ms)
        .saturating_add(jitter)
}

/// Deterministic [`BusTransport`] endpoint bound to one peer on a [`FakeBusNetwork`] (`PR-01`).
#[derive(Debug, Clone)]
pub struct FakeBusTransport {
    peer_id: PeerId,
    layer: TransportLayer,
    network: FakeBusNetwork,
}

#[async_trait]
impl BusTransport for FakeBusTransport {
    fn layer(&self) -> TransportLayer {
        self.layer
    }

    fn local_peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    async fn send_frame(&self, peer: &PeerId, alpn: &str, payload: Vec<u8>) -> CryptoResult<()> {
        self.network
            .send_frame_inner(&self.peer_id, peer, alpn, payload)
    }

    async fn recv_frame(&self) -> CryptoResult<Option<(PeerId, String, Vec<u8>)>> {
        self.network.recv_frame_inner(&self.peer_id)
    }
}
