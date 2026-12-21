//! Multiplayer Foundation: cross-CA `SwarmMembershipLog`, per-epoch X25519-wrapped `SwarmKey`
//! rotation, and receiver-enforced `Owner`/`Collaborator`/`Observer` isolation (ADR 0027,
//! ADR 0024 Proposed).
//!
//! Strictly separates a user's Personal Root CA (`PeerId` / `Ed25519KeyPair`) from shared
//! cross-CA swarm membership so Bob (under `BobRootCA`) can prompt and collaborate on a shared
//! swarm hosted by Alice (under `AliceRootCA`) without ever touching Alice's `UserAgent`,
//! other projects/swarms, `LocalOnly`/`OwnerAdmin` RPCs, or unauthorized local `bash`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use curve25519_dalek::montgomery::MontgomeryPoint;
use epsilon_crypto::{
    CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier,
    EnvelopeCipher, SwarmKey, Zeroize, Zeroizing, decode_base64, encode_base64, sha256, sha256_hex,
};
use epsilon_proto::{DaemonRpcMethod, PeerId, RpcAccessClass, SwarmId};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::{CoordError, CoordResult};

const SWARM_WRAP_KDF_DOMAIN: &[u8] = b"eps-swarm-wrap-v1";
const SWARM_WRAP_AAD_DOMAIN: &[u8] = b"eps-swarm-wrap-aad-v1";
const SWARM_LOG_HASH_DOMAIN: &[u8] = b"eps-swarm-log-hash-v1";
const SWARM_LOG_SIG_DOMAIN: &[u8] = b"eps-swarm-log-sig-v1";
const SWARM_REQ_SIG_DOMAIN: &[u8] = b"eps-swarm-req-v1";

// ============================================================================
// X25519 Ephemeral Key Wrapping over curve25519-dalek MontgomeryPoint
// ============================================================================

/// X25519 static or ephemeral keypair used to wrap per-epoch symmetric [`SwarmKey`]s.
#[derive(Clone)]
pub struct X25519KeyPair {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl fmt::Debug for X25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519KeyPair")
            .field("public_hex", &self.public_key_hex())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl X25519KeyPair {
    pub fn generate(rng: &mut impl RngCore) -> Self {
        let mut raw = [0u8; 32];
        rng.fill_bytes(&mut raw);
        Self::from_secret_bytes(raw)
    }

    pub fn from_secret_bytes(mut secret: [u8; 32]) -> Self {
        let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
        let kp = Self {
            secret: Zeroizing::new(secret),
            public,
        };
        secret.zeroize();
        kp
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public)
    }

    /// Perform X25519 Diffie-Hellman, failing closed on the all-zero low-order shared secret.
    pub fn diffie_hellman(&self, peer_public: &[u8; 32]) -> CoordResult<Zeroizing<[u8; 32]>> {
        let shared = MontgomeryPoint(*peer_public)
            .mul_clamped(*self.secret)
            .to_bytes();
        let is_zero = bool::from(shared.ct_eq(&[0u8; 32]));
        if is_zero {
            return Err(CoordError::KeyUnwrapFailed);
        }
        Ok(Zeroizing::new(shared))
    }
}

fn decode_hex_32(hex_str: &str) -> CoordResult<[u8; 32]> {
    if hex_str.len() != 64
        || !hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CoordError::InvalidInput(
            "expected 64 lowercase hex characters".to_owned(),
        ));
    }
    let bytes = hex::decode(hex_str).map_err(|_| CoordError::InvalidInput("bad hex".to_owned()))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Per-member X25519-wrapped epoch [`SwarmKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedSwarmKey {
    pub member_pubkey_hex: String,
    pub ephemeral_x25519_pubkey_hex: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

fn derive_wrap_kdf_key(
    shared: &[u8; 32],
    swarm_id: &SwarmId,
    epoch: u64,
    member_pubkey_hex: &str,
    ephemeral_pubkey_hex: &str,
) -> Zeroizing<[u8; 32]> {
    let mut preimage = Vec::with_capacity(256);
    preimage.extend_from_slice(SWARM_WRAP_KDF_DOMAIN);
    preimage.push(0x00);
    preimage.extend_from_slice(shared);
    preimage.push(0x00);
    preimage.extend_from_slice(swarm_id.as_str().as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(&epoch.to_be_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(member_pubkey_hex.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(ephemeral_pubkey_hex.as_bytes());
    let key = Zeroizing::new(sha256(&preimage));
    preimage.zeroize();
    key
}

fn wrap_aad(
    swarm_id: &SwarmId,
    epoch: u64,
    member_pubkey_hex: &str,
    ephemeral_pubkey_hex: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(200);
    aad.extend_from_slice(SWARM_WRAP_AAD_DOMAIN);
    aad.push(0x00);
    aad.extend_from_slice(swarm_id.as_str().as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.push(0x00);
    aad.extend_from_slice(member_pubkey_hex.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(ephemeral_pubkey_hex.as_bytes());
    aad
}

/// Wrap `swarm_key` for `(swarm_id, epoch, member_pubkey_hex, member_x25519_pubkey_hex)` using
/// ephemeral X25519 ECDH + ChaCha20-Poly1305 AEAD.
pub fn wrap_swarm_key(
    swarm_id: &SwarmId,
    epoch: u64,
    member_pubkey_hex: &str,
    member_x25519_pubkey_hex: &str,
    swarm_key: &SwarmKey,
    rng: &mut impl RngCore,
) -> CoordResult<WrappedSwarmKey> {
    let member_x25519 = decode_hex_32(member_x25519_pubkey_hex)?;
    let ephemeral = X25519KeyPair::generate(rng);
    let ephemeral_pubkey_hex = ephemeral.public_key_hex();
    let shared = ephemeral.diffie_hellman(&member_x25519)?;
    let kdf_key = derive_wrap_kdf_key(
        &shared,
        swarm_id,
        epoch,
        member_pubkey_hex,
        &ephemeral_pubkey_hex,
    );
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let aad = wrap_aad(swarm_id, epoch, member_pubkey_hex, &ephemeral_pubkey_hex);
    let ciphertext =
        ChaCha20Poly1305Cipher.encrypt(&kdf_key, &nonce, &aad, swarm_key.as_bytes())?;
    Ok(WrappedSwarmKey {
        member_pubkey_hex: member_pubkey_hex.to_owned(),
        ephemeral_x25519_pubkey_hex: ephemeral_pubkey_hex,
        nonce_b64: encode_base64(&nonce),
        ciphertext_b64: encode_base64(&ciphertext),
    })
}

/// Unwrap an epoch [`SwarmKey`] for `member_pubkey_hex` using `member_x25519_keypair`.
/// Fails closed with [`CoordError::KeyUnwrapFailed`] if key, epoch, swarm, or AAD mismatches.
pub fn unwrap_swarm_key(
    swarm_id: &SwarmId,
    epoch: u64,
    member_pubkey_hex: &str,
    member_x25519_keypair: &X25519KeyPair,
    wrapped: &WrappedSwarmKey,
) -> CoordResult<SwarmKey> {
    if wrapped.member_pubkey_hex != member_pubkey_hex {
        return Err(CoordError::KeyUnwrapFailed);
    }
    let eph_pub = decode_hex_32(&wrapped.ephemeral_x25519_pubkey_hex)
        .map_err(|_| CoordError::KeyUnwrapFailed)?;
    let shared = member_x25519_keypair.diffie_hellman(&eph_pub)?;
    let kdf_key = derive_wrap_kdf_key(
        &shared,
        swarm_id,
        epoch,
        member_pubkey_hex,
        &wrapped.ephemeral_x25519_pubkey_hex,
    );
    let nonce = decode_base64(&wrapped.nonce_b64).map_err(|_| CoordError::KeyUnwrapFailed)?;
    let ciphertext =
        decode_base64(&wrapped.ciphertext_b64).map_err(|_| CoordError::KeyUnwrapFailed)?;
    let aad = wrap_aad(
        swarm_id,
        epoch,
        member_pubkey_hex,
        &wrapped.ephemeral_x25519_pubkey_hex,
    );
    let mut plaintext = ChaCha20Poly1305Cipher
        .decrypt(&kdf_key, &nonce, &aad, &ciphertext)
        .map_err(|_| CoordError::KeyUnwrapFailed)?;
    let res = SwarmKey::from_slice(&plaintext).map_err(|_| CoordError::KeyUnwrapFailed);
    plaintext.zeroize();
    res
}

// ============================================================================
// Signed Cross-CA SwarmMembershipLog
// ============================================================================

/// Multiplayer role inside a shared swarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmRole {
    Owner,
    Collaborator,
    Observer,
}

/// Fine-grained capability scopes granted to cross-CA swarm members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmCapabilityScope {
    SwarmBoardRead,
    SwarmBoardPost,
    SwarmCardRead,
    SwarmCardRespond,
    SwarmPrompt,
}

impl SwarmCapabilityScope {
    /// Standard read+collaborate scope set for a shared swarm collaborator.
    pub fn collaborator_default() -> BTreeSet<Self> {
        [
            Self::SwarmBoardRead,
            Self::SwarmBoardPost,
            Self::SwarmCardRead,
            Self::SwarmCardRespond,
            Self::SwarmPrompt,
        ]
        .into_iter()
        .collect()
    }

    /// Standard read-only scope set for an observer.
    pub fn observer_default() -> BTreeSet<Self> {
        [Self::SwarmBoardRead, Self::SwarmCardRead]
            .into_iter()
            .collect()
    }
}

/// Membership log operations committed to a shared cross-CA [`SwarmMembershipLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum SwarmMembershipOp {
    CreateSwarm {
        owner_peer_id: PeerId,
        owner_x25519_pubkey_hex: String,
        owner_ca_pubkey_hex: String,
        owner_wrapped_key: WrappedSwarmKey,
    },
    AddMember {
        member_peer_id: PeerId,
        member_pubkey_hex: String,
        member_x25519_pubkey_hex: String,
        member_ca_pubkey_hex: String,
        role: SwarmRole,
        scopes: BTreeSet<SwarmCapabilityScope>,
        wrapped_swarm_key: WrappedSwarmKey,
    },
    RevokeMember {
        member_pubkey_hex: String,
        new_epoch: u64,
        rotated_wrapped_keys: Vec<WrappedSwarmKey>,
    },
    RotateKey {
        new_epoch: u64,
        rotated_wrapped_keys: Vec<WrappedSwarmKey>,
    },
}

/// Hash-chained, Ed25519-signed entry in a [`SwarmMembershipLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmMembershipEntry {
    pub swarm_id: SwarmId,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash_hex: Option<String>,
    pub epoch: u64,
    pub actor_pubkey_hex: String,
    pub created_at_ms: u64,
    pub op: SwarmMembershipOp,
    pub entry_hash_hex: String,
    pub sig_ed25519: String,
}

fn push_len(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn compute_entry_hash_hex(
    swarm_id: &SwarmId,
    seq: u64,
    prev_hash_hex: Option<&str>,
    epoch: u64,
    actor_pubkey_hex: &str,
    created_at_ms: u64,
    op: &SwarmMembershipOp,
) -> CoordResult<String> {
    let op_json = serde_json::to_vec(op).map_err(|e| CoordError::Serialization(e.to_string()))?;
    let mut preimage = Vec::with_capacity(192 + op_json.len());
    push_len(&mut preimage, SWARM_LOG_HASH_DOMAIN);
    push_len(&mut preimage, swarm_id.as_str().as_bytes());
    preimage.extend_from_slice(&seq.to_be_bytes());
    push_len(&mut preimage, prev_hash_hex.unwrap_or("").as_bytes());
    preimage.extend_from_slice(&epoch.to_be_bytes());
    push_len(&mut preimage, actor_pubkey_hex.as_bytes());
    preimage.extend_from_slice(&created_at_ms.to_be_bytes());
    push_len(&mut preimage, &op_json);
    Ok(sha256_hex(&preimage))
}

fn canonical_entry_sig_bytes(entry_hash_hex: &str, swarm_id: &SwarmId, seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    push_len(&mut out, SWARM_LOG_SIG_DOMAIN);
    push_len(&mut out, swarm_id.as_str().as_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    push_len(&mut out, entry_hash_hex.as_bytes());
    out
}

/// Active verified member record projected from a [`SwarmMembershipLog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSwarmMember {
    pub peer_id: PeerId,
    pub pubkey_hex: String,
    pub x25519_pubkey_hex: String,
    pub personal_ca_pubkey_hex: String,
    pub role: SwarmRole,
    pub scopes: BTreeSet<SwarmCapabilityScope>,
}

/// Verified projected state of a cross-CA shared swarm.
#[derive(Debug, Clone)]
pub struct VerifiedSwarmState {
    pub swarm_id: SwarmId,
    pub current_epoch: u64,
    pub head_seq: u64,
    pub head_hash_hex: String,
    pub active_members: BTreeMap<String, ActiveSwarmMember>,
    pub revoked_pubkeys: BTreeSet<String>,
    pub current_epoch_wrapped_keys: BTreeMap<String, WrappedSwarmKey>,
}

impl VerifiedSwarmState {
    pub fn wrapped_key_for(&self, member_pubkey_hex: &str) -> Option<&WrappedSwarmKey> {
        self.current_epoch_wrapped_keys.get(member_pubkey_hex)
    }

    pub fn unwrap_current_epoch_key(
        &self,
        member_pubkey_hex: &str,
        member_x25519: &X25519KeyPair,
    ) -> CoordResult<SwarmKey> {
        if self.revoked_pubkeys.contains(member_pubkey_hex)
            || !self.active_members.contains_key(member_pubkey_hex)
        {
            return Err(CoordError::KeyUnwrapFailed);
        }
        let wrapped = self
            .current_epoch_wrapped_keys
            .get(member_pubkey_hex)
            .ok_or(CoordError::KeyUnwrapFailed)?;
        unwrap_swarm_key(
            &self.swarm_id,
            self.current_epoch,
            member_pubkey_hex,
            member_x25519,
            wrapped,
        )
    }
}

/// Append-only Ed25519 hash-chained cross-CA swarm membership log.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmMembershipLog {
    pub entries: Vec<SwarmMembershipEntry>,
}

impl SwarmMembershipLog {
    /// Create a new [`SwarmMembershipLog`] with genesis `CreateSwarm` entry (epoch 1).
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        swarm_id: SwarmId,
        owner_peer_id: PeerId,
        owner_keypair: &Ed25519KeyPair,
        owner_x25519_pubkey_hex: impl Into<String>,
        owner_ca_pubkey_hex: impl Into<String>,
        epoch_1_swarm_key: &SwarmKey,
        created_at_ms: u64,
        rng: &mut impl RngCore,
    ) -> CoordResult<Self> {
        let owner_pubkey_hex = owner_keypair.public_key_hex();
        let owner_x25519_pubkey_hex = owner_x25519_pubkey_hex.into();
        let owner_ca_pubkey_hex = owner_ca_pubkey_hex.into();
        let owner_wrapped_key = wrap_swarm_key(
            &swarm_id,
            1,
            &owner_pubkey_hex,
            &owner_x25519_pubkey_hex,
            epoch_1_swarm_key,
            rng,
        )?;
        let op = SwarmMembershipOp::CreateSwarm {
            owner_peer_id,
            owner_x25519_pubkey_hex,
            owner_ca_pubkey_hex,
            owner_wrapped_key,
        };
        let entry_hash_hex =
            compute_entry_hash_hex(&swarm_id, 1, None, 1, &owner_pubkey_hex, created_at_ms, &op)?;
        let sig_bytes = canonical_entry_sig_bytes(&entry_hash_hex, &swarm_id, 1);
        let sig_ed25519 = owner_keypair.sign_bytes(&sig_bytes);
        let log = Self {
            entries: vec![SwarmMembershipEntry {
                swarm_id,
                seq: 1,
                prev_hash_hex: None,
                epoch: 1,
                actor_pubkey_hex: owner_pubkey_hex,
                created_at_ms,
                op,
                entry_hash_hex,
                sig_ed25519,
            }],
        };
        let _ = log.verify_and_project()?;
        Ok(log)
    }

    /// Append a signed `AddMember` entry (wrapping current epoch key for the cross-CA member).
    #[allow(clippy::too_many_arguments)]
    pub fn add_member(
        &mut self,
        owner_keypair: &Ed25519KeyPair,
        member_peer_id: PeerId,
        member_pubkey_hex: impl Into<String>,
        member_x25519_pubkey_hex: impl Into<String>,
        member_ca_pubkey_hex: impl Into<String>,
        role: SwarmRole,
        scopes: BTreeSet<SwarmCapabilityScope>,
        current_epoch_swarm_key: &SwarmKey,
        created_at_ms: u64,
        rng: &mut impl RngCore,
    ) -> CoordResult<()> {
        let state = self.verify_and_project()?;
        let member_pubkey_hex = member_pubkey_hex.into();
        let member_x25519_pubkey_hex = member_x25519_pubkey_hex.into();
        let member_ca_pubkey_hex = member_ca_pubkey_hex.into();
        let wrapped_swarm_key = wrap_swarm_key(
            &state.swarm_id,
            state.current_epoch,
            &member_pubkey_hex,
            &member_x25519_pubkey_hex,
            current_epoch_swarm_key,
            rng,
        )?;
        let op = SwarmMembershipOp::AddMember {
            member_peer_id,
            member_pubkey_hex,
            member_x25519_pubkey_hex,
            member_ca_pubkey_hex,
            role,
            scopes,
            wrapped_swarm_key,
        };
        self.append_signed_op(owner_keypair, state.current_epoch, created_at_ms, op)
    }

    /// Append a signed `RevokeMember` entry rotating to `current_epoch + 1` with a fresh
    /// [`SwarmKey`] wrapped ONLY for remaining active (non-revoked) members.
    pub fn revoke_member(
        &mut self,
        owner_keypair: &Ed25519KeyPair,
        member_pubkey_hex: &str,
        new_epoch_swarm_key: &SwarmKey,
        created_at_ms: u64,
        rng: &mut impl RngCore,
    ) -> CoordResult<()> {
        let state = self.verify_and_project()?;
        if !state.active_members.contains_key(member_pubkey_hex) {
            return Err(CoordError::MembershipError(format!(
                "cannot revoke unknown or already revoked member '{member_pubkey_hex}'"
            )));
        }
        let new_epoch = state.current_epoch + 1;
        let mut rotated_wrapped_keys = Vec::new();
        for (pk, member) in &state.active_members {
            if pk == member_pubkey_hex {
                continue;
            }
            let wrapped = wrap_swarm_key(
                &state.swarm_id,
                new_epoch,
                pk,
                &member.x25519_pubkey_hex,
                new_epoch_swarm_key,
                rng,
            )?;
            rotated_wrapped_keys.push(wrapped);
        }
        let op = SwarmMembershipOp::RevokeMember {
            member_pubkey_hex: member_pubkey_hex.to_owned(),
            new_epoch,
            rotated_wrapped_keys,
        };
        self.append_signed_op(owner_keypair, new_epoch, created_at_ms, op)
    }

    /// Append a signed `RotateKey` entry advancing to `current_epoch + 1`.
    pub fn rotate_key(
        &mut self,
        owner_keypair: &Ed25519KeyPair,
        new_epoch_swarm_key: &SwarmKey,
        created_at_ms: u64,
        rng: &mut impl RngCore,
    ) -> CoordResult<()> {
        let state = self.verify_and_project()?;
        let new_epoch = state.current_epoch + 1;
        let mut rotated_wrapped_keys = Vec::new();
        for (pk, member) in &state.active_members {
            let wrapped = wrap_swarm_key(
                &state.swarm_id,
                new_epoch,
                pk,
                &member.x25519_pubkey_hex,
                new_epoch_swarm_key,
                rng,
            )?;
            rotated_wrapped_keys.push(wrapped);
        }
        let op = SwarmMembershipOp::RotateKey {
            new_epoch,
            rotated_wrapped_keys,
        };
        self.append_signed_op(owner_keypair, new_epoch, created_at_ms, op)
    }

    fn append_signed_op(
        &mut self,
        actor_keypair: &Ed25519KeyPair,
        epoch: u64,
        created_at_ms: u64,
        op: SwarmMembershipOp,
    ) -> CoordResult<()> {
        let state = self.verify_and_project()?;
        let seq = state.head_seq + 1;
        let actor_pubkey_hex = actor_keypair.public_key_hex();
        let entry_hash_hex = compute_entry_hash_hex(
            &state.swarm_id,
            seq,
            Some(&state.head_hash_hex),
            epoch,
            &actor_pubkey_hex,
            created_at_ms,
            &op,
        )?;
        let sig_bytes = canonical_entry_sig_bytes(&entry_hash_hex, &state.swarm_id, seq);
        let sig_ed25519 = actor_keypair.sign_bytes(&sig_bytes);
        self.entries.push(SwarmMembershipEntry {
            swarm_id: state.swarm_id,
            seq,
            prev_hash_hex: Some(state.head_hash_hex),
            epoch,
            actor_pubkey_hex,
            created_at_ms,
            op,
            entry_hash_hex,
            sig_ed25519,
        });
        let _ = self.verify_and_project()?;
        Ok(())
    }

    /// Verify every hash link, Ed25519 signature, owner authority, and key-rotation invariant
    /// from genesis, returning the projected [`VerifiedSwarmState`] fail-closed.
    pub fn verify_and_project(&self) -> CoordResult<VerifiedSwarmState> {
        let Some(genesis) = self.entries.first() else {
            return Err(CoordError::MembershipError(
                "membership log is empty".to_owned(),
            ));
        };
        if genesis.seq != 1 || genesis.prev_hash_hex.is_some() || genesis.epoch != 1 {
            return Err(CoordError::MembershipError(
                "invalid genesis entry seq/prev_hash/epoch".to_owned(),
            ));
        }

        let swarm_id = genesis.swarm_id.clone();
        let mut active_members: BTreeMap<String, ActiveSwarmMember> = BTreeMap::new();
        let mut revoked_pubkeys: BTreeSet<String> = BTreeSet::new();
        let mut current_epoch_wrapped_keys: BTreeMap<String, WrappedSwarmKey> = BTreeMap::new();
        let mut current_epoch = 1u64;
        let mut prev_hash: Option<String> = None;
        let mut expected_seq = 1u64;

        for entry in &self.entries {
            if entry.swarm_id != swarm_id {
                return Err(CoordError::MembershipError(
                    "membership entry swarm_id mismatch".to_owned(),
                ));
            }
            if entry.seq != expected_seq {
                return Err(CoordError::MembershipError(format!(
                    "expected seq {expected_seq}, got {}",
                    entry.seq
                )));
            }
            if entry.prev_hash_hex != prev_hash {
                return Err(CoordError::MembershipError(format!(
                    "hash chain broken at seq {}",
                    entry.seq
                )));
            }
            let recomputed_hash = compute_entry_hash_hex(
                &entry.swarm_id,
                entry.seq,
                entry.prev_hash_hex.as_deref(),
                entry.epoch,
                &entry.actor_pubkey_hex,
                entry.created_at_ms,
                &entry.op,
            )?;
            if recomputed_hash != entry.entry_hash_hex {
                return Err(CoordError::MembershipError(format!(
                    "entry_hash mismatch at seq {}",
                    entry.seq
                )));
            }
            let sig_bytes =
                canonical_entry_sig_bytes(&entry.entry_hash_hex, &entry.swarm_id, entry.seq);
            if !Ed25519Verifier::verify_strict_hex(
                &entry.actor_pubkey_hex,
                &sig_bytes,
                &entry.sig_ed25519,
            ) {
                return Err(CoordError::InvalidSignature(format!(
                    "membership entry seq {} Ed25519 signature invalid",
                    entry.seq
                )));
            }

            if entry.seq == 1 {
                let SwarmMembershipOp::CreateSwarm {
                    owner_peer_id,
                    owner_x25519_pubkey_hex,
                    owner_ca_pubkey_hex,
                    owner_wrapped_key,
                } = &entry.op
                else {
                    return Err(CoordError::MembershipError(
                        "genesis entry must be CreateSwarm".to_owned(),
                    ));
                };
                if owner_wrapped_key.member_pubkey_hex != entry.actor_pubkey_hex {
                    return Err(CoordError::MembershipError(
                        "genesis wrapped key must target owner pubkey".to_owned(),
                    ));
                }
                active_members.insert(
                    entry.actor_pubkey_hex.clone(),
                    ActiveSwarmMember {
                        peer_id: owner_peer_id.clone(),
                        pubkey_hex: entry.actor_pubkey_hex.clone(),
                        x25519_pubkey_hex: owner_x25519_pubkey_hex.clone(),
                        personal_ca_pubkey_hex: owner_ca_pubkey_hex.clone(),
                        role: SwarmRole::Owner,
                        scopes: SwarmCapabilityScope::collaborator_default(),
                    },
                );
                current_epoch_wrapped_keys
                    .insert(entry.actor_pubkey_hex.clone(), owner_wrapped_key.clone());
            } else {
                // Only an active Owner may mutate membership or rotate swarm keys.
                let Some(actor) = active_members.get(&entry.actor_pubkey_hex) else {
                    return Err(CoordError::MembershipError(format!(
                        "actor at seq {} is not an active member",
                        entry.seq
                    )));
                };
                if actor.role != SwarmRole::Owner {
                    return Err(CoordError::MembershipError(format!(
                        "actor at seq {} lacks Owner role",
                        entry.seq
                    )));
                }

                match &entry.op {
                    SwarmMembershipOp::CreateSwarm { .. } => {
                        return Err(CoordError::MembershipError(
                            "duplicate CreateSwarm entry".to_owned(),
                        ));
                    }
                    SwarmMembershipOp::AddMember {
                        member_peer_id,
                        member_pubkey_hex,
                        member_x25519_pubkey_hex,
                        member_ca_pubkey_hex,
                        role,
                        scopes,
                        wrapped_swarm_key,
                    } => {
                        if entry.epoch != current_epoch {
                            return Err(CoordError::MembershipError(
                                "AddMember must match current_epoch".to_owned(),
                            ));
                        }
                        if wrapped_swarm_key.member_pubkey_hex != *member_pubkey_hex {
                            return Err(CoordError::MembershipError(
                                "AddMember wrapped key does not target member_pubkey_hex"
                                    .to_owned(),
                            ));
                        }
                        if active_members.contains_key(member_pubkey_hex) {
                            return Err(CoordError::MembershipError(
                                "member already active".to_owned(),
                            ));
                        }
                        revoked_pubkeys.remove(member_pubkey_hex);
                        active_members.insert(
                            member_pubkey_hex.clone(),
                            ActiveSwarmMember {
                                peer_id: member_peer_id.clone(),
                                pubkey_hex: member_pubkey_hex.clone(),
                                x25519_pubkey_hex: member_x25519_pubkey_hex.clone(),
                                personal_ca_pubkey_hex: member_ca_pubkey_hex.clone(),
                                role: *role,
                                scopes: scopes.clone(),
                            },
                        );
                        current_epoch_wrapped_keys
                            .insert(member_pubkey_hex.clone(), wrapped_swarm_key.clone());
                    }
                    SwarmMembershipOp::RevokeMember {
                        member_pubkey_hex,
                        new_epoch,
                        rotated_wrapped_keys,
                    } => {
                        if *new_epoch != current_epoch + 1 || entry.epoch != *new_epoch {
                            return Err(CoordError::MembershipError(
                                "RevokeMember must advance epoch by +1".to_owned(),
                            ));
                        }
                        if active_members.remove(member_pubkey_hex).is_none() {
                            return Err(CoordError::MembershipError(
                                "RevokeMember targets non-active member".to_owned(),
                            ));
                        }
                        revoked_pubkeys.insert(member_pubkey_hex.clone());
                        current_epoch = *new_epoch;
                        current_epoch_wrapped_keys.clear();
                        for wk in rotated_wrapped_keys {
                            if wk.member_pubkey_hex == *member_pubkey_hex
                                || revoked_pubkeys.contains(&wk.member_pubkey_hex)
                                || !active_members.contains_key(&wk.member_pubkey_hex)
                            {
                                return Err(CoordError::MembershipError(
                                    "rotated_wrapped_keys includes revoked or non-active member"
                                        .to_owned(),
                                ));
                            }
                            current_epoch_wrapped_keys
                                .insert(wk.member_pubkey_hex.clone(), wk.clone());
                        }
                    }
                    SwarmMembershipOp::RotateKey {
                        new_epoch,
                        rotated_wrapped_keys,
                    } => {
                        if *new_epoch != current_epoch + 1 || entry.epoch != *new_epoch {
                            return Err(CoordError::MembershipError(
                                "RotateKey must advance epoch by +1".to_owned(),
                            ));
                        }
                        current_epoch = *new_epoch;
                        current_epoch_wrapped_keys.clear();
                        for wk in rotated_wrapped_keys {
                            if revoked_pubkeys.contains(&wk.member_pubkey_hex)
                                || !active_members.contains_key(&wk.member_pubkey_hex)
                            {
                                return Err(CoordError::MembershipError(
                                    "RotateKey includes revoked or non-active member".to_owned(),
                                ));
                            }
                            current_epoch_wrapped_keys
                                .insert(wk.member_pubkey_hex.clone(), wk.clone());
                        }
                    }
                }
            }

            prev_hash = Some(entry.entry_hash_hex.clone());
            expected_seq += 1;
        }

        Ok(VerifiedSwarmState {
            swarm_id,
            current_epoch,
            head_seq: expected_seq - 1,
            head_hash_hex: prev_hash.unwrap_or_default(),
            active_members,
            revoked_pubkeys,
            current_epoch_wrapped_keys,
        })
    }
}

// ============================================================================
// Receiver-Enforced Multiplayer Policy (ADR 0027 + ADR 0024 Proposed)
// ============================================================================

/// Multiplayer action checked by [`SwarmAccessPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MultiplayerAction {
    SwarmBoardRead,
    SwarmBoardPost,
    SwarmCardRead,
    SwarmCardRespond,
    SwarmPrompt,
    /// Explicitly modeled private host surfaces that cross-CA peers must NEVER access.
    UserAgentAccess,
    LocalBash,
    OtherProjectAccess {
        project_slug: String,
    },
    OtherSwarmAccess {
        target_swarm_id: SwarmId,
    },
    /// Direct bridge to `epsilon_proto::DaemonRpcMethod` access control (ADR 0024, Proposed).
    Rpc {
        method: DaemonRpcMethod,
    },
}

/// Sender-signed multiplayer swarm request verified on the receiver side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSwarmRequest {
    pub swarm_id: SwarmId,
    pub epoch: u64,
    pub sender_peer_id: PeerId,
    pub sender_pubkey_hex: String,
    pub action: MultiplayerAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_swarm_id: Option<SwarmId>,
    pub payload_hash_hex: String,
    pub created_at_ms: u64,
    pub sig_ed25519: String,
}

#[allow(clippy::too_many_arguments)]
fn canonical_swarm_request_bytes(
    swarm_id: &SwarmId,
    epoch: u64,
    sender_peer_id: &PeerId,
    sender_pubkey_hex: &str,
    action: &MultiplayerAction,
    target_swarm_id: Option<&SwarmId>,
    payload_hash_hex: &str,
    created_at_ms: u64,
) -> CoordResult<Vec<u8>> {
    let action_json =
        serde_json::to_vec(action).map_err(|e| CoordError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(256 + action_json.len());
    push_len(&mut out, SWARM_REQ_SIG_DOMAIN);
    push_len(&mut out, swarm_id.as_str().as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    push_len(&mut out, sender_peer_id.as_str().as_bytes());
    push_len(&mut out, sender_pubkey_hex.as_bytes());
    push_len(&mut out, &action_json);
    push_len(
        &mut out,
        target_swarm_id
            .map(SwarmId::as_str)
            .unwrap_or("")
            .as_bytes(),
    );
    push_len(&mut out, payload_hash_hex.as_bytes());
    out.extend_from_slice(&created_at_ms.to_be_bytes());
    Ok(out)
}

impl SignedSwarmRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        swarm_id: SwarmId,
        epoch: u64,
        sender_peer_id: PeerId,
        sender_keypair: &Ed25519KeyPair,
        action: MultiplayerAction,
        target_swarm_id: Option<SwarmId>,
        payload_bytes: &[u8],
        created_at_ms: u64,
    ) -> CoordResult<Self> {
        let sender_pubkey_hex = sender_keypair.public_key_hex();
        let payload_hash_hex = sha256_hex(payload_bytes);
        let canonical = canonical_swarm_request_bytes(
            &swarm_id,
            epoch,
            &sender_peer_id,
            &sender_pubkey_hex,
            &action,
            target_swarm_id.as_ref(),
            &payload_hash_hex,
            created_at_ms,
        )?;
        let sig_ed25519 = sender_keypair.sign_bytes(&canonical);
        Ok(Self {
            swarm_id,
            epoch,
            sender_peer_id,
            sender_pubkey_hex,
            action,
            target_swarm_id,
            payload_hash_hex,
            created_at_ms,
            sig_ed25519,
        })
    }
}

/// Receiver-side fail-closed authorization policy for cross-CA multiplayer swarms.
pub struct SwarmAccessPolicy;

impl SwarmAccessPolicy {
    /// Authorize a [`SignedSwarmRequest`] against a [`SwarmMembershipLog`] fail-closed.
    pub fn authorize_request(
        log: &SwarmMembershipLog,
        req: &SignedSwarmRequest,
        now_ms: u64,
        max_skew_ms: u64,
    ) -> CoordResult<ActiveSwarmMember> {
        let state = log.verify_and_project()?;

        // 1. Verify sender Ed25519 signature over canonical request.
        let canonical = canonical_swarm_request_bytes(
            &req.swarm_id,
            req.epoch,
            &req.sender_peer_id,
            &req.sender_pubkey_hex,
            &req.action,
            req.target_swarm_id.as_ref(),
            &req.payload_hash_hex,
            req.created_at_ms,
        )?;
        if !Ed25519Verifier::verify_strict_hex(&req.sender_pubkey_hex, &canonical, &req.sig_ed25519)
        {
            return Err(CoordError::InvalidSignature(
                "SignedSwarmRequest Ed25519 signature invalid".to_owned(),
            ));
        }

        // 2. Check timestamp freshness.
        let skew = now_ms.abs_diff(req.created_at_ms);
        if skew > max_skew_ms {
            return Err(CoordError::PolicyDenied(format!(
                "request timestamp skew {skew} ms exceeds max_skew_ms {max_skew_ms}"
            )));
        }

        // 3. Check SwarmId and current key epoch (immediately rejects pre-revocation epoch requests).
        if req.swarm_id != state.swarm_id {
            return Err(CoordError::PolicyDenied(format!(
                "request swarm '{}' does not match log swarm '{}'",
                req.swarm_id.as_str(),
                state.swarm_id.as_str()
            )));
        }
        if req.epoch != state.current_epoch {
            return Err(CoordError::PolicyDenied(format!(
                "stale or invalid epoch {} (current epoch is {})",
                req.epoch, state.current_epoch
            )));
        }
        if let Some(target) = &req.target_swarm_id
            && target != &state.swarm_id
        {
            return Err(CoordError::PolicyDenied(format!(
                "cross-swarm access denied: target '{}' != '{}'",
                target.as_str(),
                state.swarm_id.as_str()
            )));
        }

        // 4. Check membership & revocation status.
        if state.revoked_pubkeys.contains(&req.sender_pubkey_hex) {
            return Err(CoordError::PolicyDenied(
                "sender has been revoked from this swarm".to_owned(),
            ));
        }
        let Some(member) = state.active_members.get(&req.sender_pubkey_hex) else {
            return Err(CoordError::PolicyDenied(
                "sender is not an active member of this swarm".to_owned(),
            ));
        };
        if member.peer_id != req.sender_peer_id {
            return Err(CoordError::IdentityMismatch {
                expected: member.peer_id.as_str().to_owned(),
                actual: req.sender_peer_id.as_str().to_owned(),
            });
        }

        // 5. Enforce role and scope isolation.
        Self::check_member_action(member, &state.swarm_id, &req.action)?;
        Ok(member.clone())
    }

    fn check_member_action(
        member: &ActiveSwarmMember,
        swarm_id: &SwarmId,
        action: &MultiplayerAction,
    ) -> CoordResult<()> {
        // Even for Owners, cross-swarm action inside this swarm context is rejected.
        if let MultiplayerAction::OtherSwarmAccess { target_swarm_id } = action
            && target_swarm_id != swarm_id
        {
            return Err(CoordError::PolicyDenied(format!(
                "access to other swarm '{}' denied",
                target_swarm_id.as_str()
            )));
        }

        if member.role == SwarmRole::Owner {
            return Ok(());
        }

        // Cross-CA Collaborator / Observer strict isolation (ADR 0027 + ADR 0024 Proposed):
        match action {
            MultiplayerAction::UserAgentAccess => Err(CoordError::PolicyDenied(
                "cross-CA swarm member denied access to host UserAgent".to_owned(),
            )),
            MultiplayerAction::LocalBash => Err(CoordError::PolicyDenied(
                "cross-CA swarm member denied direct local bash execution".to_owned(),
            )),
            MultiplayerAction::OtherProjectAccess { project_slug } => {
                Err(CoordError::PolicyDenied(format!(
                    "cross-CA swarm member denied access to project '{project_slug}'"
                )))
            }
            MultiplayerAction::OtherSwarmAccess { target_swarm_id } => {
                Err(CoordError::PolicyDenied(format!(
                    "cross-CA swarm member denied access to other swarm '{}'",
                    target_swarm_id.as_str()
                )))
            }
            MultiplayerAction::SwarmBoardRead => {
                require_scope(member, SwarmCapabilityScope::SwarmBoardRead)
            }
            MultiplayerAction::SwarmCardRead => {
                require_scope(member, SwarmCapabilityScope::SwarmCardRead)
            }
            MultiplayerAction::SwarmBoardPost => {
                require_collaborator(member)?;
                require_scope(member, SwarmCapabilityScope::SwarmBoardPost)
            }
            MultiplayerAction::SwarmCardRespond => {
                require_collaborator(member)?;
                require_scope(member, SwarmCapabilityScope::SwarmCardRespond)
            }
            MultiplayerAction::SwarmPrompt => {
                require_collaborator(member)?;
                require_scope(member, SwarmCapabilityScope::SwarmPrompt)
            }
            MultiplayerAction::Rpc { method } => Self::check_rpc_method(member, *method),
        }
    }

    fn check_rpc_method(member: &ActiveSwarmMember, method: DaemonRpcMethod) -> CoordResult<()> {
        match method.access_class() {
            RpcAccessClass::LocalOnly => {
                return Err(CoordError::PolicyDenied(format!(
                    "RPC method '{method}' is LocalOnly and denied to cross-CA members"
                )));
            }
            RpcAccessClass::OwnerAdmin => {
                return Err(CoordError::PolicyDenied(format!(
                    "RPC method '{method}' is OwnerAdmin and denied to cross-CA members"
                )));
            }
            RpcAccessClass::ProjectMutate
            | RpcAccessClass::ScopedRead
            | RpcAccessClass::NodeRead
            | RpcAccessClass::EventStream => {}
        }

        // Strict allowlist of shared-swarm RPC methods only; everything else fails closed!
        match method {
            DaemonRpcMethod::BoardTail
            | DaemonRpcMethod::BoardList
            | DaemonRpcMethod::BoardThreads
            | DaemonRpcMethod::SwarmStatus
            | DaemonRpcMethod::SwarmTree => {
                require_scope(member, SwarmCapabilityScope::SwarmBoardRead)
            }
            DaemonRpcMethod::BoardPost | DaemonRpcMethod::BoardResolve => {
                require_collaborator(member)?;
                require_scope(member, SwarmCapabilityScope::SwarmBoardPost)
            }
            DaemonRpcMethod::CardList | DaemonRpcMethod::CardShow | DaemonRpcMethod::CardGet => {
                require_scope(member, SwarmCapabilityScope::SwarmCardRead)
            }
            DaemonRpcMethod::CardAsk
            | DaemonRpcMethod::CardPost
            | DaemonRpcMethod::CardRespond
            | DaemonRpcMethod::CardResolve
            | DaemonRpcMethod::CardCancel
            | DaemonRpcMethod::CardTriage => {
                require_collaborator(member)?;
                require_scope(member, SwarmCapabilityScope::SwarmCardRespond)
            }
            DaemonRpcMethod::SessionPrompt => {
                require_collaborator(member)?;
                require_scope(member, SwarmCapabilityScope::SwarmPrompt)
            }
            other => Err(CoordError::PolicyDenied(format!(
                "RPC method '{other}' is outside allowed shared-swarm multiplayer scopes"
            ))),
        }
    }
}

fn require_collaborator(member: &ActiveSwarmMember) -> CoordResult<()> {
    if member.role == SwarmRole::Collaborator {
        Ok(())
    } else {
        Err(CoordError::PolicyDenied(
            "action requires Collaborator role (Observer is read-only)".to_owned(),
        ))
    }
}

fn require_scope(member: &ActiveSwarmMember, scope: SwarmCapabilityScope) -> CoordResult<()> {
    if member.scopes.contains(&scope) {
        Ok(())
    } else {
        Err(CoordError::PolicyDenied(format!(
            "member lacks required scope '{scope:?}'"
        )))
    }
}
