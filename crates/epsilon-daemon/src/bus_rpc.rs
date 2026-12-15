//! Layer-1 (Mesh and Transport) JSON-RPC handlers for the layered zero-trust `epsilon-bus`
//! (`[D39]` `[D40]` `[D49]` `[D50]` `[D52]` `[D74]`, `PR-02`, `PR-08`, ADR 0016, ADR 0020):
//! - `mesh.bus.id` (legacy shim: `bus.id`): load or atomically create `<home_dir>/bus.key` (`0600`)
//! - `mesh.cert.{issue,verify}` (legacy shims: `bus.cert.{issue,verify}`): Ed25519 swarm CA join
//!   certificates
//! - `mesh.rendezvous.{announce,discover,post,poll}` (legacy shims: `bus.rendezvous.*`):
//!   zero-knowledge hosted rendezvous transport framing
//!
//! All `bus.*` handlers remain wired directly alongside canonical `mesh.*` entrypoints in
//! `layers_rpc.rs` with identical request/response schemas (`PR-02`).

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};

use epsilon_bus::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_TAG_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair,
    Ed25519Verifier, JoinCertAuthorizer, MAX_ENVELOPE_CIPHERTEXT_BYTES,
    MAX_PEER_ANNOUNCEMENT_TTL_MS, MAX_RENDEZVOUS_BODY_BYTES, PeerAnnouncement, RendezvousClient,
    SwarmKey, issue_join_cert,
};
use epsilon_core::{CoreError, CoreResult, decode_base64, encode_base64, hash_swarm_id};
use epsilon_proto::{
    JoinCertClaims, PeerId, PeerRole, ProjectSlug, RpcError, SignedJoinCert, SwarmId,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bus_bridge::{bus_err_to_core, map_bus_err};
use crate::state::{
    DaemonState, map_core_err, map_serde_err, parse_optional_params, parse_params, validate_id_slug,
};

/// Maximum permitted validity window for an issued swarm join certificate (7 days, `PR-08`).
pub const MAX_JOIN_CERT_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Default validity window for `mesh.rendezvous.announce` (shim: `bus.rendezvous.announce`)
/// when `ttl_ms` is omitted (15 minutes).
pub const DEFAULT_RENDEZVOUS_ANNOUNCE_TTL_MS: u64 = 15 * 60 * 1000;

/// Maximum plaintext bytes accepted by `mesh.rendezvous.post` (shim: `bus.rendezvous.post`)
/// before Poly1305 tag overhead.
const MAX_ENVELOPE_PLAINTEXT_BYTES: usize =
    MAX_ENVELOPE_CIPHERTEXT_BYTES - CHACHA20_POLY1305_TAG_LEN;

// -----------------------------------------------------------------------------
// Typed fail-closed RPC parameter structs (`#[serde(deny_unknown_fields)]`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BusIdParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BusCertIssueParams {
    swarm_id: SwarmId,
    #[serde(default)]
    project: Option<ProjectSlug>,
    peer_id: PeerId,
    role: PeerRole,
    ttl_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BusCertVerifyParams {
    cert: SignedJoinCert,
    transport_peer_id: PeerId,
    swarm_id: SwarmId,
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    ca_public_key_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BusRendezvousAnnounceParams {
    url: String,
    swarm_id: SwarmId,
    #[serde(default)]
    relay_url: Option<String>,
    #[serde(default)]
    direct_addrs: Option<Vec<String>>,
    #[serde(default)]
    ttl_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BusRendezvousDiscoverParams {
    url: String,
    swarm_id: SwarmId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BusRendezvousPostParams {
    url: String,
    swarm_id: SwarmId,
    key_hex: String,
    payload_b64: String,
}

impl fmt::Debug for BusRendezvousPostParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusRendezvousPostParams")
            .field("url", &self.url)
            .field("swarm_id", &self.swarm_id)
            .field("key_hex", &"<redacted>")
            .field("payload_b64", &"<redacted>")
            .finish()
    }
}

impl Drop for BusRendezvousPostParams {
    fn drop(&mut self) {
        zeroize_string(&mut self.key_hex);
        zeroize_string(&mut self.payload_b64);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BusRendezvousPollParams {
    url: String,
    swarm_id: SwarmId,
    key_hex: String,
    #[serde(default)]
    after_seq: Option<u64>,
}

impl fmt::Debug for BusRendezvousPollParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusRendezvousPollParams")
            .field("url", &self.url)
            .field("swarm_id", &self.swarm_id)
            .field("key_hex", &"<redacted>")
            .field("after_seq", &self.after_seq)
            .finish()
    }
}

impl Drop for BusRendezvousPollParams {
    fn drop(&mut self) {
        zeroize_string(&mut self.key_hex);
    }
}

#[derive(Serialize)]
struct DecryptedEnvelopeItem {
    seq: u64,
    sender_peer: PeerId,
    payload_b64: String,
}

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
        self.0.clear();
    }
}

// -----------------------------------------------------------------------------
// DaemonState Bus RPC Handlers
// -----------------------------------------------------------------------------

impl DaemonState {
    /// Layer-1 implementation backing `mesh.bus.id` and legacy shim `bus.id` (`[D74]`, `PR-02`).
    pub(crate) async fn rpc_bus_id(&self, params: Value) -> Result<Value, RpcError> {
        let _: BusIdParams = parse_optional_params(params)?;
        let key_path = self.bus_identity_key_path();
        let keypair = self.load_or_generate_keypair(key_path.clone()).await?;
        let peer_id = keypair.peer_id();
        let public_key_hex = keypair.public_key_hex();
        drop(keypair);

        Ok(json!({
            "peer_id": peer_id,
            "public_key_hex": public_key_hex,
            "key_path": key_path.to_string_lossy(),
        }))
    }

    /// Layer-1 implementation backing `mesh.cert.issue` and legacy shim `bus.cert.issue` (`[D74]`, `PR-02`).
    pub(crate) async fn rpc_bus_cert_issue(&self, params: Value) -> Result<Value, RpcError> {
        let params: BusCertIssueParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        if let Some(ref project) = params.project {
            ProjectSlug::parse(project.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }
        PeerId::parse(params.peer_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        if params.ttl_ms == 0 || params.ttl_ms > MAX_JOIN_CERT_TTL_MS {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "ttl_ms must be in 1..={MAX_JOIN_CERT_TTL_MS} (got {})",
                    params.ttl_ms
                ),
            ));
        }

        let issued_at_ms = self.clock().now_ms();
        let expires_at_ms = issued_at_ms.checked_add(params.ttl_ms).ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "issued_at_ms + ttl_ms overflows u64",
            )
        })?;
        let cert_id = generate_cert_id()?;

        let (swarms_dir, swarm_dir, ca_key_path) = self.swarm_ca_key_paths(&params.swarm_id);
        let ca_keypair = self
            .load_or_generate_swarm_ca_keypair(swarms_dir, swarm_dir, ca_key_path)
            .await?;

        let claims = JoinCertClaims {
            cert_id,
            swarm_id: params.swarm_id,
            project: params.project,
            peer_id: params.peer_id,
            role: params.role,
            issued_at_ms,
            expires_at_ms,
        };
        let cert = issue_join_cert(claims, &ca_keypair).map_err(map_bus_err)?;
        let ca_public_key_hex = ca_keypair.public_key_hex();
        drop(ca_keypair);

        let cert_json = serde_json::to_value(&cert).map_err(map_serde_err)?;
        Ok(json!({
            "cert": cert_json,
            "ca_public_key_hex": ca_public_key_hex,
        }))
    }

    /// Layer-1 implementation backing `mesh.cert.verify` and legacy shim `bus.cert.verify` (`[D74]`, `PR-02`).
    pub(crate) async fn rpc_bus_cert_verify(&self, params: Value) -> Result<Value, RpcError> {
        let params: BusCertVerifyParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        PeerId::parse(params.transport_peer_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        if let Some(ref project) = params.project {
            ProjectSlug::parse(project.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }

        let trusted_ca_public_key_hex = match params.ca_public_key_hex {
            Some(explicit_pk) => {
                if !is_strict_64_lower_hex(&explicit_pk) {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "invalid ca_public_key_hex: expected exactly 64 lowercase hex characters",
                    ));
                }
                explicit_pk
            }
            None => {
                let (swarms_dir, swarm_dir, ca_key_path) =
                    self.swarm_ca_key_paths(&params.swarm_id);
                let ca_keypair = self
                    .load_existing_swarm_ca_keypair(swarms_dir, swarm_dir, ca_key_path)
                    .await?;
                let pk = ca_keypair.public_key_hex();
                drop(ca_keypair);
                pk
            }
        };

        let authorizer =
            JoinCertAuthorizer::new(trusted_ca_public_key_hex, params.swarm_id, params.project);
        let now_ms = self.clock().now_ms();
        let role = authorizer
            .authorize(
                &params.cert,
                &params.transport_peer_id,
                now_ms,
                &Ed25519Verifier,
            )
            .map_err(map_bus_err)?;

        Ok(json!({
            "valid": true,
            "role": role,
            "expires_at_ms": params.cert.claims.expires_at_ms,
        }))
    }

    /// Layer-1 implementation backing `mesh.rendezvous.announce` and legacy shim
    /// `bus.rendezvous.announce` (`[D74]`, `PR-02`).
    pub(crate) async fn rpc_bus_rendezvous_announce(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: BusRendezvousAnnounceParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let ttl_ms = params.ttl_ms.unwrap_or(DEFAULT_RENDEZVOUS_ANNOUNCE_TTL_MS);
        if ttl_ms == 0 || ttl_ms > MAX_PEER_ANNOUNCEMENT_TTL_MS {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("ttl_ms must be in 1..={MAX_PEER_ANNOUNCEMENT_TTL_MS} (got {ttl_ms})"),
            ));
        }

        let client = RendezvousClient::new(&params.url).map_err(map_bus_err)?;
        let swarm_id_hash = hash_swarm_id(&params.swarm_id);
        let keypair = self
            .load_or_generate_keypair(self.bus_identity_key_path())
            .await?;

        let issued_at_ms = self.clock().now_ms();
        let expires_at_ms = issued_at_ms.checked_add(ttl_ms).ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "issued_at_ms + ttl_ms overflows u64",
            )
        })?;
        let announcement = PeerAnnouncement::sign(
            swarm_id_hash.clone(),
            &keypair,
            params.relay_url,
            params.direct_addrs.unwrap_or_default(),
            issued_at_ms,
            expires_at_ms,
        )
        .map_err(map_bus_err)?;
        drop(keypair);

        client
            .announce_peer(&announcement)
            .await
            .map_err(map_bus_err)?;

        let announcement_json = serde_json::to_value(&announcement).map_err(map_serde_err)?;
        Ok(json!({
            "ok": true,
            "swarm_id_hash": swarm_id_hash,
            "announcement": announcement_json,
        }))
    }

    /// Layer-1 implementation backing `mesh.rendezvous.discover` and legacy shim
    /// `bus.rendezvous.discover` (`[D74]`, `PR-02`).
    pub(crate) async fn rpc_bus_rendezvous_discover(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: BusRendezvousDiscoverParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_id_hash = hash_swarm_id(&params.swarm_id);
        let client = RendezvousClient::new(&params.url).map_err(map_bus_err)?;
        let now_ms = self.clock().now_ms();
        let peers = client
            .discover_peers(&swarm_id_hash, now_ms)
            .await
            .map_err(map_bus_err)?;

        let peers_json = serde_json::to_value(&peers).map_err(map_serde_err)?;
        Ok(json!({
            "swarm_id_hash": swarm_id_hash,
            "peers": peers_json,
        }))
    }

    /// Layer-1 implementation backing `mesh.rendezvous.post` and legacy shim `bus.rendezvous.post`
    /// (`[D74]`, `PR-02`).
    pub(crate) async fn rpc_bus_rendezvous_post(&self, params: Value) -> Result<Value, RpcError> {
        let params: BusRendezvousPostParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_key = parse_swarm_key_hex(&params.key_hex)?;

        if params.payload_b64.len() > MAX_RENDEZVOUS_BODY_BYTES {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "payload_b64 length ({} bytes) exceeds maximum allowed envelope budget ({MAX_RENDEZVOUS_BODY_BYTES} bytes)",
                    params.payload_b64.len()
                ),
            ));
        }
        let plaintext = ZeroizingBytes(decode_base64(&params.payload_b64).map_err(|err| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid payload_b64: {err}"),
            )
        })?);
        if plaintext.0.len() > MAX_ENVELOPE_PLAINTEXT_BYTES {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "decoded payload ({} bytes) exceeds maximum allowed plaintext size ({MAX_ENVELOPE_PLAINTEXT_BYTES} bytes)",
                    plaintext.0.len()
                ),
            ));
        }

        let client = RendezvousClient::new(&params.url).map_err(map_bus_err)?;
        let keypair = self
            .load_or_generate_keypair(self.bus_identity_key_path())
            .await?;
        let sender_peer = keypair.peer_id();
        drop(keypair);

        // Fresh 12-byte OS CSPRNG nonce per message (never reused or static).
        let nonce = ChaCha20Poly1305Cipher::try_generate_nonce().map_err(map_bus_err)?;
        let now_ms = self.clock().now_ms();

        let seq = client
            .post_encrypted(
                &params.swarm_id,
                &sender_peer,
                &swarm_key,
                &nonce,
                &plaintext.0,
                now_ms,
            )
            .await
            .map_err(map_bus_err)?;

        Ok(json!({
            "seq": seq,
        }))
    }

    /// Layer-1 implementation backing `mesh.rendezvous.poll` and legacy shim `bus.rendezvous.poll`
    /// (`[D74]`, `PR-02`).
    pub(crate) async fn rpc_bus_rendezvous_poll(&self, params: Value) -> Result<Value, RpcError> {
        let params: BusRendezvousPollParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_key = parse_swarm_key_hex(&params.key_hex)?;
        let after_seq = params.after_seq.unwrap_or(0);
        let client = RendezvousClient::new(&params.url).map_err(map_bus_err)?;

        let decrypted = client
            .poll_decrypted(&params.swarm_id, &swarm_key, after_seq)
            .await
            .map_err(map_bus_err)?;

        let mut envelopes = Vec::with_capacity(decrypted.len());
        for (seq, sender_peer, plaintext) in decrypted {
            let plaintext = ZeroizingBytes(plaintext);
            let payload_b64 = encode_base64(&plaintext.0);
            envelopes.push(DecryptedEnvelopeItem {
                seq,
                sender_peer,
                payload_b64,
            });
        }

        let envelopes_json = serde_json::to_value(&envelopes).map_err(map_serde_err)?;
        Ok(json!({
            "envelopes": envelopes_json,
        }))
    }

    // -------------------------------------------------------------------------
    // Internal Key Storage Helpers (serialized under `bus_key_lock`)
    // -------------------------------------------------------------------------

    fn bus_identity_key_path(&self) -> PathBuf {
        self.config().home_dir.join("bus.key")
    }

    fn swarm_ca_key_paths(&self, swarm_id: &SwarmId) -> (PathBuf, PathBuf, PathBuf) {
        let swarms_dir = self.config().home_dir.join("swarms");
        let swarm_dir = swarms_dir.join(swarm_id.as_str());
        let ca_key_path = swarm_dir.join("ca.key");
        (swarms_dir, swarm_dir, ca_key_path)
    }

    async fn load_or_generate_keypair(
        &self,
        key_path: PathBuf,
    ) -> Result<Ed25519KeyPair, RpcError> {
        let _guard = self.bus_key_lock().lock().await;
        tokio::task::spawn_blocking(move || Ed25519KeyPair::load_or_generate(&key_path))
            .await
            .map_err(|err| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("bus key worker panicked: {err}"),
                )
            })?
            .map_err(map_bus_err)
    }

    async fn load_or_generate_swarm_ca_keypair(
        &self,
        swarms_dir: PathBuf,
        swarm_dir: PathBuf,
        ca_key_path: PathBuf,
    ) -> Result<Ed25519KeyPair, RpcError> {
        let _guard = self.bus_key_lock().lock().await;
        tokio::task::spawn_blocking(move || -> CoreResult<Ed25519KeyPair> {
            ensure_non_symlink_dir(&swarms_dir)?;
            ensure_non_symlink_dir(&swarm_dir)?;
            Ed25519KeyPair::load_or_generate(&ca_key_path).map_err(bus_err_to_core)
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("swarm CA key worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)
    }

    async fn load_existing_swarm_ca_keypair(
        &self,
        swarms_dir: PathBuf,
        swarm_dir: PathBuf,
        ca_key_path: PathBuf,
    ) -> Result<Ed25519KeyPair, RpcError> {
        let _guard = self.bus_key_lock().lock().await;
        tokio::task::spawn_blocking(move || -> CoreResult<Ed25519KeyPair> {
            ensure_non_symlink_dir(&swarms_dir)?;
            ensure_non_symlink_dir(&swarm_dir)?;
            Ed25519KeyPair::load_from_file(&ca_key_path).map_err(bus_err_to_core)
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("swarm CA key worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)
    }
}

// -----------------------------------------------------------------------------
// Pure Cryptographic Parsing & Hygiene Helpers
// -----------------------------------------------------------------------------

fn ensure_non_symlink_dir(path: &Path) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing to traverse symlink directory '{}'",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(CoreError::InvalidState(format!(
                    "expected directory at '{}'",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(format!(
            "failed to inspect directory '{}': {err}",
            path.display()
        ))),
    }
}

fn generate_cert_id() -> Result<String, RpcError> {
    let mut raw = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut raw)
        .map_err(|err| map_core_err(CoreError::Io(format!("OS CSPRNG failed: {err}"))))?;
    let mut out = String::with_capacity(5 + 32);
    out.push_str("cert-");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn is_strict_64_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Strictly decode a 64-character hex string into a zeroized 32-byte [`SwarmKey`].
/// Never echoes `key_hex` in error messages.
fn parse_swarm_key_hex(key_hex: &str) -> Result<SwarmKey, RpcError> {
    let bytes = key_hex.as_bytes();
    if bytes.len() != CHACHA20_POLY1305_KEY_LEN * 2 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "invalid key_hex: expected exactly {} hexadecimal characters ({CHACHA20_POLY1305_KEY_LEN}-byte SwarmKey)",
                CHACHA20_POLY1305_KEY_LEN * 2
            ),
        ));
    }

    let mut raw = [0u8; CHACHA20_POLY1305_KEY_LEN];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (i, pair) in pairs.iter().enumerate() {
        let Some(hi) = decode_hex_nibble(pair[0]) else {
            zeroize_bytes(&mut raw);
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid key_hex: contains non-hexadecimal characters",
            ));
        };
        let Some(lo) = decode_hex_nibble(pair[1]) else {
            zeroize_bytes(&mut raw);
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid key_hex: contains non-hexadecimal characters",
            ));
        };
        raw[i] = (hi << 4) | lo;
    }

    let key = SwarmKey::from_bytes(raw);
    zeroize_bytes(&mut raw);
    Ok(key)
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for slot in bytes.iter_mut() {
        // SAFETY: `slot` is a valid, aligned, uniquely borrowed mutable reference to a `u8`.
        unsafe {
            std::ptr::write_volatile(slot, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(secret: &mut String) {
    // SAFETY: Writing all 0x00 bytes preserves valid UTF-8 for the length of the buffer,
    // and we immediately clear the string afterwards.
    unsafe {
        zeroize_bytes(secret.as_bytes_mut());
    }
    secret.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_swarm_key_hex_validates_strictly_without_echoing_secret() {
        let secret_bad = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        let err = parse_swarm_key_hex(secret_bad).expect_err("non-hex must fail closed");
        assert_eq!(err.code, RpcError::INVALID_PARAMS);
        assert!(!err.message.contains("zzzz"));

        let short_err = parse_swarm_key_hex("deadbeef").expect_err("short key must fail closed");
        assert_eq!(short_err.code, RpcError::INVALID_PARAMS);
        assert!(!short_err.message.contains("deadbeef"));

        let valid_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let key = parse_swarm_key_hex(valid_hex).expect("valid 32-byte key hex");
        assert_eq!(key.as_bytes()[0], 0x01);
        assert_eq!(key.as_bytes()[31], 0xef);
    }

    #[test]
    fn secret_param_debug_redacts_key_and_payload() {
        let post = BusRendezvousPostParams {
            url: "http://127.0.0.1:9999".to_owned(),
            swarm_id: SwarmId::from("alpha"),
            key_hex: "aa".repeat(32),
            payload_b64: "c2VjcmV0".to_owned(),
        };
        let dbg = format!("{post:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&"aa".repeat(8)));
        assert!(!dbg.contains("c2VjcmV0"));

        let poll = BusRendezvousPollParams {
            url: "http://127.0.0.1:9999".to_owned(),
            swarm_id: SwarmId::from("alpha"),
            key_hex: "bb".repeat(32),
            after_seq: Some(3),
        };
        let poll_dbg = format!("{poll:?}");
        assert!(poll_dbg.contains("<redacted>"));
        assert!(!poll_dbg.contains(&"bb".repeat(8)));
    }
}
