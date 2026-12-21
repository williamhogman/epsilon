//! Dual operator hosting authentication: Private mode (bearer token, Ed25519 NodeId allowlist,
//! root CA cert verification) and Open ("Kind-Soul") mode (stateless Proof-of-Work + per-client
//! token-bucket rate limiting) (ADR 0027).

use std::collections::BTreeMap;
use std::fmt;

use epsilon_crypto::{
    Ed25519KeyPair, Ed25519Verifier, SignatureVerifier, constant_time_eq, decode_base64,
    encode_base64, sha256, sha256_hex, verify_node_cert,
};
use epsilon_proto::{PeerId, SignedNodeCert};
use http::HeaderMap;

use crate::config::{HostingMode, OpenModeConfig, PrivateModeConfig};
use crate::error::{CoordError, CoordResult};

/// Header carrying Ed25519 `PeerId` for Private mode node authentication.
pub const HEADER_NODE_ID: &str = "x-epsilon-node-id";
/// Header carrying 64-hex Ed25519 public key for Private mode node authentication.
pub const HEADER_PUBKEY_HEX: &str = "x-epsilon-pubkey-hex";
/// Header carrying Unix timestamp in ms for Private mode signed requests.
pub const HEADER_TIMESTAMP_MS: &str = "x-epsilon-timestamp-ms";
/// Header carrying 128-hex Ed25519 request signature.
pub const HEADER_SIGNATURE: &str = "x-epsilon-signature";
/// Header carrying base64-encoded JSON `SignedNodeCert` for root CA authentication.
pub const HEADER_NODE_CERT: &str = "x-epsilon-node-cert";
/// Header carrying stateless PoW solution `<nonce>:<timestamp_ms>` for Open mode.
pub const HEADER_POW: &str = "x-epsilon-pow";

const AUTH_DOMAIN: &[u8] = b"eps-coord-auth-v1";
const POW_DOMAIN: &[u8] = b"eps-pow-v1";
const MAX_POW_FUTURE_SKEW_MS: u64 = 30_000;
const MAX_RATE_LIMIT_BUCKETS: usize = 16_384;

/// Client-side authentication strategy for [`crate::client::CoordClient`].
#[derive(Clone, Default)]
pub enum CoordAuth {
    /// Unauthenticated (works on Open mode with `pow_difficulty_bits == 0` or `/v1/info`).
    #[default]
    None,
    /// Private mode bearer access token.
    BearerToken(String),
    /// Private mode Ed25519 node allowlist request signing.
    NodeKey {
        node_id: PeerId,
        keypair: Ed25519KeyPair,
    },
    /// Private mode Personal Mesh root CA certificate + node key signing.
    NodeCert {
        cert: SignedNodeCert,
        keypair: Ed25519KeyPair,
    },
    /// Open ("Kind-Soul") mode automatic stateless PoW solver with explicit difficulty.
    Pow { difficulty_bits: u8 },
}

impl fmt::Debug for CoordAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("CoordAuth::None"),
            Self::BearerToken(_) => f.write_str("CoordAuth::BearerToken(<redacted>)"),
            Self::NodeKey { node_id, .. } => f
                .debug_struct("CoordAuth::NodeKey")
                .field("node_id", node_id)
                .finish(),
            Self::NodeCert { cert, .. } => f
                .debug_struct("CoordAuth::NodeCert")
                .field("peer_id", &cert.claims.peer_id)
                .finish(),
            Self::Pow { difficulty_bits } => f
                .debug_struct("CoordAuth::Pow")
                .field("difficulty_bits", difficulty_bits)
                .finish(),
        }
    }
}

/// Build canonical bytes signed by Private mode node/cert requests.
pub fn canonical_auth_payload(
    method: &str,
    path: &str,
    timestamp_ms: u64,
    body_bytes: &[u8],
) -> Vec<u8> {
    let body_hash = sha256_hex(body_bytes);
    let mut out = Vec::with_capacity(64 + method.len() + path.len() + body_hash.len());
    out.extend_from_slice(AUTH_DOMAIN);
    out.push(b'\n');
    out.extend_from_slice(method.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(path.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(timestamp_ms.to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(body_hash.as_bytes());
    out
}

/// Build request authentication headers for a client call.
pub fn build_auth_headers(
    auth: &CoordAuth,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
) -> CoordResult<Vec<(String, String)>> {
    let mut headers = Vec::new();
    match auth {
        CoordAuth::None => {}
        CoordAuth::BearerToken(token) => {
            headers.push(("authorization".to_owned(), format!("Bearer {token}")));
        }
        CoordAuth::NodeKey { node_id, keypair } => {
            let payload = canonical_auth_payload(method, path, now_ms, body_bytes);
            let sig = keypair.sign_bytes(&payload);
            headers.push((HEADER_NODE_ID.to_owned(), node_id.as_str().to_owned()));
            headers.push((HEADER_PUBKEY_HEX.to_owned(), keypair.public_key_hex()));
            headers.push((HEADER_TIMESTAMP_MS.to_owned(), now_ms.to_string()));
            headers.push((HEADER_SIGNATURE.to_owned(), sig));
        }
        CoordAuth::NodeCert { cert, keypair } => {
            let cert_json =
                serde_json::to_vec(cert).map_err(|e| CoordError::Serialization(e.to_string()))?;
            let cert_b64 = encode_base64(&cert_json);
            let payload = canonical_auth_payload(method, path, now_ms, body_bytes);
            let sig = keypair.sign_bytes(&payload);
            headers.push((
                HEADER_NODE_ID.to_owned(),
                cert.claims.peer_id.as_str().to_owned(),
            ));
            headers.push((HEADER_PUBKEY_HEX.to_owned(), keypair.public_key_hex()));
            headers.push((HEADER_TIMESTAMP_MS.to_owned(), now_ms.to_string()));
            headers.push((HEADER_SIGNATURE.to_owned(), sig));
            headers.push((HEADER_NODE_CERT.to_owned(), cert_b64));
        }
        CoordAuth::Pow { difficulty_bits } => {
            let pow_header = solve_pow(method, path, now_ms, *difficulty_bits)?;
            headers.push((HEADER_POW.to_owned(), pow_header));
        }
    }
    Ok(headers)
}

/// Compute the SHA-256 digest checked by stateless Open-mode Proof-of-Work.
pub fn pow_digest(method: &str, path: &str, timestamp_ms: u64, nonce: &str) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(64 + method.len() + path.len() + nonce.len());
    preimage.extend_from_slice(POW_DOMAIN);
    preimage.push(0x00);
    preimage.extend_from_slice(method.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(path.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(timestamp_ms.to_string().as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(nonce.as_bytes());
    sha256(&preimage)
}

/// Count leading zero bits in a 32-byte digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Deterministically solve stateless PoW for `(method, path, timestamp_ms, difficulty_bits)`.
pub fn solve_pow(
    method: &str,
    path: &str,
    timestamp_ms: u64,
    difficulty_bits: u8,
) -> CoordResult<String> {
    if difficulty_bits > 32 {
        return Err(CoordError::InvalidPow(format!(
            "unsupported PoW difficulty {difficulty_bits} (max 32)"
        )));
    }
    for nonce in 0u64..u64::MAX {
        let nonce_str = nonce.to_string();
        let digest = pow_digest(method, path, timestamp_ms, &nonce_str);
        if leading_zero_bits(&digest) >= u32::from(difficulty_bits) {
            return Ok(format!("{nonce_str}:{timestamp_ms}"));
        }
    }
    Err(CoordError::InvalidPow("PoW search exhausted".to_owned()))
}

/// Verify an `X-Epsilon-Pow: <nonce>:<timestamp_ms>` header value fail-closed.
pub fn verify_pow_header(
    header_value: &str,
    method: &str,
    path: &str,
    now_ms: u64,
    cfg: &OpenModeConfig,
) -> CoordResult<()> {
    let Some((nonce, ts_str)) = header_value.trim().split_once(':') else {
        return Err(CoordError::InvalidPow(
            "malformed X-Epsilon-Pow header (expected '<nonce>:<timestamp_ms>')".to_owned(),
        ));
    };
    if nonce.is_empty() || nonce.len() > 64 {
        return Err(CoordError::InvalidPow(
            "invalid PoW nonce length".to_owned(),
        ));
    }
    let ts_ms: u64 = ts_str
        .parse()
        .map_err(|_| CoordError::InvalidPow("invalid PoW timestamp".to_owned()))?;
    if ts_ms > now_ms.saturating_add(MAX_POW_FUTURE_SKEW_MS) {
        return Err(CoordError::InvalidPow(
            "PoW timestamp is too far in the future".to_owned(),
        ));
    }
    if now_ms.saturating_sub(ts_ms) > cfg.pow_ttl_ms {
        return Err(CoordError::InvalidPow("PoW timestamp expired".to_owned()));
    }
    let digest = pow_digest(method, path, ts_ms, nonce);
    if leading_zero_bits(&digest) < u32::from(cfg.pow_difficulty_bits) {
        return Err(CoordError::InvalidPow(format!(
            "insufficient PoW leading zero bits (required {})",
            cfg.pow_difficulty_bits
        )));
    }
    Ok(())
}

/// Pure deterministic token bucket backed by an explicit `now_ms` timestamp.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_ms: f64,
    last_refill_ms: u64,
}

impl TokenBucket {
    pub fn new(capacity: u32, refill_per_sec: f64, now_ms: u64) -> Self {
        let cap = f64::from(capacity.max(1));
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_ms: refill_per_sec.max(0.0) / 1000.0,
            last_refill_ms: now_ms,
        }
    }

    /// Try to consume one token at `now_ms`. Returns `true` if allowed.
    pub fn try_consume(&mut self, now_ms: u64) -> bool {
        if now_ms > self.last_refill_ms {
            let elapsed_ms = (now_ms - self.last_refill_ms) as f64;
            self.tokens = (self.tokens + elapsed_ms * self.refill_per_ms).min(self.capacity);
            self.last_refill_ms = now_ms;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Bounded per-client token-bucket rate limiter.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: BTreeMap<String, TokenBucket>,
}

impl RateLimiter {
    pub fn check(
        &mut self,
        client_key: &str,
        capacity: u32,
        refill_per_sec: f64,
        now_ms: u64,
    ) -> CoordResult<()> {
        if !self.buckets.contains_key(client_key) && self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            // Evict the stalest bucket to keep memory strictly bounded.
            if let Some(oldest_key) = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last_refill_ms)
                .map(|(k, _)| k.clone())
            {
                self.buckets.remove(&oldest_key);
            }
        }
        let bucket = self
            .buckets
            .entry(client_key.to_owned())
            .or_insert_with(|| TokenBucket::new(capacity, refill_per_sec, now_ms));
        if bucket.try_consume(now_ms) {
            Ok(())
        } else {
            Err(CoordError::RateLimited)
        }
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// Verify Private mode request credentials fail-closed.
pub fn verify_private_auth(
    cfg: &PrivateModeConfig,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
) -> CoordResult<()> {
    if cfg.access_token.is_none()
        && cfg.allowed_nodes.is_empty()
        && cfg.allowed_ca_pubkeys_hex.is_empty()
    {
        return Err(CoordError::Unauthorized(
            "private mode has no configured token, node allowlist, or CA allowlist".to_owned(),
        ));
    }

    // 1. Constant-time Bearer token check.
    if let (Some(expected), Some(auth_hdr)) = (
        cfg.access_token.as_deref(),
        header_str(headers, "authorization"),
    ) && let Some(presented) = auth_hdr.strip_prefix("Bearer ")
        && constant_time_eq(presented.as_bytes(), expected.as_bytes())
    {
        return Ok(());
    }

    // 2. Signed request headers (NodeId allowlist OR Root CA certificate).
    let Some(node_id_raw) = header_str(headers, HEADER_NODE_ID) else {
        return Err(CoordError::Unauthorized(
            "missing valid Bearer token or Ed25519 node authentication headers".to_owned(),
        ));
    };
    let node_id = PeerId::parse(node_id_raw)
        .map_err(|e| CoordError::Unauthorized(format!("invalid node id: {e}")))?;
    let Some(ts_raw) = header_str(headers, HEADER_TIMESTAMP_MS) else {
        return Err(CoordError::Unauthorized(
            "missing X-Epsilon-Timestamp-Ms header".to_owned(),
        ));
    };
    let ts_ms: u64 = ts_raw
        .parse()
        .map_err(|_| CoordError::Unauthorized("invalid X-Epsilon-Timestamp-Ms".to_owned()))?;
    let skew = now_ms.abs_diff(ts_ms);
    if skew > cfg.max_auth_skew_ms {
        return Err(CoordError::Unauthorized(format!(
            "request timestamp skew {skew} ms exceeds limit {} ms",
            cfg.max_auth_skew_ms
        )));
    }
    let Some(sig_hex) = header_str(headers, HEADER_SIGNATURE) else {
        return Err(CoordError::Unauthorized(
            "missing X-Epsilon-Signature header".to_owned(),
        ));
    };
    let payload = canonical_auth_payload(method, path, ts_ms, body_bytes);

    // 2a. Root CA allowlist via `X-Epsilon-Node-Cert`.
    if let Some(cert_b64) = header_str(headers, HEADER_NODE_CERT)
        && !cfg.allowed_ca_pubkeys_hex.is_empty()
    {
        let cert_bytes = decode_base64(cert_b64)
            .map_err(|e| CoordError::Unauthorized(format!("invalid cert base64: {e}")))?;
        let cert: SignedNodeCert = serde_json::from_slice(&cert_bytes)
            .map_err(|e| CoordError::Unauthorized(format!("invalid SignedNodeCert JSON: {e}")))?;
        let verifier = Ed25519Verifier;
        for ca_pubkey_hex in &cfg.allowed_ca_pubkeys_hex {
            if let Ok(authorized) =
                verify_node_cert(&cert, ca_pubkey_hex, &node_id, now_ms, &verifier)
            {
                if verifier.verify(authorized.peer_id.as_str(), &payload, sig_hex) {
                    return Ok(());
                }
                return Err(CoordError::Unauthorized(
                    "certified node Ed25519 request signature invalid".to_owned(),
                ));
            }
        }
        return Err(CoordError::Unauthorized(
            "node certificate rejected by all allowed root CAs".to_owned(),
        ));
    }

    // 2b. Explicit pinned Ed25519 NodeId allowlist.
    if let Some(expected_pubkey_hex) = cfg.allowed_nodes.get(&node_id) {
        if let Some(presented_pubkey_hex) = header_str(headers, HEADER_PUBKEY_HEX)
            && presented_pubkey_hex != expected_pubkey_hex
        {
            return Err(CoordError::Unauthorized(
                "presented pubkey does not match allowlisted node pubkey".to_owned(),
            ));
        }
        if Ed25519Verifier::verify_strict_hex(expected_pubkey_hex, &payload, sig_hex) {
            return Ok(());
        }
        return Err(CoordError::Unauthorized(
            "invalid Ed25519 request signature".to_owned(),
        ));
    }

    Err(CoordError::Unauthorized(
        "credentials rejected by private coordinator policy".to_owned(),
    ))
}

/// Gate an incoming HTTP/WS request according to the coordinator's [`HostingMode`].
#[allow(clippy::too_many_arguments)]
pub fn authorize_request(
    mode: &HostingMode,
    rate_limiter: &mut RateLimiter,
    client_key: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
) -> CoordResult<()> {
    match mode {
        HostingMode::Private(cfg) => {
            verify_private_auth(cfg, headers, method, path, body_bytes, now_ms)
        }
        HostingMode::Open(cfg) => {
            rate_limiter.check(
                client_key,
                cfg.rate_limit_capacity,
                cfg.rate_limit_refill_per_sec,
                now_ms,
            )?;
            if cfg.pow_difficulty_bits > 0 {
                let Some(pow_hdr) = header_str(headers, HEADER_POW) else {
                    return Err(CoordError::InvalidPow(format!(
                        "missing X-Epsilon-Pow header (difficulty {} bits required)",
                        cfg.pow_difficulty_bits
                    )));
                };
                verify_pow_header(pow_hdr, method, path, now_ms, cfg)?;
            }
            Ok(())
        }
    }
}
