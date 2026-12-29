//! Dual operator hosting authentication: Private mode (bearer token, Ed25519 NodeId allowlist,
//! root CA cert verification via [`CertVerifier`]) and Open ("Kind-Soul") mode (stateless
//! Proof-of-Work + per-client token-bucket rate limiting).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use http::HeaderMap;
use mesh_crypto::{
    Ed25519KeyPair, Ed25519Verifier, ProtocolDomain, SignatureVerifier, constant_time_eq,
    decode_base64, default_validate_scope, encode_base64, sha256, sha256_hex,
    verify_node_cert_with_domain_and_scope_validator,
};
use mesh_wire::{NodeCertClaims, PeerId, SignedNodeCert};
use serde::Serialize;

use crate::brand::CoordBrandConfig;
use crate::config::{HostingMode, OpenModeConfig, PrivateModeConfig};
use crate::error::{CoordError, CoordResult};

/// Default header carrying Ed25519 `PeerId` for Private mode node authentication.
pub const HEADER_NODE_ID: &str = CoordBrandConfig::EPSILON_DEFAULT.header_node_id;
/// Default header carrying 64-hex Ed25519 public key for Private mode node authentication.
pub const HEADER_PUBKEY_HEX: &str = CoordBrandConfig::EPSILON_DEFAULT.header_pubkey_hex;
/// Default header carrying Unix timestamp in ms for Private mode signed requests.
pub const HEADER_TIMESTAMP_MS: &str = CoordBrandConfig::EPSILON_DEFAULT.header_timestamp_ms;
/// Default header carrying 128-hex Ed25519 request signature.
pub const HEADER_SIGNATURE: &str = CoordBrandConfig::EPSILON_DEFAULT.header_signature;
/// Default header carrying base64-encoded JSON `SignedNodeCert` for root CA authentication.
pub const HEADER_NODE_CERT: &str = CoordBrandConfig::EPSILON_DEFAULT.header_node_cert;
/// Default header carrying stateless PoW solution `<nonce>:<timestamp_ms>` for Open mode.
pub const HEADER_POW: &str = CoordBrandConfig::EPSILON_DEFAULT.header_pow;

const MAX_POW_FUTURE_SKEW_MS: u64 = 30_000;
const MAX_RATE_LIMIT_BUCKETS: usize = 16_384;

/// Default maximum spent PoW tuples retained in [`SpentPowCache`] (`"TBD, measure first"`).
pub const DEFAULT_MAX_SPENT_POW_ENTRIES: usize = 16_384;

/// Monotonic client-side PoW nonce partition counter so consecutive legitimate client calls
/// within the same millisecond never collide on a previously spent nonce.
static CLIENT_POW_NONCE_SEED: AtomicU64 = AtomicU64::new(1);

/// Pluggable certificate verifier seam for Private-mode CA certificate authentication.
///
/// Implementations must verify the certificate bytes against `allowed_ca_pubkeys_hex`,
/// enforce `expected_peer_id` binding and `now_ms` validity fail-closed, and return the
/// verified [`PeerId`] whose Ed25519 public key signs the HTTP request.
pub trait CertVerifier: Send + Sync {
    fn verify_cert_json(
        &self,
        cert_bytes: &[u8],
        allowed_ca_pubkeys_hex: &[String],
        expected_peer_id: &PeerId,
        now_ms: u64,
    ) -> CoordResult<PeerId>;
}

/// Optional domain-specific validator hook for `allowed_projects` scope strings inside
/// [`SignedNodeCert`].
pub type ScopeValidatorFn = fn(&str) -> Result<(), String>;

/// Default [`CertVerifier`] backed by [`mesh_crypto::authz::verify_node_cert_with_domain_and_scope_validator`].
#[derive(Clone, Copy)]
pub struct MeshCaCertVerifier {
    domain: ProtocolDomain,
    scope_validator: ScopeValidatorFn,
}

impl fmt::Debug for MeshCaCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshCaCertVerifier")
            .field("domain", &self.domain)
            .finish()
    }
}

impl Default for MeshCaCertVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl MeshCaCertVerifier {
    /// Create a verifier using [`ProtocolDomain::EPSILON_DEFAULT`] and [`default_validate_scope`].
    pub const fn new() -> Self {
        Self {
            domain: ProtocolDomain::EPSILON_DEFAULT,
            scope_validator: default_validate_scope,
        }
    }

    /// Create a verifier with an explicit [`ProtocolDomain`] and [`default_validate_scope`].
    pub const fn with_domain(domain: ProtocolDomain) -> Self {
        Self {
            domain,
            scope_validator: default_validate_scope,
        }
    }

    /// Create a verifier with an explicit [`ProtocolDomain`] and custom scope validator hook.
    pub const fn with_domain_and_scope_validator(
        domain: ProtocolDomain,
        scope_validator: ScopeValidatorFn,
    ) -> Self {
        Self {
            domain,
            scope_validator,
        }
    }
}

impl CertVerifier for MeshCaCertVerifier {
    fn verify_cert_json(
        &self,
        cert_bytes: &[u8],
        allowed_ca_pubkeys_hex: &[String],
        expected_peer_id: &PeerId,
        now_ms: u64,
    ) -> CoordResult<PeerId> {
        let cert: SignedNodeCert<String> = serde_json::from_slice(cert_bytes)
            .map_err(|e| CoordError::Unauthorized(format!("invalid SignedNodeCert JSON: {e}")))?;
        let verifier = Ed25519Verifier;
        let validator = self.scope_validator;
        for ca_pubkey_hex in allowed_ca_pubkeys_hex {
            if let Ok(authorized) = verify_node_cert_with_domain_and_scope_validator(
                &cert,
                ca_pubkey_hex,
                expected_peer_id,
                now_ms,
                &verifier,
                self.domain,
                |scope| validator(scope.as_str()),
            ) {
                return Ok(authorized.peer_id);
            }
        }
        Err(CoordError::Unauthorized(
            "node certificate rejected by all allowed root CAs".to_owned(),
        ))
    }
}

fn map_cert_scope_to_string<Scope: AsRef<str>>(
    cert: SignedNodeCert<Scope>,
) -> SignedNodeCert<String> {
    SignedNodeCert {
        claims: NodeCertClaims {
            cert_id: cert.claims.cert_id,
            peer_id: cert.claims.peer_id,
            label: cert.claims.label,
            trust_tier: cert.claims.trust_tier,
            can_enroll_ephemeral: cert.claims.can_enroll_ephemeral,
            allowed_projects: cert
                .claims
                .allowed_projects
                .into_iter()
                .map(|s| s.as_ref().to_owned())
                .collect(),
            issued_at_ms: cert.claims.issued_at_ms,
            expires_at_ms: cert.claims.expires_at_ms,
            delegation_depth: cert.claims.delegation_depth,
            issuer_cert_id: cert.claims.issuer_cert_id,
        },
        issuer_public_key_hex: cert.issuer_public_key_hex,
        signature_hex: cert.signature_hex,
        delegation_chain: cert
            .delegation_chain
            .map(|parent| Box::new(map_cert_scope_to_string(*parent))),
    }
}

/// Client-side authentication strategy for coordinator requests.
///
/// Generic over `Scope` (defaulting to `String`) so host applications can pass strongly typed
/// scope/project slugs inside [`SignedNodeCert<Scope>`] with identical wire serialization.
#[derive(Clone, Default)]
pub enum CoordAuth<Scope = String> {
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
    /// Private mode root CA certificate + node key signing.
    NodeCert {
        cert: SignedNodeCert<Scope>,
        keypair: Ed25519KeyPair,
    },
    /// Open ("Kind-Soul") mode automatic stateless PoW solver with explicit difficulty.
    Pow { difficulty_bits: u8 },
    /// Open ("Kind-Soul") mode automatic body-size-tiered PoW solver (ADR 0029).
    PowTiered {
        base_difficulty_bits: u8,
        large_body_threshold_bytes: usize,
        large_body_extra_bits: u8,
    },
}

impl<Scope: AsRef<str>> CoordAuth<Scope> {
    /// Convert any `Scope: AsRef<str>` authentication value into wire-equivalent
    /// `CoordAuth<String>` without failing.
    pub fn into_string_scope(self) -> CoordAuth<String> {
        match self {
            Self::None => CoordAuth::None,
            Self::BearerToken(tok) => CoordAuth::BearerToken(tok),
            Self::NodeKey { node_id, keypair } => CoordAuth::NodeKey { node_id, keypair },
            Self::NodeCert { cert, keypair } => CoordAuth::NodeCert {
                cert: map_cert_scope_to_string(cert),
                keypair,
            },
            Self::Pow { difficulty_bits } => CoordAuth::Pow { difficulty_bits },
            Self::PowTiered {
                base_difficulty_bits,
                large_body_threshold_bytes,
                large_body_extra_bits,
            } => CoordAuth::PowTiered {
                base_difficulty_bits,
                large_body_threshold_bytes,
                large_body_extra_bits,
            },
        }
    }
}

impl<Scope> fmt::Debug for CoordAuth<Scope> {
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
            Self::PowTiered {
                base_difficulty_bits,
                large_body_threshold_bytes,
                large_body_extra_bits,
            } => f
                .debug_struct("CoordAuth::PowTiered")
                .field("base_difficulty_bits", base_difficulty_bits)
                .field("large_body_threshold_bytes", large_body_threshold_bytes)
                .field("large_body_extra_bits", large_body_extra_bits)
                .finish(),
        }
    }
}

/// Build canonical bytes signed by Private mode node/cert requests under an explicit
/// [`CoordBrandConfig`].
pub fn canonical_auth_payload_with_brand(
    brand: &CoordBrandConfig,
    method: &str,
    path: &str,
    timestamp_ms: u64,
    body_bytes: &[u8],
) -> Vec<u8> {
    let body_hash = sha256_hex(body_bytes);
    let mut out = Vec::with_capacity(
        brand.auth_domain.len() + 32 + method.len() + path.len() + body_hash.len(),
    );
    out.extend_from_slice(brand.auth_domain);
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

/// Build canonical bytes signed by Private mode node/cert requests using
/// [`CoordBrandConfig::EPSILON_DEFAULT`].
pub fn canonical_auth_payload(
    method: &str,
    path: &str,
    timestamp_ms: u64,
    body_bytes: &[u8],
) -> Vec<u8> {
    canonical_auth_payload_with_brand(
        &CoordBrandConfig::EPSILON_DEFAULT,
        method,
        path,
        timestamp_ms,
        body_bytes,
    )
}

/// Build request authentication headers for a client call under an explicit [`CoordBrandConfig`].
pub fn build_auth_headers_with_brand<Scope: Serialize>(
    auth: &CoordAuth<Scope>,
    brand: &CoordBrandConfig,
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
            let payload =
                canonical_auth_payload_with_brand(brand, method, path, now_ms, body_bytes);
            let sig = keypair.sign_bytes(&payload);
            headers.push((brand.header_node_id.to_owned(), node_id.as_str().to_owned()));
            headers.push((brand.header_pubkey_hex.to_owned(), keypair.public_key_hex()));
            headers.push((brand.header_timestamp_ms.to_owned(), now_ms.to_string()));
            headers.push((brand.header_signature.to_owned(), sig));
        }
        CoordAuth::NodeCert { cert, keypair } => {
            let cert_json =
                serde_json::to_vec(cert).map_err(|e| CoordError::Serialization(e.to_string()))?;
            let cert_b64 = encode_base64(&cert_json);
            let payload =
                canonical_auth_payload_with_brand(brand, method, path, now_ms, body_bytes);
            let sig = keypair.sign_bytes(&payload);
            headers.push((
                brand.header_node_id.to_owned(),
                cert.claims.peer_id.as_str().to_owned(),
            ));
            headers.push((brand.header_pubkey_hex.to_owned(), keypair.public_key_hex()));
            headers.push((brand.header_timestamp_ms.to_owned(), now_ms.to_string()));
            headers.push((brand.header_signature.to_owned(), sig));
            headers.push((brand.header_node_cert.to_owned(), cert_b64));
        }
        CoordAuth::Pow { difficulty_bits } => {
            let start_nonce = CLIENT_POW_NONCE_SEED
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_shl(32);
            let pow_header = solve_pow_from_nonce_with_brand(
                brand,
                method,
                path,
                body_bytes,
                now_ms,
                *difficulty_bits,
                start_nonce,
            )?;
            headers.push((brand.header_pow.to_owned(), pow_header));
        }
        CoordAuth::PowTiered {
            base_difficulty_bits,
            large_body_threshold_bytes,
            large_body_extra_bits,
        } => {
            let effective_bits = if *base_difficulty_bits == 0 {
                0
            } else if *large_body_extra_bits > 0 && body_bytes.len() >= *large_body_threshold_bytes
            {
                base_difficulty_bits
                    .saturating_add(*large_body_extra_bits)
                    .min(32)
            } else {
                (*base_difficulty_bits).min(32)
            };
            let start_nonce = CLIENT_POW_NONCE_SEED
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_shl(32);
            let pow_header = solve_pow_from_nonce_with_brand(
                brand,
                method,
                path,
                body_bytes,
                now_ms,
                effective_bits,
                start_nonce,
            )?;
            headers.push((brand.header_pow.to_owned(), pow_header));
        }
    }
    Ok(headers)
}

/// Build request authentication headers for a client call using
/// [`CoordBrandConfig::EPSILON_DEFAULT`].
pub fn build_auth_headers<Scope: Serialize>(
    auth: &CoordAuth<Scope>,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
) -> CoordResult<Vec<(String, String)>> {
    build_auth_headers_with_brand(
        auth,
        &CoordBrandConfig::EPSILON_DEFAULT,
        method,
        path,
        body_bytes,
        now_ms,
    )
}

fn pow_digest_with_body_hash(
    brand: &CoordBrandConfig,
    method: &str,
    path: &str,
    body_sha256_hex: &str,
    timestamp_ms: u64,
    nonce: &str,
) -> [u8; 32] {
    let mut preimage =
        Vec::with_capacity(brand.pow_domain.len() + 96 + method.len() + path.len() + nonce.len());
    preimage.extend_from_slice(brand.pow_domain);
    preimage.push(0x00);
    preimage.extend_from_slice(method.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(path.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(body_sha256_hex.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(timestamp_ms.to_string().as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(nonce.as_bytes());
    sha256(&preimage)
}

/// Compute the body-bound SHA-256 digest checked by Open-mode Proof-of-Work under an explicit
/// [`CoordBrandConfig`] (ADR 0029).
pub fn pow_digest_with_brand(
    brand: &CoordBrandConfig,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    timestamp_ms: u64,
    nonce: &str,
) -> [u8; 32] {
    let body_hash = sha256_hex(body_bytes);
    pow_digest_with_body_hash(brand, method, path, &body_hash, timestamp_ms, nonce)
}

/// Compute the body-bound SHA-256 digest checked by Open-mode Proof-of-Work using
/// [`CoordBrandConfig::EPSILON_DEFAULT`].
pub fn pow_digest(
    method: &str,
    path: &str,
    body_bytes: &[u8],
    timestamp_ms: u64,
    nonce: &str,
) -> [u8; 32] {
    pow_digest_with_brand(
        &CoordBrandConfig::EPSILON_DEFAULT,
        method,
        path,
        body_bytes,
        timestamp_ms,
        nonce,
    )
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

/// Deterministically solve body-bound PoW starting at `start_nonce` under an explicit
/// [`CoordBrandConfig`].
pub fn solve_pow_from_nonce_with_brand(
    brand: &CoordBrandConfig,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    timestamp_ms: u64,
    difficulty_bits: u8,
    start_nonce: u64,
) -> CoordResult<String> {
    if difficulty_bits > 32 {
        return Err(CoordError::InvalidPow(format!(
            "unsupported PoW difficulty {difficulty_bits} (max 32)"
        )));
    }
    let body_hash = sha256_hex(body_bytes);
    for offset in 0u64..u64::MAX {
        let nonce = start_nonce.wrapping_add(offset);
        let nonce_str = nonce.to_string();
        let digest =
            pow_digest_with_body_hash(brand, method, path, &body_hash, timestamp_ms, &nonce_str);
        if leading_zero_bits(&digest) >= u32::from(difficulty_bits) {
            return Ok(format!("{nonce_str}:{timestamp_ms}"));
        }
    }
    Err(CoordError::InvalidPow("PoW search exhausted".to_owned()))
}

/// Deterministically solve body-bound PoW under an explicit [`CoordBrandConfig`].
pub fn solve_pow_with_brand(
    brand: &CoordBrandConfig,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    timestamp_ms: u64,
    difficulty_bits: u8,
) -> CoordResult<String> {
    solve_pow_from_nonce_with_brand(
        brand,
        method,
        path,
        body_bytes,
        timestamp_ms,
        difficulty_bits,
        0,
    )
}

/// Deterministically solve body-bound PoW for `(method, path, body_bytes, timestamp_ms, difficulty_bits)`
/// using [`CoordBrandConfig::EPSILON_DEFAULT`].
pub fn solve_pow(
    method: &str,
    path: &str,
    body_bytes: &[u8],
    timestamp_ms: u64,
    difficulty_bits: u8,
) -> CoordResult<String> {
    solve_pow_with_brand(
        &CoordBrandConfig::EPSILON_DEFAULT,
        method,
        path,
        body_bytes,
        timestamp_ms,
        difficulty_bits,
    )
}

/// Canonical spent PoW replay-protection tuple `(method, path, ts_ms, nonce, body_sha256)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpentPowKey {
    pub method: String,
    pub path: String,
    pub ts_ms: u64,
    pub nonce: String,
    pub body_sha256: String,
}

/// Bounded anti-replay cache for spent Open-mode PoW nonces (ADR 0029).
///
/// Prunes strictly expired entries (`now_ms - ts_ms > pow_ttl_ms`) and enforces a hard
/// `max_entries` cap, failing closed on any replay of `(method, path, ts_ms, nonce, body_sha256)`
/// within `pow_ttl_ms`.
#[derive(Debug)]
pub struct SpentPowCache {
    max_entries: usize,
    next_seq: u64,
    entries: BTreeMap<SpentPowKey, (u64, u64)>,
    expiry_order: BTreeSet<(u64, u64, SpentPowKey)>,
}

impl Default for SpentPowCache {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SPENT_POW_ENTRIES)
    }
}

impl SpentPowCache {
    /// Construct a bounded [`SpentPowCache`] holding at most `max_entries` (`>= 1`) active tuples.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            next_seq: 1,
            entries: BTreeMap::new(),
            expiry_order: BTreeSet::new(),
        }
    }

    /// Prune all strictly expired entries whose `expires_at_ms < now_ms`.
    pub fn prune_expired(&mut self, now_ms: u64) {
        while let Some((expires_at_ms, _, _)) = self.expiry_order.first() {
            if *expires_at_ms < now_ms {
                if let Some((_, _, key)) = self.expiry_order.pop_first() {
                    self.entries.remove(&key);
                }
            } else {
                break;
            }
        }
    }

    /// Check if `key` was already spent within `pow_ttl_ms`, rejecting replays fail-closed and
    /// otherwise recording it under the bounded entry cap.
    pub fn check_and_spend(
        &mut self,
        key: SpentPowKey,
        pow_ttl_ms: u64,
        now_ms: u64,
    ) -> CoordResult<()> {
        self.prune_expired(now_ms);
        if self.entries.contains_key(&key) {
            return Err(CoordError::InvalidPow(
                "PoW nonce already spent (replay rejected)".to_owned(),
            ));
        }
        // Fail closed rather than evicting unexpired nonces: an attacker must NEVER be able to
        // flood cheap requests to evict an unexpired high-difficulty PoW and replay it.
        if self.entries.len() >= self.max_entries {
            return Err(CoordError::RateLimited);
        }
        let expires_at_ms = key.ts_ms.saturating_add(pow_ttl_ms);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.entries.insert(key.clone(), (expires_at_ms, seq));
        self.expiry_order.insert((expires_at_ms, seq, key));
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn verify_pow_header_inner(
    header_value: &str,
    brand: &CoordBrandConfig,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
    cfg: &OpenModeConfig,
) -> CoordResult<SpentPowKey> {
    let Some((nonce, ts_str)) = header_value.trim().split_once(':') else {
        return Err(CoordError::InvalidPow(format!(
            "malformed {} header (expected '<nonce>:<timestamp_ms>')",
            brand.header_pow
        )));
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
    let required_bits = cfg.effective_pow_difficulty_bits(body_bytes.len());
    let body_sha256 = sha256_hex(body_bytes);
    let digest = pow_digest_with_body_hash(brand, method, path, &body_sha256, ts_ms, nonce);
    if leading_zero_bits(&digest) < u32::from(required_bits) {
        return Err(CoordError::InvalidPow(format!(
            "insufficient PoW leading zero bits (required {required_bits})"
        )));
    }
    Ok(SpentPowKey {
        method: method.to_owned(),
        path: path.to_owned(),
        ts_ms,
        nonce: nonce.to_owned(),
        body_sha256,
    })
}

/// Verify a body-bound PoW header value `<nonce>:<timestamp_ms>` fail-closed under an explicit
/// [`CoordBrandConfig`].
pub fn verify_pow_header_with_brand(
    header_value: &str,
    brand: &CoordBrandConfig,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
    cfg: &OpenModeConfig,
) -> CoordResult<()> {
    let _ = verify_pow_header_inner(header_value, brand, method, path, body_bytes, now_ms, cfg)?;
    Ok(())
}

/// Verify a body-bound PoW header value AND mark it spent in `spent_pow` fail-closed (ADR 0029).
#[allow(clippy::too_many_arguments)]
pub fn verify_pow_header_and_spend_with_brand(
    header_value: &str,
    brand: &CoordBrandConfig,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
    cfg: &OpenModeConfig,
    spent_pow: &mut SpentPowCache,
) -> CoordResult<()> {
    let key = verify_pow_header_inner(header_value, brand, method, path, body_bytes, now_ms, cfg)?;
    spent_pow.check_and_spend(key, cfg.pow_ttl_ms, now_ms)
}

/// Verify an `X-Epsilon-Pow: <nonce>:<timestamp_ms>` header value fail-closed using
/// [`CoordBrandConfig::EPSILON_DEFAULT`].
pub fn verify_pow_header(
    header_value: &str,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
    cfg: &OpenModeConfig,
) -> CoordResult<()> {
    verify_pow_header_with_brand(
        header_value,
        &CoordBrandConfig::EPSILON_DEFAULT,
        method,
        path,
        body_bytes,
        now_ms,
        cfg,
    )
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

/// Verify Private mode request credentials fail-closed using an explicit [`CoordBrandConfig`]
/// and pluggable [`CertVerifier`].
#[allow(clippy::too_many_arguments)]
pub fn verify_private_auth_with(
    cfg: &PrivateModeConfig,
    brand: &CoordBrandConfig,
    cert_verifier: &dyn CertVerifier,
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
    let Some(node_id_raw) = header_str(headers, brand.header_node_id) else {
        return Err(CoordError::Unauthorized(
            "missing valid Bearer token or Ed25519 node authentication headers".to_owned(),
        ));
    };
    let node_id = PeerId::parse(node_id_raw)
        .map_err(|e| CoordError::Unauthorized(format!("invalid node id: {e}")))?;
    let Some(ts_raw) = header_str(headers, brand.header_timestamp_ms) else {
        return Err(CoordError::Unauthorized(format!(
            "missing {} header",
            brand.header_timestamp_ms
        )));
    };
    let ts_ms: u64 = ts_raw
        .parse()
        .map_err(|_| CoordError::Unauthorized(format!("invalid {}", brand.header_timestamp_ms)))?;
    let skew = now_ms.abs_diff(ts_ms);
    if skew > cfg.max_auth_skew_ms {
        return Err(CoordError::Unauthorized(format!(
            "request timestamp skew {skew} ms exceeds limit {} ms",
            cfg.max_auth_skew_ms
        )));
    }
    let Some(sig_hex) = header_str(headers, brand.header_signature) else {
        return Err(CoordError::Unauthorized(format!(
            "missing {} header",
            brand.header_signature
        )));
    };
    let payload = canonical_auth_payload_with_brand(brand, method, path, ts_ms, body_bytes);

    // 2a. Root CA allowlist via configured node-cert header.
    if let Some(cert_b64) = header_str(headers, brand.header_node_cert)
        && !cfg.allowed_ca_pubkeys_hex.is_empty()
    {
        let cert_bytes = decode_base64(cert_b64)
            .map_err(|e| CoordError::Unauthorized(format!("invalid cert base64: {e}")))?;
        let allowed_cas: Vec<String> = cfg.allowed_ca_pubkeys_hex.iter().cloned().collect();
        let verified_peer_id =
            cert_verifier.verify_cert_json(&cert_bytes, &allowed_cas, &node_id, now_ms)?;
        let verifier = Ed25519Verifier;
        if verifier.verify(verified_peer_id.as_str(), &payload, sig_hex) {
            return Ok(());
        }
        return Err(CoordError::Unauthorized(
            "certified node Ed25519 request signature invalid".to_owned(),
        ));
    }

    // 2b. Explicit pinned Ed25519 NodeId allowlist.
    if let Some(expected_pubkey_hex) = cfg.allowed_nodes.get(&node_id) {
        if let Some(presented_pubkey_hex) = header_str(headers, brand.header_pubkey_hex)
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

/// Verify Private mode request credentials fail-closed using [`CoordBrandConfig::EPSILON_DEFAULT`]
/// and [`MeshCaCertVerifier::new`].
pub fn verify_private_auth(
    cfg: &PrivateModeConfig,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
) -> CoordResult<()> {
    verify_private_auth_with(
        cfg,
        &CoordBrandConfig::EPSILON_DEFAULT,
        &MeshCaCertVerifier::new(),
        headers,
        method,
        path,
        body_bytes,
        now_ms,
    )
}

/// Gate an incoming HTTP/WS request according to the coordinator's [`HostingMode`],
/// [`CoordBrandConfig`], [`CertVerifier`], and optional [`SpentPowCache`].
#[allow(clippy::too_many_arguments)]
pub fn authorize_request_with_pow_cache(
    mode: &HostingMode,
    brand: &CoordBrandConfig,
    cert_verifier: &dyn CertVerifier,
    rate_limiter: &mut RateLimiter,
    spent_pow: Option<&mut SpentPowCache>,
    client_key: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
) -> CoordResult<()> {
    match mode {
        HostingMode::Private(cfg) => verify_private_auth_with(
            cfg,
            brand,
            cert_verifier,
            headers,
            method,
            path,
            body_bytes,
            now_ms,
        ),
        HostingMode::Open(cfg) => {
            rate_limiter.check(
                client_key,
                cfg.rate_limit_capacity,
                cfg.rate_limit_refill_per_sec,
                now_ms,
            )?;
            let required_bits = cfg.effective_pow_difficulty_bits(body_bytes.len());
            if required_bits > 0 {
                let Some(pow_hdr) = header_str(headers, brand.header_pow) else {
                    return Err(CoordError::InvalidPow(format!(
                        "missing {} header (difficulty {required_bits} bits required)",
                        brand.header_pow
                    )));
                };
                if let Some(cache) = spent_pow {
                    verify_pow_header_and_spend_with_brand(
                        pow_hdr, brand, method, path, body_bytes, now_ms, cfg, cache,
                    )?;
                } else {
                    verify_pow_header_with_brand(
                        pow_hdr, brand, method, path, body_bytes, now_ms, cfg,
                    )?;
                }
            }
            Ok(())
        }
    }
}

/// Gate an incoming HTTP/WS request according to the coordinator's [`HostingMode`],
/// [`CoordBrandConfig`], and [`CertVerifier`].
#[allow(clippy::too_many_arguments)]
pub fn authorize_request_with(
    mode: &HostingMode,
    brand: &CoordBrandConfig,
    cert_verifier: &dyn CertVerifier,
    rate_limiter: &mut RateLimiter,
    client_key: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body_bytes: &[u8],
    now_ms: u64,
) -> CoordResult<()> {
    authorize_request_with_pow_cache(
        mode,
        brand,
        cert_verifier,
        rate_limiter,
        None,
        client_key,
        headers,
        method,
        path,
        body_bytes,
        now_ms,
    )
}

/// Gate an incoming HTTP/WS request according to the coordinator's [`HostingMode`] using
/// [`CoordBrandConfig::EPSILON_DEFAULT`] and [`MeshCaCertVerifier::new`].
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
    authorize_request_with(
        mode,
        &CoordBrandConfig::EPSILON_DEFAULT,
        &MeshCaCertVerifier::new(),
        rate_limiter,
        client_key,
        headers,
        method,
        path,
        body_bytes,
        now_ms,
    )
}
