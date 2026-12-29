//! Ephemeral v3 (`epsilon-pair://v3#`) and offline v2 (`epsilon-pair://v2#`)
//! mesh pairing protocol types.
//!
//! Legacy `epsilon-pair://v1#` URIs are explicitly retired; use
//! [`reject_if_pairing_uri_v1`] to emit a clear, actionable retirement diagnostic.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::cert::{NodeTrustTier, SignedNodeCert};
use crate::identity::{MAX_NODE_LABEL_LEN, PeerId};
use crate::rendezvous::MAX_CONTACT_DIRECT_ADDRS;

/// Strictly `#fragment`-only scheme prefix for ephemeral 1-way pairing (`epsilon-pair://v3#`).
pub const PAIRING_URI_V3_PREFIX: &str = "epsilon-pair://v3#";

/// Strictly `#fragment`-only scheme prefix for offline credentials pairing (`epsilon-pair://v2#`).
pub const PAIRING_URI_V2_PREFIX: &str = "epsilon-pair://v2#";

/// Retired v1 pairing URI prefix (rejected fail-closed with migration guidance).
pub const PAIRING_URI_V1_PREFIX: &str = "epsilon-pair://v1#";

/// Wire schema version for `epsilon-pair://v3#` payloads and pairing frames.
pub const PAIRING_V3_VERSION: u32 = 3;

/// Default short TTL for an ephemeral v3 pairing session (120 seconds).
pub const DEFAULT_PAIR_V3_TTL_MS: u64 = 120_000;

/// Hard upper bound on TTL for an ephemeral v3 pairing session (300 seconds).
pub const MAX_PAIR_V3_TTL_MS: u64 = 300_000;

/// Maximum concurrent pending v3 pairing sessions allowed on a host daemon.
pub const MAX_PAIR_V3_PENDING_SESSIONS: usize = 4;

/// Maximum serialized byte size of a single pairing wire frame (64 KiB).
pub const MAX_PAIR_V3_FRAME_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length of an `epsilon-pair://v3#...` URI.
pub const MAX_PAIR_V3_URI_BYTES: usize = 2048;

/// Required byte length of a v3 pairing `session_id` (16 random bytes = 32 lowercase hex chars).
pub const PAIR_V3_SESSION_ID_BYTES: usize = 16;

/// Required byte length of a v3 pairing `ephemeral_secret` (32 random bytes = 64 lowercase hex chars).
pub const PAIR_V3_SECRET_BYTES: usize = 32;

/// Required byte length of a v3 protocol nonce (16 random bytes = 32 lowercase hex chars).
pub const PAIR_V3_NONCE_BYTES: usize = 16;

/// Required byte length of an HMAC-SHA256 proof MAC (32 bytes = 64 lowercase hex chars).
pub const PAIR_V3_MAC_BYTES: usize = 32;

/// Maximum UTF-8 byte length of a direct address or relay URL hint inside [`PairV3Payload`].
pub const MAX_PAIR_V3_HINT_LEN: usize = 256;

/// Return `true` iff `s` is exactly `expected_len` lowercase hexadecimal ASCII characters.
pub fn is_strict_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Reject any `epsilon-pair://v1` URI with an explicit retirement message directing users
/// to ephemeral `v3` pairing (or `v2 --offline` fallback).
pub fn reject_if_pairing_uri_v1(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed == "epsilon-pair://v1"
        || trimmed.starts_with(PAIRING_URI_V1_PREFIX)
        || trimmed.starts_with("epsilon-pair://v1?")
        || trimmed.starts_with("epsilon-pair://v1/")
    {
        return Err(
            "epsilon-pair://v1# pairing URIs are retired; use ephemeral 'epsilon-pair://v3#' pairing (default `epsilon mesh pair`) or 'epsilon-pair://v2#' (`--offline`) instead"
                .to_owned(),
        );
    }
    Ok(())
}

/// Validate a human-friendly node label for pairing payloads.
pub fn validate_pair_node_label(label: &str) -> Result<(), String> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_NODE_LABEL_LEN {
        return Err(format!(
            "invalid node_label: must be 1..={MAX_NODE_LABEL_LEN} bytes"
        ));
    }
    if label != trimmed {
        return Err("invalid node_label: leading or trailing whitespace is forbidden".to_owned());
    }
    if label.chars().any(|c| c.is_control()) {
        return Err("invalid node_label: control characters are forbidden".to_owned());
    }
    Ok(())
}

/// Validate a relay URL hint string (scheme + no control/whitespace/query/fragment).
pub fn validate_pair_relay_hint(url: &str) -> Result<(), String> {
    if url.is_empty() || url.len() > MAX_PAIR_V3_HINT_LEN {
        return Err(format!(
            "invalid relay_url: must be 1..={MAX_PAIR_V3_HINT_LEN} bytes"
        ));
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(
            "invalid relay_url: whitespace and control characters are forbidden".to_owned(),
        );
    }
    if url.contains('?') || url.contains('#') {
        return Err("invalid relay_url: query strings and fragments are forbidden".to_owned());
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err("invalid relay_url: missing scheme".to_owned());
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid relay_url: invalid host or embedded credentials".to_owned());
    }
    let host_only = if authority.starts_with('[') {
        let Some((bracketed, port_rest)) = authority.split_once(']') else {
            return Err("invalid relay_url: unclosed IPv6 host bracket".to_owned());
        };
        if !port_rest.is_empty() && !port_rest.starts_with(':') {
            return Err("invalid relay_url: invalid suffix after IPv6 host".to_owned());
        }
        format!("{bracketed}]")
    } else {
        authority.split(':').next().unwrap_or("").to_owned()
    };
    if host_only.is_empty() {
        return Err("invalid relay_url: missing host".to_owned());
    }
    let is_loopback = matches!(host_only.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    match scheme {
        "https" => Ok(()),
        "http" if is_loopback => Ok(()),
        "http" => {
            Err("invalid relay_url: plaintext http:// is only allowed on loopback".to_owned())
        }
        _ => Err(format!(
            "invalid relay_url scheme '{scheme}': expected https:// (or loopback http://)"
        )),
    }
}

/// Validate a direct `IP:PORT` hint string syntactically without OS DNS resolution.
pub fn validate_pair_direct_addr(addr: &str) -> Result<(), String> {
    if addr.is_empty() || addr.len() > MAX_PAIR_V3_HINT_LEN {
        return Err(format!(
            "invalid direct_addr: must be 1..={MAX_PAIR_V3_HINT_LEN} bytes"
        ));
    }
    let parsed: std::net::SocketAddr = addr
        .parse()
        .map_err(|_| format!("invalid direct_addr '{addr}': expected IP:PORT socket address"))?;
    if parsed.ip().is_unspecified() || parsed.port() == 0 {
        return Err(format!(
            "invalid direct_addr '{addr}': unspecified IP or port 0 is forbidden"
        ));
    }
    Ok(())
}

/// Compact, single-use ephemeral payload carried strictly in the `#fragment` of a
/// v3 pairing URI.
///
/// `ephemeral_secret` is ALWAYS redacted in [`fmt::Debug`] and zeroized on [`Drop`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairV3Payload {
    /// Protocol version (must be `3`).
    pub v: u32,
    /// Host node's Ed25519 / iroh [`PeerId`].
    pub host_peer_id: PeerId,
    /// Bounded direct `IP:PORT` UDP hints for reaching the host quickly on LAN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_addrs: Vec<String>,
    /// Optional HTTP(S) relay hint for WAN traversal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// 16-byte random session identifier encoded as 32 lowercase hex characters.
    pub session_id: String,
    /// 32-byte single-use secret encoded as 64 lowercase hex characters (NEVER logged!).
    pub ephemeral_secret: String,
    /// Absolute expiration timestamp in Unix epoch milliseconds.
    pub expires_at_ms: u64,
    /// Optional human-friendly host label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_label: Option<String>,
}

impl PairV3Payload {
    /// Strictly validate every field of this v3 pairing payload fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        if self.v != PAIRING_V3_VERSION {
            return Err(format!(
                "unsupported v3 pairing payload version {} (expected {PAIRING_V3_VERSION})",
                self.v
            ));
        }
        PeerId::parse(self.host_peer_id.as_str())
            .map_err(|err| format!("invalid host_peer_id in v3 pairing payload: {err}"))?;
        if self.direct_addrs.len() > MAX_CONTACT_DIRECT_ADDRS {
            return Err(format!(
                "too many direct_addrs in v3 pairing payload ({} > {MAX_CONTACT_DIRECT_ADDRS})",
                self.direct_addrs.len()
            ));
        }
        for addr in &self.direct_addrs {
            validate_pair_direct_addr(addr)?;
        }
        if let Some(ref relay) = self.relay_url {
            validate_pair_relay_hint(relay)?;
        }
        if !is_strict_lower_hex(&self.session_id, PAIR_V3_SESSION_ID_BYTES * 2) {
            return Err(format!(
                "invalid session_id in v3 pairing payload: expected {} lowercase hex characters",
                PAIR_V3_SESSION_ID_BYTES * 2
            ));
        }
        if !is_strict_lower_hex(&self.ephemeral_secret, PAIR_V3_SECRET_BYTES * 2) {
            return Err(format!(
                "invalid ephemeral_secret in v3 pairing payload: expected {} lowercase hex characters",
                PAIR_V3_SECRET_BYTES * 2
            ));
        }
        if self.expires_at_ms == 0 {
            return Err("invalid expires_at_ms in v3 pairing payload: must be > 0".to_owned());
        }
        if let Some(ref label) = self.node_label {
            validate_pair_node_label(label)?;
        }
        Ok(())
    }
}

impl fmt::Debug for PairV3Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairV3Payload")
            .field("v", &self.v)
            .field("host_peer_id", &self.host_peer_id)
            .field("direct_addrs", &self.direct_addrs)
            .field("relay_url", &self.relay_url)
            .field("session_id", &self.session_id)
            .field("ephemeral_secret", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("node_label", &self.node_label)
            .finish()
    }
}

impl Drop for PairV3Payload {
    fn drop(&mut self) {
        self.ephemeral_secret.zeroize();
    }
}

/// Redacted, zeroizing wrapper for any secret-bearing pairing URI (`v3` or `v2`).
///
/// Never exposes the URI in [`fmt::Debug`] or [`fmt::Display`]; callers must explicitly
/// invoke [`Self::expose_uri`].
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedPairingUri(String);

impl RedactedPairingUri {
    pub fn new(raw: String) -> Self {
        Self(raw)
    }

    pub fn expose_uri(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for RedactedPairingUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedPairingUri(<redacted>)")
    }
}

impl fmt::Display for RedactedPairingUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted-pairing-uri>")
    }
}

impl Drop for RedactedPairingUri {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// -----------------------------------------------------------------------------
// Pairing Wire Protocol Frames
// -----------------------------------------------------------------------------

/// Step 1 (Joiner -> Host):
/// Proves possession of `ephemeral_secret` via an HMAC-SHA256 `proof_mac_hex` without
/// ever transmitting the raw secret on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairV3JoinRequest {
    pub version: u32,
    pub session_id: String,
    pub joiner_peer_id: PeerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner_label: Option<String>,
    pub joiner_nonce_hex: String,
    pub proof_mac_hex: String,
}

impl PairV3JoinRequest {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != PAIRING_V3_VERSION {
            return Err(format!(
                "unsupported pair request version {} (expected {PAIRING_V3_VERSION})",
                self.version
            ));
        }
        if !is_strict_lower_hex(&self.session_id, PAIR_V3_SESSION_ID_BYTES * 2) {
            return Err("invalid session_id in PairV3JoinRequest".to_owned());
        }
        PeerId::parse(self.joiner_peer_id.as_str())
            .map_err(|err| format!("invalid joiner_peer_id in PairV3JoinRequest: {err}"))?;
        if let Some(ref label) = self.joiner_label {
            validate_pair_node_label(label)?;
        }
        if !is_strict_lower_hex(&self.joiner_nonce_hex, PAIR_V3_NONCE_BYTES * 2) {
            return Err("invalid joiner_nonce_hex in PairV3JoinRequest".to_owned());
        }
        if !is_strict_lower_hex(&self.proof_mac_hex, PAIR_V3_MAC_BYTES * 2) {
            return Err("invalid proof_mac_hex in PairV3JoinRequest".to_owned());
        }
        Ok(())
    }
}

/// Step 2 (Host -> Joiner):
/// Confirms host identity and mutual possession of `ephemeral_secret` so both sides
/// display the identical deterministic 6-digit SAS code while awaiting owner confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairV3HostChallengeAck {
    pub version: u32,
    pub session_id: String,
    pub host_peer_id: PeerId,
    pub host_nonce_hex: String,
    pub host_proof_mac_hex: String,
    pub expires_at_ms: u64,
}

impl PairV3HostChallengeAck {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != PAIRING_V3_VERSION {
            return Err(format!(
                "unsupported host ack version {} (expected {PAIRING_V3_VERSION})",
                self.version
            ));
        }
        if !is_strict_lower_hex(&self.session_id, PAIR_V3_SESSION_ID_BYTES * 2) {
            return Err("invalid session_id in PairV3HostChallengeAck".to_owned());
        }
        PeerId::parse(self.host_peer_id.as_str())
            .map_err(|err| format!("invalid host_peer_id in PairV3HostChallengeAck: {err}"))?;
        if !is_strict_lower_hex(&self.host_nonce_hex, PAIR_V3_NONCE_BYTES * 2) {
            return Err("invalid host_nonce_hex in PairV3HostChallengeAck".to_owned());
        }
        if !is_strict_lower_hex(&self.host_proof_mac_hex, PAIR_V3_MAC_BYTES * 2) {
            return Err("invalid host_proof_mac_hex in PairV3HostChallengeAck".to_owned());
        }
        if self.expires_at_ms == 0 {
            return Err("invalid expires_at_ms in PairV3HostChallengeAck".to_owned());
        }
        Ok(())
    }
}

/// Signed enrollment bundle delivered to the joiner after owner SAS confirmation.
///
/// `rendezvous_key_hex` is redacted in [`fmt::Debug`] and zeroized on [`Drop`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairV3IssuedBundle<Scope = String> {
    pub mesh_ca_public_key_hex: String,
    pub issued_cert: SignedNodeCert<Scope>,
    pub host_peer_id: PeerId,
    pub host_label: String,
    pub host_cert: SignedNodeCert<Scope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_key_hex: Option<String>,
}

impl<Scope> fmt::Debug for PairV3IssuedBundle<Scope> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairV3IssuedBundle")
            .field("mesh_ca_public_key_hex", &self.mesh_ca_public_key_hex)
            .field("issued_cert_id", &self.issued_cert.claims.cert_id)
            .field("host_peer_id", &self.host_peer_id)
            .field("host_label", &self.host_label)
            .field("host_direct_addrs", &self.host_direct_addrs)
            .field("host_relay_url", &self.host_relay_url)
            .field("rendezvous_url", &self.rendezvous_url)
            .field(
                "rendezvous_key_hex",
                &self.rendezvous_key_hex.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl<Scope> Drop for PairV3IssuedBundle<Scope> {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.rendezvous_key_hex {
            key.zeroize();
        }
    }
}

/// Step 3 (Host -> Joiner):
/// Final enrollment decision after owner SAS confirmation, rejection, cancellation, or expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PairV3Completion<Scope = String> {
    Approved {
        bundle: Box<PairV3IssuedBundle<Scope>>,
    },
    Rejected {
        reason: String,
    },
}

/// Lifecycle state of an ephemeral v3 pairing session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairV3SessionState {
    Pending,
    AwaitingSasConfirm,
    Confirmed,
    Completed,
    Rejected,
    Cancelled,
    Expired,
}

/// Safe, redacted status snapshot for pairing status RPCs.
///
/// NEVER contains `ephemeral_secret` or the raw pairing URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairV3SessionStatus {
    pub session_id: String,
    pub state: PairV3SessionState,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub trust_tier: NodeTrustTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner_peer_id: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_v1_pairing_uri_emits_clear_retirement_message() {
        for raw in [
            "epsilon-pair://v1#url=https%3A%2F%2Fexample.com&swarm=s&target=p&key=00",
            "epsilon-pair://v1?key=00",
            "epsilon-pair://v1",
            "  epsilon-pair://v1#abc  ",
        ] {
            let err = reject_if_pairing_uri_v1(raw).expect_err("v1 must be rejected");
            assert!(
                err.contains("retired"),
                "expected retirement message: {err}"
            );
            assert!(err.contains("v3"), "expected v3 migration hint: {err}");
            assert!(err.contains("v2"), "expected v2 fallback hint: {err}");
        }
        assert!(reject_if_pairing_uri_v1("epsilon-pair://v3#abc").is_ok());
        assert!(reject_if_pairing_uri_v1("epsilon-pair://v2#abc").is_ok());
    }

    #[test]
    fn pair_v3_payload_debug_redacts_ephemeral_secret() {
        let secret = "ab".repeat(32);
        let payload = PairV3Payload {
            v: PAIRING_V3_VERSION,
            host_peer_id: PeerId::parse("11".repeat(32)).unwrap(),
            direct_addrs: vec!["127.0.0.1:41234".to_owned()],
            relay_url: Some("https://relay.example.com".to_owned()),
            session_id: "cd".repeat(16),
            ephemeral_secret: secret.clone(),
            expires_at_ms: 1_700_000_120_000,
            node_label: Some("laptop".to_owned()),
        };
        payload.validate().expect("valid payload");
        let dbg = format!("{payload:?}");
        assert!(
            !dbg.contains(&secret),
            "Debug must NEVER expose ephemeral_secret"
        );
        assert!(dbg.contains("<redacted>"));

        let wrapped = RedactedPairingUri::new(format!("epsilon-pair://v3#{secret}"));
        assert!(!format!("{wrapped:?}").contains(&secret));
        assert!(!format!("{wrapped}").contains(&secret));
    }

    #[test]
    fn validate_pair_relay_hint_rejects_loopback_prefix_spoofing() {
        for bad in [
            "http://localhost.attacker.example",
            "http://localhost.attacker.example:8080",
            "http://127.0.0.1.attacker.example",
            "http://127.0.0.1.attacker.example:443/path",
            "http://[::1].attacker.example",
            "http://[::1",
            "http://example.com",
        ] {
            assert!(
                validate_pair_relay_hint(bad).is_err(),
                "must reject spoofed plaintext http host: {bad}"
            );
        }
        for good in [
            "http://127.0.0.1",
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://localhost:3000/relay",
            "http://[::1]",
            "http://[::1]:8080",
            "https://relay.example.com",
            "https://localhost.attacker.example",
        ] {
            assert!(
                validate_pair_relay_hint(good).is_ok(),
                "must accept valid relay hint: {good}"
            );
        }
    }

    #[test]
    fn pair_v3_issued_bundle_redacts_rendezvous_key_and_completion_roundtrips() {
        let cert = SignedNodeCert {
            claims: crate::cert::NodeCertClaims {
                cert_id: "nc-1".to_owned(),
                peer_id: PeerId::from("11".repeat(32)),
                label: "node".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec!["proj-1".to_owned()],
                issued_at_ms: 1000,
                expires_at_ms: 2000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            issuer_public_key_hex: "aa".repeat(32),
            signature_hex: "bb".repeat(64),
            delegation_chain: None,
        };
        let secret_key = "ef".repeat(32);
        let bundle = PairV3IssuedBundle {
            mesh_ca_public_key_hex: "aa".repeat(32),
            issued_cert: cert.clone(),
            host_peer_id: PeerId::from("22".repeat(32)),
            host_label: "host".to_owned(),
            host_cert: cert,
            host_direct_addrs: vec!["127.0.0.1:41234".to_owned()],
            host_relay_url: None,
            rendezvous_url: Some("https://coord.example.invalid".to_owned()),
            rendezvous_key_hex: Some(secret_key.clone()),
        };
        let dbg = format!("{bundle:?}");
        assert!(!dbg.contains(&secret_key));
        assert!(dbg.contains("<redacted>"));

        let completion: PairV3Completion = PairV3Completion::Approved {
            bundle: Box::new(bundle),
        };
        let wire = serde_json::to_string(&completion).expect("serialize completion");
        let back: PairV3Completion = serde_json::from_str(&wire).expect("deserialize completion");
        assert_eq!(back, completion);
    }
}
