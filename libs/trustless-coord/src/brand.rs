//! Configurable wire branding and cryptographic domain separation for `trustless-coord`.
//!
//! [`CoordBrandConfig::EPSILON_DEFAULT`] preserves byte-for-byte wire parity with Epsilon's
//! historical coordinator headers, discovery paths, pairing URIs, WASM UI asset name, and
//! cryptographic domains. External consumers can construct a custom [`CoordBrandConfig`] to
//! cleanly rebrand every wire identifier and cryptographically isolate auth/PoW/pairing domains.

use http::header::HeaderName;
use mesh_crypto::ProtocolDomain;
use url::Url;

use crate::error::{CoordError, CoordResult};

/// Wire-level brand and cryptographic domain configuration for coordinator servers, clients,
/// discovery, static UI preloading, auth headers, and pairing invite URIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordBrandConfig {
    /// Wire protocol version advertised by `GET /v1/info`.
    pub protocol_version: &'static str,
    /// Pairing invite URI scheme, host, and path prefix (e.g. `"eps://pair/v1"`).
    pub pair_uri_prefix: &'static str,
    /// Static bare-domain discovery JSON route path (e.g. `"/.well-known/epsilon.json"`).
    pub well_known_path: &'static str,
    /// DNS TXT subdomain label prefix (e.g. `"_epsilon"` -> `_epsilon.<domain>`).
    pub dns_txt_label: &'static str,
    /// DNS TXT record version token (e.g. `"v=eps1"`).
    pub dns_txt_version: &'static str,
    /// Private-mode node ID HTTP header name (lowercase).
    pub header_node_id: &'static str,
    /// Private-mode Ed25519 public key hex HTTP header name (lowercase).
    pub header_pubkey_hex: &'static str,
    /// Private-mode signed timestamp HTTP header name (lowercase).
    pub header_timestamp_ms: &'static str,
    /// Private-mode Ed25519 request signature HTTP header name (lowercase).
    pub header_signature: &'static str,
    /// Private-mode base64-encoded `SignedNodeCert` HTTP header name (lowercase).
    pub header_node_cert: &'static str,
    /// Open-mode Proof-of-Work HTTP header name (lowercase).
    pub header_pow: &'static str,
    /// Blind-relay daemon slot ownership claim HTTP header name (lowercase).
    pub header_relay_claim: &'static str,
    /// Optional mailbox write-claim pinning HTTP header name (lowercase).
    pub header_write_claim: &'static str,
    /// SnapshotSlot write-claim pinning HTTP header name (lowercase).
    pub header_slot_claim: &'static str,
    /// Blind push topic ownership claim HTTP header name (lowercase).
    pub header_push_claim: &'static str,
    /// Blind push topic trigger authentication HTTP header name (lowercase).
    pub header_push_trigger: &'static str,
    /// Blind chunked blob ownership claim HTTP header name (lowercase).
    pub header_blob_claim: &'static str,
    /// Domain separation bytes for canonical Private-mode request auth signing payloads.
    pub auth_domain: &'static [u8],
    /// Domain separation bytes for stateless Open-mode PoW digests.
    pub pow_domain: &'static [u8],
    /// Required preloaded WASM UI binary filename (e.g. `"epsilon_web_ui.wasm"`).
    pub wasm_asset_filename: &'static str,
    /// Lower-layer cryptographic domain separation tags (`mesh-crypto`).
    pub crypto_domain: ProtocolDomain,
}

impl CoordBrandConfig {
    /// Default Epsilon coordinator brand configuration — byte-for-byte identical to historical
    /// `epsilon-coord` wire headers, discovery paths, pairing URIs, and cryptographic domains.
    pub const EPSILON_DEFAULT: Self = Self {
        protocol_version: "epsilon-coord/v1",
        pair_uri_prefix: "eps://pair/v1",
        well_known_path: "/.well-known/epsilon.json",
        dns_txt_label: "_epsilon",
        dns_txt_version: "v=eps1",
        header_node_id: "x-epsilon-node-id",
        header_pubkey_hex: "x-epsilon-pubkey-hex",
        header_timestamp_ms: "x-epsilon-timestamp-ms",
        header_signature: "x-epsilon-signature",
        header_node_cert: "x-epsilon-node-cert",
        header_pow: "x-epsilon-pow",
        header_relay_claim: "x-epsilon-relay-claim",
        header_write_claim: "x-epsilon-write-claim",
        header_slot_claim: "x-epsilon-slot-claim",
        header_push_claim: "x-epsilon-push-claim",
        header_push_trigger: "x-epsilon-push-trigger",
        header_blob_claim: "x-epsilon-blob-claim",
        auth_domain: b"eps-coord-auth-v1",
        pow_domain: b"eps-pow-v1",
        wasm_asset_filename: "epsilon_web_ui.wasm",
        crypto_domain: ProtocolDomain::EPSILON_DEFAULT,
    };

    /// Validate all brand fields fail-closed before use in server/client/UI initialization.
    pub fn validate(&self) -> CoordResult<()> {
        if self.protocol_version.trim().is_empty() {
            return Err(CoordError::InvalidInput(
                "brand protocol_version must not be empty".to_owned(),
            ));
        }
        let parsed_pair = Url::parse(self.pair_uri_prefix).map_err(|e| {
            CoordError::InvalidInput(format!(
                "brand pair_uri_prefix '{}' is not a valid URI: {e}",
                self.pair_uri_prefix
            ))
        })?;
        if parsed_pair.host_str().is_none()
            || parsed_pair.query().is_some()
            || parsed_pair.fragment().is_some()
        {
            return Err(CoordError::InvalidInput(format!(
                "brand pair_uri_prefix '{}' must have scheme + host and no query/fragment",
                self.pair_uri_prefix
            )));
        }
        if !self.well_known_path.starts_with('/')
            || self.well_known_path.len() < 2
            || self
                .well_known_path
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(CoordError::InvalidInput(format!(
                "brand well_known_path '{}' must be a valid absolute HTTP path",
                self.well_known_path
            )));
        }
        if self.dns_txt_label.is_empty()
            || self
                .dns_txt_label
                .bytes()
                .any(|b| b == b'.' || b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(CoordError::InvalidInput(format!(
                "brand dns_txt_label '{}' must be a single non-empty DNS label",
                self.dns_txt_label
            )));
        }
        if self.dns_txt_version.is_empty()
            || self
                .dns_txt_version
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(CoordError::InvalidInput(format!(
                "brand dns_txt_version '{}' must be a single non-empty token",
                self.dns_txt_version
            )));
        }
        for (field, val) in [
            ("header_node_id", self.header_node_id),
            ("header_pubkey_hex", self.header_pubkey_hex),
            ("header_timestamp_ms", self.header_timestamp_ms),
            ("header_signature", self.header_signature),
            ("header_node_cert", self.header_node_cert),
            ("header_pow", self.header_pow),
            ("header_relay_claim", self.header_relay_claim),
            ("header_write_claim", self.header_write_claim),
            ("header_slot_claim", self.header_slot_claim),
            ("header_push_claim", self.header_push_claim),
            ("header_push_trigger", self.header_push_trigger),
            ("header_blob_claim", self.header_blob_claim),
        ] {
            if val.is_empty() || val != val.to_ascii_lowercase() {
                return Err(CoordError::InvalidInput(format!(
                    "brand {field} '{val}' must be a non-empty lowercase HTTP header name"
                )));
            }
            HeaderName::from_bytes(val.as_bytes()).map_err(|e| {
                CoordError::InvalidInput(format!("brand {field} '{val}' is invalid: {e}"))
            })?;
        }
        if self.auth_domain.is_empty() {
            return Err(CoordError::InvalidInput(
                "brand auth_domain must not be empty".to_owned(),
            ));
        }
        if self.pow_domain.is_empty() {
            return Err(CoordError::InvalidInput(
                "brand pow_domain must not be empty".to_owned(),
            ));
        }
        if self.wasm_asset_filename.is_empty()
            || self.wasm_asset_filename.contains('/')
            || self.wasm_asset_filename.contains('\\')
            || self.wasm_asset_filename.contains("..")
            || self
                .wasm_asset_filename
                .bytes()
                .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(CoordError::InvalidInput(format!(
                "brand wasm_asset_filename '{}' must be a safe single filename",
                self.wasm_asset_filename
            )));
        }
        Ok(())
    }
}

impl Default for CoordBrandConfig {
    fn default() -> Self {
        Self::EPSILON_DEFAULT
    }
}
