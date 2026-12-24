//! Pure L1 Signed PWA Release Manifests + Monotonic Anti-Downgrade Verification
//! (`PR-08`, `[D4]`, ADR 0027).
//!
//! Zero unsafe code, 100% `wasm32-unknown-unknown` and ADR 0011 deterministic clean.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::encoding::{constant_time_eq, is_strict_64_lower_hex, sha256_hex};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{Ed25519KeyPair, SignatureVerifier};

/// Canonical domain separator prefixed to canonical manifest bytes prior to Ed25519 signing.
pub const PWA_RELEASE_MANIFEST_DOMAIN: &[u8] = b"eps-pwa-release-manifest-v1\0";

/// Core PWA shell assets that MUST be present in every signed [`PwaReleaseManifest`].
pub const REQUIRED_PWA_RELEASE_FILES: &[&str] = &[
    "index.html",
    "app.js",
    "style.css",
    "epsilon_web_ui.wasm",
    "manifest.webmanifest",
    "sw.js",
];

/// Optional allowlisted PWA shell assets included in a signed manifest when present.
pub const OPTIONAL_PWA_RELEASE_FILES: &[&str] = &[
    "favicon.ico",
    "favicon.svg",
    "icons/icon-192.png",
    "icons/icon-512.png",
    "icons/apple-touch-icon.png",
];

/// Maximum number of file entries permitted in a [`PwaReleaseManifest`].
pub const MAX_PWA_RELEASE_FILES: usize = 64;

/// Maximum UTF-8 byte length of [`PwaReleaseManifest::version`].
pub const MAX_PWA_RELEASE_VERSION_LEN: usize = 64;

/// Maximum UTF-8 byte length of any canonical asset path in [`PwaReleaseManifest::files`].
pub const MAX_PWA_ASSET_PATH_LEN: usize = 128;

/// Signed release manifest pinning SHA-256 digests of every static PWA shell asset along
/// with a strictly monotonic anti-downgrade `epoch` (`>= 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PwaReleaseManifest {
    /// Semver or release identifier (e.g. `"0.1.0"`).
    pub version: String,
    /// Strictly monotonic anti-downgrade release epoch (`>= 1`).
    pub epoch: u64,
    /// Build timestamp in milliseconds since Unix epoch.
    pub built_at_ms: u64,
    /// 64-character lowercase hex Ed25519 release signing public key.
    pub release_pubkey_hex: String,
    /// Canonical relative asset path -> 64-character lowercase hex SHA-256 digest.
    pub files: BTreeMap<String, String>,
}

/// Detached Ed25519 signature over a [`PwaReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PwaReleaseSignature {
    /// 64-character lowercase hex Ed25519 release signing public key.
    pub release_pubkey_hex: String,
    /// 64-character lowercase hex SHA-256 digest of the canonical manifest bytes.
    pub manifest_sha256_hex: String,
    /// 128-character lowercase hex Ed25519 signature over
    /// `PWA_RELEASE_MANIFEST_DOMAIN || canonical_manifest_bytes`.
    pub signature_hex: String,
}

impl PwaReleaseManifest {
    /// Serialize the manifest into deterministic compact canonical JSON bytes.
    ///
    /// Because `files` is a [`BTreeMap`] and struct fields are serialized in declaration order,
    /// this representation is byte-identical across platforms and WASM.
    pub fn canonical_bytes(&self) -> CryptoResult<Vec<u8>> {
        validate_manifest_structure(self)?;
        serde_json::to_vec(self)
            .map_err(|err| CryptoError::InvalidEntry(format!("manifest serialize error: {err}")))
    }

    /// Build the exact domain-separated Ed25519 signing input
    /// (`"eps-pwa-release-manifest-v1\0" || canonical_manifest_bytes`).
    pub fn signing_input(&self) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        let canonical = self.canonical_bytes()?;
        let mut input = Vec::with_capacity(PWA_RELEASE_MANIFEST_DOMAIN.len() + canonical.len());
        input.extend_from_slice(PWA_RELEASE_MANIFEST_DOMAIN);
        input.extend_from_slice(&canonical);
        Ok((canonical, input))
    }
}

/// Validate that a relative PWA asset path is canonical, safe, and non-self-referential.
pub fn validate_pwa_asset_path(path: &str) -> CryptoResult<()> {
    if path.is_empty() || path.len() > MAX_PWA_ASSET_PATH_LEN {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid PWA asset path length: must be 1..={MAX_PWA_ASSET_PATH_LEN}"
        )));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') || path.contains("//") {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid PWA asset path '{path}': must be a clean relative path"
        )));
    }
    if path
        .chars()
        .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid PWA asset path '{path}': contains whitespace or control characters"
        )));
    }
    if path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid PWA asset path '{path}': path traversal segment rejected"
        )));
    }
    if path == "release-manifest.json" || path == "release-manifest.json.sig" {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid PWA asset path '{path}': manifest must not self-reference"
        )));
    }
    Ok(())
}

/// Validate all structural invariants of a [`PwaReleaseManifest`] fail-closed.
pub fn validate_manifest_structure(manifest: &PwaReleaseManifest) -> CryptoResult<()> {
    let ver = manifest.version.trim();
    if ver.is_empty()
        || ver != manifest.version
        || manifest.version.len() > MAX_PWA_RELEASE_VERSION_LEN
        || manifest
            .version
            .chars()
            .any(|c| c == '\0' || c.is_control())
    {
        return Err(CryptoError::InvalidEntry(
            "invalid release manifest version: must be 1..=64 trimmed non-control characters"
                .to_owned(),
        ));
    }
    if manifest.epoch < 1 {
        return Err(CryptoError::InvalidEntry(
            "invalid release manifest epoch: must be >= 1".to_owned(),
        ));
    }
    if !is_strict_64_lower_hex(&manifest.release_pubkey_hex) {
        return Err(CryptoError::InvalidEntry(
            "invalid release_pubkey_hex: expected 64 lowercase hex characters".to_owned(),
        ));
    }
    if manifest.files.len() > MAX_PWA_RELEASE_FILES {
        return Err(CryptoError::LimitExceeded(format!(
            "release manifest has {} files, exceeding maximum {MAX_PWA_RELEASE_FILES}",
            manifest.files.len()
        )));
    }
    for (path, digest) in &manifest.files {
        validate_pwa_asset_path(path)?;
        if !is_strict_64_lower_hex(digest) {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid SHA-256 digest for asset '{path}': expected 64 lowercase hex characters"
            )));
        }
    }
    for required in REQUIRED_PWA_RELEASE_FILES {
        if !manifest.files.contains_key(*required) {
            return Err(CryptoError::InvalidEntry(format!(
                "release manifest missing required PWA asset '{required}'"
            )));
        }
    }
    Ok(())
}

/// Sign a validated [`PwaReleaseManifest`] with the release Ed25519 signing keypair.
pub fn sign_pwa_release_manifest(
    manifest: &PwaReleaseManifest,
    keypair: &Ed25519KeyPair,
) -> CryptoResult<PwaReleaseSignature> {
    validate_manifest_structure(manifest)?;
    let keypair_pub = keypair.public_key_hex();
    if !constant_time_eq(
        manifest.release_pubkey_hex.as_bytes(),
        keypair_pub.as_bytes(),
    ) {
        return Err(CryptoError::InvalidInput(
            "manifest.release_pubkey_hex does not match signing Ed25519KeyPair public key"
                .to_owned(),
        ));
    }
    let (canonical, signing_input) = manifest.signing_input()?;
    let manifest_sha256_hex = sha256_hex(&canonical);
    let signature_hex = keypair.sign_bytes(&signing_input);
    Ok(PwaReleaseSignature {
        release_pubkey_hex: keypair_pub,
        manifest_sha256_hex,
        signature_hex,
    })
}

/// Strictly verify a [`PwaReleaseManifest`] and its [`PwaReleaseSignature`] fail-closed:
/// 1. Structural validity (version, `epoch >= 1`, all required PWA shell files, valid hex).
/// 2. Constant-time match of `expected_pubkey_hex` against both `manifest.release_pubkey_hex`
///    and `signature.release_pubkey_hex`.
/// 3. Strictly monotonic anti-downgrade check: `manifest.epoch >= min_epoch`.
/// 4. Constant-time match of `signature.manifest_sha256_hex == SHA-256(canonical_manifest_bytes)`.
/// 5. Strict Ed25519 signature verification over
///    `"eps-pwa-release-manifest-v1\0" || canonical_manifest_bytes`.
pub fn verify_pwa_release_manifest(
    manifest: &PwaReleaseManifest,
    signature: &PwaReleaseSignature,
    expected_pubkey_hex: &str,
    min_epoch: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<()> {
    validate_manifest_structure(manifest)?;

    if !is_strict_64_lower_hex(expected_pubkey_hex) {
        return Err(CryptoError::InvalidInput(
            "invalid expected_pubkey_hex: expected 64 lowercase hex characters".to_owned(),
        ));
    }
    if !is_strict_64_lower_hex(&signature.release_pubkey_hex) {
        return Err(CryptoError::InvalidEntry(
            "invalid signature.release_pubkey_hex: expected 64 lowercase hex characters".to_owned(),
        ));
    }
    if !is_strict_64_lower_hex(&signature.manifest_sha256_hex) {
        return Err(CryptoError::InvalidEntry(
            "invalid signature.manifest_sha256_hex: expected 64 lowercase hex characters"
                .to_owned(),
        ));
    }
    if !constant_time_eq(
        manifest.release_pubkey_hex.as_bytes(),
        expected_pubkey_hex.as_bytes(),
    ) || !constant_time_eq(
        signature.release_pubkey_hex.as_bytes(),
        expected_pubkey_hex.as_bytes(),
    ) {
        return Err(CryptoError::Unauthorized(
            "release manifest public key does not match pinned expected_pubkey_hex".to_owned(),
        ));
    }

    // Strictly monotonic anti-downgrade check.
    if manifest.epoch < min_epoch {
        return Err(CryptoError::Unauthorized(format!(
            "release manifest anti-downgrade rejection: epoch {} < pinned min_epoch {min_epoch}",
            manifest.epoch
        )));
    }

    let (canonical, signing_input) = manifest.signing_input()?;
    let actual_manifest_hash = sha256_hex(&canonical);
    if !constant_time_eq(
        actual_manifest_hash.as_bytes(),
        signature.manifest_sha256_hex.as_bytes(),
    ) {
        return Err(CryptoError::Unauthorized(
            "release signature manifest_sha256_hex does not match canonical manifest bytes"
                .to_owned(),
        ));
    }

    if !verifier.verify(
        expected_pubkey_hex,
        &signing_input,
        &signature.signature_hex,
    ) {
        return Err(CryptoError::Unauthorized(
            "release manifest failed strict Ed25519 signature verification".to_owned(),
        ));
    }

    Ok(())
}

/// Normalize a request or file path (accepting an optional single leading `/` and mapping `"/"`
/// to `"index.html"`) and verify the asset's SHA-256 digest against `manifest.files` in
/// constant time.
pub fn verify_asset_digest(
    manifest: &PwaReleaseManifest,
    asset_path: &str,
    bytes: &[u8],
) -> CryptoResult<()> {
    let canonical_path = if asset_path == "/" {
        "index.html"
    } else {
        asset_path.strip_prefix('/').unwrap_or(asset_path)
    };
    validate_pwa_asset_path(canonical_path)?;

    let expected_digest = manifest.files.get(canonical_path).ok_or_else(|| {
        CryptoError::NotFound(format!(
            "PWA asset '{canonical_path}' is not listed in signed release manifest"
        ))
    })?;
    if !is_strict_64_lower_hex(expected_digest) {
        return Err(CryptoError::InvalidEntry(format!(
            "manifest digest for '{canonical_path}' is not 64 lowercase hex characters"
        )));
    }
    let actual_digest = sha256_hex(bytes);
    if !constant_time_eq(actual_digest.as_bytes(), expected_digest.as_bytes()) {
        return Err(CryptoError::Unauthorized(format!(
            "PWA asset '{canonical_path}' SHA-256 digest mismatch"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Ed25519Verifier;

    fn sample_assets() -> BTreeMap<&'static str, Vec<u8>> {
        BTreeMap::from([
            ("index.html", b"<!doctype html><html></html>".to_vec()),
            ("app.js", b"\"use strict\"; console.log('eps');".to_vec()),
            ("style.css", b"body { margin: 0; }".to_vec()),
            ("epsilon_web_ui.wasm", b"\0asm\x01\x00\x00\x00".to_vec()),
            ("manifest.webmanifest", b"{\"name\":\"epsilon\"}".to_vec()),
            ("sw.js", b"\"use strict\";".to_vec()),
        ])
    }

    fn build_manifest(
        kp: &Ed25519KeyPair,
        epoch: u64,
    ) -> (PwaReleaseManifest, BTreeMap<&'static str, Vec<u8>>) {
        let assets = sample_assets();
        let files = assets
            .iter()
            .map(|(k, v)| ((*k).to_owned(), sha256_hex(v)))
            .collect();
        let manifest = PwaReleaseManifest {
            version: "0.1.0".to_owned(),
            epoch,
            built_at_ms: 1_735_000_000_000,
            release_pubkey_hex: kp.public_key_hex(),
            files,
        };
        (manifest, assets)
    }

    #[test]
    fn sign_verify_roundtrip_and_asset_digest_verification() {
        let kp = Ed25519KeyPair::from_secret_bytes(&[0x42; 32]);
        let (manifest, assets) = build_manifest(&kp, 3);
        let sig = sign_pwa_release_manifest(&manifest, &kp).expect("sign manifest");

        verify_pwa_release_manifest(&manifest, &sig, &kp.public_key_hex(), 1, &Ed25519Verifier)
            .expect("verify epoch 3 >= min 1");
        verify_pwa_release_manifest(&manifest, &sig, &kp.public_key_hex(), 3, &Ed25519Verifier)
            .expect("verify epoch 3 >= min 3");

        for (path, bytes) in &assets {
            verify_asset_digest(&manifest, path, bytes).expect("exact asset digest");
            verify_asset_digest(&manifest, &format!("/{path}"), bytes)
                .expect("leading-slash asset digest");
        }
        verify_asset_digest(&manifest, "/", &assets["index.html"])
            .expect("root maps to index.html");
    }

    #[test]
    fn rejects_downgrade_tampering_wrong_key_and_missing_required_file() {
        let kp = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
        let other = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
        let (manifest, assets) = build_manifest(&kp, 5);
        let sig = sign_pwa_release_manifest(&manifest, &kp).expect("sign manifest");

        // Anti-downgrade rollback rejection
        let err =
            verify_pwa_release_manifest(&manifest, &sig, &kp.public_key_hex(), 6, &Ed25519Verifier)
                .expect_err("rollback MUST fail closed");
        assert!(matches!(err, CryptoError::Unauthorized(_)));

        // Wrong expected pubkey rejection
        assert!(
            verify_pwa_release_manifest(
                &manifest,
                &sig,
                &other.public_key_hex(),
                1,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Forged signature rejection
        let mut bad_sig = sig.clone();
        bad_sig.signature_hex = "00".repeat(64);
        assert!(
            verify_pwa_release_manifest(
                &manifest,
                &bad_sig,
                &kp.public_key_hex(),
                1,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Mutated manifest after signing
        let mut tampered_manifest = manifest.clone();
        tampered_manifest.version = "0.1.1".to_owned();
        assert!(
            verify_pwa_release_manifest(
                &tampered_manifest,
                &sig,
                &kp.public_key_hex(),
                1,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Tampered asset bytes
        let mut bad_js = assets["app.js"].clone();
        bad_js.push(b'!');
        assert!(verify_asset_digest(&manifest, "app.js", &bad_js).is_err());

        // Unlisted asset
        assert!(verify_asset_digest(&manifest, "evil.js", b"alert(1)").is_err());

        // Path traversal rejected
        assert!(verify_asset_digest(&manifest, "../app.js", &assets["app.js"]).is_err());

        // Missing required file rejected
        let mut incomplete = manifest.clone();
        incomplete.files.remove("sw.js");
        assert!(sign_pwa_release_manifest(&incomplete, &kp).is_err());

        // Epoch 0 rejected
        let mut zero_epoch = manifest.clone();
        zero_epoch.epoch = 0;
        assert!(sign_pwa_release_manifest(&zero_epoch, &kp).is_err());
    }
}
