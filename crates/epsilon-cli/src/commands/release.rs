//! Signed PWA release manifest creation and verification (`epsilon release sign-pwa` /
//! `epsilon release verify-pwa`, `PR-08`, ADR 0027).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use epsilon_crypto::{
    ED25519_KEY_LEN, Ed25519KeyPair, Ed25519Verifier, OPTIONAL_PWA_RELEASE_FILES,
    PwaReleaseManifest, PwaReleaseSignature, REQUIRED_PWA_RELEASE_FILES, Zeroize, sha256_hex,
    sign_pwa_release_manifest, verify_asset_digest, verify_pwa_release_manifest,
};
use serde_json::json;

use super::{CliError, CliResult, ReleaseArgs, ReleaseCommands, print_json};

const MAX_RELEASE_KEY_FILE_BYTES: usize = 4096;
const MAX_RELEASE_MANIFEST_FILE_BYTES: usize = 1024 * 1024;
const MAX_RELEASE_ASSET_BYTES: usize = 32 * 1024 * 1024;

pub(super) fn run_release_command(args: ReleaseArgs) -> CliResult<()> {
    match args.command {
        ReleaseCommands::SignPwa {
            dir,
            key,
            version,
            epoch,
            out_dir,
            json: json_out,
        } => run_sign_pwa(&dir, &key, &version, epoch, out_dir.as_deref(), json_out),
        ReleaseCommands::VerifyPwa {
            dir,
            pubkey,
            min_epoch,
            json: json_out,
        } => run_verify_pwa(&dir, &pubkey, min_epoch, json_out),
    }
}

fn load_ed25519_keypair(key_path: &Path) -> CliResult<Ed25519KeyPair> {
    let meta = fs::metadata(key_path).map_err(|e| {
        CliError::Usage(format!(
            "cannot stat Ed25519 key file '{}': {e}",
            key_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "Ed25519 key path '{}' is not a regular file",
            key_path.display()
        )));
    }
    if meta.len() as usize > MAX_RELEASE_KEY_FILE_BYTES {
        return Err(CliError::Usage(format!(
            "Ed25519 key file '{}' exceeds maximum allowed size ({MAX_RELEASE_KEY_FILE_BYTES} bytes)",
            key_path.display()
        )));
    }

    let mut raw = fs::read(key_path)?;
    let res = parse_ed25519_key_bytes(&raw);
    raw.zeroize();
    res
}

fn parse_ed25519_key_bytes(raw: &[u8]) -> CliResult<Ed25519KeyPair> {
    if raw.len() == ED25519_KEY_LEN {
        let mut seed = [0u8; ED25519_KEY_LEN];
        seed.copy_from_slice(raw);
        let kp = Ed25519KeyPair::from_secret_bytes(&seed);
        seed.zeroize();
        return Ok(kp);
    }

    let text = std::str::from_utf8(raw).map_err(|_| {
        CliError::Usage(
            "Ed25519 key file must be 32 raw bytes, 64-character hex, or JSON with secret_key_hex"
                .to_owned(),
        )
    })?;
    let trimmed = text.trim();

    if trimmed.starts_with('{') {
        let parsed: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| CliError::Usage(format!("invalid JSON Ed25519 key file: {e}")))?;
        let hex_val = parsed
            .get("secret_key_hex")
            .or_else(|| parsed.get("private_key_hex"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                CliError::Usage(
                    "JSON Ed25519 key file must contain 'secret_key_hex' or 'private_key_hex'"
                        .to_owned(),
                )
            })?;
        let mut lowered = hex_val.trim().to_ascii_lowercase();
        let kp = Ed25519KeyPair::from_secret_hex(&lowered)
            .map_err(|e| CliError::Usage(format!("invalid Ed25519 key hex: {e}")))?;
        lowered.zeroize();
        return Ok(kp);
    }

    let mut lowered = trimmed.to_ascii_lowercase();
    let kp = Ed25519KeyPair::from_secret_hex(&lowered)
        .map_err(|e| CliError::Usage(format!("invalid Ed25519 key hex: {e}")))?;
    lowered.zeroize();
    Ok(kp)
}

fn read_verified_asset(canonical_root: &Path, rel_path: &str) -> CliResult<Vec<u8>> {
    let candidate = canonical_root.join(rel_path);
    let canonical = fs::canonicalize(&candidate).map_err(|e| {
        CliError::Usage(format!(
            "PWA asset '{rel_path}' cannot be resolved under '{}': {e}",
            canonical_root.display()
        ))
    })?;
    if !canonical.starts_with(canonical_root) {
        return Err(CliError::Usage(format!(
            "PWA asset '{rel_path}' escapes root directory '{}'",
            canonical_root.display()
        )));
    }
    let meta = fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "PWA asset '{rel_path}' is not a regular file"
        )));
    }
    if meta.len() as usize > MAX_RELEASE_ASSET_BYTES {
        return Err(CliError::Usage(format!(
            "PWA asset '{rel_path}' exceeds maximum allowed size ({MAX_RELEASE_ASSET_BYTES} bytes)"
        )));
    }
    Ok(fs::read(&canonical)?)
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> CliResult<()> {
    let parent = target.parent().ok_or_else(|| {
        CliError::Usage(format!(
            "cannot determine parent directory for '{}'",
            target.display()
        ))
    })?;
    fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("release");
    let tmp_path: PathBuf = parent.join(format!(".{file_name}.{pid}.tmp"));
    let mut file = fs::File::create(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, target)?;
    Ok(())
}

fn run_sign_pwa(
    dir: &Path,
    key_path: &Path,
    version: &str,
    epoch: u64,
    out_dir: Option<&Path>,
    json_out: bool,
) -> CliResult<()> {
    if epoch < 1 {
        return Err(CliError::Usage(
            "--epoch must be >= 1 (strictly monotonic anti-downgrade counter)".to_owned(),
        ));
    }
    let canonical_root = fs::canonicalize(dir).map_err(|e| {
        CliError::Usage(format!(
            "PWA directory '{}' cannot be resolved: {e}",
            dir.display()
        ))
    })?;
    if !fs::metadata(&canonical_root)?.is_dir() {
        return Err(CliError::Usage(format!(
            "PWA path '{}' is not a directory",
            canonical_root.display()
        )));
    }

    let keypair = load_ed25519_keypair(key_path)?;
    let mut files = BTreeMap::new();

    for &rel in REQUIRED_PWA_RELEASE_FILES {
        let bytes = read_verified_asset(&canonical_root, rel)?;
        files.insert(rel.to_owned(), sha256_hex(&bytes));
    }

    for &rel in OPTIONAL_PWA_RELEASE_FILES {
        let candidate = canonical_root.join(rel);
        if candidate.exists() {
            let bytes = read_verified_asset(&canonical_root, rel)?;
            files.insert(rel.to_owned(), sha256_hex(&bytes));
        }
    }

    let built_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let manifest = PwaReleaseManifest {
        version: version.trim().to_owned(),
        epoch,
        built_at_ms,
        release_pubkey_hex: keypair.public_key_hex(),
        files,
    };

    let canonical_manifest_bytes = manifest
        .canonical_bytes()
        .map_err(|e| CliError::Usage(format!("invalid release manifest: {e}")))?;
    let signature = sign_pwa_release_manifest(&manifest, &keypair)
        .map_err(|e| CliError::Usage(format!("failed to sign release manifest: {e}")))?;
    let sig_bytes = serde_json::to_vec(&signature)?;

    let dest_dir = out_dir.unwrap_or(&canonical_root);
    fs::create_dir_all(dest_dir)?;
    let manifest_path = dest_dir.join("release-manifest.json");
    let sig_path = dest_dir.join("release-manifest.json.sig");

    write_file_atomic(&manifest_path, &canonical_manifest_bytes)?;
    write_file_atomic(&sig_path, &sig_bytes)?;

    if json_out {
        print_json(&json!({
            "ok": true,
            "version": manifest.version,
            "epoch": manifest.epoch,
            "release_pubkey_hex": manifest.release_pubkey_hex,
            "manifest_sha256_hex": signature.manifest_sha256_hex,
            "files_count": manifest.files.len(),
            "manifest_path": manifest_path.display().to_string(),
            "signature_path": sig_path.display().to_string(),
        }))?;
    } else {
        println!(
            "Signed PWA release v{} (epoch {}, {} files) -> {}",
            manifest.version,
            manifest.epoch,
            manifest.files.len(),
            manifest_path.display()
        );
        println!("Release pubkey: {}", manifest.release_pubkey_hex);
        println!("Signature:      {}", sig_path.display());
    }
    Ok(())
}

fn run_verify_pwa(dir: &Path, pubkey_hex: &str, min_epoch: u64, json_out: bool) -> CliResult<()> {
    let canonical_root = fs::canonicalize(dir).map_err(|e| {
        CliError::Usage(format!(
            "PWA directory '{}' cannot be resolved: {e}",
            dir.display()
        ))
    })?;
    if !fs::metadata(&canonical_root)?.is_dir() {
        return Err(CliError::Usage(format!(
            "PWA path '{}' is not a directory",
            canonical_root.display()
        )));
    }

    let manifest_path = canonical_root.join("release-manifest.json");
    let sig_path = canonical_root.join("release-manifest.json.sig");

    let manifest_meta = fs::metadata(&manifest_path).map_err(|e| {
        CliError::Usage(format!(
            "missing release-manifest.json in '{}': {e}",
            canonical_root.display()
        ))
    })?;
    if !manifest_meta.is_file() || manifest_meta.len() as usize > MAX_RELEASE_MANIFEST_FILE_BYTES {
        return Err(CliError::Usage(
            "release-manifest.json is not a bounded regular file".to_owned(),
        ));
    }
    let sig_meta = fs::metadata(&sig_path).map_err(|e| {
        CliError::Usage(format!(
            "missing release-manifest.json.sig in '{}': {e}",
            canonical_root.display()
        ))
    })?;
    if !sig_meta.is_file() || sig_meta.len() as usize > MAX_RELEASE_MANIFEST_FILE_BYTES {
        return Err(CliError::Usage(
            "release-manifest.json.sig is not a bounded regular file".to_owned(),
        ));
    }

    let manifest_bytes = fs::read(&manifest_path)?;
    let sig_bytes = fs::read(&sig_path)?;

    let manifest: PwaReleaseManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| CliError::Usage(format!("invalid release-manifest.json: {e}")))?;
    let signature: PwaReleaseSignature = serde_json::from_slice(&sig_bytes)
        .map_err(|e| CliError::Usage(format!("invalid release-manifest.json.sig: {e}")))?;

    let canonical_bytes = manifest
        .canonical_bytes()
        .map_err(|e| CliError::Usage(format!("manifest canonicalization failed: {e}")))?;
    if manifest_bytes != canonical_bytes {
        return Err(CliError::Usage(
            "release-manifest.json is not in exact canonical byte form".to_owned(),
        ));
    }

    let expected_pubkey = pubkey_hex.trim().to_ascii_lowercase();
    verify_pwa_release_manifest(
        &manifest,
        &signature,
        &expected_pubkey,
        min_epoch,
        &Ed25519Verifier,
    )
    .map_err(|e| CliError::Usage(format!("PWA release manifest verification failed: {e}")))?;

    for rel_path in manifest.files.keys() {
        let bytes = read_verified_asset(&canonical_root, rel_path)?;
        verify_asset_digest(&manifest, rel_path, &bytes).map_err(|e| {
            CliError::Usage(format!(
                "PWA asset digest verification failed for '{rel_path}': {e}"
            ))
        })?;
    }

    if json_out {
        print_json(&json!({
            "ok": true,
            "verified": true,
            "version": manifest.version,
            "epoch": manifest.epoch,
            "min_epoch": min_epoch,
            "release_pubkey_hex": manifest.release_pubkey_hex,
            "files_verified": manifest.files.len(),
        }))?;
    } else {
        println!(
            "Verified PWA release v{} (epoch {}, {} files checked) against pubkey {}",
            manifest.version,
            manifest.epoch,
            manifest.files.len(),
            manifest.release_pubkey_hex
        );
    }
    Ok(())
}
