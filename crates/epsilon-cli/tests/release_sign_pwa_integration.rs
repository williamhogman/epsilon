//! Integration tests for `epsilon release sign-pwa` and `epsilon release verify-pwa`
//! (Phase 3 Pillar 1: Signed Release Manifests + Anti-Downgrade).

use std::fs;
use std::path::Path;
use std::process::Command;

use epsilon_crypto::Ed25519KeyPair;
use tempfile::TempDir;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

fn populate_pwa_dir(dir: &Path) {
    fs::create_dir_all(dir.join("icons")).expect("mkdir icons");
    fs::write(
        dir.join("index.html"),
        b"<!doctype html><html><body>epsilon</body></html>",
    )
    .unwrap();
    fs::write(
        dir.join("app.js"),
        b"\"use strict\"; console.log('epsilon');",
    )
    .unwrap();
    fs::write(dir.join("style.css"), b"body { color: #fff; }").unwrap();
    fs::write(dir.join("epsilon_web_ui.wasm"), b"\0asm\x01\x00\x00\x00").unwrap();
    fs::write(
        dir.join("manifest.webmanifest"),
        b"{\"name\":\"epsilon\",\"display\":\"standalone\"}",
    )
    .unwrap();
    fs::write(
        dir.join("sw.js"),
        b"\"use strict\"; self.addEventListener('fetch',()=>{});",
    )
    .unwrap();
    fs::write(dir.join("icons/icon-192.png"), b"\x89PNG\r\n\x1a\nfake192").unwrap();
}

#[test]
fn release_sign_and_verify_pwa_roundtrip_and_adversarial_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let pwa_dir = tmp.path().join("pwa");
    populate_pwa_dir(&pwa_dir);

    let keypair = Ed25519KeyPair::from_secret_bytes(&[0x5A; 32]);
    let other_keypair = Ed25519KeyPair::from_secret_bytes(&[0x9B; 32]);
    let key_path = tmp.path().join("release.key");
    fs::write(&key_path, format!("{}\n", "5a".repeat(32))).expect("write key");

    // 1. Sign PWA release at epoch 4
    let sign_out = Command::new(epsilon_bin())
        .args([
            "release",
            "sign-pwa",
            "--dir",
            pwa_dir.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--version",
            "0.3.0",
            "--epoch",
            "4",
            "--json",
        ])
        .output()
        .expect("run sign-pwa");
    assert!(
        sign_out.status.success(),
        "sign-pwa failed: stderr={}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let sign_json: serde_json::Value =
        serde_json::from_slice(&sign_out.stdout).expect("parse sign-pwa json");
    assert_eq!(sign_json["ok"], true);
    assert_eq!(sign_json["version"], "0.3.0");
    assert_eq!(sign_json["epoch"], 4);
    assert_eq!(sign_json["release_pubkey_hex"], keypair.public_key_hex());
    assert!(pwa_dir.join("release-manifest.json").is_file());
    assert!(pwa_dir.join("release-manifest.json.sig").is_file());

    // 2. Verify PWA release passes for min-epoch 1 and min-epoch 4
    for min_epoch in ["1", "4"] {
        let verify_out = Command::new(epsilon_bin())
            .args([
                "release",
                "verify-pwa",
                "--dir",
                pwa_dir.to_str().unwrap(),
                "--pubkey",
                &keypair.public_key_hex(),
                "--min-epoch",
                min_epoch,
                "--json",
            ])
            .output()
            .expect("run verify-pwa");
        assert!(
            verify_out.status.success(),
            "verify-pwa min_epoch={min_epoch} failed: stderr={}",
            String::from_utf8_lossy(&verify_out.stderr)
        );
        let verify_json: serde_json::Value =
            serde_json::from_slice(&verify_out.stdout).expect("parse verify-pwa json");
        assert_eq!(verify_json["verified"], true);
        assert_eq!(verify_json["epoch"], 4);
        assert_eq!(verify_json["files_verified"], 7);
    }

    // 3. Monotonic anti-downgrade rollback (epoch 4 < min-epoch 5) -> FAIL CLOSED!
    let downgrade_out = Command::new(epsilon_bin())
        .args([
            "release",
            "verify-pwa",
            "--dir",
            pwa_dir.to_str().unwrap(),
            "--pubkey",
            &keypair.public_key_hex(),
            "--min-epoch",
            "5",
        ])
        .output()
        .expect("run downgrade verify-pwa");
    assert!(
        !downgrade_out.status.success(),
        "epoch rollback (4 < 5) MUST fail closed"
    );

    // 4. Wrong expected pubkey -> FAIL CLOSED!
    let wrong_key_out = Command::new(epsilon_bin())
        .args([
            "release",
            "verify-pwa",
            "--dir",
            pwa_dir.to_str().unwrap(),
            "--pubkey",
            &other_keypair.public_key_hex(),
        ])
        .output()
        .expect("run wrong-key verify-pwa");
    assert!(
        !wrong_key_out.status.success(),
        "wrong release pubkey MUST fail closed"
    );

    // 5. Tampered asset bytes -> FAIL CLOSED!
    let orig_app_js = fs::read(pwa_dir.join("app.js")).unwrap();
    fs::write(pwa_dir.join("app.js"), b"alert('pwned');").unwrap();
    let tampered_out = Command::new(epsilon_bin())
        .args([
            "release",
            "verify-pwa",
            "--dir",
            pwa_dir.to_str().unwrap(),
            "--pubkey",
            &keypair.public_key_hex(),
        ])
        .output()
        .expect("run tampered verify-pwa");
    assert!(
        !tampered_out.status.success(),
        "tampered app.js digest MUST fail closed"
    );
    fs::write(pwa_dir.join("app.js"), orig_app_js).unwrap();

    // 6. Forged signature -> FAIL CLOSED!
    let sig_path = pwa_dir.join("release-manifest.json.sig");
    let mut sig_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&sig_path).unwrap()).unwrap();
    sig_val["signature_hex"] = serde_json::Value::String("00".repeat(64));
    fs::write(&sig_path, serde_json::to_vec(&sig_val).unwrap()).unwrap();
    let forged_sig_out = Command::new(epsilon_bin())
        .args([
            "release",
            "verify-pwa",
            "--dir",
            pwa_dir.to_str().unwrap(),
            "--pubkey",
            &keypair.public_key_hex(),
        ])
        .output()
        .expect("run forged-sig verify-pwa");
    assert!(
        !forged_sig_out.status.success(),
        "forged Ed25519 signature MUST fail closed"
    );
}
