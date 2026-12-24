//! X25519 Diffie-Hellman keypairs over `curve25519-dalek` [`MontgomeryPoint`] (`PR-08`).
//!
//! Pure, WASM-clean, `#[forbid(unsafe_code)]`, constant-time all-zero low-order shared secret
//! rejection via [`subtle::ConstantTimeEq`], and automatic secret zeroization on drop.

#![forbid(unsafe_code)]

use std::fmt;

use curve25519_dalek::montgomery::MontgomeryPoint;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, CryptoResult};

/// Byte length of an X25519 secret or public key (RFC 7748).
pub const X25519_KEY_LEN: usize = 32;

/// X25519 static or ephemeral keypair used for Noise_IK handshakes and epoch key wrapping.
#[derive(Clone)]
pub struct X25519KeyPair {
    secret: Zeroizing<[u8; X25519_KEY_LEN]>,
    public: [u8; X25519_KEY_LEN],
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
    /// Generate a fresh X25519 keypair from an explicit RNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate(rng: &mut impl rand::RngCore) -> Self {
        let mut raw = [0u8; X25519_KEY_LEN];
        rng.fill_bytes(&mut raw);
        let kp = Self::from_secret_bytes(raw);
        raw.zeroize();
        kp
    }

    /// Construct an X25519 keypair deterministically from 32 secret bytes (clamped per RFC 7748
    /// during scalar multiplication).
    pub fn from_secret_bytes(mut secret: [u8; X25519_KEY_LEN]) -> Self {
        let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
        let kp = Self {
            secret: Zeroizing::new(secret),
            public,
        };
        secret.zeroize();
        kp
    }

    /// Borrow the 32-byte secret key material.
    pub fn secret_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.secret
    }

    /// Return the 32-byte Montgomery u-coordinate public key.
    pub fn public_key_bytes(&self) -> [u8; X25519_KEY_LEN] {
        self.public
    }

    /// Return the 64-character lowercase hex encoding of the public key.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public)
    }

    /// Perform X25519 Diffie-Hellman (RFC 7748), failing closed in constant time if the
    /// peer public key is a low-order point producing the all-zero shared secret.
    pub fn diffie_hellman(
        &self,
        peer_public: &[u8; X25519_KEY_LEN],
    ) -> CryptoResult<Zeroizing<[u8; X25519_KEY_LEN]>> {
        let shared = Zeroizing::new(
            MontgomeryPoint(*peer_public)
                .mul_clamped(*self.secret)
                .to_bytes(),
        );
        if bool::from(shared.ct_eq(&[0u8; X25519_KEY_LEN])) {
            return Err(CryptoError::Crypto(
                "X25519 low-order peer public key produced all-zero shared secret".to_owned(),
            ));
        }
        Ok(shared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_32(hex_str: &str) -> [u8; 32] {
        let raw = hex::decode(hex_str).expect("valid hex");
        raw.try_into().expect("32 bytes")
    }

    #[test]
    fn rfc7748_section_6_1_test_vector() {
        let alice_sk =
            decode_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_sk = decode_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

        let alice = X25519KeyPair::from_secret_bytes(alice_sk);
        let bob = X25519KeyPair::from_secret_bytes(bob_sk);

        assert_eq!(
            alice.public_key_hex(),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            bob.public_key_hex(),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        assert_eq!(alice.secret_bytes(), &alice_sk);

        let expected_shared =
            decode_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        let shared_ab = alice
            .diffie_hellman(&bob.public_key_bytes())
            .expect("alice dh");
        let shared_ba = bob
            .diffie_hellman(&alice.public_key_bytes())
            .expect("bob dh");
        assert_eq!(*shared_ab, expected_shared);
        assert_eq!(*shared_ba, expected_shared);
    }

    #[test]
    fn rejects_low_order_points_fail_closed() {
        let kp = X25519KeyPair::from_secret_bytes([0x42; 32]);
        // Known low-order Curve25519 u-coordinates (order 1, 2, 4, 8).
        let low_order_points = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for hex_pt in low_order_points {
            let pt = decode_32(hex_pt);
            assert!(
                kp.diffie_hellman(&pt).is_err(),
                "low-order point {hex_pt} must fail closed"
            );
        }
    }

    #[test]
    fn debug_redacts_secret_material() {
        let secret = [0xAB; 32];
        let kp = X25519KeyPair::from_secret_bytes(secret);
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&hex::encode(secret)));
    }
}
