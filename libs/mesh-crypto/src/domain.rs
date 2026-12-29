//! Configurable cryptographic domain separation tags ([`ProtocolDomain`]).
//!
//! [`ProtocolDomain::EPSILON_DEFAULT`] preserves byte-for-byte wire and signing
//! parity with Epsilon's existing protocol vectors, while external consumers can
//! construct a custom [`ProtocolDomain`] to cryptographically isolate keys, MACs,
//! challenges, URIs, and signatures across independent deployments.

use mesh_wire::{
    DEFAULT_CONTACT_CARD_DOMAIN, DEFAULT_CONTACT_WRITE_DOMAIN, DEFAULT_NODE_CERT_DOMAIN,
    DEFAULT_OFFLINE_NOTE_DOMAIN, PAIRING_URI_V3_PREFIX,
};

/// Copyable collection of domain separation tags used across all `mesh-crypto`
/// subsystems (`noise_ik`, `pairing`, `spake2`, `webauthn`, `authz`, `rendezvous_v2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolDomain {
    // --- Noise_IK authenticated handshake signing domains ---
    pub noise_c2s_sig_domain: &'static [u8],
    pub noise_s2c_sig_domain: &'static [u8],

    // --- Ephemeral v3 pairing URI / SAS / HMAC domains ---
    pub pair_v3_uri_prefix: &'static str,
    pub pair_v3_sas_domain: &'static [u8],
    pub pair_v3_joiner_mac_domain: &'static [u8],
    pub pair_v3_host_mac_domain: &'static [u8],

    // --- SPAKE2-Ristretto255 PAKE & key-confirmation domains ---
    pub spake2_m_seed: &'static [u8],
    pub spake2_n_seed: &'static [u8],
    pub spake2_pw_domain: &'static [u8],
    pub spake2_tt_domain: &'static [u8],
    pub spake2_sk_domain: &'static [u8],
    pub spake2_hc_domain: &'static [u8],
    pub spake2_jc_domain: &'static [u8],
    pub spake2_sas_domain: &'static [u8],
    pub spake2_scalar_rehash_domain: &'static [u8],
    pub pair_id_domain: &'static [u8],
    pub pair_confirm_aad_domain: &'static [u8],

    // --- WebAuthn hardware approval challenge domain ---
    pub webauthn_challenge_domain: &'static [u8],

    // --- Delegated Ed25519 node certificate signing domain ---
    pub node_cert_domain: &'static [u8],

    // --- Rendezvous `/v2` slot / mailbox / AEAD / signing domains ---
    pub contact_slot_domain: &'static [u8],
    pub contact_aead_domain: &'static [u8],
    pub slot_auth_domain: &'static [u8],
    pub note_mailbox_domain: &'static [u8],
    pub note_aead_domain: &'static [u8],
    pub contact_aad_domain: &'static [u8],
    pub note_aad_domain: &'static [u8],
    pub contact_card_domain: &'static [u8],
    pub contact_write_domain: &'static [u8],
    pub offline_note_domain: &'static [u8],
}

impl ProtocolDomain {
    /// Default Epsilon protocol domain separators — byte-for-byte identical to
    /// historical `epsilon-crypto` wire and cryptographic vectors.
    pub const EPSILON_DEFAULT: Self = Self {
        // noise_ik
        noise_c2s_sig_domain: b"eps-noise-ik-c2s-v1\0",
        noise_s2c_sig_domain: b"eps-noise-ik-s2c-v1\0",

        // pairing v3
        pair_v3_uri_prefix: PAIRING_URI_V3_PREFIX,
        pair_v3_sas_domain: b"epsilon.pair.v3.sas\0",
        pair_v3_joiner_mac_domain: b"epsilon.pair.v3.joiner-mac\0",
        pair_v3_host_mac_domain: b"epsilon.pair.v3.host-mac\0",

        // spake2
        spake2_m_seed: b"eps-spake2-v1-M",
        spake2_n_seed: b"eps-spake2-v1-N",
        spake2_pw_domain: b"eps-spake2-v1-pw",
        spake2_tt_domain: b"eps-spake2-v1-tt",
        spake2_sk_domain: b"eps-spake2-v1-sk",
        spake2_hc_domain: b"eps-spake2-v1-hc",
        spake2_jc_domain: b"eps-spake2-v1-jc",
        spake2_sas_domain: b"eps-spake2-v1-sas",
        spake2_scalar_rehash_domain: b"eps-spake2-v1-scalar-rehash",
        pair_id_domain: b"eps-pair-id-v1",
        pair_confirm_aad_domain: b"eps-pair-confirm-v1",

        // webauthn
        webauthn_challenge_domain: b"eps-webauthn-approval-v1\0",

        // cert
        node_cert_domain: DEFAULT_NODE_CERT_DOMAIN,

        // rendezvous_v2
        contact_slot_domain: b"epsilon.rendezvous.v2.contact_slot\0",
        contact_aead_domain: b"epsilon.rendezvous.v2.contact_aead\0",
        slot_auth_domain: b"epsilon.rendezvous.v2.slot_auth\0",
        note_mailbox_domain: b"epsilon.rendezvous.v2.note_mailbox\0",
        note_aead_domain: b"epsilon.rendezvous.v2.note_aead\0",
        contact_aad_domain: b"epsilon.rendezvous.v2.contact_aad\0",
        note_aad_domain: b"epsilon.rendezvous.v2.note_aad\0",
        contact_card_domain: DEFAULT_CONTACT_CARD_DOMAIN,
        contact_write_domain: DEFAULT_CONTACT_WRITE_DOMAIN,
        offline_note_domain: DEFAULT_OFFLINE_NOTE_DOMAIN,
    };
}

impl Default for ProtocolDomain {
    fn default() -> Self {
        Self::EPSILON_DEFAULT
    }
}
