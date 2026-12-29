//! Ephemeral `/epsilon/pair/1` (`epsilon-pair://v3#`) cryptographic primitives and
//! session state machine re-exported from [`mesh_crypto::pairing`] and specialized
//! to Epsilon [`ProjectSlug`] certificate scopes.

use epsilon_proto::ProjectSlug;

pub use mesh_crypto::pairing::{
    MAX_PAIR_V3_FAILED_ATTEMPTS, compute_host_proof_mac, compute_host_proof_mac_with_domain,
    compute_joiner_proof_mac, compute_joiner_proof_mac_with_domain, decode_pair_v3_secret,
    derive_pair_v3_sas, derive_pair_v3_sas_with_domain, format_pairing_uri_v3,
    format_pairing_uri_v3_with_domain, format_sas_display, normalize_rendezvous_v2_url,
    parse_pairing_uri_v3, parse_pairing_uri_v3_with_domain, verify_host_proof_mac_ct,
    verify_host_proof_mac_ct_with_domain, verify_joiner_proof_mac_ct,
    verify_joiner_proof_mac_ct_with_domain, verify_sas_code_ct,
};

/// Parameters for opening a new ephemeral v3 pairing session on an Epsilon host.
pub type PairV3SessionConfig = mesh_crypto::pairing::PairV3SessionConfig<ProjectSlug>;

/// Outcome of owner SAS confirmation via [`PairV3SessionManager::confirm_sas`].
pub type PairV3ConfirmOutcome = mesh_crypto::pairing::PairV3ConfirmOutcome<ProjectSlug>;

/// Fail-closed state machine tracking short-lived, single-use ephemeral v3 pairing sessions.
pub type PairV3SessionManager = mesh_crypto::pairing::PairV3SessionManager<ProjectSlug>;
