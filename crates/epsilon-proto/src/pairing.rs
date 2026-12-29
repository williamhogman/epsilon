//! Backwards-compatible re-exports of [`mesh_wire::pairing`] specialized to
//! [`crate::project::ProjectSlug`].

pub use mesh_wire::pairing::{
    DEFAULT_PAIR_V3_TTL_MS, MAX_PAIR_V3_FRAME_BYTES, MAX_PAIR_V3_HINT_LEN,
    MAX_PAIR_V3_PENDING_SESSIONS, MAX_PAIR_V3_TTL_MS, MAX_PAIR_V3_URI_BYTES, PAIR_V3_MAC_BYTES,
    PAIR_V3_NONCE_BYTES, PAIR_V3_SECRET_BYTES, PAIR_V3_SESSION_ID_BYTES, PAIRING_URI_V1_PREFIX,
    PAIRING_URI_V2_PREFIX, PAIRING_URI_V3_PREFIX, PAIRING_V3_VERSION, PairV3HostChallengeAck,
    PairV3JoinRequest, PairV3Payload, PairV3SessionState, PairV3SessionStatus, RedactedPairingUri,
    is_strict_lower_hex, reject_if_pairing_uri_v1, validate_pair_direct_addr,
    validate_pair_node_label, validate_pair_relay_hint,
};

use crate::project::ProjectSlug;

/// Signed enrollment bundle specialized to [`ProjectSlug`] certificate scopes.
pub type PairV3IssuedBundle = mesh_wire::PairV3IssuedBundle<ProjectSlug>;

/// Final v3 pairing completion frame specialized to [`ProjectSlug`] certificate scopes.
pub type PairV3Completion = mesh_wire::PairV3Completion<ProjectSlug>;
