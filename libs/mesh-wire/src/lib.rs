//! Pure deterministic mesh wire primitives: peer identity, node certificates,
//! WebAuthn records/assertions, ephemeral v3 pairing frames, zero-knowledge
//! rendezvous contact cards & offline notes, and newline-delimited JSON-RPC.
//!
//! This crate enforces `#![forbid(unsafe_code)]`, compile-time determinism
//! lints (`BTreeMap`/`BTreeSet` only, zero wall-clock or thread RNG calls),
//! and zero OS/network I/O so it compiles cleanly on both native targets and
//! `wasm32-unknown-unknown`.

#![forbid(unsafe_code)]

pub mod cert;
pub mod identity;
pub mod pairing;
pub mod rendezvous;
pub mod route_mux;
pub mod rpc;

pub use cert::{
    DEFAULT_NODE_CERT_DOMAIN, MeshInviteToken, NodeCertClaims, NodeTrustTier, PeerRecord,
    SignedNodeCert, WebAuthnApprovalAssertion, WebAuthnCredentialRecord,
};
pub use identity::{
    DEFAULT_PEER_ENDPOINT_DOMAIN, MAX_NODE_LABEL_LEN, MAX_PEER_ID_LEN, MESH_INVITE_TOKEN_VERSION,
    MeshErrorKind, NodeCapabilities, NodeHealthState, PeerId, RPC_PROTOCOL_VERSION_CURRENT,
    RPC_PROTOCOL_VERSION_MIN, SignedPeerEndpointRecord, TransportLayer, TransportPath,
    TunnelOpenResponse,
};
pub use pairing::{
    DEFAULT_PAIR_V3_TTL_MS, MAX_PAIR_V3_FRAME_BYTES, MAX_PAIR_V3_HINT_LEN,
    MAX_PAIR_V3_PENDING_SESSIONS, MAX_PAIR_V3_TTL_MS, MAX_PAIR_V3_URI_BYTES, PAIR_V3_MAC_BYTES,
    PAIR_V3_NONCE_BYTES, PAIR_V3_SECRET_BYTES, PAIR_V3_SESSION_ID_BYTES, PAIRING_URI_V1_PREFIX,
    PAIRING_URI_V2_PREFIX, PAIRING_URI_V3_PREFIX, PAIRING_V3_VERSION, PairV3Completion,
    PairV3HostChallengeAck, PairV3IssuedBundle, PairV3JoinRequest, PairV3Payload,
    PairV3SessionState, PairV3SessionStatus, RedactedPairingUri, is_strict_lower_hex,
    reject_if_pairing_uri_v1, validate_pair_direct_addr, validate_pair_node_label,
    validate_pair_relay_hint,
};
pub use rendezvous::{
    ContactCard, DEFAULT_CONTACT_CARD_DOMAIN, DEFAULT_CONTACT_WRITE_DOMAIN,
    DEFAULT_OFFLINE_NOTE_DOMAIN, MAX_CONTACT_BODY_BYTES, MAX_CONTACT_CARD_TTL_MS,
    MAX_CONTACT_CIPHERTEXT_BYTES, MAX_CONTACT_CLOCK_SKEW_MS, MAX_CONTACT_DIRECT_ADDRS,
    MAX_OFFLINE_NOTE_BODY_BYTES, MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES,
    MAX_OFFLINE_NOTE_PLAINTEXT_BYTES, MAX_OFFLINE_NOTE_TTL_MS, MAX_OFFLINE_NOTES_PER_MAILBOX,
    MAX_OFFLINE_NOTES_POLL_RESPONSE_BYTES, OfflineNote, OfflineNoteBody, OpaqueNotePayload,
    RENDEZVOUS_V2_VERSION, SealedContactCard, SealedOfflineNote, SequencedOfflineNote,
    decode_sealed_aead_parts, decode_strict_base64, is_strict_64_lower_hex,
    is_strict_128_lower_hex, sha256_bytes, validate_bounded_text, validate_contact_relay_url,
    validate_direct_socket_addr, validate_id, validate_no_ws_token, write_len_prefixed_str,
    write_opt_str, write_opt_u64,
};
pub use route_mux::{
    DEFAULT_MIGRATING_GRACE_MS, IdempotentRpcIntent, MAX_IDEMPOTENT_RPCS, MAX_IN_FLIGHT_RPCS,
    MAX_SCOPE_WATERMARKS, MuxUiState, NoiseRouteMux, RouteKind, RouteTransitionOutcome,
    ScopeWatermark, is_strict_128_bit_hex,
};
pub use rpc::{RpcError, RpcId, RpcOutcome, RpcRequest, RpcResponse};
