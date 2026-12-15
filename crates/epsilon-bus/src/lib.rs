//! Real `iroh 1.7.0` QUIC [`BusTransport`], Ed25519 swarm CA cryptography,
//! ChaCha20-Poly1305 AEAD zero-knowledge rendezvous cipher, and generic open-source
//! zero-knowledge hosted rendezvous server/client (`[D39]`–`[D43]`, `[D49]`–`[D52]`,
//! `[D59]`, ADR 0016, ADR 0021).

pub mod authz;
pub mod crypto;
pub mod error;
pub mod iroh_transport;
pub mod primitives;
pub mod rendezvous;
pub mod traits;

pub use authz::{
    AuthorizedNode, JoinCertAuthorizer, MeshNodeAuthorizer, MultiScopeAuthorizer,
    issue_delegated_ephemeral_cert, issue_join_cert, issue_root_node_cert,
};
pub use crypto::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    ChaCha20Poly1305Cipher, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519KeyPair,
    Ed25519Verifier, SwarmKey,
};
pub use error::{BusError, BusResult};
pub use iroh_transport::{
    DEFAULT_FRAME_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_CONCURRENT_STREAMS,
    DEFAULT_MAX_INBOX_FRAMES, EPSILON_BUS_ALPN, IrohBusConfig, IrohBusTransport, KeySource,
    MAX_ALPN_LEN, MAX_FRAME_BYTES, MAX_HANDSHAKE_BYTES, RelayConfig, validate_http_relay_url,
};
pub use primitives::{
    constant_time_eq, decode_base64, encode_base64, hash_swarm_id, open_rendezvous_envelope,
    seal_rendezvous_envelope, sha256, sha256_hex,
};
pub use rendezvous::{
    DEFAULT_CLIENT_CONNECT_TIMEOUT, DEFAULT_CLIENT_MAX_RESPONSE_BYTES,
    DEFAULT_CLIENT_REQUEST_TIMEOUT, DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    DEFAULT_MAX_ENVELOPES_PER_SWARM, DEFAULT_MAX_PEERS_PER_SWARM, DEFAULT_MAX_POLL_RESPONSE_BYTES,
    DEFAULT_MAX_SWARMS, DEFAULT_SERVER_REQUEST_TIMEOUT, EnvelopePollResponse, HealthResponse,
    MAX_ENVELOPE_CIPHERTEXT_BYTES, MAX_PEER_ADDR_LEN, MAX_PEER_ANNOUNCEMENT_TTL_MS,
    MAX_PEER_DIRECT_ADDRS, MAX_RENDEZVOUS_BODY_BYTES, PeerAnnouncement, PeerDirectoryResponse,
    PostEnvelopeResponse, RendezvousClient, RendezvousClientConfig, RendezvousServer,
    RendezvousServerConfig, SequencedRendezvousEnvelope, validate_swarm_id_hash,
};
pub use traits::{
    BusClock, BusTransport, Clock, EnvelopeCipher, SignatureSigner, SignatureVerifier,
};
