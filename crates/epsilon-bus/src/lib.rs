//! Real `iroh 1.7.0` QUIC [`BusTransport`], OS key-file / `iroh` key adapters over
//! `epsilon-crypto`, and generic open-source zero-knowledge hosted rendezvous server/client
//! (`[D39]`–`[D43]`, `[D49]`–`[D52]`, `[D59]`, `[D85]`, ADR 0016, ADR 0021).

pub mod crypto;
pub mod iroh_transport;
pub mod rendezvous;

pub use crypto::Ed25519KeyPairExt;
pub use epsilon_crypto::Clock as BusClock;
pub use epsilon_crypto::{
    AuthorizedNode, BusTransport, CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN,
    CHACHA20_POLY1305_TAG_LEN, ChaCha20Poly1305Cipher, Clock, CryptoError as BusError,
    CryptoResult as BusResult, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519KeyPair,
    Ed25519Verifier, EnvelopeCipher, JoinCertAuthorizer, MeshNodeAuthorizer, MultiScopeAuthorizer,
    SignatureSigner, SignatureVerifier, SwarmKey, canonical_join_cert_payload,
    canonical_node_cert_payload, constant_time_eq, decode_base64, encode_base64, hash_swarm_id,
    issue_delegated_ephemeral_cert, issue_join_cert, issue_node_cert, issue_root_node_cert,
    open_rendezvous_envelope, rendezvous_aad, seal_rendezvous_envelope, sha256, sha256_hex,
    verify_join_cert, verify_node_cert,
};
pub use epsilon_proto::{
    EPSILON_RPC_ALPN, RPC_PROTOCOL_VERSION_CURRENT, RPC_PROTOCOL_VERSION_MIN, TransportPath,
};
pub use iroh_transport::{
    DEFAULT_FRAME_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_CONCURRENT_STREAMS,
    DEFAULT_MAX_INBOX_FRAMES, DEFAULT_MAX_RPC_STREAMS, EPSILON_BUS_ALPN, InboundRpcStream,
    IrohBusConfig, IrohBusTransport, KeySource, MAX_ALPN_LEN, MAX_FRAME_BYTES, MAX_HANDSHAKE_BYTES,
    NegotiatedRpcStreamMeta, OutboundRpcStream, PeerConnectionTelemetry, RelayConfig,
    RpcStreamHello, RpcStreamWelcome, inspect_connection_telemetry,
    perform_rpc_stream_client_handshake, perform_rpc_stream_server_handshake,
    validate_http_relay_url,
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
