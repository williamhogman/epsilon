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
    Ed25519Verifier, EnvelopeCipher, JoinCertAuthorizer, MeshNodeAuthorizer, MeshRendezvousKey,
    MultiScopeAuthorizer, PairV3ConfirmOutcome, PairV3SessionConfig, PairV3SessionManager,
    SignatureSigner, SignatureVerifier, SwarmKey, Zeroize, Zeroizing, canonical_join_cert_payload,
    canonical_node_cert_payload, compute_host_proof_mac, compute_joiner_proof_mac,
    constant_time_eq, contact_card_aad, decode_base64, decode_pair_v3_secret,
    derive_contact_aead_key, derive_contact_slot_id, derive_contact_slot_writer_seed,
    derive_note_aead_key, derive_note_mailbox_id, derive_pair_v3_sas, encode_base64,
    format_pairing_uri_v3, format_sas_display, hash_swarm_id, issue_delegated_ephemeral_cert,
    issue_join_cert, issue_node_cert, issue_root_node_cert, normalize_rendezvous_v2_url,
    offline_note_aad, open_and_verify_contact_card, open_and_verify_offline_note,
    open_rendezvous_envelope, parse_pairing_uri_v3, rendezvous_aad, seal_contact_card,
    seal_offline_note, seal_rendezvous_envelope, sha256, sha256_hex, sign_contact_card,
    sign_offline_note, verify_host_proof_mac_ct, verify_join_cert, verify_joiner_proof_mac_ct,
    verify_node_cert, verify_sas_code_ct, verify_sealed_contact_write_signature,
};
pub use epsilon_proto::{
    ALPN_RPC_STREAM, EPSILON_PAIR_ALPN, EPSILON_RPC_ALPN, RPC_PROTOCOL_VERSION_CURRENT,
    RPC_PROTOCOL_VERSION_MIN, TransportPath,
};
pub use iroh_transport::{
    ActiveAlpnKind, AuthenticatedInboundFrame, AuthenticatedRpcStream, DEFAULT_FRAME_TIMEOUT,
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_MAX_ENDPOINT_OBSERVATIONS,
    DEFAULT_MAX_INBOX_FRAMES, DEFAULT_MAX_RPC_STREAMS, DEFAULT_NODE_CAPABILITIES,
    DEFAULT_POOLED_LIVENESS_TIMEOUT, EPSILON_BUS_ALPN, InboundPairStream, InboundRpcStream,
    IrohBusConfig, IrohBusTransport, KeySource, LocalEndpointSnapshot, MAX_ALPN_LEN,
    MAX_CAPABILITIES, MAX_CAPABILITY_LEN, MAX_CONCURRENT_PAIR_CONNECTIONS, MAX_DAEMON_VERSION_LEN,
    MAX_DIRECT_ADDRS, MAX_FRAME_BYTES, MAX_HANDSHAKE_BYTES, NegotiatedRpcStreamMeta,
    OutboundRpcStream, PairRecvStream, PairSendStream, PeerConnectionTelemetry,
    PeerEndpointObserved, PeerTransportTelemetry, RelayConfig, RpcStreamHello, RpcStreamWelcome,
    dial_pair_stream_ephemeral, inspect_connection_telemetry, perform_rpc_stream_client_handshake,
    perform_rpc_stream_server_handshake, validate_http_relay_url,
};
pub use rendezvous::{
    ContactCardGetResponse, DEFAULT_CLIENT_CONNECT_TIMEOUT, DEFAULT_CLIENT_MAX_RESPONSE_BYTES,
    DEFAULT_CLIENT_REQUEST_TIMEOUT, DEFAULT_MAX_CONCURRENT_CONNECTIONS, DEFAULT_MAX_CONTACT_SLOTS,
    DEFAULT_MAX_ENVELOPES_PER_SWARM, DEFAULT_MAX_NOTE_MAILBOXES, DEFAULT_MAX_PEERS_PER_SWARM,
    DEFAULT_MAX_POLL_RESPONSE_BYTES, DEFAULT_MAX_SWARMS, DEFAULT_SERVER_REQUEST_TIMEOUT,
    EnvelopePollResponse, HealthResponse, HealthV2Response, MAX_ENVELOPE_CIPHERTEXT_BYTES,
    MAX_OFFLINE_NOTE_APPROVAL_JSON_BYTES, MAX_OFFLINE_NOTE_ID_BYTES,
    MAX_OFFLINE_NOTE_SUMMARY_BYTES, MAX_PEER_ADDR_LEN, MAX_PEER_ANNOUNCEMENT_TTL_MS,
    MAX_PEER_DIRECT_ADDRS, MAX_RENDEZVOUS_BODY_BYTES, OfflineNote, OfflineNotesPollResponse,
    PeerAnnouncement, PeerDirectoryResponse, PostEnvelopeResponse, PostOfflineNoteResponse,
    RendezvousClient, RendezvousClientConfig, SequencedRendezvousEnvelope, SignedOfflineNote,
    mesh_contact_bucket_hash, mesh_offline_inbox_bucket_hash, open_contact_card_v1,
    open_offline_note_v1, seal_contact_card_v1, seal_offline_note_v1, sign_contact_card_v1,
    validate_contact_slot_id, validate_note_mailbox_id, validate_swarm_id_hash,
};
#[cfg(feature = "server")]
pub use rendezvous::{RendezvousServer, RendezvousServerConfig};
