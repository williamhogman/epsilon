#ifndef EPSILON_MOBILE_FFI_H
#define EPSILON_MOBILE_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Opaque handle for the mobile companion cryptographic and projection client.
 *
 * Ownership & lifecycle:
 * - Created by `epsilon_mobile_client_create_generated` or
 *   `epsilon_mobile_client_create_from_seed_hex`.
 * - Must be destroyed exactly once with `epsilon_mobile_handle_free`.
 * - Destroying the handle zeroizes the in-memory Ed25519 private signing key
 *   and any configured symmetric swarm key / pairing bundle.
 *
 * Thread safety:
 * - `EpsilonMobileClient` is internally synchronized (`Send + Sync`) and safe
 *   to share concurrently across threads or Swift async tasks / actors.
 * - Callers must ensure `epsilon_mobile_handle_free` does not race with any
 *   in-flight call using the same handle.
 *
 * Return convention & memory management:
 * - Every `char *`-returning function returns a freshly heap-allocated,
 *   NUL-terminated UTF-8 JSON envelope string:
 *     - Success: `{"ok":true,"data":<T>}`
 *     - Error:   `{"ok":false,"error":{"code":"<snake_case>","message":"<safe>"}}`
 * - Callers MUST free returned strings with `epsilon_mobile_string_free`,
 *   EXCEPT strings returned by `epsilon_mobile_client_export_seed_hex`, which
 *   MUST be freed with `epsilon_mobile_secret_string_free` (volatile-zeroized
 *   in place prior to deallocation).
 * - Passing NULL for any pointer argument fails closed with a JSON error
 *   envelope (or acts as a safe no-op for `*_free` functions).
 * - Rust panics are caught at every FFI boundary and never unwind across C ABI.
 */
typedef struct EpsilonMobileClient EpsilonMobileClient;

/* --------------------------------------------------------------------------
 * Identity & Keychain Lifecycle
 * -------------------------------------------------------------------------- */

/**
 * Generate a fresh Ed25519 owner identity using the OS CSPRNG.
 *
 * On success, writes a non-NULL handle into `*out_handle` and returns:
 * `{"ok":true,"data":{"owner_public_key_hex":"...","owner_peer_id":"...","short_fingerprint":"..."}}`.
 * On error (e.g., `out_handle == NULL`), sets `*out_handle = NULL` if non-NULL
 * and returns a JSON error envelope.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_create_generated(EpsilonMobileClient **out_handle);

/**
 * Construct a client from an existing 64-character lowercase hex Ed25519 seed.
 *
 * Fails closed on NULL pointers, oversized input (>128 bytes), non-UTF-8, or
 * non-64-lowercase-hex input without echoing `seed_hex`.
 * On success, writes a non-NULL handle into `*out_handle` and returns the same
 * owner identity metadata as `epsilon_mobile_client_create_generated`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_create_from_seed_hex(
    const char *seed_hex,
    EpsilonMobileClient **out_handle
);

/**
 * Export the client's 64-character lowercase hex Ed25519 private seed for
 * immediate secure storage (e.g., iOS Keychain).
 *
 * Returns `{"ok":true,"data":{"seed_hex":"<64 lower hex>"}}`.
 *
 * SECURITY: Free return value ONLY with `epsilon_mobile_secret_string_free`.
 */
char *epsilon_mobile_client_export_seed_hex(const EpsilonMobileClient *handle);

/**
 * Return the client's public owner identity metadata without exposing secrets:
 * `{"ok":true,"data":{"owner_public_key_hex":"...","owner_peer_id":"...","short_fingerprint":"..."}}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_owner_identity(const EpsilonMobileClient *handle);

/**
 * Destroy an `EpsilonMobileClient` handle, zeroizing all held key material.
 * NULL-safe.
 */
void epsilon_mobile_handle_free(EpsilonMobileClient *handle);

/**
 * Free a non-secret owned JSON string returned by this library. NULL-safe.
 */
void epsilon_mobile_string_free(char *ptr);

/**
 * Volatile-zeroize every byte in place and free an owned secret JSON string
 * returned by `epsilon_mobile_client_export_seed_hex`. NULL-safe.
 */
void epsilon_mobile_secret_string_free(char *ptr);

/* --------------------------------------------------------------------------
 * #fragment-Only Zero-Knowledge Pairing
 * -------------------------------------------------------------------------- */

/**
 * Parse and validate an `epsilon-pair://v1#...` pairing URI without mutating
 * any client state.
 *
 * Rejects secrets in `?query`, non-HTTPS remote URLs (loopback HTTP allowed),
 * and malformed/uppercase keys. Returns SAFE preview metadata only (never
 * echoes `swarm_key_hex`):
 * `{version, rendezvous_url, rendezvous_host, swarm_id, swarm_id_hash, target_peer_id, target_short_fingerprint}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_parse_pairing_uri(const char *uri);

/**
 * Parse an `epsilon-pair://v1#...` pairing URI, derive the symmetric swarm key
 * and `swarm_id_hash`, store them in `handle`, and return SAFE pairing metadata
 * (never echoing `swarm_key_hex`).
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_configure_pairing(
    EpsilonMobileClient *handle,
    const char *uri
);

/**
 * Return SAFE pairing metadata currently stored in `handle`, or
 * `{"ok":true,"data":null}` when unpaired.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_pairing_info(const EpsilonMobileClient *handle);

/**
 * Clear and zeroize any pairing state stored in `handle`.
 * Returns `{"ok":true,"data":{"cleared":true}}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_clear_pairing(EpsilonMobileClient *handle);

/* --------------------------------------------------------------------------
 * Zero-Knowledge ChaCha20-Poly1305 AEAD Rendezvous Codec
 * -------------------------------------------------------------------------- */

/**
 * Validate `message_json` as a `MobileRendezvousMessage` and encrypt it into a
 * zero-knowledge `RendezvousEnvelope` using the paired symmetric swarm key,
 * authenticated AAD, and a fresh CSPRNG 12-byte nonce.
 *
 * Returns `{"ok":true,"data":<RendezvousEnvelope>}`.
 * Fails closed if `handle` is unpaired.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_seal_envelope(
    const EpsilonMobileClient *handle,
    const char *message_json,
    uint64_t created_at_ms
);

/**
 * Verify `swarm_id_hash` (constant-time) and decrypt a `RendezvousEnvelope`
 * JSON payload using the paired symmetric swarm key.
 *
 * Fails closed on wrong `swarm_id_hash`, AEAD authentication failure, tampered
 * ciphertext/AAD, or invalid decrypted `MobileRendezvousMessage`.
 * Returns `{"ok":true,"data":<MobileRendezvousMessage>}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_open_envelope(
    const EpsilonMobileClient *handle,
    const char *envelope_json
);

/* --------------------------------------------------------------------------
 * Owner-Signed Mobile Approvals
 * -------------------------------------------------------------------------- */

/**
 * Validate and sign a mobile Attention Inbox approval decision with the
 * client's Ed25519 owner key, double-checking the signature before returning.
 *
 * Input JSON:
 * `{approval_id, dispatch_id, payload_sha256_hex, target_peer_id, decision, reason?, issued_at_ms, expires_at_ms}`
 *
 * Returns:
 * `{"ok":true,"data":{"decision":<SignedMobileApprovalDecision>,"message":<MobileRendezvousMessage::ApprovalDecision>}}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_client_sign_approval(
    const EpsilonMobileClient *handle,
    const char *request_json
);

/**
 * Strictly verify a `SignedMobileApprovalDecision` JSON payload against
 * `expected_owner_pubkey_hex` (64 lowercase hex) and `now_ms`.
 *
 * Returns `{"ok":true,"data":{"valid":true}}` on success or an error envelope
 * on any structural, expiry, key-mismatch, or Ed25519 signature failure.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_verify_approval(
    const char *decision_json,
    const char *expected_owner_pubkey_hex,
    uint64_t now_ms
);

/* --------------------------------------------------------------------------
 * Pure Deterministic Mobile Projections
 * -------------------------------------------------------------------------- */

/**
 * Project Attention Inbox JSON — either a direct canonical
 * `epsilon_proto::InboxProjectionSnapshot` (wrapped under `"projection"` or at
 * the top level) or PR-02 fallback `{cards?, open_cards?, approvals?,
 * triage_ops?, items?, decisions?, alerts?}` — into the canonical 5-tier
 * unblock-oldest-first mobile inbox view:
 * `{open_count, approval_count, question_count, tier_counts, pruned_count,
 *   generated_at_ms, revision, cursor?, items: [...]}`.
 *
 * Deterministically prunes beyond 256 projected items by evicting oldest
 * resolved/expired items first (hard DoS cap: 4096 raw entries).
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_parse_inbox_snapshot(
    const char *raw_json,
    uint64_t now_ms
);

/**
 * Construct and validate a `CardResponsePayload`, daemon-compatible
 * `card.respond` (or cross-node `inbox.respond` when `peer_id` is provided)
 * `RpcRequest`, and `MobileRendezvousMessage::RpcRequest`.
 *
 * Input JSON:
 * `{request_id?, swarm_id?, peer_id?, card_id, actor?, delegated_by?, choice_ids?, text?, action?, approved?, next_state?, data_json?}`
 *
 * Returns `{"ok":true,"data":{"payload":...,"rpc_request":...,"message":...}}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_build_card_response_payload(const char *request_json);

/**
 * Construct and validate a durable snooze/unsnooze `CardTriageOp`,
 * daemon-compatible `inbox.triage` `RpcRequest`, and
 * `MobileRendezvousMessage::RpcRequest`.
 *
 * Input JSON:
 * `{request_id?, card_id, snoozed_until_ms?, wake_on_activity?, actor?, peer_id?, updated_at_ms?}`
 * (omit `snoozed_until_ms` or pass `null` to unsnooze; `wake_on_activity`
 * defaults to `true`; `actor` defaults to `"user"`).
 *
 * Returns `{"ok":true,"data":{"op":...,"rpc_request":...,"message":...}}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_build_inbox_triage_request(const char *request_json);

/**
 * Project raw mesh/projects/swarms/board JSON into a calm Swarm Pulse view
 * containing zero raw 64-character hex PeerIds in display fields.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_parse_swarm_pulse_snapshot(const char *raw_json);

/**
 * Project raw Chief-of-Staff conversation entries `{messages: [...], active_status?: "..."}`.
 *
 * When `include_trace` is `false`, hides raw tool calls/stdout/stderr,
 * thinking blocks, and internal system wake-ups, collapsing them into a subtle
 * `activity_pill`. When `include_trace` is `true`, attaches bounded trace
 * entries per turn for opt-in inspection.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_parse_cos_messages(
    const char *raw_json,
    bool include_trace
);

/**
 * Build a crisp, bounded `user_agent.prompt` `RpcRequest` and
 * `MobileRendezvousMessage::RpcRequest` for 1-tap "Discuss Card with CoS".
 *
 * Input JSON:
 * `{request_id?, card_id, card_title, card_kind, swarm_id?, project_slug?, user_note?, wait?}`
 *
 * Returns `{"ok":true,"data":{"prompt":"...","rpc_request":...,"message":...}}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_build_cos_card_handoff_request(const char *request_json);

#ifdef __cplusplus
}
#endif

#endif /* EPSILON_MOBILE_FFI_H */
