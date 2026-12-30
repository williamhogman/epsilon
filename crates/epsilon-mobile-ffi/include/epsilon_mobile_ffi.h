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

/* --------------------------------------------------------------------------
 * Embedded `iroh 1.7` Personal Mesh Peer & Thin `/v2` Rendezvous
 * -------------------------------------------------------------------------- */

/**
 * Opaque handle for the embedded client-only `iroh 1.7` QUIC `/epsilon/rpc/1`
 * Personal Mesh peer + thin `/v2` Rendezvous client.
 *
 * Ownership & lifecycle:
 * - Created by `epsilon_mobile_mesh_create`.
 * - Must be destroyed exactly once with `epsilon_mobile_mesh_handle_free`.
 * - `epsilon_mobile_mesh_handle_free` stops active streams, closes the
 *   `iroh::Endpoint`, shuts down the owned Tokio runtime, and joins the
 *   callback dispatcher thread BEFORE returning — guaranteeing zero callbacks
 *   can ever fire on `callback_ctx` after free completes.
 * - All `char *` return values MUST be freed with `epsilon_mobile_string_free`.
 */
typedef struct EpsilonMeshClient EpsilonMeshClient;

/**
 * Serial background event callback invoked by `EpsilonMeshClient`.
 *
 * `event_json` is a temporary NUL-terminated UTF-8 JSON string valid only for
 * the duration of the callback invocation (tagged with `"type"`:
 * `"connection_state"`, `"daemon_event"`, `"peer_endpoints_updated"`, or
 * `"offline_notes_drained"`).
 */
typedef void (*EpsilonMeshEventCallback)(void *ctx, const char *event_json);

/**
 * Create an embedded `iroh 1.7` Personal Mesh peer client.
 *
 * `config_json` supports:
 * `{seed_hex?, relay_mode? ("public"|"local"|"https://..."),
 *   stage1_timeout_ms?, stage2_timeout_ms?, stage3_timeout_ms?,
 *   handshake_timeout_ms?, suspend_drain_timeout_ms?}`.
 *
 * Any `seed_hex` passed in `config_json` is volatile-zeroized immediately after
 * parsing. `callback` may be NULL.
 *
 * Returns `{"ok":true,"data":{"owner_identity":{"peer_id":"...","public_key_hex":"...","short_fingerprint":"..."}}}`.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_create(
    const char *config_json,
    EpsilonMeshEventCallback callback,
    void *callback_ctx,
    EpsilonMeshClient **out_handle
);

/**
 * Parse and validate a `#fragment`-only `epsilon-pair://v2#<base64url>` pairing
 * URI, returning SAFE preview metadata WITHOUT echoing `rendezvous_key_hex`.
 *
 * Strictly rejects `?query` parameters, non-`epsilon-pair://v2` prefixes,
 * invalid/expired/wrong-tier certs, and malformed rendezvous URLs/keys.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_parse_pairing_uri_v2(const char *uri);

/**
 * Parse and validate a `#fragment`-only `epsilon-pair://v3#<base64url>` 1-way
 * ephemeral pairing URI fail-closed, returning SAFE preview metadata
 * (`host_peer_id`, `node_label`, `session_id`, `direct_addrs`, `relay_url`,
 * `expires_at_ms`) WITHOUT echoing `ephemeral_secret` or the raw URI.
 *
 * Strictly rejects `epsilon-pair://v1`, `?query` parameters, malformed
 * base64url, and invalid host/session/secret fields.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_parse_pairing_uri_v3(const char *uri);

/**
 * Execute a 1-way ephemeral v3 pairing handshake over `/epsilon/pair/1`
 * (`ALPN_PAIR_V1`) using `handle`'s client identity and `iroh` transport.
 *
 * Verifies the host's QUIC Ed25519 identity, mutual HMAC-SHA256 proof MACs,
 * derives the 6-digit SAS code, awaits host owner confirmation up to
 * `timeout_ms` (0 uses default 120,000 ms, clamped to 1,000..=300,000 ms),
 * cryptographically verifies the issued `SignedNodeCert` and host `SignedNodeCert`,
 * and returns `{host_peer_id, sas_code, mesh_ca_public_key_hex, issued_cert,
 * host_peer, rendezvous_url, rendezvous_key_hex}` JSON.
 *
 * `device_label` may be NULL or an optional non-empty label for this device.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_pair_v3_join(
    EpsilonMeshClient *handle,
    const char *uri,
    const char *device_label,
    uint64_t timeout_ms
);

/**
 * Fail-closed validate and activate Keychain-backed `MeshOwnerCredentialsV2`
 * JSON (verifying Root CA signature, `OwnerDevice` depth-0 cert bound to the
 * local `owner_peer_id`, non-expiry, every `known_peers[i].cert`, and
 * Rendezvous URL/key).
 *
 * Returns `MeshIdentitySummary` JSON.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_apply_credentials(
    EpsilonMeshClient *handle,
    const char *creds_json
);

/**
 * Idempotently bind a fresh client-only `iroh::Endpoint`
 * (`PortmapperConfig::Disabled`) and mark the mesh client running.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_resume(EpsilonMeshClient *handle);

/**
 * Drain in-flight RPCs (bounded timeout), cancel active streams while
 * preserving `last_seen_seq` cursors, and cleanly close and drop the
 * `iroh::Endpoint` (zero leaked UDP FDs).
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_suspend(EpsilonMeshClient *handle);

/**
 * Inform the active `iroh::Endpoint` of a network interface change (e.g.
 * `NWPathMonitor` Wi-Fi <-> Cellular handoff).
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_notify_network_change(EpsilonMeshClient *handle);

/**
 * Execute the 4-stage dial cascade for `peer_id` (warm reuse -> direct+cached
 * relay -> Rendezvous `/v2` `ContactCard` -> pure relay fallback) and negotiate
 * a mutually authenticated `/epsilon/rpc/1` QUIC stream.
 *
 * Returns `PeerConnectionInfo` JSON.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_connect_peer(
    EpsilonMeshClient *handle,
    const char *peer_id
);

/**
 * Cleanly disconnect an active `/epsilon/rpc/1` stream to `peer_id` while
 * preserving `last_seen_seq`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_disconnect_peer(
    EpsilonMeshClient *handle,
    const char *peer_id
);

/**
 * Execute a correlated JSON-RPC call over `peer_id`'s active `/epsilon/rpc/1`
 * stream (`timeout_ms == 0` uses default 30000ms).
 *
 * Returns `{"ok":true,"data":<result>}` or structured error envelope
 * `{"ok":false,"error":{"code":"...","message":"...","rpc_code":...,"data":...}}`
 * preserving daemon `RpcError` faithfully.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_rpc_call(
    EpsilonMeshClient *handle,
    const char *peer_id,
    const char *method,
    const char *params_json,
    uint64_t timeout_ms
);

/**
 * Subscribe to sequenced daemon events on `peer_id` over `/epsilon/rpc/1`.
 *
 * `after_seq < 0` means `None` (automatically reusing preserved `last_seen_seq`
 * if present for lossless reconnect replay); `after_seq >= 0` means
 * `Some((uint64_t)after_seq)`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_subscribe_events(
    EpsilonMeshClient *handle,
    const char *peer_id,
    const char *scope_json,
    int64_t after_seq
);

/**
 * Stop forwarding live `daemon_event` callbacks for `peer_id` while preserving
 * `last_seen_seq`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_unsubscribe_events(
    EpsilonMeshClient *handle,
    const char *peer_id
);

/**
 * Return live connection status, `transport_path`, `rtt_ms`, `active_addr`,
 * and `last_seen_seq` for `peer_id`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_peer_telemetry(
    const EpsilonMeshClient *handle,
    const char *peer_id
);

/**
 * Fetch, decrypt, verify (Ed25519 + expiry + monotonic epoch), and apply a
 * peer's `/v2` `ContactCard` from Rendezvous.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_refresh_contact_card(
    EpsilonMeshClient *handle,
    const char *peer_id
);

/**
 * Sign, AEAD-seal, and post a `/v2` `OfflineNote` to `target_peer_id`'s opaque
 * Rendezvous mailbox (`payload_json` must be a valid `OfflineNotePayload`).
 *
 * Returns `{"ok":true,"data":{"seq":...,"note_id":"..."}}`.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_send_offline_note(
    EpsilonMeshClient *handle,
    const char *target_peer_id,
    const char *payload_json,
    uint64_t ttl_ms
);

/**
 * Poll, open, and individually verify `/v2` `OfflineNote`s addressed to this
 * device's opaque Rendezvous mailbox (`after_seq`), isolating malformed/forged/
 * expired notes per note.
 *
 * Returns `{"ok":true,"data":{"notes":[...],"next_seq":...,"rejected_count":...}}`.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_drain_offline_notes(
    EpsilonMeshClient *handle,
    uint64_t after_seq
);

/**
 * Sign and self-verify an owner Attention Inbox approval decision (`[D70]`)
 * using the mesh client's Ed25519 owner key.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_mobile_mesh_sign_approval(
    const EpsilonMeshClient *handle,
    const char *request_json
);

/* --------------------------------------------------------------------------
 * Unified Pure-Rust Logical UI Model (`epsilon-ui-model`, ADR 0025)
 * -------------------------------------------------------------------------- */

/**
 * Opaque handle for the unified pure-Rust logical UI state machine shared
 * across Web, macOS, iOS, and TUI (`crates/epsilon-ui-model`).
 *
 * Ownership & lifecycle:
 * - Created by `epsilon_ui_create`.
 * - Destroyed exactly once with `epsilon_ui_free` (NULL-safe).
 * - Internally guarded by `Arc<Mutex<...>>`, so sharing it between the UI
 *   thread and attached background transports (`EpsilonLocalDaemonClient` /
 *   `EpsilonMeshClient`) is memory-safe regardless of free order.
 * - All `char *` return values follow the uniform JSON envelope contract
 *   (`{"ok":true,"data":...}` / `{"ok":false,"error":...}`) and MUST be freed
 *   with `epsilon_mobile_string_free`.
 */
typedef struct EpsilonUiModel EpsilonUiModel;

/**
 * Flat binary header describing one coalesced 60fps streaming delta chunk
 * inside `EpsilonHotPatchSlice`.
 *
 * `kind` discriminant values:
 *   1 = AssistantText
 *   2 = AssistantThought
 *   3 = BashStdout
 *   4 = BashStderr
 *   5 = ResetDraft
 *   6 = IuiPatch
 *
 * `target_off`/`target_len` and `chunk_off`/`chunk_len` are UTF-8 byte ranges
 * inside `EpsilonHotPatchSlice::utf8_arena`.
 */
typedef struct {
    uint32_t kind;
    uint32_t target_off;
    uint32_t target_len;
    uint32_t chunk_off;
    uint32_t chunk_len;
    uint64_t seq;
} EpsilonHotPatchHeader;

/**
 * Zero-JSON flat binary slice returned by `epsilon_ui_drain_hot_patches`.
 *
 * Lifetime:
 * - `headers` and `utf8_arena` borrow buffers owned by `handle` and remain
 *   valid until the next `epsilon_ui_drain_hot_patches(handle)` call or
 *   `epsilon_ui_free(handle)`.
 * - Background transport `apply_wire` calls never mutate these drained buffers.
 * - When `header_count == 0`, `headers` is NULL; when `utf8_arena_len == 0`,
 *   `utf8_arena` is NULL.
 */
typedef struct {
    const EpsilonHotPatchHeader *headers;
    size_t                       header_count;
    const uint8_t               *utf8_arena;
    size_t                       utf8_arena_len;
} EpsilonHotPatchSlice;

/**
 * Serial UI update callback invoked whenever an attached transport feeds
 * inbound `ServerFrame`s or `ConnectionChanged` events into an `EpsilonUiModel`.
 *
 * - `dirty_mask`: Bitwise OR of coalesced `DirtySections` bits modified since
 *   the previous callback invocation.
 * - `effects_json`: Temporary NUL-terminated UTF-8 JSON array of `UiEffect`
 *   objects valid ONLY for the duration of the callback (`"[]"` when empty).
 * - `user_ctx`: Opaque caller context pointer registered at attach time.
 *
 * Thread safety:
 * - Invoked serially on a dedicated background dispatcher thread without
 *   holding the `EpsilonUiModel` mutex (safe to call `epsilon_ui_*` inside
 *   the callback; never call the owning transport's `*_free` from inside its
 *   own callback thread).
 */
typedef void (*EpsilonUiUpdateCallback)(
    uint32_t dirty_mask,
    const char *effects_json,
    void *user_ctx
);

/**
 * Create a new `EpsilonUiModel` from a `SurfaceCapabilities` JSON payload and
 * initial logical clock timestamp `now_ms`.
 *
 * Returns NULL on NULL pointer, invalid UTF-8, oversized input, invalid JSON,
 * or caught internal panic.
 */
EpsilonUiModel *epsilon_ui_create(const char *surface_caps_json, uint64_t now_ms);

/**
 * Destroy an `EpsilonUiModel` handle. NULL-safe no-op.
 */
void epsilon_ui_free(EpsilonUiModel *handle);

/**
 * Emit initial bootstrap RPC effects and dirty section mask as a `UiUpdate`
 * JSON envelope. Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_ui_bootstrap(EpsilonUiModel *handle);

/**
 * Dispatch a serialized `UiIntent` JSON object into `handle`, returning a
 * `UiUpdate` JSON envelope. Includes canonical ADR 0028 `AgentTree` intents
 * (`SelectAgentNode`, `ToggleAgentNodeCollapsed`, `SendToAgent`,
 * `SpawnAgentNode`, `RequestAgentDigest`, `UpdateSpawnAgentModal`).
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_ui_dispatch_intent(EpsilonUiModel *handle, const char *intent_json);

/**
 * Apply one serialized `UiWireInput` JSON object into `handle`, returning a
 * `UiUpdate` JSON envelope. Streaming hot patches are buffered internally for
 * zero-JSON draining via `epsilon_ui_drain_hot_patches`.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_ui_apply_wire(EpsilonUiModel *handle, const char *wire_input_json);

/**
 * Apply a JSON array of `UiWireInput` objects inside one mutex acquisition,
 * returning one coalesced `UiUpdate` JSON envelope.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_ui_apply_wire_batch(
    EpsilonUiModel *handle,
    const char *wire_inputs_json_array
);

/**
 * Update `SurfaceCapabilities` (e.g. on window resize or device rotation) and
 * return the resulting `UiUpdate` JSON envelope.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_ui_set_capabilities(
    EpsilonUiModel *handle,
    const char *surface_caps_json
);

/**
 * Serialize one sectional view identified by a single `DirtySections` bit
 * (`1 << 0` .. `1 << 18`, including `DIRTY_SIDEBAR = 1 << 6` with recursive
 * ADR 0028 `agent_tree`, `DIRTY_MODAL = 1 << 7` with `spawn_agent`,
 * `DIRTY_SHELL = 1 << 9` with canonical `UiRoute::Agent`, `DIRTY_IUI = 1 << 17`,
 * and `DIRTY_ONBOARDING = 1 << 18`) into `{"ok":true,"data":<SectionView>}`.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_ui_read_section(const EpsilonUiModel *handle, uint32_t section_bit);

/**
 * Drain all buffered coalesced 60fps streaming hot patches into a zero-JSON
 * flat binary slice backed by `handle` until the next drain or free.
 * Returns an empty slice (NULL pointers, 0 counts) on NULL handle or empty queue.
 */
EpsilonHotPatchSlice epsilon_ui_drain_hot_patches(EpsilonUiModel *handle);

/**
 * Attach (or detach when `ui_model == NULL`) an `EpsilonUiModel` to an
 * `EpsilonMeshClient` so inbound `/epsilon/rpc/1` `EventEnvelope`s and peer
 * `ConnectionChanged` transitions feed directly into `ui_model` with serial
 * coalesced callbacks via `callback(dirty_mask, effects_json, user_ctx)`.
 *
 * Returns `0` on success, `-1` if `handle` is NULL, or `-2` on error.
 */
int32_t epsilon_mobile_mesh_attach_ui_model(
    EpsilonMeshClient *handle,
    EpsilonUiModel *ui_model,
    EpsilonUiUpdateCallback callback,
    void *user_ctx
);

/**
 * Safely tear down and destroy an `EpsilonMeshClient` handle, joining both
 * the mesh event callback thread and any attached UI update callback thread
 * before returning so zero callbacks can ever fire after free. NULL-safe.
 */
void epsilon_mobile_mesh_handle_free(EpsilonMeshClient *handle);

/* --------------------------------------------------------------------------
 * Local Unix Domain Socket Daemon Client (`~/.epsilon/daemon.sock`)
 * -------------------------------------------------------------------------- */

/**
 * Opaque handle for the multiplexed local Unix domain socket JSON-RPC and
 * live `EventEnvelope` streaming client (`~/.epsilon/daemon.sock`).
 *
 * Ownership & lifecycle:
 * - Created by `epsilon_local_daemon_connect`.
 * - Must be destroyed exactly once with `epsilon_local_daemon_free` (NULL-safe).
 * - `epsilon_local_daemon_free` cancels reader/writer tasks, shuts down the
 *   owned Tokio runtime, and joins the serial UI callback thread BEFORE
 *   returning — guaranteeing zero callbacks can fire on `user_ctx` after free.
 */
typedef struct EpsilonLocalDaemonClient EpsilonLocalDaemonClient;

/**
 * Connect to a local per-user `epsilon-daemon` Unix domain socket.
 *
 * Returns NULL on NULL pointer, invalid path, connection error, timeout, or
 * unsupported platform.
 */
EpsilonLocalDaemonClient *epsilon_local_daemon_connect(const char *socket_path);

/**
 * Safely tear down and destroy an `EpsilonLocalDaemonClient` handle, joining
 * any attached UI update callback thread before returning. NULL-safe.
 */
void epsilon_local_daemon_free(EpsilonLocalDaemonClient *handle);

/**
 * Execute a correlated JSON-RPC call over the local daemon Unix domain socket
 * (`timeout_ms == 0` uses default 30000ms).
 *
 * Returns `{"ok":true,"data":<result>}` or structured error envelope
 * `{"ok":false,"error":{"code":"...","message":"...","rpc_code":...,"data":...}}`.
 * Free return value with `epsilon_mobile_string_free`.
 */
char *epsilon_local_daemon_rpc_call(
    EpsilonLocalDaemonClient *handle,
    const char *method,
    const char *params_json,
    uint64_t timeout_ms
);

/**
 * Attach (or detach when `ui_model == NULL`) an `EpsilonUiModel` to this local
 * daemon client so inbound `ServerFrame`s and `ConnectionChanged` lifecycle
 * transitions stream directly into `ui_model` with serial coalesced callbacks
 * via `callback(dirty_mask, effects_json, user_ctx)`.
 *
 * Returns `0` on success, `-1` if `handle` is NULL, or `-2` on error.
 */
int32_t epsilon_local_daemon_attach_ui_model(
    EpsilonLocalDaemonClient *handle,
    EpsilonUiModel *ui_model,
    EpsilonUiUpdateCallback callback,
    void *user_ctx
);

/* --------------------------------------------------------------------------
 * Zero-Runtime Synchronous iOS NSE E2EE Push Decryptor (ADR 0029 `[D89]`)
 * -------------------------------------------------------------------------- */

/**
 * Pure synchronous E2EE push envelope decryptor safe inside iOS Notification
 * Service Extensions (ZERO Tokio or `iroh` runtime initialization; stays well
 * within the 24 MB iOS NSE Jetsam cap).
 *
 * - `envelope_json`: JSON-serialized `SealedPushEnvelope` (`<= 16 KiB`).
 * - `push_aead_key_hex`: 64-char lowercase hex scoped HKDF `k_push_aead` key
 *   (NEVER the root Ed25519 owner seed).
 * - `known_peer_pubkeys_json`: JSON array of pinned 64-char lowercase hex
 *   daemon Ed25519 public keys authorized to send alerts.
 * - `now_ms`: Current Unix epoch timestamp in milliseconds for expiry check.
 *
 * Returns `{"ok":true,"data":<PushAlertPlaintextV1>}` with verified Ed25519
 * sender signature and fail-closed `SEC-11` redaction whenever
 * `project_sealed == true`, or `{"ok":false,"error":{"code","message"}}`.
 *
 * Free return value with `epsilon_mobile_string_free`.
 */
char *eps_open_push_envelope(
    const char *envelope_json,
    const char *push_aead_key_hex,
    const char *known_peer_pubkeys_json,
    uint64_t now_ms
);

#ifdef __cplusplus
}
#endif

#endif /* EPSILON_MOBILE_FFI_H */
