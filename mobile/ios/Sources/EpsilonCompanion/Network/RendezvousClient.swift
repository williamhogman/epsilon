#if os(iOS)
import EpsilonShared
import Foundation

/// Thin `/v2` Rendezvous configuration constants (`ADR 0024`).
///
/// The legacy HTTP dead-drop SSE/polling mailbox (`/v1/envelopes`, live `RpcRequest` over HTTP)
/// is retired. All live RPC and event streaming now traverse embedded `iroh 1.7` QUIC
/// (`/epsilon/rpc/1`), and all `/v2` `ContactCard` & `OfflineNote` networking (signing,
/// ChaCha20-Poly1305 AEAD sealing, and opaque mailbox HTTP transport) is owned end-to-end
/// inside Rust (`crates/epsilon-mobile-ffi/src/mesh_client.rs`) via `EpsilonMeshFFI`.
enum RendezvousV2Defaults: Sendable {
    /// Default TTL for `/v2` `PendingIntent` offline notes (24 hours; bounded by `MAX_OFFLINE_NOTE_TTL_MS`).
    static let pendingIntentTTLMs: UInt64 = 24 * 60 * 60 * 1000

    /// Default and maximum TTL for `/v2` `SignedApprovalDecision` offline notes (5 minutes;
    /// matches `MAX_MOBILE_APPROVAL_TTL_MS = 300_000` in `crates/epsilon-proto/src/dispatch.rs`).
    static let signedApprovalTTLMs: UInt64 = 5 * 60 * 1000

    /// Threshold below which the UI surfaces a calm `owner_device` cert expiry warning (7 days).
    static let certExpiryWarningWindowMs: UInt64 = 7 * 24 * 60 * 60 * 1000
}
#endif
