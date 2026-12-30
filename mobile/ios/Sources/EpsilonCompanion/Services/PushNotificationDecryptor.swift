#if os(iOS)
import EpsilonMobileFFI
import Foundation
import UserNotifications

/// Decrypted and verified E2EE push alert payload returned by `eps_open_push_envelope`
/// (`PushAlertPlaintextV1`, ADR 0029 `[D89]`).
struct DecryptedPushAlert: Codable, Equatable, Sendable {
    let v: UInt8
    let eventId: String
    let dedupKey: String
    let action: String
    let kind: String
    let projectSealed: Bool
    let title: String
    let subtitle: String?
    let body: String
    let badgeCount: UInt32
    let nodePeerId: String
    let swarmId: String?
    let cardId: String?
    let approvalId: String?
    let snapshotSeq: UInt64
    let createdAtMs: UInt64
    let expiresAtMs: UInt64
    let senderPubkeyHex: String
    let senderSigEd25519: String

    enum CodingKeys: String, CodingKey {
        case v
        case eventId = "event_id"
        case dedupKey = "dedup_key"
        case action
        case kind
        case projectSealed = "project_sealed"
        case title
        case subtitle
        case body
        case badgeCount = "badge_count"
        case nodePeerId = "node_peer_id"
        case swarmId = "swarm_id"
        case cardId = "card_id"
        case approvalId = "approval_id"
        case snapshotSeq = "snapshot_seq"
        case createdAtMs = "created_at_ms"
        case expiresAtMs = "expires_at_ms"
        case senderPubkeyHex = "sender_pubkey_hex"
        case senderSigEd25519 = "sender_sig_ed25519"
    }
}

/// Final notification content produced by [`PushNotificationDecryptor`] with fail-closed fallback
/// and defense-in-depth `SEC-11` redaction.
struct DecryptedNotificationContent: Equatable, Sendable {
    static let genericFallbackTitle = "Epsilon"
    static let genericFallbackBody = "New Epsilon update"
    static let sealedTitle = "Private item requires attention"
    static let sealedBody = "Open Epsilon to view details"

    let title: String
    let subtitle: String?
    let body: String
    let badgeCount: UInt32?
    let threadIdentifier: String?
    let isRedacted: Bool
    let isFallback: Bool
    let alert: DecryptedPushAlert?

    static var failClosedFallback: Self {
        Self(
            title: genericFallbackTitle,
            subtitle: nil,
            body: genericFallbackBody,
            badgeCount: nil,
            threadIdentifier: nil,
            isRedacted: true,
            isFallback: true,
            alert: nil
        )
    }
}

private struct PushOpenEnvelopeResponse: Decodable {
    let ok: Bool
    let data: DecryptedPushAlert?
}

/// Synchronous, zero-runtime E2EE push notification decryptor for the iOS Notification Service
/// Extension (NSE) and companion app (ADR 0029 `[D89]`).
///
/// Calls the pure synchronous `eps_open_push_envelope` C-ABI entrypoint (zero Tokio/iroh runtime
/// initialization, safe under the 24 MB iOS NSE Jetsam memory cap), verifies sender Ed25519
/// signatures against pinned daemon public keys, enforces `SEC-11` redaction, and falls back
/// fail-closed to `"New Epsilon update"` on any cryptographic, signature, expiry, or JSON failure.
final class PushNotificationDecryptor: Sendable {
    private let keychain: KeychainStore

    init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// Decrypt and verify a JSON-serialized `SealedPushEnvelope` using an explicit
    /// [`PushDecryptBundle`], returning fail-closed fallback content on any error.
    func decrypt(
        envelopeJSON: String,
        bundle: PushDecryptBundle,
        nowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000.0)
    ) -> DecryptedNotificationContent {
        guard !envelopeJSON.isEmpty,
              !bundle.pushAeadKeyHex.isEmpty,
              !bundle.knownPeerPubkeysHex.isEmpty,
              let pubkeysData = try? JSONEncoder().encode(bundle.knownPeerPubkeysHex),
              let pubkeysJSON = String(data: pubkeysData, encoding: .utf8)
        else {
            return .failClosedFallback
        }

        let rawPtr: UnsafeMutablePointer<CChar>? = envelopeJSON.withCString { envCStr in
            bundle.pushAeadKeyHex.withCString { keyCStr in
                pubkeysJSON.withCString { pkCStr in
                    eps_open_push_envelope(envCStr, keyCStr, pkCStr, nowMs)
                }
            }
        }
        guard let ptr = rawPtr else {
            return .failClosedFallback
        }
        defer {
            epsilon_mobile_string_free(ptr)
        }

        let jsonStr = String(cString: ptr)
        guard let data = jsonStr.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(PushOpenEnvelopeResponse.self, from: data),
              decoded.ok,
              let alert = decoded.data
        else {
            return .failClosedFallback
        }

        // Defense-in-depth SEC-11 redaction guard on iOS side too.
        if alert.projectSealed {
            return DecryptedNotificationContent(
                title: DecryptedNotificationContent.sealedTitle,
                subtitle: nil,
                body: DecryptedNotificationContent.sealedBody,
                badgeCount: alert.badgeCount,
                threadIdentifier: nil,
                isRedacted: true,
                isFallback: false,
                alert: alert
            )
        }

        return DecryptedNotificationContent(
            title: alert.title,
            subtitle: alert.subtitle,
            body: alert.body,
            badgeCount: alert.badgeCount,
            threadIdentifier: alert.swarmId ?? alert.nodePeerId,
            isRedacted: false,
            isFallback: false,
            alert: alert
        )
    }

    /// Decrypt an incoming APNs `userInfo` dictionary (`"ct"` base64-encoded `SealedPushEnvelope`
    /// JSON) using the App-Group-scoped [`PushDecryptBundle`] stored in Keychain, mutating
    /// `content` fail-closed.
    func applyToMutableContent(
        _ content: UNMutableNotificationContent,
        accessGroup: String? = nil,
        nowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000.0)
    ) {
        let resolved: DecryptedNotificationContent
        if let ctBase64 = content.userInfo["ct"] as? String,
           let envelopeData = Data(base64Encoded: ctBase64),
           let envelopeJSON = String(data: envelopeData, encoding: .utf8),
           let bundle = try? keychain.loadPushDecryptBundle(accessGroup: accessGroup)
        {
            resolved = decrypt(envelopeJSON: envelopeJSON, bundle: bundle, nowMs: nowMs)
        } else {
            resolved = .failClosedFallback
        }

        content.title = resolved.title
        content.subtitle = resolved.subtitle ?? ""
        content.body = resolved.body
        if let badge = resolved.badgeCount {
            content.badge = NSNumber(value: badge)
        }
        if let threadId = resolved.threadIdentifier {
            content.threadIdentifier = threadId
        }
    }
}
#endif
