#if os(iOS)
import EpsilonShared
import Foundation
import Security

/// Typed errors emitted by `KeychainStore`.
///
/// Error descriptions never include secret values (`PR-08`).
enum KeychainError: Error, LocalizedError, Equatable {
    case encodingFailed
    case decodingFailed
    case unhandledStatus(OSStatus)

    var errorDescription: String? {
        switch self {
        case .encodingFailed:
            return "Unable to encode credential for Keychain storage."
        case .decodingFailed:
            return "Stored Keychain credential is malformed."
        case .unhandledStatus(let status):
            return "Keychain operation failed (status \(status))."
        }
    }
}

/// Scoped least-privilege push decryption bundle safe to share with the iOS Notification
/// Service Extension (NSE) via an App-Group Keychain access group (ADR 0029 `[D89]`).
///
/// SECURITY INVARIANT: Carries ONLY the HKDF-derived `k_push_aead_hex` symmetric key and pinned
/// known-peer Ed25519 public keys — NEVER the root `ownerSeedHex` signing key!
struct PushDecryptBundle: Codable, Equatable, Sendable {
    let pushTopicId: String
    let pushEpoch: UInt64
    let pushAeadKeyHex: String
    let knownPeerPubkeysHex: [String]

    enum CodingKeys: String, CodingKey {
        case pushTopicId = "push_topic_id"
        case pushEpoch = "push_epoch"
        case pushAeadKeyHex = "push_aead_key_hex"
        case knownPeerPubkeysHex = "known_peer_pubkeys_hex"
    }
}

/// Minimal `Security.framework` Keychain store (`PR-08`, ADR 0024, ADR 0029).
///
/// Stores ONLY:
/// - `owner_ed25519_seed_hex`: 64-char lowercase hex Ed25519 owner seed (strictly isolated to the
///   main app — NEVER placed in a shared App-Group Keychain access group!)
/// - `mesh_owner_credentials_v2`: raw JSON of `MeshOwnerCredentialsV2` (`owner_device` cert,
///   known peer certs/endpoints, and optional thin `/v2` Rendezvous URL + symmetric key)
/// - `push_decrypt_bundle_v1`: optional App-Group-scoped [`PushDecryptBundle`] for iOS NSE
///   decryption (`k_push_aead_hex` + pinned peer pubkeys only)
/// - `active_pairing_uri`: legacy v1 slot retained solely for clean wipe on unpair
///
/// Uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` so credentials never leave
/// this device via iCloud Keychain backup and never touch `UserDefaults`, `@AppStorage`, or logs.
final class KeychainStore: Sendable {
    static let serviceName = "dev.epsilon.companion.keychain"

    enum Account: String, Sendable {
        case ownerSeedHex = "owner_ed25519_seed_hex"
        case meshOwnerCredentialsV2 = "mesh_owner_credentials_v2"
        case pushDecryptBundle = "push_decrypt_bundle_v1"
        case activePairingURI = "active_pairing_uri"
    }

    private let service: String
    private let pushAccessGroup: String?

    init(
        service: String = KeychainStore.serviceName,
        pushAccessGroup: String? = nil
    ) {
        self.service = service
        self.pushAccessGroup = pushAccessGroup
    }

    // MARK: - Owner Ed25519 Seed

    func loadOwnerSeedHex() throws -> String? {
        try loadString(for: .ownerSeedHex)
    }

    func saveOwnerSeedHex(_ seedHex: String) throws {
        try saveString(seedHex, for: .ownerSeedHex)
    }

    func deleteOwnerSeedHex() throws {
        try delete(for: .ownerSeedHex)
    }

    // MARK: - Personal Mesh v2 Owner Credentials (`MeshOwnerCredentialsV2`)

    func loadMeshCredentialsV2() throws -> String? {
        try loadString(for: .meshOwnerCredentialsV2)
    }

    func saveMeshCredentialsV2(_ credentialsJSON: String) throws {
        try saveString(credentialsJSON, for: .meshOwnerCredentialsV2)
    }

    func deleteMeshCredentialsV2() throws {
        try delete(for: .meshOwnerCredentialsV2)
    }

    // MARK: - Legacy v1 Pairing URI Cleanup

    func loadActivePairingURI() throws -> String? {
        try loadString(for: .activePairingURI)
    }

    func deleteActivePairingURI() throws {
        try delete(for: .activePairingURI)
    }

    // MARK: - App-Group-Scoped iOS NSE Push Decrypt Bundle (ADR 0029 `[D89]`)

    func loadPushDecryptBundle(accessGroup: String? = nil) throws -> PushDecryptBundle? {
        let group = accessGroup ?? pushAccessGroup
        guard let raw = try loadString(for: .pushDecryptBundle, accessGroup: group) else {
            return nil
        }
        guard let data = raw.data(using: .utf8) else {
            throw KeychainError.decodingFailed
        }
        do {
            return try JSONDecoder().decode(PushDecryptBundle.self, from: data)
        } catch {
            throw KeychainError.decodingFailed
        }
    }

    func savePushDecryptBundle(
        _ bundle: PushDecryptBundle,
        accessGroup: String? = nil
    ) throws {
        let group = accessGroup ?? pushAccessGroup
        guard let data = try? JSONEncoder().encode(bundle),
              let json = String(data: data, encoding: .utf8),
              !json.isEmpty
        else {
            throw KeychainError.encodingFailed
        }
        try saveString(json, for: .pushDecryptBundle, accessGroup: group)
    }

    func deletePushDecryptBundle(accessGroup: String? = nil) throws {
        let group = accessGroup ?? pushAccessGroup
        try delete(for: .pushDecryptBundle, accessGroup: group)
    }

    /// Cleanly wipes paired v2 credentials, NSE push decrypt bundle, and any legacy v1 URI.
    func wipePairingCredentials() throws {
        try deleteMeshCredentialsV2()
        try deletePushDecryptBundle()
        try deleteActivePairingURI()
    }

    // MARK: - Low-Level Keychain Primitives

    private func baseQuery(for account: Account, accessGroup: String? = nil) -> [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account.rawValue
        ]
        // SECURITY: Only `pushDecryptBundle` may ever use a shared App-Group Keychain access group.
        // `ownerSeedHex` and `meshOwnerCredentialsV2` MUST stay strictly isolated to the main app.
        if account == .pushDecryptBundle, let group = accessGroup, !group.isEmpty {
            query[kSecAttrAccessGroup] = group
        }
        return query
    }

    private func loadString(for account: Account, accessGroup: String? = nil) throws -> String? {
        var query = baseQuery(for: account, accessGroup: accessGroup)
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)

        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unhandledStatus(status)
        }
        guard var data = item as? Data else {
            throw KeychainError.decodingFailed
        }
        defer {
            data.resetBytes(in: 0..<data.count)
        }
        guard let value = String(data: data, encoding: .utf8), !value.isEmpty else {
            throw KeychainError.decodingFailed
        }
        return value
    }

    private func saveString(
        _ value: String,
        for account: Account,
        accessGroup: String? = nil
    ) throws {
        guard var data = value.data(using: .utf8), !data.isEmpty else {
            throw KeychainError.encodingFailed
        }
        defer {
            data.resetBytes(in: 0..<data.count)
        }

        let query = baseQuery(for: account, accessGroup: accessGroup)
        let attributesToUpdate: [CFString: Any] = [
            kSecValueData: data,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributesToUpdate as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }

        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData] = data
            addQuery[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainError.unhandledStatus(addStatus)
            }
            return
        }

        throw KeychainError.unhandledStatus(updateStatus)
    }

    private func delete(for account: Account, accessGroup: String? = nil) throws {
        let status = SecItemDelete(baseQuery(for: account, accessGroup: accessGroup) as CFDictionary)
        if status == errSecSuccess || status == errSecItemNotFound {
            return
        }
        throw KeychainError.unhandledStatus(status)
    }
}
#endif
