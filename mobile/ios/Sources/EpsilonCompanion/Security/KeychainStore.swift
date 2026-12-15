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

/// Minimal `Security.framework` Keychain store (`PR-08`).
///
/// Stores ONLY:
/// - `owner_ed25519_seed_hex`: 64-char lowercase hex Ed25519 owner seed
/// - `active_pairing_uri`: active `#fragment`-only zero-knowledge pairing URI
///
/// Uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` so credentials never leave
/// this device via iCloud Keychain backup and never touch preferences storage or logs.
final class KeychainStore: Sendable {
    static let serviceName = "dev.epsilon.companion.keychain"

    enum Account: String, Sendable {
        case ownerSeedHex = "owner_ed25519_seed_hex"
        case activePairingURI = "active_pairing_uri"
    }

    private let service: String

    init(service: String = KeychainStore.serviceName) {
        self.service = service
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

    // MARK: - Active Pairing URI

    func loadActivePairingURI() throws -> String? {
        try loadString(for: .activePairingURI)
    }

    func saveActivePairingURI(_ uri: String) throws {
        try saveString(uri, for: .activePairingURI)
    }

    func deleteActivePairingURI() throws {
        try delete(for: .activePairingURI)
    }

    // MARK: - Low-Level Keychain Primitives

    private func baseQuery(for account: Account) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account.rawValue
        ]
    }

    private func loadString(for account: Account) throws -> String? {
        var query = baseQuery(for: account)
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

    private func saveString(_ value: String, for account: Account) throws {
        guard var data = value.data(using: .utf8), !data.isEmpty else {
            throw KeychainError.encodingFailed
        }
        defer {
            data.resetBytes(in: 0..<data.count)
        }

        let query = baseQuery(for: account)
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

    private func delete(for account: Account) throws {
        let status = SecItemDelete(baseQuery(for: account) as CFDictionary)
        if status == errSecSuccess || status == errSecItemNotFound {
            return
        }
        throw KeychainError.unhandledStatus(status)
    }
}
