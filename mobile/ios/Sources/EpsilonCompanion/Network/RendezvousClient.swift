import Foundation

// MARK: - Rendezvous Wire Responses (`crates/epsilon-bus/src/rendezvous.rs`)

struct HealthResponse: Decodable, Sendable, Equatable {
    let ok: Bool
}

struct PostEnvelopeResponse: Decodable, Sendable, Equatable {
    let seq: UInt64
}

struct SequencedRendezvousEnvelope: Decodable, Sendable, Equatable {
    let seq: UInt64
    let envelope: RendezvousEnvelope
}

struct EnvelopePollResponse: Decodable, Sendable, Equatable {
    let envelopes: [SequencedRendezvousEnvelope]
}

// MARK: - Typed Transport Errors (Zero-Secret-Echo)

enum RendezvousError: Error, LocalizedError, Equatable {
    case invalidBaseURL
    case insecureScheme
    case invalidSwarmHash
    case responseTooLarge
    case httpError(statusCode: Int)
    case invalidResponse
    case networkUnavailable

    var errorDescription: String? {
        switch self {
        case .invalidBaseURL:
            return "Invalid rendezvous server URL."
        case .insecureScheme:
            return "Rendezvous requires HTTPS for non-local servers."
        case .invalidSwarmHash:
            return "Invalid swarm identifier hash."
        case .responseTooLarge:
            return "Rendezvous response exceeded the 4 MiB safety limit."
        case .httpError(let status):
            return "Rendezvous server returned HTTP \(status)."
        case .invalidResponse:
            return "Rendezvous server returned an unexpected payload."
        case .networkUnavailable:
            return "Unable to reach the rendezvous server."
        }
    }
}

// MARK: - Zero-Knowledge Rendezvous HTTP Client

/// Fail-closed `URLSessionTaskDelegate` rejecting all HTTP redirects (`PR-08`) so an
/// untrusted rendezvous relay cannot downgrade `https://` requests to cleartext `http://`.
private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Async `URLSession` client speaking the zero-knowledge Epsilon Rendezvous HTTP wire protocol.
///
/// Security invariants (`PR-08`):
/// - Strict HTTPS except loopback (`127.0.0.1`, `localhost`, `::1`).
/// - Rejects all HTTP redirects fail-closed (prevents HTTPS -> HTTP downgrade).
/// - Rejects embedded URL credentials, base-URL query parameters, and fragments.
/// - Never transmits secret keys or tokens in URL query parameters (`after_seq` only).
/// - Ephemeral `URLSessionConfiguration` (no persistent cache, cookies, or credential store).
/// - 15-second per-request timeout and 4 MiB hard streaming response size cap.
final class RendezvousClient: Sendable {
    static let maxResponseBytes: Int = 4 * 1024 * 1024
    static let requestTimeoutSeconds: TimeInterval = 15

    private let session: URLSession
    private let ownsSession: Bool

    init(session: URLSession? = nil) {
        if let session {
            self.session = session
            self.ownsSession = false
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = Self.requestTimeoutSeconds
            config.timeoutIntervalForResource = Self.requestTimeoutSeconds * 2
            config.waitsForConnectivity = false
            config.httpCookieAcceptPolicy = .never
            config.httpShouldSetCookies = false
            config.urlCache = nil
            config.urlCredentialStorage = nil
            self.session = URLSession(
                configuration: config,
                delegate: NoRedirectDelegate(),
                delegateQueue: nil
            )
            self.ownsSession = true
        }
    }

    deinit {
        if ownsSession {
            session.invalidateAndCancel()
        }
    }

    // MARK: - Endpoints

    /// `GET {base_url}/v1/health` -> `{"ok": true}`
    func checkHealth(baseURLString: String) async throws -> Bool {
        let baseURL = try validatedBaseURL(from: baseURLString)
        let endpoint = try buildEndpointURL(baseURL: baseURL, path: "/v1/health")

        var request = URLRequest(url: endpoint)
        request.httpMethod = "GET"
        request.timeoutInterval = Self.requestTimeoutSeconds
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let data = try await perform(request)
        guard let decoded = try? JSONDecoder().decode(HealthResponse.self, from: data) else {
            throw RendezvousError.invalidResponse
        }
        return decoded.ok
    }

    /// `POST {base_url}/v1/envelopes` -> `{"seq": UInt64}`
    func postEnvelope(
        baseURLString: String,
        envelope: RendezvousEnvelope
    ) async throws -> UInt64 {
        let baseURL = try validatedBaseURL(from: baseURLString)
        let endpoint = try buildEndpointURL(baseURL: baseURL, path: "/v1/envelopes")

        guard let body = try? JSONEncoder().encode(envelope) else {
            throw RendezvousError.invalidResponse
        }

        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.timeoutInterval = Self.requestTimeoutSeconds
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = body

        let data = try await perform(request)
        guard let decoded = try? JSONDecoder().decode(PostEnvelopeResponse.self, from: data) else {
            throw RendezvousError.invalidResponse
        }
        return decoded.seq
    }

    /// `GET {base_url}/v1/envelopes/{swarm_id_hash}?after_seq={seq}` -> `{"envelopes": [...]}`
    func pollEnvelopes(
        baseURLString: String,
        swarmIdHash: String,
        afterSeq: UInt64
    ) async throws -> [SequencedRendezvousEnvelope] {
        let baseURL = try validatedBaseURL(from: baseURLString)
        guard Self.isValidLowerHexHash(swarmIdHash) else {
            throw RendezvousError.invalidSwarmHash
        }

        let endpoint = try buildEndpointURL(
            baseURL: baseURL,
            path: "/v1/envelopes/\(swarmIdHash)",
            queryItems: [URLQueryItem(name: "after_seq", value: String(afterSeq))]
        )

        var request = URLRequest(url: endpoint)
        request.httpMethod = "GET"
        request.timeoutInterval = Self.requestTimeoutSeconds
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let data = try await perform(request)
        guard let decoded = try? JSONDecoder().decode(EnvelopePollResponse.self, from: data) else {
            throw RendezvousError.invalidResponse
        }
        return decoded.envelopes
    }

    // MARK: - Strict Validation & Bounded Transfer

    func validatedBaseURL(from raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              !host.isEmpty
        else {
            throw RendezvousError.invalidBaseURL
        }

        // Reject embedded credentials, query strings, or #fragments on base URLs.
        if components.user != nil || components.password != nil ||
            components.query != nil || components.fragment != nil
        {
            throw RendezvousError.invalidBaseURL
        }

        if scheme == "https" {
            // Valid remote or local HTTPS.
        } else if scheme == "http" {
            guard Self.isLoopbackHost(host) else {
                throw RendezvousError.insecureScheme
            }
        } else {
            throw RendezvousError.insecureScheme
        }

        guard let url = components.url else {
            throw RendezvousError.invalidBaseURL
        }
        return url
    }

    private func buildEndpointURL(
        baseURL: URL,
        path: String,
        queryItems: [URLQueryItem]? = nil
    ) throws -> URL {
        guard var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else {
            throw RendezvousError.invalidBaseURL
        }
        let basePath = components.path.hasSuffix("/")
            ? String(components.path.dropLast())
            : components.path
        components.path = basePath + path
        components.queryItems = queryItems
        components.fragment = nil
        guard let url = components.url else {
            throw RendezvousError.invalidBaseURL
        }
        return url
    }

    private func perform(_ request: URLRequest) async throws -> Data {
        let bytesStream: URLSession.AsyncBytes
        let response: URLResponse
        do {
            (bytesStream, response) = try await session.bytes(for: request)
        } catch is CancellationError {
            throw CancellationError()
        } catch let urlError as URLError where urlError.code == .cancelled {
            throw CancellationError()
        } catch {
            throw RendezvousError.networkUnavailable
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw RendezvousError.invalidResponse
        }

        guard (200...299).contains(httpResponse.statusCode) else {
            throw RendezvousError.httpError(statusCode: httpResponse.statusCode)
        }

        if httpResponse.expectedContentLength > Int64(Self.maxResponseBytes) {
            throw RendezvousError.responseTooLarge
        }

        var data = Data()
        do {
            for try await byte in bytesStream {
                if data.count >= Self.maxResponseBytes {
                    throw RendezvousError.responseTooLarge
                }
                data.append(byte)
            }
        } catch is CancellationError {
            throw CancellationError()
        } catch let urlError as URLError where urlError.code == .cancelled {
            throw CancellationError()
        } catch let error as RendezvousError {
            throw error
        } catch {
            throw RendezvousError.networkUnavailable
        }

        return data
    }

    private static func isLoopbackHost(_ host: String) -> Bool {
        switch host {
        case "localhost", "127.0.0.1", "::1", "[::1]":
            return true
        default:
            return false
        }
    }

    private static func isValidLowerHexHash(_ value: String) -> Bool {
        guard value.count == 64 else { return false }
        return value.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
        }
    }
}
