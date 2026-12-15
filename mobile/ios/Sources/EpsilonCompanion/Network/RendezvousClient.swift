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

// MARK: - SSE / Long-Poll Push Stream Types (`OPP-08`, `[D81]`, ADR 0021)

/// One event emitted by `RendezvousClient.streamEnvelopes(...)`.
enum RendezvousStreamEvent: Sendable, Equatable {
    /// Server upgraded to `text/event-stream` and pushed one or more sequenced envelopes.
    case envelopes([SequencedRendezvousEnvelope])
    /// Server upgraded to `text/event-stream` and emitted a refresh / notification signal.
    case pushSignal(event: String?, id: String?)
    /// Server responded with `application/json` instead of upgrading to `text/event-stream`.
    case jsonFallback([SequencedRendezvousEnvelope])
}

/// Reason a single `streamEnvelopes(...)` call returned cleanly.
enum RendezvousStreamOutcome: Sendable, Equatable {
    /// Server upgraded to `text/event-stream` and closed the stream cleanly (EOF).
    case sseEnded
    /// Server did not upgrade to `text/event-stream` and served a JSON response instead.
    case didNotUpgradeToSSE
}

/// Bounded WHATWG Server-Sent Events (`text/event-stream`) line & frame parser (`PR-08`).
///
/// Parses `event:`, `data:` (including multi-line concatenation with `\n`), `id:`, `retry:`,
/// and `:` comment keepalives while enforcing a strict per-frame byte budget (`maxFrameBytes`).
struct SSEFrameParser: Sendable {
    struct Frame: Sendable, Equatable {
        let event: String?
        let data: String
        let id: String?
        let retryMs: UInt64?
    }

    let maxFrameBytes: Int

    private var currentLine: [UInt8] = []
    private var pendingCR: Bool = false
    private var eventName: String?
    private var dataLines: [String] = []
    private var dataBytes: Int = 0
    private var lastEventId: String?
    private var retryMs: UInt64?

    init(maxFrameBytes: Int = RendezvousClient.maxResponseBytes) {
        self.maxFrameBytes = maxFrameBytes
    }

    /// Feed one UTF-8 byte from the HTTP body stream; returns a complete `Frame` whenever a
    /// blank line terminates an SSE event block. Throws `.responseTooLarge` fail-closed on overflow.
    mutating func feed(_ byte: UInt8) throws -> Frame? {
        if pendingCR {
            pendingCR = false
            if byte == 0x0A { // LF following CR
                return nil
            }
        }

        if byte == 0x0D { // CR
            pendingCR = true
            return try processCurrentLine()
        }
        if byte == 0x0A { // LF
            return try processCurrentLine()
        }

        if currentLine.count >= maxFrameBytes {
            throw RendezvousError.responseTooLarge
        }
        currentLine.append(byte)
        return nil
    }

    /// Flush any trailing buffered frame at EOF (if the stream closed right after `data:`).
    mutating func finish() throws -> Frame? {
        if !currentLine.isEmpty {
            if let frame = try processCurrentLine() {
                return frame
            }
        }
        return flushFrameIfNonEmpty()
    }

    private mutating func processCurrentLine() throws -> Frame? {
        if currentLine.isEmpty {
            return flushFrameIfNonEmpty()
        }

        let lineBytes = currentLine
        currentLine.removeAll(keepingCapacity: true)

        guard let line = String(bytes: lineBytes, encoding: .utf8) else {
            throw RendezvousError.invalidResponse
        }

        // Comment / keepalive heartbeat (`: ping`).
        if line.hasPrefix(":") {
            return nil
        }

        let field: Substring
        let value: Substring
        if let colonIndex = line.firstIndex(of: ":") {
            field = line[..<colonIndex]
            var afterColon = line.index(after: colonIndex)
            if afterColon < line.endIndex && line[afterColon] == " " {
                afterColon = line.index(after: afterColon)
            }
            value = line[afterColon...]
        } else {
            field = line[...]
            value = ""
        }

        switch field {
        case "event":
            eventName = value.isEmpty ? nil : String(value)
        case "data":
            let str = String(value)
            let added = str.utf8.count + (dataLines.isEmpty ? 0 : 1)
            if dataBytes + added > maxFrameBytes {
                throw RendezvousError.responseTooLarge
            }
            dataBytes += added
            dataLines.append(str)
        case "id":
            if !value.contains("\0") {
                lastEventId = String(value)
            }
        case "retry":
            if let parsed = UInt64(value) {
                retryMs = parsed
            }
        default:
            break
        }
        return nil
    }

    private mutating func flushFrameIfNonEmpty() -> Frame? {
        defer {
            eventName = nil
            dataLines.removeAll(keepingCapacity: true)
            dataBytes = 0
            retryMs = nil
        }
        guard !dataLines.isEmpty else {
            return nil
        }
        return Frame(
            event: eventName,
            data: dataLines.joined(separator: "\n"),
            id: lastEventId,
            retryMs: retryMs
        )
    }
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

/// Async `URLSession` client speaking the zero-knowledge Epsilon Rendezvous HTTP & SSE
/// wire protocol (`OPP-08`, `[D81]`, `PR-08`).
///
/// Security invariants (`PR-08`):
/// - Strict HTTPS except loopback (`127.0.0.1`, `localhost`, `::1`).
/// - Rejects all HTTP redirects fail-closed (prevents HTTPS -> HTTP downgrade).
/// - Rejects embedded URL credentials, base-URL query parameters, and fragments.
/// - Never transmits secret keys or tokens in URL query parameters (`after_seq` only).
/// - Ephemeral `URLSessionConfiguration` (no persistent cache, cookies, or credential store).
/// - 15-second per-request timeout and 4 MiB hard streaming response/frame size cap.
final class RendezvousClient: Sendable {
    static let maxResponseBytes: Int = 4 * 1024 * 1024
    static let requestTimeoutSeconds: TimeInterval = 15
    /// Proposed SSE idle/read timeout (`"TBD, measure first"` per AGENTS.md).
    static let streamIdleTimeoutSeconds: TimeInterval = 60
    /// Proposed SSE resource lifetime cap (`"TBD, measure first"` per AGENTS.md).
    static let streamResourceTimeoutSeconds: TimeInterval = 3600

    private let session: URLSession
    private let streamSession: URLSession
    private let ownsSession: Bool

    init(session: URLSession? = nil) {
        if let session {
            self.session = session
            self.streamSession = session
            self.ownsSession = false
        } else {
            let config = Self.makeEphemeralConfig(
                requestTimeout: Self.requestTimeoutSeconds,
                resourceTimeout: Self.requestTimeoutSeconds * 2
            )
            self.session = URLSession(
                configuration: config,
                delegate: NoRedirectDelegate(),
                delegateQueue: nil
            )

            let streamConfig = Self.makeEphemeralConfig(
                requestTimeout: Self.streamIdleTimeoutSeconds,
                resourceTimeout: Self.streamResourceTimeoutSeconds
            )
            self.streamSession = URLSession(
                configuration: streamConfig,
                delegate: NoRedirectDelegate(),
                delegateQueue: nil
            )
            self.ownsSession = true
        }
    }

    deinit {
        if ownsSession {
            session.invalidateAndCancel()
            streamSession.invalidateAndCancel()
        }
    }

    private static func makeEphemeralConfig(
        requestTimeout: TimeInterval,
        resourceTimeout: TimeInterval
    ) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = requestTimeout
        config.timeoutIntervalForResource = resourceTimeout
        config.waitsForConnectivity = false
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.urlCredentialStorage = nil
        return config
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

    /// Open an SSE (`Accept: text/event-stream`) / long-poll push stream on
    /// `GET {base_url}/v1/envelopes/{swarm_id_hash}?after_seq={seq}` over `URLSession.bytes(for:)`.
    ///
    /// - When the server responds with `Content-Type: text/event-stream`, incrementally parses
    ///   `event:` / `data:` SSE frames and invokes `onEvent` immediately on every server push.
    /// - When the server does not upgrade to SSE and responds with `application/json`, decodes
    ///   the bounded JSON envelope response, invokes `onEvent(.jsonFallback(...))`, and returns
    ///   `.didNotUpgradeToSSE` so the caller can back off gracefully without hammering the relay.
    func streamEnvelopes(
        baseURLString: String,
        swarmIdHash: String,
        afterSeq: UInt64,
        onEvent: @Sendable (RendezvousStreamEvent) async -> Void
    ) async throws -> RendezvousStreamOutcome {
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
        request.timeoutInterval = Self.streamIdleTimeoutSeconds
        request.setValue("text/event-stream, application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        if afterSeq > 0 {
            request.setValue(String(afterSeq), forHTTPHeaderField: "Last-Event-ID")
        }

        let bytesStream: URLSession.AsyncBytes
        let response: URLResponse
        do {
            (bytesStream, response) = try await streamSession.bytes(for: request)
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

        let contentType = httpResponse
            .value(forHTTPHeaderField: "Content-Type")?
            .lowercased() ?? ""

        if contentType.contains("text/event-stream") {
            var parser = SSEFrameParser(maxFrameBytes: Self.maxResponseBytes)
            do {
                for try await byte in bytesStream {
                    try Task.checkCancellation()
                    if let frame = try parser.feed(byte) {
                        await onEvent(Self.decodeSSEFrame(frame))
                    }
                }
                if let trailing = try parser.finish() {
                    await onEvent(Self.decodeSSEFrame(trailing))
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
            return .sseEnded
        }

        // Graceful fallback: server returned non-SSE JSON response.
        if httpResponse.expectedContentLength > Int64(Self.maxResponseBytes) {
            throw RendezvousError.responseTooLarge
        }
        var data = Data()
        do {
            for try await byte in bytesStream {
                try Task.checkCancellation()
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

        guard let decoded = try? JSONDecoder().decode(EnvelopePollResponse.self, from: data) else {
            throw RendezvousError.invalidResponse
        }
        await onEvent(.jsonFallback(decoded.envelopes))
        return .didNotUpgradeToSSE
    }

    private static func decodeSSEFrame(_ frame: SSEFrameParser.Frame) -> RendezvousStreamEvent {
        let trimmed = frame.data.trimmingCharacters(in: .whitespacesAndNewlines)
        if let payload = trimmed.data(using: .utf8) {
            if let single = try? JSONDecoder().decode(SequencedRendezvousEnvelope.self, from: payload) {
                return .envelopes([single])
            }
            if let batch = try? JSONDecoder().decode(EnvelopePollResponse.self, from: payload) {
                return .envelopes(batch.envelopes)
            }
        }
        return .pushSignal(event: frame.event, id: frame.id)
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
