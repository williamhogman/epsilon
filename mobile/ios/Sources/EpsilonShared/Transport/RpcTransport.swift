import Foundation

/// Connection lifecycle state for Epsilon transports (macOS Unix socket / iOS iroh QUIC).
public enum ConnectionState: Sendable, Equatable {
    case disconnected
    case connecting
    case connected(socketPath: String)
    case reconnecting(attempt: Int, nextRetryMs: UInt64, lastError: String?)
    case failed(String)

    public var isConnected: Bool {
        if case .connected = self { return true }
        return false
    }

    public var displayLabel: String {
        switch self {
        case .disconnected: return "Disconnected"
        case .connecting: return "Connecting…"
        case .connected: return "Connected"
        case .reconnecting(let attempt, _, _): return "Reconnecting (#\(attempt))…"
        case .failed: return "Connection Failed"
        }
    }
}

/// JSON-RPC request/response correlation identifier (number or string).
public enum RpcId: Sendable, Hashable, Codable {
    case number(UInt64)
    case string(String)

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let n = try? container.decode(UInt64.self) {
            self = .number(n)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid RpcId")
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .number(let n): try container.encode(n)
        case .string(let s): try container.encode(s)
        }
    }
}

/// Outbound JSON-RPC request frame (`{"id": ..., "method": ..., "params": ...}\n`).
public struct RpcRequest: Sendable, Codable, Equatable {
    public let id: RpcId
    public let method: String
    public let params: JSONValue

    public init(id: RpcId, method: String, params: JSONValue = .object([:])) {
        self.id = id
        self.method = method
        self.params = params
    }
}

/// Structured JSON-RPC error object.
public struct RpcErrorPayload: Sendable, Codable, Equatable, LocalizedError {
    public let code: Int32
    public let message: String
    public let data: JSONValue?

    public init(code: Int32, message: String, data: JSONValue? = nil) {
        self.code = code
        self.message = message
        self.data = data
    }

    public var errorDescription: String? {
        "RPC error \(code): \(message)"
    }
}

/// Errors produced by `EpsilonTransport` implementations.
public enum RpcClientError: Error, Sendable, Equatable, LocalizedError {
    case socketNotFound(String)
    case ioError(String)
    case rpc(RpcErrorPayload)
    case protocolError(String)
    case disconnected(String)
    case timeout(method: String, seconds: Double)
    case frameTooLarge(Int)

    public var errorDescription: String? {
        switch self {
        case .socketNotFound(let path): return "Daemon socket not found at \(path)"
        case .ioError(let msg): return "Socket I/O error: \(msg)"
        case .rpc(let err): return err.errorDescription
        case .protocolError(let msg): return "RPC protocol error: \(msg)"
        case .disconnected(let reason): return "Disconnected from daemon: \(reason)"
        case .timeout(let method, let sec): return "RPC '\(method)' timed out after \(Int(sec))s"
        case .frameTooLarge(let bytes): return "RPC frame exceeded maximum size (\(bytes) bytes)"
        }
    }
}

/// Subscription scope matching `epsilon_proto::rpc::EventScope`.
public enum EventScope: Sendable, Hashable, Codable {
    case global
    case session(String)
    case swarm(String)

    private enum CodingKeys: String, CodingKey {
        case kind, id
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(String.self, forKey: .kind)
        switch kind {
        case "global":
            self = .global
        case "session":
            self = .session(try container.decode(String.self, forKey: .id))
        case "swarm":
            self = .swarm(try container.decode(String.self, forKey: .id))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .kind,
                in: container,
                debugDescription: "Unknown EventScope kind: \(kind)"
            )
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .global:
            try container.encode("global", forKey: .kind)
        case .session(let id):
            try container.encode("session", forKey: .kind)
            try container.encode(id, forKey: .id)
        case .swarm(let id):
            try container.encode("swarm", forKey: .kind)
            try container.encode(id, forKey: .id)
        }
    }
}

/// Forward-compatible decoded daemon event envelope (`{"frame":"event","seq":...,"scope":...,"event":{...}}`).
public struct EventEnvelope: Sendable, Codable, Equatable {
    public let seq: UInt64
    public let scope: EventScope
    public let event: JSONValue

    public init(seq: UInt64, scope: EventScope, event: JSONValue) {
        self.seq = seq
        self.scope = scope
        self.event = event
    }

    public var eventType: String {
        event["type"]?.stringValue ?? "unknown"
    }
}

/// Decoded inbound server frame (`ServerFrame` tagged with `"frame": "response" | "event"`).
public enum ServerFrame: Sendable, Equatable {
    case response(id: RpcId, result: JSONValue?, error: RpcErrorPayload?)
    case event(EventEnvelope)

    public static func decode(from data: Data) throws -> ServerFrame {
        let json = try JSONDecoder().decode(JSONValue.self, from: data)
        guard let obj = json.objectValue, let tag = obj["frame"]?.stringValue else {
            throw RpcClientError.protocolError("Missing 'frame' discriminator on server frame")
        }
        switch tag {
        case "response":
            guard let idVal = obj["id"] else {
                throw RpcClientError.protocolError("Response frame missing 'id'")
            }
            let id = try idVal.decode(RpcId.self)
            let hasResult = obj.keys.contains("result")
            let hasError = obj.keys.contains("error")
            guard hasResult != hasError else {
                throw RpcClientError.protocolError("Response frame must contain exactly one of 'result' or 'error'")
            }
            if hasError {
                guard let errVal = obj["error"], errVal != .null else {
                    throw RpcClientError.protocolError("Response frame 'error' must not be null")
                }
                let err = try errVal.decode(RpcErrorPayload.self)
                return .response(id: id, result: nil, error: err)
            } else {
                return .response(id: id, result: obj["result"] ?? .null, error: nil)
            }
        case "event":
            let envelope = try JSONDecoder().decode(EventEnvelope.self, from: data)
            return .event(envelope)
        default:
            throw RpcClientError.protocolError("Unknown server frame tag '\(tag)'")
        }
    }
}

/// Shared multiplatform transport protocol implemented by:
/// - macOS: `RustLocalDaemonTransport` (Rust `EpsilonLocalDaemonClient` over `~/.epsilon/daemon.sock`)
/// - iOS: `EpsilonCompanion` iroh QUIC / Rendezvous bridge
/// - Tests: deterministic mock transports
public protocol EpsilonTransport: Sendable {
    func connect() async throws
    func disconnect() async
    func call(method: String, params: JSONValue, timeoutSeconds: Double) async throws -> JSONValue
    func subscribe(scope: EventScope, afterSeq: UInt64?) async throws -> JSONValue
    func eventStream() async -> AsyncStream<EventEnvelope>
    func connectionStateStream() async -> AsyncStream<ConnectionState>
}

public extension EpsilonTransport {
    func call(method: String, params: JSONValue = .object([:])) async throws -> JSONValue {
        try await call(method: method, params: params, timeoutSeconds: 15.0)
    }

    func callDecoded<T: Decodable>(
        _ type: T.Type,
        method: String,
        params: JSONValue = .object([:]),
        timeoutSeconds: Double = 15.0
    ) async throws -> T {
        let value = try await call(method: method, params: params, timeoutSeconds: timeoutSeconds)
        return try value.decode(type)
    }
}
