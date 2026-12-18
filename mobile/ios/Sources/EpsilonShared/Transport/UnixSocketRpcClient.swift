import Foundation

/// Default daemon Unix socket path (`$EPSILON_SOCK` -> `$EPSILON_HOME/daemon.sock` -> `~/.epsilon/daemon.sock`).
public func defaultDaemonSocketPath() -> String {
    let env = ProcessInfo.processInfo.environment
    if let explicit = env["EPSILON_SOCK"], !explicit.isEmpty {
        return (explicit as NSString).expandingTildeInPath
    }
    if let home = env["EPSILON_HOME"], !home.isEmpty {
        return ((home as NSString).expandingTildeInPath as NSString).appendingPathComponent("daemon.sock")
    }
    return (NSHomeDirectory() as NSString).appendingPathComponent(".epsilon/daemon.sock")
}

/// Actor-based `AF_UNIX` newline-delimited JSON-RPC client for `~/.epsilon/daemon.sock`.
/// (Stage 1 seam stub — full implementation owned by Director 1 / `eng-unix-rpc-client`.)
public actor UnixSocketRpcClient: EpsilonTransport {
    public static let maxFrameBytes: Int = 16 * 1024 * 1024

    public let socketPath: String

    public init(socketPath: String = defaultDaemonSocketPath()) {
        self.socketPath = socketPath
    }

    public func connect() async throws {
        throw RpcClientError.disconnected("UnixSocketRpcClient not yet implemented")
    }

    public func disconnect() async {}

    public func call(method: String, params: JSONValue, timeoutSeconds: Double) async throws -> JSONValue {
        throw RpcClientError.disconnected("UnixSocketRpcClient not yet implemented")
    }

    public func subscribe(scope: EventScope, afterSeq: UInt64?) async throws -> JSONValue {
        throw RpcClientError.disconnected("UnixSocketRpcClient not yet implemented")
    }

    public func eventStream() async -> AsyncStream<EventEnvelope> {
        AsyncStream { continuation in continuation.finish() }
    }

    public func connectionStateStream() async -> AsyncStream<ConnectionState> {
        AsyncStream { continuation in
            continuation.yield(.disconnected)
            continuation.finish()
        }
    }
}
