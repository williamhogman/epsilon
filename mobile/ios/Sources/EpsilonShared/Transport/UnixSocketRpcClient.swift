import Dispatch
import Foundation
#if canImport(Darwin)
import Darwin
#endif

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

/// Exponential backoff configuration for automatic socket reconnection.
public struct ReconnectPolicy: Sendable, Equatable {
    public var enabled: Bool
    public var baseDelaySeconds: Double
    public var maxDelaySeconds: Double
    public var jitterFraction: Double

    public static let `default` = ReconnectPolicy(
        enabled: true,
        baseDelaySeconds: 0.5,
        maxDelaySeconds: 10.0,
        jitterFraction: 0.15
    )

    public static let disabled = ReconnectPolicy(
        enabled: false,
        baseDelaySeconds: 0.5,
        maxDelaySeconds: 10.0,
        jitterFraction: 0.0
    )

    public init(
        enabled: Bool = true,
        baseDelaySeconds: Double = 0.5,
        maxDelaySeconds: Double = 10.0,
        jitterFraction: Double = 0.15
    ) {
        self.enabled = enabled
        self.baseDelaySeconds = max(0.001, baseDelaySeconds)
        self.maxDelaySeconds = max(self.baseDelaySeconds, maxDelaySeconds)
        self.jitterFraction = max(0.0, min(1.0, jitterFraction))
    }

    public func delayMilliseconds(forAttempt attempt: Int) -> UInt64 {
        let clampedAttempt = max(1, attempt)
        let exponent = min(clampedAttempt - 1, 20)
        let raw = min(maxDelaySeconds, baseDelaySeconds * pow(2.0, Double(exponent)))
        let jitter: Double
        if jitterFraction > 0 {
            jitter = Double.random(in: 0...(raw * jitterFraction))
        } else {
            jitter = 0
        }
        let totalSeconds = min(maxDelaySeconds, raw + jitter)
        return UInt64(max(1.0, (totalSeconds * 1000.0).rounded()))
    }
}

/// Bounded newline-delimited (`0x0A`) frame splitter that rejects lines exceeding `maxFrameBytes`
/// without allowing unbounded buffer growth.
internal struct BoundedLineFramer: Sendable {
    let maxFrameBytes: Int
    private var buffer = Data()

    init(maxFrameBytes: Int) {
        self.maxFrameBytes = max(1, maxFrameBytes)
    }

    var bufferedByteCount: Int {
        buffer.count
    }

    mutating func append(_ chunk: Data) throws -> [Data] {
        var frames: [Data] = []
        var cursor = chunk.startIndex

        while cursor < chunk.endIndex {
            if let nlIndex = chunk[cursor..<chunk.endIndex].firstIndex(of: 0x0A) {
                let segmentCount = chunk.distance(from: cursor, to: nlIndex)
                let totalLineBytes = buffer.count + segmentCount
                if totalLineBytes > maxFrameBytes {
                    buffer.removeAll(keepingCapacity: false)
                    throw RpcClientError.frameTooLarge(totalLineBytes)
                }

                var line: Data
                if buffer.isEmpty {
                    line = Data(chunk[cursor..<nlIndex])
                } else {
                    buffer.append(chunk[cursor..<nlIndex])
                    line = buffer
                    buffer = Data()
                }

                // Strip optional trailing CR (\r\n).
                if line.last == 0x0D {
                    line.removeLast()
                }

                // Ignore empty or whitespace-only lines.
                if !line.isEmpty && !line.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0D }) {
                    frames.append(line)
                }

                cursor = chunk.index(after: nlIndex)
            } else {
                let remainingCount = chunk.distance(from: cursor, to: chunk.endIndex)
                let projected = buffer.count + remainingCount
                if projected > maxFrameBytes {
                    buffer.removeAll(keepingCapacity: false)
                    throw RpcClientError.frameTooLarge(projected)
                }
                buffer.append(chunk[cursor..<chunk.endIndex])
                break
            }
        }

        return frames
    }

    mutating func reset() {
        buffer.removeAll(keepingCapacity: false)
    }
}

// MARK: - Non-blocking POSIX AF_UNIX Socket Connection

private enum InboundSignal: Sendable {
    case frames([Data])
    case closed(RpcClientError)
}

/// Ensures `Darwin.close(fd)` executes exactly once, only after all GCD `DispatchSource`s
/// observing `fd` have completed cancellation on the serial I/O queue.
private final class FdCloser: @unchecked Sendable {
    private let fd: Int32
    private var remainingSources: Int

    init(fd: Int32, sources: Int) {
        self.fd = fd
        self.remainingSources = sources
    }

    func sourceCancelled() {
        remainingSources -= 1
        if remainingSources == 0 {
            Darwin.close(fd)
        }
    }
}

private struct OutboundWrite {
    let data: Data
    var offset: Int
    let completion: @Sendable (Result<Void, RpcClientError>) -> Void
}

/// Thread-safe, non-blocking POSIX `AF_UNIX` stream connection driven exclusively on a dedicated
/// serial GCD queue (`DispatchSourceRead` / `DispatchSourceWrite`). Never blocks Swift's
/// cooperative thread pool.
private final class UnixSocketConnection: @unchecked Sendable {
    private let ioQueue: DispatchQueue
    private var fd: Int32
    private var isClosed: Bool = false
    private var framer: BoundedLineFramer
    private var readBuffer: [UInt8]
    private var readSource: (any DispatchSourceRead)?
    private var writeSource: (any DispatchSourceWrite)?
    private var isWriteSourceResumed: Bool = false
    private var writeQueue: [OutboundWrite] = []
    private let inboundContinuation: AsyncStream<InboundSignal>.Continuation

    let inboundStream: AsyncStream<InboundSignal>

    private init(
        fd: Int32,
        ioQueue: DispatchQueue,
        maxFrameBytes: Int
    ) {
        self.ioQueue = ioQueue
        self.fd = fd
        self.framer = BoundedLineFramer(maxFrameBytes: maxFrameBytes)
        self.readBuffer = [UInt8](repeating: 0, count: 65_536)

        let (stream, continuation) = AsyncStream.makeStream(of: InboundSignal.self)
        self.inboundStream = stream
        self.inboundContinuation = continuation

        let closer = FdCloser(fd: fd, sources: 2)

        let rSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        rSource.setEventHandler { [weak self] in
            self?.handleReadable()
        }
        rSource.setCancelHandler {
            closer.sourceCancelled()
        }

        let wSource = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: ioQueue)
        wSource.setEventHandler { [weak self] in
            self?.flushWrites()
        }
        wSource.setCancelHandler {
            closer.sourceCancelled()
        }

        self.readSource = rSource
        self.writeSource = wSource
        rSource.resume()
    }

    static func open(
        path: String,
        maxFrameBytes: Int,
        connectTimeoutMs: Int32 = 5_000
    ) async throws -> UnixSocketConnection {
        let ioQueue = DispatchQueue(label: "dev.epsilon.rpc.socket.io", qos: .userInitiated)

        return try await withCheckedThrowingContinuation { continuation in
            ioQueue.async {
                do {
                    let fd = try Self.openSocketDescriptor(path: path, connectTimeoutMs: connectTimeoutMs)
                    let connection = UnixSocketConnection(
                        fd: fd,
                        ioQueue: ioQueue,
                        maxFrameBytes: maxFrameBytes
                    )
                    continuation.resume(returning: connection)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func openSocketDescriptor(path: String, connectTimeoutMs: Int32) throws -> Int32 {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8CString)
        let maxPathBytes = MemoryLayout.size(ofValue: addr.sun_path)

        guard !path.isEmpty, pathBytes.count <= maxPathBytes else {
            throw RpcClientError.ioError(
                "Unix socket path '\(path)' is empty or exceeds sun_path capacity (\(maxPathBytes - 1) bytes)"
            )
        }

        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            pathBytes.withUnsafeBytes { src in
                dst.copyMemory(from: src)
            }
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            let err = errno
            throw RpcClientError.ioError("socket(AF_UNIX) failed: \(errnoDescription(err)) (errno \(err))")
        }

        // Prevent SIGPIPE crashes when writing to a closed peer on Darwin.
        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )

        // Mark FD_CLOEXEC and O_NONBLOCK before connect so I/O never stalls.
        let fdFlags = Darwin.fcntl(fd, F_GETFD)
        if fdFlags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC)
        }
        let statusFlags = Darwin.fcntl(fd, F_GETFL)
        guard statusFlags >= 0, Darwin.fcntl(fd, F_SETFL, statusFlags | O_NONBLOCK) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw RpcClientError.ioError("fcntl(O_NONBLOCK) failed: \(errnoDescription(err)) (errno \(err))")
        }

        let connectResult: Int32 = withUnsafePointer(to: &addr) { addrPtr in
            addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }

        if connectResult == 0 {
            return fd
        }

        let err = errno
        if err == ENOENT || err == ENOTDIR {
            Darwin.close(fd)
            throw RpcClientError.socketNotFound(path)
        }

        if err == EINPROGRESS || err == EAGAIN {
            let timeoutNs = UInt64(max(0, connectTimeoutMs)) &* 1_000_000
            let deadlineNs = DispatchTime.now().uptimeNanoseconds &+ timeoutNs
            var pollRes: Int32 = 0
            while true {
                let nowNs = DispatchTime.now().uptimeNanoseconds
                if nowNs >= deadlineNs {
                    pollRes = 0
                    break
                }
                let remainingMs = Int32(min(UInt64(Int32.max), (deadlineNs - nowNs + 999_999) / 1_000_000))
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                pollRes = Darwin.poll(&pfd, 1, remainingMs)
                if pollRes < 0 && errno == EINTR {
                    continue
                }
                break
            }
            if pollRes <= 0 {
                let pollErr = pollRes == 0 ? ETIMEDOUT : errno
                Darwin.close(fd)
                throw RpcClientError.ioError(
                    "connect(\(path)) timed out or failed: \(errnoDescription(pollErr)) (errno \(pollErr))"
                )
            }
            var soError: Int32 = 0
            var soErrorLen = socklen_t(MemoryLayout<Int32>.size)
            let optRes = Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen)
            if optRes != 0 || soError != 0 {
                let finalErr = optRes != 0 ? errno : soError
                Darwin.close(fd)
                if finalErr == ENOENT || finalErr == ENOTDIR {
                    throw RpcClientError.socketNotFound(path)
                }
                throw RpcClientError.ioError(
                    "connect(\(path)) failed: \(errnoDescription(finalErr)) (errno \(finalErr))"
                )
            }
            return fd
        }

        Darwin.close(fd)
        throw RpcClientError.ioError("connect(\(path)) failed: \(errnoDescription(err)) (errno \(err))")
    }

    func enqueueWrite(
        _ data: Data,
        completion: @escaping @Sendable (Result<Void, RpcClientError>) -> Void
    ) {
        ioQueue.async { [weak self] in
            guard let self else {
                completion(.failure(.disconnected("Socket connection released")))
                return
            }
            guard !self.isClosed, self.fd >= 0 else {
                completion(.failure(.disconnected("Socket is closed")))
                return
            }
            self.writeQueue.append(OutboundWrite(data: data, offset: 0, completion: completion))
            self.flushWrites()
        }
    }

    func close(reason: RpcClientError = .disconnected("Client disconnected")) {
        // Strongly capture `self` so `UnixSocketConnection` cannot deallocate with a suspended
        // `writeSource` before `closeInternal` runs on `ioQueue`.
        ioQueue.async {
            self.closeInternal(reason: reason)
        }
    }

    deinit {
        if let rSource = readSource {
            rSource.cancel()
        }
        if let wSource = writeSource {
            wSource.cancel()
            if !isWriteSourceResumed {
                wSource.resume()
            }
        }
    }

    // MARK: - ioQueue-only methods

    private func handleReadable() {
        guard !isClosed, fd >= 0 else { return }

        // Drain available non-blocking reads in bounded batches so outbound writes can interleave.
        for _ in 0..<16 {
            guard !isClosed, fd >= 0 else { return }

            let currentFd = fd
            let bytesRead: Int = readBuffer.withUnsafeMutableBytes { buf in
                guard let base = buf.baseAddress else { return 0 }
                return Darwin.read(currentFd, base, buf.count)
            }

            if bytesRead > 0 {
                let chunk = Data(bytes: readBuffer, count: bytesRead)
                do {
                    let frames = try framer.append(chunk)
                    if !frames.isEmpty {
                        inboundContinuation.yield(.frames(frames))
                    }
                } catch let err as RpcClientError {
                    closeInternal(reason: err)
                    return
                } catch {
                    closeInternal(reason: .protocolError(error.localizedDescription))
                    return
                }
            } else if bytesRead == 0 {
                closeInternal(reason: .disconnected("Daemon closed connection (EOF)"))
                return
            } else {
                let err = errno
                if err == EINTR {
                    continue
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    return
                }
                if err == ECONNRESET || err == EPIPE {
                    closeInternal(reason: .disconnected("Peer reset connection (\(Self.errnoDescription(err)))"))
                    return
                }
                closeInternal(reason: .ioError("read() failed: \(Self.errnoDescription(err)) (errno \(err))"))
                return
            }
        }
    }

    private func flushWrites() {
        guard !isClosed, fd >= 0 else { return }

        while !writeQueue.isEmpty, !isClosed, fd >= 0 {
            let currentFd = fd
            var head = writeQueue[0]
            let remaining = head.data.count - head.offset

            if remaining <= 0 {
                writeQueue.removeFirst()
                head.completion(.success(()))
                continue
            }

            let written: Int = head.data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return 0 }
                return Darwin.write(currentFd, base.advanced(by: head.offset), remaining)
            }

            if written > 0 {
                head.offset += written
                if head.offset >= head.data.count {
                    writeQueue.removeFirst()
                    head.completion(.success(()))
                } else {
                    writeQueue[0] = head
                }
            } else if written == 0 {
                break
            } else {
                let err = errno
                if err == EINTR {
                    continue
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    break
                }
                if err == EPIPE || err == ECONNRESET {
                    closeInternal(reason: .disconnected("Write failed: \(Self.errnoDescription(err))"))
                    return
                }
                closeInternal(reason: .ioError("write() failed: \(Self.errnoDescription(err)) (errno \(err))"))
                return
            }
        }

        guard !isClosed else { return }

        if writeQueue.isEmpty {
            if isWriteSourceResumed {
                isWriteSourceResumed = false
                writeSource?.suspend()
            }
        } else {
            if !isWriteSourceResumed {
                isWriteSourceResumed = true
                writeSource?.resume()
            }
        }
    }

    private func closeInternal(reason: RpcClientError) {
        guard !isClosed else { return }
        isClosed = true
        fd = -1
        framer.reset()

        let pendingWrites = writeQueue
        writeQueue.removeAll(keepingCapacity: false)
        for item in pendingWrites {
            item.completion(.failure(reason))
        }

        // Cancel both DispatchSources; resume writeSource if suspended so GCD runs its cancel handler
        // and never traps on releasing a suspended source.
        if let rSource = readSource {
            readSource = nil
            rSource.cancel()
        }
        if let wSource = writeSource {
            writeSource = nil
            wSource.cancel()
            if !isWriteSourceResumed {
                isWriteSourceResumed = true
                wSource.resume()
            }
        }

        inboundContinuation.yield(.closed(reason))
        inboundContinuation.finish()
    }

    private static func errnoDescription(_ err: Int32) -> String {
        if let cStr = strerror(err) {
            return String(cString: cStr)
        }
        return "errno \(err)"
    }
}

// MARK: - Actor-based UnixSocketRpcClient

/// Actor-based `AF_UNIX` newline-delimited JSON-RPC client for `~/.epsilon/daemon.sock`.
///
/// Connection behavior for `call(...)`:
/// - If explicitly disconnected via `disconnect()`, throws `RpcClientError.disconnected`.
/// - If never connected yet (and not reconnecting), lazily invokes `connect()` before sending.
/// - If currently reconnecting after an unexpected drop, throws `RpcClientError.disconnected`
///   immediately until the automatic backoff loop re-establishes the socket.
public actor UnixSocketRpcClient: EpsilonTransport {
    public static let maxFrameBytes: Int = 16 * 1024 * 1024

    public let socketPath: String
    public let maxFrameBytes: Int
    public let reconnectPolicy: ReconnectPolicy

    private final class PendingRequest {
        var continuation: CheckedContinuation<JSONValue, any Error>?
        var timeoutTask: Task<Void, Never>?

        init(continuation: CheckedContinuation<JSONValue, any Error>) {
            self.continuation = continuation
        }

        func resume(with result: Result<JSONValue, any Error>) {
            timeoutTask?.cancel()
            timeoutTask = nil
            guard let cont = continuation else { return }
            continuation = nil
            cont.resume(with: result)
        }
    }

    private struct SubscriptionRecord {
        let scope: EventScope
        var lastSeq: UInt64?
    }

    private var connection: UnixSocketConnection?
    private var connectionEpoch: UInt64 = 0
    private var receiveTask: Task<Void, Never>?
    private var reconnectTask: Task<Void, Never>?
    private var isExplicitlyDisconnected: Bool = false
    private var hasEverConnected: Bool = false
    private var state: ConnectionState = .disconnected
    private var nextRequestId: UInt64 = 1
    private var pendingRequests: [RpcId: PendingRequest] = [:]
    private var connectWaiters: [(epoch: UInt64, continuation: CheckedContinuation<Void, any Error>)] = []
    private var activeSubscriptions: [EventScope: SubscriptionRecord] = [:]
    private var eventSubscribers: [UUID: AsyncStream<EventEnvelope>.Continuation] = [:]
    private var stateSubscribers: [UUID: AsyncStream<ConnectionState>.Continuation] = [:]

    public init(
        socketPath: String = defaultDaemonSocketPath(),
        maxFrameBytes: Int = UnixSocketRpcClient.maxFrameBytes,
        reconnectPolicy: ReconnectPolicy = .default
    ) {
        self.socketPath = socketPath
        self.maxFrameBytes = max(1, maxFrameBytes)
        self.reconnectPolicy = reconnectPolicy
    }

    deinit {
        reconnectTask?.cancel()
        receiveTask?.cancel()
        connection?.close()
        for continuation in eventSubscribers.values {
            continuation.finish()
        }
        for continuation in stateSubscribers.values {
            continuation.finish()
        }
    }

    // MARK: - EpsilonTransport

    public func connect() async throws {
        reconnectTask?.cancel()
        reconnectTask = nil
        isExplicitlyDisconnected = false

        if connection != nil, state.isConnected {
            return
        }

        if state == .connecting {
            let waiterEpoch = connectionEpoch
            try await withCheckedThrowingContinuation { continuation in
                connectWaiters.append((epoch: waiterEpoch, continuation: continuation))
            }
            return
        }

        // Advance epoch and cleanly tear down any prior connection (e.g. a reconnect loop socket
        // mid-resubscribe while state is still .reconnecting) before opening a fresh socket.
        connectionEpoch &+= 1
        let epoch = connectionEpoch

        if let priorConn = connection {
            connection = nil
            receiveTask?.cancel()
            receiveTask = nil
            let supersededErr = RpcClientError.disconnected("Superseded by new connect()")
            priorConn.close(reason: supersededErr)
            failAllPendingRequests(with: supersededErr)
        } else if let priorReceive = receiveTask {
            receiveTask = nil
            priorReceive.cancel()
        }

        setState(.connecting)

        do {
            let conn = try await UnixSocketConnection.open(
                path: socketPath,
                maxFrameBytes: maxFrameBytes
            )

            if isExplicitlyDisconnected || epoch != connectionEpoch {
                conn.close()
                let err = RpcClientError.disconnected("Client disconnected during connect")
                resumeConnectWaiters(forEpoch: epoch, with: .failure(err))
                throw err
            }

            self.connection = conn
            self.hasEverConnected = true
            self.receiveTask?.cancel()
            self.receiveTask = Task { [weak self] in
                await self?.runReceiveLoop(connection: conn, epoch: epoch)
            }
            if !activeSubscriptions.isEmpty {
                await resubscribeActiveScopes(epoch: epoch)
                if isExplicitlyDisconnected || epoch != connectionEpoch {
                    let err = RpcClientError.disconnected("Connection dropped during re-subscribe")
                    resumeConnectWaiters(forEpoch: epoch, with: .failure(err))
                    throw err
                }
            }
            if epoch == connectionEpoch {
                setState(.connected(socketPath: socketPath))
                resumeConnectWaiters(forEpoch: epoch, with: .success(()))
            }
        } catch {
            if !isExplicitlyDisconnected && epoch == connectionEpoch {
                setState(.failed(error.localizedDescription))
            }
            resumeConnectWaiters(forEpoch: epoch, with: .failure(error))
            throw error
        }
    }

    public func disconnect() async {
        isExplicitlyDisconnected = true
        connectionEpoch &+= 1

        reconnectTask?.cancel()
        reconnectTask = nil
        receiveTask?.cancel()
        receiveTask = nil

        let conn = connection
        connection = nil
        conn?.close(reason: .disconnected("Client disconnected"))

        let disconnectErr = RpcClientError.disconnected("Client disconnected")
        resumeConnectWaiters(forEpoch: nil, with: .failure(disconnectErr))
        failAllPendingRequests(with: disconnectErr)
        activeSubscriptions.removeAll()
        setState(.disconnected)
    }

    public func call(
        method: String,
        params: JSONValue = .object([:]),
        timeoutSeconds: Double = 15.0
    ) async throws -> JSONValue {
        if isExplicitlyDisconnected {
            throw RpcClientError.disconnected("Client disconnected")
        }

        if connection == nil {
            if !hasEverConnected && reconnectTask == nil {
                try await connect()
            } else {
                throw RpcClientError.disconnected("Transport is reconnecting")
            }
        }

        guard let conn = connection else {
            throw RpcClientError.disconnected("Socket is not connected")
        }

        if timeoutSeconds <= 0 {
            throw RpcClientError.timeout(method: method, seconds: timeoutSeconds)
        }

        if Task.isCancelled {
            throw CancellationError()
        }

        let id = RpcId.number(nextRequestId)
        nextRequestId &+= 1

        let request = RpcRequest(id: id, method: method, params: params)
        var payload: Data
        do {
            payload = try JSONEncoder().encode(request)
        } catch {
            throw RpcClientError.protocolError("Failed to encode RPC request '\(method)': \(error.localizedDescription)")
        }

        if payload.count > maxFrameBytes {
            throw RpcClientError.frameTooLarge(payload.count)
        }
        payload.append(0x0A)

        let epoch = connectionEpoch

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<JSONValue, any Error>) in
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                self.registerAndSend(
                    id: id,
                    method: method,
                    payload: payload,
                    timeoutSeconds: timeoutSeconds,
                    connection: conn,
                    epoch: epoch,
                    continuation: continuation
                )
            }
        } onCancel: {
            Task { [weak self] in
                await self?.cancelPendingRequest(id: id)
            }
        }
    }

    public func subscribe(scope: EventScope, afterSeq: UInt64? = nil) async throws -> JSONValue {
        if isExplicitlyDisconnected {
            throw RpcClientError.disconnected("Client disconnected")
        }

        let previousRecord = activeSubscriptions[scope]
        let effectiveSeq = afterSeq ?? previousRecord?.lastSeq

        // Record subscription scope BEFORE sending events.subscribe so concurrent events
        // arriving with/before the ack are tracked and never lost.
        activeSubscriptions[scope] = SubscriptionRecord(scope: scope, lastSeq: effectiveSeq)

        let params = Self.buildSubscribeParams(scope: scope, afterSeq: afterSeq)

        do {
            let ack = try await call(method: "events.subscribe", params: params, timeoutSeconds: 15.0)
            updateSubscriptionSeqFromAck(scope: scope, ack: ack)
            return ack
        } catch let err as RpcClientError {
            // If the daemon explicitly rejected the subscription, roll back a brand-new registration.
            if case .rpc = err {
                if let previousRecord {
                    activeSubscriptions[scope] = previousRecord
                } else {
                    activeSubscriptions.removeValue(forKey: scope)
                }
            }
            throw err
        }
    }

    public func eventStream() async -> AsyncStream<EventEnvelope> {
        let id = UUID()
        let (stream, continuation) = AsyncStream.makeStream(of: EventEnvelope.self)
        eventSubscribers[id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task {
                await self?.removeEventSubscriber(id: id)
            }
        }
        return stream
    }

    public func connectionStateStream() async -> AsyncStream<ConnectionState> {
        let id = UUID()
        let (stream, continuation) = AsyncStream.makeStream(of: ConnectionState.self)
        stateSubscribers[id] = continuation
        continuation.yield(state)
        continuation.onTermination = { [weak self] _ in
            Task {
                await self?.removeStateSubscriber(id: id)
            }
        }
        return stream
    }

    // MARK: - Request Registration, Timeout, and Cancellation

    private func registerAndSend(
        id: RpcId,
        method: String,
        payload: Data,
        timeoutSeconds: Double,
        connection: UnixSocketConnection,
        epoch: UInt64,
        continuation: CheckedContinuation<JSONValue, any Error>
    ) {
        let pending = PendingRequest(continuation: continuation)
        if timeoutSeconds.isFinite {
            let clampedSeconds = min(timeoutSeconds, Double(UInt64.max / 1_000_000_000))
            let timeoutNs = UInt64(max(1.0, (clampedSeconds * 1_000_000_000.0).rounded()))
            pending.timeoutTask = Task { [weak self] in
                do {
                    try await Task.sleep(nanoseconds: timeoutNs)
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                await self?.timeoutPendingRequest(id: id, method: method, seconds: timeoutSeconds)
            }
        }

        pendingRequests[id] = pending

        connection.enqueueWrite(payload) { [weak self] result in
            if case .failure(let error) = result {
                Task {
                    await self?.handleWriteFailure(id: id, error: error, epoch: epoch)
                }
            }
        }
    }

    private func timeoutPendingRequest(id: RpcId, method: String, seconds: Double) {
        pendingRequests.removeValue(forKey: id)?.resume(
            with: .failure(RpcClientError.timeout(method: method, seconds: seconds))
        )
    }

    private func cancelPendingRequest(id: RpcId) {
        pendingRequests.removeValue(forKey: id)?.resume(with: .failure(CancellationError()))
    }

    private func handleWriteFailure(id: RpcId, error: RpcClientError, epoch: UInt64) {
        let waiterError: RpcClientError
        switch error {
        case .disconnected, .frameTooLarge:
            waiterError = error
        default:
            waiterError = .disconnected(error.localizedDescription)
        }
        pendingRequests.removeValue(forKey: id)?.resume(with: .failure(waiterError))

        if epoch == connectionEpoch {
            handleConnectionClosed(epoch: epoch, error: error)
        }
    }

    private func failAllPendingRequests(with error: RpcClientError) {
        let entries = pendingRequests
        pendingRequests.removeAll()
        for pending in entries.values {
            pending.resume(with: .failure(error))
        }
    }

    private func resumeConnectWaiters(forEpoch epoch: UInt64?, with result: Result<Void, any Error>) {
        if let epoch {
            var remaining: [(epoch: UInt64, continuation: CheckedContinuation<Void, any Error>)] = []
            var matching: [CheckedContinuation<Void, any Error>] = []
            for entry in connectWaiters {
                if entry.epoch == epoch {
                    matching.append(entry.continuation)
                } else {
                    remaining.append(entry)
                }
            }
            connectWaiters = remaining
            for waiter in matching {
                waiter.resume(with: result)
            }
        } else {
            let waiters = connectWaiters
            connectWaiters.removeAll()
            for entry in waiters {
                entry.continuation.resume(with: result)
            }
        }
    }

    // MARK: - Inbound Receive Loop & Dispatch

    private func runReceiveLoop(connection: UnixSocketConnection, epoch: UInt64) async {
        for await signal in connection.inboundStream {
            if Task.isCancelled || epoch != connectionEpoch {
                return
            }
            switch signal {
            case .frames(let rawFrames):
                for frameData in rawFrames {
                    if epoch != connectionEpoch {
                        return
                    }
                    do {
                        let frame = try ServerFrame.decode(from: frameData)
                        handleServerFrame(frame)
                    } catch let err as RpcClientError {
                        connection.close(reason: err)
                        handleConnectionClosed(epoch: epoch, error: err)
                        return
                    } catch {
                        let protoErr = RpcClientError.protocolError(
                            "Malformed server frame: \(error.localizedDescription)"
                        )
                        connection.close(reason: protoErr)
                        handleConnectionClosed(epoch: epoch, error: protoErr)
                        return
                    }
                }
            case .closed(let error):
                handleConnectionClosed(epoch: epoch, error: error)
                return
            }
        }

        // Stream finished without an explicit .closed signal.
        if epoch == connectionEpoch {
            handleConnectionClosed(epoch: epoch, error: .disconnected("Connection stream terminated"))
        }
    }

    private func handleServerFrame(_ frame: ServerFrame) {
        switch frame {
        case .response(let id, let result, let error):
            guard let pending = pendingRequests.removeValue(forKey: id) else {
                return
            }
            if let error {
                pending.resume(with: .failure(RpcClientError.rpc(error)))
            } else {
                pending.resume(with: .success(result ?? .null))
            }
        case .event(let envelope):
            if var record = activeSubscriptions[envelope.scope] {
                if let prev = record.lastSeq {
                    record.lastSeq = max(prev, envelope.seq)
                } else {
                    record.lastSeq = envelope.seq
                }
                activeSubscriptions[envelope.scope] = record
            }
            for continuation in eventSubscribers.values {
                continuation.yield(envelope)
            }
        }
    }

    // MARK: - Reconnection & Automatic Re-Subscription

    private func handleConnectionClosed(epoch: UInt64, error: RpcClientError) {
        guard epoch == connectionEpoch else { return }
        // Advance epoch immediately so duplicate close notifications (e.g. write error + EOF)
        // for the same connection never trigger teardown/reconnect twice.
        connectionEpoch &+= 1

        let conn = connection
        connection = nil
        conn?.close(reason: error)

        let waiterError: RpcClientError
        switch error {
        case .frameTooLarge, .disconnected:
            waiterError = error
        default:
            waiterError = .disconnected(error.localizedDescription)
        }
        failAllPendingRequests(with: waiterError)

        if isExplicitlyDisconnected {
            setState(.disconnected)
            return
        }

        guard reconnectPolicy.enabled else {
            setState(.disconnected)
            return
        }

        startReconnectLoop(initialError: error.localizedDescription)
    }

    private func startReconnectLoop(initialError: String?) {
        reconnectTask?.cancel()
        reconnectTask = Task { [weak self] in
            await self?.runReconnectLoop(initialError: initialError)
        }
    }

    private func runReconnectLoop(initialError: String?) async {
        var attempt = 1
        var lastError = initialError

        while !Task.isCancelled && !isExplicitlyDisconnected {
            let delayMs = reconnectPolicy.delayMilliseconds(forAttempt: attempt)
            setState(.reconnecting(attempt: attempt, nextRetryMs: delayMs, lastError: lastError))

            do {
                try await Task.sleep(nanoseconds: delayMs &* 1_000_000)
            } catch {
                return
            }

            if Task.isCancelled || isExplicitlyDisconnected {
                return
            }

            connectionEpoch &+= 1
            let epoch = connectionEpoch

            do {
                let conn = try await UnixSocketConnection.open(
                    path: socketPath,
                    maxFrameBytes: maxFrameBytes
                )

                if Task.isCancelled || isExplicitlyDisconnected || epoch != connectionEpoch {
                    conn.close()
                    return
                }

                self.connection = conn
                self.hasEverConnected = true
                self.receiveTask?.cancel()
                self.receiveTask = Task { [weak self] in
                    await self?.runReceiveLoop(connection: conn, epoch: epoch)
                }
                self.reconnectTask = nil

                // Re-subscribe all previously active scopes before signalling .connected so
                // consumers never miss post-reconnect events.
                await self.resubscribeActiveScopes(epoch: epoch)

                if !Task.isCancelled && !isExplicitlyDisconnected && epoch == connectionEpoch {
                    setState(.connected(socketPath: socketPath))
                }
                return
            } catch {
                lastError = error.localizedDescription
                attempt += 1
            }
        }
    }

    private func resubscribeActiveScopes(epoch: UInt64) async {
        let snapshot = Array(activeSubscriptions.values)
        for record in snapshot {
            guard epoch == connectionEpoch, !isExplicitlyDisconnected else { return }
            let params = Self.buildSubscribeParams(scope: record.scope, afterSeq: record.lastSeq)
            do {
                let ack = try await call(method: "events.subscribe", params: params, timeoutSeconds: 15.0)
                updateSubscriptionSeqFromAck(scope: record.scope, ack: ack)
            } catch {
                // If connection dropped during re-subscribe, runReceiveLoop schedules the next reconnect.
                if epoch != connectionEpoch || isExplicitlyDisconnected {
                    return
                }
            }
        }
    }

    private func updateSubscriptionSeqFromAck(scope: EventScope, ack: JSONValue) {
        guard var record = activeSubscriptions[scope] else { return }
        let replayed = ack["replayed"]?.uint64Value ?? 0
        let snapshotRequired = ack["snapshot_required"]?.boolValue ?? false
        if replayed == 0 && !snapshotRequired, let latestSeq = ack["latest_seq"]?.uint64Value {
            record.lastSeq = max(record.lastSeq ?? 0, latestSeq)
            activeSubscriptions[scope] = record
        }
    }

    private static func buildSubscribeParams(scope: EventScope, afterSeq: UInt64?) -> JSONValue {
        var scopeObj: [String: JSONValue]
        switch scope {
        case .global:
            scopeObj = ["kind": .string("global")]
        case .session(let id):
            scopeObj = ["kind": .string("session"), "id": .string(id)]
        case .swarm(let id):
            scopeObj = ["kind": .string("swarm"), "id": .string(id)]
        }

        var params: [String: JSONValue] = ["scope": .object(scopeObj)]
        if let afterSeq {
            params["after_seq"] = .uint(afterSeq)
        }
        return .object(params)
    }

    // MARK: - Broadcast Helpers

    private func setState(_ newState: ConnectionState) {
        guard state != newState else { return }
        state = newState
        for continuation in stateSubscribers.values {
            continuation.yield(newState)
        }
    }

    private func removeEventSubscriber(id: UUID) {
        eventSubscribers.removeValue(forKey: id)
    }

    private func removeStateSubscriber(id: UUID) {
        stateSubscribers.removeValue(forKey: id)
    }
}
