import Dispatch
import Foundation
import Testing
#if canImport(Darwin)
import Darwin
#endif
@testable import EpsilonShared

// MARK: - Local AF_UNIX Test Server Harness

private final class TestUnixServer: @unchecked Sendable {
    let socketPath: String
    private let lock = NSLock()
    private var listenFd: Int32 = -1
    private var acceptedFds: [Int32] = []
    private var isStopped = false
    private let queue = DispatchQueue(label: "dev.epsilon.rpc.test.server", attributes: .concurrent)

    static func makeTempSocketPath() -> String {
        let shortId = String(UUID().uuidString.prefix(8)).lowercased()
        return "/tmp/eps-test-\(shortId).sock"
    }

    init(
        socketPath: String = TestUnixServer.makeTempSocketPath(),
        onConnection: @escaping @Sendable (Int32, Int) -> Void
    ) throws {
        self.socketPath = socketPath
        try startListening(onConnection: onConnection)
    }

    private func startListening(onConnection: @escaping @Sendable (Int32, Int) -> Void) throws {
        _ = Darwin.unlink(socketPath)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(socketPath.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            bytes.withUnsafeBytes { src in
                dst.copyMemory(from: src)
            }
        }

        let bindRes: Int32 = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.bind(fd, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            _ = Darwin.unlink(socketPath)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        lock.lock()
        self.listenFd = fd
        self.isStopped = false
        lock.unlock()

        queue.async { [weak self] in
            var connIndex = 0
            while true {
                guard let self else { return }
                let clientFd = Darwin.accept(fd, nil, nil)
                if clientFd < 0 {
                    let err = errno
                    if err == EINTR { continue }
                    return
                }

                var noSigPipe: Int32 = 1
                _ = Darwin.setsockopt(
                    clientFd,
                    SOL_SOCKET,
                    SO_NOSIGPIPE,
                    &noSigPipe,
                    socklen_t(MemoryLayout<Int32>.size)
                )

                self.lock.lock()
                if self.isStopped {
                    self.lock.unlock()
                    Darwin.close(clientFd)
                    return
                }
                self.acceptedFds.append(clientFd)
                connIndex += 1
                let currentIndex = connIndex
                self.lock.unlock()

                self.queue.async {
                    onConnection(clientFd, currentIndex)
                    self.closeClientFd(clientFd)
                }
            }
        }
    }

    func closeClientFd(_ fd: Int32) {
        lock.lock()
        if let idx = acceptedFds.firstIndex(of: fd) {
            acceptedFds.remove(at: idx)
            lock.unlock()
            Darwin.close(fd)
        } else {
            lock.unlock()
        }
    }

    func stop(unlinkSocket: Bool = true) {
        lock.lock()
        if isStopped {
            lock.unlock()
            if unlinkSocket { _ = Darwin.unlink(socketPath) }
            return
        }
        isStopped = true
        let lfd = listenFd
        listenFd = -1
        let clients = acceptedFds
        acceptedFds.removeAll()
        lock.unlock()

        if lfd >= 0 {
            _ = Darwin.shutdown(lfd, SHUT_RDWR)
            Darwin.close(lfd)
        }
        for cfd in clients {
            _ = Darwin.shutdown(cfd, SHUT_RDWR)
            Darwin.close(cfd)
        }
        if unlinkSocket {
            _ = Darwin.unlink(socketPath)
        }
    }

    deinit {
        stop(unlinkSocket: true)
    }

    // MARK: - Blocking socket helpers (safe on server's GCD threads)

    static func readLine(fd: Int32) -> Data? {
        var buffer = Data()
        var byte: UInt8 = 0
        while true {
            let n = Darwin.read(fd, &byte, 1)
            if n > 0 {
                if byte == 0x0A {
                    return buffer
                }
                buffer.append(byte)
            } else if n == 0 {
                return buffer.isEmpty ? nil : buffer
            } else {
                if errno == EINTR { continue }
                return nil
            }
        }
    }

    @discardableResult
    static func writeAll(fd: Int32, data: Data) -> Bool {
        var offset = 0
        while offset < data.count {
            let remaining = data.count - offset
            let n: Int = data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: offset), remaining)
            }
            if n > 0 {
                offset += n
            } else if n < 0 && errno == EINTR {
                continue
            } else {
                return false
            }
        }
        return true
    }

    static func decodeRequest(_ data: Data) -> RpcRequest? {
        try? JSONDecoder().decode(RpcRequest.self, from: data)
    }

    static func responseLine(id: RpcId, result: JSONValue) -> Data {
        let obj: JSONValue = .object([
            "frame": .string("response"),
            "id": idToJSON(id),
            "result": result,
        ])
        var data = (try? JSONEncoder().encode(obj)) ?? Data()
        data.append(0x0A)
        return data
    }

    static func errorLine(id: RpcId, code: Int32, message: String) -> Data {
        let obj: JSONValue = .object([
            "frame": .string("response"),
            "id": idToJSON(id),
            "error": .object([
                "code": .int(Int64(code)),
                "message": .string(message),
            ]),
        ])
        var data = (try? JSONEncoder().encode(obj)) ?? Data()
        data.append(0x0A)
        return data
    }

    static func eventLine(seq: UInt64, scope: EventScope, event: JSONValue) -> Data {
        let scopeJSON: JSONValue
        switch scope {
        case .global:
            scopeJSON = .object(["kind": .string("global")])
        case .session(let id):
            scopeJSON = .object(["kind": .string("session"), "id": .string(id)])
        case .swarm(let id):
            scopeJSON = .object(["kind": .string("swarm"), "id": .string(id)])
        }
        let obj: JSONValue = .object([
            "frame": .string("event"),
            "seq": .uint(seq),
            "scope": scopeJSON,
            "event": event,
        ])
        var data = (try? JSONEncoder().encode(obj)) ?? Data()
        data.append(0x0A)
        return data
    }

    private static func idToJSON(_ id: RpcId) -> JSONValue {
        switch id {
        case .number(let n): return .uint(n)
        case .string(let s): return .string(s)
        }
    }
}

/// Thread-safe box for capturing test observations across GCD server callbacks.
private final class LockedArray<Element: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [Element] = []

    func append(_ element: Element) {
        lock.lock()
        storage.append(element)
        lock.unlock()
    }

    var snapshot: [Element] {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

// MARK: - RpcClient Tests

@Suite("RpcClient Seam Tests")
struct RpcClientTests {
    @Test("ServerFrame decodes response and event frames")
    func serverFrameDecoding() throws {
        let respData = Data(#"{"frame":"response","id":1,"result":{"ok":true}}"#.utf8)
        let resp = try ServerFrame.decode(from: respData)
        guard case .response(let id, let result, let error) = resp else {
            Issue.record("Expected response frame")
            return
        }
        #expect(id == .number(1))
        #expect(result?["ok"]?.boolValue == true)
        #expect(error == nil)

        let evtData = Data(#"{"frame":"event","seq":7,"scope":{"kind":"global"},"event":{"type":"board_posted"}}"#.utf8)
        let evt = try ServerFrame.decode(from: evtData)
        guard case .event(let envelope) = evt else {
            Issue.record("Expected event frame")
            return
        }
        #expect(envelope.seq == 7)
        #expect(envelope.scope == .global)
        #expect(envelope.eventType == "board_posted")
    }

    @Test("Connect surfaces socketNotFound and rejects oversized socket paths")
    func socketNotFoundAndPathValidation() async {
        let missingPath = TestUnixServer.makeTempSocketPath()
        let missingClient = UnixSocketRpcClient(socketPath: missingPath, reconnectPolicy: .disabled)
        do {
            try await missingClient.connect()
            Issue.record("Expected socketNotFound error")
        } catch let err as RpcClientError {
            #expect(err == .socketNotFound(missingPath))
        } catch {
            Issue.record("Unexpected error: \(error)")
        }

        let tooLongPath = "/tmp/" + String(repeating: "a", count: 120) + ".sock"
        let longClient = UnixSocketRpcClient(socketPath: tooLongPath, reconnectPolicy: .disabled)
        do {
            try await longClient.connect()
            Issue.record("Expected ioError for oversized sun_path")
        } catch let err as RpcClientError {
            if case .ioError = err {
                // expected
            } else {
                Issue.record("Expected .ioError, got \(err)")
            }
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    @Test("1. Partial reads: single JSON response dripped a few bytes at a time")
    func partialReads() async throws {
        let server = try TestUnixServer { fd, _ in
            guard let line = TestUnixServer.readLine(fd: fd),
                  let req = TestUnixServer.decodeRequest(line) else { return }

            var response = TestUnixServer.responseLine(
                id: req.id,
                result: .object([
                    "echo": req.params["msg"] ?? .null,
                    "status": .string("dripped-ok"),
                ])
            )
            // Also inject CRLF & blank lines before the dripped response to test whitespace tolerance.
            let prefix = Data("\r\n   \t \n".utf8)
            response.insert(contentsOf: prefix, at: 0)
            // Replace trailing \n with \r\n to exercise CR stripping.
            response.removeLast()
            response.append(contentsOf: [0x0D, 0x0A])

            var idx = 0
            while idx < response.count {
                let end = min(idx + 3, response.count)
                let slice = Data(response[idx..<end])
                _ = TestUnixServer.writeAll(fd: fd, data: slice)
                usleep(1_000) // 1ms between 3-byte chunks
                idx = end
            }
        }
        defer { server.stop() }

        let client = UnixSocketRpcClient(socketPath: server.socketPath, reconnectPolicy: .disabled)
        defer { Task { await client.disconnect() } }

        try await client.connect()
        let result = try await client.call(
            method: "daemon.echo",
            params: .object(["msg": .string("hello-fragmented-world")]),
            timeoutSeconds: 5.0
        )

        #expect(result["echo"]?.stringValue == "hello-fragmented-world")
        #expect(result["status"]?.stringValue == "dripped-ok")
    }

    @Test("2. Coalesced multi-frame reads: 3 responses + 2 events in a single write()")
    func coalescedMultiFrameReads() async throws {
        let server = try TestUnixServer { fd, _ in
            var reqs: [RpcRequest] = []
            for _ in 0..<3 {
                guard let line = TestUnixServer.readLine(fd: fd),
                      let req = TestUnixServer.decodeRequest(line) else { return }
                reqs.append(req)
            }

            var combined = Data()
            combined.append(TestUnixServer.eventLine(
                seq: 1,
                scope: .global,
                event: .object(["type": .string("evt_one")])
            ))
            combined.append(TestUnixServer.responseLine(
                id: reqs[0].id,
                result: .object(["method": .string(reqs[0].method)])
            ))
            combined.append(TestUnixServer.responseLine(
                id: reqs[1].id,
                result: .object(["method": .string(reqs[1].method)])
            ))
            combined.append(TestUnixServer.eventLine(
                seq: 2,
                scope: .global,
                event: .object(["type": .string("evt_two")])
            ))
            combined.append(TestUnixServer.responseLine(
                id: reqs[2].id,
                result: .object(["method": .string(reqs[2].method)])
            ))

            _ = TestUnixServer.writeAll(fd: fd, data: combined)
        }
        defer { server.stop() }

        let client = UnixSocketRpcClient(socketPath: server.socketPath, reconnectPolicy: .disabled)
        defer { Task { await client.disconnect() } }

        try await client.connect()
        let events = await client.eventStream()

        let collector = Task<[EventEnvelope], Never> {
            var collected: [EventEnvelope] = []
            for await env in events {
                collected.append(env)
                if collected.count == 2 { break }
            }
            return collected
        }

        async let r0 = client.call(method: "m0", params: .object([:]), timeoutSeconds: 5.0)
        async let r1 = client.call(method: "m1", params: .object([:]), timeoutSeconds: 5.0)
        async let r2 = client.call(method: "m2", params: .object([:]), timeoutSeconds: 5.0)

        let results = try await [r0, r1, r2]
        #expect(results[0]["method"]?.stringValue == "m0")
        #expect(results[1]["method"]?.stringValue == "m1")
        #expect(results[2]["method"]?.stringValue == "m2")

        let receivedEvents = await collector.value
        #expect(receivedEvents.count == 2)
        #expect(receivedEvents[0].seq == 1)
        #expect(receivedEvents[0].eventType == "evt_one")
        #expect(receivedEvents[1].seq == 2)
        #expect(receivedEvents[1].eventType == "evt_two")
    }

    @Test("3. Large frame >64KB (~200KB payload) round-trips cleanly")
    func largeFrameRoundTrip() async throws {
        let server = try TestUnixServer { fd, _ in
            guard let line = TestUnixServer.readLine(fd: fd),
                  let req = TestUnixServer.decodeRequest(line) else { return }
            let echoed = req.params["blob"]?.stringValue ?? ""
            let resp = TestUnixServer.responseLine(
                id: req.id,
                result: .object([
                    "length": .int(Int64(echoed.count)),
                    "blob": .string(echoed),
                ])
            )
            _ = TestUnixServer.writeAll(fd: fd, data: resp)
        }
        defer { server.stop() }

        let client = UnixSocketRpcClient(socketPath: server.socketPath, reconnectPolicy: .disabled)
        defer { Task { await client.disconnect() } }

        try await client.connect()
        let bigPayload = String(repeating: "0123456789abcdef", count: 13_000) // 208,000 bytes
        let res = try await client.call(
            method: "blob.echo",
            params: .object(["blob": .string(bigPayload)]),
            timeoutSeconds: 10.0
        )

        #expect(res["length"]?.intValue == Int64(bigPayload.count))
        #expect(res["blob"]?.stringValue == bigPayload)
    }

    @Test("4. Frame exceeding maxFrameBytes is rejected cleanly without unbounded growth")
    func frameTooLargeRejected() async throws {
        // 4a. Direct BoundedLineFramer test (both without newline and with newline).
        var framer = BoundedLineFramer(maxFrameBytes: 64)
        let chunkA = Data(repeating: 0x41, count: 40)
        #expect(try framer.append(chunkA).isEmpty)
        #expect(framer.bufferedByteCount == 40)

        let chunkB = Data(repeating: 0x42, count: 30) // 70 > 64 without newline
        do {
            _ = try framer.append(chunkB)
            Issue.record("Expected frameTooLarge without newline")
        } catch let err as RpcClientError {
            #expect(err == .frameTooLarge(70))
            #expect(framer.bufferedByteCount == 0)
        }

        // 4b. Live socket test with tight maxFrameBytes = 512.
        let server = try TestUnixServer { fd, _ in
            guard let _ = TestUnixServer.readLine(fd: fd) else { return }
            // Send 2048 bytes with NO newline.
            let huge = Data(repeating: 0x78, count: 2048)
            _ = TestUnixServer.writeAll(fd: fd, data: huge)
            usleep(50_000)
        }
        defer { server.stop() }

        let client = UnixSocketRpcClient(
            socketPath: server.socketPath,
            maxFrameBytes: 512,
            reconnectPolicy: .disabled
        )
        defer { Task { await client.disconnect() } }

        try await client.connect()
        do {
            _ = try await client.call(method: "huge.reply", params: .object([:]), timeoutSeconds: 5.0)
            Issue.record("Expected frameTooLarge error")
        } catch let err as RpcClientError {
            if case .frameTooLarge(let bytes) = err {
                #expect(bytes > 512)
            } else {
                Issue.record("Expected .frameTooLarge, got \(err)")
            }
        }
    }

    @Test("5. Out-of-order multiplexed concurrent RPC responses (replies 3, 1, 2)")
    func outOfOrderMultiplexedResponses() async throws {
        let server = try TestUnixServer { fd, _ in
            var reqs: [RpcRequest] = []
            for _ in 0..<3 {
                guard let line = TestUnixServer.readLine(fd: fd),
                      let req = TestUnixServer.decodeRequest(line) else { return }
                reqs.append(req)
            }

            // Reply strictly out of order: 3rd, 1st, 2nd (plus test structured RPC error on 2nd).
            let order = [2, 0, 1]
            for idx in order {
                let req = reqs[idx]
                let frame: Data
                if req.method == "req.two" {
                    frame = TestUnixServer.errorLine(id: req.id, code: -32001, message: "boom-two")
                } else {
                    frame = TestUnixServer.responseLine(
                        id: req.id,
                        result: .object(["method": .string(req.method)])
                    )
                }
                _ = TestUnixServer.writeAll(fd: fd, data: frame)
            }
        }
        defer { server.stop() }

        let client = UnixSocketRpcClient(socketPath: server.socketPath, reconnectPolicy: .disabled)
        defer { Task { await client.disconnect() } }

        try await client.connect()

        async let first = client.call(method: "req.one", params: .object([:]), timeoutSeconds: 5.0)
        async let secondResult: Result<JSONValue, Error> = {
            do {
                return .success(try await client.call(method: "req.two", params: .object([:]), timeoutSeconds: 5.0))
            } catch {
                return .failure(error)
            }
        }()
        async let third = client.call(method: "req.three", params: .object([:]), timeoutSeconds: 5.0)

        let (r1, r2, r3) = try await (first, secondResult, third)
        #expect(r1["method"]?.stringValue == "req.one")
        #expect(r3["method"]?.stringValue == "req.three")

        switch r2 {
        case .success:
            Issue.record("Expected RPC error for req.two")
        case .failure(let error):
            #expect(
                (error as? RpcClientError) == .rpc(RpcErrorPayload(code: -32001, message: "boom-two"))
            )
        }
    }

    @Test("6. Per-request timeout and Task cancellation keep connection healthy for subsequent RPCs")
    func perRequestTimeoutAndCancellation() async throws {
        let (cancelSeenStream, cancelSeenCont) = AsyncStream.makeStream(of: Void.self)

        let server = try TestUnixServer { fd, _ in
            while let line = TestUnixServer.readLine(fd: fd),
                  let req = TestUnixServer.decodeRequest(line) {
                if req.method == "slow.hold" {
                    continue
                }
                if req.method == "slow.cancel" {
                    cancelSeenCont.yield(())
                    continue
                }
                let resp = TestUnixServer.responseLine(
                    id: req.id,
                    result: .object(["ok": .bool(true), "method": .string(req.method)])
                )
                _ = TestUnixServer.writeAll(fd: fd, data: resp)
            }
        }
        defer {
            cancelSeenCont.finish()
            server.stop()
        }

        let client = UnixSocketRpcClient(socketPath: server.socketPath, reconnectPolicy: .disabled)
        defer { Task { await client.disconnect() } }

        try await client.connect()

        // 6a. Timeout test
        do {
            _ = try await client.call(method: "slow.hold", params: .object([:]), timeoutSeconds: 0.08)
            Issue.record("Expected timeout error")
        } catch let err as RpcClientError {
            #expect(err == .timeout(method: "slow.hold", seconds: 0.08))
        }

        // 6b. Task cancellation test (cancel deterministically once server receives slow.cancel)
        let cancelTask = Task {
            try await client.call(method: "slow.cancel", params: .object([:]), timeoutSeconds: 10.0)
        }
        for await _ in cancelSeenStream {
            break
        }
        cancelTask.cancel()
        do {
            _ = try await cancelTask.value
            Issue.record("Expected CancellationError")
        } catch is CancellationError {
            // expected
        }

        // 6c. Subsequent RPC on the same connection still succeeds
        let ok = try await client.call(method: "daemon.ping", params: .object([:]), timeoutSeconds: 5.0)
        #expect(ok["ok"]?.boolValue == true)
        #expect(ok["method"]?.stringValue == "daemon.ping")
    }

    @Test("7. Disconnect cleanup fails pending calls cleanly and explicit disconnect prevents auto-reconnect")
    func disconnectCleanup() async throws {
        let server = try TestUnixServer { fd, _ in
            // Read the request then immediately drop the connection without replying.
            _ = TestUnixServer.readLine(fd: fd)
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
        defer { server.stop() }

        let client = UnixSocketRpcClient(socketPath: server.socketPath, reconnectPolicy: .disabled)
        try await client.connect()

        do {
            _ = try await client.call(method: "will.drop", params: .object([:]), timeoutSeconds: 5.0)
            Issue.record("Expected disconnected error when server drops mid-flight")
        } catch let err as RpcClientError {
            if case .disconnected = err {
                // expected
            } else {
                Issue.record("Expected .disconnected, got \(err)")
            }
        }

        // Explicit disconnect followed by call must fail immediately with .disconnected.
        await client.disconnect()
        do {
            _ = try await client.call(method: "after.disconnect", params: .object([:]), timeoutSeconds: 2.0)
            Issue.record("Expected disconnected error after explicit disconnect()")
        } catch let err as RpcClientError {
            if case .disconnected = err {
                // expected
            } else {
                Issue.record("Expected .disconnected, got \(err)")
            }
        }
    }

    @Test("7b. subscribe() after explicit disconnect fails with .disconnected and leaves no phantom subscription on reconnect")
    func subscribeAfterExplicitDisconnectLeavesNoPhantomSubscription() async throws {
        let seenMethods = LockedArray<String>()

        let server = try TestUnixServer { fd, _ in
            while let line = TestUnixServer.readLine(fd: fd),
                  let req = TestUnixServer.decodeRequest(line) {
                seenMethods.append(req.method)
                let resp = TestUnixServer.responseLine(
                    id: req.id,
                    result: .object(["ok": .bool(true), "method": .string(req.method)])
                )
                _ = TestUnixServer.writeAll(fd: fd, data: resp)
            }
        }
        defer { server.stop() }

        let client = UnixSocketRpcClient(socketPath: server.socketPath, reconnectPolicy: .disabled)
        defer { Task { await client.disconnect() } }

        try await client.connect()
        await client.disconnect()

        // Calling subscribe() while explicitly disconnected must fail with .disconnected.
        do {
            _ = try await client.subscribe(scope: .swarm("phantom-swarm"), afterSeq: 5)
            Issue.record("Expected disconnected error when subscribing after explicit disconnect()")
        } catch let err as RpcClientError {
            if case .disconnected = err {
                // expected
            } else {
                Issue.record("Expected .disconnected, got \(err)")
            }
        }

        // Reconnect and execute a normal RPC; server must NOT receive any phantom events.subscribe!
        try await client.connect()
        let ping = try await client.call(method: "daemon.ping", params: .object([:]), timeoutSeconds: 5.0)
        #expect(ping["ok"]?.boolValue == true)
        #expect(seenMethods.snapshot == ["daemon.ping"])
    }

    @Test("8. Live event push via events.subscribe (including event arriving immediately before ack + multi-consumer)")
    func liveEventPushSubscribe() async throws {
        let capturedSubscribeParams = LockedArray<JSONValue>()

        let server = try TestUnixServer { fd, _ in
            guard let line = TestUnixServer.readLine(fd: fd),
                  let req = TestUnixServer.decodeRequest(line) else { return }

            if req.method == "events.subscribe" {
                capturedSubscribeParams.append(req.params)

                // Send an event BEFORE the subscribe ack in the same write to test atomic registration,
                // then send another live event right after.
                var burst = Data()
                burst.append(TestUnixServer.eventLine(
                    seq: 10,
                    scope: .swarm("sw-alpha"),
                    event: .object(["type": .string("board_posted"), "body": .string("before-ack")])
                ))
                burst.append(TestUnixServer.responseLine(
                    id: req.id,
                    result: .object([
                        "subscribed": .bool(true),
                        "latest_seq": .uint(10),
                        "replayed": .uint(0),
                        "snapshot_required": .bool(false),
                    ])
                ))
                _ = TestUnixServer.writeAll(fd: fd, data: burst)

                usleep(10_000)
                let secondEvent = TestUnixServer.eventLine(
                    seq: 11,
                    scope: .swarm("sw-alpha"),
                    event: .object(["type": .string("board_posted"), "body": .string("after-ack")])
                )
                _ = TestUnixServer.writeAll(fd: fd, data: secondEvent)
                usleep(100_000)
            }
        }
        defer { server.stop() }

        let client = UnixSocketRpcClient(socketPath: server.socketPath, reconnectPolicy: .disabled)
        defer { Task { await client.disconnect() } }

        try await client.connect()

        // Attach two independent consumers to verify multi-consumer broadcast.
        let streamA = await client.eventStream()
        let streamB = await client.eventStream()

        let taskA = Task<[EventEnvelope], Never> {
            var out: [EventEnvelope] = []
            for await env in streamA {
                out.append(env)
                if out.count == 2 { break }
            }
            return out
        }
        let taskB = Task<[EventEnvelope], Never> {
            var out: [EventEnvelope] = []
            for await env in streamB {
                out.append(env)
                if out.count == 2 { break }
            }
            return out
        }

        let ack = try await client.subscribe(scope: .swarm("sw-alpha"), afterSeq: 9)
        #expect(ack["subscribed"]?.boolValue == true)

        let eventsA = await taskA.value
        let eventsB = await taskB.value
        #expect(eventsA.map(\.seq) == [10, 11])
        #expect(eventsB.map(\.seq) == [10, 11])
        #expect(eventsA[0].event["body"]?.stringValue == "before-ack")
        #expect(eventsA[1].event["body"]?.stringValue == "after-ack")

        let sentParams = capturedSubscribeParams.snapshot
        #expect(sentParams.count == 1)
        #expect(sentParams[0]["scope"]?["kind"]?.stringValue == "swarm")
        #expect(sentParams[0]["scope"]?["id"]?.stringValue == "sw-alpha")
        #expect(sentParams[0]["after_seq"]?.uint64Value == 9)
    }

    @Test("9. Automatic exponential reconnect backoff + automatic scope re-subscription + connectionStateStream")
    func automaticReconnectAndResubscribe() async throws {
        let socketPath = TestUnixServer.makeTempSocketPath()
        let subscribeHistory = LockedArray<JSONValue>()
        let (attempt2Stream, attempt2Cont) = AsyncStream.makeStream(of: Void.self)
        let (reconnectedStream, reconnectedCont) = AsyncStream.makeStream(of: Void.self)

        // Server #1: handles initial subscribe, sends event seq=42, then drops connection.
        let server1 = try TestUnixServer(socketPath: socketPath) { fd, _ in
            guard let line = TestUnixServer.readLine(fd: fd),
                  let req = TestUnixServer.decodeRequest(line) else { return }
            if req.method == "events.subscribe" {
                subscribeHistory.append(req.params)
                let ack = TestUnixServer.responseLine(
                    id: req.id,
                    result: .object([
                        "subscribed": .bool(true),
                        "latest_seq": .uint(41),
                        "replayed": .uint(0),
                        "snapshot_required": .bool(false),
                    ])
                )
                let evt = TestUnixServer.eventLine(
                    seq: 42,
                    scope: .global,
                    event: .object(["type": .string("before_drop")])
                )
                var combined = ack
                combined.append(evt)
                _ = TestUnixServer.writeAll(fd: fd, data: combined)
                // Immediately drop connection after flushing ack + event.
                _ = Darwin.shutdown(fd, SHUT_RDWR)
            }
        }
        defer {
            attempt2Cont.finish()
            reconnectedCont.finish()
            server1.stop()
        }

        let policy = ReconnectPolicy(
            enabled: true,
            baseDelaySeconds: 0.03,
            maxDelaySeconds: 0.25,
            jitterFraction: 0.0
        )
        #expect(policy.delayMilliseconds(forAttempt: 1) == 30)
        #expect(policy.delayMilliseconds(forAttempt: 2) == 60)
        #expect(policy.delayMilliseconds(forAttempt: 3) == 120)
        #expect(policy.delayMilliseconds(forAttempt: 4) == 240)
        #expect(policy.delayMilliseconds(forAttempt: 5) == 250) // capped at maxDelaySeconds

        let client = UnixSocketRpcClient(socketPath: socketPath, reconnectPolicy: policy)
        defer { Task { await client.disconnect() } }

        // Subscribe to connectionStateStream BEFORE connecting to capture full lifecycle.
        let stateStream = await client.connectionStateStream()
        let eventStream = await client.eventStream()

        let observedStates = LockedArray<ConnectionState>()
        let stateCollector = Task {
            var connectedHits = 0
            for await st in stateStream {
                observedStates.append(st)
                if case .reconnecting(let attempt, _, _) = st, attempt == 2 {
                    attempt2Cont.yield(())
                }
                if case .connected = st {
                    connectedHits += 1
                    if connectedHits == 2 {
                        reconnectedCont.yield(())
                    }
                }
            }
        }
        defer { stateCollector.cancel() }

        let (firstEventStream, firstEventCont) = AsyncStream.makeStream(of: EventEnvelope.self)
        let eventCollector = Task<[EventEnvelope], Never> {
            var collected: [EventEnvelope] = []
            for await env in eventStream {
                collected.append(env)
                if collected.count == 1 {
                    firstEventCont.yield(env)
                }
                if collected.count == 2 { break }
            }
            return collected
        }
        defer { firstEventCont.finish() }

        try await client.connect()
        _ = try await client.subscribe(scope: .global, afterSeq: nil)

        // Deterministically wait for event seq=42, then stop & unlink server1 so attempt #1 fails
        // and exponential backoff advances to attempt #2 (60ms).
        for await _ in firstEventStream { break }
        server1.stop(unlinkSocket: true)

        // Deterministically wait until attempt #2 (.reconnecting(attempt: 2, nextRetryMs: 60)) is observed.
        for await _ in attempt2Stream { break }

        // Start Server #2 on the SAME socketPath.
        let server2 = try TestUnixServer(socketPath: socketPath) { fd, _ in
            while let line = TestUnixServer.readLine(fd: fd),
                  let req = TestUnixServer.decodeRequest(line) {
                if req.method == "events.subscribe" {
                    subscribeHistory.append(req.params)
                    let ack = TestUnixServer.responseLine(
                        id: req.id,
                        result: .object([
                            "subscribed": .bool(true),
                            "latest_seq": .uint(43),
                            "replayed": .uint(0),
                            "snapshot_required": .bool(false),
                        ])
                    )
                    let evt = TestUnixServer.eventLine(
                        seq: 43,
                        scope: .global,
                        event: .object(["type": .string("after_reconnect")])
                    )
                    var combined = ack
                    combined.append(evt)
                    _ = TestUnixServer.writeAll(fd: fd, data: combined)
                } else {
                    let resp = TestUnixServer.responseLine(
                        id: req.id,
                        result: .object(["reconnected": .bool(true), "method": .string(req.method)])
                    )
                    _ = TestUnixServer.writeAll(fd: fd, data: resp)
                }
            }
        }
        defer { server2.stop() }

        // Wait until the second .connected state and post-reconnect event both arrive.
        for await _ in reconnectedStream { break }
        let receivedEvents = await eventCollector.value
        #expect(receivedEvents.count == 2)
        #expect(receivedEvents[0].seq == 42)
        #expect(receivedEvents[0].eventType == "before_drop")
        #expect(receivedEvents[1].seq == 43)
        #expect(receivedEvents[1].eventType == "after_reconnect")

        // Verify new RPC succeeds over the reconnected socket.
        let ping = try await client.call(method: "daemon.ping", params: .object([:]), timeoutSeconds: 5.0)
        #expect(ping["reconnected"]?.boolValue == true)

        // Verify server2 received automatic events.subscribe with after_seq == 42 (last seen seq).
        let subs = subscribeHistory.snapshot
        #expect(subs.count >= 2)
        #expect(subs[0]["after_seq"] == nil)
        #expect(subs[1]["scope"]?["kind"]?.stringValue == "global")
        #expect(subs[1]["after_seq"]?.uint64Value == 42)

        // Verify state stream transitions:
        // initial .disconnected -> .connecting -> .connected -> .reconnecting(#1, 30ms) -> .reconnecting(#2, 60ms) -> .connected
        let states = observedStates.snapshot
        #expect(states.first == .disconnected)
        #expect(states.contains(.connecting))
        let reconnectingStates = states.compactMap { st -> (Int, UInt64)? in
            if case .reconnecting(let attempt, let nextRetryMs, _) = st {
                return (attempt, nextRetryMs)
            }
            return nil
        }
        #expect(reconnectingStates.count >= 2)
        #expect(reconnectingStates[0].0 == 1)
        #expect(reconnectingStates[0].1 == 30)
        #expect(reconnectingStates[1].0 == 2)
        #expect(reconnectingStates[1].1 == 60)
        let connectedCount = states.filter { $0 == .connected(socketPath: socketPath) }.count
        #expect(connectedCount == 2)
    }
}
