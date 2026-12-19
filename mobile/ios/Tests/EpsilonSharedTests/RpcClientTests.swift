import Darwin
import Foundation
import Testing
@testable import EpsilonShared

// MARK: - Deterministic AF_UNIX Mock Daemon Server

/// Minimal local Unix domain socket mock daemon server for `RustLocalDaemonTransport` integration tests.
private final class TestUnixServer: @unchecked Sendable {
    let socketPath: String
    private let listenFD: Int32
    private let queue = DispatchQueue(label: "dev.epsilon.test-unix-server", attributes: .concurrent)
    private let lock = NSLock()
    private var isStopped = false
    private var clientFDs: [Int32] = []
    private var acceptCount = 0

    typealias ConnectionHandler = @Sendable (_ clientFD: Int32, _ connectionIndex: Int) -> Void

    init(socketPath: String, handler: @escaping ConnectionHandler) throws {
        self.socketPath = socketPath
        unlink(socketPath)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw RpcClientError.ioError("server socket() failed: errno=\(errno)")
        }
        var nosigpipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard bytes.count < maxLen else {
            Darwin.close(fd)
            throw RpcClientError.ioError("socket path too long: \(socketPath)")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            rawBuf.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in bytes.enumerated() {
                rawBuf[idx] = b
            }
        }
        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, addrLen)
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw RpcClientError.ioError("server bind() failed: errno=\(err)")
        }
        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw RpcClientError.ioError("server listen() failed: errno=\(err)")
        }

        self.listenFD = fd
        self.queue.async { [weak self] in
            self?.acceptLoop(handler: handler)
        }
    }

    private func acceptLoop(handler: @escaping ConnectionHandler) {
        while true {
            lock.lock()
            let stopped = isStopped
            lock.unlock()
            if stopped { break }

            let cfd = Darwin.accept(listenFD, nil, nil)
            if cfd < 0 {
                if errno == EINTR { continue }
                break
            }
            var nosigpipe: Int32 = 1
            _ = setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, socklen_t(MemoryLayout<Int32>.size))

            lock.lock()
            acceptCount += 1
            let idx = acceptCount
            clientFDs.append(cfd)
            lock.unlock()

            queue.async { [weak self] in
                handler(cfd, idx)
                self?.closeClient(cfd)
            }
        }
    }

    func closeClient(_ fd: Int32) {
        lock.lock()
        let removed = clientFDs.firstIndex(of: fd).map { clientFDs.remove(at: $0) }
        lock.unlock()
        if removed != nil {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    func stop() {
        lock.lock()
        if isStopped {
            lock.unlock()
            return
        }
        isStopped = true
        let fds = clientFDs
        clientFDs.removeAll()
        lock.unlock()

        Darwin.shutdown(listenFD, SHUT_RDWR)
        Darwin.close(listenFD)
        for fd in fds {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        unlink(socketPath)
    }

    deinit {
        stop()
    }

    static func readLine(from fd: Int32) -> Data? {
        var data = Data()
        var byte: UInt8 = 0
        while true {
            let n = Darwin.read(fd, &byte, 1)
            if n > 0 {
                if byte == 0x0A { return data }
                data.append(byte)
            } else if n == 0 {
                return data.isEmpty ? nil : data
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
    }

    @discardableResult
    static func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            var written = 0
            while written < data.count {
                let n = Darwin.write(fd, base.advanced(by: written), data.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }

    @discardableResult
    static func writeLine(_ fd: Int32, _ json: String) -> Bool {
        var data = Data(json.utf8)
        data.append(0x0A)
        return writeAll(fd, data)
    }
}

private func makeTempSocketPath(_ tag: String) -> String {
    "/tmp/eps-rust-test-\(tag)-\(UInt32.random(in: 10000...99999)).sock"
}

private func rpcResponseFrame(id: JSONValue, result: JSONValue) -> String {
    let payload: JSONValue = .object([
        "frame": .string("response"),
        "id": id,
        "result": result,
    ])
    return (try? payload.jsonString()) ?? "{}"
}

private func rpcErrorFrame(id: JSONValue, code: Int32, message: String) -> String {
    let payload: JSONValue = .object([
        "frame": .string("response"),
        "id": id,
        "error": .object([
            "code": .int(Int64(code)),
            "message": .string(message),
        ]),
    ])
    return (try? payload.jsonString()) ?? "{}"
}

// MARK: - RpcClient & RustLocalDaemonTransport Test Suite

@Suite("RustLocalDaemonTransport & Wire Frame Tests")
struct RpcClientTests {
    @Test("ServerFrame decodes response and event frames")
    func serverFrameDecoding() throws {
        let respData = Data(#"{"frame":"response","id":42,"result":{"ok":true}}"#.utf8)
        let decodedResp = try ServerFrame.decode(from: respData)
        if case .response(let id, let result, let error) = decodedResp {
            #expect(id == .number(42))
            #expect(result?["ok"] == .bool(true))
            #expect(error == nil)
        } else {
            Issue.record("Expected .response frame")
        }

        let eventData = Data(#"{"frame":"event","seq":7,"scope":{"kind":"global"},"event":{"type":"turn_started"}}"#.utf8)
        let decodedEvent = try ServerFrame.decode(from: eventData)
        if case .event(let env) = decodedEvent {
            #expect(env.seq == 7)
            #expect(env.scope == .global)
            #expect(env.eventType == "turn_started")
        } else {
            Issue.record("Expected .event frame")
        }
    }

    @Test("ReconnectPolicy computes bounded exponential backoff delays")
    func reconnectPolicyBackoff() {
        let policy = ReconnectPolicy(enabled: true, initialDelayMs: 250, maxDelayMs: 1_500)
        #expect(policy.delayMs(forAttempt: 1) == 250)
        #expect(policy.delayMs(forAttempt: 2) == 500)
        #expect(policy.delayMs(forAttempt: 3) == 1_000)
        #expect(policy.delayMs(forAttempt: 4) == 1_500)
        #expect(policy.delayMs(forAttempt: 20) == 1_500)
    }

    @Test("Connect surfaces socketNotFound and rejects oversized socket paths")
    func connectRejectsMissingAndOversizedPaths() async {
        let missingPath = "/tmp/epsilon-does-not-exist-\(UUID().uuidString).sock"
        let missingClient = RustLocalDaemonTransport(socketPath: missingPath, reconnectPolicy: .disabled)
        do {
            try await missingClient.connect()
            Issue.record("Expected socketNotFound")
        } catch let err as RpcClientError {
            #expect(err == .socketNotFound(missingPath))
        } catch {
            Issue.record("Unexpected error: \(error)")
        }

        let tooLongPath = "/tmp/" + String(repeating: "a", count: 120) + ".sock"
        let longClient = RustLocalDaemonTransport(socketPath: tooLongPath, reconnectPolicy: .disabled)
        do {
            try await longClient.connect()
            Issue.record("Expected ioError for oversized socket path")
        } catch let err as RpcClientError {
            if case .ioError = err {
                // expected
            } else {
                Issue.record("Expected ioError, got \(err)")
            }
        } catch {
            Issue.record("Unexpected error: \(error)")
        }
    }

    #if canImport(EpsilonMobileFFI)
    @Test("RustLocalDaemonTransport handles multiplexed concurrent RPCs, large >128KB frames, and structured RpcErrors")
    func rustLocalDaemonMultiplexLargeAndErrors() async throws {
        let sockPath = makeTempSocketPath("mux")
        let server = try TestUnixServer(socketPath: sockPath) { fd, _ in
            var deferred: [(JSONValue, String)] = []
            while let line = TestUnixServer.readLine(from: fd) {
                guard let req = try? JSONDecoder().decode(JSONValue.self, from: line),
                      let id = req["id"],
                      let method = req["method"]?.stringValue else { break }

                switch method {
                case "large.echo":
                    let big = String(repeating: "Z", count: 160_000)
                    _ = TestUnixServer.writeLine(fd, rpcResponseFrame(id: id, result: .object(["blob": .string(big)])))

                case "err.boom":
                    _ = TestUnixServer.writeLine(fd, rpcErrorFrame(id: id, code: -32602, message: "invalid params"))

                case "mux.a", "mux.b", "mux.c":
                    deferred.append((id, method))
                    if deferred.count == 3 {
                        // Reply out of order (3, 1, 2) to prove Rust correlation!
                        for item in [deferred[2], deferred[0], deferred[1]] {
                            _ = TestUnixServer.writeLine(
                                fd,
                                rpcResponseFrame(id: item.0, result: .object(["echo": .string(item.1)]))
                            )
                        }
                        deferred.removeAll()
                    }

                default:
                    _ = TestUnixServer.writeLine(fd, rpcResponseFrame(id: id, result: .object(["ok": .bool(true)])))
                }
            }
        }
        defer { server.stop() }

        let client = RustLocalDaemonTransport(socketPath: sockPath, reconnectPolicy: .disabled)
        try await client.connect()
        defer { Task { await client.disconnect() } }

        // 1. Large >128KB frame round-trip
        let large = try await client.call(method: "large.echo")
        #expect(large["blob"]?.stringValue?.count == 160_000)

        // 2. Structured RpcError preservation
        do {
            _ = try await client.call(method: "err.boom")
            Issue.record("Expected RpcClientError.rpc")
        } catch let err as RpcClientError {
            if case .rpc(let payload) = err {
                #expect(payload.code == -32602)
                #expect(payload.message == "invalid params")
            } else {
                Issue.record("Expected .rpc, got \(err)")
            }
        }

        // 3. Out-of-order concurrent multiplexed RPCs
        async let r1 = client.call(method: "mux.a")
        async let r2 = client.call(method: "mux.b")
        async let r3 = client.call(method: "mux.c")
        let (v1, v2, v3) = try await (r1, r2, r3)
        #expect(v1["echo"] == .string("mux.a"))
        #expect(v2["echo"] == .string("mux.b"))
        #expect(v3["echo"] == .string("mux.c"))

        await client.disconnect()
    }

    @Test("RustLocalDaemonTransport streams live EventEnvelopes directly into attached Rust UiModelFFIBridge")
    func rustLocalDaemonAttachUiModelLiveEvents() async throws {
        let sockPath = makeTempSocketPath("attach")
        let server = try TestUnixServer(socketPath: sockPath) { fd, _ in
            while let line = TestUnixServer.readLine(from: fd) {
                guard let req = try? JSONDecoder().decode(JSONValue.self, from: line),
                      let id = req["id"],
                      let method = req["method"]?.stringValue else { break }

                if method == "events.subscribe" {
                    _ = TestUnixServer.writeLine(fd, rpcResponseFrame(id: id, result: .object(["subscribed": .bool(true)])))
                    // Push a live streaming delta immediately over daemon.sock
                    let started: JSONValue = .object([
                        "frame": .string("event"),
                        "seq": .uint(1),
                        "scope": .object(["kind": .string("session"), "id": .string("sess-stream")]),
                        "event": .object([
                            "type": .string("turn_started"),
                            "session_id": .string("sess-stream"),
                        ]),
                    ])
                    let delta: JSONValue = .object([
                        "frame": .string("event"),
                        "seq": .uint(2),
                        "scope": .object(["kind": .string("session"), "id": .string("sess-stream")]),
                        "event": .object([
                            "type": .string("turn_text_delta"),
                            "session_id": .string("sess-stream"),
                            "delta": .string("Hello from Rust daemon!"),
                        ]),
                    ])
                    if let s1 = try? started.jsonString() { _ = TestUnixServer.writeLine(fd, s1) }
                    if let s2 = try? delta.jsonString() { _ = TestUnixServer.writeLine(fd, s2) }
                } else {
                    _ = TestUnixServer.writeLine(fd, rpcResponseFrame(id: id, result: .object(["ok": .bool(true)])))
                }
            }
        }
        defer { server.stop() }

        let uiModel = try UiModelFFIBridge(capabilities: .macOS(), nowMs: 1_700_000_000_000)
        // Set active session in UiModel so streaming deltas generate hot patches
        let openUpdate = try uiModel.dispatchUiEvent(.object([
            "type": .string("open_session"),
            "session_id": .string("sess-stream"),
        ]))
        if let openReqId = openUpdate.effects.first(where: { $0.method == "session.open" })?.id {
            _ = try uiModel.applyWire(.object([
                "input": .string("server_frame"),
                "frame": .object([
                    "frame": .string("response"),
                    "id": .uint(openReqId),
                    "result": .object([
                        "session": .object([
                            "session_id": .string("sess-stream"),
                            "title": .string("Stream Session"),
                            "workspace_path": .string("/tmp"),
                            "state": .string("idle"),
                        ]),
                        "entries": .array([]),
                    ]),
                ]),
            ]))
        }

        let callbackCounter = OSAllocatedUnfairLockCounter()
        let client = RustLocalDaemonTransport(socketPath: sockPath, reconnectPolicy: .disabled)
        await client.attachUiModel(uiModel) { dirty, _ in
            if dirty.contains(.streamingTail) {
                callbackCounter.increment()
            }
        }
        try await client.connect()
        _ = try await client.subscribe(scope: .session("sess-stream"), afterSeq: nil)

        // Wait for BOTH Rust reader_task -> UiModel delta AND the separate serial callback thread.
        var sawDelta = false
        for _ in 0..<80 {
            if !sawDelta {
                let patches = uiModel.drainHotPatches()
                if patches.contains(where: { $0.kind == .assistantText && $0.chunk.contains("Hello from Rust daemon!") }) {
                    sawDelta = true
                } else if let tail = try? uiModel.readStreamingTail(),
                          tail.turn?.text.contains("Hello from Rust daemon!") == true {
                    sawDelta = true
                }
            }
            if sawDelta && callbackCounter.value > 0 {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        #expect(sawDelta)
        #expect(callbackCounter.value > 0)

        await client.disconnect()
    }
    #endif
}

private final class OSAllocatedUnfairLockCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count: Int = 0

    func increment() {
        lock.lock()
        count += 1
        lock.unlock()
    }

    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
}
