import Foundation
#if canImport(EpsilonMobileFFI)
import EpsilonMobileFFI
#endif

/// Exponential backoff configuration for local daemon automatic reconnection.
public struct ReconnectPolicy: Sendable, Equatable {
    public let enabled: Bool
    public let initialDelayMs: UInt64
    public let maxDelayMs: UInt64
    public let maxAttempts: Int?

    public init(
        enabled: Bool = true,
        initialDelayMs: UInt64 = 500,
        maxDelayMs: UInt64 = 15_000,
        maxAttempts: Int? = nil
    ) {
        self.enabled = enabled
        self.initialDelayMs = max(50, initialDelayMs)
        self.maxDelayMs = max(self.initialDelayMs, maxDelayMs)
        self.maxAttempts = maxAttempts
    }

    public static let `default` = ReconnectPolicy()
    public static let disabled = ReconnectPolicy(enabled: false)

    public func delayMs(forAttempt attempt: Int) -> UInt64 {
        let shift = min(max(0, attempt - 1), 16)
        let scaled = initialDelayMs.multipliedReportingOverflow(by: UInt64(1) << UInt64(shift))
        if scaled.overflow { return maxDelayMs }
        return min(maxDelayMs, scaled.partialValue)
    }
}

// MARK: - Internal C Callback & ARC-Managed Handle Lifetime

private final class LocalDaemonCallbackBox: @unchecked Sendable {
    let onUpdate: @Sendable (DirtySections, [UiEffectDTO]) -> Void

    init(onUpdate: @escaping @Sendable (DirtySections, [UiEffectDTO]) -> Void) {
        self.onUpdate = onUpdate
    }
}

private struct LocalDaemonFFIErrorPayload: Decodable {
    let code: String
    let message: String
    let rpcCode: Int32?
    let data: JSONValue?

    enum CodingKeys: String, CodingKey {
        case code, message, data
        case rpcCode = "rpc_code"
    }
}

private struct LocalDaemonFFIEnvelope: Decodable {
    let ok: Bool
    let data: JSONValue?
    let error: LocalDaemonFFIErrorPayload?
}

#if canImport(EpsilonMobileFFI)
private func localDaemonUiUpdateTrampoline(
    dirtyMask: UInt32,
    effectsJson: UnsafePointer<CChar>?,
    userCtx: UnsafeMutableRawPointer?
) {
    guard let userCtx else { return }
    let box = Unmanaged<LocalDaemonCallbackBox>.fromOpaque(userCtx).takeUnretainedValue()
    var effects: [UiEffectDTO] = []
    if let effectsJson,
       let raw = String(validatingCString: effectsJson),
       let data = raw.data(using: .utf8),
       let decoded = try? JSONDecoder().decode([UiEffectDTO].self, from: data) {
        effects = decoded
    }
    box.onUpdate(DirtySections(rawValue: dirtyMask), effects)
}

/// ARC-managed owner of `EpsilonLocalDaemonClient *`.
///
/// Guarantees by Swift ARC reference counting that `epsilon_local_daemon_free(ptr)` can NEVER
/// race with an in-flight `epsilon_local_daemon_rpc_call` or `epsilon_local_daemon_attach_ui_model`,
/// and that `retainedCallbackBox` is released ONLY AFTER `epsilon_local_daemon_free` has joined
/// the Rust UI callback thread.
private final class ManagedLocalDaemonHandle: @unchecked Sendable {
    let ptr: OpaquePointer
    private let callbackLock = NSLock()
    private var retainedCallbackBox: Unmanaged<LocalDaemonCallbackBox>?

    init(ptr: OpaquePointer) {
        self.ptr = ptr
    }

    func attach(
        uiModel: UiModelFFIBridge?,
        onUpdate: (@Sendable (DirtySections, [UiEffectDTO]) -> Void)?
    ) {
        callbackLock.lock()
        defer { callbackLock.unlock() }

        // Step 1: ALWAYS detach any existing attachment BEFORE acquiring `uiModel.lock`
        // (`withRawHandle`). Rust's `attach_ui_model(nil)` joins the previous callback thread
        // before returning, preventing AB-BA lock inversion if that callback reads `uiModel`.
        if let oldBox = retainedCallbackBox {
            _ = epsilon_local_daemon_attach_ui_model(
                ptr,
                nil,
                localDaemonUiUpdateTrampoline,
                nil
            )
            retainedCallbackBox = nil
            oldBox.release()
        }

        // Step 2: Attach new UI model if requested.
        if let uiModel, let onUpdate {
            let newBox = Unmanaged.passRetained(LocalDaemonCallbackBox(onUpdate: onUpdate))
            let rc: Int32 = (try? uiModel.withRawHandle { uiPtr in
                epsilon_local_daemon_attach_ui_model(
                    ptr,
                    uiPtr,
                    localDaemonUiUpdateTrampoline,
                    newBox.toOpaque()
                )
            }) ?? -2
            if rc == 0 {
                retainedCallbackBox = newBox
            } else {
                newBox.release()
            }
        }
    }

    deinit {
        // Joins reader/writer/tokio AND any active UI callback thread BEFORE returning!
        epsilon_local_daemon_free(ptr)
        callbackLock.lock()
        let box = retainedCallbackBox
        retainedCallbackBox = nil
        callbackLock.unlock()
        box?.release()
    }
}
#endif

/// Thin Swift 6 transport over Rust's `EpsilonLocalDaemonClient` C-ABI (`~/.epsilon/daemon.sock`).
///
/// Replaces the legacy 1,157-LOC Swift socket client (`[Q-MACOS-TRANSPORT-CONVERGENCE]`):
/// - All NDJSON framing, 16 MiB frame bounds, request multiplexing, and live `EventEnvelope`
///   streaming execute inside Rust's Tokio runtime (`crates/epsilon-mobile-ffi/src/local_daemon_client.rs`).
/// - Blocking C-ABI calls execute on a dedicated concurrent GCD queue so Swift's cooperative pool
///   and `@MainActor` are never blocked.
/// - ARC-managed `ManagedLocalDaemonHandle` makes handle use-after-free impossible even under
///   concurrent RPCs, reconnects, or abrupt disconnect.
public actor RustLocalDaemonTransport: EpsilonTransport {
    public nonisolated let socketPath: String
    public nonisolated let reconnectPolicy: ReconnectPolicy

    private static let ffiQueue = DispatchQueue(
        label: "dev.epsilon.rust-local-daemon-ffi",
        qos: .userInitiated,
        attributes: .concurrent
    )

    #if canImport(EpsilonMobileFFI)
    private var managedHandle: ManagedLocalDaemonHandle?
    #endif
    private var attachedUiModel: UiModelFFIBridge?
    private var attachedUpdateHandler: (@Sendable (DirtySections, [UiEffectDTO]) -> Void)?

    private var state: ConnectionState = .disconnected
    private var isExplicitlyDisconnected: Bool = false
    private var reconnectTask: Task<Void, Never>?

    private var stateContinuations: [UUID: AsyncStream<ConnectionState>.Continuation] = [:]
    private var eventContinuations: [UUID: AsyncStream<EventEnvelope>.Continuation] = [:]

    public init(
        socketPath: String = RustLocalDaemonTransport.defaultSocketPath(),
        reconnectPolicy: ReconnectPolicy = .default
    ) {
        self.socketPath = socketPath
        self.reconnectPolicy = reconnectPolicy
    }

    deinit {
        reconnectTask?.cancel()
    }

    /// Resolve `~/.epsilon/daemon.sock`, honoring `EPSILON_SOCK`, `EPSILON_DAEMON_SOCK`,
    /// and `EPSILON_HOME` overrides in order of specificity.
    public nonisolated static func defaultSocketPath() -> String {
        let env = ProcessInfo.processInfo.environment
        for key in ["EPSILON_SOCK", "EPSILON_DAEMON_SOCK"] {
            if let envPath = env[key]?.trimmingCharacters(in: .whitespacesAndNewlines),
               !envPath.isEmpty {
                return (envPath as NSString).expandingTildeInPath
            }
        }
        if let epsHome = env["EPSILON_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !epsHome.isEmpty {
            let expanded = (epsHome as NSString).expandingTildeInPath
            return (expanded as NSString).appendingPathComponent("daemon.sock")
        }
        #if os(macOS)
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        #else
        let home = NSHomeDirectory()
        #endif
        return (home as NSString).appendingPathComponent(".epsilon/daemon.sock")
    }

    /// Attach (or detach when `uiModel == nil`) a `UiModelFFIBridge` so Rust's daemon reader
    /// streams inbound `ServerFrame`s and connection transitions directly into `EpsilonUiModel`.
    public func attachUiModel(
        _ uiModel: UiModelFFIBridge?,
        onUpdate: (@Sendable (DirtySections, [UiEffectDTO]) -> Void)? = nil
    ) async {
        attachedUiModel = uiModel
        attachedUpdateHandler = onUpdate
        await applyCurrentAttachmentIfConnected()
    }

    // MARK: - EpsilonTransport

    public func connect() async throws {
        isExplicitlyDisconnected = false
        reconnectTask?.cancel()
        reconnectTask = nil

        #if canImport(EpsilonMobileFFI)
        if managedHandle != nil {
            return
        }
        #endif

        let trimmed = socketPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= 104 else {
            let err = RpcClientError.ioError("Invalid Unix socket path (empty or exceeds sockaddr_un limit): \(socketPath)")
            updateState(.failed(err.localizedDescription))
            throw err
        }

        guard FileManager.default.fileExists(atPath: trimmed) else {
            let err = RpcClientError.socketNotFound(trimmed)
            updateState(.failed(err.localizedDescription))
            throw err
        }

        updateState(.connecting)

        #if canImport(EpsilonMobileFFI)
        let connected: ManagedLocalDaemonHandle? = await withCheckedContinuation { cont in
            Self.ffiQueue.async {
                let ptr = trimmed.withCString { cPath in
                    epsilon_local_daemon_connect(cPath)
                }
                cont.resume(returning: ptr.map(ManagedLocalDaemonHandle.init(ptr:)))
            }
        }
        guard let connected else {
            let err = RpcClientError.ioError("Failed to connect to local daemon socket at \(trimmed)")
            updateState(.failed(err.localizedDescription))
            throw err
        }
        // Re-check actor state after suspension in case `disconnect()` or another `connect()` raced.
        if isExplicitlyDisconnected || self.managedHandle != nil {
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                Self.ffiQueue.async {
                    _ = connected
                    cont.resume()
                }
            }
            if isExplicitlyDisconnected {
                throw RpcClientError.disconnected("Local daemon transport disconnected during connect")
            }
            return
        }
        self.managedHandle = connected
        updateState(.connected(socketPath: trimmed))
        await applyCurrentAttachmentIfConnected()
        #else
        let err = RpcClientError.ioError("EpsilonMobileFFI XCFramework is unavailable in this pure-Swift sandbox build")
        updateState(.failed(err.localizedDescription))
        throw err
        #endif
    }

    public func disconnect() async {
        isExplicitlyDisconnected = true
        reconnectTask?.cancel()
        reconnectTask = nil
        await tearDownHandle()
        updateState(.disconnected)
    }

    public func call(
        method: String,
        params: JSONValue = .object([:]),
        timeoutSeconds: Double = 15.0
    ) async throws -> JSONValue {
        #if canImport(EpsilonMobileFFI)
        guard !isExplicitlyDisconnected, let current = managedHandle else {
            throw RpcClientError.disconnected("Local daemon transport is not connected")
        }

        let paramsJSON = try params.jsonString()
        let timeoutMs = UInt64(max(1.0, min(300.0, timeoutSeconds)) * 1000.0)

        let rawString: String? = await withCheckedContinuation { cont in
            Self.ffiQueue.async {
                // Strong ARC capture of `current` guarantees `epsilon_local_daemon_free` cannot run
                // while this C-ABI call is executing.
                let resultPtr = method.withCString { cMethod in
                    paramsJSON.withCString { cParams in
                        epsilon_local_daemon_rpc_call(current.ptr, cMethod, cParams, timeoutMs)
                    }
                }
                guard let resultPtr else {
                    cont.resume(returning: nil)
                    return
                }
                defer { epsilon_mobile_string_free(resultPtr) }
                cont.resume(returning: String(validatingCString: resultPtr))
            }
        }

        guard let rawString, let data = rawString.data(using: .utf8) else {
            throw RpcClientError.protocolError("epsilon_local_daemon_rpc_call returned invalid UTF-8 or NULL")
        }

        let envelope: LocalDaemonFFIEnvelope
        do {
            envelope = try JSONDecoder().decode(LocalDaemonFFIEnvelope.self, from: data)
        } catch {
            throw RpcClientError.protocolError("Failed to decode local daemon FFI envelope: \(error.localizedDescription)")
        }

        if envelope.ok {
            return envelope.data ?? .null
        }

        let code = envelope.error?.code ?? "unknown_error"
        let message = envelope.error?.message ?? "Local daemon RPC failed"
        if let rpcCode = envelope.error?.rpcCode {
            throw RpcClientError.rpc(RpcErrorPayload(code: rpcCode, message: message, data: envelope.error?.data))
        }
        switch code {
        case "timeout":
            throw RpcClientError.timeout(method: method, seconds: timeoutSeconds)
        case "not_connected", "transport_error":
            await handleUnexpectedDisconnect(reason: message, failingHandle: current)
            throw RpcClientError.disconnected(message)
        default:
            throw RpcClientError.protocolError("[\(code)] \(message)")
        }
        #else
        throw RpcClientError.ioError("EpsilonMobileFFI XCFramework is unavailable")
        #endif
    }

    public func subscribe(scope: EventScope, afterSeq: UInt64?) async throws -> JSONValue {
        let scopeVal = try JSONValue.from(scope)
        var params: [String: JSONValue] = ["scope": scopeVal]
        if let afterSeq {
            params["after_seq"] = .uint(afterSeq)
        }
        return try await call(method: "events.subscribe", params: .object(params))
    }

    public func eventStream() async -> AsyncStream<EventEnvelope> {
        let id = UUID()
        return AsyncStream { continuation in
            self.eventContinuations[id] = continuation
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeEventContinuation(id: id) }
            }
        }
    }

    public func connectionStateStream() async -> AsyncStream<ConnectionState> {
        let id = UUID()
        let current = state
        return AsyncStream { continuation in
            self.stateContinuations[id] = continuation
            continuation.yield(current)
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeStateContinuation(id: id) }
            }
        }
    }

    // MARK: - Private Helpers

    private func removeEventContinuation(id: UUID) {
        eventContinuations.removeValue(forKey: id)
    }

    private func removeStateContinuation(id: UUID) {
        stateContinuations.removeValue(forKey: id)
    }

    private func updateState(_ newState: ConnectionState) {
        state = newState
        for cont in stateContinuations.values {
            cont.yield(newState)
        }
    }

    private func applyCurrentAttachmentIfConnected() async {
        #if canImport(EpsilonMobileFFI)
        guard let current = managedHandle else { return }
        let uiModel = attachedUiModel
        let handler = attachedUpdateHandler

        let wrappedHandler: (@Sendable (DirtySections, [UiEffectDTO]) -> Void)?
        if let uiModel, let handler {
            // Weak capture of `current` breaks `ManagedLocalDaemonHandle -> retainedCallbackBox -> wrappedHandler -> current`.
            wrappedHandler = { [weak self, weak current] dirty, effects in
                handler(dirty, effects)
                if dirty.contains(.shellChrome),
                   let shell = try? uiModel.readShellChrome(),
                   shell.connection.state == "disconnected",
                   let failingHandle = current {
                    let reason = shell.connection.reason ?? "local daemon disconnected"
                    Task { await self?.handleUnexpectedDisconnect(reason: reason, failingHandle: failingHandle) }
                }
            }
        } else {
            wrappedHandler = nil
        }

        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            Self.ffiQueue.async {
                current.attach(uiModel: uiModel, onUpdate: wrappedHandler)
                cont.resume()
            }
        }
        #endif
    }

    private func tearDownHandle() async {
        #if canImport(EpsilonMobileFFI)
        guard let old = managedHandle else { return }
        managedHandle = nil
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            Self.ffiQueue.async {
                // Detach callback and release `old` off the actor so `epsilon_local_daemon_free`
                // never blocks cooperative threads.
                old.attach(uiModel: nil, onUpdate: nil)
                _ = old
                cont.resume()
            }
        }
        #endif
    }

    #if canImport(EpsilonMobileFFI)
    private func handleUnexpectedDisconnect(reason: String, failingHandle: ManagedLocalDaemonHandle) async {
        guard !isExplicitlyDisconnected else { return }
        guard let current = managedHandle, current === failingHandle else { return }
        await tearDownHandle()

        guard reconnectPolicy.enabled else {
            updateState(.failed(reason))
            return
        }

        scheduleReconnectLoop(initialReason: reason)
    }
    #endif

    private func scheduleReconnectLoop(initialReason: String) {
        reconnectTask?.cancel()
        let policy = reconnectPolicy
        reconnectTask = Task { [weak self] in
            var attempt = 0
            var lastError: String? = initialReason
            while !Task.isCancelled {
                attempt += 1
                if let maxAttempts = policy.maxAttempts, attempt > maxAttempts {
                    await self?.finishReconnectFailure(lastError ?? "Reconnect attempts exhausted")
                    return
                }
                let delayMs = policy.delayMs(forAttempt: attempt)
                await self?.updateState(.reconnecting(attempt: attempt, nextRetryMs: delayMs, lastError: lastError))
                try? await Task.sleep(nanoseconds: delayMs * 1_000_000)
                guard !Task.isCancelled, let self else { return }
                let disconnected = await self.isExplicitlyDisconnected
                if disconnected { return }
                do {
                    try await self.connect()
                    return
                } catch {
                    lastError = error.localizedDescription
                }
            }
        }
    }

    private func finishReconnectFailure(_ reason: String) {
        updateState(.failed(reason))
    }
}
