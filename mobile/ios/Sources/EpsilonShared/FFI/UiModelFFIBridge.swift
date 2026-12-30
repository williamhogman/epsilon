import Foundation
#if canImport(EpsilonMobileFFI)
import EpsilonMobileFFI
#endif

/// Errors surfaced by `UiModelFFIBridge` across the Rust C-ABI boundary.
public enum UiModelFFIError: Error, Sendable, Equatable, LocalizedError {
    case ffiUnavailable
    case handleClosed
    case createFailed
    case nullPointer(function: String)
    case invalidUTF8(function: String)
    case encodingFailed(context: String)
    case decodingFailed(function: String, detail: String)
    case nativeError(code: String, message: String)

    public var errorDescription: String? {
        switch self {
        case .ffiUnavailable:
            return "EpsilonMobileFFI XCFramework is unavailable in this pure-Swift build."
        case .handleClosed:
            return "EpsilonUiModel handle has already been freed."
        case .createFailed:
            return "epsilon_ui_create returned NULL."
        case .nullPointer(let fn):
            return "\(fn) returned a NULL string pointer."
        case .invalidUTF8(let fn):
            return "\(fn) returned non-UTF-8 bytes."
        case .encodingFailed(let ctx):
            return "Failed to encode UTF-8 JSON for \(ctx)."
        case .decodingFailed(let fn, let detail):
            return "Failed to decode \(fn) JSON envelope: \(detail)"
        case .nativeError(let code, let message):
            return "[\(code)] \(message)"
        }
    }
}

/// Discriminant matching `EpsilonHotPatchHeader::kind` (`epsilon_ui_model::UiHotPatchKind`).
public enum HotPatchKind: UInt32, Sendable, Equatable, Hashable {
    case assistantText = 1
    case assistantThought = 2
    case bashStdout = 3
    case bashStderr = 4
    case resetDraft = 5
    case iuiPatch = 6
}

/// Copied, Swift-owned 60fps streaming delta chunk drained from Rust's zero-JSON binary arena.
public struct HotPatchDelta: Sendable, Equatable {
    public let kind: HotPatchKind
    public let targetId: String
    public let chunk: String
    public let seq: UInt64

    public init(kind: HotPatchKind, targetId: String, chunk: String, seq: UInt64) {
        self.kind = kind
        self.targetId = targetId
        self.chunk = chunk
        self.seq = seq
    }
}

// MARK: - Internal Envelope

private struct UiModelEnvelopeError: Decodable {
    let code: String
    let message: String
}

private struct UiModelEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let data: T?
    let error: UiModelEnvelopeError?
}

// MARK: - Swift 6 Lock-Guarded C-ABI Bridge

/// Swift 6 strict-concurrency `@unchecked Sendable` wrapper over Rust's `EpsilonUiModel` C-ABI.
///
/// Safety invariants:
/// - `lock` serializes raw pointer access and `deinit` (`epsilon_ui_free`) so Swift code never
///   dereferences a freed pointer.
/// - Every `char *` returned by Rust is freed via `epsilon_mobile_string_free`.
/// - `drainHotPatches()` copies all UTF-8 slices out of Rust's borrowed arena before releasing
///   `lock`, so no borrowed pointer ever escapes the call.
public final class UiModelFFIBridge: @unchecked Sendable {
    public static var isAvailable: Bool {
        #if canImport(EpsilonMobileFFI)
        return true
        #else
        return false
        #endif
    }

    #if canImport(EpsilonMobileFFI)
    private let lock = NSLock()
    private var handle: OpaquePointer?

    public init(
        capabilities: SurfaceCapabilities = .macOS(),
        nowMs: UInt64 = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
    ) throws {
        let capsJSON = try Self.encodeJSONString(capabilities, context: "SurfaceCapabilities")
        let created = capsJSON.withCString { cStr in
            epsilon_ui_create(cStr, nowMs)
        }
        guard let created else {
            throw UiModelFFIError.createFailed
        }
        self.handle = created
    }

    deinit {
        lock.lock()
        let ptr = handle
        handle = nil
        lock.unlock()
        if let ptr {
            epsilon_ui_free(ptr)
        }
    }

    /// Execute `body` with the live `EpsilonUiModel *` pointer while holding the handle lock.
    /// Used by transports (`RustLocalDaemonTransport`, `EpsilonMeshFFI`) to attach cleanly.
    public func withRawHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        guard let ptr = handle else {
            throw UiModelFFIError.handleClosed
        }
        return try body(ptr)
    }

    /// Explicitly release the native handle early (optional; `deinit` is safe and idempotent).
    public func close() {
        lock.lock()
        let ptr = handle
        handle = nil
        lock.unlock()
        if let ptr {
            epsilon_ui_free(ptr)
        }
    }

    public func bootstrap() throws -> UiUpdateDTO {
        let rawPtr: UnsafeMutablePointer<CChar>? = try withRawHandle { ptr in
            epsilon_ui_bootstrap(ptr)
        }
        return try Self.consumeJSON(rawPtr, function: "epsilon_ui_bootstrap")
    }

    public func dispatchIntent(_ intent: JSONValue) throws -> UiUpdateDTO {
        let json = try intent.jsonString()
        let rawPtr: UnsafeMutablePointer<CChar>? = try withRawHandle { ptr in
            json.withCString { cIntent in
                epsilon_ui_dispatch_intent(ptr, cIntent)
            }
        }
        return try Self.consumeJSON(rawPtr, function: "epsilon_ui_dispatch_intent")
    }

    public func dispatchUiEvent(_ event: JSONValue) throws -> UiUpdateDTO {
        var obj = event.objectValue ?? [:]
        obj["intent"] = .string("ui")
        return try dispatchIntent(.object(obj))
    }

    public func applyWire(_ wireInput: JSONValue) throws -> UiUpdateDTO {
        let json = try wireInput.jsonString()
        let rawPtr: UnsafeMutablePointer<CChar>? = try withRawHandle { ptr in
            json.withCString { cWire in
                epsilon_ui_apply_wire(ptr, cWire)
            }
        }
        return try Self.consumeJSON(rawPtr, function: "epsilon_ui_apply_wire")
    }

    public func applyWireBatch(_ wireInputs: [JSONValue]) throws -> UiUpdateDTO {
        let json = try JSONValue.array(wireInputs).jsonString()
        let rawPtr: UnsafeMutablePointer<CChar>? = try withRawHandle { ptr in
            json.withCString { cBatch in
                epsilon_ui_apply_wire_batch(ptr, cBatch)
            }
        }
        return try Self.consumeJSON(rawPtr, function: "epsilon_ui_apply_wire_batch")
    }

    public func setCapabilities(_ capabilities: SurfaceCapabilities) throws -> UiUpdateDTO {
        let json = try Self.encodeJSONString(capabilities, context: "SurfaceCapabilities")
        let rawPtr: UnsafeMutablePointer<CChar>? = try withRawHandle { ptr in
            json.withCString { cCaps in
                epsilon_ui_set_capabilities(ptr, cCaps)
            }
        }
        return try Self.consumeJSON(rawPtr, function: "epsilon_ui_set_capabilities")
    }

    public func readSection<T: Decodable>(_ type: T.Type, bit: DirtySections) throws -> T {
        let rawPtr: UnsafeMutablePointer<CChar>? = try withRawHandle { ptr in
            epsilon_ui_read_section(ptr, bit.rawValue)
        }
        return try Self.consumeJSON(rawPtr, function: "epsilon_ui_read_section(\(bit.rawValue))")
    }

    /// Zero-JSON drain of coalesced 60fps streaming deltas from Rust's flat binary arena.
    public func drainHotPatches() -> [HotPatchDelta] {
        lock.lock()
        defer { lock.unlock() }
        guard let ptr = handle else { return [] }

        let slice = epsilon_ui_drain_hot_patches(ptr)
        guard slice.header_count > 0, let headersPtr = slice.headers else {
            return []
        }

        let arenaLen = slice.utf8_arena_len
        let arenaPtr = slice.utf8_arena

        var out: [HotPatchDelta] = []
        out.reserveCapacity(slice.header_count)

        for idx in 0..<slice.header_count {
            let hdr = headersPtr[idx]
            guard let kind = HotPatchKind(rawValue: hdr.kind) else { continue }
            let targetId = Self.copyUTF8Slice(
                arenaPtr: arenaPtr,
                arenaLen: arenaLen,
                offset: Int(hdr.target_off),
                length: Int(hdr.target_len)
            )
            let chunk = Self.copyUTF8Slice(
                arenaPtr: arenaPtr,
                arenaLen: arenaLen,
                offset: Int(hdr.chunk_off),
                length: Int(hdr.chunk_len)
            )
            out.append(HotPatchDelta(kind: kind, targetId: targetId, chunk: chunk, seq: hdr.seq))
        }
        return out
    }

    // MARK: - Private Helpers

    private static func copyUTF8Slice(
        arenaPtr: UnsafePointer<UInt8>?,
        arenaLen: Int,
        offset: Int,
        length: Int
    ) -> String {
        guard length > 0, let arenaPtr else { return "" }
        let (end, overflow) = offset.addingReportingOverflow(length)
        guard !overflow, offset >= 0, end <= arenaLen else { return "" }
        let buf = UnsafeBufferPointer(start: arenaPtr.advanced(by: offset), count: length)
        return String(decoding: buf, as: UTF8.self)
    }

    private static func encodeJSONString<T: Encodable>(_ value: T, context: String) throws -> String {
        let data: Data
        do {
            data = try JSONEncoder().encode(value)
        } catch {
            throw UiModelFFIError.encodingFailed(context: context)
        }
        guard let str = String(data: data, encoding: .utf8) else {
            throw UiModelFFIError.encodingFailed(context: context)
        }
        return str
    }

    private static func consumeJSON<T: Decodable>(
        _ ptr: UnsafeMutablePointer<CChar>?,
        function: String
    ) throws -> T {
        guard let ptr else {
            throw UiModelFFIError.nullPointer(function: function)
        }
        defer {
            epsilon_mobile_string_free(ptr)
        }
        guard let rawString = String(validatingCString: ptr),
              let data = rawString.data(using: .utf8)
        else {
            throw UiModelFFIError.invalidUTF8(function: function)
        }
        let envelope: UiModelEnvelope<T>
        do {
            envelope = try JSONDecoder().decode(UiModelEnvelope<T>.self, from: data)
        } catch {
            throw UiModelFFIError.decodingFailed(function: function, detail: error.localizedDescription)
        }
        if envelope.ok {
            guard let payload = envelope.data else {
                throw UiModelFFIError.decodingFailed(function: function, detail: "missing data payload")
            }
            return payload
        }
        let code = envelope.error?.code ?? "unknown_error"
        let message = envelope.error?.message ?? "Rust UiModel FFI error"
        throw UiModelFFIError.nativeError(code: code, message: message)
    }

    #else
    // Pure-Swift Nix sandbox compile-only fallback (`Frameworks/EpsilonMobileFFI.xcframework` omitted).
    // Zero duplicated business logic; all methods fail closed with `UiModelFFIError.ffiUnavailable`.
    public init(
        capabilities: SurfaceCapabilities = .macOS(),
        nowMs: UInt64 = 0
    ) throws {
        throw UiModelFFIError.ffiUnavailable
    }

    public func close() {}
    public func bootstrap() throws -> UiUpdateDTO { throw UiModelFFIError.ffiUnavailable }
    public func dispatchIntent(_ intent: JSONValue) throws -> UiUpdateDTO { throw UiModelFFIError.ffiUnavailable }
    public func dispatchUiEvent(_ event: JSONValue) throws -> UiUpdateDTO { throw UiModelFFIError.ffiUnavailable }
    public func applyWire(_ wireInput: JSONValue) throws -> UiUpdateDTO { throw UiModelFFIError.ffiUnavailable }
    public func applyWireBatch(_ wireInputs: [JSONValue]) throws -> UiUpdateDTO { throw UiModelFFIError.ffiUnavailable }
    public func setCapabilities(_ capabilities: SurfaceCapabilities) throws -> UiUpdateDTO { throw UiModelFFIError.ffiUnavailable }
    public func readSection<T: Decodable>(_ type: T.Type, bit: DirtySections) throws -> T { throw UiModelFFIError.ffiUnavailable }
    public func drainHotPatches() -> [HotPatchDelta] { [] }
    #endif
}

// MARK: - Typed Section Readers (All 17 Sections)

public extension UiModelFFIBridge {
    func readShellChrome() throws -> ShellChromeViewDTO {
        try readSection(ShellChromeViewDTO.self, bit: .shellChrome)
    }

    func readSidebarTree() throws -> SidebarTreeViewDTO {
        try readSection(SidebarTreeViewDTO.self, bit: .sidebarTree)
    }

    func readAgentTree() throws -> AgentTreeSidebarViewDTO? {
        try readSidebarTree().agentTree
    }

    func readInbox() throws -> InboxViewDTO {
        try readSection(InboxViewDTO.self, bit: .inbox)
    }

    func readConversationHeader() throws -> ConversationHeaderViewDTO {
        try readSection(ConversationHeaderViewDTO.self, bit: .conversationHeader)
    }

    func readTranscript() throws -> TranscriptSnapshotDTO {
        try readSection(TranscriptSnapshotDTO.self, bit: .transcriptFull)
    }

    func readStreamingTail() throws -> StreamingTailViewDTO {
        try readSection(StreamingTailViewDTO.self, bit: .streamingTail)
    }

    func readComposer() throws -> ComposerViewDTO {
        try readSection(ComposerViewDTO.self, bit: .composer)
    }

    func readSlashMenu() throws -> SlashMenuViewDTO {
        try readSection(SlashMenuViewDTO.self, bit: .slashMenu)
    }

    func readBoard() throws -> BoardViewDTO {
        try readSection(BoardViewDTO.self, bit: .board)
    }

    func readAgentsRoster() throws -> AgentsRosterViewDTO {
        try readSection(AgentsRosterViewDTO.self, bit: .agentsRoster)
    }

    func readInspector() throws -> InspectorViewDTO {
        try readSection(InspectorViewDTO.self, bit: .inspector)
    }

    func readFileDrawer() throws -> FileDrawerViewDTO {
        try readSection(FileDrawerViewDTO.self, bit: .fileDrawer)
    }

    func readPalette() throws -> PaletteViewDTO {
        try readSection(PaletteViewDTO.self, bit: .palette)
    }

    func readModal() throws -> ModalViewDTO {
        try readSection(ModalViewDTO.self, bit: .modal)
    }

    func readDiagnostics() throws -> DiagnosticsViewDTO {
        try readSection(DiagnosticsViewDTO.self, bit: .diagnostics)
    }

    func readVoiceBar() throws -> VoiceBarViewDTO {
        try readSection(VoiceBarViewDTO.self, bit: .voiceBar)
    }

    func readToasts() throws -> ToastsViewDTO {
        try readSection(ToastsViewDTO.self, bit: .toasts)
    }

    func readIui() throws -> IuiViewDTO {
        try readSection(IuiViewDTO.self, bit: .iui)
    }

    func readOnboarding() throws -> OnboardingViewDTO {
        try readSection(OnboardingViewDTO.self, bit: .onboarding)
    }
}

// MARK: - Shared Pairing v3 URI Validation Bridge (`epsilon_mobile_mesh_parse_pairing_uri_v3`)

/// Thin Swift 6 bridge over `epsilon_mobile_mesh_parse_pairing_uri_v3` shared by both
/// iOS (`EpsilonCompanion`) and macOS tests (`EpsilonSharedTests`).
///
/// Security invariant: fail-closed validation runs strictly in Rust; `ephemeral_secret` and
/// raw `#fragment` payloads are NEVER returned or echoed in error messages.
public enum PairingUriV3Bridge {
    public static func parse(_ uri: String) throws -> MeshPairingV3PreviewDTO {
        #if canImport(EpsilonMobileFFI)
        let ptr: UnsafeMutablePointer<CChar>? = uri.withCString { cURI in
            epsilon_mobile_mesh_parse_pairing_uri_v3(cURI)
        }
        guard let ptr else {
            throw UiModelFFIError.nullPointer(function: "epsilon_mobile_mesh_parse_pairing_uri_v3")
        }
        defer {
            epsilon_mobile_string_free(ptr)
        }
        guard let rawString = String(validatingCString: ptr),
              let data = rawString.data(using: .utf8)
        else {
            throw UiModelFFIError.invalidUTF8(function: "epsilon_mobile_mesh_parse_pairing_uri_v3")
        }
        let envelope: UiModelEnvelope<MeshPairingV3PreviewDTO>
        do {
            envelope = try JSONDecoder().decode(UiModelEnvelope<MeshPairingV3PreviewDTO>.self, from: data)
        } catch {
            throw UiModelFFIError.decodingFailed(
                function: "epsilon_mobile_mesh_parse_pairing_uri_v3",
                detail: error.localizedDescription
            )
        }
        if envelope.ok {
            guard let payload = envelope.data else {
                throw UiModelFFIError.decodingFailed(
                    function: "epsilon_mobile_mesh_parse_pairing_uri_v3",
                    detail: "missing data payload"
                )
            }
            return payload
        }
        let code = envelope.error?.code ?? "invalid_pairing_uri"
        let message = envelope.error?.message ?? "Invalid pairing v3 URI"
        throw UiModelFFIError.nativeError(code: code, message: message)
        #else
        throw UiModelFFIError.ffiUnavailable
        #endif
    }
}
