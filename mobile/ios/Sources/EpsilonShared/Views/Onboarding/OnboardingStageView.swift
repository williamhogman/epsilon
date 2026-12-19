import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
import SwiftUI
#if canImport(AppKit)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

// MARK: - Typed Onboarding Action Callbacks (Thin SwiftUI -> Rust UiModel)

public struct OnboardingCallbacks: Sendable {
    public let onReconnect: @MainActor () -> Void
    public let onOpenPairDevice: @MainActor () -> Void
    public let onConfigureProvider: @MainActor (String?, String?, String?) -> Void
    public let onReloadDaemonConfig: @MainActor () -> Void
    public let onRegisterFirstProject: @MainActor (String, String, String?) -> Void
    public let onStartMobilePairingV3: @MainActor (String?) -> Void
    public let onPollMobilePairingV3: @MainActor (String) -> Void
    public let onCancelMobilePairingV3: @MainActor (String) -> Void
    public let onLaunchChiefOfStaff: @MainActor (String?) -> Void
    public let onDismissOnboarding: @MainActor () -> Void

    public init(
        onReconnect: @escaping @MainActor () -> Void = {},
        onOpenPairDevice: @escaping @MainActor () -> Void = {},
        onConfigureProvider: @escaping @MainActor (String?, String?, String?) -> Void = { _, _, _ in },
        onReloadDaemonConfig: @escaping @MainActor () -> Void = {},
        onRegisterFirstProject: @escaping @MainActor (String, String, String?) -> Void = { _, _, _ in },
        onStartMobilePairingV3: @escaping @MainActor (String?) -> Void = { _ in },
        onPollMobilePairingV3: @escaping @MainActor (String) -> Void = { _ in },
        onCancelMobilePairingV3: @escaping @MainActor (String) -> Void = { _ in },
        onLaunchChiefOfStaff: @escaping @MainActor (String?) -> Void = { _ in },
        onDismissOnboarding: @escaping @MainActor () -> Void = {}
    ) {
        self.onReconnect = onReconnect
        self.onOpenPairDevice = onOpenPairDevice
        self.onConfigureProvider = onConfigureProvider
        self.onReloadDaemonConfig = onReloadDaemonConfig
        self.onRegisterFirstProject = onRegisterFirstProject
        self.onStartMobilePairingV3 = onStartMobilePairingV3
        self.onPollMobilePairingV3 = onPollMobilePairingV3
        self.onCancelMobilePairingV3 = onCancelMobilePairingV3
        self.onLaunchChiefOfStaff = onLaunchChiefOfStaff
        self.onDismissOnboarding = onDismissOnboarding
    }
}

// MARK: - Native CoreImage QR Code Renderer (`CIQRCodeGenerator`)

/// Renders a crisp, scannable QR code natively via `CoreImage` (`CIQRCodeGenerator`)
/// with `.interpolation(.none)` for pixel-sharp edges on both macOS and iOS.
public struct NativeQRCodeView: View {
    public let payload: String
    public var size: CGFloat

    public init(payload: String, size: CGFloat = 196) {
        self.payload = payload
        self.size = size
    }

    public var body: some View {
        Group {
            if let rendered = Self.makeQRImage(from: payload) {
                rendered
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: size, height: size)
                    .padding(12)
                    .background(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous)
                            .strokeBorder(Theme.borderDefault, lineWidth: 1)
                    )
            } else {
                VStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "qrcode")
                        .font(.largeTitle)
                        .foregroundStyle(Theme.textMuted)
                    Text("Unable to render QR")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }
                .frame(width: size, height: size)
                .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)
            }
        }
        .accessibilityLabel("Mobile pairing QR code")
    }

    private static let ciContext = CIContext()

    private static func makeQRImage(from text: String) -> Image? {
        guard !text.isEmpty, let data = text.data(using: .utf8) else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        guard let cgImage = ciContext.createCGImage(output, from: output.extent) else { return nil }
        #if canImport(AppKit)
        let nsImg = NSImage(cgImage: cgImage, size: NSSize(width: cgImage.width, height: cgImage.height))
        return Image(nsImage: nsImg)
        #elseif canImport(UIKit)
        let uiImg = UIImage(cgImage: cgImage)
        return Image(uiImage: uiImg)
        #else
        return nil
        #endif
    }
}

// MARK: - Shared Onboarding Stage 0–3 View (macOS + iOS)

/// Progressive Stage 0–3 Onboarding & Recovery view driven strictly by Rust `OnboardingViewDTO`.
/// Never computes stages or health locally in Swift (ADR 0025).
public struct OnboardingStageView: View {
    public let onboarding: OnboardingViewDTO
    public let isCompactIOS: Bool
    public let callbacks: OnboardingCallbacks

    // Stage 1: Provider wizard ephemeral inputs (NEVER logged or stored in UserDefaults).
    @State private var geminiKeyInput: String = ""
    @State private var openaiKeyInput: String = ""
    @State private var selectedModel: String = "gemini-2.5-pro"

    // Stage 2: Register first project form inputs.
    @State private var projectSlug: String = ""
    @State private var projectRepoPath: String = ""
    @State private var projectTitle: String = ""

    // Stage 3: Pairing label + copy confirmation.
    @State private var pairingDeviceLabel: String = "iPhone"
    @State private var copiedPairingUri: Bool = false
    @State private var copiedCliHint: Bool = false
    @State private var showPairingSectionInStage3: Bool = false

    private let modelPresets: [String] = [
        "gemini-2.5-pro",
        "gemini-2.5-flash",
        "gpt-5.4",
        "o4-mini",
    ]

    public init(
        onboarding: OnboardingViewDTO,
        isCompactIOS: Bool = false,
        callbacks: OnboardingCallbacks
    ) {
        self.onboarding = onboarding
        self.isCompactIOS = isCompactIOS
        self.callbacks = callbacks
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            headerProgressBar

            switch onboarding.stage {
            case "stage0_connection_health":
                stage0ConnectionHealthCard
            case "stage1_provider_setup":
                stage1ProviderSetupCard
            case "stage2_first_workspace":
                stage2FirstWorkspaceCard
            default:
                stage3PairAndLaunchCard
            }
        }
        .padding(Theme.Spacing.lg)
        .frame(maxWidth: 720, alignment: .leading)
        .epsilonCard(fill: Theme.bgSurface, borderColor: stageBorderColor)
        .onAppear {
            if !onboarding.readiness.defaultModel.isEmpty {
                selectedModel = onboarding.readiness.defaultModel
            }
        }
    }

    private var stageBorderColor: Color {
        if !onboarding.healthy || onboarding.emptyState.kind == "daemon_offline" {
            return Theme.statusWarn.opacity(0.4)
        }
        return Theme.borderDefault
    }

    // MARK: - 4-Step Progress Header

    private var headerProgressBar: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(alignment: .center, spacing: Theme.Spacing.sm) {
                Image(systemName: stageHeaderSymbol)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(stageHeaderTint)

                VStack(alignment: .leading, spacing: 2) {
                    Text(stageHeaderTitle)
                        .font(.headline)
                        .foregroundStyle(Theme.textPrimary)
                    Text("Step \(min(Int(onboarding.stageIndex) + 1, Int(onboarding.totalSteps))) of \(onboarding.totalSteps) · \(onboarding.completedSteps)/\(onboarding.totalSteps) complete")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }

                Spacer(minLength: Theme.Spacing.xs)

                if onboarding.healthy && onboarding.stageIndex >= 2 {
                    Button {
                        callbacks.onDismissOnboarding()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.textMuted)
                            .padding(6)
                            .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.badge)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Dismiss onboarding guide")
                }
            }

            // Ordered step pills from Rust `onboarding.steps`.
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: Theme.Spacing.xs) {
                    ForEach(onboarding.steps) { step in
                        stepPill(step)
                    }
                }
            }
        }
    }

    private var isCompactIOSUnpaired: Bool {
        onboarding.emptyState.kind == "device_unpaired" || (isCompactIOS && !onboarding.devicePaired)
    }

    private var stageHeaderTitle: String {
        if isCompactIOSUnpaired && onboarding.emptyState.kind != "device_unpaired" {
            return "Pair your computer"
        }
        return onboarding.emptyState.title
    }

    private var stageHeaderSymbol: String {
        if isCompactIOSUnpaired {
            return "iphone.gen3.radiowaves.left.and.right"
        }
        switch onboarding.emptyState.kind {
        case "daemon_offline":
            return "bolt.slash.circle.fill"
        case "device_unpaired":
            return "iphone.gen3.radiowaves.left.and.right"
        case "provider_not_configured":
            return "key.horizontal.fill"
        case "day_one_chief_of_staff", "inbox_day_one_empty":
            return "sparkles"
        default:
            return "checkmark.seal.fill"
        }
    }

    private var stageHeaderTint: Color {
        if isCompactIOSUnpaired {
            return Theme.accent
        }
        switch onboarding.emptyState.kind {
        case "daemon_offline":
            return Theme.statusWarn
        case "device_unpaired", "provider_not_configured":
            return Theme.accent
        default:
            return Theme.statusOnline
        }
    }

    private func stepPill(_ step: OnboardingStepViewDTO) -> some View {
        let (symbol, fg, bg): (String, Color, Color) = {
            switch step.status {
            case "done":
                return ("checkmark.circle.fill", Theme.statusOnline, Theme.statusOnlineSoft)
            case "action_needed":
                return ("exclamationmark.circle.fill", Theme.statusWarn, Theme.statusWarnSoft)
            case "ready":
                return ("circle.inset.filled", Theme.accent, Theme.accentSoft)
            default:
                return ("lock.fill", Theme.textMuted, Theme.bgSubtle)
            }
        }()

        return HStack(spacing: 5) {
            Image(systemName: symbol)
                .font(.caption2.weight(.semibold))
            Text(step.title)
                .font(.caption2.weight(.semibold))
                .lineLimit(1)
        }
        .foregroundStyle(fg)
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .epsilonCapsule(fill: bg, borderColor: fg.opacity(0.25))
    }

    // MARK: - Stage 0: Connection Health / Offline Recovery (Eliminates False-Green!)

    @ViewBuilder
    private var stage0ConnectionHealthCard: some View {
        if onboarding.emptyState.kind == "device_unpaired" || (isCompactIOS && !onboarding.devicePaired) {
            VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                Text(
                    onboarding.emptyState.kind == "device_unpaired"
                        ? onboarding.emptyState.subtitle
                        : "Scan a QR code from your Mac or Linux daemon to connect over Personal Mesh."
                )
                    .font(.callout)
                    .foregroundStyle(Theme.textSecondary)

                Button {
                    callbacks.onOpenPairDevice()
                } label: {
                    Label("Pair This Device", systemImage: "qrcode.viewfinder")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.accentText)
                        .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                        .background(Theme.accentSolid)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        } else {
            let recovery = onboarding.offlineRecovery
            let socketPath = recovery?.socketPath ?? "~/.epsilon/daemon.sock"
            let cliHint = recovery?.cliHint ?? "epsilon daemon"
            let attempt = recovery?.reconnectAttempt ?? 0

            VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                Text(onboarding.emptyState.subtitle)
                    .font(.callout)
                    .foregroundStyle(Theme.textSecondary)

                if !isCompactIOS || attempt > 0 || (recovery?.lastError?.isEmpty == false) {
                    VStack(alignment: .leading, spacing: 6) {
                        if !isCompactIOS {
                            metaRow(label: "Socket", value: socketPath, monospaced: true)
                        }
                        if attempt > 0 {
                            metaRow(label: "Reconnect Attempts", value: "#\(attempt)", monospaced: true)
                        }
                        if let lastError = recovery?.lastError, !lastError.isEmpty {
                            metaRow(label: "Last Error", value: lastError, isError: true)
                        }
                    }
                    .padding(Theme.Spacing.md)
                    .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)
                }

                if isCompactIOS {
                    Button {
                        callbacks.onReconnect()
                    } label: {
                        Label("Reconnect", systemImage: "arrow.clockwise")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.accentText)
                            .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                            .background(Theme.accentSolid)
                            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                    }
                    .buttonStyle(.plain)
                } else {
                    HStack(spacing: Theme.Spacing.sm) {
                        Button {
                            callbacks.onReconnect()
                        } label: {
                            Label("Reconnect", systemImage: "arrow.clockwise")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(Theme.accentText)
                                .padding(.horizontal, 16)
                                .padding(.vertical, 9)
                                .background(Theme.accentSolid)
                                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                        }
                        .buttonStyle(.plain)

                        Spacer(minLength: Theme.Spacing.xs)

                        HStack(spacing: 6) {
                            Text(cliHint)
                                .font(.caption.monospaced())
                                .foregroundStyle(Theme.textPrimary)
                                .textSelection(.enabled)
                            Button {
                                PlatformClipboard.copy(cliHint)
                                copiedCliHint = true
                                Task { @MainActor in
                                    try? await Task.sleep(for: .seconds(1.5))
                                    copiedCliHint = false
                                }
                            } label: {
                                Image(systemName: copiedCliHint ? "checkmark" : "doc.on.doc")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(copiedCliHint ? Theme.statusOnline : Theme.textSecondary)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Copy daemon start command")
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.badge + 2)
                    }
                }
            }
        }
    }

    // MARK: - Stage 1: Live Provider Setup Wizard (macOS)

    private var stage1ProviderSetupCard: some View {
        let r = onboarding.readiness
        return VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            Text(onboarding.emptyState.subtitle)
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)

            // Live provider readiness badges from Rust `daemon.info` / `daemon.reload_config`.
            HStack(spacing: Theme.Spacing.sm) {
                providerBadge(name: "Gemini", configured: r.geminiConfigured, error: r.geminiError)
                providerBadge(name: "OpenAI", configured: r.openaiConfigured, error: r.openaiError)
                if !r.defaultModel.isEmpty {
                    EpsilonStatusPill(
                        r.defaultModel,
                        foreground: Theme.textSecondary,
                        background: Theme.bgSubtle,
                        symbol: "cpu"
                    )
                }
            }

            if let authErr = r.modelAuthError, !authErr.isEmpty {
                inlineBanner(authErr, isError: true)
            }
            if let reloadErr = r.lastReloadError, !reloadErr.isEmpty {
                inlineBanner(reloadErr, isError: true)
            }

            if !isCompactIOS {
                VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Gemini API Key (optional)")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                        SecureField("AIza…", text: $geminiKeyInput)
                            .textFieldStyle(.plain)
                            .font(.callout.monospaced())
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.badge + 2, borderColor: Theme.borderDefault)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("OpenAI API Key (optional)")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                        SecureField("sk-…", text: $openaiKeyInput)
                            .textFieldStyle(.plain)
                            .font(.callout.monospaced())
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.badge + 2, borderColor: Theme.borderDefault)
                    }

                    HStack(spacing: Theme.Spacing.sm) {
                        Text("Default Model")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                        Spacer()
                        Picker("Default Model", selection: $selectedModel) {
                            ForEach(modelPresets, id: \.self) { model in
                                Text(model).tag(model)
                            }
                        }
                        .pickerStyle(.menu)
                    }

                    if !r.envFilePath.isEmpty {
                        Text("Saved securely to \(r.envFilePath) (mode 0600). Keys are never logged or stored in UserDefaults.")
                            .font(.caption2)
                            .foregroundStyle(Theme.textMuted)
                    }

                    HStack(spacing: Theme.Spacing.sm) {
                        Button {
                            let gem = geminiKeyInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            let oai = openaiKeyInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            // Scrub ephemeral input state immediately on submit.
                            geminiKeyInput = ""
                            openaiKeyInput = ""
                            callbacks.onConfigureProvider(
                                gem.isEmpty ? nil : gem,
                                oai.isEmpty ? nil : oai,
                                selectedModel.isEmpty ? nil : selectedModel
                            )
                        } label: {
                            HStack(spacing: 6) {
                                if r.reloadInFlight {
                                    ProgressView().controlSize(.small)
                                } else {
                                    Image(systemName: "checkmark.shield")
                                }
                                Text("Save & Verify")
                            }
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.accentText)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 9)
                            .background(Theme.accentSolid)
                            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .disabled(
                            r.reloadInFlight
                                || (geminiKeyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                    && openaiKeyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        )

                        Button {
                            callbacks.onReloadDaemonConfig()
                        } label: {
                            Label("Reload daemon.env", systemImage: "arrow.clockwise")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(Theme.textPrimary)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 9)
                                .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row, borderColor: Theme.borderDefault)
                        }
                        .buttonStyle(.plain)
                        .disabled(r.reloadInFlight)
                    }
                }
            }
        }
    }

    // MARK: - Stage 2: First Project Setup & Day-1 Starter Chips

    private var stage2FirstWorkspaceCard: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            Text(onboarding.emptyState.subtitle)
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)

            if !isCompactIOS {
                VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    Text("Register Your First Project")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .textCase(.uppercase)

                    HStack(spacing: Theme.Spacing.sm) {
                        TextField("slug (e.g. app)", text: $projectSlug)
                            .textFieldStyle(.plain)
                            .font(.callout.monospaced())
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.badge + 2, borderColor: Theme.borderDefault)
                            .frame(maxWidth: 180)

                        TextField("/path/to/git/repo", text: $projectRepoPath)
                            .textFieldStyle(.plain)
                            .font(.callout.monospaced())
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.badge + 2, borderColor: Theme.borderDefault)
                    }

                    TextField("Optional display title", text: $projectTitle)
                        .textFieldStyle(.plain)
                        .font(.callout)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.badge + 2, borderColor: Theme.borderDefault)

                    HStack(spacing: Theme.Spacing.sm) {
                        Button {
                            let slug = projectSlug.trimmingCharacters(in: .whitespacesAndNewlines)
                            let path = projectRepoPath.trimmingCharacters(in: .whitespacesAndNewlines)
                            let title = projectTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !slug.isEmpty, !path.isEmpty else { return }
                            callbacks.onRegisterFirstProject(slug, path, title.isEmpty ? nil : title)
                            projectSlug = ""
                            projectRepoPath = ""
                            projectTitle = ""
                        } label: {
                            Label("Register Project", systemImage: "folder.badge.plus")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(Theme.accentText)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 8)
                                .background(Theme.accentSolid)
                                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .disabled(
                            projectSlug.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                || projectRepoPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        )

                        Button {
                            callbacks.onLaunchChiefOfStaff(nil)
                        } label: {
                            Label("Open Chief of Staff", systemImage: "sparkles")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(Theme.textPrimary)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 8)
                                .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row, borderColor: Theme.borderDefault)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            if !onboarding.starterActions.isEmpty {
                starterChipsRow(onboarding.starterActions)
            }
        }
    }

    // MARK: - Stage 3: Real QR Mobile Pairing v3 (`epsilon-pair://v3#`) & Day-1 CoS Launch

    private var stage3PairAndLaunchCard: some View {
        let pairing = onboarding.pairing
        return VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            Text(onboarding.emptyState.subtitle)
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)

            HStack(spacing: Theme.Spacing.sm) {
                Button {
                    callbacks.onLaunchChiefOfStaff(nil)
                } label: {
                    Label("Launch Chief of Staff", systemImage: "sparkles")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.accentText)
                        .padding(.horizontal, 16)
                        .padding(.vertical, 9)
                        .background(Theme.accentSolid)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                }
                .buttonStyle(.plain)

                if !isCompactIOS {
                    Button {
                        showPairingSectionInStage3 = true
                        if pairing.pairingUri == nil && !pairing.inFlight {
                            let label = pairingDeviceLabel.trimmingCharacters(in: .whitespacesAndNewlines)
                            callbacks.onStartMobilePairingV3(label.isEmpty ? nil : label)
                        }
                    } label: {
                        Label(
                            pairing.pairingUri != nil ? "Mobile Pairing Active" : "Pair iPhone via QR",
                            systemImage: "qrcode"
                        )
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Theme.textPrimary)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 9)
                        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row, borderColor: Theme.borderDefault)
                    }
                    .buttonStyle(.plain)
                }
            }

            if !isCompactIOS && (showPairingSectionInStage3 || pairing.pairingUri != nil || pairing.inFlight || pairing.error != nil) {
                mobilePairingV3Panel(pairing)
            }

            if !onboarding.starterActions.isEmpty {
                starterChipsRow(onboarding.starterActions)
            }
        }
    }

    private func mobilePairingV3Panel(_ pairing: PairingV3ViewDTO) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack {
                Label("Mobile Pairing (v3 Ephemeral QR)", systemImage: "iphone.and.arrow.forward")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                Spacer()
                if let state = pairing.state, !state.isEmpty {
                    EpsilonStatusPill(
                        state.capitalized,
                        foreground: state == "completed" ? Theme.statusOnline : Theme.accent,
                        background: state == "completed" ? Theme.statusOnlineSoft : Theme.accentSoft
                    )
                }
            }

            if let err = pairing.error, !err.isEmpty {
                inlineBanner(err, isError: true)
            }

            if pairing.inFlight {
                HStack(spacing: Theme.Spacing.sm) {
                    ProgressView().controlSize(.small)
                    Text("Generating single-use epsilon-pair://v3# QR session…")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }
            } else if let uri = pairing.pairingUri, !uri.isEmpty {
                HStack(alignment: .top, spacing: Theme.Spacing.lg) {
                    NativeQRCodeView(payload: uri, size: 184)

                    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                        Text("Scan with Epsilon on iPhone")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)

                        Text("Single-use ephemeral QUIC pairing session. Expires automatically.")
                            .font(.caption)
                            .foregroundStyle(Theme.textSecondary)

                        if let expiry = CalmFormat.expiryCountdown(expiresAtMs: pairing.expiresAtMs) {
                            metaRow(label: "Expires", value: expiry, monospaced: true)
                        }

                        if let sas = pairing.sasCode, !sas.isEmpty {
                            HStack(spacing: 6) {
                                Text("Verification SAS")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Theme.textSecondary)
                                Text(sas)
                                    .font(.headline.monospacedDigit())
                                    .foregroundStyle(Theme.accent)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .epsilonSurface(fill: Theme.accentSoft, cornerRadius: Theme.Radius.badge)
                            }
                        }

                        HStack(spacing: Theme.Spacing.xs) {
                            Button {
                                PlatformClipboard.copy(uri)
                                copiedPairingUri = true
                                Task { @MainActor in
                                    try? await Task.sleep(for: .seconds(1.8))
                                    copiedPairingUri = false
                                }
                            } label: {
                                Label(copiedPairingUri ? "Copied URI" : "Copy URI", systemImage: copiedPairingUri ? "checkmark" : "doc.on.doc")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(copiedPairingUri ? Theme.statusOnline : Theme.textPrimary)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.badge + 2, borderColor: Theme.borderDefault)
                            }
                            .buttonStyle(.plain)

                            if let sid = pairing.sessionId, !sid.isEmpty {
                                Button {
                                    callbacks.onPollMobilePairingV3(sid)
                                } label: {
                                    Label("Poll Status", systemImage: "arrow.clockwise")
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(Theme.accent)
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 6)
                                        .epsilonSurface(fill: Theme.accentSoft, cornerRadius: Theme.Radius.badge + 2)
                                }
                                .buttonStyle(.plain)

                                Button {
                                    callbacks.onCancelMobilePairingV3(sid)
                                } label: {
                                    Text("Cancel")
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(Theme.statusError)
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 6)
                                        .epsilonSurface(fill: Theme.statusErrorSoft, cornerRadius: Theme.Radius.badge + 2)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
            } else {
                HStack(spacing: Theme.Spacing.sm) {
                    TextField("Device label (e.g. iPhone)", text: $pairingDeviceLabel)
                        .textFieldStyle(.plain)
                        .font(.callout)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.badge + 2, borderColor: Theme.borderDefault)
                        .frame(maxWidth: 220)

                    Button {
                        let label = pairingDeviceLabel.trimmingCharacters(in: .whitespacesAndNewlines)
                        callbacks.onStartMobilePairingV3(label.isEmpty ? nil : label)
                    } label: {
                        Label("Generate Pairing QR", systemImage: "qrcode")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.accentText)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(Theme.accentSolid)
                            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.badge + 2, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row, borderColor: Theme.borderSubtle)
    }

    // MARK: - Shared Helpers

    private func starterChipsRow(_ actions: [StarterActionDTO]) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text("Quick Starters")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: Theme.Spacing.sm) {
                    ForEach(actions) { action in
                        Button {
                            handleStarterAction(action)
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: action.primary ? "sparkles" : "arrow.up.right")
                                    .font(.caption2.weight(.semibold))
                                Text(action.label)
                                    .font(.caption.weight(.medium))
                            }
                            .foregroundStyle(action.primary ? Theme.accent : Theme.textPrimary)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 6)
                            .epsilonCapsule(
                                fill: action.primary ? Theme.accentSoft : Theme.bgSubtle,
                                borderColor: action.primary ? Theme.accent.opacity(0.3) : Theme.borderSubtle
                            )
                        }
                        .buttonStyle(.plain)
                        .help(action.description)
                    }
                }
            }
        }
    }

    private func handleStarterAction(_ action: StarterActionDTO) {
        switch action.id {
        case "reconnect_daemon":
            callbacks.onReconnect()
        case "pair_device":
            callbacks.onOpenPairDevice()
        case "reload_daemon_config":
            callbacks.onReloadDaemonConfig()
        case "pair_mobile_v3":
            showPairingSectionInStage3 = true
            let label = pairingDeviceLabel.trimmingCharacters(in: .whitespacesAndNewlines)
            callbacks.onStartMobilePairingV3(label.isEmpty ? nil : label)
        default:
            if let prompt = action.prompt, !prompt.isEmpty {
                callbacks.onLaunchChiefOfStaff(prompt)
            } else if action.id == "launch_cos" {
                callbacks.onLaunchChiefOfStaff(nil)
            }
        }
    }

    private func providerBadge(name: String, configured: Bool, error: String?) -> some View {
        EpsilonStatusPill(
            configured ? "\(name) Ready" : "\(name) Missing",
            foreground: configured ? Theme.statusOnline : (error != nil ? Theme.statusError : Theme.statusWarn),
            background: configured ? Theme.statusOnlineSoft : (error != nil ? Theme.statusErrorSoft : Theme.statusWarnSoft),
            symbol: configured ? "checkmark.circle.fill" : "exclamationmark.circle"
        )
    }

    private func metaRow(label: String, value: String, monospaced: Bool = false, isError: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
            Text(label)
                .font(.caption.weight(.medium))
                .foregroundStyle(Theme.textSecondary)
            Spacer(minLength: Theme.Spacing.xs)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .caption)
                .foregroundStyle(isError ? Theme.statusError : Theme.textPrimary)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
    }

    private func inlineBanner(_ message: String, isError: Bool) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.xs) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                .font(.caption)
                .foregroundStyle(isError ? Theme.statusError : Theme.accent)
            Text(message)
                .font(.caption)
                .foregroundStyle(isError ? Theme.statusError : Theme.textSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(Theme.Spacing.sm)
        .epsilonSurface(
            fill: isError ? Theme.statusErrorSoft : Theme.accentSoft,
            cornerRadius: Theme.Radius.badge + 2,
            borderColor: (isError ? Theme.statusError : Theme.accent).opacity(0.3)
        )
    }
}
