#if os(iOS)
import EpsilonShared
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

/// Zero-knowledge `epsilon-pair://v3#...` (primary) and `epsilon-pair://v2#...` (offline fallback)
/// pairing sheet and verified `owner_device` identity overview (`PR-08`, `[D70]`, `[D81]`, ADR 0024).
///
/// Security invariants:
/// - Pairing URI input is masked with `SecureField`.
/// - `rawUri` is scrubbed (`rawUri = ""`) immediately on submit or preview before awaiting.
/// - Never echoes `ephemeral_secret`, `rendezvous_key_hex`, seeds, `#fragment`, or raw URI
///   in UI text, previews, VoiceOver, or error banners.
struct PairDeviceView: View {
    @Bindable var store: CompanionStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                PairDeviceContentView(store: store)
                    .padding(.horizontal, Theme.Spacing.lg)
                    .padding(.vertical, Theme.Spacing.md)
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationTitle(store.isPaired ? "Pairing & Identity" : "Pair Device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") {
                        dismiss()
                    }
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                }
            }
        }
    }
}

/// Reusable pairing & `owner_device` identity content embedded inside `PairDeviceView` and
/// `ConnectionSheetView` (when unpaired).
struct PairDeviceContentView: View {
    @Bindable var store: CompanionStore

    @State private var rawUri: String = ""
    @State private var pendingCandidateUri: String?
    @State private var pendingPreview: MeshConnectionManager.PairingPreview?
    @State private var localError: String?
    @State private var isPreviewing = false
    @State private var isSubmitting = false
    @State private var copiedPeerId = false
    @State private var isScannerPresented = false
    @State private var isDisconnectDialogPresented = false
    @FocusState private var isURIFieldFocused: Bool

    private var isAnyNodeRevoked: Bool {
        store.connectionManager.nodeStatuses.values.contains { $0.isRevoked }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
            if isAnyNodeRevoked {
                revokedBanner
            }

            if let summary = store.connectionManager.identitySummary {
                verifiedCredentialsCard(summary)
            } else {
                onboardingHeader
            }

            if let localError {
                sanitizedErrorBanner(localError)
            }

            if let preview = pendingPreview {
                pairingPreviewCard(preview)
            }

            pairingActionsSection

            if let identity = store.ownerIdentity {
                deviceIdentityCard(identity)
            }

            if store.isPaired {
                disconnectSection
            }
        }
        .onAppear {
            consumePendingDeepLinkIfNeeded()
        }
        .onChange(of: store.pendingDeepLinkPairingURI) { _, _ in
            consumePendingDeepLinkIfNeeded()
        }
        .sheet(isPresented: $isScannerPresented) {
            QRScannerSheet(
                onScanned: { scannedURI in
                    stagePreview(for: scannedURI)
                },
                onFallbackToPaste: {
                    isURIFieldFocused = true
                }
            )
        }
        .confirmationDialog(
            "Unpair this device?",
            isPresented: $isDisconnectDialogPresented,
            titleVisibility: .visible
        ) {
            Button("Unpair & Wipe Mesh Credentials", role: .destructive) {
                rawUri = ""
                pendingCandidateUri = nil
                pendingPreview = nil
                localError = nil
                Task {
                    await store.unpairDevice()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Removes Keychain mesh credentials and closes active QUIC connections. Your device Ed25519 identity stays in Keychain.")
        }
    }

    // MARK: - Revoked & Onboarding Headers

    private var revokedBanner: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.sm) {
            Image(systemName: "xmark.shield.fill")
                .foregroundStyle(Theme.statusError)
            VStack(alignment: .leading, spacing: 2) {
                Text("Device Certificate Revoked")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.statusError)
                Text("Your node rejected this device's certificate. Scan a fresh epsilon-pair://v3# QR code from your Mac to re-pair.")
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionCard(fill: Theme.statusErrorSoft, borderColor: Theme.statusError.opacity(0.35))
    }

    private var onboardingHeader: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text("Pair with Epsilon on Mac")
                .font(.title3.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)
            Text("Scan the single-use epsilon-pair://v3# QR code displayed in Epsilon on your Mac to establish a verified QUIC connection over /epsilon/pair/1. Offline epsilon-pair://v2# URIs are also supported.")
                .font(.subheadline)
                .foregroundStyle(Theme.textSecondary)
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionCard()
    }

    // MARK: - Safe Non-Secret Preview Card (`v3#` Primary / `v2#` Fallback)

    private func pairingPreviewCard(_ preview: MeshConnectionManager.PairingPreview) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            switch preview {
            case .v3(let v3):
                HStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: "checkmark.shield")
                        .foregroundStyle(Theme.accent)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Ready to Pair (v3 Ephemeral QUIC)")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Text("Verified format — ephemeral secret kept strictly inside Rust.")
                            .font(.caption2)
                            .foregroundStyle(Theme.textSecondary)
                    }
                }

                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    summaryRow("Host", value: v3.nodeLabel ?? CalmFormat.shortDigest(v3.hostPeerId))
                    summaryRow("Peer ID", value: CalmFormat.shortDigest(v3.hostPeerId))
                    summaryRow("Session", value: CalmFormat.shortDigest(v3.sessionId))
                    if let expiry = CalmFormat.expiryCountdown(expiresAtMs: v3.expiresAtMs) {
                        summaryRow("Expires", value: expiry, highlightWarn: expiry == "expired")
                    }
                }

            case .v2(let v2):
                HStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: "doc.badge.gearshape")
                        .foregroundStyle(Theme.accent)
                    Text("Ready to Import (Offline v2 Bundle)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)
                }

                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    summaryRow("Peers", value: "\(v2.peerCount)")
                    summaryRow("Cert Expires", value: CalmFormat.expiryLabel(expiresAtMs: v2.certExpiresAtMs))
                }
            }

            HStack(spacing: Theme.Spacing.sm) {
                Button {
                    confirmPendingPairing()
                } label: {
                    HStack(spacing: 6) {
                        if isSubmitting {
                            ProgressView()
                                .controlSize(.small)
                                .tint(Theme.accentText)
                        }
                        Text(isSubmitting ? "Pairing over QUIC…" : "Confirm & Pair")
                            .font(.subheadline.weight(.semibold))
                    }
                    .foregroundStyle(Theme.accentText)
                    .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                    .background(Theme.accentSolid)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                }
                .buttonStyle(.plain)
                .disabled(isSubmitting)

                Button {
                    pendingCandidateUri = nil
                    pendingPreview = nil
                } label: {
                    Text("Cancel")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                        .padding(.horizontal, Theme.Spacing.md)
                        .frame(minHeight: Theme.minTapTarget)
                        .companionSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)
                }
                .buttonStyle(.plain)
                .disabled(isSubmitting)
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionCard(fill: Theme.bgElevated, borderColor: Theme.accent.opacity(0.35))
    }

    // MARK: - Verified `owner_device` Credentials Summary

    private func verifiedCredentialsCard(_ summary: MeshIdentitySummary) -> some View {
        let expiringSoon = store.connectionManager.isOwnerCertExpiringSoon
        return VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: expiringSoon ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
                    .foregroundStyle(expiringSoon ? Theme.statusWarn : Theme.statusOnline)
                Text("Verified owner_device Certificate")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
            }

            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                summaryRow("Paired Nodes", value: "\(summary.peerCount)")
                summaryRow(
                    "Cert Expires",
                    value: CalmFormat.expiryLabel(expiresAtMs: summary.certExpiresAtMs),
                    highlightWarn: expiringSoon
                )
                summaryRow(
                    "Rendezvous /v2",
                    value: summary.rendezvousHost ?? (summary.rendezvousConfigured ? "Configured" : "Direct LAN only")
                )
                if let sas = store.lastPairingSasCode, !sas.isEmpty {
                    summaryRow("Verified SAS", value: sas)
                }
            }

            if expiringSoon {
                Text("Certificate expires within 7 days. Re-pair with a fresh QR code to avoid interruption.")
                    .font(.caption)
                    .foregroundStyle(Theme.statusWarn)
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionCard()
    }

    private func summaryRow(_ label: String, value: String, highlightWarn: Bool = false) -> some View {
        HStack {
            Text(label)
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
            Spacer()
            Text(value)
                .font(.caption.weight(.medium))
                .foregroundStyle(highlightWarn ? Theme.statusWarn : Theme.textPrimary)
        }
    }

    // MARK: - Pairing Actions (QR Scan + Masked `SecureField` Paste)

    private var pairingActionsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            Button {
                localError = nil
                isScannerPresented = true
            } label: {
                Label("Scan Pairing QR Code", systemImage: "qrcode.viewfinder")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.accentText)
                    .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                    .background(Theme.accentSolid, in: RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
            }
            .buttonStyle(.plain)
            .disabled(isSubmitting || isPreviewing)

            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text("Or paste epsilon-pair://v3# (or offline v2#) URI")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)

                SecureField("epsilon-pair://v3#…", text: $rawUri)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                    .focused($isURIFieldFocused)
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 12)
                    .companionSurface(
                        fill: Theme.bgSurface,
                        cornerRadius: Theme.Radius.row,
                        borderColor: Theme.borderDefault
                    )
                    .onSubmit {
                        stagePreview(for: rawUri)
                    }

                Button {
                    stagePreview(for: rawUri)
                } label: {
                    HStack {
                        if isPreviewing {
                            ProgressView()
                                .controlSize(.small)
                        }
                        Text("Verify Pairing URI")
                            .font(.subheadline.weight(.semibold))
                    }
                    .foregroundStyle(Theme.textPrimary)
                    .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                    .companionSurface(
                        fill: Theme.bgSurface,
                        cornerRadius: Theme.Radius.row,
                        borderColor: Theme.borderDefault
                    )
                }
                .buttonStyle(.plain)
                .disabled(rawUri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isPreviewing || isSubmitting)
            }
        }
    }

    // MARK: - Device Identity Card (Non-Secret Short Fingerprint & Peer ID)

    private func deviceIdentityCard(_ identity: MeshOwnerIdentity) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("This Device's Identity")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                HStack {
                    Text("Short Fingerprint")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                    Spacer()
                    Text(identity.shortFingerprint)
                        .font(.caption.monospaced().weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)
                }

                Button {
                    copyToPasteboard(identity.peerId)
                    copiedPeerId = true
                } label: {
                    Label(copiedPeerId ? "Copied Peer ID" : "Copy Device Peer ID", systemImage: copiedPeerId ? "checkmark" : "doc.on.doc")
                        .font(.caption.weight(.semibold))
                        .frame(maxWidth: .infinity, minHeight: 36)
                }
                .buttonStyle(.bordered)
                .tint(Theme.accent)
            }
            .padding(Theme.Spacing.md)
            .companionCard()
        }
    }

    // MARK: - Unpair / Wipe Section

    private var disconnectSection: some View {
        Button(role: .destructive) {
            isDisconnectDialogPresented = true
        } label: {
            Label("Unpair & Wipe Credentials", systemImage: "trash")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Theme.statusError)
                .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                .companionSurface(
                    fill: Theme.statusErrorSoft,
                    cornerRadius: Theme.Radius.row,
                    borderColor: Theme.statusError.opacity(0.25)
                )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Error Banner & Secret-Scrubbing Preview/Confirm Flow

    private func sanitizedErrorBanner(_ message: String) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(Theme.statusError)
            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.statusError)
            Spacer(minLength: 0)
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionCard(fill: Theme.statusErrorSoft, borderColor: Theme.statusError.opacity(0.3))
    }

    private func consumePendingDeepLinkIfNeeded() {
        guard let incoming = store.pendingDeepLinkPairingURI, !incoming.isEmpty else { return }
        // Scrub immediately from store so raw `#fragment` never lingers.
        store.pendingDeepLinkPairingURI = nil
        stagePreview(for: incoming)
    }

    private func stagePreview(for candidate: String) {
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        // CRITICAL: Scrub `rawUri` immediately BEFORE awaiting or updating UI (`PR-08`).
        rawUri = ""
        localError = nil
        pendingPreview = nil
        pendingCandidateUri = nil
        guard !trimmed.isEmpty else { return }

        isPreviewing = true
        Task { @MainActor in
            defer { isPreviewing = false }
            do {
                let preview = try await store.previewPairingURI(trimmed)
                pendingCandidateUri = trimmed
                pendingPreview = preview
            } catch {
                // Sanitized error only; never echoes URI or ephemeral_secret.
                localError = error.localizedDescription
            }
        }
    }

    private func confirmPendingPairing() {
        guard let candidate = pendingCandidateUri, !candidate.isEmpty else { return }
        // Scrub pending URI immediately on confirm.
        pendingCandidateUri = nil
        localError = nil
        isSubmitting = true

        Task { @MainActor in
            defer { isSubmitting = false }
            do {
                _ = try await store.pair(withURI: candidate)
                pendingPreview = nil
            } catch {
                localError = error.localizedDescription
            }
        }
    }

    private func copyToPasteboard(_ value: String) {
        #if canImport(UIKit)
        UIPasteboard.general.string = value
        #endif
        store.triggerSelectionHaptic()
    }
}

#Preview("Pair Device") {
    PairDeviceView(store: .previewDemo(paired: false))
}
#endif
