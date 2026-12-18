#if os(iOS)
import EpsilonShared
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

/// Zero-knowledge `epsilon-pair://v2#...` pairing sheet and verified `owner_device` identity
/// overview (`PR-08`, `[D70]`, `[D81]`, ADR 0024).
///
/// Security invariants:
/// - Pairing URI input is masked with `SecureField`.
/// - `rawUri` is scrubbed (`rawUri = ""`) immediately on submit before awaiting or rendering.
/// - Never echoes `rendezvous_key_hex`, seeds, `#fragment`, or raw URI in UI text, previews,
///   VoiceOver, or error banners.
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
    @State private var localError: String?
    @State private var isSubmitting = false
    @State private var copiedPeerId = false
    @State private var copiedInviteCmd = false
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

            pairingActionsSection

            if let identity = store.ownerIdentity {
                deviceIdentityCard(identity)
            }

            if store.isPaired {
                disconnectSection
            }
        }
        .sheet(isPresented: $isScannerPresented) {
            QRScannerSheet(
                onScanned: { scannedURI in
                    submitPairingURI(scannedURI)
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
                localError = nil
                Task {
                    await store.unpairDevice()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Removes Keychain v2 mesh credentials and closes active QUIC connections. Your device Ed25519 identity stays in Keychain.")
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
                Text("Your node rejected this device's certificate. Generate a fresh epsilon-pair://v2# invite and re-pair below.")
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
            Text("Join your Personal Mesh")
                .font(.title3.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)
            Text("Copy your iPhone's owner Peer ID below to mint an owner_device certificate on your node, then scan or paste the #fragment-only epsilon-pair://v2# URI.")
                .font(.subheadline)
                .foregroundStyle(Theme.textSecondary)
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionCard()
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
            }

            if expiringSoon {
                Text("Certificate expires within 7 days. Re-issue an owner_device invite soon to avoid interruption.")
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
                Label("Scan v2 Pairing QR Code", systemImage: "qrcode.viewfinder")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.accentText)
                    .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                    .background(Theme.accentSolid, in: RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
            }
            .buttonStyle(.plain)
            .disabled(isSubmitting)

            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text("Or paste epsilon-pair://v2# URI")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)

                SecureField("epsilon-pair://v2#…", text: $rawUri)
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
                        submitPairingURI(rawUri)
                    }

                Button {
                    submitPairingURI(rawUri)
                } label: {
                    HStack {
                        if isSubmitting {
                            ProgressView()
                                .controlSize(.small)
                        }
                        Text(store.isPaired ? "Update Mesh Credentials" : "Connect to Personal Mesh")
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
                .disabled(rawUri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isSubmitting)
            }
        }
    }

    // MARK: - Device Identity Card (For `epsilon mesh invite --peer <id> --tier owner-device`)

    private func deviceIdentityCard(_ identity: MeshOwnerIdentity) -> some View {
        let inviteCmd = "epsilon mesh invite --peer \(identity.peerId) --label iphone --tier owner-device"
        return VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("This Device's Owner Identity")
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

                VStack(alignment: .leading, spacing: 4) {
                    Text("Run on your host node:")
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                    Text("epsilon mesh invite --peer \(identity.shortFingerprint)… --tier owner-device")
                        .font(.caption.monospaced())
                        .foregroundStyle(Theme.textPrimary)
                        .padding(Theme.Spacing.sm)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .companionSurface(fill: Theme.bgSubtle, cornerRadius: 8, borderColor: Theme.borderSubtle)
                }

                HStack(spacing: Theme.Spacing.sm) {
                    Button {
                        copyToPasteboard(identity.peerId)
                        copiedPeerId = true
                        copiedInviteCmd = false
                    } label: {
                        Label(copiedPeerId ? "Copied Peer ID" : "Copy Peer ID", systemImage: copiedPeerId ? "checkmark" : "doc.on.doc")
                            .font(.caption.weight(.semibold))
                            .frame(maxWidth: .infinity, minHeight: 36)
                    }
                    .buttonStyle(.bordered)
                    .tint(Theme.accent)

                    Button {
                        copyToPasteboard(inviteCmd)
                        copiedInviteCmd = true
                        copiedPeerId = false
                    } label: {
                        Label(copiedInviteCmd ? "Copied Command" : "Copy Invite Cmd", systemImage: copiedInviteCmd ? "checkmark" : "terminal")
                            .font(.caption.weight(.semibold))
                            .frame(maxWidth: .infinity, minHeight: 36)
                    }
                    .buttonStyle(.bordered)
                    .tint(Theme.textSecondary)
                }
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

    // MARK: - Error Banner & Secret-Scrubbing Submission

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

    private func submitPairingURI(_ candidate: String) {
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        // CRITICAL: Scrub `rawUri` immediately BEFORE awaiting or updating UI (`PR-08`).
        rawUri = ""
        localError = nil
        guard !trimmed.isEmpty else { return }

        isSubmitting = true
        Task { @MainActor in
            defer { isSubmitting = false }
            do {
                try await store.pair(withURI: trimmed)
            } catch {
                // Sanitized error message only; never echoes URI or keys.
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
