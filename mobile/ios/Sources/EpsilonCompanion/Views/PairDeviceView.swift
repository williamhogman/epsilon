import SwiftUI

/// Zero-knowledge pairing sheet and verified identity overview (`PR-08`, `[D70]`, `[D81]`).
///
/// Security invariants:
/// - Pairing URI input is masked with `SecureField`.
/// - `rawUri` is scrubbed (`rawUri = ""`) immediately on submit before awaiting or rendering.
/// - Never echoes `swarm_key_hex`, `#fragment`, or raw URI in UI text, previews, VoiceOver,
///   or error banners.
struct PairDeviceView: View {
    @Bindable var store: CompanionStore

    @Environment(\.dismiss) private var dismiss
    @State private var rawUri: String = ""
    @State private var localError: String?
    @State private var isScannerPresented: Bool = false
    @State private var isDisconnectDialogPresented: Bool = false
    @FocusState private var isURIFieldFocused: Bool

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    if let pairing = store.pairingInfo {
                        verifiedPairingCard(pairing)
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
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.md)
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationTitle(store.isPaired ? "Device Pairing" : "Pair Device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") {
                        rawUri = ""
                        dismiss()
                    }
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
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
                "Disconnect this device?",
                isPresented: $isDisconnectDialogPresented,
                titleVisibility: .visible
            ) {
                Button("Disconnect & Wipe Pairing", role: .destructive) {
                    rawUri = ""
                    localError = nil
                    store.disconnectDevice()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This removes the active pairing bundle from Keychain and clears the in-memory swarm key.")
            }
            .onDisappear {
                rawUri = ""
            }
        }
    }

    // MARK: - Onboarding Header

    private var onboardingHeader: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: "lock.shield")
                    .font(.title2)
                    .foregroundStyle(Theme.accent)
                    .accessibilityHidden(true)
                Text("Zero-Knowledge Pairing")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
            }

            Text(
                "Scan the QR code or paste an epsilon-pair://v1#… URI from your Epsilon daemon. The symmetric swarm key stays strictly inside the #fragment and is stored only in iOS Keychain."
            )
            .font(.subheadline)
            .foregroundStyle(Theme.textSecondary)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.lg)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionSurface(
            fill: Theme.bgSurface,
            cornerRadius: Theme.Radius.card,
            borderColor: Theme.borderSubtle
        )
    }

    // MARK: - Verified Safe Preview Card (Zero Secrets Displayed)

    private func verifiedPairingCard(_ pairing: PairingInfo) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: "checkmark.seal.fill")
                    .foregroundStyle(Theme.statusOnline)
                    .accessibilityHidden(true)
                Text("Paired Swarm")
                    .font(.headline)
                    .foregroundStyle(Theme.textPrimary)
                Spacer()
                Text(store.connectionState.shortLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(
                        store.connectionState == .connected ? Theme.statusOnline : Theme.statusWarn
                    )
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, Theme.Spacing.xs)
                    .companionCapsule(
                        fill: store.connectionState == .connected
                            ? Theme.statusOnlineSoft
                            : Theme.statusWarnSoft,
                        borderColor: Theme.borderSubtle
                    )
            }

            HairlineDivider()

            safeInfoRow(label: "Rendezvous", value: pairing.rendezvousHost, monospaced: false)
            safeInfoRow(label: "Swarm", value: pairing.swarmId, monospaced: false)
            safeInfoRow(label: "Target", value: pairing.targetShortFingerprint, monospaced: true)
        }
        .padding(Theme.Spacing.lg)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionSurface(
            fill: Theme.bgSurface,
            cornerRadius: Theme.Radius.card,
            borderColor: Theme.borderSubtle
        )
    }

    // MARK: - Device Keychain Ed25519 Identity Card

    private func deviceIdentityCard(_ identity: OwnerIdentity) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: "key.fill")
                    .font(.subheadline)
                    .foregroundStyle(Theme.textSecondary)
                    .accessibilityHidden(true)
                Text("Device Identity")
                    .font(.headline)
                    .foregroundStyle(Theme.textPrimary)
            }

            safeInfoRow(
                label: "Keychain Ed25519",
                value: "ed25519: \(identity.shortFingerprint)",
                monospaced: true
            )

            Text("Stored only on this device in iOS Keychain. Used to sign Attention Inbox approvals locally.")
                .font(.caption)
                .foregroundStyle(Theme.textMuted)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.lg)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionSurface(
            fill: Theme.bgSubtle,
            cornerRadius: Theme.Radius.card,
            borderColor: Theme.borderSubtle
        )
    }

    // MARK: - Pairing Options (Scan QR + Masked Paste URI)

    private var pairingActionsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            Text(store.isPaired ? "Re-pair Device" : "Connect to Swarm")
                .font(.headline)
                .foregroundStyle(Theme.textPrimary)

            Button {
                store.triggerSelectionHaptic()
                localError = nil
                isScannerPresented = true
            } label: {
                Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.accentText)
                    .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                    .background(Theme.accentSolid)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
            }
            .buttonStyle(.plain)
            .disabled(store.isSubmittingAction)
            .accessibilityHint("Opens the camera or photo picker to scan a zero-knowledge pairing QR code.")

            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                Label("Paste Pairing URI", systemImage: "doc.on.clipboard")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)

                SecureField("epsilon-pair://v1#...", text: $rawUri)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(Theme.textPrimary)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .textContentType(.none)
                    .submitLabel(.done)
                    .focused($isURIFieldFocused)
                    .onSubmit {
                        submitRawField()
                    }
                    .padding(Theme.Spacing.md)
                    .frame(minHeight: Theme.minTapTarget)
                    .companionSurface(
                        fill: Theme.bgSurface,
                        cornerRadius: Theme.Radius.row,
                        borderColor: Theme.borderDefault
                    )
                    .accessibilityLabel("Pairing URI")
                    .accessibilityHint("Masked input for a #fragment pairing URI.")

                let hasCandidate = !rawUri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty

                Button {
                    submitRawField()
                } label: {
                    Text(store.isSubmittingAction ? "Pairing…" : "Pair Device")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)
                        .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                        .companionSurface(
                            fill: Theme.bgSurface,
                            cornerRadius: Theme.Radius.row,
                            borderColor: Theme.borderDefault
                        )
                }
                .buttonStyle(.plain)
                .disabled(!hasCandidate || store.isSubmittingAction)
            }
        }
    }

    // MARK: - Disconnect

    private var disconnectSection: some View {
        Button {
            store.triggerSelectionHaptic()
            isDisconnectDialogPresented = true
        } label: {
            Text("Disconnect")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Theme.statusError)
                .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                .companionSurface(
                    fill: Theme.statusErrorSoft,
                    cornerRadius: Theme.Radius.row,
                    borderColor: Theme.borderSubtle
                )
        }
        .buttonStyle(.plain)
        .accessibilityHint("Prompts to wipe the pairing bundle from Keychain and disconnect.")
    }

    // MARK: - Helpers

    private func sanitizedErrorBanner(_ message: String) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle")
                .foregroundStyle(Theme.statusError)
                .accessibilityHidden(true)
            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.textPrimary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionSurface(
            fill: Theme.statusErrorSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
    }

    private func safeInfoRow(label: String, value: String, monospaced: Bool) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Theme.Spacing.md) {
                Text(label)
                    .font(.subheadline)
                    .foregroundStyle(Theme.textSecondary)
                Spacer(minLength: Theme.Spacing.sm)
                Text(value)
                    .font(monospaced ? .caption.monospaced() : .subheadline.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
                    .multilineTextAlignment(.trailing)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
                Text(value)
                    .font(monospaced ? .caption.monospaced() : .subheadline.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(label): \(value)")
    }

    /// Immediately scrubs `$rawUri = ""` BEFORE awaiting or rendering results (`PR-08`).
    private func submitRawField() {
        let candidate = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
        rawUri = ""
        isURIFieldFocused = false
        guard !candidate.isEmpty else { return }
        submitPairingURI(candidate)
    }

    private func submitPairingURI(_ candidate: String) {
        localError = nil
        Task {
            let ok = await store.pairDevice(rawURI: candidate)
            if !ok {
                localError = "Invalid pairing URI — check the #fragment format."
            }
        }
    }
}

#Preview("Paired") {
    PairDeviceView(store: .previewDemo(paired: true))
}

#Preview("Unpaired Onboarding") {
    PairDeviceView(store: .previewDemo(paired: false))
}
