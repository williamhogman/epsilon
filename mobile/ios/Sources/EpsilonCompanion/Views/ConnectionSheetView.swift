#if os(iOS)
import EpsilonShared
import SwiftUI

/// Personal Mesh connection & telemetry sheet opened from the top-right `ConnectionToolbarButton`
/// (`ADR 0024`).
///
/// Shows per-node real transport path (`Direct QUIC` / `Relay QUIC` / `Offline Note` / `Revoked`),
/// RTT & active address telemetry, `Refresh ContactCard`, `Reconnect Direct`, `owner_device`
/// certificate expiry warning (`< 7d`), and embedded `PairDeviceView` credentials management.
struct ConnectionSheetView: View {
    @Bindable var store: CompanionStore
    @Environment(\.dismiss) private var dismiss
    @State private var showPairingSheet = false
    @State private var busyPeerIds: Set<String> = []

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    if let summary = store.connectionManager.identitySummary {
                        certStatusBanner(summary)
                        nodesTelemetrySection(summary)
                        rendezvousCard(summary)
                        managePairingButton
                    } else {
                        PairDeviceContentView(store: store)
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.md)
            }
            .background(Theme.bgCanvas.ignoresSafeArea())
            .navigationTitle(store.isPaired ? "Personal Mesh" : "Pair Device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") {
                        dismiss()
                    }
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                }
            }
            .sheet(isPresented: $showPairingSheet) {
                PairDeviceView(store: store)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
        }
    }

    // MARK: - Certificate Status & Expiry Warning

    @ViewBuilder
    private func certStatusBanner(_ summary: MeshIdentitySummary) -> some View {
        let expiringSoon = store.connectionManager.isOwnerCertExpiringSoon
        let isAnyRevoked = store.connectionManager.nodeStatuses.values.contains { $0.isRevoked }

        if isAnyRevoked {
            HStack(alignment: .top, spacing: Theme.Spacing.sm) {
                Image(systemName: "xmark.shield.fill")
                    .foregroundStyle(Theme.statusError)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Device Revoked")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.statusError)
                    Text("One or more mesh nodes revoked this owner_device certificate. Re-pair with a fresh invite bundle.")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }
            }
            .padding(Theme.Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .companionCard(fill: Theme.statusErrorSoft, borderColor: Theme.statusError.opacity(0.35))
        } else if expiringSoon {
            HStack(alignment: .top, spacing: Theme.Spacing.sm) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.statusWarn)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Certificate Expiring Soon")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.statusWarn)
                    Text("Your owner_device cert expires \(CalmFormat.expiryLabel(expiresAtMs: summary.certExpiresAtMs)). Rotate credentials before expiry.")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }
            }
            .padding(Theme.Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .companionCard(fill: Theme.statusWarnSoft, borderColor: Theme.statusWarn.opacity(0.35))
        }
    }

    // MARK: - Per-Node Telemetry Cards

    private func nodesTelemetrySection(_ summary: MeshIdentitySummary) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Paired Nodes")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            ForEach(summary.knownPeers) { peer in
                nodeTelemetryCard(peer)
            }
        }
    }

    private func nodeTelemetryCard(_ peer: MeshPeerSummary) -> some View {
        let status = store.connectionManager.status(for: peer.peerId)
        let telemetry = store.connectionManager.nodeTelemetry[peer.peerId]
        let isActive = store.effectiveActiveNodePeerId == peer.peerId
        let isBusy = busyPeerIds.contains(peer.peerId)

        return VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack(spacing: Theme.Spacing.sm) {
                statusDot(for: status)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: Theme.Spacing.xs) {
                        Text(peer.label)
                            .font(.headline)
                            .foregroundStyle(Theme.textPrimary)
                        if isActive {
                            Text("Active")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(Theme.accent)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .companionCapsule(fill: Theme.accentSoft, borderColor: Theme.borderSubtle)
                        }
                    }
                    Text("\(peer.shortFingerprint) · \(peer.trustTier.replacingOccurrences(of: "_", with: " "))")
                        .font(.caption.monospaced())
                        .foregroundStyle(Theme.textMuted)
                }
                Spacer()
                Text(status.shortLabel)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(statusForeground(for: status))
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, 4)
                    .companionCapsule(fill: statusBackground(for: status), borderColor: Theme.borderSubtle)
            }

            if let addr = telemetry?.activeAddr ?? peer.directAddrs.first {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "network")
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                    Text(addr)
                        .font(.caption.monospaced())
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(1)
                }
            }

            HStack(spacing: Theme.Spacing.sm) {
                Button {
                    guard !isBusy else { return }
                    busyPeerIds.insert(peer.peerId)
                    Task {
                        await store.refreshContactCard(peerId: peer.peerId)
                        busyPeerIds.remove(peer.peerId)
                    }
                } label: {
                    Label("Refresh ContactCard", systemImage: "arrow.triangle.2.circlepath")
                        .font(.caption.weight(.medium))
                        .frame(maxWidth: .infinity, minHeight: 36)
                }
                .buttonStyle(.bordered)
                .tint(Theme.textSecondary)
                .disabled(isBusy || !summaryHasRendezvous)

                Button {
                    guard !isBusy else { return }
                    busyPeerIds.insert(peer.peerId)
                    Task {
                        await store.reconnectDirect(peerId: peer.peerId)
                        busyPeerIds.remove(peer.peerId)
                    }
                } label: {
                    Label("Reconnect Direct", systemImage: "bolt.horizontal.fill")
                        .font(.caption.weight(.medium))
                        .frame(maxWidth: .infinity, minHeight: 36)
                }
                .buttonStyle(.borderedProminent)
                .tint(Theme.accentSolid)
                .disabled(isBusy || status.isRevoked)
            }

            if !isActive {
                Button {
                    store.selectActiveNode(peer.peerId)
                } label: {
                    Text("Switch Active Node")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .frame(maxWidth: .infinity, minHeight: 32)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(Theme.Spacing.md)
        .companionCard()
    }

    private var summaryHasRendezvous: Bool {
        store.connectionManager.identitySummary?.rendezvousConfigured ?? false
    }

    // MARK: - Rendezvous & Credentials Summary

    private func rendezvousCard(_ summary: MeshIdentitySummary) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Thin /v2 Rendezvous & Device Cert")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.textMuted)
                .textCase(.uppercase)

            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                HStack {
                    Text("Owner Device ID")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                    Spacer()
                    Text(summary.shortFingerprint)
                        .font(.caption.monospaced())
                        .foregroundStyle(Theme.textPrimary)
                }
                HStack {
                    Text("Cert Expires")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                    Spacer()
                    Text(CalmFormat.expiryLabel(expiresAtMs: summary.certExpiresAtMs))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(store.connectionManager.isOwnerCertExpiringSoon ? Theme.statusWarn : Theme.textPrimary)
                }
                HStack {
                    Text("Rendezvous Mailbox")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                    Spacer()
                    Text(summary.rendezvousHost ?? (summary.rendezvousConfigured ? "Configured" : "Direct LAN only"))
                        .font(.caption)
                        .foregroundStyle(Theme.textPrimary)
                }
            }
            .padding(Theme.Spacing.md)
            .companionCard()
        }
    }

    private var managePairingButton: some View {
        Button {
            showPairingSheet = true
        } label: {
            HStack {
                Label("Pairing & Owner Identity", systemImage: "qrcode.viewfinder")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(Theme.textPrimary)
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textMuted)
            }
            .padding(Theme.Spacing.md)
            .frame(minHeight: Theme.minTapTarget)
            .companionCard()
        }
        .buttonStyle(.plain)
    }

    // MARK: - Status Visual Helpers

    @ViewBuilder
    private func statusDot(for status: NodeTransportStatus) -> some View {
        if status.isOfflineNote {
            Circle()
                .strokeBorder(Theme.statusWarn, lineWidth: 2)
                .frame(width: 10, height: 10)
        } else {
            Circle()
                .fill(statusForeground(for: status))
                .frame(width: 10, height: 10)
        }
    }

    private func statusForeground(for status: NodeTransportStatus) -> Color {
        switch status {
        case .directQuic: return Theme.statusOnline
        case .relayQuic: return Theme.accent
        case .connecting, .offlineNote: return Theme.statusWarn
        case .revoked: return Theme.statusError
        case .disconnected, .unpaired: return Theme.statusOffline
        }
    }

    private func statusBackground(for status: NodeTransportStatus) -> Color {
        switch status {
        case .directQuic: return Theme.statusOnlineSoft
        case .relayQuic: return Theme.accentSoft
        case .connecting, .offlineNote: return Theme.statusWarnSoft
        case .revoked: return Theme.statusErrorSoft
        case .disconnected, .unpaired: return Theme.bgSubtle
        }
    }
}

#Preview("Connection Sheet") {
    ConnectionSheetView(store: .previewDemo(paired: true))
}
#endif
