import EpsilonShared
import SwiftUI

struct ChatComposerView: View {
    @Bindable var store: EpsilonStore
    let placeholderTarget: String

    @State private var streamingDeliveryMode: String = "follow_up"

    private var trimmedDraft: String {
        store.composerDraft.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canSend: Bool {
        store.isActiveSessionWritable && !trimmedDraft.isEmpty
    }

    private var editorHeight: CGFloat {
        let explicitLines = store.composerDraft.split(separator: "\n", omittingEmptySubsequences: false).count
        let wrappedEstimate = max(1, Int(ceil(Double(store.composerDraft.count) / 72.0)))
        let lines = max(explicitLines, wrappedEstimate)
        let computed = CGFloat(lines) * 20 + 24
        return min(140, max(48, computed))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if let err = store.sessionError, !err.isEmpty {
                errorBanner(err)
            }

            if !store.isActiveSessionWritable {
                readOnlyBanner
            }

            if store.isSessionStreaming {
                streamingControlsBar
            }

            composerBox
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.md)
        .background(Theme.bgSurface)
        .overlay(alignment: .top) {
            HairlineDivider(color: Theme.borderSubtle)
        }
        .onChange(of: store.activeSessionId) { _, _ in
            streamingDeliveryMode = "follow_up"
        }
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.statusError)
                .padding(.top, 1)
            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.statusError)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .epsilonSurface(
            fill: Theme.statusErrorSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.statusError.opacity(0.35)
        )
    }

    private var readOnlyBanner: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "lock.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.statusWarn)
            Text(store.conversationHeader?.writability.readOnlyMessage
                 ?? "This remote session is read-only or its peer node is currently offline.")
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .epsilonSurface(
            fill: Theme.statusWarnSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.statusWarn.opacity(0.35)
        )
    }

    private var streamingControlsBar: some View {
        HStack(spacing: Theme.Spacing.sm) {
            HStack(spacing: 4) {
                deliveryModePill(title: "Follow-Up", mode: "follow_up")
                deliveryModePill(title: "Steer", mode: "steer")
            }
            .padding(3)
            .epsilonCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)

            Text(streamingDeliveryMode == "steer" ? "Interrupts & redirects current turn" : "Queues after current turn")
                .font(.caption2)
                .foregroundStyle(Theme.textMuted)
                .lineLimit(1)

            Spacer()

            Button {
                Task { await store.interruptActiveSession() }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "stop.fill")
                        .font(.caption2.weight(.semibold))
                    Text("Stop")
                        .font(.caption.weight(.semibold))
                }
                .foregroundStyle(Theme.statusError)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(Theme.statusErrorSoft)
                .modifier(HairlineCapsuleBorder(color: Theme.statusError.opacity(0.35)))
                .contentShape(Capsule())
            }
            .buttonStyle(.plain)
            .disabled(!store.isActiveSessionWritable)
        }
    }

    private func deliveryModePill(title: String, mode: String) -> some View {
        let isSelected = streamingDeliveryMode == mode
        return Button {
            streamingDeliveryMode = mode
        } label: {
            Text(title)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(isSelected ? Theme.accentText : Theme.textSecondary)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(isSelected ? Theme.accentSolid : Color.clear)
                .clipShape(Capsule())
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .disabled(!store.isActiveSessionWritable)
    }

    private var composerBox: some View {
        HStack(alignment: .bottom, spacing: Theme.Spacing.sm) {
            ZStack(alignment: .topLeading) {
                TextEditor(text: $store.composerDraft)
                    .font(.body)
                    .foregroundStyle(store.isActiveSessionWritable ? Theme.textPrimary : Theme.textMuted)
                    .scrollContentBackground(.hidden)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 6)
                    .frame(minHeight: 48, idealHeight: editorHeight, maxHeight: 140)
                    .disabled(!store.isActiveSessionWritable)

                if store.composerDraft.isEmpty {
                    Text("Message \(placeholderTarget)… (⌘↩ to send, ⇧↩ for newline)")
                        .font(.body)
                        .foregroundStyle(Theme.textMuted)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 8)
                        .allowsHitTesting(false)
                }
            }
            .epsilonSurface(
                fill: store.isActiveSessionWritable ? Theme.bgCanvas : Theme.bgSubtle,
                cornerRadius: Theme.Radius.row,
                borderColor: store.isActiveSessionWritable ? Theme.borderDefault : Theme.borderSubtle
            )

            Button {
                submitDraft()
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "arrow.up.circle.fill")
                        .font(.callout)
                    Text("Send")
                        .font(.callout.weight(.semibold))
                }
                .foregroundStyle(canSend ? Theme.accentText : Theme.textMuted)
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(canSend ? Theme.accentSolid : Theme.bgSubtle)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
            }
            .buttonStyle(.plain)
            .keyboardShortcut(.return, modifiers: .command)
            .disabled(!canSend)
            .help("Send message (⌘↩)")
        }
    }

    private func submitDraft() {
        let payload = trimmedDraft
        guard store.isActiveSessionWritable, !payload.isEmpty else { return }
        let targetSessionId = store.activeSessionId
        let sendMode = store.isSessionStreaming ? streamingDeliveryMode : "follow_up"
        store.composerDraft = ""
        Task {
            await store.sendPrompt(text: payload, mode: sendMode)
            if store.sessionError != nil,
               store.activeSessionId == targetSessionId,
               store.composerDraft.isEmpty {
                store.composerDraft = payload
            }
        }
    }
}
