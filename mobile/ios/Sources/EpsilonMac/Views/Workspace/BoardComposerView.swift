import EpsilonShared
import SwiftUI

struct BoardComposerView: View {
    @Bindable var store: EpsilonStore

    @State private var draftText: String = ""
    @State private var selectedMentions: Set<String> = []
    @State private var isUrgent: Bool = false

    private var sortedMemberNames: [String] {
        guard let members = store.activeSwarmRoster?.members else { return [] }
        return members.keys.sorted {
            $0.localizedCaseInsensitiveCompare($1) == .orderedAscending
        }
    }

    private var trimmedBody: String {
        draftText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canPost: Bool {
        store.isActiveSwarmWritable && !store.isPostingBoard && !trimmedBody.isEmpty
    }

    private var editorHeight: CGFloat {
        let explicitLines = draftText.split(separator: "\n", omittingEmptySubsequences: false).count
        let wrappedEstimate = max(1, Int(ceil(Double(draftText.count) / 72.0)))
        let lines = max(explicitLines, wrappedEstimate)
        let computed = CGFloat(lines) * 20 + 20
        return min(110, max(44, computed))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if let err = store.boardError, !err.isEmpty {
                errorBanner(err)
            }

            if !store.isActiveSwarmWritable {
                readOnlyBanner
            }

            controlsRow

            composerBox
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.md)
        .background(Theme.bgSurface)
        .overlay(alignment: .top) {
            HairlineDivider(color: Theme.borderSubtle)
        }
        .onChange(of: store.activeSwarmId) { _, _ in
            selectedMentions.removeAll()
            isUrgent = false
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
            Text("This swarm board is read-only because its remote peer is offline or not writable.")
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

    private var controlsRow: some View {
        HStack(spacing: Theme.Spacing.sm) {
            if !sortedMemberNames.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        Text("Mention:")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.textMuted)

                        ForEach(sortedMemberNames, id: \.self) { memberName in
                            mentionChip(for: memberName)
                        }

                        if !selectedMentions.isEmpty {
                            Button("Clear") {
                                selectedMentions.removeAll()
                            }
                            .buttonStyle(.plain)
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Theme.textMuted)
                            .padding(.leading, 2)
                            .disabled(!store.isActiveSwarmWritable)
                        }
                    }
                    .padding(.vertical, 1)
                }
            } else {
                Spacer()
            }

            Button {
                isUrgent.toggle()
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: isUrgent ? "exclamationmark.triangle.fill" : "exclamationmark.triangle")
                        .font(.caption2.weight(.semibold))
                    Text("Urgent")
                        .font(.caption2.weight(.semibold))
                }
                .foregroundStyle(isUrgent ? Theme.statusError : Theme.textSecondary)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(isUrgent ? Theme.statusErrorSoft : Theme.bgSubtle)
                .modifier(
                    HairlineCapsuleBorder(
                        color: isUrgent ? Theme.statusError.opacity(0.45) : Theme.borderSubtle
                    )
                )
                .contentShape(Capsule())
            }
            .buttonStyle(.plain)
            .disabled(!store.isActiveSwarmWritable || store.isPostingBoard)
        }
    }

    private func mentionChip(for name: String) -> some View {
        let isSelected = selectedMentions.contains(name)
        return Button {
            if isSelected {
                selectedMentions.remove(name)
            } else {
                selectedMentions.insert(name)
            }
        } label: {
            Text("@\(name)")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(isSelected ? Theme.accent : Theme.textSecondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(isSelected ? Theme.accentSoft : Theme.bgSubtle)
                .modifier(
                    HairlineCapsuleBorder(
                        color: isSelected ? Theme.accent.opacity(0.4) : Theme.borderSubtle
                    )
                )
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .disabled(!store.isActiveSwarmWritable || store.isPostingBoard)
    }

    private var composerBox: some View {
        HStack(alignment: .bottom, spacing: Theme.Spacing.sm) {
            ZStack(alignment: .topLeading) {
                TextEditor(text: $draftText)
                    .font(.body)
                    .foregroundStyle(store.isActiveSwarmWritable ? Theme.textPrimary : Theme.textMuted)
                    .scrollContentBackground(.hidden)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 5)
                    .frame(minHeight: 44, idealHeight: editorHeight, maxHeight: 110)
                    .disabled(!store.isActiveSwarmWritable || store.isPostingBoard)

                if draftText.isEmpty {
                    Text("Post to swarm board… (⌘↩ to post)")
                        .font(.body)
                        .foregroundStyle(Theme.textMuted)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 7)
                        .allowsHitTesting(false)
                }
            }
            .epsilonSurface(
                fill: store.isActiveSwarmWritable ? Theme.bgCanvas : Theme.bgSubtle,
                cornerRadius: Theme.Radius.row,
                borderColor: store.isActiveSwarmWritable ? Theme.borderDefault : Theme.borderSubtle
            )

            Button {
                submitBoardPost()
            } label: {
                HStack(spacing: 5) {
                    if store.isPostingBoard {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "paperplane.fill")
                            .font(.caption.weight(.semibold))
                    }
                    Text(store.isPostingBoard ? "Posting…" : "Post")
                        .font(.callout.weight(.semibold))
                }
                .foregroundStyle(canPost ? Theme.accentText : Theme.textMuted)
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(canPost ? Theme.accentSolid : Theme.bgSubtle)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
            }
            .buttonStyle(.plain)
            .keyboardShortcut(.return, modifiers: .command)
            .disabled(!canPost)
            .help("Post message to swarm board (⌘↩)")
        }
    }

    private func submitBoardPost() {
        let payload = trimmedBody
        guard store.isActiveSwarmWritable, !store.isPostingBoard, !payload.isEmpty else { return }
        let targetSwarmId = store.activeSwarmId
        let mentions = Array(selectedMentions).sorted()
        let urgent = isUrgent

        Task {
            await store.postBoardMessage(body: payload, to: mentions, urgent: urgent)
            if store.boardError == nil && store.activeSwarmId == targetSwarmId {
                draftText = ""
                selectedMentions.removeAll()
                isUrgent = false
            }
        }
    }
}
