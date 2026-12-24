import EpsilonShared
import SwiftUI

struct MacInboxCardView: View {
    let item: InboxProjectionItem
    @Bindable var store: EpsilonStore
    var isSelected: Bool = false
    var isExpanded: Bool = false
    var onSelect: () -> Void = {}
    var onToggleExpand: () -> Void = {}
    @Binding var denyFocusItemId: String?
    @Binding var focusedCardIds: Set<String>

    @State private var isHovered: Bool = false
    @State private var showDenyEditor: Bool = false
    @State private var denyReason: String = ""
    @State private var replyText: String = ""
    @State private var selectedChoiceId: String?

    @FocusState private var isDenyFieldFocused: Bool
    @FocusState private var isReplyFieldFocused: Bool

    init(
        item: InboxProjectionItem,
        store: EpsilonStore,
        isSelected: Bool = false,
        isExpanded: Bool = false,
        onSelect: @escaping () -> Void = {},
        onToggleExpand: @escaping () -> Void = {},
        denyFocusItemId: Binding<String?> = .constant(nil),
        focusedCardIds: Binding<Set<String>> = .constant([])
    ) {
        self.item = item
        self.store = store
        self.isSelected = isSelected
        self.isExpanded = isExpanded
        self.onSelect = onSelect
        self.onToggleExpand = onToggleExpand
        self._denyFocusItemId = denyFocusItemId
        self._focusedCardIds = focusedCardIds
    }

    // MARK: - Derived State

    private var isRemote: Bool {
        item.peerId.map { store.isRemotePeer($0) } ?? false
    }

    private var isWritable: Bool {
        item.peerId.map { store.isPeerWritable($0) } ?? true
    }

    private var isBusy: Bool {
        store.inboxBusyCardIds.contains(item.actionTargetId)
    }

    private var cardError: String? {
        store.inboxCardErrors[item.actionTargetId]
    }

    private var remoteNodeDisplayName: String {
        if let label = item.nodeLabel?.trimmingCharacters(in: .whitespacesAndNewlines), !label.isEmpty {
            return label
        }
        if let peerId = item.peerId, !peerId.isEmpty {
            return CalmFormat.shortDigest(peerId)
        }
        return "remote peer"
    }

    private var displayMetadataEntries: [(key: String, value: String)] {
        var rows: [(String, String)] = []
        if let from = item.from?.trimmingCharacters(in: .whitespacesAndNewlines), !from.isEmpty {
            rows.append(("From", from))
        }
        if let scopeId = item.scopeId?.trimmingCharacters(in: .whitespacesAndNewlines), !scopeId.isEmpty {
            rows.append(("Scope", scopeId))
        }
        if let threadId = item.threadId?.trimmingCharacters(in: .whitespacesAndNewlines), !threadId.isEmpty {
            rows.append(("Thread", threadId))
        }
        if let targetOpId = item.targetOpId?.trimmingCharacters(in: .whitespacesAndNewlines), !targetOpId.isEmpty {
            rows.append(("Target Op", targetOpId))
        }
        let ignoredKeys: Set<String> = ["choices", "choices_json"]
        let extraKeys = item.metadata.keys
            .filter { !$0.hasPrefix("_") && !ignoredKeys.contains($0.lowercased()) }
            .sorted()
        for key in extraKeys {
            if let value = item.metadata[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                rows.append((key, value))
            }
        }
        return rows
    }

    private var actionsDisabled: Bool {
        isBusy || !isWritable
    }

    // MARK: - Body

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            // Clickable header & summary region
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                HStack(alignment: .top, spacing: Theme.Spacing.sm) {
                    SharedInboxCardHeader(item: item, isRemote: isRemote)

                    if isBusy {
                        ProgressView()
                            .controlSize(.small)
                            .padding(.top, 1)
                    }

                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 14, height: 14)
                        .padding(.top, 2)
                }

                Text(item.displayTitle)
                    .font(.headline.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)

                SharedInboxCountdownBadges(item: item)

                if isRemote {
                    remoteProvenanceCallout
                }

                if !item.summary.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    summaryView
                }

                if item.isQuietHandoff {
                    Label("Quiet handoff", systemImage: "checkmark.circle")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(Theme.textMuted)
                        .padding(.horizontal, Theme.Spacing.sm)
                        .padding(.vertical, 3)
                        .epsilonSurface(
                            fill: Theme.bgSubtle,
                            cornerRadius: Theme.Radius.badge,
                            borderColor: Theme.borderSubtle
                        )
                }

                if let advisoryBy = item.cosTriageBy,
                   let advisoryRec = item.cosTriageRecommendation {
                    advisoryTriageStrip(by: advisoryBy, recommendation: advisoryRec)
                }

                if let deliveryText = item.answerDeliveryDisplayText {
                    answerDeliveryBadge(
                        text: deliveryText,
                        isRecorded: item.answerDeliveryStatus == "recorded"
                    )
                }
            }
            .contentShape(Rectangle())
            .onTapGesture {
                onSelect()
                onToggleExpand()
            }

            if isExpanded, !displayMetadataEntries.isEmpty {
                metadataSection
            }

            if let cardError {
                SharedInboxErrorBanner(message: cardError) {
                    store.inboxCardErrors.removeValue(forKey: item.actionTargetId)
                }
            }

            if !item.isApproval && item.tier.isActive {
                questionInteractiveSection
            }

            if item.isApproval && item.tier.isActive && showDenyEditor {
                denyReasonEditor
            }

            HairlineDivider()

            actionBar
        }
        .padding(Theme.Spacing.lg)
        .background(isSelected ? Theme.bgElevated : Theme.bgSurface)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
                .strokeBorder(
                    borderColor,
                    lineWidth: isSelected ? 1.5 : 1.0
                )
        )
        .shadow(
            color: isSelected ? Theme.accent.opacity(0.08) : Color.clear,
            radius: isSelected ? 8 : 0,
            y: isSelected ? 2 : 0
        )
        .onHover { hovering in
            isHovered = hovering
        }
        .onAppear {
            consumeDenyFocusIfTargeted()
        }
        .onChange(of: denyFocusItemId) { _, _ in
            consumeDenyFocusIfTargeted()
        }
        .onChange(of: isDenyFieldFocused) { _, _ in
            syncFocusState()
        }
        .onChange(of: isReplyFieldFocused) { _, _ in
            syncFocusState()
        }
        .onDisappear {
            isDenyFieldFocused = false
            isReplyFieldFocused = false
            focusedCardIds.remove(item.id)
        }
    }

    private var borderColor: Color {
        if isSelected {
            return Theme.accent
        }
        if isHovered {
            return Theme.borderDefault
        }
        return Theme.borderSubtle
    }

    // MARK: - Subviews

    @ViewBuilder
    private var summaryView: some View {
        if isExpanded {
            CalmFormat.markdownText(item.summary)
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        } else {
            CalmFormat.markdownText(item.summary)
                .font(.callout)
                .foregroundStyle(Theme.textSecondary)
                .lineLimit(3)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var remoteProvenanceCallout: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: isWritable ? "network" : "lock.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(isWritable ? Theme.accent : Theme.statusWarn)

            if isWritable {
                Text("Originated on remote peer \(remoteNodeDisplayName)")
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
            } else {
                Text("Remote peer \(remoteNodeDisplayName) is read-only — actions are disabled")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.statusWarn)
            }

            Spacer(minLength: 0)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, 6)
        .epsilonSurface(
            fill: isWritable ? Theme.accentSoft.opacity(0.65) : Theme.statusWarnSoft,
            cornerRadius: Theme.Radius.badge,
            borderColor: isWritable ? Theme.accent.opacity(0.22) : Theme.statusWarn.opacity(0.3)
        )
    }

    private var metadataSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(displayMetadataEntries, id: \.key) { entry in
                HStack(alignment: .top, spacing: Theme.Spacing.sm) {
                    Text(entry.key)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .frame(width: 96, alignment: .leading)

                    Text(entry.value)
                        .font(.caption.monospaced())
                        .foregroundStyle(Theme.textSecondary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(
            fill: Theme.bgSubtle,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
    }

    @ViewBuilder
    private var questionInteractiveSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if !item.choices.isEmpty {
                SharedInboxChoicesList(
                    choices: item.choices,
                    selectedChoiceId: selectedChoiceId,
                    isDisabled: actionsDisabled
                ) { choice in
                    onSelect()
                    selectedChoiceId = choice.id
                    let trimmed = replyText.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        await store.respondCard(
                            item: item,
                            choice: choice.id,
                            text: trimmed.isEmpty ? nil : trimmed
                        )
                    }
                }
            }

            if isExpanded || item.tier == .questions {
                HStack(spacing: Theme.Spacing.sm) {
                    TextField("Write a reply…", text: $replyText)
                        .textFieldStyle(.plain)
                        .font(.callout)
                        .focused($isReplyFieldFocused)
                        .disabled(actionsDisabled)
                        .onSubmit {
                            submitReply()
                        }
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 7)
                        .epsilonSurface(
                            fill: Theme.bgSubtle,
                            cornerRadius: Theme.Radius.row,
                            borderColor: isReplyFieldFocused ? Theme.accent : Theme.borderDefault
                        )

                    Button {
                        submitReply()
                    } label: {
                        Label("Send", systemImage: "paperplane.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.accentText)
                            .padding(.horizontal, Theme.Spacing.md)
                            .padding(.vertical, 7)
                            .background(Theme.accentSolid)
                            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .disabled(actionsDisabled || replyText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    .opacity((actionsDisabled || replyText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) ? 0.5 : 1.0)
                }
            }
        }
    }

    private var denyReasonEditor: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Deny with optional reason")
                .font(.caption.weight(.semibold))
                .foregroundStyle(Theme.statusError)

            HStack(spacing: Theme.Spacing.sm) {
                TextField("Reason (optional)…", text: $denyReason)
                    .textFieldStyle(.plain)
                    .font(.callout)
                    .focused($isDenyFieldFocused)
                    .disabled(actionsDisabled)
                    .onSubmit {
                        confirmDeny()
                    }
                    .onExitCommand {
                        cancelDenyEditor()
                    }
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 7)
                    .epsilonSurface(
                        fill: Theme.bgSubtle,
                        cornerRadius: Theme.Radius.row,
                        borderColor: isDenyFieldFocused ? Theme.statusError : Theme.borderDefault
                    )

                Button {
                    confirmDeny()
                } label: {
                    Text("Confirm Deny")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color.white)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 7)
                        .background(Theme.statusError)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous))
                }
                .buttonStyle(.plain)
                .disabled(actionsDisabled)

                Button {
                    cancelDenyEditor()
                } label: {
                    Text("Cancel")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                        .padding(.horizontal, Theme.Spacing.sm)
                        .padding(.vertical, 7)
                        .epsilonSurface(
                            fill: Theme.bgSubtle,
                            cornerRadius: Theme.Radius.row,
                            borderColor: Theme.borderSubtle
                        )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(
            fill: Theme.statusErrorSoft.opacity(0.6),
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.statusError.opacity(0.28)
        )
        .onExitCommand {
            cancelDenyEditor()
        }
    }

    private var actionBar: some View {
        HStack(spacing: Theme.Spacing.sm) {
            if item.isApproval && item.tier.isActive {
                Button {
                    onSelect()
                    Task { await store.approveInbox(item: item, forSwarm: false) }
                } label: {
                    Label("Approve Once", systemImage: "checkmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accentText)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 6)
                        .background(Theme.accentSolid)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.badge, style: .continuous))
                }
                .buttonStyle(.plain)
                .disabled(actionsDisabled)
                .opacity(actionsDisabled ? 0.5 : 1.0)

                Button {
                    onSelect()
                    Task { await store.approveInbox(item: item, forSwarm: true) }
                } label: {
                    Label("Approve for Swarm", systemImage: "checkmark.shield")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 6)
                        .epsilonSurface(
                            fill: Theme.accentSoft,
                            cornerRadius: Theme.Radius.badge,
                            borderColor: Theme.accent.opacity(0.25)
                        )
                }
                .buttonStyle(.plain)
                .disabled(actionsDisabled)
                .opacity(actionsDisabled ? 0.5 : 1.0)

                Button {
                    onSelect()
                    let willShow = !showDenyEditor
                    withAnimation(.easeOut(duration: 0.14)) {
                        showDenyEditor = willShow
                    }
                    if willShow {
                        focusedCardIds.insert(item.id)
                        Task { @MainActor in
                            isDenyFieldFocused = true
                        }
                    } else {
                        isDenyFieldFocused = false
                        focusedCardIds.remove(item.id)
                    }
                } label: {
                    Label("Deny", systemImage: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.statusError)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 6)
                        .epsilonSurface(
                            fill: Theme.statusErrorSoft,
                            cornerRadius: Theme.Radius.badge,
                            borderColor: Theme.statusError.opacity(0.28)
                        )
                }
                .buttonStyle(.plain)
                .disabled(actionsDisabled)
                .opacity(actionsDisabled ? 0.5 : 1.0)
            }

            if item.tier.isActive {
                Menu {
                    ForEach(SnoozePreset.allCases) { preset in
                        Button(preset.title) {
                            onSelect()
                            Task { await store.snoozeInbox(item: item, preset: preset) }
                        }
                    }
                } label: {
                    Label("Snooze", systemImage: "clock.badge")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                        .padding(.horizontal, Theme.Spacing.sm)
                        .padding(.vertical, 6)
                        .epsilonSurface(
                            fill: Theme.bgSubtle,
                            cornerRadius: Theme.Radius.badge,
                            borderColor: Theme.borderSubtle
                        )
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .disabled(actionsDisabled)
                .opacity(actionsDisabled ? 0.5 : 1.0)
            } else if item.isSnoozed {
                Button {
                    onSelect()
                    Task { await store.unsnoozeInbox(item: item) }
                } label: {
                    Label("Unsnooze", systemImage: "bell.badge")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.statusWarn)
                        .padding(.horizontal, Theme.Spacing.md)
                        .padding(.vertical, 6)
                        .epsilonSurface(
                            fill: Theme.statusWarnSoft,
                            cornerRadius: Theme.Radius.badge,
                            borderColor: Theme.statusWarn.opacity(0.3)
                        )
                }
                .buttonStyle(.plain)
                .disabled(actionsDisabled)
                .opacity(actionsDisabled ? 0.5 : 1.0)
            }

            Spacer(minLength: Theme.Spacing.sm)

            Button {
                onSelect()
                Task { await store.discussWithChiefOfStaff(item: item) }
            } label: {
                Label("Discuss with Chief of Staff", systemImage: "bubble.left.and.text.bubble.right")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, 6)
                    .epsilonSurface(
                        fill: Theme.bgSubtle,
                        cornerRadius: Theme.Radius.badge,
                        borderColor: Theme.borderSubtle
                    )
            }
            .buttonStyle(.plain)
            .disabled(isBusy)
        }
    }

    // MARK: - Actions

    private func consumeDenyFocusIfTargeted() {
        guard denyFocusItemId == item.id else { return }
        if item.isApproval && item.tier.isActive && !actionsDisabled {
            showDenyEditor = true
            focusedCardIds.insert(item.id)
            Task { @MainActor in
                isDenyFieldFocused = true
            }
        }
        denyFocusItemId = nil
    }

    private func confirmDeny() {
        guard !actionsDisabled else { return }
        let trimmed = denyReason.trimmingCharacters(in: .whitespacesAndNewlines)
        isDenyFieldFocused = false
        focusedCardIds.remove(item.id)
        showDenyEditor = false
        denyReason = ""
        Task {
            await store.denyInbox(item: item, reason: trimmed.isEmpty ? nil : trimmed)
        }
    }

    private func cancelDenyEditor() {
        isDenyFieldFocused = false
        focusedCardIds.remove(item.id)
        showDenyEditor = false
        denyReason = ""
    }

    private func submitReply() {
        guard !actionsDisabled else { return }
        let trimmed = replyText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let chosen = selectedChoiceId
        isReplyFieldFocused = false
        focusedCardIds.remove(item.id)
        replyText = ""
        Task {
            await store.respondCard(item: item, choice: chosen, text: trimmed)
        }
    }

    private func advisoryTriageStrip(by actor: String, recommendation: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: Theme.Spacing.xs) {
                Text("Advisory · \(actor)")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(Theme.textPrimary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .epsilonSurface(
                        fill: Theme.bgSubtle,
                        cornerRadius: Theme.Radius.badge,
                        borderColor: Theme.borderDefault
                    )
            }
            Text(recommendation)
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, Theme.Spacing.sm)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonSurface(
            fill: Theme.bgSubtle.opacity(0.65),
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Advisory from \(actor): \(recommendation)")
    }

    private func answerDeliveryBadge(text: String, isRecorded: Bool) -> some View {
        let fg = isRecorded ? Theme.statusWarn : Theme.statusOnline
        let bg = isRecorded ? Theme.statusWarnSoft : Theme.statusOnlineSoft
        let icon = isRecorded ? "clock.arrow.circlepath" : "checkmark.circle.fill"
        return Label(text, systemImage: icon)
            .font(.caption.weight(.medium))
            .foregroundStyle(fg)
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, 4)
            .epsilonSurface(
                fill: bg,
                cornerRadius: Theme.Radius.badge,
                borderColor: fg.opacity(0.28)
            )
            .accessibilityLabel(text)
    }

    private func syncFocusState() {
        if isDenyFieldFocused || isReplyFieldFocused {
            focusedCardIds.insert(item.id)
        } else {
            focusedCardIds.remove(item.id)
        }
    }
}
