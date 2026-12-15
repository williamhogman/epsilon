import SwiftUI

/// Push detail view for `[D78]` Attention Inbox cards and `[D70]` Ed25519 approvals.
struct CardDetailView: View {
    @Bindable var store: CompanionStore
    let initialItem: MobileInboxItem

    @State private var isDenying = false
    @State private var denyReason = ""
    @State private var selectedChoiceIds: Set<String> = []
    @State private var freeformReply = ""

    private var item: MobileInboxItem {
        store.inbox.items.first(where: { $0.id == initialItem.id }) ?? initialItem
    }

    private var visuals: (symbol: String, foreground: Color, background: Color) {
        CalmFormat.cardVisuals(for: item.itemKind)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                headerSection
                bodySection
                contextBlock

                if item.isOpen {
                    actionSurface
                }

                cosHandoffButton
            }
            .padding(.horizontal, Theme.Spacing.lg)
            .padding(.vertical, Theme.Spacing.md)
        }
        .background(Theme.bgCanvas.ignoresSafeArea())
        .navigationTitle(CalmFormat.displayKindLabel(item.itemKind))
        .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: - Header

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: Theme.Spacing.sm) {
                Label(CalmFormat.displayKindLabel(item.itemKind), systemImage: visuals.symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(visuals.foreground)
                    .padding(.horizontal, Theme.Spacing.sm)
                    .padding(.vertical, Theme.Spacing.xs)
                    .companionCapsule(fill: visuals.background, borderColor: Theme.borderSubtle)

                lifecycleBadge

                Spacer(minLength: Theme.Spacing.sm)

                if let countdown = CalmFormat.expiryCountdown(expiresAtMs: item.expiresAtMs),
                   item.isOpen
                {
                    Text(countdown)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.statusWarn)
                } else {
                    Text(CalmFormat.relativeTime(fromMs: item.createdAtMs))
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }
            }

            Text(item.title)
                .font(.title2.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var lifecycleBadge: some View {
        let (fg, bg): (Color, Color) = {
            switch item.state.lowercased() {
            case "pending", "open":
                return (Theme.statusWarn, Theme.statusWarnSoft)
            case "approved_once", "approved_for_swarm", "resolved", "responded":
                return (Theme.statusOnline, Theme.statusOnlineSoft)
            case "denied", "expired":
                return (Theme.statusError, Theme.statusErrorSoft)
            default:
                return (Theme.textSecondary, Theme.bgSubtle)
            }
        }()

        return Text(CalmFormat.displayStateLabel(item.state))
            .font(.caption.weight(.medium))
            .foregroundStyle(fg)
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, Theme.Spacing.xs)
            .companionCapsule(fill: bg, borderColor: Theme.borderSubtle)
    }

    // MARK: - Prose Body

    private var bodySection: some View {
        CalmFormat.markdownText(item.summary)
            .font(.body)
            .foregroundStyle(Theme.textPrimary)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.lg)
            .companionSurface(
                fill: Theme.bgSurface,
                cornerRadius: Theme.Radius.card,
                borderColor: Theme.borderSubtle
            )
    }

    // MARK: - Calm Structured Context Block (Zero Raw 64-Char Hex Walls)

    private var contextBlock: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if let approval = item.approval {
                if !approval.shortTargetFingerprint.isEmpty {
                    contextRow(label: "Target", value: approval.shortTargetFingerprint, monospaced: false)
                }
                if let requester = approval.requesterLabel, !requester.isEmpty {
                    let requesterText = approval.requesterTier.map { "\(requester) · \($0)" } ?? requester
                    contextRow(label: "Requester", value: requesterText, monospaced: false)
                }
                contextRow(label: "Swarm", value: swarmDisplayValue, monospaced: false)
                contextRow(
                    label: "Digest",
                    value: CalmFormat.shortDigest(
                        approval.payloadSha256Hex,
                        fallbackShort: approval.shortDigestFingerprint
                    ),
                    monospaced: true
                )
            } else {
                if let card = item.card, !card.from.isEmpty {
                    contextRow(label: "From", value: card.from, monospaced: false)
                }
                contextRow(label: "Swarm", value: swarmDisplayValue, monospaced: false)
                contextRow(
                    label: "Created",
                    value: CalmFormat.relativeTime(fromMs: item.createdAtMs),
                    monospaced: false
                )
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionSurface(
            fill: Theme.bgSubtle,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
    }

    private var swarmDisplayValue: String {
        if let project = item.projectSlug, !project.isEmpty {
            return "\(project) · \(item.swarmId)"
        }
        return item.swarmId
    }

    private func contextRow(label: String, value: String, monospaced: Bool) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.md) {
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

    // MARK: - Action Surface (`item.isOpen == true`)

    @ViewBuilder
    private var actionSurface: some View {
        if item.itemKind == "approval", item.approval != nil {
            approvalActionSurface
        } else if item.itemKind == "question", let card = item.card {
            questionActionSurface(card: card)
        } else if let card = item.card, !card.actions.isEmpty {
            customActionSurface(actions: card.actions)
        }
    }

    private var approvalActionSurface: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Button {
                Task {
                    _ = await store.signAndSendApproval(
                        item: item,
                        decision: .approveOnce,
                        reason: nil
                    )
                }
            } label: {
                Text("Approve Once")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.accentText)
                    .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                    .background(Theme.accentSolid)
                    .clipShape(
                        RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous)
                    )
            }
            .buttonStyle(.plain)
            .disabled(store.isSubmittingAction)
            .accessibilityHint("Signs a one-time Ed25519 approval for this remote dispatch.")

            Button {
                Task {
                    _ = await store.signAndSendApproval(
                        item: item,
                        decision: .approveForSwarm,
                        reason: nil
                    )
                }
            } label: {
                Text("Approve for Swarm")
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
            .disabled(store.isSubmittingAction)
            .accessibilityHint("Signs a swarm-scoped Ed25519 approval decision on this device.")

            if isDenying {
                VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    TextField("Reason (optional)", text: $denyReason, axis: .vertical)
                        .font(.subheadline)
                        .foregroundStyle(Theme.textPrimary)
                        .lineLimit(1...3)
                        .padding(Theme.Spacing.md)
                        .companionSurface(
                            fill: Theme.bgSurface,
                            cornerRadius: Theme.Radius.row,
                            borderColor: Theme.borderDefault
                        )

                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: Theme.Spacing.sm) {
                            cancelDenyButton
                            confirmDenyButton
                        }
                        VStack(spacing: Theme.Spacing.sm) {
                            confirmDenyButton
                            cancelDenyButton
                        }
                    }
                }
                .padding(.top, Theme.Spacing.xs)
            } else {
                Button {
                    store.triggerSelectionHaptic()
                    isDenying = true
                } label: {
                    Text("Deny")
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
                .disabled(store.isSubmittingAction)
                .accessibilityHint("Reveals optional reason field to sign a denial for this dispatch.")
            }

            HStack(spacing: Theme.Spacing.xs) {
                Image(systemName: "lock.shield.fill")
                    .font(.caption)
                    .foregroundStyle(Theme.statusOnline)
                    .accessibilityHidden(true)
                Text("Signed on device · Ed25519")
                    .font(.caption)
                    .foregroundStyle(Theme.textSecondary)
            }
            .padding(.top, Theme.Spacing.xs)
            .accessibilityElement(children: .combine)
        }
    }

    private var cancelDenyButton: some View {
        Button {
            store.triggerSelectionHaptic()
            denyReason = ""
            isDenying = false
        } label: {
            Text("Cancel")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Theme.textSecondary)
                .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                .companionSurface(
                    fill: Theme.bgSurface,
                    cornerRadius: Theme.Radius.row,
                    borderColor: Theme.borderDefault
                )
        }
        .buttonStyle(.plain)
    }

    private var confirmDenyButton: some View {
        Button {
            let reason = denyReason.trimmingCharacters(in: .whitespacesAndNewlines)
            Task {
                let ok = await store.signAndSendApproval(
                    item: item,
                    decision: .deny,
                    reason: reason.isEmpty ? nil : reason
                )
                if ok {
                    denyReason = ""
                    isDenying = false
                }
            }
        } label: {
            Text("Deny Dispatch")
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
        .disabled(store.isSubmittingAction)
        .accessibilityHint("Signs and submits a cryptographic denial for this dispatch.")
    }

    private func questionActionSurface(card: MobileCardMeta) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if !card.choices.isEmpty {
                ForEach(card.choices) { choice in
                    let isSelected = selectedChoiceIds.contains(choice.id)
                    Button {
                        store.triggerSelectionHaptic()
                        if card.multiSelect {
                            if isSelected {
                                selectedChoiceIds.remove(choice.id)
                            } else {
                                selectedChoiceIds.insert(choice.id)
                            }
                        } else {
                            selectedChoiceIds = [choice.id]
                        }
                    } label: {
                        HStack(alignment: .center, spacing: Theme.Spacing.md) {
                            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                                Text(choice.label)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(Theme.textPrimary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                if let desc = choice.description, !desc.isEmpty {
                                    Text(desc)
                                        .font(.caption)
                                        .foregroundStyle(Theme.textSecondary)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                            }
                            Image(
                                systemName: card.multiSelect
                                    ? (isSelected ? "checkmark.square.fill" : "square")
                                    : (isSelected ? "checkmark.circle.fill" : "circle")
                            )
                            .foregroundStyle(isSelected ? Theme.accent : Theme.textMuted)
                            .accessibilityHidden(true)
                        }
                        .padding(Theme.Spacing.md)
                        .frame(minHeight: Theme.minTapTarget)
                        .companionSurface(
                            fill: isSelected ? Theme.accentSoft : Theme.bgSurface,
                            cornerRadius: Theme.Radius.row,
                            borderColor: isSelected ? Theme.accent : Theme.borderDefault
                        )
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }

            if card.allowFreeform {
                TextField("Add a reply…", text: $freeformReply, axis: .vertical)
                    .font(.body)
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1...5)
                    .padding(Theme.Spacing.md)
                    .companionSurface(
                        fill: Theme.bgSurface,
                        cornerRadius: Theme.Radius.row,
                        borderColor: Theme.borderDefault
                    )
            }

            let trimmedReply = freeformReply.trimmingCharacters(in: .whitespacesAndNewlines)
            let canSubmit = !selectedChoiceIds.isEmpty || !trimmedReply.isEmpty

            Button {
                let orderedChoices = card.choices
                    .map(\.id)
                    .filter { selectedChoiceIds.contains($0) }
                Task {
                    let ok = await store.sendCardResponse(
                        item: item,
                        choiceIds: orderedChoices,
                        text: trimmedReply.isEmpty ? nil : trimmedReply
                    )
                    if ok {
                        freeformReply = ""
                        selectedChoiceIds.removeAll()
                    }
                }
            } label: {
                Text("Send Answer")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Theme.accentText)
                    .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                    .background(canSubmit ? Theme.accentSolid : Theme.statusOffline)
                    .clipShape(
                        RoundedRectangle(cornerRadius: Theme.Radius.row, style: .continuous)
                    )
            }
            .buttonStyle(.plain)
            .disabled(!canSubmit || store.isSubmittingAction)
            .accessibilityHint("Submits your selected option or written answer for this card.")
        }
    }

    private func customActionSurface(actions: [String]) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            ForEach(actions, id: \.self) { actionName in
                Button {
                    Task {
                        _ = await store.sendCardResponse(
                            item: item,
                            choiceIds: [],
                            text: nil,
                            action: actionName
                        )
                    }
                } label: {
                    Text(actionName.capitalized)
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
                .disabled(store.isSubmittingAction)
            }
        }
    }

    // MARK: - Card-to-CoS Handoff

    private var cosHandoffButton: some View {
        Button {
            store.discussCardWithCoS(item)
        } label: {
            Label("Discuss Card with CoS", systemImage: "bubble.left.and.text.bubble.right")
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Theme.textPrimary)
                .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                .companionSurface(
                    fill: Theme.bgSubtle,
                    cornerRadius: Theme.Radius.row,
                    borderColor: Theme.borderSubtle
                )
        }
        .buttonStyle(.plain)
        .accessibilityHint("Opens Chief of Staff chat with this card attached as context.")
    }
}

#Preview("Approval Detail") {
    let store = CompanionStore.previewDemo(paired: true)
    NavigationStack {
        CardDetailView(store: store, initialItem: store.inbox.items[0])
    }
}

#Preview("Question Detail") {
    let store = CompanionStore.previewDemo(paired: true)
    NavigationStack {
        CardDetailView(store: store, initialItem: store.inbox.items[1])
    }
}
