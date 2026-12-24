#if os(iOS)
import EpsilonShared
import SwiftUI

/// Push detail view for `[D78]` Attention Inbox cards, `[D70]` Ed25519 approvals,
/// durable `inbox.triage` snooze/unsnooze (`OPP-06`), and non-impersonating `delegated_by`
/// provenance (`[D83]`, ADR 0021).
struct CardDetailView: View {
    @Bindable var store: CompanionStore
    let initialItem: MobileInboxItem

    @State private var isDenying = false
    @State private var denyReason = ""
    @State private var selectedChoiceIds: Set<String> = []
    @State private var freeformReply = ""

    /// Proposed snooze preset durations ("TBD, measure first" per AGENTS.md).
    private static let snoozePresets: [(label: String, durationMs: UInt64)] = [
        ("15 minutes", 15 * 60 * 1000),
        ("1 hour", 60 * 60 * 1000),
        ("4 hours", 4 * 60 * 60 * 1000),
        ("Tomorrow (24h)", 24 * 60 * 60 * 1000)
    ]

    private var item: MobileInboxItem {
        store.inbox.items.first(where: { $0.id == initialItem.id }) ?? initialItem
    }

    private var visuals: (symbol: String, foreground: Color, background: Color) {
        CalmFormat.cardVisuals(for: item.itemKind)
    }

    private var isActionable: Bool {
        item.isOpen || item.isSnoozed
    }

    private var isBusy: Bool {
        store.isItemBusy(item.id)
    }

    private var targetNodeStatus: NodeTransportStatus {
        store.connectionManager.status(for: item.peerId ?? store.effectiveActiveNodePeerId)
    }

    /// Inline error banner surfaced directly on the Card detail screen (IOS-16).
    var visibleErrorBanner: String? {
        store.errorBanner
    }

    /// Inline status notice banner surfaced directly on the Card detail screen.
    var visibleStatusNotice: String? {
        store.statusNotice
    }

    var body: some View {
        VStack(spacing: 0) {
            if let error = visibleErrorBanner {
                errorStrip(error)
            } else if let notice = visibleStatusNotice {
                noticeStrip(notice)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    headerSection
                    bodySection
                    if item.isQuietHandoff {
                        quietHandoffBadge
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
                    contextBlock

                    if isActionable {
                        actionSurface
                        triageSnoozeControl
                    }

                    cosHandoffButton
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.vertical, Theme.Spacing.md)
            }
        }
        .background(Theme.bgCanvas.ignoresSafeArea())
        .navigationTitle(CalmFormat.displayKindLabel(item.itemKind))
        .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: - Inline Feedback Banners (IOS-16)

    private func errorStrip(_ message: String) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "exclamationmark.circle")
                .foregroundStyle(Theme.statusError)
                .accessibilityHidden(true)
            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.textPrimary)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                store.clearError()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss error")
        }
        .padding(.leading, Theme.Spacing.md)
        .padding(.trailing, Theme.Spacing.xs)
        .companionSurface(
            fill: Theme.statusErrorSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.top, Theme.Spacing.sm)
        .padding(.bottom, Theme.Spacing.xs)
    }

    private func noticeStrip(_ message: String) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "paperplane.fill")
                .foregroundStyle(Theme.statusWarn)
                .accessibilityHidden(true)
            Text(message)
                .font(.caption)
                .foregroundStyle(Theme.textPrimary)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                store.clearStatusNotice()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
                    .frame(minWidth: Theme.minTapTarget, minHeight: Theme.minTapTarget)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss notice")
        }
        .padding(.leading, Theme.Spacing.md)
        .padding(.trailing, Theme.Spacing.xs)
        .companionSurface(
            fill: Theme.statusWarnSoft,
            cornerRadius: Theme.Radius.row,
            borderColor: Theme.borderSubtle
        )
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.top, Theme.Spacing.sm)
        .padding(.bottom, Theme.Spacing.xs)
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

                if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
                    Label(nodeLabel, systemImage: "desktopcomputer")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(1)
                        .padding(.horizontal, Theme.Spacing.sm)
                        .padding(.vertical, Theme.Spacing.xs)
                        .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
                }

                Spacer(minLength: Theme.Spacing.sm)

                if let countdown = CalmFormat.expiryCountdown(expiresAtMs: item.expiresAtMs),
                   item.isOpen
                {
                    Text(countdown)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.statusWarn)
                } else if item.isSnoozed,
                          let wake = CalmFormat.snoozeCountdown(untilMs: item.snoozedUntilMs)
                {
                    Text(wake)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.accent)
                } else {
                    Text(CalmFormat.relativeTime(fromMs: item.createdAtMs))
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }
            }

            if let delegation = item.delegationBadgeLabel {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "person.badge.shield.checkmark")
                        .font(.caption)
                        .foregroundStyle(Theme.accent)
                        .accessibilityHidden(true)
                    Text(delegation)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.accent)
                }
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.xs)
                .companionCapsule(fill: Theme.accentSoft, borderColor: Theme.borderSubtle)
                .accessibilityElement(children: .combine)
                .accessibilityLabel("Provenance: \(delegation)")
            }

            Text(item.title)
                .font(.title2.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var lifecycleBadge: some View {
        let (label, fg, bg): (String, Color, Color) = {
            if item.isSnoozed {
                return ("Snoozed", Theme.accent, Theme.accentSoft)
            }
            switch item.state.lowercased() {
            case "pending", "open":
                return (CalmFormat.displayStateLabel(item.state), Theme.statusWarn, Theme.statusWarnSoft)
            case "approved_once", "approved_for_swarm", "resolved", "responded":
                return (CalmFormat.displayStateLabel(item.state), Theme.statusOnline, Theme.statusOnlineSoft)
            case "denied", "expired":
                return (CalmFormat.displayStateLabel(item.state), Theme.statusError, Theme.statusErrorSoft)
            default:
                return (CalmFormat.displayStateLabel(item.state), Theme.textSecondary, Theme.bgSubtle)
            }
        }()

        return Text(label)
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
            contextRow(label: "Tier", value: CalmFormat.displayTierLabel(item.tier), monospaced: false)

            if let nodeLabel = item.nodeLabel, !nodeLabel.isEmpty {
                contextRow(label: "Node", value: nodeLabel, monospaced: false)
            }

            if let from = item.from, !from.isEmpty {
                contextRow(label: "Actor", value: from, monospaced: false)
            } else if let card = item.card, !card.from.isEmpty {
                contextRow(label: "Actor", value: card.from, monospaced: false)
            }

            if let delegatedBy = item.delegatedBy, !delegatedBy.isEmpty {
                contextRow(label: "Delegated by", value: delegatedBy, monospaced: false)
            }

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
                contextRow(label: "Swarm", value: swarmDisplayValue, monospaced: false)
                contextRow(
                    label: "Created",
                    value: CalmFormat.relativeTime(fromMs: item.createdAtMs),
                    monospaced: false
                )
            }

            if item.isSnoozed, let wake = CalmFormat.snoozeCountdown(untilMs: item.snoozedUntilMs) {
                let snoozeSummary = item.wakeOnActivity
                    ? "\(wake) · wakes on activity"
                    : wake
                contextRow(label: "Snooze", value: snoozeSummary, monospaced: false)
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
            return item.swarmId.isEmpty ? project : "\(project) · \(item.swarmId)"
        }
        return item.swarmId.isEmpty ? "inbox" : item.swarmId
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
    }

    // MARK: - Durable Snooze / Unsnooze (`inbox.triage`)

    private var triageSnoozeControl: some View {
        Group {
            if item.isSnoozed {
                Button {
                    Task {
                        _ = await store.triageCard(
                            item: item,
                            snoozedUntilMs: nil,
                            wakeOnActivity: true
                        )
                    }
                } label: {
                    Label("Unsnooze", systemImage: "bell")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                        .companionSurface(
                            fill: Theme.accentSoft,
                            cornerRadius: Theme.Radius.row,
                            borderColor: Theme.borderSubtle
                        )
                }
                .buttonStyle(.plain)
                .disabled(isBusy)
                .accessibilityHint("Immediately returns this item to your active inbox.")
            } else {
                Menu {
                    ForEach(Self.snoozePresets, id: \.label) { preset in
                        Button {
                            let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
                            Task {
                                _ = await store.triageCard(
                                    item: item,
                                    snoozedUntilMs: nowMs + preset.durationMs,
                                    wakeOnActivity: true
                                )
                            }
                        } label: {
                            Label(preset.label, systemImage: "clock")
                        }
                    }
                } label: {
                    Label("Snooze (wakes on activity)", systemImage: "clock.arrow.circlepath")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Theme.textPrimary)
                        .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                        .companionSurface(
                            fill: Theme.bgSurface,
                            cornerRadius: Theme.Radius.row,
                            borderColor: Theme.borderDefault
                        )
                }
                .disabled(isBusy)
                .accessibilityHint("Durably defers this item and wakes it automatically on new activity.")
            }
        }
    }

    // MARK: - Interactive Action Surface

    @ViewBuilder
    private var actionSurface: some View {
        if item.itemKind == "approval", item.approval != nil {
            approvalActionSurface
        } else if let card = item.card, card.cardKind == "question" {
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
            .disabled(isBusy)
            .accessibilityHint("Signs a one-time Ed25519 approval decision on this device.")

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
            .disabled(isBusy)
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
                .disabled(isBusy)
                .accessibilityHint("Reveals optional reason field to sign a denial for this dispatch.")
            }

            HStack(spacing: Theme.Spacing.xs) {
                Image(systemName: targetNodeStatus.isLiveQuic ? "lock.shield.fill" : "paperplane.fill")
                    .font(.caption)
                    .foregroundStyle(targetNodeStatus.isLiveQuic ? Theme.statusOnline : Theme.statusWarn)
                    .accessibilityHidden(true)
                Text(
                    targetNodeStatus.isLiveQuic
                        ? "Signed on device · Ed25519 over /epsilon/rpc/1"
                        : "Signed on device · Ed25519 · Node asleep (queues /v2 offline note)"
                )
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
        .disabled(isBusy)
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
            .disabled(!canSubmit || isBusy)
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
                .disabled(isBusy)
            }
        }
    }

    // MARK: - Advisory Pre-Triage & Answer Delivery Status

    private var quietHandoffBadge: some View {
        Label("Quiet handoff", systemImage: "checkmark.circle")
            .font(.caption.weight(.medium))
            .foregroundStyle(Theme.textMuted)
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, Theme.Spacing.xs)
            .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderSubtle)
    }

    private func advisoryTriageStrip(by actor: String, recommendation: String) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text("Advisory · \(actor)")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(Theme.textPrimary)
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, 2)
                .companionCapsule(fill: Theme.bgSubtle, borderColor: Theme.borderDefault)
            Text(recommendation)
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .companionSurface(
            fill: Theme.bgSubtle,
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
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .companionSurface(
                fill: bg,
                cornerRadius: Theme.Radius.row,
                borderColor: fg.opacity(0.28)
            )
            .accessibilityLabel(text)
    }

    // MARK: - Context Handoff Actions

    private var cosHandoffButton: some View {
        VStack(spacing: Theme.Spacing.sm) {
            if !item.swarmId.isEmpty {
                let contextLabel: String = {
                    if let from = item.from, !from.isEmpty {
                        return "Open in \(item.swarmId) / @\(from)"
                    }
                    return "Open in #\(item.swarmId)"
                }()
                Button {
                    store.openInSwarmContext(item)
                } label: {
                    Label(contextLabel, systemImage: "arrow.up.right.square")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Theme.accent)
                        .frame(maxWidth: .infinity, minHeight: Theme.minTapTarget)
                        .companionSurface(
                            fill: Theme.accentSoft,
                            cornerRadius: Theme.Radius.row,
                            borderColor: Theme.borderSubtle
                        )
                }
                .buttonStyle(.plain)
                .accessibilityHint("Jumps directly into live streaming chat for this swarm or agent.")
            }

            Button {
                _ = store.discussItem(item)
            } label: {
                Label("Discuss with Chief of Staff", systemImage: "bubble.left.and.text.bubble.right")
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
#endif
