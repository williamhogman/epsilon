import Foundation
import SwiftUI

// MARK: - Thin SwiftUI Intent Callbacks (ADR 0025, ADR 0026)

/// Typed host callbacks emitted by `EpsilonIuiView` back to Rust `UiModel`.
/// Swift NEVER parses or evaluates IUI expressions; every mutation is dispatched as a typed `UiIntent`.
public struct IuiInteractionCallbacks: Sendable {
    public let onSetState: @MainActor (String, String, JSONValue) -> Void
    public let onDispatchEvent: @MainActor (String, String, JSONValue?) -> Void
    public let onSetHtmlSandboxOptIn: @MainActor (String, Bool) -> Void
    public let onOpenFile: @MainActor (String, Int?) -> Void

    public init(
        onSetState: @escaping @MainActor (String, String, JSONValue) -> Void,
        onDispatchEvent: @escaping @MainActor (String, String, JSONValue?) -> Void,
        onSetHtmlSandboxOptIn: @escaping @MainActor (String, Bool) -> Void,
        onOpenFile: @escaping @MainActor (String, Int?) -> Void
    ) {
        self.onSetState = onSetState
        self.onDispatchEvent = onDispatchEvent
        self.onSetHtmlSandboxOptIn = onSetHtmlSandboxOptIn
        self.onOpenFile = onOpenFile
    }

    public static let noop = IuiInteractionCallbacks(
        onSetState: { _, _, _ in },
        onDispatchEvent: { _, _, _ in },
        onSetHtmlSandboxOptIn: { _, _ in },
        onOpenFile: { _, _ in }
    )
}

// MARK: - Transcript Prose / IUI Fence Deduplication Helper

/// Strips raw `:::ui ... :::` blocks from assistant prose when matching Rust `IuiBlockViewDTO`
/// blocks are rendered natively via `EpsilonIuiView`, while preserving fenced code examples (```` ``` ````).
public enum IuiProseDeduplicator {
    public static func stripIuiFences(from markdown: String) -> String {
        guard markdown.contains(":::ui") else { return markdown }
        let lines = markdown.split(separator: "\n", omittingEmptySubsequences: false)
        var out: [Substring] = []
        out.reserveCapacity(lines.count)

        var inCodeFence = false
        var codeFenceMarker: Substring = ""
        var inIuiFence = false

        for line in lines {
            let trimmed = line.drop(while: { $0 == " " || $0 == "\t" })

            if !inIuiFence {
                if inCodeFence {
                    out.append(line)
                    if trimmed.hasPrefix(codeFenceMarker) {
                        inCodeFence = false
                        codeFenceMarker = ""
                    }
                    continue
                }
                if trimmed.hasPrefix("```") || trimmed.hasPrefix("~~~") {
                    inCodeFence = true
                    codeFenceMarker = trimmed.prefix(3)
                    out.append(line)
                    continue
                }
                if trimmed.hasPrefix(":::ui") {
                    let rest = trimmed.dropFirst(5)
                    if rest.isEmpty || rest.first == " " || rest.first == "\t" {
                        inIuiFence = true
                        continue
                    }
                }
                out.append(line)
            } else {
                if trimmed == ":::" {
                    inIuiFence = false
                }
            }
        }

        return out
            .joined(separator: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

// MARK: - Parsed Rendered Tree Value Helpers

private enum IuiProp {
    case value(JSONValue)
    case action(String)

    static func parse(_ raw: JSONValue) -> IuiProp? {
        guard let obj = raw.objectValue else { return nil }
        if let action = obj["Action"]?.stringValue {
            return .action(action)
        }
        if let wrapped = obj["Value"] {
            return .value(unwrapIuiValue(wrapped))
        }
        return nil
    }

    /// Unwrap Rust's externally-tagged `IuiValue` (`Null`, `Bool`, `Number`, `String`, `Array`, `Object`)
    /// into a plain `JSONValue` for rendering.
    static func unwrapIuiValue(_ raw: JSONValue) -> JSONValue {
        if case .string("Null") = raw {
            return .null
        }
        guard let obj = raw.objectValue, obj.count == 1, let (tag, inner) = obj.first else {
            return raw
        }
        switch tag {
        case "Null":
            return .null
        case "Bool":
            return inner
        case "Number":
            return inner
        case "String":
            return inner
        case "Array":
            if let arr = inner.arrayValue {
                return .array(arr.map(unwrapIuiValue))
            }
            return inner
        case "Object":
            if let dict = inner.objectValue {
                return .object(dict.mapValues(unwrapIuiValue))
            }
            return inner
        default:
            return raw
        }
    }
}

private struct IuiPropsMap {
    let raw: [String: IuiProp]

    init(from json: JSONValue?) {
        var map: [String: IuiProp] = [:]
        if let dict = json?.objectValue {
            for (k, v) in dict {
                if let parsed = IuiProp.parse(v) {
                    map[k] = parsed
                }
            }
        }
        self.raw = map
    }

    func value(_ key: String) -> JSONValue? {
        guard case .value(let val) = raw[key] else { return nil }
        return val
    }

    func action(_ key: String) -> String? {
        guard case .action(let name) = raw[key] else { return nil }
        return name
    }

    func string(_ key: String) -> String? {
        guard let val = value(key) else { return nil }
        return Self.displayString(val)
    }

    func firstString(_ keys: [String]) -> String? {
        for key in keys {
            if let str = string(key), !str.isEmpty {
                return str
            }
        }
        return nil
    }

    func bool(_ key: String) -> Bool? {
        guard let val = value(key) else { return nil }
        if let b = val.boolValue { return b }
        if let s = val.stringValue?.lowercased() {
            if s == "true" { return true }
            if s == "false" { return false }
        }
        return nil
    }

    static func numericDouble(_ val: JSONValue) -> Double? {
        switch val {
        case .double(let d) where d.isFinite: return d
        case .int(let i): return Double(i)
        case .uint(let u): return Double(u)
        case .string(let s):
            if let d = Double(s), d.isFinite { return d }
            return nil
        default: return nil
        }
    }

    func double(_ key: String) -> Double? {
        guard let val = value(key) else { return nil }
        return Self.numericDouble(val)
    }

    func int(_ key: String) -> Int? {
        guard let d = double(key) else { return nil }
        return Int(d)
    }

    func array(_ key: String) -> [JSONValue] {
        value(key)?.arrayValue ?? []
    }

    static func displayString(_ val: JSONValue) -> String? {
        switch val {
        case .null:
            return nil
        case .string(let s):
            return s
        case .bool(let b):
            return b ? "true" : "false"
        case .int(let i):
            return String(i)
        case .uint(let u):
            return String(u)
        case .double(let d):
            if d.rounded() == d && abs(d) < 1e15 {
                return String(Int64(d))
            }
            return String(format: "%.2f", d)
        case .array, .object:
            return try? val.jsonString()
        }
    }
}

private enum ParsedRenderedBlock: Identifiable {
    case ui(id: String, title: String?, nodes: [ParsedRenderedNode], closed: Bool, degraded: Bool)
    case markdown(id: String, text: String)
    case htmlSandbox(
        id: String,
        title: String?,
        html: String,
        sandboxAttr: String,
        optInLabel: String,
        interactiveEnabled: Bool
    )
    case degradedMarkdown(id: String, markdown: String, reason: String)

    var id: String {
        switch self {
        case .ui(let id, _, _, _, _): return id
        case .markdown(let id, _): return id
        case .htmlSandbox(let id, _, _, _, _, _): return id
        case .degradedMarkdown(let id, _, _): return id
        }
    }

    static func parse(_ json: JSONValue, index: Int) -> ParsedRenderedBlock? {
        guard let obj = json.objectValue else { return nil }
        if let ui = obj["Ui"]?.objectValue {
            let id = ParsedRenderedNode.parseNodeId(ui["id"], fallback: "ui-\(index)")
            let title = ui["title"]?.stringValue
            let nodes = (ui["nodes"]?.arrayValue ?? []).enumerated().compactMap { idx, item in
                ParsedRenderedNode.parse(item, fallbackId: "\(id)-n\(idx)")
            }
            let closed = ui["closed"]?.boolValue ?? true
            let degraded = ui["degraded"]?.boolValue ?? false
            return .ui(id: id, title: title, nodes: nodes, closed: closed, degraded: degraded)
        }
        if let md = obj["Markdown"]?.stringValue {
            return .markdown(id: "md-\(index)", text: md)
        }
        if let sb = obj["HtmlSandbox"]?.objectValue {
            let id = ParsedRenderedNode.parseNodeId(sb["id"], fallback: "html-\(index)")
            return .htmlSandbox(
                id: id,
                title: sb["title"]?.stringValue,
                html: sb["html"]?.stringValue ?? "",
                sandboxAttr: sb["sandbox_attr"]?.stringValue ?? "",
                optInLabel: sb["interactive_opt_in_label"]?.stringValue ?? "Enable Interactive Sandbox",
                interactiveEnabled: sb["interactive_enabled"]?.boolValue ?? false
            )
        }
        if let deg = obj["DegradedMarkdown"]?.objectValue {
            return .degradedMarkdown(
                id: "deg-\(index)",
                markdown: deg["markdown"]?.stringValue ?? "",
                reason: deg["reason"]?.stringValue ?? ""
            )
        }
        return nil
    }
}

private enum ParsedRenderedNode: Identifiable {
    case element(
        id: String,
        kind: String,
        props: IuiPropsMap,
        children: [ParsedRenderedNode],
        autoClosed: Bool
    )
    case text(id: String, text: String)
    case escapedMarkdown(id: String, markdown: String, reason: String)

    var id: String {
        switch self {
        case .element(let id, _, _, _, _): return id
        case .text(let id, _): return id
        case .escapedMarkdown(let id, _, _): return id
        }
    }

    static func parseNodeId(_ value: JSONValue?, fallback: String) -> String {
        if let str = value?.stringValue, !str.isEmpty {
            return str
        }
        if let num = value?.uint64Value {
            return String(num)
        }
        return fallback
    }

    static func parse(_ json: JSONValue, fallbackId: String) -> ParsedRenderedNode? {
        guard let obj = json.objectValue else { return nil }
        if let el = obj["Element"]?.objectValue {
            let id = parseNodeId(el["id"], fallback: fallbackId)
            let kind = el["kind"]?.stringValue ?? "Box"
            let props = IuiPropsMap(from: el["props"])
            let children = (el["children"]?.arrayValue ?? []).enumerated().compactMap { idx, child in
                ParsedRenderedNode.parse(child, fallbackId: "\(id)-\(idx)")
            }
            let autoClosed = el["auto_closed"]?.boolValue ?? false
            return .element(id: id, kind: kind, props: props, children: children, autoClosed: autoClosed)
        }
        if let txt = obj["Text"]?.objectValue {
            let id = parseNodeId(txt["id"], fallback: fallbackId)
            let text = txt["text"]?.stringValue ?? ""
            return .text(id: id, text: text)
        }
        if let esc = obj["EscapedMarkdown"]?.objectValue {
            let id = parseNodeId(esc["id"], fallback: fallbackId)
            return .escapedMarkdown(
                id: id,
                markdown: esc["markdown"]?.stringValue ?? "",
                reason: esc["reason"]?.stringValue ?? ""
            )
        }
        return nil
    }
}

// MARK: - Top-Level Cross-Platform SwiftUI Renderer (`EpsilonMac` + `EpsilonCompanion`)

/// Shared thin SwiftUI Intelligent UI (`:::ui`) block renderer for BOTH macOS and iOS.
/// Renders Rust `IuiBlockViewDTO` trees directly and dispatches user interactions back to Rust `UiModel`.
public struct EpsilonIuiView: View {
    public let block: IuiBlockViewDTO
    public let callbacks: IuiInteractionCallbacks

    public init(
        block: IuiBlockViewDTO,
        callbacks: IuiInteractionCallbacks = .noop
    ) {
        self.block = block
        self.callbacks = callbacks
    }

    private var parsedBlocks: [ParsedRenderedBlock] {
        block.rendered.blocks.enumerated().compactMap { idx, raw in
            ParsedRenderedBlock.parse(raw, index: idx)
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if parsedBlocks.isEmpty {
                if !block.fallbackMarkdown.isEmpty {
                    CalmFormat.markdownText(block.fallbackMarkdown)
                        .font(.callout)
                        .foregroundStyle(Theme.textPrimary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                ForEach(parsedBlocks) { subBlock in
                    renderSubBlock(subBlock)
                }
            }

            if !block.diagnostics.isEmpty {
                diagnosticsFooter(block.diagnostics)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private func renderSubBlock(_ subBlock: ParsedRenderedBlock) -> some View {
        switch subBlock {
        case .ui(_, let title, let nodes, let closed, let degraded):
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                if let title, !title.isEmpty {
                    HStack(spacing: Theme.Spacing.xs) {
                        Image(systemName: "rectangle.3.group")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.accent)
                        Text(title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Spacer(minLength: 0)
                        if block.streaming || !closed {
                            EpsilonStatusPill(
                                "live",
                                foreground: Theme.accent,
                                background: Theme.accentSoft
                            )
                        }
                        if degraded {
                            EpsilonStatusPill(
                                "degraded",
                                foreground: Theme.statusWarn,
                                background: Theme.statusWarnSoft
                            )
                        }
                    }
                }

                ForEach(nodes) { node in
                    IuiNodeView(
                        node: node,
                        blockId: block.blockId,
                        htmlSandboxOptedIn: block.htmlSandboxOptedIn,
                        stateSnapshot: block.stateSnapshot,
                        callbacks: callbacks
                    )
                }
            }
            .padding(Theme.Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .epsilonCard(fill: Theme.bgElevated, borderColor: Theme.borderDefault)

        case .markdown(_, let text):
            if !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                CalmFormat.markdownText(text)
                    .font(.body)
                    .foregroundStyle(Theme.textPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

        case .htmlSandbox(_, let title, let html, let sandboxAttr, let optInLabel, let interactiveEnabled):
            IuiHtmlSandboxCard(
                blockId: block.blockId,
                title: title,
                html: html,
                sandboxAttr: sandboxAttr,
                optInLabel: optInLabel,
                optedIn: block.htmlSandboxOptedIn || interactiveEnabled,
                onToggleOptIn: { enabled in
                    callbacks.onSetHtmlSandboxOptIn(block.blockId, enabled)
                }
            )

        case .degradedMarkdown(_, let markdown, let reason):
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                if !reason.isEmpty {
                    HStack(spacing: Theme.Spacing.xs) {
                        Image(systemName: "info.circle")
                            .font(.caption)
                            .foregroundStyle(Theme.statusWarn)
                        Text(reason)
                            .font(.caption)
                            .foregroundStyle(Theme.textSecondary)
                    }
                }
                CalmFormat.markdownText(markdown)
                    .font(.callout)
                    .foregroundStyle(Theme.textPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(Theme.Spacing.md)
            .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)
        }
    }

    private func diagnosticsFooter(_ diagnostics: [IuiDiagnosticDTO]) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(Array(diagnostics.prefix(3).enumerated()), id: \.offset) { _, diag in
                HStack(spacing: 4) {
                    Image(systemName: diag.severity == "error" ? "exclamationmark.triangle.fill" : "info.circle")
                        .font(.caption2)
                        .foregroundStyle(diag.severity == "error" ? Theme.statusError : Theme.statusWarn)
                    Text("\(diag.code): \(diag.message)")
                        .font(.caption2)
                        .foregroundStyle(Theme.textSecondary)
                        .lineLimit(2)
                }
            }
        }
        .padding(.horizontal, Theme.Spacing.sm)
        .padding(.vertical, Theme.Spacing.xs)
        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.badge)
    }
}

// MARK: - Recursive Primitive Node Renderer

private struct IuiNodeView: View {
    let node: ParsedRenderedNode
    let blockId: String
    let htmlSandboxOptedIn: Bool
    let stateSnapshot: [String: JSONValue]
    let callbacks: IuiInteractionCallbacks

    var body: some View {
        switch node {
        case .text(_, let text):
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                CalmFormat.markdownText(trimmed)
                    .font(.callout)
                    .foregroundStyle(Theme.textPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            }

        case .escapedMarkdown(_, let markdown, _):
            if !markdown.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                CalmFormat.markdownText(markdown)
                    .font(.callout)
                    .foregroundStyle(Theme.textSecondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

        case .element(_, let kind, let props, let children, _):
            renderElement(kind: kind, props: props, children: children)
        }
    }

    @ViewBuilder
    private func renderElement(
        kind: String,
        props: IuiPropsMap,
        children: [ParsedRenderedNode]
    ) -> some View {
        switch kind {
        // MARK: Layout Primitives
        case "Box", "Stack":
            let spacing = CGFloat(props.double("gap") ?? props.double("spacing") ?? 8)
            VStack(alignment: .leading, spacing: min(max(spacing, 2), 24)) {
                renderChildren(children)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

        case "Row":
            let spacing = CGFloat(props.double("gap") ?? props.double("spacing") ?? 8)
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .center, spacing: min(max(spacing, 2), 24)) {
                    renderChildren(children)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    renderChildren(children)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

        case "Grid":
            let requestedCols = max(1, min(props.int("columns") ?? props.int("cols") ?? 2, 4))
            let spacing = CGFloat(props.double("gap") ?? 10)
            let columns = Array(
                repeating: GridItem(.flexible(minimum: 100), spacing: spacing, alignment: .topLeading),
                count: requestedCols
            )
            LazyVGrid(columns: columns, alignment: .leading, spacing: spacing) {
                renderChildren(children)
            }

        case "Card":
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                if let title = props.firstString(["title", "label"]) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Theme.textPrimary)
                        if let subtitle = props.firstString(["subtitle", "description"]) {
                            Text(subtitle)
                                .font(.caption)
                                .foregroundStyle(Theme.textSecondary)
                        }
                    }
                }
                renderChildren(children)
            }
            .padding(Theme.Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .epsilonCard(fill: Theme.bgSurface, borderColor: Theme.borderSubtle)

        case "Section":
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                if let title = props.firstString(["title", "label"]) {
                    Text(title)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.textMuted)
                        .textCase(.uppercase)
                }
                renderChildren(children)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

        case "Divider":
            HairlineDivider()
                .padding(.vertical, 2)

        case "Collapsible":
            IuiCollapsibleView(
                title: props.firstString(["title", "label"]) ?? "Details",
                defaultOpen: props.bool("defaultOpen") ?? props.bool("open") ?? false
            ) {
                renderChildren(children)
            }

        case "Tabs":
            IuiTabsView(
                props: props,
                children: children,
                blockId: blockId,
                htmlSandboxOptedIn: htmlSandboxOptedIn,
                stateSnapshot: stateSnapshot,
                callbacks: callbacks
            )

        // MARK: Data & Engineering Primitives
        case "Text":
            renderText(props: props, children: children)

        case "Badge":
            renderBadge(props: props, children: children)

        case "Metric":
            renderMetric(props: props)

        case "Callout":
            renderCallout(props: props, children: children)

        case "Code":
            IuiCodeBlockView(
                code: props.firstString(["code", "value", "text"]) ?? collectChildText(children),
                language: props.firstString(["language", "lang"])
            )

        case "List":
            renderList(props: props, children: children)

        case "Table":
            IuiTableView(props: props)

        case "KeyValue":
            renderKeyValue(props: props, children: children)

        case "Progress":
            renderProgress(props: props)

        case "Diff":
            IuiDiffView(
                diffText: props.firstString(["diff", "patch", "value", "content"]) ?? collectChildText(children),
                title: props.firstString(["title", "path", "file"])
            )

        case "Chart":
            IuiChartView(props: props)

        case "Tree":
            renderTree(props: props, children: children)

        case "Timeline":
            renderTimeline(props: props, children: children)

        case "Image":
            renderImagePlaceholder(props: props)

        case "FileChip":
            renderFileChip(props: props)

        // MARK: Interactive Controls
        case "Button":
            renderButton(props: props, children: children)

        case "Toggle", "Checkbox":
            IuiToggleView(
                isCheckbox: kind == "Checkbox",
                props: props,
                blockId: blockId,
                callbacks: callbacks
            )

        case "Slider":
            IuiSliderView(
                props: props,
                blockId: blockId,
                callbacks: callbacks
            )

        case "Select":
            IuiSelectView(
                props: props,
                blockId: blockId,
                callbacks: callbacks
            )

        case "Input":
            IuiInputView(
                props: props,
                blockId: blockId,
                callbacks: callbacks
            )

        // MARK: Tier 2 & Tier 3
        case "HtmlSandbox":
            IuiHtmlSandboxCard(
                blockId: blockId,
                title: props.firstString(["title", "label"]),
                html: props.firstString(["html", "srcDoc", "value"]) ?? collectChildText(children),
                sandboxAttr: props.string("sandbox") ?? "",
                optInLabel: props.string("optInLabel") ?? "Enable Interactive Sandbox",
                optedIn: htmlSandboxOptedIn || (props.bool("interactiveEnabled") ?? false),
                onToggleOptIn: { enabled in
                    callbacks.onSetHtmlSandboxOptIn(blockId, enabled)
                }
            )

        case "Tier2Placeholder":
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "sparkles.rectangle.stack")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                    Text(props.firstString(["title", "label"]) ?? "Interactive View")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)
                }
                if let desc = props.firstString(["description", "subtitle"]) {
                    Text(desc)
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }
            }
            .padding(Theme.Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)

        default:
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                if let label = props.firstString(["title", "label", "value", "text"]) {
                    Text(label)
                        .font(.callout)
                        .foregroundStyle(Theme.textPrimary)
                }
                renderChildren(children)
            }
        }
    }

    @ViewBuilder
    private func renderChildren(_ children: [ParsedRenderedNode]) -> some View {
        ForEach(children) { child in
            IuiNodeView(
                node: child,
                blockId: blockId,
                htmlSandboxOptedIn: htmlSandboxOptedIn,
                stateSnapshot: stateSnapshot,
                callbacks: callbacks
            )
        }
    }

    private func collectChildText(_ children: [ParsedRenderedNode]) -> String {
        children.compactMap { child -> String? in
            switch child {
            case .text(_, let t): return t
            case .escapedMarkdown(_, let m, _): return m
            case .element(_, _, let p, let nested, _):
                return p.firstString(["value", "text", "label"]) ?? collectChildText(nested)
            }
        }
        .joined(separator: "\n")
    }

    // MARK: - Primitive View Builders

    private func renderText(props: IuiPropsMap, children: [ParsedRenderedNode]) -> some View {
        let content = props.firstString(["value", "text", "content"]) ?? collectChildText(children)
        let variant = (props.firstString(["variant", "size"]) ?? "").lowercased()
        let tone = (props.firstString(["tone", "color"]) ?? "").lowercased()

        let font: Font = {
            switch variant {
            case "h1", "title": return .title3.weight(.semibold)
            case "h2", "heading", "subtitle": return .headline
            case "caption", "small", "muted": return .caption
            case "code", "mono": return .system(.callout, design: .monospaced)
            default: return .callout
            }
        }()

        let fg: Color = {
            switch tone {
            case "muted", "secondary": return Theme.textSecondary
            case "accent", "info": return Theme.accent
            case "success", "positive", "ok": return Theme.statusOnline
            case "warn", "warning": return Theme.statusWarn
            case "error", "danger", "destructive": return Theme.statusError
            default: return Theme.textPrimary
            }
        }()

        return CalmFormat.markdownText(content)
            .font(font)
            .foregroundStyle(fg)
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func renderBadge(props: IuiPropsMap, children: [ParsedRenderedNode]) -> some View {
        let label = props.firstString(["label", "text", "value"]) ?? collectChildText(children)
        let tone = (props.firstString(["tone", "variant", "status", "color"]) ?? "").lowercased()
        let (fg, bg): (Color, Color) = {
            switch tone {
            case "success", "ok", "online", "green", "positive":
                return (Theme.statusOnline, Theme.statusOnlineSoft)
            case "warn", "warning", "amber", "yellow":
                return (Theme.statusWarn, Theme.statusWarnSoft)
            case "error", "danger", "destructive", "red", "failed":
                return (Theme.statusError, Theme.statusErrorSoft)
            case "accent", "info", "blue", "primary":
                return (Theme.accent, Theme.accentSoft)
            default:
                return (Theme.textSecondary, Theme.bgSubtle)
            }
        }()
        return EpsilonStatusPill(label.isEmpty ? "Badge" : label, foreground: fg, background: bg)
    }

    private func renderMetric(props: IuiPropsMap) -> some View {
        let label = props.firstString(["label", "title"]) ?? "Metric"
        let value = props.firstString(["value"]) ?? "—"
        let unit = props.string("unit")
        let delta = props.firstString(["delta", "change", "subtitle"])
        let trend = (props.string("trend") ?? "neutral").lowercased()

        let trendVisual: (symbol: String, color: Color)? = {
            switch trend {
            case "up", "positive": return ("arrow.up.right", Theme.statusOnline)
            case "down", "negative": return ("arrow.down.right", Theme.statusError)
            default: return nil
            }
        }()

        return VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption.weight(.medium))
                .foregroundStyle(Theme.textSecondary)
                .lineLimit(2)

            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text(value)
                    .font(.title3.weight(.semibold).monospacedDigit())
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)

                if let unit, !unit.isEmpty {
                    Text(unit)
                        .font(.caption)
                        .foregroundStyle(Theme.textMuted)
                }

                if let trendVisual {
                    Image(systemName: trendVisual.symbol)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(trendVisual.color)
                }
            }

            if let delta, !delta.isEmpty {
                Text(delta)
                    .font(.caption2)
                    .foregroundStyle(trendVisual?.color ?? Theme.textMuted)
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
    }

    private func renderCallout(props: IuiPropsMap, children: [ParsedRenderedNode]) -> some View {
        let tone = (props.firstString(["tone", "variant", "severity"]) ?? "info").lowercased()
        let title = props.firstString(["title", "label"])
        let bodyText = props.firstString(["message", "text", "value", "description"])

        let (symbol, fg, bg): (String, Color, Color) = {
            switch tone {
            case "success", "ok": return ("checkmark.circle.fill", Theme.statusOnline, Theme.statusOnlineSoft)
            case "warn", "warning": return ("exclamationmark.triangle.fill", Theme.statusWarn, Theme.statusWarnSoft)
            case "error", "danger": return ("xmark.octagon.fill", Theme.statusError, Theme.statusErrorSoft)
            default: return ("info.circle.fill", Theme.accent, Theme.accentSoft)
            }
        }()

        return HStack(alignment: .top, spacing: Theme.Spacing.sm) {
            Image(systemName: symbol)
                .font(.callout.weight(.semibold))
                .foregroundStyle(fg)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 4) {
                if let title, !title.isEmpty {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)
                }
                if let bodyText, !bodyText.isEmpty {
                    CalmFormat.markdownText(bodyText)
                        .font(.callout)
                        .foregroundStyle(Theme.textSecondary)
                }
                if !children.isEmpty {
                    renderChildren(children)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonSurface(fill: bg, cornerRadius: Theme.Radius.row, borderColor: fg.opacity(0.28))
    }

    private func renderList(props: IuiPropsMap, children: [ParsedRenderedNode]) -> some View {
        let items = props.array("items")
        return VStack(alignment: .leading, spacing: 6) {
            if !items.isEmpty {
                ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                    HStack(alignment: .top, spacing: Theme.Spacing.sm) {
                        Circle()
                            .fill(Theme.accent)
                            .frame(width: 5, height: 5)
                            .padding(.top, 7)
                        Text(IuiPropsMap.displayString(item) ?? "")
                            .font(.callout)
                            .foregroundStyle(Theme.textPrimary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            } else {
                renderChildren(children)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func renderKeyValue(props: IuiPropsMap, children: [ParsedRenderedNode]) -> some View {
        let entries = props.array("items").isEmpty ? props.array("entries") : props.array("items")
        return VStack(alignment: .leading, spacing: 6) {
            if !entries.isEmpty {
                ForEach(Array(entries.enumerated()), id: \.offset) { idx, entry in
                    if idx > 0 { HairlineDivider() }
                    let obj = entry.objectValue
                    let k = obj?["key"].flatMap(IuiPropsMap.displayString)
                        ?? obj?["label"].flatMap(IuiPropsMap.displayString)
                        ?? ""
                    let v = obj?["value"].flatMap(IuiPropsMap.displayString) ?? ""
                    HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                        Text(k)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                        Spacer(minLength: Theme.Spacing.sm)
                        Text(v)
                            .font(.callout.monospaced())
                            .foregroundStyle(Theme.textPrimary)
                            .multilineTextAlignment(.trailing)
                    }
                }
            } else if let k = props.firstString(["label", "key"]), let v = props.string("value") {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                    Text(k)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                    Spacer(minLength: Theme.Spacing.sm)
                    Text(v)
                        .font(.callout.monospaced())
                        .foregroundStyle(Theme.textPrimary)
                }
            } else {
                renderChildren(children)
            }
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
    }

    private func renderProgress(props: IuiPropsMap) -> some View {
        let rawVal = props.double("value") ?? 0
        let maxVal = max(props.double("max") ?? (rawVal > 1.0 ? 100.0 : 1.0), 0.0001)
        let fraction = min(max(rawVal / maxVal, 0), 1)
        let label = props.firstString(["label", "title"])
        let pctText = "\(Int((fraction * 100).rounded()))%"

        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                if let label, !label.isEmpty {
                    Text(label)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                }
                Spacer()
                Text(pctText)
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(Theme.textPrimary)
            }
            ProgressView(value: fraction)
                .tint(Theme.accent)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func renderTree(props: IuiPropsMap, children: [ParsedRenderedNode]) -> some View {
        let nodes = props.array("nodes").isEmpty ? props.array("items") : props.array("nodes")
        return VStack(alignment: .leading, spacing: 4) {
            if !nodes.isEmpty {
                ForEach(Array(nodes.enumerated()), id: \.offset) { _, nodeVal in
                    renderTreeRow(nodeVal, depth: 0)
                }
            } else {
                renderChildren(children)
            }
        }
        .padding(Theme.Spacing.sm)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
    }

    private func renderTreeRow(_ val: JSONValue, depth: Int) -> AnyView {
        if let obj = val.objectValue {
            let label = obj["label"].flatMap(IuiPropsMap.displayString)
                ?? obj["name"].flatMap(IuiPropsMap.displayString)
                ?? "Node"
            let nested = obj["children"]?.arrayValue ?? []
            return AnyView(
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        if depth > 0 {
                            Spacer().frame(width: CGFloat(min(depth, 5)) * 14)
                        }
                        Image(systemName: nested.isEmpty ? "doc" : "folder")
                            .font(.caption2)
                            .foregroundStyle(Theme.textMuted)
                        Text(label)
                            .font(.callout)
                            .foregroundStyle(Theme.textPrimary)
                    }
                    ForEach(Array(nested.enumerated()), id: \.offset) { _, child in
                        renderTreeRow(child, depth: depth + 1)
                    }
                }
            )
        }
        return AnyView(
            Text(IuiPropsMap.displayString(val) ?? "")
                .font(.callout)
                .foregroundStyle(Theme.textPrimary)
                .padding(.leading, CGFloat(min(depth, 5)) * 14)
        )
    }

    private func renderTimeline(props: IuiPropsMap, children: [ParsedRenderedNode]) -> some View {
        let items = props.array("items").isEmpty ? props.array("events") : props.array("items")
        return VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if !items.isEmpty {
                ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                    let obj = item.objectValue
                    let title = obj?["title"].flatMap(IuiPropsMap.displayString)
                        ?? obj?["label"].flatMap(IuiPropsMap.displayString)
                        ?? IuiPropsMap.displayString(item)
                        ?? ""
                    let subtitle = obj?["detail"].flatMap(IuiPropsMap.displayString)
                        ?? obj?["description"].flatMap(IuiPropsMap.displayString)
                    let ts = obj?["time"].flatMap(IuiPropsMap.displayString)
                        ?? obj?["timestamp"].flatMap(IuiPropsMap.displayString)

                    HStack(alignment: .top, spacing: Theme.Spacing.sm) {
                        Circle()
                            .fill(Theme.accent)
                            .frame(width: 8, height: 8)
                            .padding(.top, 5)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(title)
                                    .font(.callout.weight(.medium))
                                    .foregroundStyle(Theme.textPrimary)
                                Spacer()
                                if let ts, !ts.isEmpty {
                                    Text(ts)
                                        .font(.caption2)
                                        .foregroundStyle(Theme.textMuted)
                                }
                            }
                            if let subtitle, !subtitle.isEmpty {
                                Text(subtitle)
                                    .font(.caption)
                                    .foregroundStyle(Theme.textSecondary)
                            }
                        }
                    }
                }
            } else {
                renderChildren(children)
            }
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
    }

    private func renderImagePlaceholder(props: IuiPropsMap) -> some View {
        let alt = props.firstString(["alt", "title", "label", "src"]) ?? "Image"
        return HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "photo")
                .foregroundStyle(Theme.textMuted)
            Text(alt)
                .font(.caption)
                .foregroundStyle(Theme.textSecondary)
                .lineLimit(2)
        }
        .padding(Theme.Spacing.sm)
        .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.row)
    }

    private func renderFileChip(props: IuiPropsMap) -> some View {
        let path = props.firstString(["path", "uri", "file"]) ?? ""
        let label = props.firstString(["label", "name"]) ?? (path.isEmpty ? "Open File" : path)
        let line = props.int("line") ?? props.int("lineAnchor")

        return Button {
            if let action = props.action("onClick") {
                callbacks.onDispatchEvent(blockId, action, nil)
            } else if !path.isEmpty {
                callbacks.onOpenFile(path, line)
            }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "doc.text")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.accent)
                Text(label)
                    .font(.caption.weight(.medium).monospaced())
                    .foregroundStyle(Theme.textPrimary)
                    .lineLimit(1)
                if let line, line > 0 {
                    Text(":\(line)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(Theme.textMuted)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .epsilonCapsule(fill: Theme.accentSoft, borderColor: Theme.accent.opacity(0.3))
        }
        .buttonStyle(.plain)
    }

    private func renderButton(props: IuiPropsMap, children: [ParsedRenderedNode]) -> some View {
        let label = props.firstString(["label", "text", "title"]) ?? collectChildText(children)
        let variant = (props.firstString(["variant", "tone"]) ?? "secondary").lowercased()
        let disabled = props.bool("disabled") ?? false

        let (fg, bg, border): (Color, Color, Color) = {
            switch variant {
            case "primary", "accent":
                return (Theme.accentText, Theme.accentSolid, Theme.accentSolid)
            case "danger", "destructive", "error":
                return (Theme.statusError, Theme.statusErrorSoft, Theme.statusError.opacity(0.35))
            default:
                return (Theme.textPrimary, Theme.bgSurface, Theme.borderDefault)
            }
        }()

        return Button {
            if let handler = props.action("onClick") ?? props.action("onPress") {
                callbacks.onDispatchEvent(blockId, handler, props.value("arg"))
            } else if let stateKey = props.firstString(["stateKey", "bind"]) {
                let nextVal = props.value("nextValue") ?? props.value("value") ?? .bool(true)
                callbacks.onSetState(blockId, stateKey, nextVal)
            }
        } label: {
            Text(label.isEmpty ? "Action" : label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(fg)
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(bg)
                .modifier(HairlineRoundedBorder(cornerRadius: Theme.Radius.badge + 2, color: border))
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.55 : 1.0)
    }
}

// MARK: - Stateful Subviews for Rich & Interactive Primitives

private struct IuiCollapsibleView<Content: View>: View {
    let title: String
    let defaultOpen: Bool
    @ViewBuilder let content: () -> Content

    @State private var isExpanded: Bool

    init(title: String, defaultOpen: Bool, @ViewBuilder content: @escaping () -> Content) {
        self.title = title
        self.defaultOpen = defaultOpen
        self.content = content
        self._isExpanded = State(initialValue: defaultOpen)
    }

    var body: some View {
        DisclosureGroup(isExpanded: $isExpanded) {
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                content()
            }
            .padding(.top, Theme.Spacing.xs)
        } label: {
            Text(title)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Theme.textPrimary)
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
    }
}

private struct IuiTabsView: View {
    let props: IuiPropsMap
    let children: [ParsedRenderedNode]
    let blockId: String
    let htmlSandboxOptedIn: Bool
    let stateSnapshot: [String: JSONValue]
    let callbacks: IuiInteractionCallbacks

    @State private var localSelectedId: String = ""

    private struct TabItem: Identifiable {
        let id: String
        let label: String
        let childIndex: Int?
    }

    private var tabItems: [TabItem] {
        let propTabs = props.array("tabs").isEmpty ? props.array("items") : props.array("tabs")
        if !propTabs.isEmpty {
            return propTabs.enumerated().map { idx, item in
                if let obj = item.objectValue {
                    let label = obj["label"].flatMap(IuiPropsMap.displayString)
                        ?? obj["title"].flatMap(IuiPropsMap.displayString)
                        ?? "Tab \(idx + 1)"
                    let id = obj["id"].flatMap(IuiPropsMap.displayString)
                        ?? obj["value"].flatMap(IuiPropsMap.displayString)
                        ?? label
                    return TabItem(id: id, label: label, childIndex: idx < children.count ? idx : nil)
                }
                let s = IuiPropsMap.displayString(item) ?? "Tab \(idx + 1)"
                return TabItem(id: s, label: s, childIndex: idx < children.count ? idx : nil)
            }
        }
        return children.enumerated().map { idx, child in
            if case .element(_, _, let cProps, _, _) = child {
                let label = cProps.firstString(["label", "title"]) ?? "Tab \(idx + 1)"
                let id = cProps.firstString(["id", "value"]) ?? label
                return TabItem(id: id, label: label, childIndex: idx)
            }
            return TabItem(id: "tab-\(idx)", label: "Tab \(idx + 1)", childIndex: idx)
        }
    }

    private var activeTabId: String {
        if let controlled = props.firstString(["value", "activeTab", "selected"]) {
            return controlled
        }
        if !localSelectedId.isEmpty, tabItems.contains(where: { $0.id == localSelectedId }) {
            return localSelectedId
        }
        return tabItems.first?.id ?? ""
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if !tabItems.isEmpty {
                Picker("Tabs", selection: Binding(
                    get: { activeTabId },
                    set: { next in
                        localSelectedId = next
                        if let handler = props.action("onChange") {
                            callbacks.onDispatchEvent(blockId, handler, .string(next))
                        } else if let key = props.firstString(["stateKey", "bind"]) {
                            callbacks.onSetState(blockId, key, .string(next))
                        }
                    }
                )) {
                    ForEach(tabItems) { tab in
                        Text(tab.label).tag(tab.id)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }

            if let activeItem = tabItems.first(where: { $0.id == activeTabId }),
               let idx = activeItem.childIndex,
               idx < children.count
            {
                IuiNodeView(
                    node: children[idx],
                    blockId: blockId,
                    htmlSandboxOptedIn: htmlSandboxOptedIn,
                    stateSnapshot: stateSnapshot,
                    callbacks: callbacks
                )
            }
        }
    }
}

private struct IuiToggleView: View {
    let isCheckbox: Bool
    let props: IuiPropsMap
    let blockId: String
    let callbacks: IuiInteractionCallbacks

    private var currentValue: Bool {
        props.bool("checked") ?? props.bool("value") ?? false
    }

    private var label: String {
        props.firstString(["label", "title"]) ?? (isCheckbox ? "Option" : "Toggle")
    }

    var body: some View {
        Toggle(isOn: Binding(
            get: { currentValue },
            set: { next in
                if let handler = props.action("onChange") {
                    callbacks.onDispatchEvent(blockId, handler, .bool(next))
                } else if let key = props.firstString(["stateKey", "bind"]) {
                    callbacks.onSetState(blockId, key, .bool(next))
                }
            }
        )) {
            Text(label)
                .font(.callout)
                .foregroundStyle(Theme.textPrimary)
        }
        .toggleStyle(.switch)
        .disabled(props.bool("disabled") ?? false)
    }
}

private struct IuiSliderView: View {
    let props: IuiPropsMap
    let blockId: String
    let callbacks: IuiInteractionCallbacks

    private var minVal: Double { props.double("min") ?? 0 }
    private var maxVal: Double { max(props.double("max") ?? 100, minVal + 0.01) }
    private var stepVal: Double? {
        guard let s = props.double("step"), s > 0 else { return nil }
        return s
    }
    private var currentVal: Double {
        min(max(props.double("value") ?? minVal, minVal), maxVal)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                if let label = props.firstString(["label", "title"]) {
                    Text(label)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Theme.textSecondary)
                }
                Spacer()
                Text(formatNumber(currentVal))
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(Theme.textPrimary)
            }

            if let stepVal {
                Slider(
                    value: binding,
                    in: minVal...maxVal,
                    step: stepVal
                )
                .tint(Theme.accent)
            } else {
                Slider(
                    value: binding,
                    in: minVal...maxVal
                )
                .tint(Theme.accent)
            }
        }
        .disabled(props.bool("disabled") ?? false)
    }

    private var binding: Binding<Double> {
        Binding(
            get: { currentVal },
            set: { next in
                if let handler = props.action("onChange") {
                    callbacks.onDispatchEvent(blockId, handler, .double(next))
                } else if let key = props.firstString(["stateKey", "bind"]) {
                    callbacks.onSetState(blockId, key, .double(next))
                }
            }
        )
    }

    private func formatNumber(_ d: Double) -> String {
        if d.rounded() == d && abs(d) < 1e12 {
            return String(Int64(d))
        }
        return String(format: "%.2f", d)
    }
}

private struct IuiSelectView: View {
    let props: IuiPropsMap
    let blockId: String
    let callbacks: IuiInteractionCallbacks

    private struct OptionItem: Identifiable {
        let id: String
        let label: String
    }

    private var options: [OptionItem] {
        props.array("options").enumerated().map { idx, item in
            if let obj = item.objectValue {
                let label = obj["label"].flatMap(IuiPropsMap.displayString)
                    ?? obj["value"].flatMap(IuiPropsMap.displayString)
                    ?? "Option \(idx + 1)"
                let val = obj["value"].flatMap(IuiPropsMap.displayString) ?? label
                return OptionItem(id: val, label: label)
            }
            let s = IuiPropsMap.displayString(item) ?? "Option \(idx + 1)"
            return OptionItem(id: s, label: s)
        }
    }

    private var selectedValue: String {
        props.string("value") ?? options.first?.id ?? ""
    }

    var body: some View {
        HStack(spacing: Theme.Spacing.sm) {
            if let label = props.firstString(["label", "title"]) {
                Text(label)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
            }
            Spacer(minLength: Theme.Spacing.xs)
            Picker(props.firstString(["label", "title"]) ?? "Select", selection: Binding(
                get: { selectedValue },
                set: { next in
                    if let handler = props.action("onChange") {
                        callbacks.onDispatchEvent(blockId, handler, .string(next))
                    } else if let key = props.firstString(["stateKey", "bind"]) {
                        callbacks.onSetState(blockId, key, .string(next))
                    }
                }
            )) {
                ForEach(options) { opt in
                    Text(opt.label).tag(opt.id)
                }
            }
            .pickerStyle(.menu)
        }
        .disabled(props.bool("disabled") ?? false)
    }
}

private struct IuiInputView: View {
    let props: IuiPropsMap
    let blockId: String
    let callbacks: IuiInteractionCallbacks

    @State private var draft: String = ""
    @State private var initialized = false

    private var controlledValue: String {
        props.string("value") ?? ""
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let label = props.firstString(["label", "title"]) {
                Text(label)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.textSecondary)
            }

            TextField(
                props.firstString(["placeholder", "hint"]) ?? "Enter value…",
                text: Binding(
                    get: { initialized ? draft : controlledValue },
                    set: { next in
                        initialized = true
                        draft = next
                        if let handler = props.action("onChange") {
                            callbacks.onDispatchEvent(blockId, handler, .string(next))
                        } else if let key = props.firstString(["stateKey", "bind"]) {
                            callbacks.onSetState(blockId, key, .string(next))
                        }
                    }
                )
            )
            .textFieldStyle(.plain)
            .font(.callout)
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.badge + 2, borderColor: Theme.borderDefault)
            .onSubmit {
                let current = initialized ? draft : controlledValue
                if let handler = props.action("onSubmit") {
                    callbacks.onDispatchEvent(blockId, handler, .string(current))
                }
            }
            .onChange(of: controlledValue) { _, newValue in
                if draft != newValue {
                    draft = newValue
                }
            }
        }
        .disabled(props.bool("disabled") ?? false)
    }
}

// MARK: - Code, Table, Diff, Chart & Safe HtmlSandbox Views

private struct IuiCodeBlockView: View {
    let code: String
    let language: String?
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text((language?.isEmpty == false ? language : nil) ?? "code")
                    .font(.caption2.weight(.semibold).monospaced())
                    .foregroundStyle(Theme.textMuted)
                Spacer()
                Button {
                    PlatformClipboard.copy(code)
                    copied = true
                    Task { @MainActor in
                        try? await Task.sleep(for: .seconds(1.5))
                        copied = false
                    }
                } label: {
                    Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(copied ? Theme.statusOnline : Theme.textSecondary)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, Theme.Spacing.md)
            .padding(.vertical, 6)
            .background(Theme.bgSubtle)

            HairlineDivider()

            ScrollView(.horizontal, showsIndicators: true) {
                Text(code)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(Theme.textPrimary)
                    .textSelection(.enabled)
                    .padding(Theme.Spacing.md)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.row)
    }
}

private struct IuiTableView: View {
    let props: IuiPropsMap

    private struct TableColumn: Identifiable {
        let id: String
        let key: String
        let label: String
    }

    private var columns: [TableColumn] {
        let rawCols = props.array("columns")
        if !rawCols.isEmpty {
            return rawCols.enumerated().map { idx, col in
                if let obj = col.objectValue {
                    let key = obj["key"].flatMap(IuiPropsMap.displayString)
                        ?? obj["id"].flatMap(IuiPropsMap.displayString)
                        ?? "col_\(idx)"
                    let label = obj["label"].flatMap(IuiPropsMap.displayString)
                        ?? obj["title"].flatMap(IuiPropsMap.displayString)
                        ?? key
                    return TableColumn(id: "\(idx)-\(key)", key: key, label: label)
                }
                let s = IuiPropsMap.displayString(col) ?? "Col \(idx + 1)"
                return TableColumn(id: "\(idx)-\(s)", key: s, label: s)
            }
        }
        if let firstObj = props.array("rows").first?.objectValue {
            return firstObj.keys.sorted().enumerated().map { idx, key in
                TableColumn(id: "\(idx)-\(key)", key: key, label: key)
            }
        }
        return []
    }

    private var rows: [[String]] {
        let cols = columns
        return props.array("rows").map { row in
            if let arr = row.arrayValue {
                return arr.map { IuiPropsMap.displayString($0) ?? "" }
            }
            if let obj = row.objectValue {
                return cols.map { col in
                    obj[col.key].flatMap(IuiPropsMap.displayString) ?? ""
                }
            }
            return [IuiPropsMap.displayString(row) ?? ""]
        }
    }

    var body: some View {
        ScrollView(.horizontal, showsIndicators: true) {
            VStack(alignment: .leading, spacing: 0) {
                if !columns.isEmpty {
                    HStack(spacing: Theme.Spacing.md) {
                        ForEach(columns) { col in
                            Text(col.label)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(Theme.textSecondary)
                                .frame(minWidth: 88, alignment: .leading)
                        }
                    }
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 8)
                    .background(Theme.bgSubtle)
                    HairlineDivider()
                }

                ForEach(Array(rows.enumerated()), id: \.offset) { rIdx, cells in
                    if rIdx > 0 { HairlineDivider() }
                    HStack(spacing: Theme.Spacing.md) {
                        ForEach(Array(cells.enumerated()), id: \.offset) { _, cell in
                            Text(cell)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(Theme.textPrimary)
                                .frame(minWidth: 88, alignment: .leading)
                        }
                    }
                    .padding(.horizontal, Theme.Spacing.md)
                    .padding(.vertical, 7)
                }
            }
        }
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
    }
}

private struct IuiDiffView: View {
    let diffText: String
    let title: String?

    private var lines: [String] {
        diffText.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let title, !title.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "arrow.left.arrow.right")
                        .font(.caption2)
                        .foregroundStyle(Theme.textMuted)
                    Text(title)
                        .font(.caption.weight(.semibold).monospaced())
                        .foregroundStyle(Theme.textSecondary)
                }
                .padding(.horizontal, Theme.Spacing.md)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.bgSubtle)
                HairlineDivider()
            }

            ScrollView(.horizontal, showsIndicators: true) {
                VStack(alignment: .leading, spacing: 1) {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        Text(line.isEmpty ? " " : line)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(diffForeground(for: line))
                            .padding(.horizontal, Theme.Spacing.sm)
                            .padding(.vertical, 1)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(diffBackground(for: line))
                    }
                }
                .padding(.vertical, 4)
            }
        }
        .epsilonSurface(fill: Theme.bgCanvas, cornerRadius: Theme.Radius.row)
    }

    private func diffForeground(for line: String) -> Color {
        if line.hasPrefix("+") && !line.hasPrefix("+++") { return Theme.statusOnline }
        if line.hasPrefix("-") && !line.hasPrefix("---") { return Theme.statusError }
        if line.hasPrefix("@@") { return Theme.accent }
        return Theme.textPrimary
    }

    private func diffBackground(for line: String) -> Color {
        if line.hasPrefix("+") && !line.hasPrefix("+++") { return Theme.statusOnlineSoft }
        if line.hasPrefix("-") && !line.hasPrefix("---") { return Theme.statusErrorSoft }
        if line.hasPrefix("@@") { return Theme.accentSoft }
        return .clear
    }
}

private struct IuiChartView: View {
    let props: IuiPropsMap

    private struct Datum: Identifiable {
        let id: Int
        let label: String
        let value: Double
    }

    private var chartType: String {
        (props.firstString(["type", "kind", "variant"]) ?? "bar").lowercased()
    }

    private var data: [Datum] {
        let raw = props.array("data").isEmpty ? props.array("values") : props.array("data")
        return raw.enumerated().compactMap { idx, item in
            if let d = IuiPropsMap.numericDouble(item) {
                return Datum(id: idx, label: "\(idx + 1)", value: d)
            }
            if let obj = item.objectValue {
                let label = obj["label"].flatMap(IuiPropsMap.displayString)
                    ?? obj["x"].flatMap(IuiPropsMap.displayString)
                    ?? "\(idx + 1)"
                let val = obj["value"].flatMap(IuiPropsMap.numericDouble)
                    ?? obj["y"].flatMap(IuiPropsMap.numericDouble)
                    ?? 0
                return Datum(id: idx, label: label, value: val)
            }
            return nil
        }
    }

    var body: some View {
        let points = data
        let maxVal = max(points.map(\.value).max() ?? 1, 0.0001)
        let minVal = min(points.map(\.value).min() ?? 0, 0)
        let span = max(maxVal - minVal, 0.0001)

        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if let title = props.firstString(["title", "label"]) {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.textSecondary)
            }

            if points.isEmpty {
                Text("No chart data")
                    .font(.caption)
                    .foregroundStyle(Theme.textMuted)
            } else if chartType == "line" || chartType == "sparkline" {
                Canvas { context, size in
                    guard points.count > 1 else { return }
                    var path = Path()
                    for (idx, pt) in points.enumerated() {
                        let x = size.width * CGFloat(idx) / CGFloat(points.count - 1)
                        let norm = (pt.value - minVal) / span
                        let y = size.height * (1.0 - CGFloat(norm))
                        if idx == 0 {
                            path.move(to: CGPoint(x: x, y: y))
                        } else {
                            path.addLine(to: CGPoint(x: x, y: y))
                        }
                    }
                    context.stroke(path, with: .color(Theme.accent), lineWidth: 2)
                }
                .frame(height: 84)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(points) { pt in
                        HStack(spacing: Theme.Spacing.sm) {
                            Text(pt.label)
                                .font(.caption2)
                                .foregroundStyle(Theme.textSecondary)
                                .frame(width: 64, alignment: .leading)
                                .lineLimit(1)

                            GeometryReader { geo in
                                let width = max(4, geo.size.width * CGFloat(max(0, pt.value) / maxVal))
                                RoundedRectangle(cornerRadius: 4, style: .continuous)
                                    .fill(Theme.accent)
                                    .frame(width: width, height: 12)
                                    .frame(maxHeight: .infinity, alignment: .center)
                            }
                            .frame(height: 16)

                            Text(pt.value.rounded() == pt.value ? "\(Int(pt.value))" : String(format: "%.1f", pt.value))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(Theme.textMuted)
                                .frame(minWidth: 34, alignment: .trailing)
                        }
                    }
                }
            }
        }
        .padding(Theme.Spacing.md)
        .epsilonSurface(fill: Theme.bgSurface, cornerRadius: Theme.Radius.row)
    }
}

/// Safe Tier-3 `<HtmlSandbox>` opt-in gate (default closed, zero automatic WebView load).
private struct IuiHtmlSandboxCard: View {
    let blockId: String
    let title: String?
    let html: String
    let sandboxAttr: String
    let optInLabel: String
    let optedIn: Bool
    let onToggleOptIn: (Bool) -> Void

    @State private var showSource = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: optedIn ? "lock.open.display" : "lock.shield")
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(optedIn ? Theme.statusWarn : Theme.accent)

                VStack(alignment: .leading, spacing: 2) {
                    Text(title?.isEmpty == false ? title! : "Interactive HTML Sandbox")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Theme.textPrimary)
                    Text(optedIn ? "Interactive sandbox opted in (isolated)" : "Blocked by default until you explicitly opt in")
                        .font(.caption)
                        .foregroundStyle(Theme.textSecondary)
                }

                Spacer()

                EpsilonStatusPill(
                    sandboxAttr.isEmpty ? "sandbox=\"\"" : sandboxAttr,
                    foreground: optedIn ? Theme.statusWarn : Theme.textSecondary,
                    background: optedIn ? Theme.statusWarnSoft : Theme.bgSubtle
                )
            }

            HStack(spacing: Theme.Spacing.sm) {
                Button {
                    onToggleOptIn(!optedIn)
                } label: {
                    Label(
                        optedIn ? "Revoke Sandbox Opt-In" : optInLabel,
                        systemImage: optedIn ? "hand.raised" : "play.circle"
                    )
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(optedIn ? Theme.statusWarn : Theme.accentText)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(optedIn ? Theme.statusWarnSoft : Theme.accentSolid)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.badge + 2, style: .continuous))
                }
                .buttonStyle(.plain)

                if !html.isEmpty {
                    Button {
                        showSource.toggle()
                    } label: {
                        Text(showSource ? "Hide HTML" : "Inspect HTML (\(html.utf8.count) B)")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(Theme.textSecondary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .epsilonSurface(fill: Theme.bgSubtle, cornerRadius: Theme.Radius.badge + 2)
                    }
                    .buttonStyle(.plain)
                }
            }

            if showSource && !html.isEmpty {
                IuiCodeBlockView(code: html, language: "html")
            }
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .epsilonCard(
            fill: Theme.bgElevated,
            borderColor: optedIn ? Theme.statusWarn.opacity(0.4) : Theme.borderDefault
        )
    }
}
