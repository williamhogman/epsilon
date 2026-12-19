//! Pure Layer-5 Interactive UI (`:::ui`) state manager, streaming parser coordinator,
//! bounded reactive runtime projection (`IuiView`), and markdown/IUI segment splitter
//! (`ADR 0026`, `ADR 0011`, `PR-01`, `PR-08`).
//!
//! Invariants:
//! - Strictly deterministic (`BTreeMap` only, zero wall-clock, zero I/O, zero unsafe).
//! - Bounded to `MAX_IUI_INSTANCES = 64` blocks with deterministic LRU/oldest eviction.
//! - Per-message/block source capped at `epsilon_iui::MAX_SOURCE_IUI_BYTES`.
//! - Reactive `user_dirty` state slots survive incremental streaming chunk re-parses
//!   and streaming -> finalized turn promotion.
//! - Tier-3 `<HtmlSandbox>` interactive execution defaults to `false` (`sandbox=""`)
//!   until explicit per-block user opt-in via `UiIntent::IuiSetHtmlSandboxOptIn`.

use std::collections::BTreeMap;

use epsilon_iui::{
    DEFAULT_HTML_SANDBOX_ATTR, HostAction, HostBridgeValidator, IuiBlock, IuiDiagnostic,
    IuiRuntime, IuiTree, IuiValue, MAX_SOURCE_IUI_BYTES, PrimitiveKind, RenderedIuiBlock,
    RenderedIuiNode, RenderedIuiTree, RenderedPropValue, StateSlotKey, StreamingIuiParser,
    generate_fallback_markdown, infer_interactive_tier, parse_iui_oneshot,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::state::WebTranscriptItem;

/// Hard bound on simultaneously tracked IUI block instances inside [`IuiManager`] (`PR-08`).
pub const MAX_IUI_INSTANCES: usize = 64;

/// Maximum number of active streaming turn parsers tracked concurrently.
const MAX_STREAMING_PARSERS: usize = 8;

/// Clean markdown-vs-IUI segment emitted by [`split_iui_segments`] using `epsilon-iui`'s
/// exact parser boundaries (respecting fenced code blocks and withholding raw `:::ui` syntax).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IuiTextSegment {
    Markdown {
        text: String,
    },
    IuiBlock {
        block_index: usize,
        internal_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        is_html_sandbox: bool,
    },
}

/// Split assistant message text into clean plain-markdown segments and inline `:::ui` block
/// placeholders using `epsilon_iui`'s parser boundaries.
///
/// Thin clients render `Markdown` segments as normal markdown and look up `IuiBlock` segments
/// inside [`IuiView::blocks`] by `(message_id, block_index)` or `block_id`, never displaying raw
/// `:::ui` fence syntax to the user.
#[must_use]
pub fn split_iui_segments(text: &str) -> Vec<IuiTextSegment> {
    let bounded = truncate_utf8(text, MAX_SOURCE_IUI_BYTES);
    let tree = parse_iui_oneshot(bounded);
    let mut segments = Vec::new();
    let mut block_index = 0usize;

    for block in tree.blocks {
        match block {
            IuiBlock::Markdown(md) => {
                if !md.is_empty() {
                    segments.push(IuiTextSegment::Markdown { text: md });
                }
            }
            IuiBlock::DegradedMarkdown { markdown, .. } => {
                if !markdown.is_empty() {
                    segments.push(IuiTextSegment::Markdown { text: markdown });
                }
            }
            IuiBlock::Ui(ui) => {
                segments.push(IuiTextSegment::IuiBlock {
                    block_index,
                    internal_id: ui.id,
                    title: ui.title,
                    is_html_sandbox: false,
                });
                block_index += 1;
            }
            IuiBlock::HtmlSandbox(sb) => {
                segments.push(IuiTextSegment::IuiBlock {
                    block_index,
                    internal_id: sb.id,
                    title: sb.title,
                    is_html_sandbox: true,
                });
                block_index += 1;
            }
        }
    }
    segments
}

/// One rendered interactive UI block projected inside [`IuiView`] (`DirtySections::IUI`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IuiBlockView {
    pub block_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub block_index: usize,
    pub streaming: bool,
    pub tier: u8,
    pub rendered: RenderedIuiTree,
    pub diagnostics: Vec<IuiDiagnostic>,
    pub fallback_markdown: String,
    pub html_sandbox_opted_in: bool,
    pub state_snapshot: BTreeMap<String, IuiValue>,
}

/// Deterministic sectional projection for `DirtySections::IUI` (`1 << 17`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IuiView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub blocks: Vec<IuiBlockView>,
}

/// Internal tracked state for one mounted `:::ui` / `:::ui html` block instance.
#[derive(Debug, Clone)]
struct IuiInstance {
    block_id: String,
    session_id: String,
    message_id: Option<String>,
    block_index: usize,
    internal_block_id: String,
    streaming: bool,
    source_fingerprint: u64,
    tree: IuiTree,
    runtime: IuiRuntime,
    rendered: RenderedIuiTree,
    diagnostics: Vec<IuiDiagnostic>,
    tier: u8,
    fallback_markdown: String,
    html_sandbox_opted_in: bool,
    last_touch_seq: u64,
}

#[derive(Debug, Clone)]
struct StreamingTurnParser {
    parser: StreamingIuiParser,
    bytes_fed: usize,
    last_touch_seq: u64,
}

/// Bounded, deterministic Pure-L5 manager for parsed `:::ui` instances and streaming parsers.
#[derive(Debug, Clone, Default)]
pub struct IuiManager {
    instances: BTreeMap<String, IuiInstance>,
    streaming_parsers: BTreeMap<String, StreamingTurnParser>,
    touch_seq: u64,
}

impl IuiManager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently retained block instances (strictly `<= MAX_IUI_INSTANCES`).
    #[must_use]
    pub fn instance_count(&self) -> usize {
        self.instances.len()
    }

    /// Deterministic block ID for a finalized assistant message block.
    #[must_use]
    pub fn finalized_block_id(message_id: &str, block_index: usize) -> String {
        format!("msg:{message_id}:b{block_index}")
    }

    /// Deterministic block ID for an in-flight streaming assistant turn block.
    #[must_use]
    pub fn streaming_block_id(session_id: &str, block_index: usize) -> String {
        format!("stream:{session_id}:b{block_index}")
    }

    fn next_touch(&mut self) -> u64 {
        self.touch_seq = self.touch_seq.saturating_add(1);
        self.touch_seq
    }

    fn evict_if_needed(&mut self) {
        while self.instances.len() > MAX_IUI_INSTANCES {
            let victim = self
                .instances
                .iter()
                .min_by_key(|(k, v)| (v.last_touch_seq, k.as_str()))
                .map(|(k, _)| k.clone());
            if let Some(key) = victim {
                self.instances.remove(&key);
            } else {
                break;
            }
        }
    }

    fn evict_streaming_parsers_if_needed(&mut self) {
        while self.streaming_parsers.len() > MAX_STREAMING_PARSERS {
            let victim = self
                .streaming_parsers
                .iter()
                .min_by_key(|(k, v)| (v.last_touch_seq, k.as_str()))
                .map(|(k, _)| k.clone());
            if let Some(key) = victim {
                self.streaming_parsers.remove(&key);
            } else {
                break;
            }
        }
    }

    /// Reset/discard any in-flight streaming parser & streaming blocks for `session_id`.
    pub fn clear_streaming_turn(&mut self, session_id: &str) {
        self.streaming_parsers.remove(session_id);
        let prefix = format!("stream:{session_id}:b");
        self.instances.retain(|k, _| !k.starts_with(&prefix));
    }

    /// Feed one incremental streaming text delta into `session_id`'s [`StreamingIuiParser`],
    /// updating reactive instances while preserving any `user_dirty` state slots across re-parses.
    ///
    /// Returns the list of updated streaming `block_id`s (empty when the turn contains only plain
    /// markdown so the fast path incurs zero `DirtySections::IUI` work).
    pub fn push_streaming_delta(&mut self, session_id: &str, delta: &str) -> Vec<String> {
        if delta.is_empty() {
            return Vec::new();
        }
        let touch = self.next_touch();
        let entry = self
            .streaming_parsers
            .entry(session_id.to_owned())
            .or_insert_with(|| StreamingTurnParser {
                parser: StreamingIuiParser::new(),
                bytes_fed: 0,
                last_touch_seq: touch,
            });
        entry.last_touch_seq = touch;
        if entry.bytes_fed < MAX_SOURCE_IUI_BYTES {
            let remaining = MAX_SOURCE_IUI_BYTES.saturating_sub(entry.bytes_fed);
            let slice = truncate_utf8(delta, remaining);
            entry.parser.push_str(slice);
            entry.bytes_fed = entry.bytes_fed.saturating_add(slice.len());
        }
        let snapshot = entry.parser.snapshot();
        self.evict_streaming_parsers_if_needed();

        let extracted = extract_interactive_subtrees(&snapshot);
        if extracted.is_empty() {
            return Vec::new();
        }

        let mut updated_ids = Vec::with_capacity(extracted.len());
        for (block_index, internal_id, sub_tree) in extracted {
            let block_id = Self::streaming_block_id(session_id, block_index);
            let fp = fingerprint_tree(&sub_tree);
            self.upsert_instance(
                block_id.clone(),
                session_id.to_owned(),
                None,
                block_index,
                internal_id,
                true,
                fp,
                sub_tree,
                None,
            );
            updated_ids.push(block_id);
        }
        updated_ids
    }

    /// Finalize a completed streaming turn for `session_id` into `msg:<message_id>:b<idx>`,
    /// seamlessly carrying over any `user_dirty` reactive state slots and `<HtmlSandbox>` opt-in
    /// decisions from the live streaming block instances!
    pub fn finalize_streaming_turn(
        &mut self,
        session_id: &str,
        message_id: &str,
        full_text: &str,
    ) -> bool {
        let bounded = truncate_utf8(full_text, MAX_SOURCE_IUI_BYTES);
        let tree = if let Some(sp) = self.streaming_parsers.remove(session_id) {
            if sp.bytes_fed == bounded.len() && !bounded.is_empty() {
                sp.parser.finish()
            } else {
                parse_iui_oneshot(bounded)
            }
        } else {
            parse_iui_oneshot(bounded)
        };

        let extracted = extract_interactive_subtrees(&tree);
        if extracted.is_empty() {
            self.clear_streaming_turn(session_id);
            return false;
        }

        for (block_index, internal_id, sub_tree) in extracted {
            let stream_id = Self::streaming_block_id(session_id, block_index);
            let carry = self.instances.remove(&stream_id);
            let final_id = Self::finalized_block_id(message_id, block_index);
            let fp = fingerprint_tree(&sub_tree);
            self.upsert_instance(
                final_id,
                session_id.to_owned(),
                Some(message_id.to_owned()),
                block_index,
                internal_id,
                false,
                fp,
                sub_tree,
                carry,
            );
        }
        // Clean up any leftover streaming blocks with higher indices.
        let prefix = format!("stream:{session_id}:b");
        self.instances.retain(|k, _| !k.starts_with(&prefix));
        true
    }

    /// Parse and upsert any `:::ui` blocks present in a finalized assistant message.
    /// Returns `true` if one or more interactive blocks were parsed/updated.
    pub fn sync_finalized_message(
        &mut self,
        session_id: &str,
        message_id: &str,
        text: &str,
    ) -> bool {
        if !text.contains(":::ui") {
            return false;
        }
        let bounded = truncate_utf8(text, MAX_SOURCE_IUI_BYTES);
        let tree = parse_iui_oneshot(bounded);
        let extracted = extract_interactive_subtrees(&tree);
        if extracted.is_empty() {
            return false;
        }
        let mut changed = false;
        for (block_index, internal_id, sub_tree) in extracted {
            let block_id = Self::finalized_block_id(message_id, block_index);
            let fp = fingerprint_tree(&sub_tree);
            if let Some(existing) = self.instances.get_mut(&block_id)
                && existing.source_fingerprint == fp
                && !existing.streaming
            {
                let touch = self.next_touch();
                if let Some(existing) = self.instances.get_mut(&block_id) {
                    existing.last_touch_seq = touch;
                }
                continue;
            }
            self.upsert_instance(
                block_id,
                session_id.to_owned(),
                Some(message_id.to_owned()),
                block_index,
                internal_id,
                false,
                fp,
                sub_tree,
                None,
            );
            changed = true;
        }
        changed
    }

    /// Reconcile all finalized (and any un-synced streaming) assistant turns in the active
    /// session transcript so `IuiView` always reflects the open session.
    pub fn sync_transcript(
        &mut self,
        session_id: Option<&str>,
        items: &[WebTranscriptItem],
    ) -> bool {
        let Some(sid) = session_id else {
            return false;
        };
        let mut changed = false;
        for (idx, item) in items.iter().enumerate() {
            if let WebTranscriptItem::AssistantTurn(turn) = item {
                if !turn.text.contains(":::ui") {
                    continue;
                }
                if turn.streaming {
                    let bounded = truncate_utf8(&turn.text, MAX_SOURCE_IUI_BYTES);
                    let need_seed = self
                        .streaming_parsers
                        .get(sid)
                        .map(|sp| sp.bytes_fed != bounded.len())
                        .unwrap_or(true);
                    if need_seed {
                        let touch = self.next_touch();
                        let mut parser = StreamingIuiParser::new();
                        parser.push_str(bounded);
                        let snapshot = parser.snapshot();
                        self.streaming_parsers.insert(
                            sid.to_owned(),
                            StreamingTurnParser {
                                parser,
                                bytes_fed: bounded.len(),
                                last_touch_seq: touch,
                            },
                        );
                        self.evict_streaming_parsers_if_needed();
                        for (block_index, internal_id, sub_tree) in
                            extract_interactive_subtrees(&snapshot)
                        {
                            let block_id = Self::streaming_block_id(sid, block_index);
                            let fp = fingerprint_tree(&sub_tree);
                            self.upsert_instance(
                                block_id,
                                sid.to_owned(),
                                None,
                                block_index,
                                internal_id,
                                true,
                                fp,
                                sub_tree,
                                None,
                            );
                            changed = true;
                        }
                    }
                } else {
                    let msg_id = turn
                        .id
                        .as_ref()
                        .map(|id| id.as_str().to_owned())
                        .unwrap_or_else(|| format!("turn-{idx}"));
                    if self.sync_finalized_message(sid, &msg_id, &turn.text) {
                        changed = true;
                    }
                }
            }
        }
        changed
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_instance(
        &mut self,
        block_id: String,
        session_id: String,
        message_id: Option<String>,
        block_index: usize,
        internal_block_id: String,
        streaming: bool,
        source_fingerprint: u64,
        sub_tree: IuiTree,
        carried_from: Option<IuiInstance>,
    ) {
        let touch = self.next_touch();
        let existing = self.instances.remove(&block_id).or(carried_from);
        let (mut runtime, html_sandbox_opted_in) = match existing {
            Some(prev) => (prev.runtime, prev.html_sandbox_opted_in),
            None => (IuiRuntime::new(), false),
        };

        let sync_diags = runtime.sync_from_tree(&sub_tree);
        let mut rendered = runtime.render(&sub_tree);
        apply_html_sandbox_gate(&mut rendered, html_sandbox_opted_in);

        let tier = infer_interactive_tier(&sub_tree);
        let fallback_markdown = generate_fallback_markdown(&sub_tree, Some(&rendered));

        let mut diagnostics = sub_tree.diagnostics.clone();
        diagnostics.extend(sync_diags);
        diagnostics.extend(rendered.diagnostics.clone());

        self.instances.insert(
            block_id.clone(),
            IuiInstance {
                block_id,
                session_id,
                message_id,
                block_index,
                internal_block_id,
                streaming,
                source_fingerprint,
                tree: sub_tree,
                runtime,
                rendered,
                diagnostics,
                tier,
                fallback_markdown,
                html_sandbox_opted_in,
                last_touch_seq: touch,
            },
        );
        self.evict_if_needed();
    }

    /// Mutate a reactive state slot (`user_dirty = true`) and re-render `RenderedIuiTree`.
    pub fn set_state(&mut self, block_id: &str, key: &str, value: Value) -> Result<(), String> {
        let iui_val = IuiValue::from_json(&value).map_err(|e| format!("invalid IUI value: {e}"))?;
        let touch = self.next_touch();
        let inst = self
            .instances
            .get_mut(block_id)
            .ok_or_else(|| format!("unknown IUI block '{block_id}'"))?;
        inst.last_touch_seq = touch;

        let slot = StateSlotKey::new(&inst.internal_block_id, key);
        let resolved_slot = if inst.runtime.get_state(&slot).is_some() {
            slot
        } else {
            inst.runtime
                .slots()
                .keys()
                .find(|k| k.name == key)
                .cloned()
                .unwrap_or(slot)
        };

        inst.runtime
            .set_user_state(resolved_slot, iui_val)
            .map_err(|e| format!("failed to set IUI state '{key}': {e}"))?;

        let mut rendered = inst.runtime.render(&inst.tree);
        apply_html_sandbox_gate(&mut rendered, inst.html_sandbox_opted_in);
        inst.fallback_markdown = generate_fallback_markdown(&inst.tree, Some(&rendered));
        inst.rendered = rendered;
        Ok(())
    }

    /// Dispatch a bounded event handler or action expression on `block_id`, re-rendering
    /// `RenderedIuiTree` and validating every emitted [`HostAction`] through
    /// [`HostBridgeValidator::validate_action`].
    pub fn dispatch_event(
        &mut self,
        block_id: &str,
        handler_name: &str,
        arg: Option<Value>,
    ) -> Result<Vec<HostAction>, String> {
        let iui_arg = match arg {
            Some(v) => Some(IuiValue::from_json(&v).map_err(|e| format!("invalid IUI arg: {e}"))?),
            None => None,
        };
        let touch = self.next_touch();
        let inst = self
            .instances
            .get_mut(block_id)
            .ok_or_else(|| format!("unknown IUI block '{block_id}'"))?;
        inst.last_touch_seq = touch;

        let dispatch_res =
            inst.runtime
                .dispatch_event(&inst.internal_block_id, handler_name, iui_arg);

        // Always refresh `inst.rendered` & fallback markdown so reactive state updates
        // stay consistent even if a handler fails or a host action is subsequently rejected.
        let mut rendered = inst.runtime.render(&inst.tree);
        apply_html_sandbox_gate(&mut rendered, inst.html_sandbox_opted_in);
        inst.fallback_markdown = generate_fallback_markdown(&inst.tree, Some(&rendered));
        inst.rendered = rendered;

        let actions =
            dispatch_res.map_err(|e| format!("IUI handler '{handler_name}' failed: {e}"))?;

        for action in &actions {
            HostBridgeValidator::validate_action(action)
                .map_err(|e| format!("blocked IUI host action: {e}"))?;
        }

        Ok(actions)
    }

    /// Toggle explicit user opt-in for Tier-3 `<HtmlSandbox>` execution on `block_id`.
    pub fn set_html_sandbox_opt_in(
        &mut self,
        block_id: &str,
        opted_in: bool,
    ) -> Result<(), String> {
        let touch = self.next_touch();
        let inst = self
            .instances
            .get_mut(block_id)
            .ok_or_else(|| format!("unknown IUI block '{block_id}'"))?;
        inst.last_touch_seq = touch;
        inst.html_sandbox_opted_in = opted_in;

        let mut rendered = inst.runtime.render(&inst.tree);
        apply_html_sandbox_gate(&mut rendered, inst.html_sandbox_opted_in);
        inst.fallback_markdown = generate_fallback_markdown(&inst.tree, Some(&rendered));
        inst.rendered = rendered;
        Ok(())
    }

    /// Project the deterministic [`IuiView`] for `session_id` (ordered deterministically by
    /// finalized transcript order followed by active streaming blocks).
    #[must_use]
    pub fn view_for_session(
        &self,
        session_id: Option<&str>,
        transcript: &[WebTranscriptItem],
    ) -> IuiView {
        let Some(sid) = session_id else {
            return IuiView {
                session_id: None,
                blocks: Vec::new(),
            };
        };

        let mut ordered_ids = Vec::new();
        for (idx, item) in transcript.iter().enumerate() {
            if let WebTranscriptItem::AssistantTurn(turn) = item {
                if !turn.text.contains(":::ui") {
                    continue;
                }
                if turn.streaming {
                    let mut stream_matches: Vec<(usize, &String)> = self
                        .instances
                        .iter()
                        .filter(|(_, inst)| inst.session_id == sid && inst.streaming)
                        .map(|(k, inst)| (inst.block_index, k))
                        .collect();
                    stream_matches.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
                    for (_, key) in stream_matches {
                        if !ordered_ids.contains(key) {
                            ordered_ids.push(key.clone());
                        }
                    }
                } else {
                    let msg_id = turn
                        .id
                        .as_ref()
                        .map(|id| id.as_str().to_owned())
                        .unwrap_or_else(|| format!("turn-{idx}"));
                    let mut msg_matches: Vec<(usize, &String)> = self
                        .instances
                        .iter()
                        .filter(|(_, inst)| {
                            inst.session_id == sid
                                && !inst.streaming
                                && inst.message_id.as_deref() == Some(msg_id.as_str())
                        })
                        .map(|(k, inst)| (inst.block_index, k))
                        .collect();
                    msg_matches.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
                    for (_, key) in msg_matches {
                        if !ordered_ids.contains(key) {
                            ordered_ids.push(key.clone());
                        }
                    }
                }
            }
        }

        // Include active streaming blocks (`message_id == None`) sorted numerically by `block_index`,
        // while strictly excluding stale finalized instances whose `message_id` is no longer in `transcript`.
        let mut trailing_stream: Vec<(usize, &String)> = self
            .instances
            .iter()
            .filter(|(k, inst)| {
                inst.session_id == sid
                    && inst.streaming
                    && inst.message_id.is_none()
                    && !ordered_ids.contains(k)
            })
            .map(|(k, inst)| (inst.block_index, k))
            .collect();
        trailing_stream.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        for (_, key) in trailing_stream {
            ordered_ids.push(key.clone());
        }

        let blocks = ordered_ids
            .into_iter()
            .filter_map(|id| self.instances.get(&id))
            .map(Self::project_instance)
            .collect();

        IuiView {
            session_id: Some(sid.to_owned()),
            blocks,
        }
    }

    fn project_instance(inst: &IuiInstance) -> IuiBlockView {
        let mut state_snapshot = BTreeMap::new();
        for (slot_key, slot) in inst.runtime.slots() {
            state_snapshot.insert(slot_key.name.clone(), slot.value.clone());
        }
        IuiBlockView {
            block_id: inst.block_id.clone(),
            message_id: inst.message_id.clone(),
            block_index: inst.block_index,
            streaming: inst.streaming,
            tier: inst.tier,
            rendered: inst.rendered.clone(),
            diagnostics: inst.diagnostics.clone(),
            fallback_markdown: inst.fallback_markdown.clone(),
            html_sandbox_opted_in: inst.html_sandbox_opted_in,
            state_snapshot,
        }
    }
}

fn extract_interactive_subtrees(tree: &IuiTree) -> Vec<(usize, String, IuiTree)> {
    let mut out = Vec::new();
    let mut block_index = 0usize;
    for block in &tree.blocks {
        match block {
            IuiBlock::Ui(ui) => {
                let sub = IuiTree {
                    blocks: vec![IuiBlock::Ui(ui.clone())],
                    diagnostics: tree.diagnostics.clone(),
                    sealed: tree.sealed,
                    total_nodes: count_nodes(&ui.nodes),
                    source_bytes: tree.source_bytes,
                };
                out.push((block_index, ui.id.clone(), sub));
                block_index += 1;
            }
            IuiBlock::HtmlSandbox(sb) => {
                let sub = IuiTree {
                    blocks: vec![IuiBlock::HtmlSandbox(sb.clone())],
                    diagnostics: tree.diagnostics.clone(),
                    sealed: tree.sealed,
                    total_nodes: 1,
                    source_bytes: tree.source_bytes,
                };
                out.push((block_index, sb.id.clone(), sub));
                block_index += 1;
            }
            IuiBlock::Markdown(_) | IuiBlock::DegradedMarkdown { .. } => {}
        }
    }
    out
}

fn count_nodes(nodes: &[epsilon_iui::IuiNode]) -> usize {
    let mut count = 0usize;
    for node in nodes {
        count += 1;
        if let epsilon_iui::IuiNode::Element { children, .. } = node {
            count += count_nodes(children);
        }
    }
    count
}

fn apply_html_sandbox_gate(rendered: &mut RenderedIuiTree, opted_in: bool) {
    let sandbox_attr = if opted_in {
        "allow-scripts".to_owned()
    } else {
        DEFAULT_HTML_SANDBOX_ATTR.to_owned()
    };
    for block in &mut rendered.blocks {
        match block {
            RenderedIuiBlock::HtmlSandbox(sb) => {
                sb.interactive_enabled = opted_in;
                sb.sandbox_attr = sandbox_attr.clone();
            }
            RenderedIuiBlock::Ui(ui) => {
                apply_html_sandbox_gate_nodes(&mut ui.nodes, opted_in, &sandbox_attr);
            }
            RenderedIuiBlock::Markdown(_) | RenderedIuiBlock::DegradedMarkdown { .. } => {}
        }
    }
}

fn apply_html_sandbox_gate_nodes(
    nodes: &mut [RenderedIuiNode],
    opted_in: bool,
    sandbox_attr: &str,
) {
    for node in nodes {
        if let RenderedIuiNode::Element {
            kind,
            props,
            children,
            ..
        } = node
        {
            if *kind == PrimitiveKind::HtmlSandbox {
                props.insert(
                    "interactiveEnabled".to_owned(),
                    RenderedPropValue::Value(IuiValue::Bool(opted_in)),
                );
                props.insert(
                    "sandbox".to_owned(),
                    RenderedPropValue::Value(IuiValue::String(sandbox_attr.to_owned())),
                );
            }
            apply_html_sandbox_gate_nodes(children, opted_in, sandbox_attr);
        }
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn fingerprint_tree(tree: &IuiTree) -> u64 {
    let bytes = serde_json::to_vec(tree).unwrap_or_default();
    let mut hash = epsilon_iui::FNV1A_OFFSET_BASIS;
    for b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(epsilon_iui::FNV1A_PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use epsilon_proto::EntryId;
    use serde_json::json;

    use super::*;
    use crate::state::AssistantTurnView;

    fn finalized_turn(id: &str, text: &str) -> WebTranscriptItem {
        WebTranscriptItem::AssistantTurn(AssistantTurnView {
            id: Some(EntryId::from(id)),
            thought: None,
            text: text.to_owned(),
            streaming: false,
            usage: None,
            finish_reason: Some("stop".to_owned()),
        })
    }

    #[test]
    fn split_iui_segments_strips_raw_fences_and_respects_code_blocks() {
        let md = "Intro text\n\n```md\n:::ui\n<Card title=\"Not real\" />\n:::\n```\n\n:::ui title=\"Live\"\n<Metric label=\"Latency\" value=\"12ms\" />\n:::\n\nOutro text";
        let segs = split_iui_segments(md);
        let iui_segs: Vec<_> = segs
            .iter()
            .filter(|s| matches!(s, IuiTextSegment::IuiBlock { .. }))
            .collect();
        assert_eq!(iui_segs.len(), 1);
        for seg in &segs {
            if let IuiTextSegment::Markdown { text } = seg {
                assert!(!text.contains(":::ui title=\"Live\""));
            }
        }
    }

    #[test]
    fn streaming_preserves_user_dirty_state_across_chunks_and_finalization() {
        let mut mgr = IuiManager::new();
        let chunk1 = "Summary:\n:::ui id=\"calc\" title=\"Budget\"\n---js\nconst [count, setCount] = useState(1);\nfunction bump() { setCount(count + 1); }\n---\n<Card title=\"Calc\">\n  <Metric label=\"Count\" value={count} />\n  <Button label=\"+\" onClick={bump} />\n";
        let ids1 = mgr.push_streaming_delta("sess-1", chunk1);
        assert_eq!(ids1, vec!["stream:sess-1:b0".to_owned()]);

        // User interacts mid-stream!
        mgr.set_state("stream:sess-1:b0", "count", json!(42))
            .expect("set state mid-stream");

        // Next streaming chunk arrives and closes the block.
        let chunk2 = "</Card>\n:::\nDone.";
        let ids2 = mgr.push_streaming_delta("sess-1", chunk2);
        assert_eq!(ids2, vec!["stream:sess-1:b0".to_owned()]);

        // Verify user_dirty value (42) survived incremental re-parse!
        let view_mid = mgr.view_for_session(Some("sess-1"), &[]);
        assert_eq!(view_mid.blocks.len(), 1);
        assert_eq!(
            view_mid.blocks[0].state_snapshot.get("count"),
            Some(&IuiValue::number(42.0).unwrap())
        );

        // Finalize turn -> stream:sess-1:b0 migrates to msg:e-99:b0 preserving 42!
        let full = format!("{chunk1}{chunk2}");
        assert!(mgr.finalize_streaming_turn("sess-1", "e-99", &full));
        let transcript = vec![finalized_turn("e-99", &full)];
        let view_final = mgr.view_for_session(Some("sess-1"), &transcript);
        assert_eq!(view_final.blocks.len(), 1);
        assert_eq!(view_final.blocks[0].block_id, "msg:e-99:b0");
        assert!(!view_final.blocks[0].streaming);
        assert_eq!(
            view_final.blocks[0].state_snapshot.get("count"),
            Some(&IuiValue::number(42.0).unwrap())
        );
    }

    #[test]
    fn html_sandbox_defaults_static_false_and_enforces_lru_cap_64() {
        let mut mgr = IuiManager::new();
        let html_msg = ":::ui html title=\"Demo\"\n<div>hi</div>\n:::";
        assert!(mgr.sync_finalized_message("sess-1", "m-html", html_msg));
        let bid = "msg:m-html:b0";
        let transcript = vec![finalized_turn("m-html", html_msg)];
        let v0 = mgr.view_for_session(Some("sess-1"), &transcript);
        assert_eq!(v0.blocks[0].tier, 3);
        assert!(!v0.blocks[0].html_sandbox_opted_in);
        if let RenderedIuiBlock::HtmlSandbox(sb) = &v0.blocks[0].rendered.blocks[0] {
            assert!(!sb.interactive_enabled);
            assert_eq!(sb.sandbox_attr, "");
        } else {
            panic!("expected HtmlSandbox block");
        }

        mgr.set_html_sandbox_opt_in(bid, true).expect("opt in");
        let v1 = mgr.view_for_session(Some("sess-1"), &transcript);
        assert!(v1.blocks[0].html_sandbox_opted_in);
        if let RenderedIuiBlock::HtmlSandbox(sb) = &v1.blocks[0].rendered.blocks[0] {
            assert!(sb.interactive_enabled);
            assert_eq!(sb.sandbox_attr, "allow-scripts");
        } else {
            panic!("expected HtmlSandbox block");
        }

        // Insert 70 blocks -> strictly capped at MAX_IUI_INSTANCES (64).
        for i in 0..70 {
            let src = format!(":::ui\n<Text value=\"item {i}\" />\n:::");
            mgr.sync_finalized_message("sess-1", &format!("m-{i}"), &src);
        }
        assert_eq!(mgr.instance_count(), MAX_IUI_INSTANCES);
    }

    #[test]
    fn view_for_session_sorts_blocks_numerically_and_excludes_stale_messages() {
        let mut mgr = IuiManager::new();
        let mut many_blocks = String::new();
        for i in 0..12 {
            many_blocks.push_str(&format!(
                ":::ui id=\"blk-{i}\"\n<Text value=\"block {i}\" />\n:::\n"
            ));
        }
        let stale_msg = ":::ui id=\"old\"\n<Text value=\"stale\" />\n:::";
        assert!(mgr.sync_finalized_message("sess-1", "m-stale", stale_msg));
        assert!(mgr.sync_finalized_message("sess-1", "m-many", &many_blocks));

        // Active transcript contains ONLY `m-many`, NOT `m-stale`.
        let active_transcript = vec![finalized_turn("m-many", &many_blocks)];
        let view = mgr.view_for_session(Some("sess-1"), &active_transcript);

        let indices: Vec<usize> = view.blocks.iter().map(|b| b.block_index).collect();
        assert_eq!(indices, (0..12).collect::<Vec<_>>());
        assert!(
            view.blocks
                .iter()
                .all(|b| b.message_id.as_deref() == Some("m-many")),
            "stale finalized message blocks must be excluded when absent from transcript"
        );
    }

    #[test]
    fn dispatch_event_keeps_rendered_synced_when_host_action_rejected() {
        let mut mgr = IuiManager::new();
        let src = ":::ui id=\"rej\" title=\"Test\"\n---js\nconst [count, setCount] = useState(1);\nfunction bad() { setCount(count + 1); openFile(\"https://evil.example/secret\"); }\nfunction bumpAndRespond() { setCount(count + 1); respondToCard(\"unknown-card\", \"confirm\"); }\n---\n<Card title=\"Test\">\n  <Metric label=\"Count\" value={count} />\n  <Button label=\"Bad\" onClick={bad} />\n  <Button label=\"Respond\" onClick={bumpAndRespond} />\n</Card>\n:::";
        assert!(mgr.sync_finalized_message("sess-1", "m-rej", src));

        // 1. Disallowed URI is rejected cleanly and rendered stays in sync with runtime state.
        let err = mgr
            .dispatch_event("msg:m-rej:b0", "bad", None)
            .expect_err("non-epsilon URI must be rejected");
        assert!(
            err.contains("blocked IUI host action") || err.contains("IUI handler 'bad' failed"),
            "unexpected err: {err}"
        );
        let transcript = vec![finalized_turn("m-rej", src)];
        let view0 = mgr.view_for_session(Some("sess-1"), &transcript);
        let expected0 = view0.blocks[0].state_snapshot.get("count").cloned();
        assert_eq!(expected0, Some(IuiValue::number(1.0).unwrap()));

        // 2. State mutation alongside a host action that `UiModel` later rejects still refreshes rendered.
        let actions = mgr
            .dispatch_event("msg:m-rej:b0", "bumpAndRespond", None)
            .expect("syntactically valid host action returns to model for fail-closed check");
        assert!(actions.iter().any(
            |a| matches!(a, HostAction::RespondToCard { card_id, .. } if card_id == "unknown-card")
        ));
        let view1 = mgr.view_for_session(Some("sess-1"), &transcript);
        assert_eq!(
            view1.blocks[0].state_snapshot.get("count"),
            Some(&IuiValue::number(2.0).unwrap())
        );
        let rendered_json = serde_json::to_string(&view1.blocks[0].rendered).unwrap();
        assert!(
            rendered_json.contains("2"),
            "rendered tree must reflect updated state: {rendered_json}"
        );
        assert!(
            view1.blocks[0].fallback_markdown.contains("2"),
            "fallback markdown must reflect updated state: {}",
            view1.blocks[0].fallback_markdown
        );
    }
}
