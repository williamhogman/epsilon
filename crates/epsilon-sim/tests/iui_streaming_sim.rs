//! Deterministic simulation, streaming chunk-fuzz, replay, fail-closed security,
//! and canonical signing test suite for `epsilon-iui` (`CardKind::Interactive` `0x09`;
//! ADR 0026 + ADR 0011 + `PR-01` + `PR-02` + `PR-08`).
//!
//! Strictly deterministic: zero `HashMap`/`HashSet`, zero wall-clock reads,
//! zero `thread_rng` / `rand::rng`. Every seeded fuzz test prints its seed on failure.

use std::collections::BTreeMap;

use epsilon_core::bus::{SignatureSigner, SignatureVerifier};
use epsilon_iui::{
    DEFAULT_HTML_SANDBOX_ATTR, DEFAULT_HTML_SANDBOX_OPT_IN_LABEL, DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_NODES, FORBIDDEN_IDENTIFIERS, HostAction, HostBridgeError, HostBridgeValidator,
    HtmlSandboxBlock, IuiBlock, IuiLimits, IuiNode, IuiNodeId, IuiPropValue, IuiRuntime, IuiTree,
    IuiUiBlock, IuiValue, MAX_CLIPBOARD_BYTES, MAX_PENDING_TAG_BYTES, MAX_PREFILL_PROMPT_BYTES,
    MAX_SOURCE_IUI_BYTES, PrimitiveKind, RenderedIuiBlock, RenderedIuiNode, RenderedPropValue,
    RuntimeError, RuntimeLimits, StateSlotKey, StreamingIuiParser, build_interactive_card,
    eval_expr, generate_fallback_markdown, infer_interactive_tier, is_forbidden_identifier,
    parse_iui_oneshot, parse_iui_oneshot_with_limits,
};
use epsilon_proto::card::{
    MAX_CARD_BODY_BYTES, MAX_CARD_DATA_JSON_BYTES, MAX_CARD_INTERACTIVE_SOURCE_BYTES,
};
use epsilon_proto::{
    AlertSeverity, CardChoice, CardKind, CoreTool, EntryId, PeerId, ReviewOutcome, SessionId,
};
use epsilon_sim::{FakeEd25519Signer, FakeEd25519Verifier};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde_json::json;

// ============================================================================
// Helpers
// ============================================================================

/// Rich multi-block document exercising Markdown, Rust generics, code fences,
/// reactive `:::ui` with `---js ... ---`, bare `---` dividers, nested primitives,
/// multi-byte UTF-8 emojis & CJK, `:::ui html`, and malformed tags.
fn rich_multi_block_document() -> &'static str {
    concat!(
        "# Deployment Overview 🚀\n\n",
        "Rust types stay untouched: `Pin<Box<dyn Future<Output = Result<Vec<Row>, Error>>>>` and ",
        "BTreeMap<K, Vec<V>> plus multilingual text: 日本語テスト / 交互式界面 / 한국어 🧪.\n\n",
        "```tsx\n",
        ":::ui title=\"Inside TSX Fence\"\n",
        "<Button label=\"Never Parsed\" />\n",
        ":::\n",
        "```\n\n",
        "~~~md\n",
        ":::ui html title=\"Inside Tilde Fence\"\n",
        "<div class=\"fake\">Still markdown</div>\n",
        ":::\n",
        "~~~\n\n",
        ":::ui id=\"dash\" title=\"Cluster Tuner 🔥\"\n",
        "---js\n",
        "const [threshold, setThreshold] = useState(40);\n",
        "const [enabled, setEnabled] = useState(true);\n",
        "const [region, setRegion] = useState(\"us-east\");\n",
        "const items = [\n",
        "  { name: \"alpha\", score: 85 },\n",
        "  { name: \"beta\", score: 30 },\n",
        "  { name: \"gamma\", score: 95 },\n",
        "  { name: \"delta\", score: 50 }\n",
        "];\n",
        "const passing = items.filter(x => x.score >= threshold).sort((a, b) => b.score - a.score);\n",
        "const labels = passing.map(x => `${x.name}:${x.score}`);\n",
        "const summary = enabled ? `Active (${passing.length})` : \"Paused\";\n",
        "function bump(delta) {\n",
        "  setThreshold(threshold + delta);\n",
        "}\n",
        "---\n",
        "<Card title=\"Live Controls ✅\">\n",
        "  <Stack gap=\"sm\">\n",
        "    <Row align=\"center\">\n",
        "      <Metric label=\"Threshold\" value={threshold} trend=\"up\" />\n",
        "      <Badge variant=\"info\" label={summary} />\n",
        "    </Row>\n",
        "    <Slider key=\"thresh-slider\" min={0} max={100} step={5} value={threshold} onChange={(v) => setThreshold(v)} />\n",
        "    <Checkbox key=\"enable-box\" label=\"Enabled\" checked={enabled} onChange={(v) => setEnabled(v)} />\n",
        "    <Toggle key=\"enable-toggle\" label=\"Active\" checked={enabled} onChange={(v) => setEnabled(v)} />\n",
        "    <Button label=\"+10\" onClick={() => bump(10)} />\n",
        "  </Stack>\n",
        "---\n",
        "  <Grid columns={2} gap=\"md\">\n",
        "    <Table compact={true} rows={passing} />\n",
        "    <Chart type=\"bar\" data={passing} />\n",
        "  </Grid>\n",
        "  <Text>Region: {region} — 日本語 &amp; 🚀 ({labels.length})</Text>\n",
        "  <FileChip uri=\"epsilon://ws/crates/epsilon-iui/src/parser.rs#L1-L25\" label=\"parser.rs\" />\n",
        "  <script>alert(1)</script>\n",
        "  <Box style=\"color:red\" />\n",
        "</Card>\n",
        ":::\n\n",
        ":::ui html title=\"Topology Preview\"\n",
        "<svg viewBox=\"0 0 100 40\"><text x=\"4\" y=\"20\">日本語 🚀</text></svg>\n",
        ":::\n\n",
        "Trailing Markdown with Option<Result<Vec<u8>, String>> ✅.\n"
    )
}

fn feed_bytes_with_schedule(input: &str, chunk_sizes: &[usize]) -> IuiTree {
    let bytes = input.as_bytes();
    let mut parser = StreamingIuiParser::new();
    let mut offset = 0usize;
    let mut idx = 0usize;
    while offset < bytes.len() {
        let size = chunk_sizes[idx % chunk_sizes.len()].max(1);
        let end = (offset + size).min(bytes.len());
        parser.push_bytes(&bytes[offset..end]);
        offset = end;
        idx += 1;
    }
    parser.finish()
}

fn feed_str_with_rng(input: &str, seed: u64, max_chars_per_chunk: usize) -> IuiTree {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut parser = StreamingIuiParser::new();
    let mut i = 0usize;
    while i < chars.len() {
        let step = rng.random_range(1..=max_chars_per_chunk);
        let start_byte = chars[i].0;
        let next_i = (i + step).min(chars.len());
        let end_byte = if next_i < chars.len() {
            chars[next_i].0
        } else {
            input.len()
        };
        parser.push_str(&input[start_byte..end_byte]);
        i = next_i;
    }
    parser.finish()
}

fn feed_bytes_with_rng(input: &str, seed: u64, max_bytes_per_chunk: usize) -> IuiTree {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let bytes = input.as_bytes();
    let mut parser = StreamingIuiParser::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let step = rng.random_range(1..=max_bytes_per_chunk);
        let end = (offset + step).min(bytes.len());
        parser.push_bytes(&bytes[offset..end]);
        offset = end;
    }
    parser.finish()
}

fn collect_all_text_fragments(tree: &IuiTree) -> Vec<String> {
    fn walk_nodes(nodes: &[IuiNode], out: &mut Vec<String>) {
        for node in nodes {
            match node {
                IuiNode::Text { text, .. } => out.push(text.clone()),
                IuiNode::ExprText { expr, .. } => out.push(format!("{{{expr}}}")),
                IuiNode::EscapedMarkdown { markdown, .. } => out.push(markdown.clone()),
                IuiNode::Element { children, .. } => walk_nodes(children, out),
            }
        }
    }

    let mut out = Vec::new();
    for block in &tree.blocks {
        match block {
            IuiBlock::Markdown(md) => out.push(md.clone()),
            IuiBlock::DegradedMarkdown { markdown, .. } => out.push(markdown.clone()),
            IuiBlock::Ui(ui) => walk_nodes(&ui.nodes, &mut out),
            IuiBlock::HtmlSandbox(hb) => out.push(hb.html.clone()),
        }
    }
    out
}

fn find_first_element_id(tree: &IuiTree, target_kind: PrimitiveKind) -> Option<IuiNodeId> {
    fn walk(nodes: &[IuiNode], target: PrimitiveKind) -> Option<IuiNodeId> {
        for node in nodes {
            if let IuiNode::Element {
                id, kind, children, ..
            } = node
            {
                if *kind == target {
                    return Some(*id);
                }
                if let Some(found) = walk(children, target) {
                    return Some(found);
                }
            }
        }
        None
    }

    for block in &tree.blocks {
        if let IuiBlock::Ui(ui) = block
            && let Some(found) = walk(&ui.nodes, target_kind)
        {
            return Some(found);
        }
    }
    None
}

fn collect_rendered_strings(tree: &epsilon_iui::RenderedIuiTree) -> Vec<String> {
    fn walk(nodes: &[RenderedIuiNode], out: &mut Vec<String>) {
        for node in nodes {
            match node {
                RenderedIuiNode::Text { text, .. } => out.push(text.clone()),
                RenderedIuiNode::EscapedMarkdown { markdown, .. } => out.push(markdown.clone()),
                RenderedIuiNode::Element {
                    props, children, ..
                } => {
                    for val in props.values() {
                        match val {
                            RenderedPropValue::Value(v) => out.push(v.to_display_string()),
                            RenderedPropValue::Action(a) => out.push(a.clone()),
                        }
                    }
                    walk(children, out);
                }
            }
        }
    }

    let mut out = Vec::new();
    for block in &tree.blocks {
        match block {
            RenderedIuiBlock::Markdown(md) => out.push(md.clone()),
            RenderedIuiBlock::DegradedMarkdown { markdown, .. } => out.push(markdown.clone()),
            RenderedIuiBlock::HtmlSandbox(hb) => out.push(hb.html.clone()),
            RenderedIuiBlock::Ui(ui) => walk(&ui.nodes, &mut out),
        }
    }
    out
}

fn canonical_bytes_of(card: &CardKind) -> Vec<u8> {
    let mut buf = Vec::new();
    card.write_canonical_into(&mut buf);
    buf
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(1);
            write_len_prefixed_str(buf, s);
        }
        None => buf.push(0),
    }
}

// ============================================================================
// 1. Token-by-token, Byte-by-byte, and Seeded Random Chunk-Fuzz Equivalence
// ============================================================================

#[test]
fn sim_1_streaming_chunk_equivalence_byte_char_token_and_seeded_fuzz() {
    let doc = rich_multi_block_document();
    let oneshot = parse_iui_oneshot(doc);
    let oneshot_json = serde_json::to_string(&oneshot).expect("serialize oneshot IuiTree");

    assert!(oneshot.sealed);
    let ui_block = oneshot
        .blocks
        .iter()
        .find_map(|b| match b {
            IuiBlock::Ui(ui) => Some(ui),
            _ => None,
        })
        .expect("rich document must contain a Ui block");
    assert_eq!(ui_block.states.len(), 3, "expected 3 useState decls");
    assert_eq!(ui_block.derived.len(), 4, "expected 4 derived decls");
    assert_eq!(ui_block.handlers.len(), 1, "expected 1 handler decl");
    assert!(
        !oneshot.diagnostics.is_empty(),
        "malformed tags in rich document must produce diagnostics"
    );
    assert!(
        find_first_element_id(&oneshot, PrimitiveKind::Divider).is_some(),
        "bare `---` inside rich document must emit a Divider node"
    );
    assert!(
        oneshot
            .blocks
            .iter()
            .any(|b| matches!(b, IuiBlock::HtmlSandbox(_))),
        "rich document must contain an HtmlSandbox block"
    );

    // 1a. Byte-by-byte (`push_bytes(&[b])`) — splits multi-byte UTF-8 emojis & CJK across calls.
    let byte_by_byte = feed_bytes_with_schedule(doc, &[1]);
    let byte_json = serde_json::to_string(&byte_by_byte).expect("serialize byte-by-byte IuiTree");
    assert_eq!(
        byte_json, oneshot_json,
        "byte-by-byte streaming MUST equal oneshot byte-for-byte"
    );
    assert_eq!(byte_by_byte, oneshot);

    // 1b. Char-by-char (`push_str` with single scalar values).
    let mut char_parser = StreamingIuiParser::new();
    let mut char_buf = [0u8; 4];
    for ch in doc.chars() {
        char_parser.push_str(ch.encode_utf8(&mut char_buf));
    }
    let char_by_char = char_parser.finish();
    assert_eq!(
        serde_json::to_string(&char_by_char).expect("serialize char-by-char"),
        oneshot_json,
        "char-by-char streaming MUST equal oneshot"
    );

    // 1c. Token-sized chunks (whitespace-delimited tokens + prime byte chunk schedules).
    let mut token_parser = StreamingIuiParser::new();
    for token in
        doc.split_inclusive(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '{' | '}'))
    {
        token_parser.push_str(token);
    }
    let token_tree = token_parser.finish();
    assert_eq!(
        serde_json::to_string(&token_tree).expect("serialize token-chunked"),
        oneshot_json,
        "token-by-token streaming MUST equal oneshot"
    );

    for schedule in [
        &[2usize][..],
        &[3][..],
        &[5, 7, 2, 11][..],
        &[13, 1, 37, 4][..],
        &[64, 3, 19][..],
    ] {
        let scheduled = feed_bytes_with_schedule(doc, schedule);
        assert_eq!(
            serde_json::to_string(&scheduled).expect("serialize scheduled"),
            oneshot_json,
            "byte schedule {schedule:?} MUST equal oneshot"
        );
    }

    // 1d. 64 deterministic seeded ChaCha8Rng random chunk schedules (32 byte-level + 32 char-level).
    for idx in 0..32u64 {
        let byte_seed = 0x1010_0000_u64.wrapping_add(idx.wrapping_mul(7919));
        let max_bytes = ((idx as usize) % 29) + 2;
        let streamed_bytes = feed_bytes_with_rng(doc, byte_seed, max_bytes);
        let streamed_bytes_json =
            serde_json::to_string(&streamed_bytes).expect("serialize random byte-chunked");
        assert_eq!(
            streamed_bytes_json, oneshot_json,
            "random byte-chunk schedule diverged from oneshot (seed={byte_seed}, max_bytes={max_bytes})"
        );

        let str_seed = 0x2020_0000_u64.wrapping_add(idx.wrapping_mul(6271));
        let max_chars = ((idx as usize) % 23) + 2;
        let streamed_str = feed_str_with_rng(doc, str_seed, max_chars);
        let streamed_str_json =
            serde_json::to_string(&streamed_str).expect("serialize random str-chunked");
        assert_eq!(
            streamed_str_json, oneshot_json,
            "random str-chunk schedule diverged from oneshot (seed={str_seed}, max_chars={max_chars})"
        );
    }

    // 1e. Also verify byte-by-byte and seeded chunk equivalence on multi-byte UTF-8 props/JS
    //     and truncated EOF inputs.
    let extra_docs = [
        concat!(
            ":::ui id=\"utf8-🔥\" title=\"日本語タイトル 🚀\"\n",
            "---js\n",
            "const [msg, setMsg] = useState(\"交互式界面 ✅\");\n",
            "---\n",
            "<Badge key=\"键-🚀\" label={msg} />\n",
            "<Text>한국어 &amp; 日本語: {msg}</Text>\n",
            ":::\n"
        ),
        ":::ui id=\"trunc\"\n<Card><Slider min={0} max={10",
    ];
    for (doc_idx, extra) in extra_docs.iter().enumerate() {
        let expected_json = serde_json::to_string(&parse_iui_oneshot(extra)).unwrap();
        let bytes_json = serde_json::to_string(&feed_bytes_with_schedule(extra, &[1])).unwrap();
        assert_eq!(
            bytes_json, expected_json,
            "extra doc {doc_idx} byte-by-byte diverged from oneshot"
        );
        let seed = 0x3030_0000_u64 + (doc_idx as u64) * 101;
        let rng_json = serde_json::to_string(&feed_bytes_with_rng(extra, seed, 5)).unwrap();
        assert_eq!(
            rng_json, expected_json,
            "extra doc {doc_idx} random byte schedule diverged (seed={seed})"
        );
    }
}

// ============================================================================
// 2. Anti-Flicker Pending Buffer Invariants & MAX_PENDING_TAG_BYTES Fail-Closed
// ============================================================================

#[test]
fn sim_2_anti_flicker_pending_buffers_stable_node_ids_and_16kib_cap() {
    assert_eq!(MAX_PENDING_TAG_BYTES, 16 * 1024);

    // 2a. Stream `<Slider min={0} max={100} value={threshold} />` mid-tag and assert
    //     `snapshot()` NEVER leaks raw `<Slid` / `<Slider` before `/>` arrives.
    let mut parser = StreamingIuiParser::new();
    parser.push_str(
        ":::ui id=\"af\"\n---js\nconst [threshold, setThreshold] = useState(50);\nconst [count, setCount] = useState(3);\n---\n<Card>\n  ",
    );

    let partial_slider_steps = [
        "<",
        "Sl",
        "id",
        "er",
        " min=",
        "{0}",
        " max={100}",
        " value={thre",
        "shold} ",
        "/",
    ];
    for (step_idx, frag) in partial_slider_steps.iter().enumerate() {
        parser.push_str(frag);
        let snap = parser.snapshot();
        assert!(!snap.sealed);
        let texts = collect_all_text_fragments(&snap);
        for t in &texts {
            assert!(
                !t.contains("<Sl") && !t.contains("<Slider") && !t.contains("min={0}"),
                "anti-flicker violation at slider step {step_idx} ('{frag}'): leaked '{t}'"
            );
        }
        assert!(
            find_first_element_id(&snap, PrimitiveKind::Slider).is_none(),
            "incomplete Slider tag must not be emitted before closing '>' (step {step_idx})"
        );
    }

    // Complete the Slider tag with `>`.
    parser.push_str(">\n  ");
    let snap_after_slider = parser.snapshot();
    let slider_id = find_first_element_id(&snap_after_slider, PrimitiveKind::Slider)
        .expect("Slider node must appear once `/>` completes");

    // 2b. Stream `{count + ` incomplete expression and verify NO raw `{count +` leaks!
    parser.push_str("<Text>Total: ");
    for (step_idx, frag) in ["{", "cou", "nt", " + ", "1"].iter().enumerate() {
        parser.push_str(frag);
        let snap = parser.snapshot();
        let texts = collect_all_text_fragments(&snap);
        for t in &texts {
            assert!(
                !t.contains("{cou") && !t.contains("{count") && !t.contains("count +"),
                "anti-flicker violation at expr step {step_idx} ('{frag}'): leaked '{t}'"
            );
        }
        // Slider FNV-1a IuiNodeId must stay 100% identical across incomplete sibling snapshots.
        assert_eq!(
            find_first_element_id(&snap, PrimitiveKind::Slider),
            Some(slider_id),
            "Slider FNV-1a IuiNodeId changed during sibling expr step {step_idx}"
        );
    }

    // Complete the expression and stream several more siblings + EOF seal.
    let trailing_chunks = [
        "}</Text>\n",
        "  <Metric label=\"A\" value={threshold} />\n",
        "  <Badge variant=\"success\" label=\"Stable\" />\n",
        "  <Divider />\n",
        "</Card>\n",
        ":::\n",
        "Done streaming.\n",
    ];
    for (idx, chunk) in trailing_chunks.iter().enumerate() {
        parser.push_str(chunk);
        let snap = parser.snapshot();
        assert_eq!(
            find_first_element_id(&snap, PrimitiveKind::Slider),
            Some(slider_id),
            "Slider FNV-1a IuiNodeId drifted at trailing chunk {idx}"
        );
    }

    let sealed = parser.finish();
    assert!(sealed.sealed);
    assert_eq!(
        find_first_element_id(&sealed, PrimitiveKind::Slider),
        Some(slider_id),
        "Slider FNV-1a IuiNodeId MUST remain identical after EOF seal"
    );

    // 2c. Unclosed tag & unclosed expr exceeding MAX_PENDING_TAG_BYTES (16 KiB) fail closed
    //     with `PENDING_TAG_OVERFLOW` diagnostic and `EscapedMarkdown`, zero panic.
    let oversized_payload = "x".repeat(MAX_PENDING_TAG_BYTES + 256);
    for (case_name, huge_doc) in [
        (
            "pending_tag",
            format!(":::ui id=\"huge-tag\"\n<Slider label=\"{oversized_payload}\n:::\n"),
        ),
        (
            "pending_expr",
            format!(":::ui id=\"huge-expr\"\n<Text>{{{oversized_payload}\n:::\n"),
        ),
    ] {
        let mut huge_parser = StreamingIuiParser::new();
        for chunk in huge_doc.as_bytes().chunks(512) {
            huge_parser.push_bytes(chunk);
            let _ = huge_parser.snapshot();
        }
        let huge_tree = huge_parser.finish();
        assert!(huge_tree.sealed);
        assert!(
            huge_tree
                .diagnostics
                .iter()
                .any(|d| d.code == "PENDING_TAG_OVERFLOW"),
            "{case_name}: expected PENDING_TAG_OVERFLOW diagnostic, got: {:?}",
            huge_tree.diagnostics
        );

        fn has_escaped(nodes: &[IuiNode]) -> bool {
            nodes.iter().any(|n| match n {
                IuiNode::EscapedMarkdown { .. } => true,
                IuiNode::Element { children, .. } => has_escaped(children),
                _ => false,
            })
        }
        let degraded_escaped = huge_tree.blocks.iter().any(|b| match b {
            IuiBlock::Ui(ui) => has_escaped(&ui.nodes),
            _ => false,
        });
        assert!(
            degraded_escaped,
            "{case_name}: exceeding MAX_PENDING_TAG_BYTES must emit EscapedMarkdown"
        );
    }
}

// ============================================================================
// 3. Mid-Stream `user_dirty` Slider / Checkbox / Toggle State Preservation
// ============================================================================

#[test]
fn sim_3_mid_stream_user_dirty_controls_never_snap_back() {
    let mut parser = StreamingIuiParser::new();
    let mut runtime = IuiRuntime::new();

    // First half of a `:::ui` dashboard with Slider, Checkbox, Toggle, and a clean slot.
    let initial_prefix = concat!(
        ":::ui id=\"live-dash\" title=\"Autoscale Dashboard\"\n",
        "---js\n",
        "const [threshold, setThreshold] = useState(25);\n",
        "const [enabled, setEnabled] = useState(false);\n",
        "const [darkMode, setDarkMode] = useState(false);\n",
        "const [autoScale, setAutoScale] = useState(10);\n",
        "const status = enabled ? `ON@${threshold}` : \"OFF\";\n",
        "---\n",
        "<Card title=\"Controls\">\n",
        "  <Slider key=\"s1\" min={0} max={100} value={threshold} onChange={(v) => setThreshold(v)} />\n",
        "  <Checkbox key=\"c1\" label=\"Enabled\" checked={enabled} onChange={(v) => setEnabled(v)} />\n",
        "  <Toggle key=\"t1\" label=\"Dark\" checked={darkMode} onChange={(v) => setDarkMode(v)} />\n"
    );
    parser.push_str(initial_prefix);

    let mid_snap = parser.snapshot();
    assert!(!mid_snap.sealed);
    let init_diags = runtime.sync_from_tree(&mid_snap);
    assert!(
        init_diags.is_empty(),
        "unexpected sync diags: {init_diags:?}"
    );

    let threshold_slot = StateSlotKey::new("live-dash", "threshold");
    let enabled_slot = StateSlotKey::new("live-dash", "enabled");
    let dark_slot = StateSlotKey::new("live-dash", "darkMode");
    let clean_slot = StateSlotKey::new("live-dash", "autoScale");

    // Verify clean initial values before user interaction.
    assert_eq!(
        runtime.get_state(&threshold_slot).expect("threshold").value,
        IuiValue::number(25.0).unwrap()
    );
    assert!(!runtime.get_state(&threshold_slot).unwrap().user_dirty);
    assert_eq!(
        runtime.get_state(&enabled_slot).expect("enabled").value,
        IuiValue::Bool(false)
    );
    assert!(!runtime.get_state(&enabled_slot).unwrap().user_dirty);

    // User drags slider to 82 via `dispatch_event`, checks checkbox via `dispatch_event`,
    // and flips toggle via `set_user_state`.
    runtime
        .dispatch_event("live-dash", "setThreshold(82)", None)
        .expect("slider dispatch_event");
    runtime
        .dispatch_event("live-dash", "setEnabled(true)", None)
        .expect("checkbox dispatch_event");
    runtime
        .set_user_state(dark_slot.clone(), IuiValue::Bool(true))
        .expect("toggle set_user_state");

    assert!(runtime.get_state(&threshold_slot).unwrap().user_dirty);
    assert!(runtime.get_state(&enabled_slot).unwrap().user_dirty);
    assert!(runtime.get_state(&dark_slot).unwrap().user_dirty);
    assert!(!runtime.get_state(&clean_slot).unwrap().user_dirty);

    // Continue streaming 12+ more chunks, syncing and rendering after EVERY SINGLE CHUNK.
    let remaining_chunks = [
        "  <Metric label=\"Threshold\" value={threshold} />\n",
        "  <Metric label=\"Status\" value={status} />\n",
        "  <Badge variant=\"info\" label={status} />\n",
        "---\n",
        "  <Table compact={true} ",
        "rows={[{\"k\":\"t\",\"v\":threshold},{\"k\":\"s\",\"v\":autoScale}]} />\n",
        "  <Chart type=\"line\" ",
        "data={[10, 25, threshold, 95]} />\n",
        "  <Text>Live reading: {threshold} / ",
        "{enabled ? \"yes\" : \"no\"} / {darkMode ? \"dark\" : \"light\"}</Text>\n",
        "</Card>\n",
        ":::\n",
        "\nStreaming complete with summary paragraph.\n",
    ];
    assert!(remaining_chunks.len() >= 12);

    for (idx, chunk) in remaining_chunks.iter().enumerate() {
        parser.push_str(chunk);
        let snap = parser.snapshot();
        let sync_diags = runtime.sync_from_tree(&snap);
        assert!(
            sync_diags.is_empty(),
            "chunk {idx} produced sync diagnostics: {sync_diags:?}"
        );
        let rendered = runtime.render(&snap);
        assert!(
            rendered.diagnostics.is_empty(),
            "chunk {idx} produced render diagnostics: {:?}",
            rendered.diagnostics
        );

        // Assert ALL user-dirty slots strictly preserved on every chunk!
        let th = runtime.get_state(&threshold_slot).expect("threshold slot");
        assert_eq!(
            th.value,
            IuiValue::number(82.0).unwrap(),
            "threshold snapped back on chunk {idx}"
        );
        assert!(th.user_dirty, "threshold lost user_dirty on chunk {idx}");

        let en = runtime.get_state(&enabled_slot).expect("enabled slot");
        assert_eq!(
            en.value,
            IuiValue::Bool(true),
            "enabled snapped back on chunk {idx}"
        );
        assert!(en.user_dirty, "enabled lost user_dirty on chunk {idx}");

        let dm = runtime.get_state(&dark_slot).expect("darkMode slot");
        assert_eq!(
            dm.value,
            IuiValue::Bool(true),
            "darkMode snapped back on chunk {idx}"
        );
        assert!(dm.user_dirty, "darkMode lost user_dirty on chunk {idx}");

        // Clean slot stays un-dirty.
        assert!(!runtime.get_state(&clean_slot).unwrap().user_dirty);

        // Verify derived status reflects dirty user state on every chunk.
        let RenderedIuiBlock::Ui(ui_rendered) = &rendered.blocks[0] else {
            panic!("expected RenderedIuiBlock::Ui on chunk {idx}");
        };
        assert_eq!(
            ui_rendered.derived_values.get("status"),
            Some(&IuiValue::String("ON@82".to_string())),
            "derived value did not reflect dirty state on chunk {idx}"
        );
    }

    // Seal at EOF and re-verify preservation.
    let final_tree = parser.finish();
    assert!(final_tree.sealed);
    runtime.sync_from_tree(&final_tree);
    let final_rendered = runtime.render(&final_tree);
    assert_eq!(
        runtime.get_state(&threshold_slot).unwrap().value,
        IuiValue::number(82.0).unwrap()
    );
    assert!(runtime.get_state(&threshold_slot).unwrap().user_dirty);
    assert_eq!(
        runtime.get_state(&enabled_slot).unwrap().value,
        IuiValue::Bool(true)
    );
    assert!(runtime.get_state(&enabled_slot).unwrap().user_dirty);
    assert_eq!(
        runtime.get_state(&dark_slot).unwrap().value,
        IuiValue::Bool(true)
    );
    assert!(runtime.get_state(&dark_slot).unwrap().user_dirty);
    let rendered_strings = collect_rendered_strings(&final_rendered);
    assert!(
        rendered_strings.iter().any(|s| s.contains("ON@82")),
        "final render must reflect dirty derived output"
    );

    // Non-dirty slot (`autoScale`) picks up updated initial value while dirty slots stay pinned!
    let updated_initial_tree = parse_iui_oneshot(concat!(
        ":::ui id=\"live-dash\" title=\"Autoscale Dashboard\"\n",
        "---js\n",
        "const [threshold, setThreshold] = useState(15);\n",
        "const [enabled, setEnabled] = useState(false);\n",
        "const [darkMode, setDarkMode] = useState(false);\n",
        "const [autoScale, setAutoScale] = useState(42);\n",
        "---\n",
        "<Metric label=\"Scale\" value={autoScale} />\n",
        ":::\n"
    ));
    runtime.sync_from_tree(&updated_initial_tree);

    assert_eq!(
        runtime.get_state(&threshold_slot).unwrap().value,
        IuiValue::number(82.0).unwrap(),
        "dirty threshold must ignore changed initial value"
    );
    assert!(runtime.get_state(&threshold_slot).unwrap().user_dirty);
    assert_eq!(
        runtime.get_state(&enabled_slot).unwrap().value,
        IuiValue::Bool(true),
        "dirty enabled must ignore changed initial value"
    );
    assert_eq!(
        runtime.get_state(&clean_slot).unwrap().value,
        IuiValue::number(42.0).unwrap(),
        "non-dirty slot must adopt updated initial value"
    );
    assert!(!runtime.get_state(&clean_slot).unwrap().user_dirty);
}

// ============================================================================
// 4. Deterministic Double-Run Replay (`PR-01`)
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
struct ReplayArtifacts {
    iui_tree_json: String,
    rendered_tree_json: String,
    state_snapshot_json: String,
    card_json: String,
    canonical_bytes: Vec<u8>,
}

fn run_full_iui_simulation_pipeline(seed: u64) -> ReplayArtifacts {
    let source = concat!(
        ":::ui id=\"replay-card\" title=\"Latency Explorer\"\n",
        "---js\n",
        "const [minMs, setMinMs] = useState(50);\n",
        "const [onlyErrors, setOnlyErrors] = useState(false);\n",
        "const raw = [\n",
        "  { ep: \"/health\", ms: 12, err: false },\n",
        "  { ep: \"/query\", ms: 145, err: true },\n",
        "  { ep: \"/sync\", ms: 88, err: false },\n",
        "  { ep: \"/card\", ms: 210, err: true },\n",
        "  { ep: \"/ping\", ms: 65, err: false }\n",
        "];\n",
        "const filtered = raw\n",
        "  .filter(r => r.ms >= minMs && (!onlyErrors || r.err))\n",
        "  .sort((a, b) => b.ms - a.ms);\n",
        "const labels = filtered.map(r => `${r.ep}(${r.ms}ms)`);\n",
        "const count = filtered.length;\n",
        "function tighten(step) {\n",
        "  setMinMs(minMs + step);\n",
        "  setOnlyErrors(true);\n",
        "}\n",
        "---\n",
        "<Card title=\"Slow Endpoints\">\n",
        "  <Row>\n",
        "    <Metric label=\"Matches\" value={count} />\n",
        "    <Metric label=\"Min ms\" value={minMs} />\n",
        "  </Row>\n",
        "  <Slider min={0} max={300} value={minMs} onChange={(v) => setMinMs(v)} />\n",
        "  <Checkbox label=\"Only Errors\" checked={onlyErrors} onChange={(v) => setOnlyErrors(v)} />\n",
        "  <Table rows={filtered} />\n",
        "  <Text>{labels.join(\", \")}</Text>\n",
        "  <Button label=\"Tighten\" onClick={() => tighten(30)} />\n",
        "</Card>\n",
        ":::\n"
    );

    let tree = feed_bytes_with_rng(source, seed, 11);
    let mut rt = IuiRuntime::new();
    let sync_diags = rt.sync_from_tree(&tree);
    assert!(sync_diags.is_empty(), "sync diags: {sync_diags:?}");

    // Dispatch interactive events: named handler + updater callback.
    rt.dispatch_event("replay-card", "tighten(30)", None)
        .expect("dispatch tighten(30)");
    rt.dispatch_event("replay-card", "setMinMs(m => m + 20)", None)
        .expect("dispatch updater callback");

    let rendered = rt.render(&tree);
    assert!(
        rendered.diagnostics.is_empty(),
        "render diags: {:?}",
        rendered.diagnostics
    );

    // Verify derived `.filter`/`.sort`/`.map` results: minMs = 50+30+20 = 100, onlyErrors = true
    // -> matches `/card(210ms)` and `/query(145ms)` in descending ms order.
    let RenderedIuiBlock::Ui(ui) = &rendered.blocks[0] else {
        panic!("expected Ui block");
    };
    assert_eq!(
        ui.derived_values.get("count"),
        Some(&IuiValue::number(2.0).unwrap())
    );
    assert_eq!(
        ui.derived_values.get("labels"),
        Some(&IuiValue::Array(vec![
            IuiValue::String("/card(210ms)".to_string()),
            IuiValue::String("/query(145ms)".to_string()),
        ]))
    );

    let state_snapshot = rt.snapshot_state_json();

    // Also confirm snapshot -> restore into fresh runtime reproduces identical render!
    let mut restored_rt = IuiRuntime::new();
    restored_rt
        .restore_state_json(&state_snapshot)
        .expect("restore_state_json");
    restored_rt.sync_from_tree(&tree);
    let restored_rendered = restored_rt.render(&tree);
    assert_eq!(
        serde_json::to_string(&restored_rendered).unwrap(),
        serde_json::to_string(&rendered).unwrap(),
        "restored runtime render MUST be byte-identical to original"
    );

    let card = build_interactive_card(
        "Latency Explorer",
        source,
        Some(&rt),
        Some(SessionId::from("sess-replay-01")),
        Some(EntryId::from("entry-replay-01")),
    )
    .expect("build_interactive_card");

    let canonical_bytes = canonical_bytes_of(&card);
    assert_eq!(
        canonical_bytes[0], 0x09,
        "CardKind::Interactive canonical tag MUST be 0x09"
    );

    ReplayArtifacts {
        iui_tree_json: serde_json::to_string(&tree).expect("serialize IuiTree"),
        rendered_tree_json: serde_json::to_string(&rendered).expect("serialize RenderedIuiTree"),
        state_snapshot_json: serde_json::to_string(&state_snapshot)
            .expect("serialize state_snapshot"),
        card_json: serde_json::to_string(&card).expect("serialize CardKind::Interactive"),
        canonical_bytes,
    }
}

#[test]
fn sim_4_deterministic_double_run_replay_pr01() {
    let seed = 0xDEAD_BEEF_0026_u64;
    let run_a = run_full_iui_simulation_pipeline(seed);
    let run_b = run_full_iui_simulation_pipeline(seed);

    assert_eq!(
        run_a.iui_tree_json, run_b.iui_tree_json,
        "IuiTree JSON diverged across identical replay runs (seed={seed})"
    );
    assert_eq!(
        run_a.rendered_tree_json, run_b.rendered_tree_json,
        "RenderedIuiTree JSON diverged across identical replay runs (seed={seed})"
    );
    assert_eq!(
        run_a.state_snapshot_json, run_b.state_snapshot_json,
        "state_snapshot JSON diverged across identical replay runs (seed={seed})"
    );
    assert_eq!(
        run_a.card_json, run_b.card_json,
        "CardKind::Interactive JSON diverged across identical replay runs (seed={seed})"
    );
    assert_eq!(
        run_a.canonical_bytes, run_b.canonical_bytes,
        "canonical signing bytes diverged across identical replay runs (seed={seed})"
    );
    assert_eq!(run_a.canonical_bytes[0], 0x09);
}

// ============================================================================
// 5. Grammar Isolation & Escape Hatch
// ============================================================================

#[test]
fn sim_5_grammar_isolation_escape_hatch_and_all_25_primitives() {
    // 5a. Rust generics in Markdown pass through untouched with 0 diagnostics.
    let rust_md = concat!(
        "Signature: `Pin<Box<dyn Future<Output = Result<Vec<Row>, Error>>>>`\n",
        "Map: BTreeMap<K, Vec<V>> and Option<Result<Arc<Mutex<State>>, IoError>>\n",
        "Comparison: if x < 10 && y > 20 { emit(); }\n"
    );
    let rust_tree = parse_iui_oneshot(rust_md);
    assert!(
        rust_tree.diagnostics.is_empty(),
        "Rust generics caused unexpected diagnostics: {:?}",
        rust_tree.diagnostics
    );
    assert_eq!(
        rust_tree.blocks,
        vec![IuiBlock::Markdown(rust_md.to_string())]
    );

    // 5b. `:::ui` inside ```tsx and ~~~md fences is NEVER parsed as an IUI block.
    let fenced_md = concat!(
        "Before fence.\n",
        "```tsx\n",
        ":::ui title=\"Not UI 1\"\n",
        "<Slider min={0} max={100} />\n",
        ":::\n",
        "```\n",
        "Between fences.\n",
        "~~~md\n",
        ":::ui html title=\"Not UI 2\"\n",
        "<p>still code</p>\n",
        ":::\n",
        "~~~\n",
        "After fence.\n"
    );
    let fenced_tree = parse_iui_oneshot(fenced_md);
    assert!(fenced_tree.diagnostics.is_empty());
    assert!(
        fenced_tree
            .blocks
            .iter()
            .all(|b| matches!(b, IuiBlock::Markdown(_))),
        "fenced `:::ui` must remain plain Markdown, got: {:?}",
        fenced_tree.blocks
    );

    // 5c. Bare `---` outside `---js ... ---` inside `:::ui` emits `<Divider />`,
    //     while `---js ... ---` parses state, derived, and handlers.
    let divider_doc = concat!(
        ":::ui id=\"div-test\"\n",
        "---js\n",
        "const [n, setN] = useState(5);\n",
        "const doubled = n * 2;\n",
        "function inc() { setN(n + 1); }\n",
        "---\n",
        "<Text>Top</Text>\n",
        "---\n",
        "<Text>{doubled}</Text>\n",
        "---\n",
        "<Button label=\"+1\" onClick={inc} />\n",
        ":::\n"
    );
    let div_tree = parse_iui_oneshot(divider_doc);
    assert!(
        div_tree.diagnostics.is_empty(),
        "diags: {:?}",
        div_tree.diagnostics
    );
    let IuiBlock::Ui(ui) = &div_tree.blocks[0] else {
        panic!("expected Ui block");
    };
    assert_eq!(ui.states.len(), 1);
    assert_eq!(ui.derived.len(), 1);
    assert_eq!(ui.handlers.len(), 1);
    let divider_count = ui
        .nodes
        .iter()
        .filter(|n| {
            matches!(
                n,
                IuiNode::Element {
                    kind: PrimitiveKind::Divider,
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        divider_count, 2,
        "expected 2 bare `---` lines to emit 2 Divider elements"
    );

    // 5d. `:::ui html` emits HtmlSandbox with static-default sandbox="" and opt-in disabled.
    let html_doc =
        ":::ui html title=\"Diagram\"\n<svg><circle cx=\"5\" cy=\"5\" r=\"4\"/></svg>\n:::\n";
    let html_tree = parse_iui_oneshot(html_doc);
    assert!(html_tree.diagnostics.is_empty());
    let IuiBlock::HtmlSandbox(hb) = &html_tree.blocks[0] else {
        panic!("expected HtmlSandbox block");
    };
    assert_eq!(hb.sandbox_attr, DEFAULT_HTML_SANDBOX_ATTR);
    assert_eq!(hb.sandbox_attr, "");
    assert!(!hb.interactive_enabled);
    assert_eq!(
        hb.interactive_opt_in_label,
        DEFAULT_HTML_SANDBOX_OPT_IN_LABEL
    );
    assert_eq!(hb.interactive_opt_in_label, "Run Interactive Sandbox");
    assert_eq!(infer_interactive_tier(&html_tree), 3);
    assert!(
        generate_fallback_markdown(&html_tree, None).contains("[o] Open in Web/Desktop"),
        "Tier 3 fallback must include `[o] Open in Web/Desktop` cue"
    );

    // 5e. All 25 Phase-1 composable primitives parse with semantic defaults + Tier2Placeholder cue.
    assert_eq!(PrimitiveKind::COMPOSABLE_ALL.len(), 25);
    let mut all_src = String::from(":::ui id=\"all25\"\n");
    for &kind in PrimitiveKind::COMPOSABLE_ALL {
        all_src.push_str(&format!("<{} />\n", kind.as_tag_name()));
    }
    all_src.push_str(":::\n");

    let all_tree = parse_iui_oneshot(&all_src);
    assert!(all_tree.diagnostics.is_empty());
    let IuiBlock::Ui(all_ui) = &all_tree.blocks[0] else {
        panic!("expected Ui block");
    };
    assert_eq!(all_ui.nodes.len(), 25);
    for (node, &expected_kind) in all_ui
        .nodes
        .iter()
        .zip(PrimitiveKind::COMPOSABLE_ALL.iter())
    {
        let IuiNode::Element { kind, .. } = node else {
            panic!("expected Element for {expected_kind:?}");
        };
        assert_eq!(*kind, expected_kind);
        let eff = node.effective_props().expect("element has effective_props");
        assert!(
            !eff.is_empty(),
            "primitive {expected_kind:?} must have non-empty semantic default props"
        );
        assert_eq!(eff, expected_kind.default_props());
    }

    // Tier2Placeholder fallback cue & tier inference.
    let tier2_tree = IuiTree {
        blocks: vec![IuiBlock::Ui(IuiUiBlock {
            id: "tier2".to_string(),
            title: Some("Rich Canvas".to_string()),
            states: vec![],
            derived: vec![],
            handlers: vec![],
            nodes: vec![IuiNode::Element {
                id: IuiNodeId::from_fnv1a(&[b"tier2-node"]),
                kind: PrimitiveKind::Tier2Placeholder,
                key: None,
                props: BTreeMap::new(),
                children: vec![],
                auto_closed: false,
            }],
            closed: true,
            degraded: false,
        })],
        diagnostics: vec![],
        sealed: true,
        total_nodes: 1,
        source_bytes: 32,
    };
    assert_eq!(infer_interactive_tier(&tier2_tree), 2);
    let tier2_fallback = generate_fallback_markdown(&tier2_tree, None);
    assert!(
        tier2_fallback.contains("[o] Open in Web/Desktop"),
        "Tier2Placeholder fallback must include `[o] Open in Web/Desktop`, got: {tier2_fallback}"
    );
}

// ============================================================================
// 6. Malformed / Adversarial Input Fail-Closed Degradation & Host Bridge Security
// ============================================================================

#[test]
fn sim_6a_malformed_html_forbidden_props_and_parser_limits_fail_closed() {
    // 6a-1. Raw/unknown HTML tags & forbidden props degrade fail-closed to EscapedMarkdown.
    let hostile_doc = concat!(
        ":::ui id=\"hostile\"\n",
        "<script>alert(1)</script>\n",
        "<iframe src=\"https://evil.example\"></iframe>\n",
        "<div>raw div</div>\n",
        "<style>body{display:none}</style>\n",
        "<Box style=\"color:red\" />\n",
        "<Card dangerouslySetInnerHTML={{ __html: \"<b>pwn</b>\" }} />\n",
        "<Button onclick=\"evil()\" label=\"BadClick\" />\n",
        "<Image onload=\"evil()\" src=\"x\" />\n",
        "<Metric label=\"Safe\" value={7} />\n",
        ":::\n"
    );

    let tree = parse_iui_oneshot(hostile_doc);
    assert!(!tree.diagnostics.is_empty());

    let rt = IuiRuntime::new();
    let rendered = rt.render(&tree);
    let fallback = generate_fallback_markdown(&tree, Some(&rendered));

    // Zero raw `<script>`, `<iframe`, `<style>` tags in rendered output or fallback markdown!
    for s in collect_rendered_strings(&rendered) {
        assert!(
            !s.contains("<script>") && !s.contains("<iframe") && !s.contains("<style>"),
            "raw HTML leaked into rendered output: {s}"
        );
    }
    assert!(
        !fallback.contains("<script>")
            && !fallback.contains("<iframe")
            && !fallback.contains("<style>"),
        "raw HTML leaked into fallback markdown: {fallback}"
    );

    let IuiBlock::Ui(ui) = &tree.blocks[0] else {
        panic!("expected Ui block");
    };
    let escaped_count = ui
        .nodes
        .iter()
        .filter(|n| matches!(n, IuiNode::EscapedMarkdown { .. }))
        .count();
    assert!(
        escaped_count >= 5,
        "expected raw HTML tags & forbidden props to degrade to EscapedMarkdown, got {escaped_count}"
    );
    // Safe sibling Metric still renders cleanly!
    assert!(ui.nodes.iter().any(|n| {
        matches!(
            n,
            IuiNode::Element {
                kind: PrimitiveKind::Metric,
                ..
            }
        )
    }));

    // 6a-2. Exceeding MAX_DEPTH fails closed without panic.
    let mut deep_src = String::from(":::ui id=\"deep\"\n");
    for _ in 0..(DEFAULT_MAX_DEPTH + 10) {
        deep_src.push_str("<Box>");
    }
    deep_src.push_str("<Text>Leaf</Text>");
    for _ in 0..(DEFAULT_MAX_DEPTH + 10) {
        deep_src.push_str("</Box>");
    }
    deep_src.push_str("\n:::\n");
    let deep_tree = parse_iui_oneshot(&deep_src);
    assert!(deep_tree.sealed);
    assert!(
        !deep_tree.diagnostics.is_empty(),
        "exceeding DEFAULT_MAX_DEPTH must emit diagnostics"
    );

    // 6a-3. Exceeding MAX_NODES strictly bounds total_nodes and fails closed.
    let mut many_nodes_src = String::from(":::ui id=\"many\"\n");
    for _ in 0..(DEFAULT_MAX_NODES + 50) {
        many_nodes_src.push_str("<Divider />\n");
    }
    many_nodes_src.push_str(":::\n");
    let many_tree = parse_iui_oneshot(&many_nodes_src);
    assert!(
        many_tree.total_nodes <= DEFAULT_MAX_NODES,
        "total_nodes {} exceeded DEFAULT_MAX_NODES {}",
        many_tree.total_nodes,
        DEFAULT_MAX_NODES
    );
    assert!(!many_tree.diagnostics.is_empty());

    // 6a-4. Exceeding MAX_SOURCE_IUI_BYTES (64 KiB) fails closed without panic.
    let big_payload = "a".repeat(MAX_SOURCE_IUI_BYTES + 1024);
    let big_src = format!(":::ui id=\"big\"\n<Text>{big_payload}</Text>\n:::\n");
    let big_tree = parse_iui_oneshot(&big_src);
    assert!(big_tree.sealed);
    assert!(
        big_tree
            .diagnostics
            .iter()
            .any(|d| d.code == "MAX_SOURCE_IUI_BYTES_EXCEEDED"),
        "expected MAX_SOURCE_IUI_BYTES_EXCEEDED diagnostic, got: {:?}",
        big_tree.diagnostics
    );

    // Also test custom tight limits via `parse_iui_oneshot_with_limits`.
    let tight = IuiLimits {
        max_source_bytes: 128,
        max_pending_tag_bytes: 32,
        max_nodes: 4,
        max_depth: 2,
        max_props_per_node: 2,
        max_diagnostics: 8,
    };
    let tight_tree = parse_iui_oneshot_with_limits(&deep_src, tight);
    assert!(tight_tree.total_nodes <= tight.max_nodes);
    assert!(tight_tree.diagnostics.len() <= tight.max_diagnostics);

    // 6a-5. Seeded adversarial fuzzing: random malformed bytes & syntax never panic.
    let alphabet: &[&[u8]] = &[
        b":::ui\n",
        b":::ui html\n",
        b":::\n",
        b"---js\n",
        b"---\n",
        b"<Slider ",
        b"<script>",
        b"</Box>",
        b"/>",
        b"{a + b",
        b"}",
        b"style=\"x\"",
        b"const [x,setX]=useState(1);\n",
        b"\xff\xfe", // invalid UTF-8 bytes
        b"\n",
    ];
    for idx in 0..32u64 {
        let seed = 0xFAD0_0000_u64.wrapping_add(idx.wrapping_mul(4099));
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let mut parser = StreamingIuiParser::new();
        let pieces = rng.random_range(10..=80);
        for _ in 0..pieces {
            let tok = alphabet[rng.random_range(0..alphabet.len())];
            parser.push_bytes(tok);
            let _ = parser.snapshot();
        }
        let tree = parser.finish();
        assert!(
            tree.total_nodes <= DEFAULT_MAX_NODES,
            "adversarial fuzz exceeded node cap (seed={seed})"
        );
        let mut fuzz_rt = IuiRuntime::new();
        let _ = fuzz_rt.sync_from_tree(&tree);
        let rendered = fuzz_rt.render(&tree);
        let md = generate_fallback_markdown(&tree, Some(&rendered));
        assert!(
            !md.is_empty() && md.len() <= MAX_CARD_BODY_BYTES,
            "fallback markdown invariant violated (seed={seed})"
        );
    }
}

#[test]
fn sim_6b_runtime_resource_caps_arithmetic_forbidden_idents_and_atomicity() {
    let default_limits = RuntimeLimits::default();
    let empty_scope = BTreeMap::new();

    // 1. Fuel exhaustion with tight fuel limit.
    let low_fuel = RuntimeLimits {
        max_fuel: 20,
        ..RuntimeLimits::default()
    };
    let heavy_expr = "[1,2,3,4,5,6,7,8,9,10].map(x => x * 2).filter(x => x > 4).map(x => x + 1)";
    assert!(matches!(
        eval_expr(heavy_expr, &empty_scope, &low_fuel),
        Err(RuntimeError::FuelExhausted { limit: 20 })
    ));

    // 2. Recursion depth exhaustion.
    let low_depth = RuntimeLimits {
        max_recursion_depth: 4,
        ..RuntimeLimits::default()
    };
    let nested_expr = "((((((((1 + 2))))))))";
    assert!(matches!(
        eval_expr(nested_expr, &empty_scope, &low_depth),
        Err(RuntimeError::RecursionDepthExceeded { limit: 4 })
    ));

    // 3. Memory cap exhaustion (both in eval_expr and set_user_state).
    let low_mem = RuntimeLimits {
        max_memory_bytes: 64,
        ..RuntimeLimits::default()
    };
    let big_str_expr =
        "\"abcdefghijklmnopqrstuvwxyz0123456789\" + \"abcdefghijklmnopqrstuvwxyz0123456789\"";
    assert!(matches!(
        eval_expr(big_str_expr, &empty_scope, &low_mem),
        Err(RuntimeError::MemoryLimitExceeded { limit: 64 })
    ));

    // 4. Division & modulo by zero.
    assert_eq!(
        eval_expr("1 / 0", &empty_scope, &default_limits),
        Err(RuntimeError::DivisionByZero)
    );
    assert_eq!(
        eval_expr("10 % 0", &empty_scope, &default_limits),
        Err(RuntimeError::DivisionByZero)
    );

    // 5. Overflow -> NonFiniteNumber.
    assert_eq!(
        eval_expr("1e308 * 10", &empty_scope, &default_limits),
        Err(RuntimeError::NonFiniteNumber)
    );

    // 6. Forbidden identifiers (`eval`, `fetch`, `window`, `process`, `bash`, `rpc`, `__proto__`, `constructor`, plus all FORBIDDEN_IDENTIFIERS).
    for ident in [
        "eval",
        "fetch",
        "window",
        "process",
        "bash",
        "rpc",
        "__proto__",
        "constructor",
    ] {
        assert!(
            is_forbidden_identifier(ident),
            "expected '{ident}' to be forbidden"
        );
        assert!(
            matches!(
                eval_expr(ident, &empty_scope, &default_limits),
                Err(RuntimeError::ForbiddenIdentifier { .. })
            ),
            "eval_expr('{ident}') must return ForbiddenIdentifier"
        );
    }
    for &ident in FORBIDDEN_IDENTIFIERS {
        assert!(is_forbidden_identifier(ident));
    }

    // 7. All of these errors degrade cleanly in `runtime.render()` without panic!
    let bad_render_doc = concat!(
        ":::ui id=\"err-render\"\n",
        "<Metric label=\"DivZero\" value={1 / 0} />\n",
        "<Metric label=\"Overflow\" value={1e308 * 10} />\n",
        "<Metric label=\"Forbidden\" value={window} />\n",
        "<Metric label=\"Fuel\" value={[1,2,3,4,5,6,7,8,9,10].map(x => x * 2).filter(x => x > 4)} />\n",
        "<Metric label=\"Depth\" value={((((((((1 + 2))))))))} />\n",
        "<Metric label=\"Mem\" value={\"abcdefghijklmnopqrstuvwxyz0123456789\" + \"abcdefghijklmnopqrstuvwxyz0123456789\"} />\n",
        "<Metric label=\"Healthy\" value={42} />\n",
        ":::\n"
    );
    let err_tree = parse_iui_oneshot(bad_render_doc);
    let tight_rt = IuiRuntime::with_limits(RuntimeLimits {
        max_fuel: 20,
        max_recursion_depth: 4,
        max_memory_bytes: 64,
        ..RuntimeLimits::default()
    });
    let rendered = tight_rt.render(&err_tree);
    assert!(
        rendered.diagnostics.len() >= 6,
        "expected >= 6 render error diagnostics, got: {:?}",
        rendered.diagnostics
    );
    let RenderedIuiBlock::Ui(ui) = &rendered.blocks[0] else {
        panic!("expected Ui block");
    };
    // First 6 metrics degrade to EscapedMarkdown, 7th ("Healthy") still renders as Metric!
    for i in 0..6 {
        assert!(
            matches!(&ui.nodes[i], RenderedIuiNode::EscapedMarkdown { .. }),
            "node {i} should degrade to EscapedMarkdown, got: {:?}",
            ui.nodes[i]
        );
    }
    assert!(matches!(
        &ui.nodes[6],
        RenderedIuiNode::Element {
            kind: PrimitiveKind::Metric,
            ..
        }
    ));

    // 8. Atomic rollback on mid-handler failure in `dispatch_event` + memory cap in `set_user_state`.
    let atom_tree = parse_iui_oneshot(concat!(
        ":::ui id=\"atomic\"\n",
        "---js\n",
        "const [x, setX] = useState(5);\n",
        "---\n",
        "<Metric label=\"X\" value={x} />\n",
        ":::\n"
    ));
    let mut atom_rt = IuiRuntime::with_limits(RuntimeLimits {
        max_memory_bytes: 64,
        ..RuntimeLimits::default()
    });
    atom_rt.sync_from_tree(&atom_tree);
    let slot = StateSlotKey::new("atomic", "x");

    assert!(
        atom_rt
            .dispatch_event("atomic", "setX(99); setX(1 / 0)", None)
            .is_err()
    );
    assert_eq!(
        atom_rt.get_state(&slot).unwrap().value,
        IuiValue::number(5.0).unwrap(),
        "failed dispatch_event must roll back prior state mutations atomically"
    );
    assert!(!atom_rt.get_state(&slot).unwrap().user_dirty);

    assert!(matches!(
        atom_rt.set_user_state(slot.clone(), IuiValue::String("z".repeat(200))),
        Err(RuntimeError::MemoryLimitExceeded { limit: 64 })
    ));
    assert_eq!(
        atom_rt.get_state(&slot).unwrap().value,
        IuiValue::number(5.0).unwrap()
    );
}

#[test]
fn sim_6c_host_bridge_security_validation() {
    // 1. Valid `epsilon://` URIs accepted; hostile / traversal / non-epsilon URIs rejected.
    for good_uri in [
        "epsilon://ws/crates/epsilon-iui/src/host.rs#L1-L40",
        "epsilon://artifact/art_1234abcd/1",
    ] {
        assert!(
            HostBridgeValidator::validate_action(&HostAction::OpenFileRef {
                uri: good_uri.to_string(),
            })
            .is_ok(),
            "valid URI '{good_uri}' must be accepted"
        );
    }

    for bad_uri in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://evil.com",
        "epsilon://worktree/../../etc/passwd",
        "epsilon://ws/../etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "",
    ] {
        let err = HostBridgeValidator::validate_action(&HostAction::OpenFileRef {
            uri: bad_uri.to_string(),
        })
        .expect_err("hostile URI must be rejected");
        assert!(
            matches!(
                err,
                HostBridgeError::InvalidFileUri { .. } | HostBridgeError::EmptyField { .. }
            ),
            "unexpected error for '{bad_uri}': {err:?}"
        );
    }

    // 2. Action name validator rejects shell / RPC / fetch / approval actions.
    for forbidden in [
        "bash",
        "exec",
        "shell",
        "rpc",
        "fetch",
        "approve",
        "sign_approval",
        "BASH",
        "Sign_Approval",
        "daemon_rpc",
    ] {
        assert!(
            matches!(
                HostBridgeValidator::validate_action_name(forbidden),
                Err(HostBridgeError::ForbiddenAction { .. })
            ),
            "forbidden action name '{forbidden}' must be rejected"
        );
    }

    // 3. `validate_respond_to_card` HARD-REJECTS `CardKind::Approval` while allowing Question & Interactive.
    let respond = HostAction::RespondToCard {
        card_id: "card-target-1".to_string(),
        action: Some("submit".to_string()),
        selected_choices: vec!["opt-a".to_string()],
        text: Some("looks good".to_string()),
        data_json: Some(json!({ "threshold": 82 })),
    };

    let approval_card = CardKind::Approval {
        approval_id: "appr-99".to_string(),
        dispatch_id: "disp-99".to_string(),
        payload_sha256: "b".repeat(64),
        target_peer_id: None,
        expires_at_ms: 1_900_000_000_000,
        summary: "Run destructive migration".to_string(),
    };
    assert_eq!(
        HostBridgeValidator::validate_respond_to_card(&respond, &approval_card),
        Err(HostBridgeError::ApprovalAutoSignForbidden {
            card_id: "card-target-1".to_string(),
        })
    );

    let question_card = CardKind::Question {
        prompt: "Pick deployment strategy".to_string(),
        choices: vec![CardChoice {
            id: "opt-a".to_string(),
            label: "Canary".to_string(),
            description: None,
        }],
        multi_select: false,
        allow_freeform: true,
    };
    assert!(HostBridgeValidator::validate_respond_to_card(&respond, &question_card).is_ok());

    let interactive_card = build_interactive_card(
        "Tuner",
        ":::ui\n<Metric label=\"X\" value={1} />\n:::",
        None,
        None,
        None,
    )
    .expect("build interactive card");
    assert!(HostBridgeValidator::validate_respond_to_card(&respond, &interactive_card).is_ok());

    // 4. Payload size caps for PrefillPrompt, CopyToClipboard, and RespondToCard data_json.
    assert!(
        HostBridgeValidator::validate_action(&HostAction::PrefillPrompt {
            text: "p".repeat(MAX_PREFILL_PROMPT_BYTES),
        })
        .is_ok()
    );
    assert_eq!(
        HostBridgeValidator::validate_action(&HostAction::PrefillPrompt {
            text: "p".repeat(MAX_PREFILL_PROMPT_BYTES + 1),
        }),
        Err(HostBridgeError::PayloadTooLarge {
            action: "prefillPrompt".to_string(),
            max_bytes: MAX_PREFILL_PROMPT_BYTES,
        })
    );

    assert!(
        HostBridgeValidator::validate_action(&HostAction::CopyToClipboard {
            text: "c".repeat(MAX_CLIPBOARD_BYTES),
        })
        .is_ok()
    );
    assert_eq!(
        HostBridgeValidator::validate_action(&HostAction::CopyToClipboard {
            text: "c".repeat(MAX_CLIPBOARD_BYTES + 1),
        }),
        Err(HostBridgeError::PayloadTooLarge {
            action: "copyToClipboard".to_string(),
            max_bytes: MAX_CLIPBOARD_BYTES,
        })
    );

    assert!(matches!(
        HostBridgeValidator::validate_action(&HostAction::RespondToCard {
            card_id: "card-big".to_string(),
            action: None,
            selected_choices: vec![],
            text: None,
            data_json: Some(json!({ "blob": "x".repeat(MAX_CARD_DATA_JSON_BYTES + 32) })),
        }),
        Err(HostBridgeError::PayloadTooLarge {
            max_bytes: MAX_CARD_DATA_JSON_BYTES,
            ..
        })
    ));
}

// ============================================================================
// 7. CardKind::Interactive (0x09) Canonical Signing Stability, Serde & CoreTool::ALL
// ============================================================================

#[test]
fn sim_7_card_kind_interactive_0x09_canonical_signing_legacy_tags_and_core_tools() {
    // 7a. CoreTool::ALL invariance (`[D10]`, ADR 0003, PR-03) — strictly 2 built-in tools!
    assert_eq!(CoreTool::ALL, [CoreTool::Bash, CoreTool::ViewImage]);
    assert_eq!(CoreTool::ALL.len(), 2);
    assert_eq!(CoreTool::parse("bash"), Some(CoreTool::Bash));
    assert_eq!(CoreTool::parse("view_image"), Some(CoreTool::ViewImage));
    assert_eq!(CoreTool::parse("iui"), None);
    assert_eq!(CoreTool::parse("render_ui"), None);

    // 7b. `build_interactive_card` produces valid CardKind::Interactive with tag byte 0x09.
    let src = concat!(
        ":::ui id=\"sign-card\"\n",
        "---js\n",
        "const [replicas, setReplicas] = useState(4);\n",
        "---\n",
        "<Card title=\"Plan\">\n",
        "  <Metric label=\"Replicas\" value={replicas} />\n",
        "</Card>\n",
        ":::\n"
    );
    let card = build_interactive_card(
        "Replica Plan",
        src,
        None,
        Some(SessionId::from("sess-sign-1")),
        Some(EntryId::from("entry-sign-1")),
    )
    .expect("build_interactive_card");
    assert!(card.validate().is_ok());

    let canonical = canonical_bytes_of(&card);
    assert_eq!(canonical[0], 0x09);

    // Sign & verify with FakeEd25519Signer / FakeEd25519Verifier.
    let signer = FakeEd25519Signer::from_label("iui-card-signer-seed-26");
    let verifier = FakeEd25519Verifier;
    let sig = signer.sign(&canonical);
    assert!(verifier.verify(&signer.public_key_hex(), &canonical, &sig));

    // Serde JSON round-trip preserves exact equality and canonical signing bytes.
    let card_json = serde_json::to_string(&card).expect("serialize Interactive card");
    let card_roundtrip: CardKind =
        serde_json::from_str(&card_json).expect("deserialize Interactive card");
    assert_eq!(card_roundtrip, card);
    assert_eq!(canonical_bytes_of(&card_roundtrip), canonical);

    // 7c. Canonical signing bytes MUST be independent of `state_snapshot` JSON key insertion order!
    let snap_order_a: serde_json::Value =
        serde_json::from_str(r#"{"z_slot":{"value":1,"dirty":true},"a_slot":{"b":2,"a":3}}"#)
            .expect("parse order a");
    let snap_order_b: serde_json::Value =
        serde_json::from_str(r#"{"a_slot":{"a":3,"b":2},"z_slot":{"dirty":true,"value":1}}"#)
            .expect("parse order b");

    let card_a = CardKind::Interactive {
        title: "Order Independence".to_string(),
        source_iui: src.to_string(),
        fallback_md: "Replicas: 4".to_string(),
        state_snapshot: Some(snap_order_a),
        interactive_tier: 1,
        source_session_id: Some(SessionId::from("sess-ord")),
        source_entry_id: Some(EntryId::from("entry-ord")),
    };
    let card_b = CardKind::Interactive {
        title: "Order Independence".to_string(),
        source_iui: src.to_string(),
        fallback_md: "Replicas: 4".to_string(),
        state_snapshot: Some(snap_order_b),
        interactive_tier: 1,
        source_session_id: Some(SessionId::from("sess-ord")),
        source_entry_id: Some(EntryId::from("entry-ord")),
    };
    assert!(card_a.validate().is_ok());
    assert!(card_b.validate().is_ok());
    assert_eq!(
        canonical_bytes_of(&card_a),
        canonical_bytes_of(&card_b),
        "canonical signing bytes MUST be identical regardless of state_snapshot JSON key order"
    );

    // 7d. Bit-for-bit stability of ALL legacy CardKind tags 0x01..=0x08 + new tag 0x09!
    let legacy_and_new: [(u8, CardKind); 9] = [
        (
            0x01,
            CardKind::Question {
                prompt: "Proceed?".to_string(),
                choices: vec![CardChoice {
                    id: "yes".to_string(),
                    label: "Yes".to_string(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            },
        ),
        (
            0x02,
            CardKind::Approval {
                approval_id: "appr-1".to_string(),
                dispatch_id: "disp-1".to_string(),
                payload_sha256: "a".repeat(64),
                target_peer_id: Some(PeerId::from("peer-1")),
                expires_at_ms: 1_800_000_000_000,
                summary: "Approve release".to_string(),
            },
        ),
        (
            0x03,
            CardKind::Handoff {
                branch: Some("feat/iui".to_string()),
                commit: Some("deadbeef".to_string()),
                tree: Some("cafebabe".to_string()),
                checks: vec!["cargo nextest".to_string()],
                summary: "Ready for merge".to_string(),
            },
        ),
        (
            0x04,
            CardKind::Review {
                target_card_id: "card-handoff-1".to_string(),
                verdict: ReviewOutcome::NoRefutation,
                findings: vec![],
            },
        ),
        (
            0x05,
            CardKind::Artifact {
                title: "Legacy v1 Artifact".to_string(),
                media_type: "text/plain".to_string(),
                path: Some("notes.txt".to_string()),
                preview: Some("hello".to_string()),
                reference: None,
                files: vec![],
                source_session_id: None,
                source_entry_id: None,
                pinned: false,
            },
        ),
        (
            0x06,
            CardKind::Alert {
                severity: AlertSeverity::Warning,
                code: "STALL_WARN".to_string(),
                summary: "Worker idle".to_string(),
                details: BTreeMap::from([("worker".to_string(), "w1".to_string())]),
            },
        ),
        (
            0x07,
            CardKind::Custom {
                type_tag: "org.metrics.v1".to_string(),
                schema_version: 1,
                body_md: "Metrics body".to_string(),
                actions: vec!["ack".to_string()],
                data_json: Some(json!({"cpu": 42})),
            },
        ),
        (
            0x08,
            CardKind::Artifact {
                title: "Additive v2 Artifact".to_string(),
                media_type: "text/markdown".to_string(),
                path: Some("docs/spec.md".to_string()),
                preview: None,
                reference: None,
                files: vec![],
                source_session_id: Some(SessionId::from("sess-v2")),
                source_entry_id: None,
                pinned: true,
            },
        ),
        (0x09, card.clone()),
    ];

    for (expected_tag, kind) in &legacy_and_new {
        assert!(
            kind.validate().is_ok(),
            "card with tag 0x{expected_tag:02x} must validate"
        );
        let bytes = canonical_bytes_of(kind);
        assert_eq!(
            bytes[0],
            *expected_tag,
            "CardKind {:?} tag byte mismatch",
            kind.kind_name()
        );
    }

    // Verify exact historical byte-for-byte layout of legacy v1 Artifact (tag 0x05).
    let mut expected_v1_artifact = Vec::new();
    expected_v1_artifact.push(0x05);
    write_len_prefixed_str(&mut expected_v1_artifact, "Legacy v1 Artifact");
    write_len_prefixed_str(&mut expected_v1_artifact, "text/plain");
    write_opt_str(&mut expected_v1_artifact, Some("notes.txt"));
    write_opt_str(&mut expected_v1_artifact, Some("hello"));
    assert_eq!(
        canonical_bytes_of(&legacy_and_new[4].1),
        expected_v1_artifact,
        "legacy v1 Artifact canonical signing bytes MUST stay bit-for-bit stable"
    );

    // 7e. 64 KiB `source_iui` cap & `PR-02` non-empty `fallback_md` enforcement.
    assert_eq!(MAX_CARD_INTERACTIVE_SOURCE_BYTES, 64 * 1024);

    let exact_64k_card = CardKind::Interactive {
        title: "Max Cap".to_string(),
        source_iui: "x".repeat(MAX_CARD_INTERACTIVE_SOURCE_BYTES),
        fallback_md: "Fallback summary".to_string(),
        state_snapshot: None,
        interactive_tier: 1,
        source_session_id: None,
        source_entry_id: None,
    };
    assert!(
        exact_64k_card.validate().is_ok(),
        "exact 64 KiB source_iui must validate"
    );

    let over_64k_source = "x".repeat(MAX_CARD_INTERACTIVE_SOURCE_BYTES + 1);
    let over_64k_card = CardKind::Interactive {
        title: "Over Cap".to_string(),
        source_iui: over_64k_source.clone(),
        fallback_md: "Fallback summary".to_string(),
        state_snapshot: None,
        interactive_tier: 1,
        source_session_id: None,
        source_entry_id: None,
    };
    assert!(
        over_64k_card.validate().is_err(),
        "64 KiB + 1 source_iui must fail CardKind::validate()"
    );
    assert!(
        build_interactive_card("Over Cap", over_64k_source, None, None, None).is_err(),
        "64 KiB + 1 source_iui must fail build_interactive_card()"
    );

    // Empty / whitespace `fallback_md` fails `PR-02` validation.
    let empty_fallback_card = CardKind::Interactive {
        title: "Missing Fallback".to_string(),
        source_iui: src.to_string(),
        fallback_md: "   \n\t ".to_string(),
        state_snapshot: None,
        interactive_tier: 1,
        source_session_id: None,
        source_entry_id: None,
    };
    assert!(
        empty_fallback_card.validate().is_err(),
        "whitespace-only fallback_md must fail PR-02 validation"
    );

    // Invalid interactive_tier (0 or 4) fails validation.
    for bad_tier in [0u8, 4u8] {
        let bad_tier_card = CardKind::Interactive {
            title: "Bad Tier".to_string(),
            source_iui: src.to_string(),
            fallback_md: "Fallback".to_string(),
            state_snapshot: None,
            interactive_tier: bad_tier,
            source_session_id: None,
            source_entry_id: None,
        };
        assert!(
            bad_tier_card.validate().is_err(),
            "interactive_tier={bad_tier} must fail validation"
        );
    }

    // Confirm HtmlSandboxBlock helper defaults too.
    let hb = HtmlSandboxBlock::new_static_default(
        "hb-0".to_string(),
        Some("Sandbox".to_string()),
        "<p>hi</p>".to_string(),
    );
    assert_eq!(hb.sandbox_attr, "");
    assert!(!hb.interactive_enabled);
    assert_eq!(hb.interactive_opt_in_label, "Run Interactive Sandbox");

    // Verify IuiPropValue literal variants construct cleanly (smoke check).
    let _ = IuiPropValue::LiteralBool(true);
}

// ============================================================================
// 8. Regression Suite for `rev-iui-core` PoCs 1A, 1B, 2, 3, 4, and 5
// ============================================================================

#[test]
fn sim_8_security_dos_and_memory_cap_regressions_poc_1_to_5() {
    let default_limits = RuntimeLimits::default();

    // ------------------------------------------------------------------------
    // PoC 1A: `eval_expr("[s,s,...(500x)]", ...)` with 32 KiB `s` must fail
    // closed with `MemoryLimitExceeded` instead of allocating ~16 MiB.
    // ------------------------------------------------------------------------
    let mut big_scope = BTreeMap::new();
    big_scope.insert("s".to_string(), IuiValue::String("a".repeat(32_000)));
    let poc_1a_expr = format!("[{}]", vec!["s"; 500].join(","));
    assert!(
        matches!(
            eval_expr(&poc_1a_expr, &big_scope, &default_limits),
            Err(RuntimeError::MemoryLimitExceeded { limit }) if limit == default_limits.max_memory_bytes
        ),
        "PoC 1A must fail closed with MemoryLimitExceeded"
    );

    // ------------------------------------------------------------------------
    // PoC 1B: 1.2 KiB `:::ui` with 4 chained derived array doublings `a..d`
    // must emit `IUI_DERIVED_ERR` and keep aggregate derived memory <= cap.
    // ------------------------------------------------------------------------
    let seed_1kb = "a".repeat(1_000);
    let poc_1b_doc = format!(
        concat!(
            ":::ui id=\"poc1b\"\n",
            "---js\n",
            "const [s, setS] = useState(\"{seed}\");\n",
            "const a = [s, s, s, s, s, s, s, s, s, s];\n",
            "const b = [a, a, a, a, a, a, a, a, a, a];\n",
            "const c = [b, b, b, b, b, b, b, b, b, b];\n",
            "const d = [c, c, c, c, c, c, c, c, c, c];\n",
            "---\n",
            "<Text>done</Text>\n",
            ":::\n"
        ),
        seed = seed_1kb
    );
    assert!(poc_1b_doc.len() < 1_500);
    let poc_1b_tree = parse_iui_oneshot(&poc_1b_doc);
    let mut poc_1b_rt = IuiRuntime::new();
    assert!(poc_1b_rt.sync_from_tree(&poc_1b_tree).is_empty());
    let poc_1b_rendered = poc_1b_rt.render(&poc_1b_tree);
    assert!(
        poc_1b_rendered
            .diagnostics
            .iter()
            .any(|d| d.code == "IUI_DERIVED_ERR"),
        "PoC 1B must emit IUI_DERIVED_ERR, got {:?}",
        poc_1b_rendered.diagnostics
    );
    let RenderedIuiBlock::Ui(poc_1b_ui) = &poc_1b_rendered.blocks[0] else {
        panic!("expected Ui block for PoC 1B");
    };
    let poc_1b_derived_bytes: usize = poc_1b_ui
        .derived_values
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.approx_mem_bytes()))
        .fold(0usize, usize::saturating_add);
    assert!(
        poc_1b_derived_bytes <= default_limits.max_memory_bytes,
        "PoC 1B derived_values allocated {poc_1b_derived_bytes} bytes > cap {}",
        default_limits.max_memory_bytes
    );

    // ------------------------------------------------------------------------
    // PoC 2: 50 KiB deeply nested template literal `` `${`${...}`}` `` (depth
    // 10,000) must fail closed with `RecursionDepthExceeded` without stack overflow.
    // ------------------------------------------------------------------------
    let empty_scope = BTreeMap::new();
    let depth = 10_000usize;
    let mut poc_2_expr = String::with_capacity(depth * 5 + 1);
    for _ in 0..depth {
        poc_2_expr.push_str("`${");
    }
    poc_2_expr.push('1');
    for _ in 0..depth {
        poc_2_expr.push_str("}`");
    }
    assert_eq!(
        eval_expr(&poc_2_expr, &empty_scope, &default_limits),
        Err(RuntimeError::RecursionDepthExceeded {
            limit: default_limits.max_recursion_depth
        }),
        "PoC 2 must fail closed with RecursionDepthExceeded"
    );

    // ------------------------------------------------------------------------
    // PoC 3: Escaped template literal `\a\a...(20x)` with `max_string_bytes: 10`
    // AND repeated `${1}` interpolations exceeding `max_tokens` must fail closed.
    // ------------------------------------------------------------------------
    let poc_3_str_limits = RuntimeLimits {
        max_string_bytes: 10,
        ..RuntimeLimits::default()
    };
    let poc_3_escaped = format!("`{}`", "\\a".repeat(20));
    assert_eq!(
        eval_expr(&poc_3_escaped, &empty_scope, &poc_3_str_limits),
        Err(RuntimeError::MemoryLimitExceeded { limit: 10 }),
        "PoC 3A escaped template literal must enforce max_string_bytes"
    );

    let poc_3_fuel_limits = RuntimeLimits {
        max_fuel: 200,
        ..RuntimeLimits::default()
    };
    let poc_3_interps = format!("`{}`", "${1}".repeat(100));
    assert_eq!(
        eval_expr(&poc_3_interps, &empty_scope, &poc_3_fuel_limits),
        Err(RuntimeError::FuelExhausted { limit: 200 }),
        "PoC 3B many template interpolations must enforce max_tokens"
    );

    // ------------------------------------------------------------------------
    // PoC 4: 64 KiB `:::ui` with `"x\n".repeat(32_000)` inside `---js` must
    // parse cleanly in linear time with exact chunk-split equivalence.
    // ------------------------------------------------------------------------
    let mut poc_4_doc = String::with_capacity(64_100);
    poc_4_doc.push_str(":::ui id=\"poc4\"\n---js\n");
    for _ in 0..32_000 {
        poc_4_doc.push_str("x\n");
    }
    poc_4_doc.push_str("---\n<Text>ok</Text>\n:::\n");
    let poc_4_oneshot = parse_iui_oneshot(&poc_4_doc);
    assert!(poc_4_oneshot.sealed);

    let mut poc_4_stream = StreamingIuiParser::new();
    for chunk in poc_4_doc.as_bytes().chunks(512) {
        poc_4_stream.push_bytes(chunk);
    }
    assert_eq!(
        poc_4_stream.finish(),
        poc_4_oneshot,
        "PoC 4 streamed chunk parse must equal oneshot parse"
    );

    // ------------------------------------------------------------------------
    // PoC 5: 10 `useState` slots of 200 bytes under `max_memory_bytes = 512`
    // must emit `IUI_STATE_INIT_ERR`, cap aggregate `self.slots` memory <= 512,
    // and strictly preserve an already-existing `user_dirty` slot.
    // ------------------------------------------------------------------------
    let poc_5_init = concat!(
        ":::ui id=\"poc5\"\n",
        "---js\n",
        "const [s0, setS0] = useState(\"seed\");\n",
        "---\n",
        "<Text>{s0}</Text>\n",
        ":::\n"
    );
    let mut poc_5_rt = IuiRuntime::with_limits(RuntimeLimits {
        max_memory_bytes: 512,
        ..RuntimeLimits::default()
    });
    assert!(
        poc_5_rt
            .sync_from_tree(&parse_iui_oneshot(poc_5_init))
            .is_empty()
    );
    let dirty_slot = StateSlotKey::new("poc5", "s0");
    let pinned_val = IuiValue::String("pinned-by-user".to_string());
    poc_5_rt
        .set_user_state(dirty_slot.clone(), pinned_val.clone())
        .expect("user_dirty state fits within 512 bytes");

    let mut poc_5_big = String::from(":::ui id=\"poc5\"\n---js\n");
    let payload_200 = "z".repeat(200);
    for i in 0..10 {
        poc_5_big.push_str(&format!(
            "const [s{i}, setS{i}] = useState(\"{payload_200}\");\n"
        ));
    }
    poc_5_big.push_str("---\n<Text>{s0}</Text>\n:::\n");
    let poc_5_diags = poc_5_rt.sync_from_tree(&parse_iui_oneshot(&poc_5_big));
    assert!(
        poc_5_diags.iter().any(|d| d.code == "IUI_STATE_INIT_ERR"),
        "PoC 5 must emit IUI_STATE_INIT_ERR"
    );
    let poc_5_total_bytes: usize = poc_5_rt
        .slots()
        .iter()
        .map(|(k, s)| {
            k.block_id
                .len()
                .saturating_add(k.name.len())
                .saturating_add(s.value.approx_mem_bytes())
        })
        .fold(0usize, usize::saturating_add);
    assert!(
        poc_5_total_bytes <= 512,
        "PoC 5 aggregate slots memory {poc_5_total_bytes} exceeded 512"
    );
    let dirty_entry = poc_5_rt
        .get_state(&dirty_slot)
        .expect("user_dirty slot must remain present");
    assert!(dirty_entry.user_dirty);
    assert_eq!(dirty_entry.value, pinned_val);
}
