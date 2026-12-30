//! Layer 3 — Deterministic TUI & WebUI Visual Invariant Eval Runner (0 LLM cost).
//!
//! Exercises real Ratatui `TestBackend` (`80x24` and `120x30`) rendering via `epsilon_tui`,
//! real HTML/Markdown/Card DOM rendering via `epsilon_web_ui`, and live HTTP CSP headers
//! via `epsilon_web::WebServer`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Instant;

use epsilon_proto::{
    EntryId, ModelConfig, PromptMode, SessionState, SwarmId, ThinkingLevel, TokenUsage,
};
use epsilon_tui::{ActiveView, AppState, ConnectionTarget, render, sanitize_tui_text};
use epsilon_web::{
    CapabilityToken, MAX_FRAME_BYTES, WASM_MAGIC, WasmAssetSource, WebServer, WebServerConfig,
};
use epsilon_web_ui::{
    SwarmTab, WebCardChoice, WebCardKind, WebCardStatus, WebCardView, WebSwarmSummary,
    WebTranscriptItem, WebUiState, WebView, render_app_html, render_markdown,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::schema::{CaseResult, CaseStatus, EvalSuite, LoadedCase};

pub async fn run_visual_case(case: &LoadedCase) -> CaseResult {
    let start = Instant::now();
    let scenario = case.spec.scenario.as_deref().unwrap_or(&case.spec.id);
    let outcome = match scenario {
        "webui-markdown-escaped-pipe" => scenario_webui_markdown_escaped_pipe(),
        "webui-ordered-list-nesting" => scenario_webui_ordered_list_nesting(),
        "tui-wide-char-caret" => scenario_tui_wide_char_caret(),
        "tui-budget-activity-no-clip" => scenario_tui_budget_activity_no_clip(),
        "webui-board-card-parity" => scenario_webui_board_card_parity(),
        "webui-strict-csp-no-inline-style" => scenario_webui_strict_csp_no_inline_style().await,
        "tui-webui-xss-ansi-sanitization" => scenario_tui_webui_xss_ansi_sanitization(),
        other => Err(format!("unknown visual scenario '{other}'")),
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    match outcome {
        Ok(checks) => CaseResult {
            id: case.spec.id.clone(),
            suite: EvalSuite::Visual,
            category: case.spec.category.clone(),
            status: CaseStatus::Pass,
            duration_ms,
            turns: 0,
            prompt_tokens: 0,
            output_tokens: 0,
            total_tokens: 0,
            tool_calls: checks,
            tool_errors: 0,
            harness_friction_rate: 0.0,
            compaction_retention: None,
            swarm_overhead: None,
            failure_reason: None,
        },
        Err(reason) => CaseResult {
            id: case.spec.id.clone(),
            suite: EvalSuite::Visual,
            category: case.spec.category.clone(),
            status: CaseStatus::Fail,
            duration_ms,
            turns: 0,
            prompt_tokens: 0,
            output_tokens: 0,
            total_tokens: 0,
            tool_calls: 0,
            tool_errors: 1,
            harness_friction_rate: 0.0,
            compaction_retention: None,
            swarm_overhead: None,
            failure_reason: Some(reason),
        },
    }
}

/// 1. Escaped Markdown table pipe (`\|`) keeps trailing `PASS` column intact.
fn scenario_webui_markdown_escaped_pipe() -> Result<u64, String> {
    let md = "\
| Gate | Pattern | Verdict |
| --- | --- | --- |
| Regex | `foo \\| bar` | PASS |
| Union | alpha \\| beta | PASS |
";
    let html = render_markdown(md);
    if !html.contains("<table") {
        return Err(format!("expected rendered <table>, got: {html}"));
    }
    let pass_count = html.matches("<td>PASS</td>").count();
    if pass_count != 2 {
        return Err(format!(
            "escaped pipe truncated trailing PASS cells (expected 2 <td>PASS</td>, got {pass_count}):\n{html}"
        ));
    }
    if !html.contains("foo | bar") || !html.contains("alpha | beta") {
        return Err(format!(
            "escaped pipe literal '|' not preserved in rendered cell:\n{html}"
        ));
    }
    if html.contains("style=") {
        return Err(format!(
            "unexpected inline style= in markdown table:\n{html}"
        ));
    }
    Ok(4)
}

/// 2. Ordered list preserves numbering and nests indented child list items inside parent `<li>`.
fn scenario_webui_ordered_list_nesting() -> Result<u64, String> {
    let md = "\
1. Prepare workspace
   - Create isolated worktree
   - Verify clean git status
2. Execute verification
   1. Run fmt and clippy
   2. Run nextest suite
";
    let html = render_markdown(md);
    // Parent <ol> must stay single continuous list with 2 top-level items (not split into two <ol> blocks!).
    let ol_open_count = html.matches(r#"<ol class="eps-md-ol">"#).count();
    // Expect 1 outer <ol> + 1 nested <ol> under item 2 = 2 total, and nested <ul> inside first <li>.
    if ol_open_count != 2 {
        return Err(format!(
            "expected 1 outer <ol> and 1 nested <ol> (total 2), got {ol_open_count}:\n{html}"
        ));
    }
    if !html.contains(r#"<li>Prepare workspace<ul class="eps-md-ul"><li>Create isolated worktree</li><li>Verify clean git status</li></ul></li>"#) {
        return Err(format!(
            "nested unordered sub-list was not rendered inside parent ordered <li>:\n{html}"
        ));
    }
    if !html.contains(r#"<li>Execute verification<ol class="eps-md-ol"><li>Run fmt and clippy</li><li>Run nextest suite</li></ol></li>"#) {
        return Err(format!(
            "nested ordered sub-list was not rendered inside parent ordered <li>:\n{html}"
        ));
    }
    Ok(3)
}

/// Scenario 3: Ratatui `TestBackend` (`80x24` & `120x30`) places prompt cursor at Unicode display
/// width after wide CJK characters (not logical char count).
fn scenario_tui_wide_char_caret() -> Result<u64, String> {
    for (width, height) in [(80u16, 24u16), (120u16, 30u16)] {
        let mut state = AppState::new(ConnectionTarget::Local);
        state.active_view = ActiveView::Transcript;
        // "你好a" = 3 logical chars, but 2 + 2 + 1 = 5 terminal display cells!
        for ch in ['你', '好', 'a'] {
            state.composer.insert_char(ch);
        }

        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend)
            .map_err(|e| format!("create TestBackend {width}x{height}: {e}"))?;
        terminal
            .draw(|frame| render(frame, &state))
            .map_err(|e| format!("draw {width}x{height}: {e}"))?;

        let pos = terminal
            .get_cursor_position()
            .map_err(|e| format!("cursor pos {width}x{height}: {e}"))?;

        // Prompt glyph "› " takes 2 cells + "你好a" takes 5 display cells => x == 7 (NOT 2 + 3 = 5!).
        let expected_x = 7u16;
        if pos.x != expected_x {
            return Err(format!(
                "wide-char caret mismatch on {width}x{height}: expected x={expected_x} (2 prompt + 5 display cells), got x={}",
                pos.x
            ));
        }

        // Also assert mid-line caret after a wide char ("你好世界" with cursor after "你" => 2 prompt + 2 cells = 4;
        // catches double-counting display width as char count!).
        let mut mid = AppState::new(ConnectionTarget::Local);
        mid.active_view = ActiveView::Transcript;
        for ch in ['你', '好', '世', '界'] {
            mid.composer.insert_char(ch);
        }
        mid.composer.move_left();
        mid.composer.move_left();
        mid.composer.move_left();
        terminal
            .draw(|frame| render(frame, &mid))
            .map_err(|e| format!("draw mid-line {width}x{height}: {e}"))?;
        let mid_pos = terminal
            .get_cursor_position()
            .map_err(|e| format!("mid-line cursor pos {width}x{height}: {e}"))?;
        if mid_pos.x != 4 {
            return Err(format!(
                "mid-line wide-char caret mismatch on {width}x{height}: expected x=4 (2 prompt + 2 cells after '你'), got x={}",
                mid_pos.x
            ));
        }
    }
    Ok(4)
}

/// Scenario 4: Ratatui `TestBackend` (`80x24` & `120x30`) renders model, thinking level, token
/// usage, and active/idle status bar without clipping critical budget/activity indicators.
fn scenario_tui_budget_activity_no_clip() -> Result<u64, String> {
    for (width, height) in [(80u16, 24u16), (120u16, 30u16)] {
        let mut state = AppState::new(ConnectionTarget::Local);
        let mut mc = ModelConfig::new("gpt-5");
        mc.thinking_level = ThinkingLevel::High;
        state.ui_model.state_mut().model_config = mc;
        state.ui_model.state_mut().session_state = SessionState::Streaming;
        state.ui_model.state_mut().total_usage = TokenUsage {
            prompt_tokens: 12_400,
            output_tokens: 1_850,
            total_tokens: 14_250,
            cached_tokens: 4_000,
            thought_tokens: 300,
        };

        let backend = TestBackend::new(width, height);
        let mut terminal =
            Terminal::new(backend).map_err(|e| format!("TestBackend {width}x{height}: {e}"))?;
        terminal
            .draw(|frame| render(frame, &state))
            .map_err(|e| format!("draw {width}x{height}: {e}"))?;

        let rendered = buffer_to_string(terminal.backend());
        if !rendered.contains("gpt-5") {
            return Err(format!(
                "model name clipped on {width}x{height}:\n{rendered}"
            ));
        }
        if !rendered.contains("think:high") {
            return Err(format!(
                "thinking level clipped on {width}x{height}:\n{rendered}"
            ));
        }
        // Status bar formats token count (e.g. `14.2k` / `14.3k` / `14250` / `tok`).
        let has_tokens =
            rendered.contains("14.") || rendered.contains("14250") || rendered.contains("tok");
        if !has_tokens {
            return Err(format!(
                "token usage indicator clipped on {width}x{height}:\n{rendered}"
            ));
        }
        // Activity indicator (streaming / » prompt glyph).
        let has_activity = rendered.contains("streaming")
            || rendered.contains("running")
            || rendered.contains('»');
        if !has_activity {
            return Err(format!(
                "busy activity indicator clipped on {width}x{height}:\n{rendered}"
            ));
        }
    }
    Ok(8)
}

/// Scenario 5: WebUI Board Card round-trip parity: Question/Approval/Review Cards render title,
/// status, author, delegator provenance, choices, and findings without dropping fields.
fn scenario_webui_board_card_parity() -> Result<u64, String> {
    let mut state = WebUiState::default();
    let swarm_id = SwarmId::from("sw-visual-parity");
    state.swarms.push(WebSwarmSummary {
        swarm_id: swarm_id.clone(),
        title: "Visual Parity Swarm".to_owned(),
        member_count: 2,
        project: None,
        host_peer: None,
    });
    state.active_view = WebView::Swarm;
    state.active_swarm_id = Some(swarm_id.clone());
    state.swarm_tab = SwarmTab::Board;

    let cards = vec![
        WebCardView {
            card_id: "card-q-1".to_owned(),
            parent_card_id: None,
            thread_id: Some("thread-1".to_owned()),
            swarm_id: Some(swarm_id.clone()),
            peer_id: None,
            node_label: None,
            author: "coordinator".to_owned(),
            delegated_by: Some("user".to_owned()),
            title: "Select rollout strategy".to_owned(),
            status: WebCardStatus::Open,
            kind: WebCardKind::Question {
                prompt: "Choose release channel".to_owned(),
                choices: vec![
                    WebCardChoice {
                        id: "canary".to_owned(),
                        label: "Canary 10%".to_owned(),
                        description: Some("Progressive rollout".to_owned()),
                    },
                    WebCardChoice {
                        id: "full".to_owned(),
                        label: "Full 100%".to_owned(),
                        description: None,
                    },
                ],
                multi_select: false,
                allow_freeform: false,
            },
            response_summary: None,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        },
        WebCardView {
            card_id: "card-rev-2".to_owned(),
            parent_card_id: Some("card-q-1".to_owned()),
            thread_id: Some("thread-1".to_owned()),
            swarm_id: Some(swarm_id.clone()),
            peer_id: None,
            node_label: None,
            author: "reviewer".to_owned(),
            delegated_by: None,
            title: "ADR 0015 Review Verdict".to_owned(),
            status: WebCardStatus::Resolved,
            kind: WebCardKind::Review {
                target_card_id: Some("card-q-1".to_owned()),
                verdict: "NO REFUTATION".to_owned(),
                findings: vec!["All edge cases verified mechanically.".to_owned()],
            },
            response_summary: Some("Verified".to_owned()),
            created_at_ms: 2_000,
            updated_at_ms: 2_000,
        },
    ];
    state.board_cards = cards;

    let html = render_app_html(&state);
    for expected in [
        "Select rollout strategy",
        "Canary 10%",
        "Full 100%",
        "ADR 0015 Review Verdict",
        "NO REFUTATION",
        "All edge cases verified mechanically.",
        "coordinator",
        "reviewer",
    ] {
        if !html.contains(expected) {
            return Err(format!(
                "Board Card parity violation: missing '{expected}' in rendered WebUI HTML"
            ));
        }
    }
    if html.contains("style=") {
        return Err("Board Card HTML emitted forbidden inline style= attribute".to_owned());
    }
    Ok(9)
}

/// Scenario 6: Live `epsilon_web::WebServer` strict CSP (`style-src 'self'`, `object-src 'none'`,
/// `frame-ancestors 'none'`, no `'unsafe-inline'`) + zero inline `style=` across all WebUI views.
async fn scenario_webui_strict_csp_no_inline_style() -> Result<u64, String> {
    let wasm_bytes = {
        let mut v = WASM_MAGIC.to_vec();
        v.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        v
    };
    let config = WebServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        allow_non_loopback_unsafe: false,
        daemon_socket_path: PathBuf::from("/tmp/nonexistent-eval-daemon.sock"),
        stream_connector: None,
        initial_target_node: None,
        token: CapabilityToken::generate(),
        wasm_source: WasmAssetSource::Embedded(wasm_bytes),
        max_frame_bytes: MAX_FRAME_BYTES,
        allow_relays: Vec::new(),
        allow_any_wss: false,
    };
    let handle = WebServer::bind(config)
        .await
        .map_err(|e| format!("bind WebServer: {e}"))?;
    let addr = handle.addr();

    // Perform raw HTTP GET / on loopback to inspect the exact Content-Security-Policy header.
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect WebServer: {e}"))?;
    let req = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write GET /: {e}"))?;
    let mut resp_buf = Vec::new();
    stream
        .read_to_end(&mut resp_buf)
        .await
        .map_err(|e| format!("read GET /: {e}"))?;
    let resp_str = String::from_utf8_lossy(&resp_buf);
    let headers_part = resp_str.split("\r\n\r\n").next().unwrap_or("");
    let csp_line = headers_part
        .lines()
        .find(|l| {
            l.to_ascii_lowercase()
                .starts_with("content-security-policy:")
        })
        .ok_or_else(|| format!("missing Content-Security-Policy header:\n{headers_part}"))?;

    for required in [
        "default-src 'none'",
        "style-src 'self'",
        "object-src 'none'",
        "frame-ancestors 'none'",
    ] {
        if !csp_line.contains(required) {
            return Err(format!("strict CSP missing '{required}': {csp_line}"));
        }
    }
    if csp_line.contains("'unsafe-inline'") {
        return Err(format!(
            "main WebUI CSP must NOT permit 'unsafe-inline': {csp_line}"
        ));
    }

    handle.shutdown().await;

    // Verify zero inline `style=` across Transcript, Swarm, and Inbox rendered HTML.
    let mut state = WebUiState::default();
    state.transcript.push(WebTranscriptItem::UserMessage {
        id: Some(EntryId::from("u1")),
        text: "Check CSP compliance".to_owned(),
        mode: PromptMode::Normal,
        from: None,
        delegated_by: None,
    });
    for view in [
        WebView::Transcript,
        WebView::Swarm,
        WebView::Inbox,
        WebView::Project,
    ] {
        state.active_view = view;
        let html = render_app_html(&state);
        if html.contains("style=") {
            return Err(format!(
                "WebUI view {:?} emitted forbidden inline style= attribute",
                view
            ));
        }
    }
    Ok(8)
}

/// 7. Hostile ANSI escape codes & XSS `<script>`/`javascript:` links are neutralized in TUI & WebUI.
fn scenario_tui_webui_xss_ansi_sanitization() -> Result<u64, String> {
    // TUI ANSI neutralization
    let hostile_ansi = "\x1b[31mRED\x1b[0m \x1b]52;c;ZGF0YQ==\x07safe-text";
    let clean_tui = sanitize_tui_text(hostile_ansi);
    if clean_tui.contains('\x1b') || clean_tui.contains('\x07') || !clean_tui.contains("safe-text")
    {
        return Err(format!("TUI ANSI sanitization failed: got {clean_tui:?}"));
    }

    // WebUI XSS neutralization: raw HTML tags must be entity-escaped and javascript: links must NOT become <a href=...>.
    let hostile_md =
        "Hello <script>alert(1)</script> [click](javascript:alert(2)) <img src=x onerror=alert(3)>";
    let html = render_markdown(hostile_md);
    if html.contains("<script>")
        || html.contains("<img")
        || html.contains("<a ")
        || html.contains("href=\"javascript:")
        || !html.contains("&lt;script&gt;")
    {
        return Err(format!("WebUI XSS neutralization failed:\n{html}"));
    }
    Ok(2)
}

fn buffer_to_string(backend: &TestBackend) -> String {
    let buf = backend.buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}
