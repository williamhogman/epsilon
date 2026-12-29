//! Interactive TUI, stdio attach bridge, local WASM WebUI thin RPC bridge (`epsilon web`),
//! and headless `epsilon run` prompt execution (ADRs 0003, 0009, 0010, 0017).

use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use epsilon_proto::{
    DaemonEvent, DirenvMode, EntryKind, EventEnvelope, EventScope, PromptMode, SessionId,
    SessionState, StreamChannel, SwarmRoster, SystemNoticeKind,
};
use epsilon_tui::{AppState, ConnectionTarget, SessionSnapshot, TuiTransport, run_tui};
use epsilon_web::{WASM_MAGIC, WasmAssetSource, WebServer, WebServerConfig};
use serde_json::{Value, json};

use super::{
    AttachArgs, CliError, CliResult, ENV_EPSILON_SESSION, GeminiToolFlags, RunArgs, SetupArgs,
    SshArgs, TuiArgs, WebArgs, non_empty_env_string, resolve_local_workspace,
};
use crate::connect::{DaemonEndpoints, attach_stdio};
use crate::ssh::{
    ReconnectPolicy, ReconnectingTransport, daemon_open_to_tui_snapshot, validate_ssh_host,
    validate_ssh_key_path,
};
use crate::transport::{CliStreamConnector, DaemonTransport, DaemonTransportConnector};

pub(super) async fn run_attach_command(
    endpoints: &DaemonEndpoints,
    args: AttachArgs,
) -> CliResult<()> {
    if !args.stdio {
        return Err(CliError::Usage(
            "`epsilon attach` requires `--stdio` (stdio NDJSON bridge is the only attach mode)"
                .to_owned(),
        ));
    }
    attach_stdio(endpoints, args.autostart).await?;
    Ok(())
}

// -----------------------------------------------------------------------------
// Local WASM WebUI thin RPC bridge (`epsilon web`, `[D55]`, ADR 0017)
// -----------------------------------------------------------------------------

pub(super) const WEB_WASM_BUILD_HINT: &str = "cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release (then pass --wasm target/wasm32-unknown-unknown/release/epsilon_web_ui.wasm, or install via Nix with `nix profile install .`)";

pub(super) fn should_open_browser(
    open: bool,
    no_open: bool,
    json: bool,
    stdout_is_tty: bool,
) -> bool {
    if no_open {
        false
    } else if open {
        true
    } else if json {
        false
    } else {
        stdout_is_tty
    }
}

pub(super) fn missing_web_wasm_error() -> String {
    "epsilon_web_ui.wasm was not found; refusing to serve an empty web UI.\n\
Next steps:\n\
  1. Build locally: cargo build -p epsilon-web-ui --target wasm32-unknown-unknown --release (or pass --wasm <path>)\n\
  2. Install via Nix (bundles CLI + WASM): nix profile install .\n\
  3. Pair a Hosted PWA browser: epsilon pair web\n\
  4. Or pass --allow-missing-wasm for headless HTTP/WS API mode"
        .to_owned()
}

fn validate_wasm_file(path: &Path) -> CliResult<()> {
    let meta = fs::metadata(path).map_err(|err| {
        CliError::Usage(format!("invalid `--wasm` path '{}': {err}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "invalid `--wasm` path '{}': not a regular file",
            path.display()
        )));
    }
    let mut file = fs::File::open(path).map_err(|err| {
        CliError::Usage(format!(
            "failed to read `--wasm` file '{}': {err}",
            path.display()
        ))
    })?;
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() || magic != WASM_MAGIC {
        return Err(CliError::Usage(format!(
            "invalid `--wasm` file '{}': missing WebAssembly magic header (\\0asm)",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn resolve_web_wasm_source(
    explicit: Option<&Path>,
    exe_dir: Option<&Path>,
) -> CliResult<(WasmAssetSource, bool)> {
    if let Some(path) = explicit {
        validate_wasm_file(path)?;
        return Ok((WasmAssetSource::FilePath(path.to_path_buf()), true));
    }

    if let Some(dir) = exe_dir {
        let mut candidates = Vec::with_capacity(4);
        candidates.push(dir.join("epsilon_web_ui.wasm"));
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("share/epsilon/epsilon_web_ui.wasm"));
            candidates.push(parent.join("wasm32-unknown-unknown/release/epsilon_web_ui.wasm"));
            if let Some(grandparent) = parent.parent() {
                candidates
                    .push(grandparent.join("wasm32-unknown-unknown/release/epsilon_web_ui.wasm"));
            }
        }
        for candidate in candidates {
            if validate_wasm_file(&candidate).is_ok() {
                return Ok((WasmAssetSource::FilePath(candidate), true));
            }
        }
    }

    Ok((WasmAssetSource::Unavailable, false))
}

fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let launcher = Some("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let launcher = Some("xdg-open");
    #[cfg(not(unix))]
    let launcher: Option<&str> = None;

    let Some(program) = launcher else {
        eprintln!("warning: automatic browser launch (`--open`) is not supported on this platform");
        return;
    };

    if let Err(err) = std::process::Command::new(program)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        eprintln!("warning: failed to launch browser via `{program}`: {err}");
    }
}

pub(super) async fn run_web_command(transport: &DaemonTransport, args: WebArgs) -> CliResult<()> {
    if let DaemonTransport::SshFallback {
        ref host,
        ref identity_key,
    } = *transport
    {
        validate_ssh_host(host)?;
        if let Some(key) = identity_key {
            validate_ssh_key_path(key)?;
        }
    }

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let (wasm_source, wasm_loaded) =
        resolve_web_wasm_source(args.wasm.as_deref(), exe_dir.as_deref())?;

    if !wasm_loaded && !args.allow_missing_wasm {
        return Err(CliError::Usage(missing_web_wasm_error()));
    }

    // Ensure the target daemon (local, iroh mesh node, or SSH fallback) is reachable before
    // binding the local loopback HTTP/WS bridge.
    let probe_conn = transport.connect().await?;
    let probe_target = probe_conn.target().clone();
    let probe_is_remote = probe_conn.is_remote();
    drop(probe_conn);

    // Install SIGTERM handler before binding / announcing readiness so a rapid SIGTERM
    // immediately after stdout readiness never races with default signal termination.
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let daemon_socket_path = transport
        .local_socket_path()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("remote"));
    let mut config = WebServerConfig::loopback(args.port, &daemon_socket_path)
        .with_stream_connector(Arc::new(CliStreamConnector::new(transport.clone())))
        .with_allow_relays(args.allow_relays)
        .with_allow_any_wss(args.allow_any_wss);
    if let Some(node_sel) = transport.mesh_node_selector() {
        config = config.with_initial_target_node(node_sel);
    }
    config.wasm_source = wasm_source;
    let handle = WebServer::bind(config).await?;

    let url = handle.launch_url();
    let port = handle.port();

    if !wasm_loaded {
        eprintln!("hint: epsilon_web_ui.wasm not found; build it with: {WEB_WASM_BUILD_HINT}");
    }
    if probe_is_remote && !args.json {
        eprintln!("target: {probe_target}");
    }

    {
        let mut out = io::stdout().lock();
        if args.json {
            let payload = json!({
                "url": url,
                "port": port,
                "target": probe_target.label(),
                "daemon_socket": daemon_socket_path.display().to_string(),
                "wasm_loaded": wasm_loaded,
            });
            writeln!(out, "{payload}")?;
        } else {
            writeln!(out, "{url}")?;
        }
        out.flush()?;
    }

    if should_open_browser(
        args.open,
        args.no_open,
        args.json,
        io::stdout().is_terminal(),
    ) {
        open_url_in_browser(&url);
    }

    #[cfg(unix)]
    {
        let ctrl_c = tokio::signal::ctrl_c();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    handle.shutdown().await;
    Ok(())
}

// -----------------------------------------------------------------------------
// Interactive TUI (local, iroh mesh, and SSH fallback via unified DaemonTransport)
// -----------------------------------------------------------------------------

pub(super) const UNCONFIGURED_AUTH_TUI_BANNER: &str = "No model provider configured — run 'epsilon setup' to configure Gemini, OpenAI, or Vertex AI (hot-reloads automatically)";

pub(super) fn should_run_inline_setup(response: &str) -> bool {
    matches!(
        response.trim().to_ascii_lowercase().as_str(),
        "" | "y" | "yes"
    )
}

pub(super) fn should_run_inline_setup_from_read(read_bytes: usize, response: &str) -> bool {
    read_bytes > 0 && should_run_inline_setup(response)
}

pub(super) fn check_tui_tty_available(stdin_tty: bool, stdout_tty: bool) -> CliResult<()> {
    if !stdin_tty || !stdout_tty {
        return Err(CliError::Usage(
            "interactive TUI requires a terminal (stdin and stdout must be TTYs); try `epsilon status`, `epsilon doctor`, `epsilon run \"...\"`, or `epsilon cos ask \"...\"` instead"
                .to_owned(),
        ));
    }
    Ok(())
}

pub(super) async fn run_tui_command(
    transport: DaemonTransport,
    args: TuiArgs,
    offer_inline_setup: bool,
) -> CliResult<()> {
    check_tui_tty_available(io::stdin().is_terminal(), io::stdout().is_terminal())?;

    if let DaemonTransport::SshFallback {
        ref host,
        ref identity_key,
    } = transport
    {
        validate_ssh_host(host)?;
        if let Some(key) = identity_key {
            validate_ssh_key_path(key)?;
        }
    }

    let local_endpoints_for_setup = match &transport {
        DaemonTransport::LocalSocket { endpoints, .. }
            if offer_inline_setup && args.session.is_none() && args.swarm.is_none() =>
        {
            Some(endpoints.clone())
        }
        _ => None,
    };

    let is_remote = transport.is_remote_target();
    let workspace_path = if is_remote {
        args.path.map(|p| p.to_string_lossy().into_owned())
    } else {
        Some(resolve_local_workspace(args.path.as_deref())?)
    };

    let connector = DaemonTransportConnector::new(transport);
    let (tui_transport, _bridge) =
        ReconnectingTransport::connect(connector, ReconnectPolicy::default()).await?;

    // On bare interactive `epsilon` with an unconfigured local daemon, offer a crisp 1-prompt
    // inline `epsilon setup` before entering raw TUI mode (falling back cleanly to the TUI with
    // the warning banner if declined or setup does not complete).
    if let Some(endpoints) = local_endpoints_for_setup
        && let Ok(info) = tui_transport.call("daemon.info", json!({})).await
        && info.get("model_configured").and_then(Value::as_bool) == Some(false)
    {
        print!("No model provider configured yet. Run 'epsilon setup' now? [Y/n] ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        if let Ok(read_bytes) = io::stdin().lock().read_line(&mut line)
            && should_run_inline_setup_from_read(read_bytes, &line)
            && let Err(err) =
                super::setup::run_setup_command(&endpoints, SetupArgs::default()).await
        {
            eprintln!("setup did not complete: {err}\nLaunching TUI...");
        }
    }

    let resolved_target = tui_transport.status().target().clone();
    let effective_workspace =
        if matches!(resolved_target, ConnectionTarget::Local) && workspace_path.is_none() {
            Some(resolve_local_workspace(None)?)
        } else {
            workspace_path
        };

    let initial_state = hydrate_tui_state_with_swarm(
        &tui_transport,
        resolved_target,
        effective_workspace,
        args.session.as_deref(),
        args.swarm.as_deref(),
        args.model.as_deref(),
        &args.gemini_tools,
        args.persistent,
        args.direnv,
    )
    .await?;
    run_tui(tui_transport, initial_state).await?;
    Ok(())
}

pub(super) async fn run_ssh_tui_command(args: SshArgs, ssh_key: Option<&Path>) -> CliResult<()> {
    let transport = DaemonTransport::SshFallback {
        host: args.host,
        identity_key: ssh_key.map(Path::to_path_buf),
    };
    let tui_args = TuiArgs {
        path: args.path.map(PathBuf::from),
        session: args.session,
        swarm: None,
        model: args.model,
        gemini_tools: args.gemini_tools,
        persistent: args.persistent,
        direnv: args.direnv,
    };
    run_tui_command(transport, tui_args, false).await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn hydrate_tui_state<T: TuiTransport>(
    transport: &T,
    target: ConnectionTarget,
    workspace_path: Option<String>,
    explicit_session: Option<&str>,
    model: Option<&str>,
    gemini_tools: &GeminiToolFlags,
    persistent: bool,
    direnv_mode: Option<DirenvMode>,
) -> CliResult<AppState> {
    hydrate_tui_state_with_swarm(
        transport,
        target,
        workspace_path,
        explicit_session,
        None,
        model,
        gemini_tools,
        persistent,
        direnv_mode,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn hydrate_tui_state_with_swarm<T: TuiTransport>(
    transport: &T,
    target: ConnectionTarget,
    workspace_path: Option<String>,
    explicit_session: Option<&str>,
    explicit_swarm: Option<&str>,
    model: Option<&str>,
    gemini_tools: &GeminiToolFlags,
    persistent: bool,
    direnv_mode: Option<DirenvMode>,
) -> CliResult<AppState> {
    let mut state = AppState::new(target);

    // Query daemon.info upfront to surface missing model auth clearly and provide remote home fallback.
    let daemon_info = transport.call("daemon.info", json!({})).await.ok();

    // Fetch existing sessions list for `/sessions` overlay and auto-resume.
    let list_val = transport.call("session.list", json!({})).await?;
    let all_sessions: Vec<epsilon_tui::SessionSummary> = list_val
        .get("sessions")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    if !all_sessions.is_empty() {
        state.apply_sessions_list(all_sessions.clone());
    }

    // Choose target session: explicit `--session`, else explicit `--swarm` coordinator session,
    // else latest session matching workspace, else create a new session in the resolved workspace.
    let (chosen_session_id, created_fresh) = if let Some(sid) = explicit_session {
        (SessionId::from(sid), false)
    } else if let Some(swid) = explicit_swarm {
        let status_val = transport
            .call("swarm.status", json!({ "swarm_id": swid }))
            .await?;
        let roster: SwarmRoster = status_val
            .get("roster")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| {
                CliError::Usage(format!("swarm.status for '{swid}' did not return a roster"))
            })?;
        let member = roster
            .members
            .get("coordinator")
            .or_else(|| roster.members.values().next())
            .ok_or_else(|| {
                CliError::Usage(format!("swarm '{swid}' has no active members to attach to"))
            })?;
        (member.session_id.clone(), false)
    } else if let Some(ws) = workspace_path.as_deref() {
        let existing = all_sessions
            .iter()
            .filter(|s| s.meta.workspace_path == ws)
            .max_by_key(|s| s.meta.created_at_ms)
            .map(|s| s.meta.session_id.clone());
        match existing {
            Some(id) => (id, false),
            None => (
                create_session_via_transport(
                    transport,
                    ws,
                    model,
                    gemini_tools,
                    persistent,
                    direnv_mode,
                )
                .await?,
                true,
            ),
        }
    } else if let Some(latest) = all_sessions.iter().max_by_key(|s| s.meta.created_at_ms) {
        (latest.meta.session_id.clone(), false)
    } else {
        // Remote SSH without explicit path and zero prior sessions: fall back to remote home_dir.
        let info = match daemon_info.as_ref() {
            Some(info) => info.clone(),
            None => transport.call("daemon.info", json!({})).await?,
        };
        let remote_ws = info
            .get("home_dir")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_owned();
        (
            create_session_via_transport(
                transport,
                &remote_ws,
                model,
                gemini_tools,
                persistent,
                direnv_mode,
            )
            .await?,
            true,
        )
    };

    if !created_fresh && (gemini_tools.any_set() || persistent || direnv_mode.is_some()) {
        let mut tool_params = json!({ "session_id": chosen_session_id });
        if let Some(obj) = tool_params.as_object_mut() {
            gemini_tools.insert_enabled_into(obj, true);
            if persistent {
                obj.insert("persistent_mode".to_owned(), json!(true));
            }
            if let Some(mode) = direnv_mode {
                obj.insert("direnv_mode".to_owned(), json!(mode));
            }
        }
        let _ = transport.call("session.set_tools", tool_params).await?;
    }

    let open_val = transport
        .call("session.open", json!({ "session_id": chosen_session_id }))
        .await?;
    let snapshot: SessionSnapshot =
        match serde_json::from_value::<SessionSnapshot>(open_val.clone()) {
            Ok(snap) => snap,
            Err(_) => daemon_open_to_tui_snapshot(&open_val)?,
        };

    let session_id = snapshot.meta.session_id.clone();
    let after_seq = snapshot.last_seq;
    let swarm_id = snapshot.meta.swarm_id.clone();
    state.apply_session_snapshot(snapshot);

    // Subscribe to live sequenced events starting right after the snapshot's `last_seq` (`PR-05`).
    let scope = EventScope::Session(session_id);
    transport
        .call(
            "events.subscribe",
            json!({ "scope": scope, "after_seq": after_seq }),
        )
        .await?;

    if let Some(swid) = swarm_id {
        let swarm_scope = EventScope::Swarm(swid);
        let _ = transport
            .call(
                "events.subscribe",
                json!({ "scope": swarm_scope, "after_seq": 0 }),
            )
            .await;
    }

    if let Some(info) = daemon_info.as_ref()
        && info.get("model_configured").and_then(Value::as_bool) == Some(false)
    {
        state.set_status_message(format!("Warning: {UNCONFIGURED_AUTH_TUI_BANNER}"));
    }

    Ok(state)
}

async fn create_session_via_transport<T: TuiTransport>(
    transport: &T,
    workspace_path: &str,
    model: Option<&str>,
    gemini_tools: &GeminiToolFlags,
    persistent: bool,
    direnv_mode: Option<DirenvMode>,
) -> CliResult<SessionId> {
    let mut params = json!({ "workspace_path": workspace_path });
    if let Some(obj) = params.as_object_mut() {
        if let Some(m) = model {
            obj.insert("model".to_owned(), Value::String(m.to_owned()));
        }
        gemini_tools.insert_enabled_into(obj, true);
        if persistent {
            obj.insert("persistent_mode".to_owned(), json!(true));
        }
        if let Some(mode) = direnv_mode {
            obj.insert("direnv_mode".to_owned(), json!(mode));
        }
    }
    let created = transport.call("session.create", params).await?;
    let sid_str = created
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CliError::Usage("daemon session.create response missing 'session_id'".to_owned())
        })?;
    Ok(SessionId::from(sid_str))
}

// -----------------------------------------------------------------------------
// Headless `epsilon run`
// -----------------------------------------------------------------------------

fn resolve_run_session(args: &RunArgs, env_session: Option<&str>) -> CliResult<Option<SessionId>> {
    let session = args.session.as_deref().or(env_session);
    if session.is_some() && !args.skills.is_empty() {
        return Err(CliError::Usage(
            "`--skill` requires a fresh session. Omit `--session` and unset `EPSILON_SESSION`."
                .to_owned(),
        ));
    }
    Ok(session.map(SessionId::from))
}

fn run_create_params(args: &RunArgs, cwd: &str) -> Value {
    let mut params = json!({ "workspace_path": cwd });
    if let Some(obj) = params.as_object_mut() {
        if !args.skills.is_empty() {
            obj.insert("skills".to_owned(), json!(args.skills));
        }
        if let Some(model) = args.model.as_deref() {
            obj.insert("model".to_owned(), Value::String(model.to_owned()));
        }
        args.gemini_tools.insert_enabled_into(obj, true);
        if args.persistent {
            obj.insert("persistent_mode".to_owned(), json!(true));
        }
        if let Some(mode) = args.direnv {
            obj.insert("direnv_mode".to_owned(), json!(mode));
        }
    }
    params
}

pub(super) async fn run_prompt_command(
    transport: &DaemonTransport,
    args: RunArgs,
) -> CliResult<()> {
    if args.prompt.trim().is_empty() {
        return Err(CliError::Usage("prompt must not be empty".to_owned()));
    }

    let target = resolve_run_session(&args, non_empty_env_string(ENV_EPSILON_SESSION).as_deref())?;
    let conn = transport.connect().await?;
    let client = conn.client();
    let session_id = match target {
        Some(sid) => {
            if args.model.is_some()
                || args.gemini_tools.any_set()
                || args.persistent
                || args.direnv.is_some()
            {
                let mut update_params = json!({ "session_id": sid });
                if let Some(obj) = update_params.as_object_mut() {
                    if let Some(ref model) = args.model {
                        obj.insert("model".to_owned(), Value::String(model.clone()));
                    }
                    args.gemini_tools.insert_enabled_into(obj, true);
                    if args.persistent {
                        obj.insert("persistent_mode".to_owned(), json!(true));
                    }
                    if let Some(mode) = args.direnv {
                        obj.insert("direnv_mode".to_owned(), json!(mode));
                    }
                }
                client.call("session.set_model", update_params).await?;
            }
            sid
        }
        None => {
            let cwd = if conn.is_remote() {
                match args.cwd.as_deref() {
                    Some(path) => path.to_string_lossy().into_owned(),
                    None => {
                        let info = client.call("daemon.info", json!({})).await?;
                        info.get("home_dir")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                CliError::Usage(
                                    "remote daemon.info missing 'home_dir'; pass explicit `--cwd <remote-path>`"
                                        .to_owned(),
                                )
                            })?
                            .to_owned()
                    }
                }
            } else {
                resolve_local_workspace(args.cwd.as_deref())?
            };
            let create_params = run_create_params(&args, &cwd);
            let created = client.call("session.create", create_params).await?;
            let sid = created
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| CliError::Usage("session.create missing session_id".to_owned()))?;
            SessionId::from(sid)
        }
    };

    let scope = EventScope::Session(session_id.clone());
    let (_ack, mut event_rx) = client.subscribe(scope, None).await?;

    let mode: PromptMode = args.mode.into();
    let prompt_id = generate_run_prompt_id();
    let prompt_fut = client.call(
        "session.prompt",
        json!({
            "session_id": session_id,
            "text": args.prompt,
            "mode": mode,
            "wait": true,
            "prompt_id": prompt_id,
        }),
    );
    tokio::pin!(prompt_fut);

    let mut renderer = RunEventRenderer::new(args.json, prompt_id);

    let response = loop {
        tokio::select! {
            res = &mut prompt_fut => break res,
            maybe_env = event_rx.recv() => {
                if let Some(env) = maybe_env {
                    renderer.handle_event_stdio(&env);
                }
            }
        }
    };

    // Drain any buffered events already queued before the prompt response frame arrived.
    while let Ok(env) = event_rx.try_recv() {
        renderer.handle_event_stdio(&env);
    }

    let result = match response {
        Ok(res) => res,
        Err(err) => {
            // `session.prompt` returned the authoritative RPC error; do not duplicate
            // buffered `TurnError` frames already surfaced by the CLI error handler.
            return Err(err.into());
        }
    };
    if !args.json && !renderer.turn_errors.is_empty() {
        let mut stderr = io::stderr().lock();
        for msg in &renderer.turn_errors {
            let _ = writeln!(stderr, "turn error: {msg}");
        }
        let _ = stderr.flush();
    }
    let cancelled = result
        .get("summary")
        .and_then(|s| s.get("cancelled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let expected_turns = result
        .get("summary")
        .and_then(|s| s.get("model_turns"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let was_running = result
        .get("was_running")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_mid_turn_steer = mode == PromptMode::Steer && was_running;

    // The server's `events.subscribe` forwarder runs concurrently with the `session.prompt` RPC
    // response writer on the same connection. Because the daemon flushes all session events into
    // `EventHub` before resolving `session.prompt`, wait briefly for our final `TurnCompleted`
    // frame if it is still in flight on the socket so committed turn output is never dropped.
    if !cancelled && !renderer.drain_complete(expected_turns, is_mid_turn_steer) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !renderer.drain_complete(expected_turns, is_mid_turn_steer) {
            match tokio::time::timeout_at(deadline, event_rx.recv()).await {
                Ok(Some(env)) => renderer.handle_event_stdio(&env),
                Ok(None) | Err(_) => break,
            }
        }
        while let Ok(env) = event_rx.try_recv() {
            renderer.handle_event_stdio(&env);
        }
    }

    if args.json {
        println!("{}", serde_json::to_string(&result)?);
    } else if renderer.printed_text && !renderer.ends_with_newline {
        println!();
    }
    let _ = io::stdout().flush();

    if cancelled {
        let msg = "prompt cancelled".to_owned();
        return Err(if args.json {
            CliError::ReportedJson(msg)
        } else {
            CliError::Cancelled(msg)
        });
    }
    Ok(())
}

static NEXT_RUN_PROMPT_SEQ: AtomicU64 = AtomicU64::new(1);

fn generate_run_prompt_id() -> String {
    let pid = std::process::id();
    let seq = NEXT_RUN_PROMPT_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("run-{pid}-{nanos}-{seq}")
}

/// Stateful event renderer for headless `epsilon run` (`CLI-01`, `CLI-02`, `CLI-04`).
///
/// - Tracks active prompt ownership via `SessionEntry.idempotency_key` on `UserMessage` entries
///   so concurrent follow-up / steer callers never print another caller's turn output (`CLI-04`).
/// - Buffers `TurnTextDelta` per attempt and flushes strictly on `TurnCompleted`, clearing the
///   ephemeral draft on `TurnRetryScheduled { clear_partial_draft: true }`, `TurnStarted`,
///   `TurnError`, or ownership handoff so discarded retry drafts never reach stdout (`CLI-01`).
pub(super) struct RunEventRenderer {
    json_mode: bool,
    prompt_id: String,
    seen_my_prompt: bool,
    active_is_mine: bool,
    pending_draft: String,
    pub(super) printed_text: bool,
    pub(super) ends_with_newline: bool,
    my_completed_turns: usize,
    seen_idle_since_last_turn: bool,
    pub(super) turn_errors: Vec<String>,
}

impl RunEventRenderer {
    pub(super) fn new(json_mode: bool, prompt_id: impl Into<String>) -> Self {
        Self {
            json_mode,
            prompt_id: prompt_id.into(),
            seen_my_prompt: false,
            active_is_mine: false,
            pending_draft: String::new(),
            printed_text: false,
            ends_with_newline: true,
            my_completed_turns: 0,
            seen_idle_since_last_turn: false,
            turn_errors: Vec::new(),
        }
    }

    pub(super) fn drain_complete(&self, expected_turns: usize, is_mid_turn_steer: bool) -> bool {
        if !self.seen_my_prompt {
            return false;
        }
        if !self.active_is_mine {
            return true;
        }
        if expected_turns == 0 {
            return true;
        }
        if is_mid_turn_steer {
            self.my_completed_turns >= 1
                && self.seen_idle_since_last_turn
                && self.pending_draft.is_empty()
        } else {
            self.my_completed_turns >= expected_turns && self.pending_draft.is_empty()
        }
    }

    fn handle_event_stdio(&mut self, env: &EventEnvelope) {
        let mut out = io::stdout().lock();
        let mut err = io::stderr().lock();
        self.handle_event(env, &mut out, &mut err);
    }

    pub(super) fn handle_event<WOut: Write, WErr: Write>(
        &mut self,
        env: &EventEnvelope,
        out: &mut WOut,
        err: &mut WErr,
    ) {
        if let DaemonEvent::SessionEntryAppended { entry, .. } = &env.event {
            match &entry.kind {
                EntryKind::UserMessage { .. } => {
                    let is_mine = entry.idempotency_key.as_deref() == Some(self.prompt_id.as_str());
                    if is_mine {
                        self.seen_my_prompt = true;
                        self.active_is_mine = true;
                        self.pending_draft.clear();
                        self.seen_idle_since_last_turn = false;
                    } else {
                        if self.active_is_mine {
                            self.pending_draft.clear();
                        }
                        self.active_is_mine = false;
                    }
                }
                EntryKind::SystemNotice {
                    kind:
                        SystemNoticeKind::ScheduleTriggered
                        | SystemNoticeKind::SwarmMention
                        | SystemNoticeKind::StallCheck
                        | SystemNoticeKind::TaskCompleted
                        | SystemNoticeKind::DrainResumed,
                    ..
                } => {
                    if self.active_is_mine {
                        self.pending_draft.clear();
                    }
                    self.active_is_mine = false;
                }
                _ => {}
            }
        }

        if !self.active_is_mine {
            return;
        }

        if self.json_mode {
            match &env.event {
                DaemonEvent::TurnStarted { .. } => {
                    self.seen_idle_since_last_turn = false;
                }
                DaemonEvent::TurnCompleted { .. } => {
                    self.my_completed_turns += 1;
                }
                DaemonEvent::SessionStateChanged {
                    state: SessionState::Idle,
                    ..
                } if self.my_completed_turns > 0 => {
                    self.seen_idle_since_last_turn = true;
                }
                _ => {}
            }
            if let Ok(line) = serde_json::to_string(env) {
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
            return;
        }

        match &env.event {
            DaemonEvent::TurnStarted { .. } => {
                self.pending_draft.clear();
                self.seen_idle_since_last_turn = false;
            }
            DaemonEvent::TurnTextDelta { delta, .. } => {
                self.pending_draft.push_str(delta);
            }
            DaemonEvent::TurnRetryScheduled {
                clear_partial_draft: true,
                ..
            } => {
                self.pending_draft.clear();
            }
            DaemonEvent::TurnCompleted { .. } => {
                self.my_completed_turns += 1;
                if !self.pending_draft.is_empty() {
                    let _ = out.write_all(self.pending_draft.as_bytes());
                    let _ = out.flush();
                    self.printed_text = true;
                    self.ends_with_newline = self.pending_draft.ends_with('\n');
                    self.pending_draft.clear();
                }
            }
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            } if self.my_completed_turns > 0 => {
                self.seen_idle_since_last_turn = true;
            }
            DaemonEvent::BashOutputChunk { channel, chunk, .. } => match channel {
                StreamChannel::Stdout => {
                    let _ = out.write_all(chunk.as_bytes());
                    let _ = out.flush();
                    self.printed_text = true;
                    self.ends_with_newline = chunk.ends_with('\n');
                }
                StreamChannel::Stderr => {
                    let _ = err.write_all(chunk.as_bytes());
                    let _ = err.flush();
                }
            },
            DaemonEvent::TurnError { message, .. } => {
                self.pending_draft.clear();
                if self.turn_errors.last().map(String::as_str) != Some(message.as_str()) {
                    self.turn_errors.push(message.clone());
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod run_skill_tests {
    use super::*;
    use crate::commands::{Commands, parse_cli_from};

    fn parse_run<const N: usize>(argv: [&str; N]) -> RunArgs {
        let cli = parse_cli_from(argv).expect("valid run arguments");
        let Some(Commands::Run(args)) = cli.command else {
            panic!("expected run");
        };
        args
    }

    #[test]
    fn run_skills_reach_create_in_order_with_model_options() {
        let args = parse_run([
            "epsilon",
            "run",
            "--skill",
            " global:review ",
            "check changes",
            "--skill=builtin:contrastive-probe",
            "--skill",
            "repo:lint",
            "--model",
            "test-model",
            "--google-search",
            "--persistent",
            "--direnv",
            "off",
        ]);
        assert_eq!(args.prompt, "check changes");
        assert_eq!(resolve_run_session(&args, None).unwrap(), None);
        assert_eq!(
            run_create_params(&args, "/workspace"),
            json!({
                "workspace_path": "/workspace",
                "skills": ["global:review", "builtin:contrastive-probe", "repo:lint"],
                "model": "test-model",
                "google_search": true,
                "persistent_mode": true,
                "direnv_mode": "off",
            })
        );
    }

    #[test]
    fn run_skills_reject_malformed_or_missing_references() {
        for bad in [
            "review",
            "unknown:review",
            "repo:../lint",
            "global:",
            "global:a,b",
        ] {
            let err = parse_cli_from([
                "epsilon",
                "run",
                "check",
                "--skill=global:ok",
                "--skill",
                bad,
            ])
            .expect_err("invalid second skill");
            assert!(err.to_string().contains("--skill"), "{err}");
        }
        assert!(parse_cli_from(["epsilon", "run", "check", "--skill"]).is_err());
    }

    #[test]
    fn prompt_alias_keeps_skill_like_text_after_separator_literal() {
        let args = parse_run([
            "epsilon",
            "prompt",
            "--skill",
            "global:review",
            "--",
            "--skill=literal",
        ]);
        assert_eq!(args.prompt, "--skill=literal");
        assert_eq!(args.skills, ["global:review"]);
    }

    #[test]
    fn run_skills_reject_explicit_and_inherited_sessions() {
        let explicit = parse_run([
            "epsilon",
            "run",
            "check",
            "--session",
            "existing",
            "--model",
            "other",
            "--skill=global:review",
        ]);
        let implicit = parse_run(["epsilon", "run", "check", "--skill=global:review"]);
        for (args, env_session) in [(&explicit, None), (&implicit, Some("existing"))] {
            let err = resolve_run_session(args, env_session)
                .expect_err("cannot boot an existing session");
            assert!(matches!(err, CliError::Usage(_)));
            for hint in ["--skill", "fresh session", "--session", "EPSILON_SESSION"] {
                assert!(err.to_string().contains(hint), "{err}");
            }
        }
    }

    #[test]
    fn run_without_skills_preserves_payload_and_session_precedence() {
        let args = parse_run(["epsilon", "run", "--", "--skill"]);
        assert_eq!(args.prompt, "--skill");
        assert_eq!(
            run_create_params(&args, "/workspace"),
            json!({"workspace_path": "/workspace"})
        );
        assert_eq!(
            resolve_run_session(&args, Some("inherited")).unwrap(),
            Some(SessionId::from("inherited"))
        );
        let explicit = parse_run(["epsilon", "run", "check", "--session", "explicit"]);
        assert_eq!(
            resolve_run_session(&explicit, Some("inherited")).unwrap(),
            Some(SessionId::from("explicit"))
        );
    }

    #[test]
    fn run_event_renderer_buffers_and_deduplicates_turn_errors_without_eager_stderr() {
        let sid = SessionId::from("sess-run-err");
        let mut renderer = RunEventRenderer::new(false, "run-p1");
        let mut out = Vec::new();
        let mut err = Vec::new();

        let user_entry = epsilon_proto::SessionEntry {
            id: epsilon_proto::EntryId::from("e1"),
            parent_id: None,
            ts_ms: 1,
            idempotency_key: Some("run-p1".to_owned()),
            kind: EntryKind::UserMessage {
                text: "hi".to_owned(),
                mode: PromptMode::Normal,
                from: None,
                delegated_by: None,
            },
        };
        let env_user = EventEnvelope {
            seq: 1,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::SessionEntryAppended {
                session_id: sid.clone(),
                entry: user_entry,
            },
        };
        renderer.handle_event(&env_user, &mut out, &mut err);

        for seq in [2u64, 3u64] {
            let env_err = EventEnvelope {
                seq,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnError {
                    session_id: sid.clone(),
                    message: "Gemini model client is not configured; run 'epsilon setup'"
                        .to_owned(),
                },
            };
            renderer.handle_event(&env_err, &mut out, &mut err);
        }

        assert!(
            err.is_empty(),
            "TurnError must be buffered rather than eagerly duplicated on stderr"
        );
        assert_eq!(renderer.turn_errors.len(), 1);
        assert!(renderer.turn_errors[0].contains("epsilon setup"));
    }
}
