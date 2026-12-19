//! Interactive TUI, stdio attach bridge, local WASM WebUI thin RPC bridge (`epsilon web`),
//! and headless `epsilon run` prompt execution (ADRs 0003, 0009, 0010, 0017).

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_daemon::RpcClient;
use epsilon_proto::{DaemonEvent, DirenvMode, EventScope, PromptMode, SessionId, StreamChannel};
use epsilon_tui::{AppState, ConnectionTarget, SessionSnapshot, TuiTransport, run_tui};
use epsilon_web::{WASM_MAGIC, WasmAssetSource, WebServer, WebServerConfig};
use serde_json::{Value, json};

use super::{
    AttachArgs, CliError, CliResult, ENV_EPSILON_SESSION, GeminiToolFlags, RunArgs, SshArgs,
    TuiArgs, WebArgs, non_empty_env_string, resolve_local_workspace,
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
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let (wasm_source, wasm_loaded) =
        resolve_web_wasm_source(args.wasm.as_deref(), exe_dir.as_deref())?;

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
        .with_stream_connector(Arc::new(CliStreamConnector::new(transport.clone())));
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

    if args.open {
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

pub(super) fn check_tui_tty_available(stdin_tty: bool, stdout_tty: bool) -> CliResult<()> {
    if !stdin_tty || !stdout_tty {
        return Err(CliError::Usage(
            "interactive TUI requires a terminal (stdin and stdout must be TTYs); try `epsilon status`, `epsilon doctor`, `epsilon run \"...\"`, or `epsilon cos ask \"...\"` instead"
                .to_owned(),
        ));
    }
    Ok(())
}

pub(super) async fn run_tui_command(transport: DaemonTransport, args: TuiArgs) -> CliResult<()> {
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

    let is_remote = transport.is_remote_target();
    let workspace_path = if is_remote {
        args.path.map(|p| p.to_string_lossy().into_owned())
    } else {
        Some(resolve_local_workspace(args.path.as_deref())?)
    };

    let connector = DaemonTransportConnector::new(transport);
    let (tui_transport, _bridge) =
        ReconnectingTransport::connect(connector, ReconnectPolicy::default()).await?;
    let resolved_target = tui_transport.status().target().clone();
    let effective_workspace =
        if matches!(resolved_target, ConnectionTarget::Local) && workspace_path.is_none() {
            Some(resolve_local_workspace(None)?)
        } else {
            workspace_path
        };

    let initial_state = hydrate_tui_state(
        &tui_transport,
        resolved_target,
        effective_workspace,
        args.session.as_deref(),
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
        model: args.model,
        gemini_tools: args.gemini_tools,
        persistent: args.persistent,
        direnv: args.direnv,
    };
    run_tui_command(transport, tui_args).await
}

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

    // Choose target session: explicit `--session`, else latest session matching workspace, else
    // create a new session in the resolved workspace.
    let (chosen_session_id, created_fresh) = if let Some(sid) = explicit_session {
        (SessionId::from(sid), false)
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

    if !created_fresh && (gemini_tools.any_set() || persistent) {
        let mut tool_params = json!({ "session_id": chosen_session_id });
        if let Some(obj) = tool_params.as_object_mut() {
            gemini_tools.insert_enabled_into(obj, true);
            if persistent {
                obj.insert("persistent_mode".to_owned(), json!(true));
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
        let reason = info
            .get("model_auth_error")
            .and_then(Value::as_str)
            .unwrap_or("Gemini authentication is not configured");
        state.set_status_message(format!(
            "Warning: {reason} — set GEMINI_API_KEY and run `epsilon daemon stop` to restart"
        ));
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

pub(super) async fn run_prompt_command(
    client: &RpcClient,
    is_remote: bool,
    args: RunArgs,
) -> CliResult<()> {
    if args.prompt.trim().is_empty() {
        return Err(CliError::Usage("prompt must not be empty".to_owned()));
    }

    let session_id = match args
        .session
        .or_else(|| non_empty_env_string(ENV_EPSILON_SESSION))
    {
        Some(sid) => {
            let sid = SessionId::from(sid);
            if args.model.is_some() || args.gemini_tools.any_set() || args.persistent {
                let mut update_params = json!({ "session_id": sid });
                if let Some(obj) = update_params.as_object_mut() {
                    if let Some(ref model) = args.model {
                        obj.insert("model".to_owned(), Value::String(model.clone()));
                    }
                    args.gemini_tools.insert_enabled_into(obj, true);
                    if args.persistent {
                        obj.insert("persistent_mode".to_owned(), json!(true));
                    }
                }
                client.call("session.set_model", update_params).await?;
            }
            sid
        }
        None => {
            let cwd = if is_remote {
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
            let mut create_params = json!({ "workspace_path": cwd });
            if let Some(obj) = create_params.as_object_mut() {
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
    let prompt_fut = client.call(
        "session.prompt",
        json!({
            "session_id": session_id,
            "text": args.prompt,
            "mode": mode,
            "wait": true,
        }),
    );
    tokio::pin!(prompt_fut);

    let mut printed_text = false;
    let mut ends_with_newline = true;

    let response = loop {
        tokio::select! {
            res = &mut prompt_fut => break res,
            maybe_env = event_rx.recv() => {
                if let Some(env) = maybe_env {
                    render_run_event(&env, args.json, &mut printed_text, &mut ends_with_newline);
                }
            }
        }
    };

    // Drain any buffered events already queued before the prompt response frame arrived.
    while let Ok(env) = event_rx.try_recv() {
        render_run_event(&env, args.json, &mut printed_text, &mut ends_with_newline);
    }

    let result = response?;
    if args.json {
        println!("{}", serde_json::to_string(&result)?);
    } else if printed_text && !ends_with_newline {
        println!();
    }
    let _ = io::stdout().flush();
    Ok(())
}

fn render_run_event(
    env: &epsilon_proto::EventEnvelope,
    json_mode: bool,
    printed_text: &mut bool,
    ends_with_newline: &mut bool,
) {
    if json_mode {
        if let Ok(line) = serde_json::to_string(env) {
            println!("{line}");
            let _ = io::stdout().flush();
        }
        return;
    }

    match &env.event {
        DaemonEvent::TurnTextDelta { delta, .. } => {
            print!("{delta}");
            let _ = io::stdout().flush();
            *printed_text = true;
            *ends_with_newline = delta.ends_with('\n');
        }
        DaemonEvent::BashOutputChunk { channel, chunk, .. } => match channel {
            StreamChannel::Stdout => {
                print!("{chunk}");
                let _ = io::stdout().flush();
                *printed_text = true;
                *ends_with_newline = chunk.ends_with('\n');
            }
            StreamChannel::Stderr => {
                eprint!("{chunk}");
                let _ = io::stderr().flush();
            }
        },
        DaemonEvent::TurnError { message, .. } => {
            eprintln!("turn error: {message}");
            let _ = io::stderr().flush();
        }
        _ => {}
    }
}
