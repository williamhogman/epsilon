//! Deterministic zero-sleep E2E test for `EPS-TRIAGE-002`: distinct `last_settled` turn results
//! on `swarm.status` and late `epsilon swarm wait` after faulted settlement and recovery.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_cli::commands::await_swarm_members;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelMessageRole, ModelPart,
    ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{MemberState, SwarmId, TokenUsage};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::watch;

fn init_git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@epsilon.local"][..],
        &["config", "user.name", "Epsilon Test"][..],
        &["commit", "--allow-empty", "-q", "-m", "init"][..],
    ] {
        let out = StdCommand::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(out.status.success(), "git {args:?} failed");
    }
}

fn ok_text_events(text: &str) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 8,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 4,
                total_tokens: 12,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

type ScriptedEvents = Vec<CoreResult<ModelStreamEvent>>;

struct TurnGate {
    entered_tx: watch::Sender<bool>,
    release_rx: watch::Receiver<bool>,
    triggered: bool,
}

struct GateHandle {
    entered_rx: watch::Receiver<bool>,
    release_tx: watch::Sender<bool>,
}

impl GateHandle {
    async fn wait_entered(&mut self) {
        tokio::time::timeout(Duration::from_secs(15), self.entered_rx.wait_for(|&v| v))
            .await
            .expect("timed out waiting for gated turn to enter")
            .expect("entered watch closed");
    }

    fn release(&self) {
        self.release_tx.send_replace(true);
    }
}

struct ScriptedGateModelClient {
    gates: Mutex<BTreeMap<String, TurnGate>>,
    scripts: Mutex<Vec<(String, VecDeque<CoreResult<ScriptedEvents>>)>>,
}

impl ScriptedGateModelClient {
    fn new() -> Self {
        Self {
            gates: Mutex::new(BTreeMap::new()),
            scripts: Mutex::new(Vec::new()),
        }
    }

    fn add_gate(&self, needle: &str) -> GateHandle {
        let (entered_tx, entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        self.gates.lock().unwrap_or_else(|p| p.into_inner()).insert(
            needle.to_owned(),
            TurnGate {
                entered_tx,
                release_rx,
                triggered: false,
            },
        );
        GateHandle {
            entered_rx,
            release_tx,
        }
    }

    fn push_script(&self, needle: &str, response: CoreResult<ScriptedEvents>) {
        let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, q)) = guard.iter_mut().find(|(k, _)| k == needle) {
            q.push_back(response);
        } else {
            let mut q = VecDeque::new();
            q.push_back(response);
            guard.push((needle.to_owned(), q));
        }
    }

    fn latest_user_text(request: &ModelRequest) -> String {
        for msg in request.contents.iter().rev() {
            if msg.role == ModelMessageRole::User {
                let mut out = String::new();
                for part in &msg.parts {
                    if let ModelPart::Text { text, .. } = part {
                        out.push_str(text);
                    }
                }
                return out;
            }
        }
        String::new()
    }
}

#[async_trait]
impl ModelClient for ScriptedGateModelClient {
    async fn stream_turn(&self, request: ModelRequest) -> CoreResult<ModelEventStream> {
        let user_text = Self::latest_user_text(&request);

        let release_rx = {
            let mut guard = self.gates.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, gate) in guard.iter_mut() {
                if user_text.contains(needle.as_str()) && !gate.triggered {
                    gate.triggered = true;
                    gate.entered_tx.send_replace(true);
                    found = Some(gate.release_rx.clone());
                    break;
                }
            }
            found
        };

        if let Some(mut rx) = release_rx {
            tokio::time::timeout(Duration::from_secs(15), rx.wait_for(|&v| v))
                .await
                .expect("timed out waiting for gate release")
                .expect("release watch closed");
        }

        let scripted = {
            let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, q) in guard.iter_mut() {
                if user_text.contains(needle.as_str())
                    && let Some(item) = q.pop_front()
                {
                    found = Some(item);
                    break;
                }
            }
            found
        };

        match scripted {
            Some(Ok(events)) => Ok(Box::pin(stream::iter(events))),
            Some(Err(err)) => Err(err),
            None => Ok(Box::pin(stream::iter(ok_text_events("default-ok")))),
        }
    }
}

#[tokio::test]
async fn late_swarm_wait_after_faulted_turn_and_recovery_exposes_distinct_last_settled() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedGateModelClient::new());
    let mut gate_t1 = model.add_gate("turn-1-fault-trigger");
    model.push_script(
        "turn-1-fault-trigger",
        Err(CoreError::Model(
            "Gemini API error (HTTP 400): permanent-400-fault".to_owned(),
        )),
    );
    model.push_script("daemon fault alert", Ok(ok_text_events("coord-ack")));
    model.push_script("turn-2-recover", Ok(ok_text_events("recovered-ok")));

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let socket_path = running.socket_path().to_path_buf();
    let client = RpcClient::connect_unix(&socket_path)
        .await
        .expect("connect client");

    let swarm_id = SwarmId::from("sw-last-settled");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id.as_str(),
                "title": "Last Settled E2E",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id.as_str(),
                "name": "w-late",
                "workspace_mode": "inherit",
                "brief": "turn-1-fault-trigger",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();

    // Wait until Turn 1 is strictly in flight inside `stream_turn`.
    gate_t1.wait_entered().await;

    // 1. Active `await_swarm_members` watching Turn 1 settle into faulted `Waiting`.
    let active_sock = socket_path.clone();
    let active_swarm = swarm_id.clone();
    let active_wait_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&active_sock)
            .await
            .expect("connect active waiter");
        await_swarm_members(
            &c,
            &active_swarm,
            &["w-late".to_owned()],
            Duration::from_secs(15),
            false,
        )
        .await
        .expect("active await_swarm_members")
    });

    gate_t1.release();

    let active_res = tokio::time::timeout(Duration::from_secs(15), active_wait_task)
        .await
        .expect("active wait timeout")
        .expect("active wait join");
    assert!(active_res.settled);
    assert!(!active_res.timed_out);
    assert!(active_res.any_faulted);
    assert_eq!(active_res.members.len(), 1);
    let m1 = &active_res.members[0];
    assert_eq!(m1.name, "w-late");
    assert_eq!(m1.state, MemberState::Waiting);
    assert!(m1.faulted);
    assert!(
        m1.error
            .as_deref()
            .is_some_and(|e| e.contains("permanent-400-fault"))
    );
    let ls1_active = m1
        .last_settled
        .as_ref()
        .expect("active wait must expose last_settled");
    assert_eq!(ls1_active.turn_seq, 1);
    assert_eq!(ls1_active.session_id.as_str(), worker_sid);
    assert!(ls1_active.faulted);
    let ls1_active_json = serde_json::to_value(ls1_active).expect("serialize last_settled");
    assert_eq!(ls1_active_json["outcome"], json!("faulted"));
    let turn1_id = ls1_active.turn_id.clone();

    // 2. FRESH, LATE `await_swarm_members` after settlement has ALREADY completed!
    let late_client = RpcClient::connect_unix(&socket_path)
        .await
        .expect("connect late client");
    let late_res = await_swarm_members(
        &late_client,
        &swarm_id,
        &["w-late".to_owned()],
        Duration::from_secs(15),
        false,
    )
    .await
    .expect("late await_swarm_members");
    assert!(late_res.settled);
    assert!(!late_res.timed_out);
    assert!(late_res.any_faulted);
    assert_eq!(late_res.members.len(), 1);
    let m_late = &late_res.members[0];
    assert_eq!(m_late.state, MemberState::Waiting);
    assert!(m_late.faulted);
    assert!(
        m_late
            .error
            .as_deref()
            .is_some_and(|e| e.contains("permanent-400-fault")),
        "late wait error must include permanent-400-fault, got: {:?}",
        m_late.error
    );
    let ls_late = m_late
        .last_settled
        .as_ref()
        .expect("late wait must expose last_settled");
    assert_eq!(ls_late.session_id.as_str(), worker_sid);
    assert_eq!(ls_late.turn_seq, 1);
    assert_eq!(ls_late.turn_id, turn1_id);
    assert!(ls_late.end_entry_id.is_some());
    assert!(ls_late.faulted);
    assert!(
        ls_late
            .error
            .as_deref()
            .is_some_and(|e| e.contains("permanent-400-fault"))
    );
    let lf1 = ls_late
        .last_fault
        .as_ref()
        .expect("Turn 1 last_fault must be populated");
    assert_eq!(lf1.session_id.as_str(), worker_sid);
    assert_eq!(lf1.turn_seq, 1);
    assert_eq!(lf1.turn_id, turn1_id);
    assert!(lf1.error.contains("permanent-400-fault"));

    // 2b. Inspect `swarm.status` directly.
    let status_val = client
        .call("swarm.status", json!({ "swarm_id": swarm_id.as_str() }))
        .await
        .expect("swarm.status");
    assert_eq!(
        status_val["roster"]["members"]["w-late"]["state"],
        json!("waiting")
    );
    let status_ls1 = &status_val["last_settled"]["w-late"];
    assert_eq!(status_ls1["session_id"], json!(worker_sid));
    assert_eq!(status_ls1["turn_seq"], json!(1));
    assert_eq!(status_ls1["turn_id"], json!(turn1_id));
    assert!(status_ls1["end_entry_id"].as_str().is_some());
    assert_eq!(status_ls1["outcome"], json!("faulted"));
    assert_eq!(status_ls1["faulted"], json!(true));
    assert!(
        status_ls1["error"]
            .as_str()
            .is_some_and(|e| e.contains("permanent-400-fault"))
    );
    assert_eq!(status_ls1["last_fault"]["turn_seq"], json!(1));
    assert_eq!(status_ls1["last_fault"]["turn_id"], json!(turn1_id));

    // 2c. Invoke `epsilon swarm wait --swarm ... --members w-late --json` CLI binary!
    let bin = env!("CARGO_BIN_EXE_epsilon");
    let cli_sock = socket_path.clone();
    let cli_out = tokio::task::spawn_blocking(move || {
        StdCommand::new(bin)
            .env_remove("EPSILON_AGENT")
            .env_remove("EPSILON_SWARM")
            .env_remove("EPSILON_SOCK")
            .env_remove("EPSILON_SESSION")
            .env_remove("EPSILON_CALLER_TOKEN")
            .env_remove("EPSILON_NODE")
            .arg("--sock")
            .arg(&cli_sock)
            .args([
                "swarm",
                "wait",
                "--swarm",
                "sw-last-settled",
                "--members",
                "w-late",
                "--json",
            ])
            .output()
            .expect("run epsilon swarm wait --json")
    })
    .await
    .expect("join cli");
    assert!(
        cli_out.status.success(),
        "cli stderr: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_json: Value =
        serde_json::from_slice(&cli_out.stdout).expect("parse swarm wait --json stdout");
    assert_eq!(cli_json["settled"], json!(true));
    assert_eq!(cli_json["timed_out"], json!(false));
    assert_eq!(cli_json["any_faulted"], json!(true));
    let cli_m = &cli_json["members"][0];
    assert_eq!(cli_m["name"], json!("w-late"));
    assert_eq!(cli_m["state"], json!("waiting"));
    assert_eq!(cli_m["faulted"], json!(true));
    assert!(
        cli_m["error"]
            .as_str()
            .is_some_and(|e| e.contains("permanent-400-fault"))
    );
    assert_eq!(cli_m["last_settled"]["session_id"], json!(worker_sid));
    assert_eq!(cli_m["last_settled"]["turn_seq"], json!(1));
    assert_eq!(cli_m["last_settled"]["turn_id"], json!(turn1_id));
    assert_eq!(cli_m["last_settled"]["outcome"], json!("faulted"));
    assert_eq!(cli_m["last_settled"]["faulted"], json!(true));
    assert_eq!(cli_m["last_settled"]["last_fault"]["turn_seq"], json!(1));
    assert_eq!(
        cli_m["last_settled"]["last_fault"]["turn_id"],
        json!(turn1_id)
    );

    // 3. Recovery Turn 2 on `w-late` (`session.prompt(wait=true)`) succeeds cleanly.
    let recover_resp = client
        .call(
            "session.prompt",
            json!({
                "session_id": worker_sid,
                "text": "turn-2-recover",
                "wait": true,
            }),
        )
        .await
        .expect("recovery Turn 2 succeeds");
    assert_eq!(recover_resp["summary"]["model_turns"], json!(1));
    assert_eq!(recover_resp["summary"]["cancelled"], json!(false));

    // Fresh `await_swarm_members` after recovery.
    let rec_client = RpcClient::connect_unix(&socket_path)
        .await
        .expect("connect post-recovery client");
    let rec_res = await_swarm_members(
        &rec_client,
        &swarm_id,
        &["w-late".to_owned()],
        Duration::from_secs(15),
        false,
    )
    .await
    .expect("post-recovery await_swarm_members");
    assert!(rec_res.settled);
    assert!(!rec_res.timed_out);
    assert!(!rec_res.any_faulted);
    assert_eq!(rec_res.members.len(), 1);
    let m_rec = &rec_res.members[0];
    assert_eq!(m_rec.state, MemberState::Waiting);
    assert!(!m_rec.faulted);
    assert_eq!(m_rec.error, None);

    let ls2 = m_rec
        .last_settled
        .as_ref()
        .expect("post-recovery last_settled must still be present");
    assert_eq!(ls2.session_id.as_str(), worker_sid);
    assert_eq!(ls2.turn_seq, 2);
    assert_ne!(ls2.turn_id, turn1_id);
    assert!(ls2.end_entry_id.is_some());
    assert!(!ls2.faulted);
    assert_eq!(ls2.error, None);
    let ls2_json = serde_json::to_value(ls2).expect("serialize ls2");
    assert_eq!(ls2_json["outcome"], json!("completed"));

    // Prior Turn 1 fault identity MUST survive successful recovery inside `last_fault`!
    let preserved_fault = ls2
        .last_fault
        .as_ref()
        .expect("last_fault must preserve Turn 1 fault across recovery");
    assert_eq!(preserved_fault.session_id.as_str(), worker_sid);
    assert_eq!(preserved_fault.turn_seq, 1);
    assert_eq!(preserved_fault.turn_id, turn1_id);
    assert!(preserved_fault.error.contains("permanent-400-fault"));

    // Verify `swarm.status` agrees identically after recovery.
    let status_rec = client
        .call("swarm.status", json!({ "swarm_id": swarm_id.as_str() }))
        .await
        .expect("swarm.status after recovery");
    assert_eq!(
        status_rec["roster"]["members"]["w-late"]["state"],
        json!("waiting")
    );
    let status_ls2 = &status_rec["last_settled"]["w-late"];
    assert_eq!(status_ls2["turn_seq"], json!(2));
    assert_eq!(status_ls2["outcome"], json!("completed"));
    assert_eq!(status_ls2["faulted"], json!(false));
    assert!(status_ls2["error"].is_null());
    assert_eq!(status_ls2["last_fault"]["turn_seq"], json!(1));
    assert_eq!(status_ls2["last_fault"]["turn_id"], json!(turn1_id));
    assert!(
        status_ls2["last_fault"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("permanent-400-fault"))
    );

    running.shutdown().await.expect("shutdown");
}
