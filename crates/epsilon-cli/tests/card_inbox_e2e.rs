//! Hermetic CLI + Daemon E2E regression tests for Cards & Attention Inbox (`CARD-01`..`CARD-06`).

use std::path::Path;
use std::process::Command as StdCommand;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use epsilon_cli::card::{CardAwaitOutcome, await_card_response_in_scope};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{CardLifecycleState, ScopeId};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::process::Command as TokioCommand;

const HERMETIC_STRIP_ENV_VARS: &[&str] = &[
    "EPSILON_SOCK",
    "EPSILON_HOME",
    "EPSILON_SWARM",
    "EPSILON_AGENT",
    "EPSILON_SESSION",
    "EPSILON_MODEL",
    "EPSILON_SSH_BIN",
    "EPSILON_CALLER_TOKEN",
    "EPSILON_NODE",
];

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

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

fn cli_cmd(sock: &Path) -> TokioCommand {
    let mut cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_IROH_RELAY", "local");
    cmd.env("EPSILON_SOCK", sock);
    cmd
}

async fn run_cli_json(sock: &Path, args: &[&str]) -> Value {
    let out = cli_cmd(sock)
        .args(args)
        .output()
        .await
        .expect("spawn epsilon cli");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "cli {args:?} failed (status={:?})\nstdout: {stdout}\nstderr: {stderr}",
        out.status.code()
    );
    serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!("invalid JSON from cli {args:?}: {err}\nstdout: {stdout}\nstderr: {stderr}")
    })
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[tokio::test]
async fn card_01_02_03_05_cli_non_swarm_question_inbox_wait_and_qualified_ids() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo dir");
    init_git_repo(&repo);

    struct StubTestModel;

    #[async_trait::async_trait]
    impl epsilon_core::ModelClient for StubTestModel {
        async fn stream_turn(
            &self,
            _req: epsilon_core::ModelRequest,
        ) -> epsilon_core::CoreResult<epsilon_core::ModelEventStream> {
            Ok(Box::pin(futures::stream::iter(vec![Ok(
                epsilon_core::ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                },
            )])))
        }
    }

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(std::sync::Arc::new(StubTestModel))
        .with_enable_iroh_inbound_supervisor(false);
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    // 1. CARD-01: Post a Question in standalone `--scope demo` (no Swarm `demo`, EPSILON_SWARM unset).
    let posted = run_cli_json(
        &sock,
        &[
            "card", "post", "--scope", "demo", "--from", "author", "--kind", "question", "--to",
            "@user", "--title", "Decision", "Proceed?", "--json",
        ],
    )
    .await;
    let card_id = posted["card_id"].as_str().expect("card_id").to_owned();
    let qualified_id = format!("card:demo:{card_id}");

    // 2. CARD-01: `inbox list --all` MUST find the standalone Question with `card:demo:<id>`.
    let inbox = run_cli_json(&sock, &["inbox", "list", "--all", "--json"]).await;
    let items = inbox["projection"]["items"]
        .as_array()
        .expect("projection items");
    assert!(
        items.iter().any(|item| item["id"] == json!(qualified_id)),
        "inbox list must contain standalone scoped question '{qualified_id}': {inbox}"
    );

    // 3. CARD-03: `card show`, `card snooze`, `card respond`, and `card await` MUST ALL accept
    //    the qualified `card:demo:<id>` printed by `inbox list`.
    let shown = run_cli_json(&sock, &["card", "show", &qualified_id, "--json"]).await;
    assert_eq!(shown["card"]["card_id"], json!(card_id));

    let snoozed = run_cli_json(
        &sock,
        &["card", "snooze", &qualified_id, "--until", "1h", "--json"],
    )
    .await;
    assert_eq!(snoozed["snoozed"], json!(true));

    let unsnoozed = run_cli_json(
        &sock,
        &["card", "snooze", &qualified_id, "--unsnooze", "--json"],
    )
    .await;
    assert_eq!(unsnoozed["snoozed"], json!(false));

    let responded = run_cli_json(&sock, &["card", "respond", &qualified_id, "yes", "--json"]).await;
    assert_eq!(responded["card"]["state"], json!("responded"));

    let awaited = run_cli_json(
        &sock,
        &["card", "await", &qualified_id, "--timeout", "2s", "--json"],
    )
    .await;
    assert_eq!(awaited["timed_out"], json!(false));
    assert_eq!(awaited["card_id"], json!(card_id));
    assert_eq!(awaited["state"], json!("responded"));

    // 4. CARD-02: `card post --scope demo-wait --wait` succeeds when a response arrives (NO "swarm not found"!).
    let sock_for_responder = sock.clone();
    let responder_task = tokio::spawn(async move {
        let client = RpcClient::connect_unix(&sock_for_responder)
            .await
            .expect("connect responder");
        for _ in 0..100 {
            let listed = client
                .call(
                    "card.list",
                    json!({ "scope_id": "demo-wait", "open_only": true }),
                )
                .await
                .expect("card.list demo-wait");
            if let Some(cid) = listed["cards"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|c| c["card_id"].as_str())
            {
                client
                    .call(
                        "card.respond",
                        json!({
                            "scope_id": "demo-wait",
                            "card_id": cid,
                            "from": "user",
                            "text": "approved!",
                        }),
                    )
                    .await
                    .expect("respond demo-wait");
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        panic!("never saw open card in demo-wait");
    });

    let wait_ok = run_cli_json(
        &sock,
        &[
            "card",
            "post",
            "--scope",
            "demo-wait",
            "--from",
            "author",
            "--kind",
            "question",
            "--to",
            "@user",
            "--title",
            "Wait Decision",
            "--wait",
            "--timeout",
            "5s",
            "Approve?",
            "--json",
        ],
    )
    .await;
    responder_task.await.expect("responder task");
    assert_eq!(wait_ok["timed_out"], json!(false));
    assert_eq!(wait_ok["state"], json!("responded"));
    assert_eq!(wait_ok["response"]["text"], json!("approved!"));

    // 5. CARD-02: If `--wait` fails after `card.post` succeeded (e.g., timeout), the error MUST
    //    explicitly report the posted `card_id` so users don't post duplicates.
    let timeout_out = cli_cmd(&sock)
        .args([
            "card",
            "post",
            "--scope",
            "demo-timeout",
            "--from",
            "author",
            "--kind",
            "question",
            "--to",
            "@user",
            "--title",
            "Timeout Decision",
            "--wait",
            "--timeout",
            "100ms",
            "No one answers",
        ])
        .output()
        .await
        .expect("spawn card post timeout");
    assert!(!timeout_out.status.success());
    let timeout_stderr = String::from_utf8_lossy(&timeout_out.stderr);
    assert!(
        timeout_stderr.contains("was posted"),
        "wait failure after card.post must report that card was posted: {timeout_stderr}"
    );

    // 6. CARD-03: Also verify qualified `card:<swarm>:<id>` for a Swarm-scoped Question.
    let client = RpcClient::connect_unix(&sock).await.expect("connect");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-card-03",
                "title": "Card 03 Swarm",
                "base_repo_path": repo.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let sw_asked = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-card-03",
                "from": "coordinator",
                "to": ["@user"],
                "prompt": "Pick one?",
                "choices": [{ "id": "a", "label": "A" }],
            }),
        )
        .await
        .expect("card.ask");
    let sw_cid = sw_asked["card_id"].as_str().expect("sw card_id").to_owned();
    let sw_qual = format!("card:sw-card-03:{sw_cid}");

    let sw_show = run_cli_json(&sock, &["card", "show", &sw_qual, "--json"]).await;
    assert_eq!(sw_show["card"]["card_id"], json!(sw_cid));
    let sw_resp = run_cli_json(
        &sock,
        &["card", "respond", &sw_qual, "--choice", "a", "--json"],
    )
    .await;
    assert_eq!(sw_resp["card"]["state"], json!("responded"));
    let sw_await = run_cli_json(
        &sock,
        &["card", "await", &sw_qual, "--timeout", "2s", "--json"],
    )
    .await;
    assert_eq!(sw_await["state"], json!("responded"));

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn card_04_card_await_returns_promptly_on_expiry_before_timeout() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cfg = DaemonConfig::for_home_dir(&home).with_enable_iroh_inbound_supervisor(false);
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    // 1. Direct library call: 150ms expiry vs 5s timeout with zero subsequent events.
    let exp_ms = now_epoch_ms() + 150;
    let posted = client
        .call(
            "card.post",
            json!({
                "scope_id": "demo-exp",
                "from": "author",
                "to": ["@user"],
                "title": "Short TTL",
                "expires_at_ms": exp_ms,
                "kind": {
                    "card_kind": "question",
                    "prompt": "Answer fast?",
                    "choices": [],
                    "multi_select": false,
                    "allow_freeform": true
                }
            }),
        )
        .await
        .expect("card.post short ttl");
    let cid = posted["card_id"].as_str().expect("card_id").to_owned();

    let started = Instant::now();
    let outcome = await_card_response_in_scope(
        &client,
        &ScopeId::from("demo-exp"),
        None,
        &cid,
        Duration::from_secs(5),
    )
    .await
    .expect("await_card_response_in_scope");
    let elapsed = started.elapsed();

    match outcome {
        CardAwaitOutcome::Responded(card) => {
            assert_eq!(card.state, CardLifecycleState::Expired);
        }
        CardAwaitOutcome::TimedOut(card) => {
            panic!("expected Expired promptly, got TimedOut ({card:?})");
        }
    }
    assert!(
        elapsed < Duration::from_millis(1_500),
        "card await must return promptly after 150ms expiry, not wait for 5s timeout (took {elapsed:?})"
    );

    // 2. CLI invocation with qualified ID + 150ms expiry vs 5s timeout.
    let exp_ms2 = now_epoch_ms() + 150;
    let posted2 = client
        .call(
            "card.post",
            json!({
                "scope_id": "demo-exp2",
                "from": "author",
                "to": ["@user"],
                "title": "Short TTL CLI",
                "expires_at_ms": exp_ms2,
                "kind": {
                    "card_kind": "question",
                    "prompt": "Answer fast CLI?",
                    "choices": [],
                    "multi_select": false,
                    "allow_freeform": true
                }
            }),
        )
        .await
        .expect("card.post short ttl 2");
    let cid2 = posted2["card_id"].as_str().expect("card_id 2").to_owned();
    let qual2 = format!("card:demo-exp2:{cid2}");

    let cli_started = Instant::now();
    let cli_val = run_cli_json(
        &sock,
        &["card", "await", &qual2, "--timeout", "5s", "--json"],
    )
    .await;
    let cli_elapsed = cli_started.elapsed();
    assert_eq!(cli_val["timed_out"], json!(false));
    assert_eq!(cli_val["state"], json!("expired"));
    assert!(
        cli_elapsed < Duration::from_secs(2),
        "CLI `card await` must return promptly after 150ms expiry, not wait for 5s timeout (took {cli_elapsed:?})"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}
