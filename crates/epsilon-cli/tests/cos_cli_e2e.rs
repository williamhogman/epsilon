//! End-to-end CLI tests for Slice A2:
//! - `epsilon cos {list,init,enable,disable,status,digest,ask}` with `--project <slug> --json`
//!   and `--no-wait`
//! - `epsilon card triage recommend` with `$EPSILON_CALLER_TOKEN` auto-forwarding
//! - `$EPSILON_CALLER_TOKEN` auto-forwarding enforcing Single-Voice on `epsilon board post`
//! - 100% backward compatibility of legacy `epsilon user-agent` commands (`PR-02`).

use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{
    CoreResult, META_COS_TRIAGE_BY, META_COS_TRIAGE_RECOMMENDATION, ModelClient, ModelEventStream,
    ModelRequest, ModelStreamEvent, USER_AGENT_SCOPE_ID,
};
use epsilon_daemon::state::CallerIdentity;
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{ScopeId, SessionId, TokenUsage};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

struct MockReplyModel(String);

#[async_trait]
impl ModelClient for MockReplyModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.0.clone(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage::default()),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

fn init_git_repo(path: &Path) {
    std::fs::create_dir_all(path).expect("mkdir repo");
    assert!(
        StdCommand::new("git")
            .args(["init", "-q"])
            .current_dir(path)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(path.join("README.md"), "# cli test\n").unwrap();
    for args in [
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test"][..],
        &["add", "README.md"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(
            StdCommand::new("git")
                .args(args)
                .current_dir(path)
                .status()
                .unwrap()
                .success()
        );
    }
}

fn run_cli(
    home: &Path,
    sock: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::process::Output {
    let mut cmd = StdCommand::new(epsilon_bin());
    for var in [
        "EPSILON_SOCK",
        "EPSILON_HOME",
        "EPSILON_SWARM",
        "EPSILON_AGENT",
        "EPSILON_SESSION",
        "EPSILON_SCOPE",
        "EPSILON_CALLER_TOKEN",
        "EPSILON_NODE",
        "EPSILON_MODEL",
        "EPSILON_SSH_BIN",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_HOME", home);
    cmd.env("EPSILON_SOCK", sock);
    cmd.env("EPSILON_IROH_RELAY", "local");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args).output().expect("spawn epsilon cli")
}

fn run_cli_json(home: &Path, sock: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Value {
    let out = run_cli(home, sock, args, extra_env);
    assert!(
        out.status.success(),
        "cli {:?} failed (status={}):\nstdout={}\nstderr={}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "cli {:?} did not emit valid JSON ({e}): {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[tokio::test]
async fn cos_cli_lifecycle_ask_digest_triage_caller_token_and_legacy_user_agent() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    init_git_repo(&repo_alpha);

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(MockReplyModel("CLI CoS reply".to_owned())));
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = daemon.state();
    let sock = daemon.socket_path().to_path_buf();
    let rpc = RpcClient::connect_unix(&sock).await.expect("connect rpc");

    // Create project `alpha` and a swarm with an open question card.
    rpc.call(
        "project.create",
        json!({
            "slug": "alpha",
            "title": "Alpha",
            "repo_path": repo_alpha.to_string_lossy(),
        }),
    )
    .await
    .expect("project.create");
    rpc.call(
        "swarm.create",
        json!({
            "swarm_id": "sw-alpha",
            "title": "Alpha Swarm",
            "base_repo_path": repo_alpha.to_string_lossy(),
            "project": "alpha",
        }),
    )
    .await
    .expect("swarm.create");
    let card_res = rpc
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Ship release?",
                "prompt": "Ready to tag?",
            }),
        )
        .await
        .expect("card.ask");
    let card_id = card_res["card"]["card_id"].as_str().unwrap().to_owned();

    // Run blocking CLI commands on spawn_blocking so tokio runtime keeps driving DaemonServer.
    let home_c = home.clone();
    let sock_c = sock.clone();
    let card_id_c = card_id.clone();
    let state_c = Arc::clone(&state);

    tokio::task::spawn_blocking(move || {
        // 1. `epsilon cos init --server local --json` initializes Global CoS.
        let init_val = run_cli_json(
            &home_c,
            &sock_c,
            &["cos", "init", "--server", "local", "--json"],
            &[],
        );
        let ua_sid = init_val["user_agent"]["session_id"]
            .as_str()
            .expect("ua session_id")
            .to_owned();

        // 2. `epsilon cos enable --project alpha --json` enables Project CoS.
        let en_val = run_cli_json(
            &home_c,
            &sock_c,
            &[
                "cos",
                "enable",
                "--project",
                "alpha",
                "--server",
                "local",
                "--json",
            ],
            &[],
        );
        let alpha_sid = en_val["cos"]["session_id"]
            .as_str()
            .expect("cos.alpha session_id")
            .to_owned();
        assert_eq!(en_val["cos"]["cos_id"], json!("cos.alpha"));

        // 3. `epsilon cos list --json` & `epsilon cos status --project alpha --json`.
        let list_val = run_cli_json(&home_c, &sock_c, &["cos", "list", "--json"], &[]);
        let ids: Vec<&str> = list_val["cos_agents"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["cos_id"].as_str())
            .collect();
        assert!(ids.contains(&"user-agent"));
        assert!(ids.contains(&"cos.alpha"));

        let st_val = run_cli_json(
            &home_c,
            &sock_c,
            &["cos", "status", "--project", "alpha", "--json"],
            &[],
        );
        assert_eq!(st_val["cos_id"], json!("cos.alpha"));
        assert_eq!(st_val["initialized"], json!(true));

        // 4. `epsilon cos digest --json`.
        let dig_val = run_cli_json(&home_c, &sock_c, &["cos", "digest", "--json"], &[]);
        assert_eq!(dig_val["projects"][0]["slug"], json!("alpha"));
        assert_eq!(dig_val["projects"][0]["cos_enabled"], json!(true));

        // 5. `epsilon cos ask --project alpha --json` + `--no-wait`.
        let ask_val = run_cli_json(
            &home_c,
            &sock_c,
            &[
                "cos",
                "ask",
                "--project",
                "alpha",
                "--json",
                "Status",
                "check",
            ],
            &[],
        );
        assert_eq!(ask_val["cos_id"], json!("cos.alpha"));
        assert_eq!(ask_val["project"], json!("alpha"));
        assert_eq!(ask_val["status"], json!("completed"));
        assert_eq!(ask_val["reply"], json!("CLI CoS reply"));
        assert!(ask_val["end_entry_id"].as_str().is_some());

        let queued_val = run_cli_json(
            &home_c,
            &sock_c,
            &[
                "cos",
                "ask",
                "--project",
                "alpha",
                "--no-wait",
                "--json",
                "Async brief",
            ],
            &[],
        );
        assert_eq!(queued_val["status"], json!("queued"));

        // 6. Legacy `epsilon user-agent status --json` and `epsilon user-agent ask --json` (PR-02).
        let legacy_st = run_cli_json(&home_c, &sock_c, &["user-agent", "status", "--json"], &[]);
        assert_eq!(legacy_st["initialized"], json!(true));
        let legacy_ask = run_cli_json(
            &home_c,
            &sock_c,
            &["user-agent", "ask", "--json", "hello", "legacy"],
            &[],
        );
        assert_eq!(legacy_ask["reply"], json!("CLI CoS reply"));

        // 7. Auto-forwarding `$EPSILON_CALLER_TOKEN`:
        // - Global CoS calling `epsilon cos ask --project alpha --json` succeeds with chained provenance!
        let global_tok = state_c.mint_caller_token(CallerIdentity {
            session_id: SessionId::from(ua_sid.as_str()),
            scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
            swarm_id: None,
            member_name: Some("chief-of-staff".to_owned()),
            role_or_skill: "chief-of-staff".to_owned(),
        });
        let delegated_ask = run_cli_json(
            &home_c,
            &sock_c,
            &[
                "cos",
                "ask",
                "--project",
                "alpha",
                "--json",
                "Cascaded brief",
            ],
            &[("EPSILON_CALLER_TOKEN", &global_tok)],
        );
        assert_eq!(delegated_ask["status"], json!("completed"));
        assert_eq!(
            delegated_ask["provenance_chain"],
            json!("user->chief-of-staff")
        );

        // - Global CoS trying to bypass `cos.alpha` via `epsilon board post` fails closed!
        let bypass_out = run_cli(
            &home_c,
            &sock_c,
            &[
                "board",
                "post",
                "--swarm",
                "sw-alpha",
                "--from",
                "chief-of-staff",
                "--delegated-by",
                "user",
                "bypass",
            ],
            &[("EPSILON_CALLER_TOKEN", &global_tok)],
        );
        assert!(
            !bypass_out.status.success(),
            "Global CoS CLI board post must fail closed when cos.alpha is enabled"
        );

        // - Project CoS calling `epsilon card triage recommend` with `$EPSILON_CALLER_TOKEN` succeeds!
        let alpha_tok = state_c.mint_caller_token(CallerIdentity {
            session_id: SessionId::from(alpha_sid.as_str()),
            scope_id: ScopeId::from("cos.alpha"),
            swarm_id: None,
            member_name: Some("cos/alpha".to_owned()),
            role_or_skill: "project-cos".to_owned(),
        });
        let tri_val = run_cli_json(
            &home_c,
            &sock_c,
            &[
                "card",
                "triage",
                "recommend",
                &card_id_c,
                "--swarm",
                "sw-alpha",
                "--recommendation",
                "Approve — all tests green.",
                "--json",
            ],
            &[
                ("EPSILON_AGENT", "cos/alpha"),
                ("EPSILON_CALLER_TOKEN", &alpha_tok),
            ],
        );
        assert_eq!(tri_val["card"]["state"], json!("open"));

        // Verify recommendation appears in `epsilon inbox list --json`!
        let inbox_val = run_cli_json(&home_c, &sock_c, &["inbox", "list", "--json"], &[]);
        let items = inbox_val["projection"]["items"].as_array().unwrap();
        let proj = items
            .iter()
            .find(|i| i["card_id"] == json!(card_id_c))
            .expect("card in inbox projection");
        assert_eq!(proj["metadata"][META_COS_TRIAGE_BY], json!("cos.alpha"));
        assert_eq!(
            proj["metadata"][META_COS_TRIAGE_RECOMMENDATION],
            json!("Approve — all tests green.")
        );

        // 8. `epsilon cos disable --project alpha --json` & `cos list --include-disabled --json`.
        run_cli_json(
            &home_c,
            &sock_c,
            &["cos", "disable", "--project", "alpha", "--json"],
            &[],
        );
        let active_list = run_cli_json(&home_c, &sock_c, &["cos", "list", "--json"], &[]);
        assert!(
            !active_list["cos_agents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["cos_id"] == json!("cos.alpha"))
        );
        let all_list = run_cli_json(
            &home_c,
            &sock_c,
            &["cos", "list", "--include-disabled", "--json"],
            &[],
        );
        assert!(
            all_list["cos_agents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["cos_id"] == json!("cos.alpha"))
        );
    })
    .await
    .expect("join blocking cli e2e");

    let _ = daemon.shutdown().await;
}
