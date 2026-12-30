//! Comprehensive deterministic offline integration tests for Slice A2:
//! - End-to-end Global CoS -> `cos.prompt(cos.alpha)` -> `cos/alpha` board post to `@coordinator`
//!   with honest `session.jsonl` `UserMessage { from: Some("chief-of-staff"), delegated_by: Some("user") }`
//!   and server-enforced chained board provenance `user->chief-of-staff` (`PR-08`).
//! - Strict Single-Voice Delegation Gate (`board.post`, `card.respond`, `swarm.{create,spawn,kill,archive}`)
//!   plus backward compatibility when `cos.<slug>` is disabled or absent and unconditional `HumanOperator` access.
//! - Strict downward-only 2-level cascade DAG, anti-loop checks, `PromptMode::Steer` rejection,
//!   `Sealed` uniform `NOT_FOUND` anti-oracle, `wait: false` (`queued`), `timeout_ms`
//!   (`timed_out_in_progress` without killing in-flight turn), and `[D58]` project containment.
//! - Owner-only `CardKind::Approval` hard lock (`[D68]`/`[D70]`) across `card.{post,respond,resolve,cancel}`
//!   and `inbox.{approve,deny}`.
//! - Advisory pre-triage `card.triage` (`Recommend`) on both `Question` (`allow_freeform: false`)
//!   and `Approval` cards: never transitions `Open -> Responded`, never wakes `@coordinator`,
//!   never touches `ApprovalStore`, projects `cos_triage_by` / `cos_triage_recommendation` /
//!   `cos_triage_ts_ms` onto `InboxProjectionItem.metadata`, and enforces Single-Voice + project boundary.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreResult, LocalApprovalScope, META_COS_TRIAGE_BY, META_COS_TRIAGE_RECOMMENDATION,
    META_COS_TRIAGE_TS_MS, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    USER_AGENT_SCOPE_ID,
};
use epsilon_daemon::state::{CallerIdentity, error_codes};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, DaemonState, OsWorkspaceFs, RpcClient, RpcClientError,
    RunningDaemon,
};
use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, CardChoice, CardKind, CardLifecycleState, EntryKind,
    MemberState, NodeTrustTier, PeerId, ProjectSlug, PromptMode, RemoteDispatchOp,
    RemoteDispatchRequest, ScopeId, SessionEntry, SessionId, SwarmId, TokenUsage, WorkspaceMode,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

struct StaticOrGatedModel {
    reply: String,
    entered: Option<Arc<Notify>>,
    gate: Option<Arc<Notify>>,
}

impl StaticOrGatedModel {
    fn static_reply(reply: &str) -> Self {
        Self {
            reply: reply.to_owned(),
            entered: None,
            gate: None,
        }
    }

    fn gated(reply: &str) -> (Self, Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let gate = Arc::new(Notify::new());
        (
            Self {
                reply: reply.to_owned(),
                entered: Some(Arc::clone(&entered)),
                gate: Some(Arc::clone(&gate)),
            },
            entered,
            gate,
        )
    }
}

#[async_trait]
impl ModelClient for StaticOrGatedModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        if let Some(ref entered) = self.entered {
            entered.notify_waiters();
        }
        if let Some(ref gate) = self.gate {
            gate.notified().await;
        }
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.reply.clone(),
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

async fn start_daemon(
    home: &Path,
    model: Arc<dyn ModelClient>,
) -> (RunningDaemon, RpcClient, Arc<DaemonState>) {
    let cfg = DaemonConfig::for_home_dir(home).with_model(model);
    let handle = DaemonServer::bind(cfg)
        .await
        .expect("bind test daemon")
        .spawn();
    let state = handle.state();
    let client = RpcClient::connect_unix(handle.socket_path())
        .await
        .expect("connect rpc client");
    (handle, client, state)
}

fn assert_rpc_err(
    res: Result<Value, RpcClientError>,
    expected_code: Option<i32>,
    ctx: &str,
) -> String {
    match res {
        Err(RpcClientError::Rpc { code, message, .. }) => {
            if let Some(exp) = expected_code {
                assert_eq!(
                    code, exp,
                    "{ctx}: expected RPC code {exp}, got {code} ({message})"
                );
            }
            message
        }
        other => panic!("{ctx}: expected RPC error, got {other:?}"),
    }
}

fn init_git_repo(path: &Path) {
    std::fs::create_dir_all(path).expect("create repo dir");
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(path)
        .status()
        .expect("git init");
    assert!(status.success(), "git init failed");
    std::fs::write(path.join("README.md"), "# test\n").expect("write README");
    for args in [
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test"][..],
        &["add", "README.md"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(path)
            .status()
            .expect("git cmd");
        assert!(st.success(), "git {args:?} failed");
    }
}

#[tokio::test]
async fn cascade_end_to_end_session_jsonl_and_chained_board_provenance() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    init_git_repo(&repo_alpha);

    let (model, entered, gate) = StaticOrGatedModel::gated("Delegated to @coordinator");
    let (daemon, client, state) = start_daemon(&home, Arc::new(model)).await;

    let ua = client
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .expect("init global cos");
    let ua_sid = ua["user_agent"]["session_id"].as_str().unwrap().to_owned();

    client
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "title": "Alpha",
                "repo_path": repo_alpha.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create alpha");
    let cos_alpha = client
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": "local" }),
        )
        .await
        .expect("cos.enable alpha");
    let alpha_sid = cos_alpha["cos"]["session_id"].as_str().unwrap().to_owned();

    // Create a swarm under project `alpha`.
    let sw = client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha",
                "title": "Alpha Swarm",
                "base_repo_path": repo_alpha.to_string_lossy(),
                "project": "alpha",
            }),
        )
        .await
        .expect("swarm.create alpha");
    assert_eq!(sw["roster"]["swarm_id"], json!("sw-alpha"));

    // Mint tokens matching Global CoS and Project CoS `cos.alpha`.
    let global_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    // Trigger Global CoS -> `cos.prompt(cos.alpha)` concurrently so we can execute tool RPCs
    // while `cos.alpha`'s cascaded turn is actively running.
    let client_for_cascade = client.clone();
    let global_tok_clone = global_token.clone();
    let cascade_task = tokio::spawn(async move {
        client_for_cascade
            .call(
                "cos.prompt",
                json!({
                    "project": "alpha",
                    "prompt": "Coordinate release PR with @coordinator",
                    "wait": true,
                    "caller_token": global_tok_clone,
                }),
            )
            .await
    });

    // Wait until `cos.alpha` enters its turn (cold-load completed & active_turn_delegation is live!).
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("cos.alpha turn entered");

    let alpha_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(alpha_sid.as_str()),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });

    // 1. Posting `from: "cos/alpha"` WITHOUT `caller_token` MUST fail closed.
    assert_rpc_err(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-alpha",
                    "from": "cos/alpha",
                    "body": "@coordinator spoof attempt",
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "unauthenticated cos/alpha board.post must fail closed",
    );

    // 2. Forging `from: "user"` with `cos.alpha`'s token MUST fail closed.
    assert_rpc_err(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-alpha",
                    "from": "user",
                    "body": "@coordinator forged user",
                    "caller_token": alpha_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos/alpha forging from: user must fail closed",
    );

    // 3. Stripping `chief-of-staff` (`delegated_by: "user"`) during a cascaded turn MUST fail closed.
    assert_rpc_err(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-alpha",
                    "from": "cos/alpha",
                    "delegated_by": "user",
                    "body": "@coordinator stripped hop",
                    "caller_token": alpha_token,
                }),
            )
            .await,
        Some(-32602),
        "stripping chief-of-staff during cascaded turn must fail closed",
    );

    // 4. Honest `cos/alpha` board.post omitting `delegated_by` auto-fills `user->chief-of-staff`!
    let post = client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "cos/alpha",
                "body": "@coordinator please run verification for release PR",
                "caller_token": alpha_token,
            }),
        )
        .await
        .expect("cos/alpha board.post during cascaded turn");
    assert_eq!(post["entry"]["from"], json!("cos/alpha"));
    assert_eq!(post["entry"]["delegated_by"], json!("user->chief-of-staff"));
    assert_eq!(post["entry"]["mentions"], json!(["coordinator"]));

    // Release the turn gate and wait for `cos.prompt` to complete cleanly.
    gate.notify_waiters();
    let cascade_res = cascade_task
        .await
        .expect("join cascade task")
        .expect("cos.prompt succeeds");
    assert_eq!(cascade_res["status"], json!("completed"));
    assert_eq!(cascade_res["cos_id"], json!("cos.alpha"));
    assert_eq!(cascade_res["project"], json!("alpha"));
    assert_eq!(
        cascade_res["provenance_chain"],
        json!("user->chief-of-staff")
    );
    assert_eq!(cascade_res["reply"], json!("Delegated to @coordinator"));

    // Verify `active_turn_delegation` was cleared unconditionally on turn exit.
    assert!(
        state
            .active_turn_delegation_chain(&SessionId::from(alpha_sid.as_str()))
            .is_none(),
        "active_turn_delegation must be cleared after turn finishes"
    );

    // Verify `cos.alpha`'s persisted `session.jsonl` recorded honest `UserMessage` provenance.
    let session_jsonl_path = home.join("projects/alpha/cos/session.jsonl");
    let raw = std::fs::read_to_string(&session_jsonl_path).expect("read cos.alpha session.jsonl");
    let entries: Vec<SessionEntry> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse session entry"))
        .collect();
    let user_msg = entries
        .iter()
        .find_map(|e| match &e.kind {
            EntryKind::UserMessage {
                text,
                from,
                delegated_by,
                ..
            } => Some((text.clone(), from.clone(), delegated_by.clone())),
            _ => None,
        })
        .expect("UserMessage present in cos.alpha session.jsonl");
    assert_eq!(user_msg.0, "Coordinate release PR with @coordinator");
    assert_eq!(user_msg.1.as_deref(), Some("chief-of-staff"));
    assert_eq!(user_msg.2.as_deref(), Some("user"));

    let _ = daemon.shutdown().await;
}

#[tokio::test]
async fn strict_single_voice_delegation_gate_and_disable_compat() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    let repo_gamma = tmp.path().join("repo-gamma");
    init_git_repo(&repo_alpha);
    init_git_repo(&repo_gamma);

    let (daemon, client, state) =
        start_daemon(&home, Arc::new(StaticOrGatedModel::static_reply("ok"))).await;

    let ua = client
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .expect("init global cos");
    let ua_sid = ua["user_agent"]["session_id"].as_str().unwrap().to_owned();

    client
        .call(
            "project.create",
            json!({ "slug": "alpha", "title": "Alpha", "repo_path": repo_alpha.to_string_lossy() }),
        )
        .await
        .expect("create alpha");
    client
        .call(
            "project.create",
            json!({ "slug": "gamma", "title": "Gamma", "repo_path": repo_gamma.to_string_lossy() }),
        )
        .await
        .expect("create gamma");
    client
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": "local" }),
        )
        .await
        .expect("enable cos.alpha");

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha",
                "title": "Alpha Swarm",
                "base_repo_path": repo_alpha.to_string_lossy(),
                "project": "alpha",
            }),
        )
        .await
        .expect("create sw-alpha");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-gamma",
                "title": "Gamma Swarm",
                "base_repo_path": repo_gamma.to_string_lossy(),
                "project": "gamma",
            }),
        )
        .await
        .expect("create sw-gamma");

    // Seed an open question card on sw-alpha and sw-gamma.
    let q_alpha = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Alpha Q",
                "prompt": "Pick option?"
            }),
        )
        .await
        .expect("seed alpha question");
    let q_alpha_id = q_alpha["card"]["card_id"].as_str().unwrap().to_owned();

    let global_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });

    // Global CoS MUST fail closed on mutating RPCs targeting project `alpha` while `cos.alpha` is enabled.
    assert_rpc_err(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-alpha",
                    "from": "chief-of-staff",
                    "delegated_by": "user",
                    "body": "bypass attempt",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS board.post blocked when cos.alpha enabled",
    );
    assert_rpc_err(
        client
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-alpha",
                    "card_id": q_alpha_id,
                    "from": "chief-of-staff",
                    "delegated_by": "user",
                    "text": "bypass answer",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS card.respond blocked when cos.alpha enabled",
    );
    assert_rpc_err(
        client
            .call(
                "swarm.spawn",
                json!({
                    "swarm_id": "sw-alpha",
                    "name": "maker-1",
                    "brief": "bypass spawn",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS swarm.spawn blocked when cos.alpha enabled",
    );
    assert_rpc_err(
        client
            .call(
                "swarm.archive",
                json!({
                    "swarm_id": "sw-alpha",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS swarm.archive blocked when cos.alpha enabled",
    );

    // HumanOperator (no caller_token) is ALWAYS permitted on project `alpha`.
    let human_post = client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "user",
                "body": "Direct owner message",
            }),
        )
        .await
        .expect("HumanOperator allowed even when cos.alpha enabled");
    assert_eq!(human_post["entry"]["from"], json!("user"));

    // Global CoS IS permitted on project `gamma` (no Project CoS).
    let gamma_post = client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-gamma",
                "from": "chief-of-staff",
                "delegated_by": "user",
                "body": "Direct Global CoS coordination for gamma",
                "caller_token": global_token,
            }),
        )
        .await
        .expect("Global CoS allowed on project without Project CoS");
    assert_eq!(gamma_post["entry"]["from"], json!("chief-of-staff"));

    // Once `cos.alpha` is disabled, Global CoS is permitted on `alpha` again.
    client
        .call("cos.disable", json!({ "project": "alpha" }))
        .await
        .expect("disable cos.alpha");
    let alpha_after_disable = client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "chief-of-staff",
                "delegated_by": "user",
                "body": "Coordinating alpha after cos.disable",
                "caller_token": global_token,
            }),
        )
        .await
        .expect("Global CoS allowed after cos.alpha disabled");
    assert_eq!(
        alpha_after_disable["entry"]["from"],
        json!("chief-of-staff")
    );

    let _ = daemon.shutdown().await;
}

#[tokio::test]
async fn anti_loop_dag_timeout_queued_steer_rejection_and_project_containment() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    let repo_beta = tmp.path().join("repo-beta");
    let repo_secret = tmp.path().join("repo-secret");
    init_git_repo(&repo_alpha);
    init_git_repo(&repo_beta);
    init_git_repo(&repo_secret);

    let (model, entered, gate) = StaticOrGatedModel::gated("Finished after timeout");
    let (daemon, client, state) = start_daemon(&home, Arc::new(model)).await;

    let ua = client
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .expect("init global cos");
    let ua_sid = ua["user_agent"]["session_id"].as_str().unwrap().to_owned();

    for (slug, path) in [
        ("alpha", &repo_alpha),
        ("beta", &repo_beta),
        ("secret", &repo_secret),
    ] {
        client
            .call(
                "project.create",
                json!({ "slug": slug, "title": slug, "repo_path": path.to_string_lossy() }),
            )
            .await
            .expect("create project");
    }
    let cos_alpha = client
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": "local" }),
        )
        .await
        .expect("enable cos.alpha");
    let alpha_sid = cos_alpha["cos"]["session_id"].as_str().unwrap().to_owned();
    client
        .call(
            "cos.enable",
            json!({ "project": "beta", "server": "local" }),
        )
        .await
        .expect("enable cos.beta");
    client
        .call(
            "cos.enable",
            json!({ "project": "secret", "server": "local", "boundary": "sealed" }),
        )
        .await
        .expect("enable sealed cos.secret");

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-beta",
                "title": "Beta Swarm",
                "base_repo_path": repo_beta.to_string_lossy(),
                "project": "beta",
            }),
        )
        .await
        .expect("create sw-beta");

    let global_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let alpha_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(alpha_sid.as_str()),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });
    let worker_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from("sess-worker-1"),
        scope_id: ScopeId::from("sw-beta"),
        swarm_id: Some("sw-beta".into()),
        member_name: Some("maker-1".to_owned()),
        role_or_skill: "maker-1".to_owned(),
    });

    // 1. Strict 2-level DAG rejections.
    assert_rpc_err(
        client
            .call(
                "cos.prompt",
                json!({ "prompt": "upward", "caller_token": alpha_token }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha -> user-agent via cos.prompt must fail closed",
    );
    assert_rpc_err(
        client
            .call(
                "user_agent.prompt",
                json!({ "prompt": "upward direct", "caller_token": alpha_token }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha -> user-agent via user_agent.prompt must fail closed",
    );
    assert_rpc_err(
        client
            .call(
                "cos.prompt",
                json!({ "project": "beta", "prompt": "lateral", "caller_token": alpha_token }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha -> cos.beta lateral must fail closed",
    );
    assert_rpc_err(
        client
            .call(
                "cos.prompt",
                json!({ "project": "alpha", "prompt": "self", "caller_token": alpha_token }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha -> cos.alpha self must fail closed",
    );
    assert_rpc_err(
        client
            .call(
                "cos.prompt",
                json!({ "prompt": "self global", "caller_token": global_token }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "user-agent -> user-agent self must fail closed",
    );
    assert_rpc_err(
        client
            .call(
                "cos.prompt",
                json!({ "project": "alpha", "prompt": "worker attempt", "caller_token": worker_token }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "worker -> cos.alpha must fail closed",
    );

    // 2. Global CoS `PromptMode::Steer` into `cos.alpha` rejected.
    assert_rpc_err(
        client
            .call(
                "cos.prompt",
                json!({
                    "project": "alpha",
                    "prompt": "interrupt!",
                    "mode": PromptMode::Steer,
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS Steer into cos.alpha must fail closed",
    );

    // 3. Global CoS `cos.prompt` to `Sealed` project returns uniform `NOT_FOUND` anti-oracle.
    assert_rpc_err(
        client
            .call(
                "cos.prompt",
                json!({
                    "project": "secret",
                    "prompt": "probe sealed",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::NOT_FOUND),
        "Global CoS cos.prompt on Sealed project must return uniform NOT_FOUND",
    );

    // 4. Missing project CoS returns NOT_FOUND (no silent lazy-init).
    assert_rpc_err(
        client
            .call(
                "cos.prompt",
                json!({
                    "project": "nonexistent",
                    "prompt": "probe missing",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::NOT_FOUND),
        "cos.prompt on missing project must return NOT_FOUND",
    );

    // 5. `[D58]` `cos.alpha` cannot read or mutate `beta`.
    assert_rpc_err(
        client
            .call(
                "project.get",
                json!({ "slug": "beta", "caller_token": alpha_token }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha cannot project.get beta",
    );
    assert_rpc_err(
        client
            .call(
                "swarm.status",
                json!({ "swarm_id": "sw-beta", "caller_token": alpha_token }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha cannot swarm.status beta",
    );
    assert_rpc_err(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-beta",
                    "from": "cos/alpha",
                    "body": "cross-project leak",
                    "caller_token": alpha_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha cannot board.post into beta",
    );

    // 6. `cos.prompt` with `wait: true` and short `timeout_ms` returns `timed_out_in_progress`
    // WITHOUT killing/corrupting the in-flight `cos.alpha` turn!
    let timed_out = client
        .call(
            "cos.prompt",
            json!({
                "project": "alpha",
                "prompt": "slow work",
                "wait": true,
                "timeout_ms": 1000,
                "caller_token": global_token,
            }),
        )
        .await
        .expect("cos.prompt timeout returns structured response");
    assert_eq!(timed_out["status"], json!("timed_out_in_progress"));
    assert_eq!(timed_out["accepted"], json!(true));
    assert_eq!(timed_out["reply"], Value::Null);
    assert_eq!(timed_out["provenance_chain"], json!("user->chief-of-staff"));

    // 7. While the first turn is still in-flight, `wait: false` returns `status: "queued"`!
    let queued = client
        .call(
            "cos.prompt",
            json!({
                "project": "alpha",
                "prompt": "follow-up queued work",
                "wait": false,
                "caller_token": global_token,
            }),
        )
        .await
        .expect("cos.prompt wait=false succeeds");
    assert_eq!(queued["status"], json!("queued"));
    assert_eq!(queued["accepted"], json!(true));
    assert_eq!(queued["was_running"], json!(true));

    // Release gate twice so BOTH the in-flight turn AND the queued turn complete cleanly!
    let _ = entered;
    gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(80)).await;
    gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let session_jsonl_path = home.join("projects/alpha/cos/session.jsonl");
    let raw = std::fs::read_to_string(&session_jsonl_path).expect("read session.jsonl");
    let assistant_count = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<SessionEntry>(l).ok())
        .filter(|e| matches!(e.kind, EntryKind::AssistantTurn { .. }))
        .count();
    assert!(
        assistant_count >= 1,
        "in-flight turn must complete cleanly after timeout without being killed (assistant_count={assistant_count})"
    );

    let _ = daemon.shutdown().await;
}

#[tokio::test]
async fn owner_only_approval_hard_lock_and_advisory_pre_triage() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    let repo_beta = tmp.path().join("repo-beta");
    init_git_repo(&repo_alpha);
    init_git_repo(&repo_beta);

    let (daemon, client, state) =
        start_daemon(&home, Arc::new(StaticOrGatedModel::static_reply("ok"))).await;

    let ua = client
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .expect("init global cos");
    let ua_sid = ua["user_agent"]["session_id"].as_str().unwrap().to_owned();

    for (slug, path) in [("alpha", &repo_alpha), ("beta", &repo_beta)] {
        client
            .call(
                "project.create",
                json!({ "slug": slug, "title": slug, "repo_path": path.to_string_lossy() }),
            )
            .await
            .expect("create project");
    }
    let cos_alpha = client
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": "local" }),
        )
        .await
        .expect("enable cos.alpha");
    let alpha_sid = cos_alpha["cos"]["session_id"].as_str().unwrap().to_owned();

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha",
                "title": "Alpha Swarm",
                "base_repo_path": repo_alpha.to_string_lossy(),
                "project": "alpha",
            }),
        )
        .await
        .expect("create sw-alpha");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-beta",
                "title": "Beta Swarm",
                "base_repo_path": repo_beta.to_string_lossy(),
                "project": "beta",
            }),
        )
        .await
        .expect("create sw-beta");

    // 1. Seed a Question card with `allow_freeform: false` on `sw-alpha`.
    let q_res = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Deploy strategy",
                "prompt": "Blue/green or canary?",
                "allow_freeform": false,
                "choices": [
                    CardChoice { id: "canary".to_owned(), label: "Canary".to_owned(), description: None },
                    CardChoice { id: "blue-green".to_owned(), label: "Blue/Green".to_owned(), description: None }
                ]
            }),
        )
        .await
        .expect("seed question card");
    let q_card_id = q_res["card"]["card_id"].as_str().unwrap().to_owned();

    // Seed a Question card on `sw-beta` to verify cross-project containment.
    let q_beta = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-beta",
                "from": "coordinator",
                "to": ["user"],
                "title": "Beta Q",
                "prompt": "Beta question?"
            }),
        )
        .await
        .expect("seed beta question");
    let q_beta_id = q_beta["card"]["card_id"].as_str().unwrap().to_owned();

    // 2. Seed an authoritative `ApprovalRecord` in `ApprovalStore` + corresponding admitted
    // `CardKind::Approval` card on `sw-alpha`!
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mesh_status = client
        .call("mesh.status", json!({}))
        .await
        .expect("mesh.status");
    let local_peer = PeerId::from(
        mesh_status["peer_id"]
            .as_str()
            .expect("local peer_id from mesh.status"),
    );
    let approval_id = "apr-alpha-001".to_owned();
    let dispatch_id = "disp-alpha-001".to_owned();
    let payload_sha256 = "a".repeat(64);
    let requester_peer = PeerId::from("b".repeat(64));
    let sw_alpha = SwarmId::from("sw-alpha");
    let proj_alpha = ProjectSlug::from("alpha");
    let request = RemoteDispatchRequest {
        dispatch_id: dispatch_id.clone(),
        requester_peer: requester_peer.clone(),
        target_peer: local_peer.clone(),
        swarm_id: sw_alpha.clone(),
        project: proj_alpha.clone(),
        op: RemoteDispatchOp::SpawnMember {
            swarm_id: sw_alpha.clone(),
            project: proj_alpha.clone(),
            member_name: "gpu-worker".to_owned(),
            brief: "provision".to_owned(),
            model: None,
            workspace_mode: WorkspaceMode::Worktree,
            git_bundle_b64: None,
            git_ref: None,
        },
        issued_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        payload_sha256_hex: payload_sha256.clone(),
        signature_hex: "1".repeat(128),
    };
    let approval_rec = ApprovalRecord {
        approval_id: approval_id.clone(),
        dispatch_id: dispatch_id.clone(),
        requester_peer,
        requester_label: "macbook".to_owned(),
        requester_tier: NodeTrustTier::DevServer,
        swarm_id: sw_alpha,
        project: proj_alpha,
        op_summary: "Provision GPU worker".to_owned(),
        payload_sha256_hex: payload_sha256.clone(),
        request,
        status: ApprovalStatus::Pending,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        decided_at_ms: None,
        decided_by: None,
    };
    {
        use std::os::unix::fs::PermissionsExt as _;
        let approvals_path = home.join("mesh/approvals.jsonl");
        std::fs::create_dir_all(approvals_path.parent().unwrap()).unwrap();
        let mut store = LocalApprovalScope::new(approvals_path.to_str().unwrap());
        let os_fs = OsWorkspaceFs::new();
        store
            .enqueue_pending(
                &os_fs,
                approval_rec.approval_id.clone(),
                approval_rec.requester_label.clone(),
                approval_rec.requester_tier,
                approval_rec.request.clone(),
                approval_rec.created_at_ms,
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .expect("enqueue pending approval");
        std::fs::set_permissions(&approvals_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 approvals.jsonl");
    }
    let appr_post = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "system",
                "to": ["user"],
                "title": "Approve GPU worker",
                "kind": CardKind::Approval {
                    approval_id: approval_id.clone(),
                    dispatch_id: dispatch_id.clone(),
                    summary: "Provision GPU worker".to_owned(),
                    payload_sha256: payload_sha256.clone(),
                    target_peer_id: Some(local_peer.clone()),
                    expires_at_ms: now_ms + 3_600_000,
                }
            }),
        )
        .await
        .expect("post local approval card");
    let appr_card_id = appr_post["card"]["card_id"].as_str().unwrap().to_owned();

    let global_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let alpha_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(alpha_sid.as_str()),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });

    // 3. Owner-only Approval hard lock ([D68]/[D70]): BOTH Global CoS and `cos/alpha` MUST fail
    // closed on `card.post`, `card.respond`, `card.resolve`, `card.cancel`, `inbox.approve`, `inbox.deny`.
    for (label, tok, actor) in [
        ("Global CoS", &global_token, "chief-of-staff"),
        ("Project CoS", &alpha_token, "cos/alpha"),
    ] {
        assert_rpc_err(
            client
                .call(
                    "card.post",
                    json!({
                        "swarm_id": "sw-alpha",
                        "from": actor,
                        "to": ["user"],
                        "kind": CardKind::Approval {
                            approval_id: approval_id.clone(),
                            dispatch_id: dispatch_id.clone(),
                            summary: "forged".to_owned(),
                            payload_sha256: payload_sha256.clone(),
                            target_peer_id: Some(local_peer.clone()),
                            expires_at_ms: now_ms + 3_600_000,
                        },
                        "caller_token": tok,
                    }),
                )
                .await,
            None,
            &format!("{label} card.post Approval must fail closed"),
        );
        assert_rpc_err(
            client
                .call(
                    "card.respond",
                    json!({
                        "swarm_id": "sw-alpha",
                        "card_id": appr_card_id,
                        "from": actor,
                        "action": "approve_once",
                        "caller_token": tok,
                    }),
                )
                .await,
            None,
            &format!("{label} card.respond Approval must fail closed"),
        );
        assert_rpc_err(
            client
                .call(
                    "card.resolve",
                    json!({
                        "swarm_id": "sw-alpha",
                        "card_id": appr_card_id,
                        "from": actor,
                        "rationale": "trying to resolve approval",
                        "caller_token": tok,
                    }),
                )
                .await,
            None,
            &format!("{label} card.resolve Approval must fail closed"),
        );
        assert_rpc_err(
            client
                .call(
                    "card.cancel",
                    json!({
                        "swarm_id": "sw-alpha",
                        "card_id": appr_card_id,
                        "from": actor,
                        "rationale": "trying to cancel approval",
                        "caller_token": tok,
                    }),
                )
                .await,
            None,
            &format!("{label} card.cancel Approval must fail closed"),
        );
        assert_rpc_err(
            client
                .call(
                    "inbox.approve",
                    json!({ "approval_id": approval_id, "caller_token": tok }),
                )
                .await,
            Some(error_codes::INVALID_STATE),
            &format!("{label} inbox.approve must fail closed"),
        );
        assert_rpc_err(
            client
                .call(
                    "inbox.deny",
                    json!({ "approval_id": approval_id, "caller_token": tok }),
                )
                .await,
            Some(error_codes::INVALID_STATE),
            &format!("{label} inbox.deny must fail closed"),
        );
    }

    // 4. Advisory pre-triage (`card.triage` with `recommendation`):
    // - Global CoS REJECTED when `cos.alpha` is enabled (Single-Voice gate).
    assert_rpc_err(
        client
            .call(
                "card.triage",
                json!({
                    "swarm_id": "sw-alpha",
                    "card_id": q_card_id,
                    "actor": "chief-of-staff",
                    "recommendation": "Use canary",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS card.triage blocked when cos.alpha enabled",
    );

    // - `cos.alpha` REJECTED on `sw-beta` ([D58] project containment).
    assert_rpc_err(
        client
            .call(
                "card.triage",
                json!({
                    "swarm_id": "sw-beta",
                    "card_id": q_beta_id,
                    "actor": "cos/alpha",
                    "recommendation": "Cross-project leak",
                    "caller_token": alpha_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha card.triage blocked on beta",
    );

    // - `cos.alpha` SUCCEEDS on BOTH `Question` (`allow_freeform: false`) AND `Approval` cards!
    let rec_q = client
        .call(
            "card.triage",
            json!({
                "swarm_id": "sw-alpha",
                "card_id": q_card_id,
                "actor": "cos/alpha",
                "recommendation": "Pick Canary — lower blast radius and metrics are wired.",
                "caller_token": alpha_token,
            }),
        )
        .await
        .expect("cos/alpha recommend on Question (allow_freeform=false)");
    assert_eq!(rec_q["card"]["state"], json!(CardLifecycleState::Open));

    let rec_appr = client
        .call(
            "card.triage",
            json!({
                "swarm_id": "sw-alpha",
                "card_id": appr_card_id,
                "actor": "cos/alpha",
                "recommendation": "Approve once — within project compute budget and diff verified.",
                "caller_token": alpha_token,
            }),
        )
        .await
        .expect("cos/alpha recommend on Approval card");
    assert_eq!(rec_appr["card"]["state"], json!(CardLifecycleState::Open));

    // Verify `@coordinator` was NOT woken (still `Waiting`).
    let sw_status = client
        .call("swarm.status", json!({ "swarm_id": "sw-alpha" }))
        .await
        .expect("swarm.status");
    let coord_state: MemberState =
        serde_json::from_value(sw_status["roster"]["members"]["coordinator"]["state"].clone())
            .expect("coordinator state");
    assert_eq!(
        coord_state,
        MemberState::Waiting,
        "advisory pre-triage must never wake @coordinator"
    );

    // Verify `ApprovalStore` record was NOT touched (still Pending).
    let inbox = client
        .call("inbox.list", json!({ "include_remote": false }))
        .await
        .expect("inbox.list");
    let approvals = inbox["approvals"].as_array().expect("approvals array");
    let appr_entry = approvals
        .iter()
        .find(|a| a["approval_id"] == json!(approval_id))
        .expect("approval still present");
    assert_eq!(appr_entry["status"], json!(ApprovalStatus::Pending));

    // Verify `InboxProjectionItem.metadata` carries exact locked keys for BOTH cards!
    let proj_items = inbox["projection"]["items"]
        .as_array()
        .expect("projection.items");
    let proj_q = proj_items
        .iter()
        .find(|i| i["card_id"] == json!(q_card_id))
        .expect("question card projected");
    assert_eq!(proj_q["status"], json!("open"));
    assert_eq!(proj_q["metadata"][META_COS_TRIAGE_BY], json!("cos.alpha"));
    assert_eq!(
        proj_q["metadata"][META_COS_TRIAGE_RECOMMENDATION],
        json!("Pick Canary — lower blast radius and metrics are wired.")
    );
    assert!(proj_q["metadata"][META_COS_TRIAGE_TS_MS].as_str().is_some());

    let proj_appr = proj_items
        .iter()
        .find(|i| i["approval_id"] == json!(approval_id))
        .expect("approval item projected");
    assert_eq!(proj_appr["status"], json!("pending"));
    assert_eq!(
        proj_appr["metadata"][META_COS_TRIAGE_BY],
        json!("cos.alpha")
    );
    assert_eq!(
        proj_appr["metadata"][META_COS_TRIAGE_RECOMMENDATION],
        json!("Approve once — within project compute budget and diff verified.")
    );
    assert!(
        proj_appr["metadata"][META_COS_TRIAGE_TS_MS]
            .as_str()
            .is_some()
    );

    let _ = daemon.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 5: Reviewer #24 Six Security & Containment Regressions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reviewer_refutation_six_security_containment_regressions() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    let repo_beta = tmp.path().join("repo-beta");
    let repo_vault = tmp.path().join("repo-vault");
    init_git_repo(&repo_alpha);
    init_git_repo(&repo_beta);
    init_git_repo(&repo_vault);

    let (daemon, client, state) =
        start_daemon(&home, Arc::new(StaticOrGatedModel::static_reply("ok"))).await;

    let ua = client
        .call("user_agent.init", json!({ "server_id": "srv-rev24" }))
        .await
        .expect("user_agent.init");
    let global_sid = ua["user_agent"]["session_id"].as_str().unwrap().to_owned();

    for (slug, title, repo) in [
        ("alpha", "Alpha", &repo_alpha),
        ("beta", "Beta", &repo_beta),
    ] {
        client
            .call(
                "project.create",
                json!({
                    "slug": slug,
                    "title": title,
                    "repo_path": repo.to_string_lossy(),
                    "kind": "repo",
                }),
            )
            .await
            .expect("project.create");
    }
    client
        .call(
            "project.create",
            json!({
                "slug": "top-secret-vault",
                "title": "Top Secret Vault",
                "repo_path": repo_vault.to_string_lossy(),
                "kind": "repo",
                "cos": { "enabled": false, "boundary": "sealed", "replication_scope": "owner_devices_only" }
            }),
        )
        .await
        .expect("project.create sealed");

    let alpha_en = client
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": "srv-rev24" }),
        )
        .await
        .expect("cos.enable alpha");
    let alpha_sid = alpha_en["cos"]["session_id"].as_str().unwrap().to_owned();
    let beta_en = client
        .call(
            "cos.enable",
            json!({ "project": "beta", "server": "srv-rev24" }),
        )
        .await
        .expect("cos.enable beta");
    let beta_sid = beta_en["cos"]["session_id"].as_str().unwrap().to_owned();

    for (sw_id, proj, repo) in [
        ("sw-alpha", "alpha", &repo_alpha),
        ("sw-beta", "beta", &repo_beta),
        ("sw-vault", "top-secret-vault", &repo_vault),
    ] {
        client
            .call(
                "swarm.create",
                json!({
                    "swarm_id": sw_id,
                    "title": sw_id,
                    "base_repo_path": repo.to_string_lossy(),
                    "project": proj,
                }),
            )
            .await
            .expect("swarm.create");
    }

    let global_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(global_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let alpha_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(alpha_sid.as_str()),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });
    let beta_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(beta_sid.as_str()),
        scope_id: ScopeId::from("cos.beta"),
        swarm_id: None,
        member_name: Some("cos/beta".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });

    // -----------------------------------------------------------------------
    // 1. Owner-only CoS lifecycle RPCs + token revocation on `cos.disable`.
    // -----------------------------------------------------------------------
    for (method, params) in [
        (
            "cos.disable",
            json!({ "project": "alpha", "caller_token": global_token }),
        ),
        (
            "cos.enable",
            json!({ "project": "top-secret-vault", "caller_token": global_token }),
        ),
        (
            "user_agent.init",
            json!({ "server_id": "srv-1", "caller_token": global_token }),
        ),
        (
            "user_agent.migrate",
            json!({ "target_server_id": "srv-2", "caller_token": global_token }),
        ),
        (
            "cos.migrate",
            json!({ "target_server_id": "srv-2", "caller_token": global_token }),
        ),
        ("cos.backup.export", json!({ "caller_token": global_token })),
        (
            "cos.fence",
            json!({
                "notice": {
                    "session_id": global_sid,
                    "new_epoch": 99,
                    "new_home_server_id": "srv-9",
                    "issued_at_ms": 1,
                    "issuer_peer": "a".repeat(64),
                    "signature_hex": "0".repeat(128)
                },
                "caller_token": global_token
            }),
        ),
    ] {
        let msg = assert_rpc_err(
            client.call(method, params).await,
            Some(error_codes::INVALID_STATE),
            &format!("Global CoS must be rejected from owner-only {method}"),
        );
        assert!(
            !msg.contains("top-secret-vault"),
            "owner-only rejection must not leak Sealed slug: {msg}"
        );
    }

    // -----------------------------------------------------------------------
    // 2. `agent.spawn` Single-Voice & `[D58]` project containment.
    // -----------------------------------------------------------------------
    assert_rpc_err(
        client
            .call(
                "agent.spawn",
                json!({
                    "kind": "swarm_member",
                    "swarm_id": "sw-alpha",
                    "name": "sneaky-worker",
                    "brief": "bypass single voice",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS agent.spawn(SwarmMember) must obey Single-Voice gate",
    );
    assert_rpc_err(
        client
            .call(
                "agent.spawn",
                json!({
                    "kind": "swarm_member",
                    "swarm_id": "sw-alpha",
                    "name": "cross-worker",
                    "brief": "cross project spawn",
                    "caller_token": beta_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.beta agent.spawn(SwarmMember) on sw-alpha must fail closed ([D58])",
    );
    assert_rpc_err(
        client
            .call(
                "agent.spawn",
                json!({
                    "kind": "solo",
                    "name": "solo-sneak",
                    "workspace_path": repo_alpha.to_string_lossy(),
                    "scope_id": "cos.alpha",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS agent.spawn(Solo) into cos.alpha scope must obey Single-Voice gate",
    );

    // -----------------------------------------------------------------------
    // 3 & 4. Seed cards + authoritative Approval card on `sw-alpha`.
    // -----------------------------------------------------------------------
    let q_alpha = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Pick deploy window",
                "kind": CardKind::Question {
                    prompt: "When to deploy?".to_owned(),
                    choices: vec![CardChoice {
                        id: "now".to_owned(),
                        label: "Now".to_owned(),
                        description: None,
                    }],
                    allow_freeform: false,
                    multi_select: false,
                }
            }),
        )
        .await
        .expect("post alpha question");
    let q_alpha_id = q_alpha["card"]["card_id"].as_str().unwrap().to_owned();

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mesh_status = client.call("mesh.status", json!({})).await.unwrap();
    let local_peer = PeerId::from(mesh_status["peer_id"].as_str().unwrap());
    let approval_id = "appr-rev-24".to_owned();
    let dispatch_id = "disp-rev-24".to_owned();
    let payload_sha256 = "cd".repeat(32);
    let sw_alpha = SwarmId::from("sw-alpha");
    let proj_alpha = ProjectSlug::from("alpha");
    let req = RemoteDispatchRequest {
        dispatch_id: dispatch_id.clone(),
        requester_peer: PeerId::from("b".repeat(64)),
        target_peer: local_peer.clone(),
        swarm_id: sw_alpha.clone(),
        project: proj_alpha.clone(),
        op: RemoteDispatchOp::SpawnMember {
            swarm_id: sw_alpha,
            project: proj_alpha,
            member_name: "gpu-2".to_owned(),
            brief: "provision".to_owned(),
            model: None,
            workspace_mode: WorkspaceMode::Worktree,
            git_bundle_b64: None,
            git_ref: None,
        },
        issued_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        payload_sha256_hex: payload_sha256.clone(),
        signature_hex: "1".repeat(128),
    };
    {
        use std::os::unix::fs::PermissionsExt as _;
        let approvals_path = home.join("mesh/approvals.jsonl");
        std::fs::create_dir_all(approvals_path.parent().unwrap()).unwrap();
        let mut store = LocalApprovalScope::new(approvals_path.to_str().unwrap());
        let os_fs = OsWorkspaceFs::new();
        store
            .enqueue_pending(
                &os_fs,
                approval_id.clone(),
                "macbook".to_owned(),
                NodeTrustTier::DevServer,
                req,
                now_ms,
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .expect("enqueue pending approval");
        std::fs::set_permissions(&approvals_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
    }
    let appr_post = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "system",
                "to": ["user"],
                "title": "Approve GPU-2",
                "kind": CardKind::Approval {
                    approval_id: approval_id.clone(),
                    dispatch_id: dispatch_id.clone(),
                    summary: "Provision GPU-2".to_owned(),
                    payload_sha256: payload_sha256.clone(),
                    target_peer_id: Some(local_peer.clone()),
                    expires_at_ms: now_ms + 3_600_000,
                }
            }),
        )
        .await
        .expect("post approval card");
    let appr_card_id = appr_post["card"]["card_id"].as_str().unwrap().to_owned();

    // -----------------------------------------------------------------------
    // 3. `card.promote` preserves caller_kind: Single-Voice, cross-project, Approval hard lock.
    // -----------------------------------------------------------------------
    assert_rpc_err(
        client
            .call(
                "card.promote",
                json!({
                    "card_id": q_alpha_id,
                    "source_scope_id": "sw-alpha",
                    "target_scope_id": "sw-alpha",
                    "from": "chief-of-staff",
                    "caller_token": global_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "Global CoS card.promote into cos-enabled sw-alpha must fail Single-Voice",
    );
    assert_rpc_err(
        client
            .call(
                "card.promote",
                json!({
                    "card_id": q_alpha_id,
                    "source_scope_id": "sw-alpha",
                    "target_scope_id": "sw-beta",
                    "from": "cos/beta",
                    "caller_token": beta_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.beta card.promote from sw-alpha into sw-beta must fail [D58]",
    );
    assert_rpc_err(
        client
            .call(
                "card.promote",
                json!({
                    "card_id": appr_card_id,
                    "source_scope_id": "sw-alpha",
                    "target_scope_id": "sw-alpha",
                    "from": "cos/alpha",
                    "caller_token": alpha_token,
                }),
            )
            .await,
        None,
        "cos.alpha card.promote of CardKind::Approval must fail closed",
    );

    // -----------------------------------------------------------------------
    // 4. `board.resolve` & `board.post(Card / CardResponse)` Approval hard lock.
    // -----------------------------------------------------------------------
    assert_rpc_err(
        client
            .call(
                "board.resolve",
                json!({
                    "swarm_id": "sw-alpha",
                    "from": "cos/alpha",
                    "target_op_id": appr_card_id,
                    "status": "resolved",
                    "caller_token": alpha_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha board.resolve on CardKind::Approval must fail closed",
    );
    let resp_payload =
        epsilon_proto::BoardPayload::CardResponse(Box::new(epsilon_proto::CardResponsePayload {
            card_id: appr_card_id.clone(),
            selected_choices: Vec::new(),
            action: Some("approve_once".to_owned()),
            text: None,
            data_json: None,
            next_state: None,
            delivery_status: None,
            resumed_targets: Vec::new(),
        }));
    assert_rpc_err(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-alpha",
                    "from": "cos/alpha",
                    "kind": "card_response",
                    "body": "approve",
                    "payload": resp_payload,
                    "caller_token": alpha_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha board.post(CardResponse) on CardKind::Approval must fail closed",
    );
    let card_payload = epsilon_proto::BoardPayload::Card(Box::new(epsilon_proto::CardPayload {
        title: Some("Forged".to_owned()),
        parent_card_id: None,
        to: vec!["user".to_owned()],
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        kind: CardKind::Approval {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            summary: "forged".to_owned(),
            payload_sha256: payload_sha256.clone(),
            target_peer_id: Some(local_peer.clone()),
            expires_at_ms: now_ms + 3_600_000,
        },
    }));
    let forge_msg = assert_rpc_err(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-alpha",
                    "from": "cos/alpha",
                    "kind": "card",
                    "body": "forged approval",
                    "payload": card_payload,
                    "caller_token": alpha_token,
                }),
            )
            .await,
        Some(-32602),
        "cos.alpha board.post(CardKind::Approval) must fail closed",
    );
    assert!(
        forge_msg.contains("CardKind::Approval"),
        "expected CardKind::Approval rejection message, got: {forge_msg}"
    );

    // -----------------------------------------------------------------------
    // 5. Unauthenticated `cos.` dot-prefix spoofing & `inbox.triage` remote containment.
    // -----------------------------------------------------------------------
    for spoof_actor in ["cos.alpha", "COS.alpha", "cos/alpha"] {
        assert_rpc_err(
            client
                .call(
                    "card.triage",
                    json!({
                        "swarm_id": "sw-alpha",
                        "card_id": q_alpha_id,
                        "actor": spoof_actor,
                        "recommendation": "spoofed triage",
                    }),
                )
                .await,
            Some(error_codes::INVALID_STATE),
            &format!("unauthenticated card.triage as '{spoof_actor}' must fail closed"),
        );
        assert_rpc_err(
            client
                .call(
                    "inbox.triage",
                    json!({
                        "card_id": q_alpha_id,
                        "actor": spoof_actor,
                        "recommendation": "spoofed inbox triage",
                    }),
                )
                .await,
            Some(error_codes::INVALID_STATE),
            &format!("unauthenticated inbox.triage as '{spoof_actor}' must fail closed"),
        );
    }
    assert_rpc_err(
        client
            .call(
                "inbox.triage",
                json!({
                    "card_id": q_alpha_id,
                    "peer_id": "f".repeat(64),
                    "actor": "cos/alpha",
                    "recommendation": "remote leak",
                    "caller_token": alpha_token,
                }),
            )
            .await,
        Some(error_codes::INVALID_STATE),
        "cos.alpha remote inbox.triage must fail closed ([D58])",
    );

    // -----------------------------------------------------------------------
    // 6. Zero `Sealed` project slug leak when addressing a Sealed swarm or card.
    // -----------------------------------------------------------------------
    let vault_card = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-vault",
                "from": "coordinator",
                "to": ["user"],
                "title": "Secret Vault Question",
                "kind": CardKind::Question {
                    prompt: "Top secret?".to_owned(),
                    choices: vec![CardChoice {
                        id: "yes".to_owned(),
                        label: "Yes".to_owned(),
                        description: None,
                    }],
                    allow_freeform: false,
                    multi_select: false,
                }
            }),
        )
        .await
        .expect("post vault card");
    let vault_card_id = vault_card["card"]["card_id"].as_str().unwrap().to_owned();

    for (method, params) in [
        (
            "swarm.status",
            json!({ "swarm_id": "sw-vault", "caller_token": global_token }),
        ),
        (
            "board.list",
            json!({ "swarm_id": "sw-vault", "caller_token": global_token }),
        ),
        (
            "board.post",
            json!({ "swarm_id": "sw-vault", "from": "chief-of-staff", "body": "probe", "caller_token": global_token }),
        ),
        (
            "card.triage",
            json!({ "swarm_id": "sw-vault", "card_id": vault_card_id, "actor": "chief-of-staff", "recommendation": "probe", "caller_token": global_token }),
        ),
        (
            "card.promote",
            json!({ "card_id": vault_card_id, "source_scope_id": "sw-vault", "target_scope_id": "user-agent", "from": "chief-of-staff", "caller_token": global_token }),
        ),
        (
            "agent.spawn",
            json!({ "kind": "swarm_member", "swarm_id": "sw-vault", "name": "probe", "brief": "probe", "caller_token": global_token }),
        ),
    ] {
        let msg = assert_rpc_err(
            client.call(method, params).await,
            Some(error_codes::NOT_FOUND),
            &format!("Global CoS {method} on Sealed swarm/card must return uniform NOT_FOUND"),
        );
        assert!(
            !msg.contains("top-secret-vault"),
            "Global CoS {method} leaked Sealed project slug in NOT_FOUND message: {msg}"
        );
    }

    // -----------------------------------------------------------------------
    // 1b. Owner `cos.disable` revokes `cos.alpha`'s existing caller_token immediately!
    // -----------------------------------------------------------------------
    client
        .call("cos.disable", json!({ "project": "alpha" }))
        .await
        .expect("human owner cos.disable alpha");
    assert_rpc_err(
        client
            .call(
                "board.list",
                json!({ "swarm_id": "sw-alpha", "caller_token": alpha_token }),
            )
            .await,
        Some(-32602),
        "disabled cos.alpha token must be revoked immediately",
    );

    let _ = daemon.shutdown().await;
}

struct LocalApprovalTestSigner;
impl epsilon_core::SignatureSigner for LocalApprovalTestSigner {
    fn public_key_hex(&self) -> String {
        "local-approval-test-peer".to_owned()
    }
    fn sign(&self, _payload: &[u8]) -> String {
        "sig-local-approval-test".to_owned()
    }
}
