//! Deterministic offline loopback integration tests verifying that `user_agent.status`,
//! `session.open`, `agent.list` (`ScopeStore`), and `user-agent/meta.json` remain strictly
//! consistent across:
//! - (a) fresh CoS initialization on a non-default model (`gpt-6.3-astra`),
//! - (b) live CoS model switching (`gemini-4-neon` -> `gpt-6.3-astra`) and home migration,
//! - (c) persistence across daemon restarts (including pre-existing meta/session drift self-healing),
//! - (d) clean rollback back to default (`gpt-6.3-astra` -> `gemini-4-neon`) across restarts,
//! - negative & isolation checks (invalid model switches and non-CoS session switches leave
//!   `user_agent.status` untouched).
//!
//! 100% offline: uses `ScriptedModelClient` over local Unix-socket loopback with zero network I/O.

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest, ScopeStore,
    USER_AGENT_AGENT_ID, USER_AGENT_SCOPE_ID,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient, RpcClientError, RunningDaemon};
use epsilon_proto::{ModelConfig, ScopeId, ThinkingLevel, UserAgentRecord};
use serde_json::{Value, json};
use tempfile::TempDir;

struct OfflineFailClosedModel;

#[async_trait]
impl ModelClient for OfflineFailClosedModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Err(CoreError::Model(
            "unexpected model call in offline status test".to_owned(),
        ))
    }
}

async fn start_offline_daemon(home: &Path) -> (RunningDaemon, RpcClient) {
    let cfg = DaemonConfig::for_home_dir(home).with_model(Arc::new(OfflineFailClosedModel));
    let handle = DaemonServer::bind(cfg)
        .await
        .expect("bind offline daemon")
        .spawn();
    let client = RpcClient::connect_unix(handle.socket_path())
        .await
        .expect("connect unix rpc client");
    (handle, client)
}

async fn read_ua_status(client: &RpcClient) -> UserAgentRecord {
    let val = client
        .call("user_agent.status", json!({}))
        .await
        .expect("user_agent.status");
    assert_eq!(val["initialized"], json!(true));
    serde_json::from_value(val["user_agent"].clone()).expect("decode UserAgentRecord")
}

async fn read_session_open_model(client: &RpcClient, session_id: &str) -> ModelConfig {
    let val = client
        .call("session.open", json!({ "session_id": session_id }))
        .await
        .expect("session.open");
    serde_json::from_value(val["session"]["model"].clone()).expect("decode session.open model")
}

async fn read_cos_agent_list_model(client: &RpcClient) -> ModelConfig {
    let val = client
        .call("agent.list", json!({}))
        .await
        .expect("agent.list");
    let agents = val["agents"].as_array().expect("agents array");
    let cos = agents
        .iter()
        .find(|a| a["agent_id"] == json!(USER_AGENT_AGENT_ID))
        .expect("user-agent entry in agent.list");
    serde_json::from_value(cos["model"].clone()).expect("decode agent.list CoS model")
}

async fn read_persisted_scope_store_cos_models(home: &Path) -> (ModelConfig, Option<ModelConfig>) {
    let path = ScopeStore::store_path(&home.to_string_lossy());
    let raw = tokio::fs::read_to_string(&path)
        .await
        .expect("read scopes/store.json");
    let store: ScopeStore = serde_json::from_str(&raw).expect("parse ScopeStore");
    let agent_model = store
        .get_agent(USER_AGENT_AGENT_ID)
        .expect("user-agent agent record in ScopeStore")
        .model
        .clone();
    let scope_default_model = store
        .get_scope(&ScopeId::from(USER_AGENT_SCOPE_ID))
        .expect("user-agent scope node in ScopeStore")
        .policy
        .default_model
        .clone();
    (agent_model, scope_default_model)
}

#[tokio::test]
async fn fresh_cos_initialized_on_non_default_model_matches_across_status_open_and_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    let mut expected = ModelConfig::new("gpt-6.3-astra");
    expected.thinking_level = ThinkingLevel::Max;
    expected.persistent_mode = true;

    let session_id = {
        let (daemon, client) = start_offline_daemon(&home).await;
        let init_val = client
            .call(
                "user_agent.init",
                json!({
                    "server_id": "local",
                    "model": {
                        "model": "gpt-6.3-astra",
                        "thinking_level": "max",
                        "persistent_mode": true,
                    }
                }),
            )
            .await
            .expect("user_agent.init on non-default model");
        let init_rec: UserAgentRecord =
            serde_json::from_value(init_val["user_agent"].clone()).expect("decode init record");
        assert_eq!(init_rec.model, expected);

        let status_rec = read_ua_status(&client).await;
        assert_eq!(status_rec.model, expected);
        assert_eq!(
            read_session_open_model(&client, status_rec.session_id.as_str()).await,
            expected
        );
        assert_eq!(read_cos_agent_list_model(&client).await, expected);

        let (scope_agent_model, scope_default_model) =
            read_persisted_scope_store_cos_models(&home).await;
        assert_eq!(scope_agent_model, expected);
        assert_eq!(scope_default_model, Some(expected.clone()));

        let sid = status_rec.session_id.as_str().to_owned();
        daemon.shutdown().await.expect("shutdown daemon 1");
        sid
    };

    // Restart daemon against the exact same state dir and verify status BEFORE session.open.
    {
        let (daemon, client) = start_offline_daemon(&home).await;
        let status_after = read_ua_status(&client).await;
        assert_eq!(status_after.session_id.as_str(), session_id);
        assert_eq!(status_after.model, expected);
        assert_eq!(
            read_session_open_model(&client, &session_id).await,
            expected
        );
        assert_eq!(read_cos_agent_list_model(&client).await, expected);
        daemon.shutdown().await.expect("shutdown daemon 2");
    }
}

#[tokio::test]
async fn cos_model_switch_persists_immediately_across_restart_and_rolls_back_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    let default_model = ModelConfig::new("gemini-4-neon");
    let mut astra_model = ModelConfig::new("gpt-6.3-astra");
    astra_model.thinking_level = ThinkingLevel::Max;
    astra_model.persistent_mode = true;

    let mut rollback_model = ModelConfig::new("gemini-4-neon");
    rollback_model.thinking_level = ThinkingLevel::High;
    rollback_model.persistent_mode = false;

    // 1. Fresh CoS on default model -> switch to gpt-6.3-astra -> verify immediately + across migrate.
    let ua_sid = {
        let (daemon, client) = start_offline_daemon(&home).await;
        let init_val = client
            .call(
                "user_agent.init",
                json!({
                    "server_id": "srv-a",
                    "model": "gemini-4-neon",
                }),
            )
            .await
            .expect("user_agent.init");
        let rec0: UserAgentRecord =
            serde_json::from_value(init_val["user_agent"].clone()).expect("decode rec0");
        assert_eq!(rec0.model, default_model);
        assert_eq!(read_ua_status(&client).await.model, default_model);
        assert_eq!(
            read_session_open_model(&client, rec0.session_id.as_str()).await,
            default_model
        );

        // (b) Switch CoS model to gpt-6.3-astra via `session.set_model`.
        let set_resp = client
            .call(
                "session.set_model",
                json!({
                    "session_id": rec0.session_id,
                    "model": {
                        "model": "gpt-6.3-astra",
                        "thinking_level": "max",
                        "persistent_mode": true,
                    }
                }),
            )
            .await
            .expect("session.set_model -> gpt-6.3-astra");
        let resp_model: ModelConfig =
            serde_json::from_value(set_resp["model"].clone()).expect("decode resp model");
        assert_eq!(resp_model, astra_model);

        let status_after_switch = read_ua_status(&client).await;
        assert_eq!(
            status_after_switch.epoch, 1,
            "model switch must not bump placement epoch"
        );
        assert_eq!(status_after_switch.model, astra_model);
        assert_eq!(
            read_session_open_model(&client, rec0.session_id.as_str()).await,
            astra_model
        );
        assert_eq!(read_cos_agent_list_model(&client).await, astra_model);

        let (scope_agent_model, scope_default_model) =
            read_persisted_scope_store_cos_models(&home).await;
        assert_eq!(scope_agent_model, astra_model);
        assert_eq!(scope_default_model, Some(astra_model.clone()));

        // Home migration must preserve the switched model.
        let mig_val = client
            .call(
                "user_agent.migrate",
                json!({ "expected_epoch": 1, "server_id": "srv-b" }),
            )
            .await
            .expect("user_agent.migrate");
        let mig_rec: UserAgentRecord =
            serde_json::from_value(mig_val["user_agent"].clone()).expect("decode mig_rec");
        assert_eq!(mig_rec.epoch, 2);
        assert_eq!(mig_rec.model, astra_model);
        assert_eq!(read_ua_status(&client).await.model, astra_model);
        assert_eq!(
            read_session_open_model(&client, rec0.session_id.as_str()).await,
            astra_model
        );

        let sid = rec0.session_id.as_str().to_owned();
        daemon.shutdown().await.expect("shutdown daemon 1");
        sid
    };

    // 2. (c) Restart daemon against the same state dir: verify persistence BEFORE and AFTER session.open.
    //    Then (d) roll back to default `gemini-4-neon` and verify immediately.
    {
        let (daemon, client) = start_offline_daemon(&home).await;

        let status_after_restart = read_ua_status(&client).await;
        assert_eq!(status_after_restart.session_id.as_str(), ua_sid);
        assert_eq!(status_after_restart.epoch, 2);
        assert_eq!(status_after_restart.model, astra_model);
        assert_eq!(read_session_open_model(&client, &ua_sid).await, astra_model);
        assert_eq!(read_cos_agent_list_model(&client).await, astra_model);

        // (d) Roll back from gpt-6.3-astra -> gemini-4-neon.
        client
            .call(
                "session.set_model",
                json!({
                    "session_id": ua_sid,
                    "model": {
                        "model": "gemini-4-neon",
                        "thinking_level": "high",
                        "persistent_mode": false,
                    }
                }),
            )
            .await
            .expect("session.set_model rollback -> gemini-4-neon");

        let status_rolled_back = read_ua_status(&client).await;
        assert_eq!(status_rolled_back.epoch, 2);
        assert_eq!(status_rolled_back.model, rollback_model);
        assert_eq!(
            read_session_open_model(&client, &ua_sid).await,
            rollback_model
        );
        assert_eq!(read_cos_agent_list_model(&client).await, rollback_model);

        let (scope_agent_model, scope_default_model) =
            read_persisted_scope_store_cos_models(&home).await;
        assert_eq!(scope_agent_model, rollback_model);
        assert_eq!(scope_default_model, Some(rollback_model.clone()));

        daemon.shutdown().await.expect("shutdown daemon 2");
    }

    // 3. (d) Second daemon restart: verify rollback persisted cleanly.
    {
        let (daemon, client) = start_offline_daemon(&home).await;

        let status_after_rollback_restart = read_ua_status(&client).await;
        assert_eq!(status_after_rollback_restart.session_id.as_str(), ua_sid);
        assert_eq!(status_after_rollback_restart.epoch, 2);
        assert_eq!(status_after_rollback_restart.model, rollback_model);
        assert_eq!(
            read_session_open_model(&client, &ua_sid).await,
            rollback_model
        );
        assert_eq!(read_cos_agent_list_model(&client).await, rollback_model);

        daemon.shutdown().await.expect("shutdown daemon 3");
    }
}

#[tokio::test]
async fn cos_model_status_negative_and_isolation_checks() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ws = tmp.path().join("solo-ws");
    tokio::fs::create_dir_all(&ws).await.expect("mkdir ws");

    let (daemon, client) = start_offline_daemon(&home).await;

    let init_val = client
        .call(
            "user_agent.init",
            json!({
                "server_id": "local",
                "model": "gemini-4-neon",
            }),
        )
        .await
        .expect("user_agent.init");
    let ua_rec: UserAgentRecord =
        serde_json::from_value(init_val["user_agent"].clone()).expect("decode ua_rec");
    let original_model = ua_rec.model.clone();

    // 1. Switching a normal non-CoS session MUST NOT mutate `user_agent.status`.
    client
        .call(
            "session.create",
            json!({
                "session_id": "solo-non-cos",
                "workspace_path": ws.to_string_lossy(),
                "model": "gemini-4-neon",
            }),
        )
        .await
        .expect("create solo session");
    client
        .call(
            "session.set_model",
            json!({
                "session_id": "solo-non-cos",
                "model": {
                    "model": "gpt-6.3-astra",
                    "thinking_level": "max",
                    "persistent_mode": true,
                }
            }),
        )
        .await
        .expect("switch solo session model");

    assert_eq!(
        read_session_open_model(&client, "solo-non-cos").await.model,
        "gpt-6.3-astra"
    );
    assert_eq!(
        read_ua_status(&client).await.model,
        original_model,
        "normal session.set_model must not affect user_agent.status"
    );
    assert_eq!(
        read_session_open_model(&client, ua_rec.session_id.as_str()).await,
        original_model
    );

    // 2. Rejected / invalid model switches on the CoS session MUST fail closed and leave
    //    `user_agent.status` and `session.open` completely untouched.
    let invalid_requests = [
        json!({ "session_id": ua_rec.session_id, "model": "" }),
        json!({ "session_id": ua_rec.session_id, "model": "   " }),
        json!({
            "session_id": ua_rec.session_id,
            "model": { "model": "gpt-6.3-astra", "thinking_level": "not-a-level" }
        }),
        json!({
            "session_id": ua_rec.session_id,
            "model": "gpt-6.3-astra",
            "cached_content": "   "
        }),
        json!({ "session_id": ua_rec.session_id }),
    ];

    for bad_params in invalid_requests {
        let err = client
            .call("session.set_model", bad_params.clone())
            .await
            .expect_err("invalid session.set_model must fail closed");
        assert!(
            matches!(err, RpcClientError::Rpc { .. }),
            "expected RPC error for {bad_params}, got {err:?}"
        );
        assert_eq!(
            read_ua_status(&client).await.model,
            original_model,
            "rejected set_model must leave user_agent.status untouched: {bad_params}"
        );
        assert_eq!(
            read_session_open_model(&client, ua_rec.session_id.as_str()).await,
            original_model
        );
    }

    daemon.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn cos_drifted_meta_json_self_heals_from_session_jsonl_on_daemon_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    let mut astra_model = ModelConfig::new("gpt-6.3-astra");
    astra_model.thinking_level = ThinkingLevel::Max;
    astra_model.persistent_mode = true;

    let ua_sid = {
        let (daemon, client) = start_offline_daemon(&home).await;
        let init_val = client
            .call(
                "user_agent.init",
                json!({ "server_id": "local", "model": "gemini-4-neon" }),
            )
            .await
            .expect("user_agent.init");
        let rec: UserAgentRecord =
            serde_json::from_value(init_val["user_agent"].clone()).expect("decode rec");

        client
            .call(
                "session.set_model",
                json!({
                    "session_id": rec.session_id,
                    "model": {
                        "model": "gpt-6.3-astra",
                        "thinking_level": "max",
                        "persistent_mode": true,
                    }
                }),
            )
            .await
            .expect("switch to gpt-6.3-astra");

        let sid = rec.session_id.as_str().to_owned();
        daemon.shutdown().await.expect("shutdown daemon 1");
        sid
    };

    // Simulate pre-fix / crash drift: revert `user-agent/meta.json` back to stale `gemini-4-neon`
    // while `user-agent/session.jsonl` retains the durable `ModelChange` to `gpt-6.3-astra`.
    let meta_path = home.join("user-agent").join("meta.json");
    let raw_meta = tokio::fs::read_to_string(&meta_path)
        .await
        .expect("read meta.json");
    let mut meta_val: Value = serde_json::from_str(&raw_meta).expect("parse meta.json");
    meta_val["model"] = serde_json::to_value(ModelConfig::new("gemini-4-neon")).unwrap();
    tokio::fs::write(&meta_path, serde_json::to_string_pretty(&meta_val).unwrap())
        .await
        .expect("write drifted meta.json");

    // Restart daemon against drifted state dir: hydration must reconcile meta.json + ScopeStore
    // so `user_agent.status` reports `gpt-6.3-astra` even BEFORE `session.open` is called.
    {
        let (daemon, client) = start_offline_daemon(&home).await;
        let status_rec = read_ua_status(&client).await;
        assert_eq!(status_rec.session_id.as_str(), ua_sid);
        assert_eq!(status_rec.model, astra_model);
        assert_eq!(read_session_open_model(&client, &ua_sid).await, astra_model);
        assert_eq!(read_cos_agent_list_model(&client).await, astra_model);

        let (scope_agent_model, scope_default_model) =
            read_persisted_scope_store_cos_models(&home).await;
        assert_eq!(scope_agent_model, astra_model);
        assert_eq!(scope_default_model, Some(astra_model.clone()));

        daemon.shutdown().await.expect("shutdown daemon 2");
    }
}
