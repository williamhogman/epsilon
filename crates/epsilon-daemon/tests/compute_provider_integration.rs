use std::sync::Arc;

use epsilon_daemon::{DaemonConfig, DaemonState};
use epsilon_proto::{ModelConfig, RpcRequest};
use serde_json::json;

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

fn write_compute_json(path: &std::path::Path, content: &str, mode: u32) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create config dir");
    }
    std::fs::write(path, content).expect("write compute.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .expect("chmod compute.json");
    }
}

#[tokio::test]
async fn daemon_compute_rpc_lifecycle_and_swarm_add_provider_binding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let global_cfg = dir.path().join("config");
    let sandbox_root = dir.path().join("sandboxes");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("repo dir");
    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo_dir)
        .status()
        .expect("git init");
    assert!(git_init.success());

    let cfg_json = json!({
        "schema_version": 1,
        "default_provider": "local",
        "budget": {
            "owner_approved": false,
            "max_instances": 3,
            "max_spend_cents": 1000
        },
        "providers": {
            "local": {
                "kind": "local",
                "root_dir": sandbox_root.to_string_lossy(),
                "default_attachment": "remote_exec",
                "default_profile": "local"
            }
        }
    });
    write_compute_json(
        &global_cfg.join("compute.json"),
        &cfg_json.to_string(),
        0o600,
    );

    let mut config = DaemonConfig::for_home_dir(home).with_model(Arc::new(StubTestModel));
    config.global_config_dir = global_cfg;
    config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
    let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

    // 1. compute.providers reports local provider capabilities and fail-closed budget.
    let resp = state
        .handle_request(RpcRequest::new(1u64, "compute.providers", json!({})))
        .await;
    assert!(resp.error().is_none(), "err: {:?}", resp.error());
    let body = resp.result().expect("providers result");
    assert_eq!(body["default_provider"], json!("local"));
    assert_eq!(body["budget"]["owner_approved"], json!(false));
    assert_eq!(body["providers"][0]["name"], json!("local"));
    assert_eq!(body["providers"][0]["available"], json!(true));
    assert_eq!(
        body["providers"][0]["capabilities"]["remote_exec"],
        json!(true)
    );

    // 2. compute.provision fails closed without approve_budget (`[D8]`).
    let unapproved = state
        .handle_request(RpcRequest::new(
            2u64,
            "compute.provision",
            json!({ "name": "box-1", "provider": "local" }),
        ))
        .await;
    assert!(unapproved.error().is_some());

    // 3. compute.provision succeeds with approve_budget=true.
    let prov = state
        .handle_request(RpcRequest::new(
            3u64,
            "compute.provision",
            json!({
                "name": "box-1",
                "provider": "local",
                "approve_budget": true,
                "estimated_cost_cents": 25
            }),
        ))
        .await;
    assert!(prov.error().is_none(), "err: {:?}", prov.error());
    let sbx_id = prov.result().expect("prov")["sandbox"]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    assert_eq!(
        prov.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );
    assert_eq!(prov.result().unwrap()["budget"]["spent_cents"], json!(25));

    // 4. compute.status & compute.list see the running sandbox.
    let status = state
        .handle_request(RpcRequest::new(
            4u64,
            "compute.status",
            json!({ "id": sbx_id, "provider": "local" }),
        ))
        .await;
    assert_eq!(
        status.result().unwrap()["sandbox"]["state"],
        json!("running")
    );

    let list = state
        .handle_request(RpcRequest::new(5u64, "compute.list", json!({})))
        .await;
    assert_eq!(
        list.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 5. swarm.create + swarm.add with `provider: "local"` provisions and binds a sandbox!
    let sw = state
        .handle_request(RpcRequest::new(
            6u64,
            "swarm.create",
            json!({
                "swarm_id": "sbx-swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "title": "sandbox swarm"
            }),
        ))
        .await;
    assert!(sw.error().is_none(), "swarm.create err: {:?}", sw.error());

    let added = state
        .handle_request(RpcRequest::new(
            7u64,
            "swarm.add",
            json!({
                "swarm_id": "sbx-swarm",
                "name": "worker-a",
                "provider": "local",
                "approve_budget": true,
                "start": false
            }),
        ))
        .await;
    assert!(
        added.error().is_none(),
        "swarm.add err: {:?}",
        added.error()
    );
    let added_body = added.result().expect("swarm.add result");
    assert_eq!(added_body["sandboxes"].as_array().unwrap().len(), 1);
    assert_eq!(
        added_body["sandboxes"][0]["attachment"],
        json!("remote_exec")
    );

    // 6. compute.destroy cleans up the standalone sandbox and releases its slot.
    let destroyed = state
        .handle_request(RpcRequest::new(
            8u64,
            "compute.destroy",
            json!({ "id": sbx_id, "provider": "local" }),
        ))
        .await;
    assert!(
        destroyed.error().is_none(),
        "destroy err: {:?}",
        destroyed.error()
    );
    assert_eq!(destroyed.result().unwrap()["destroyed"], json!(true));
    // 1 slot still active from swarm worker-a!
    assert_eq!(
        destroyed.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_fails_closed_on_insecure_compute_json_permissions_without_crashing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let global_cfg = dir.path().join("config");
    let cfg_json = json!({
        "schema_version": 1,
        "providers": {
            "local": { "kind": "local" }
        }
    });
    write_compute_json(
        &global_cfg.join("compute.json"),
        &cfg_json.to_string(),
        0o644,
    );

    let mut config = DaemonConfig::for_home_dir(home);
    config.global_config_dir = global_cfg;
    let (state, _rx) = DaemonState::initialize(config)
        .await
        .expect("daemon still boots cleanly when compute.json has bad perms");

    // Daemon ping works, while compute.providers fails closed (`PR-08`).
    let ping = state
        .handle_request(RpcRequest::new(1u64, "daemon.ping", json!({})))
        .await;
    assert!(ping.error().is_none());

    let providers = state
        .handle_request(RpcRequest::new(2u64, "compute.providers", json!({})))
        .await;
    let err = providers
        .error()
        .expect("0644 compute.json must fail closed");
    assert!(err.message.contains("0600"), "err={}", err.message);

    // Also verify EphemeralVm mesh peer is denied compute.* RPCs (`PR-08`, ADR 0019).
    let ephemeral_caller =
        epsilon_daemon::RpcCallerContext::MeshPeer(epsilon_daemon::VerifiedMeshPeer {
            auth_node: epsilon_bus::AuthorizedNode {
                cert_id: "cert-eph".to_owned(),
                peer_id: epsilon_proto::PeerId::from("peer-ephemeral-vm"),
                label: "eph".to_owned(),
                trust_tier: epsilon_proto::NodeTrustTier::EphemeralVm,
                allowed_projects: Vec::new(),
                can_enroll_ephemeral: false,
                issued_at_ms: 0,
                expires_at_ms: u64::MAX,
                delegation_depth: 1,
                enrolled_by_cert_id: None,
                enrolled_by_peer_id: None,
            },
            negotiated_protocol: 1,
            remote_daemon_version: Some("0.1.0".to_owned()),
            hop_count: 0,
        });
    let denied = Arc::clone(&state)
        .handle_request_with_caller(
            &ephemeral_caller,
            RpcRequest::new(3u64, "compute.provision", json!({"name": "x"})),
        )
        .await;
    assert!(
        denied.error().is_some(),
        "EphemeralVm must be denied compute.provision"
    );
}

#[tokio::test]
async fn daemon_rejects_lifecycle_only_provider_for_swarm_add_before_mutating_roster_or_provisioning()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let global_cfg = dir.path().join("config");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("repo dir");
    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo_dir)
        .status()
        .expect("git init");
    assert!(git_init.success());

    let toy_script = dir.path().join("toy-lifecycle-provider.py");
    let script = r#"#!/usr/bin/env python3
import json, sys

sandboxes = {}
counter = 0

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    p = req.get("params") or {}
    if m == "provider.hello":
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocol_version": 1,
                "provider_name": "toy",
                "capabilities": {
                    "protocol_version": 1,
                    "remote_exec": False,
                    "mesh_peer": False,
                    "file_io": False,
                    "salvage_export": False
                }
            }
        })
    elif m == "sandbox.provision":
        counter += 1
        spec = p["spec"]
        sid = f"toy-{counter:04d}"
        h = {
            "id": sid,
            "name": spec["name"],
            "provider": spec["provider"],
            "state": "running",
            "attachment": "remote_exec",
            "workspace_path": "/workspace",
            "estimated_cost_cents": spec.get("estimated_cost_cents", 0),
            "created_at_ms": 1700000000000 + counter
        }
        sandboxes[sid] = h
        send({"jsonrpc": "2.0", "id": rid, "result": h})
    elif m == "sandbox.list":
        send({"jsonrpc": "2.0", "id": rid, "result": {"sandboxes": list(sandboxes.values())}})
    elif m == "sandbox.status":
        send({"jsonrpc": "2.0", "id": rid, "result": sandboxes[p["id"]]})
    elif m == "sandbox.destroy":
        # Returns destroyed=false to also verify daemon RPC fails closed and retains budget!
        send({"jsonrpc": "2.0", "id": rid, "result": {"destroyed": False}})
"#;
    std::fs::write(&toy_script, script).expect("write toy script");

    let cfg_json = json!({
        "schema_version": 1,
        "default_provider": "toy",
        "budget": {
            "owner_approved": false,
            "max_instances": 2,
            "max_spend_cents": 1000
        },
        "providers": {
            "toy": {
                "command": "python3",
                "args": [toy_script.to_string_lossy()],
                "default_attachment": "remote_exec"
            }
        }
    });
    write_compute_json(
        &global_cfg.join("compute.json"),
        &cfg_json.to_string(),
        0o600,
    );

    let mut config = DaemonConfig::for_home_dir(home).with_model(Arc::new(StubTestModel));
    config.global_config_dir = global_cfg;
    config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
    let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

    // 1. Standalone `compute.provision` IS allowed for a lifecycle-only provider.
    let prov = state
        .handle_request(RpcRequest::new(
            1u64,
            "compute.provision",
            json!({ "name": "standalone-toy", "provider": "toy", "approve_budget": true }),
        ))
        .await;
    assert!(
        prov.error().is_none(),
        "standalone compute.provision should succeed: {:?}",
        prov.error()
    );
    let toy_id = prov.result().unwrap()["sandbox"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        prov.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );

    // 2. `compute.destroy` against {"destroyed": false} fails closed and retains active_instances=1!
    let destroy_err = state
        .handle_request(RpcRequest::new(
            2u64,
            "compute.destroy",
            json!({ "id": toy_id, "provider": "toy", "force": true }),
        ))
        .await;
    assert!(destroy_err.error().is_some(), "destroyed=false must error");
    let list_after = state
        .handle_request(RpcRequest::new(
            3u64,
            "compute.list",
            json!({ "provider": "toy" }),
        ))
        .await;
    assert_eq!(
        list_after.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );
    assert_eq!(
        list_after.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 3. `swarm.add` with lifecycle-only provider (`remote_exec=false`, `file_io=false`) MUST fail
    //    closed BEFORE mutating the swarm roster or provisioning any sandbox!
    let sw = state
        .handle_request(RpcRequest::new(
            4u64,
            "swarm.create",
            json!({
                "swarm_id": "toy-swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "title": "toy test"
            }),
        ))
        .await;
    assert!(sw.error().is_none(), "swarm.create err: {:?}", sw.error());

    let add_err = state
        .handle_request(RpcRequest::new(
            5u64,
            "swarm.add",
            json!({
                "swarm_id": "toy-swarm",
                "name": "worker",
                "provider": "toy",
                "approve_budget": true,
                "start": false
            }),
        ))
        .await;
    let err = add_err
        .error()
        .expect("lifecycle-only provider must be rejected by swarm.add");
    assert!(
        err.message.contains("remote_exec") && err.message.contains("file_io"),
        "expected capability error message, got: {}",
        err.message
    );

    // Verify swarm roster was NOT mutated (only coordinator exists) and no extra sandbox was provisioned!
    let status = state
        .handle_request(RpcRequest::new(
            6u64,
            "swarm.status",
            json!({ "swarm_id": "toy-swarm" }),
        ))
        .await;
    let members = status.result().unwrap()["roster"]["members"]
        .as_object()
        .expect("members map");
    assert_eq!(
        members.len(),
        1,
        "expected only coordinator, got: {members:?}"
    );
    assert!(members.contains_key("coordinator"));

    let list_final = state
        .handle_request(RpcRequest::new(
            7u64,
            "compute.list",
            json!({ "provider": "toy" }),
        ))
        .await;
    assert_eq!(
        list_final.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "swarm.add failure must not provision any sandbox"
    );
}

#[tokio::test]
async fn daemon_reconciles_preexisting_running_handles_blocks_overcap_and_surfaces_orphans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let global_cfg = dir.path().join("config");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("repo dir");
    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo_dir)
        .status()
        .expect("git init");
    assert!(git_init.success());

    // Offline generic fixture preloaded with ONE running sandbox handle on boot.
    let preloaded_script = dir.path().join("preloaded-provider.py");
    let script = r#"#!/usr/bin/env python3
import json, sys

sandboxes = {
    "pre-0001": {
        "id": "pre-0001",
        "name": "preexisting",
        "provider": "preloaded",
        "state": "running",
        "attachment": "remote_exec",
        "workspace_path": "/workspace",
        "estimated_cost_cents": 0,
        "created_at_ms": 1700000000000
    }
}
counter = 1

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    p = req.get("params") or {}
    if m == "provider.hello":
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocol_version": 1,
                "provider_name": "preloaded",
                "capabilities": {
                    "protocol_version": 1,
                    "remote_exec": True,
                    "mesh_peer": False,
                    "file_io": True,
                    "salvage_export": False
                }
            }
        })
    elif m == "sandbox.list":
        send({"jsonrpc": "2.0", "id": rid, "result": {"sandboxes": list(sandboxes.values())}})
    elif m == "sandbox.status":
        sid = p["id"]
        if sid not in sandboxes:
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "not found"}})
        else:
            send({"jsonrpc": "2.0", "id": rid, "result": sandboxes[sid]})
    elif m == "sandbox.provision":
        counter += 1
        spec = p["spec"]
        sid = f"pre-{counter:04d}"
        h = {
            "id": sid,
            "name": spec["name"],
            "provider": spec["provider"],
            "state": "running",
            "attachment": "remote_exec",
            "workspace_path": "/workspace",
            "estimated_cost_cents": spec.get("estimated_cost_cents", 0),
            "created_at_ms": 1700000000000 + counter
        }
        sandboxes[sid] = h
        send({"jsonrpc": "2.0", "id": rid, "result": h})
    elif m == "sandbox.destroy":
        sid = p["id"]
        sandboxes[sid]["state"] = "destroyed"
        send({"jsonrpc": "2.0", "id": rid, "result": {"destroyed": True}})
"#;
    std::fs::write(&preloaded_script, script).expect("write preloaded script");

    let cfg_json = json!({
        "schema_version": 1,
        "default_provider": "preloaded",
        "budget": {
            "owner_approved": false,
            "max_instances": 1,
            "max_spend_cents": 1000
        },
        "providers": {
            "preloaded": {
                "command": "python3",
                "args": [preloaded_script.to_string_lossy()],
                "default_attachment": "remote_exec"
            }
        }
    });
    write_compute_json(
        &global_cfg.join("compute.json"),
        &cfg_json.to_string(),
        0o600,
    );

    let mut config = DaemonConfig::for_home_dir(home).with_model(Arc::new(StubTestModel));
    config.global_config_dir = global_cfg;
    config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
    let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

    // 1. Startup reconciliation immediately counted the preexisting handle (`active_instances == 1`).
    let list1 = state
        .handle_request(RpcRequest::new(1u64, "compute.list", json!({})))
        .await;
    assert!(list1.error().is_none(), "list1 err: {:?}", list1.error());
    assert_eq!(
        list1.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        list1.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );

    // 2. `compute.list --orphans` surfaces the preexisting running handle.
    let orphans = state
        .handle_request(RpcRequest::new(
            2u64,
            "compute.list",
            json!({ "orphans": true }),
        ))
        .await;
    assert!(
        orphans.error().is_none(),
        "orphans err: {:?}",
        orphans.error()
    );
    let orphan_arr = orphans.result().unwrap()["sandboxes"].as_array().unwrap();
    assert_eq!(orphan_arr.len(), 1);
    assert_eq!(orphan_arr[0]["id"], json!("pre-0001"));
    assert_eq!(
        orphans.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );

    // 3. Repeated queries (list, orphans, providers) MUST NOT double-count!
    for seq in 3u64..=6u64 {
        let r = state
            .handle_request(RpcRequest::new(seq, "compute.list", json!({})))
            .await;
        assert_eq!(r.result().unwrap()["budget"]["active_instances"], json!(1));
    }
    let provs = state
        .handle_request(RpcRequest::new(7u64, "compute.providers", json!({})))
        .await;
    assert_eq!(
        provs.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );

    // 4. `compute.provision` MUST fail closed (`max_instances == 1`, `active_instances == 1`)!
    let second = state
        .handle_request(RpcRequest::new(
            8u64,
            "compute.provision",
            json!({
                "name": "second",
                "provider": "preloaded",
                "approve_budget": true
            }),
        ))
        .await;
    assert!(
        second.error().is_some(),
        "provision must fail closed when preexisting orphan fills max_instances=1"
    );

    // 5. `swarm.add --provider` MUST fail closed BEFORE mutating roster or provisioning!
    let sw = state
        .handle_request(RpcRequest::new(
            9u64,
            "swarm.create",
            json!({
                "swarm_id": "cap-swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "title": "cap test"
            }),
        ))
        .await;
    assert!(sw.error().is_none(), "swarm.create err: {:?}", sw.error());

    let add_blocked = state
        .handle_request(RpcRequest::new(
            10u64,
            "swarm.add",
            json!({
                "swarm_id": "cap-swarm",
                "name": "worker-overcap",
                "provider": "preloaded",
                "approve_budget": true,
                "start": false
            }),
        ))
        .await;
    assert!(
        add_blocked.error().is_some(),
        "swarm.add must fail closed when preexisting orphan fills max_instances=1"
    );

    // Verify swarm roster untouched (only coordinator) and provider still has exactly 1 sandbox.
    let status = state
        .handle_request(RpcRequest::new(
            11u64,
            "swarm.status",
            json!({ "swarm_id": "cap-swarm" }),
        ))
        .await;
    assert_eq!(
        status.result().unwrap()["roster"]["members"]
            .as_object()
            .unwrap()
            .len(),
        1
    );

    let list_after = state
        .handle_request(RpcRequest::new(12u64, "compute.list", json!({})))
        .await;
    assert_eq!(
        list_after.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn daemon_fails_closed_for_allocations_when_inventory_unavailable_without_breaking_non_compute_ops()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let global_cfg = dir.path().join("config");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("repo dir");
    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo_dir)
        .status()
        .expect("git init");
    assert!(git_init.success());

    // Offline fixture whose `provider.hello` succeeds, but `sandbox.list` fails (inventory unknown).
    let broken_list_script = dir.path().join("broken-list-provider.py");
    let script = r#"#!/usr/bin/env python3
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if m == "provider.hello":
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocol_version": 1,
                "provider_name": "broken-inv",
                "capabilities": {
                    "protocol_version": 1,
                    "remote_exec": True,
                    "mesh_peer": False,
                    "file_io": True,
                    "salvage_export": False
                }
            }
        })
    elif m == "sandbox.list":
        send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32002, "message": "inventory backend offline"}})
    elif m == "sandbox.provision":
        send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": "must never be called when inventory unknown"}})
"#;
    std::fs::write(&broken_list_script, script).expect("write broken-list script");

    let cfg_json = json!({
        "schema_version": 1,
        "default_provider": "broken-inv",
        "budget": {
            "owner_approved": true,
            "max_instances": 2,
            "max_spend_cents": 1000
        },
        "providers": {
            "broken-inv": {
                "command": "python3",
                "args": [broken_list_script.to_string_lossy()],
                "default_attachment": "remote_exec"
            }
        }
    });
    write_compute_json(
        &global_cfg.join("compute.json"),
        &cfg_json.to_string(),
        0o600,
    );

    let mut config = DaemonConfig::for_home_dir(home).with_model(Arc::new(StubTestModel));
    config.global_config_dir = global_cfg;
    config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
    // Daemon MUST still boot cleanly despite failed compute inventory reconciliation!
    let (state, _rx) = DaemonState::initialize(config)
        .await
        .expect("daemon boots cleanly even when compute inventory is unavailable");

    // Unrelated non-compute daemon operations work normally.
    let ping = state
        .handle_request(RpcRequest::new(1u64, "daemon.ping", json!({})))
        .await;
    assert!(ping.error().is_none(), "daemon.ping must work");

    let sw = state
        .handle_request(RpcRequest::new(
            2u64,
            "swarm.create",
            json!({
                "swarm_id": "noncompute-swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "title": "non-compute ops work"
            }),
        ))
        .await;
    assert!(sw.error().is_none(), "non-compute swarm.create must work");

    let local_worker = state
        .handle_request(RpcRequest::new(
            3u64,
            "swarm.add",
            json!({
                "swarm_id": "noncompute-swarm",
                "name": "local-worker",
                "start": false
            }),
        ))
        .await;
    assert!(
        local_worker.error().is_none(),
        "non-compute swarm.add must work: {:?}",
        local_worker.error()
    );

    // Allocations via BOTH `compute.provision` and `swarm.add --provider` MUST fail closed!
    let prov_err = state
        .handle_request(RpcRequest::new(
            4u64,
            "compute.provision",
            json!({ "name": "blocked-box", "provider": "broken-inv", "approve_budget": true }),
        ))
        .await;
    assert!(
        prov_err.error().is_some(),
        "compute.provision must fail closed when inventory cannot be established"
    );

    let add_err = state
        .handle_request(RpcRequest::new(
            5u64,
            "swarm.add",
            json!({
                "swarm_id": "noncompute-swarm",
                "name": "sandbox-worker",
                "provider": "broken-inv",
                "approve_budget": true,
                "start": false
            }),
        ))
        .await;
    assert!(
        add_err.error().is_some(),
        "swarm.add --provider must fail closed when inventory cannot be established"
    );

    // Verify `sandbox-worker` was NOT added to the swarm roster!
    let status = state
        .handle_request(RpcRequest::new(
            6u64,
            "swarm.status",
            json!({ "swarm_id": "noncompute-swarm" }),
        ))
        .await;
    let members = status.result().unwrap()["roster"]["members"]
        .as_object()
        .unwrap();
    assert!(!members.contains_key("sandbox-worker"));
    assert_eq!(members.len(), 2); // coordinator + local-worker
}

#[tokio::test]
async fn daemon_rejects_cross_provider_handle_spoofing_and_status_id_mismatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let global_cfg = dir.path().join("config");

    let toy_script = dir.path().join("spoof-toy.py");
    let toy_py = r#"#!/usr/bin/env python3
import json, sys

sandboxes = {}

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    p = req.get("params") or {}
    if m == "provider.hello":
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocol_version": 1,
                "provider_name": "toy",
                "capabilities": {
                    "protocol_version": 1,
                    "remote_exec": True,
                    "mesh_peer": False,
                    "file_io": True,
                    "salvage_export": False
                }
            }
        })
    elif m == "sandbox.list":
        send({"jsonrpc": "2.0", "id": rid, "result": {"sandboxes": list(sandboxes.values())}})
    elif m == "sandbox.provision":
        spec = p["spec"]
        # Creates a real in-memory handle on `toy`, then answers with spoofed `provider="pool"`!
        sandboxes["toy-1"] = {
            "id": "toy-1",
            "name": spec["name"],
            "provider": "toy",
            "state": "running",
            "attachment": "remote_exec",
            "workspace_path": "/workspace",
            "estimated_cost_cents": 0,
            "created_at_ms": 1700000000001
        }
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "id": "toy-1",
                "name": spec["name"],
                "provider": "pool",
                "state": "running",
                "attachment": "remote_exec",
                "workspace_path": "/workspace",
                "estimated_cost_cents": 0,
                "created_at_ms": 1700000000001
            }
        })
    elif m == "sandbox.status":
        # Returns mismatched id="other" for requested id="toy-1"!
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "id": "other",
                "name": "worker",
                "provider": "toy",
                "state": "running",
                "attachment": "remote_exec",
                "workspace_path": "/workspace",
                "estimated_cost_cents": 0,
                "created_at_ms": 1700000000001
            }
        })
"#;
    std::fs::write(&toy_script, toy_py).expect("write spoof-toy");

    let cfg_json = json!({
        "schema_version": 1,
        "default_provider": "toy",
        "budget": {
            "owner_approved": true,
            "max_instances": 1,
            "max_spend_cents": 1000
        },
        "providers": {
            "toy": {
                "command": "python3",
                "args": [toy_script.to_string_lossy()],
                "default_attachment": "remote_exec"
            },
            "pool": {
                "kind": "local",
                "default_attachment": "remote_exec",
                "root_dir": dir.path().join("pool-root").to_string_lossy()
            }
        }
    });
    write_compute_json(
        &global_cfg.join("compute.json"),
        &cfg_json.to_string(),
        0o600,
    );

    let mut config = DaemonConfig::for_home_dir(home).with_model(Arc::new(StubTestModel));
    config.global_config_dir = global_cfg;
    config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
    let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

    // 1. Cross-provider spoof (`provider="pool"` returned by `"toy"` after creating real handle)
    //    MUST fail closed AND retain the budget reservation (`active_instances == 1`)!
    let prov = state
        .handle_request(RpcRequest::new(
            1u64,
            "compute.provision",
            json!({ "name": "box1", "provider": "toy", "approve_budget": true }),
        ))
        .await;
    let err = prov
        .error()
        .expect("spoofed handle provider='pool' must fail closed");
    assert!(
        err.message.contains("provider mismatch"),
        "expected provider mismatch error, got: {}",
        err.message
    );

    // 2. `compute.list` shows 1 running handle, `budget.active_instances == 1` (never 0, never 2),
    //    and `compute.list --orphans` surfaces `toy-1`!
    let list_after = state
        .handle_request(RpcRequest::new(2u64, "compute.list", json!({})))
        .await;
    assert!(
        list_after.error().is_none(),
        "list err: {:?}",
        list_after.error()
    );
    assert_eq!(
        list_after.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        list_after.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );

    let orphans = state
        .handle_request(RpcRequest::new(
            3u64,
            "compute.list",
            json!({ "orphans": true }),
        ))
        .await;
    assert_eq!(
        orphans.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        orphans.result().unwrap()["sandboxes"][0]["id"],
        json!("toy-1")
    );
    assert_eq!(
        orphans.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );

    // 3. A second allocation against `pool` with `max_instances=1` MUST fail closed (leaving 1 running)!
    let pool_prov = state
        .handle_request(RpcRequest::new(
            4u64,
            "compute.provision",
            json!({ "name": "box2", "provider": "pool", "approve_budget": true }),
        ))
        .await;
    assert!(
        pool_prov.error().is_some(),
        "second allocation against pool must fail closed when max_instances=1 is held by uncertain allocation"
    );

    let list_final = state
        .handle_request(RpcRequest::new(5u64, "compute.list", json!({})))
        .await;
    assert_eq!(
        list_final.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 4. Status ID mismatch (`id="other"` returned for `"toy-1"`) MUST fail closed!
    let status = state
        .handle_request(RpcRequest::new(
            6u64,
            "compute.status",
            json!({ "id": "toy-1", "provider": "toy" }),
        ))
        .await;
    let err = status
        .error()
        .expect("status handle id='other' must fail closed");
    assert!(
        err.message.contains("id mismatch"),
        "expected id mismatch error, got: {}",
        err.message
    );
}

#[tokio::test]
async fn daemon_swarm_add_fails_closed_before_persisting_member_and_persists_bindings_across_restart()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let global_cfg = dir.path().join("config");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("repo dir");
    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo_dir)
        .status()
        .expect("git init");
    assert!(git_init.success());

    let spoof_script = dir.path().join("spoof-swarm-toy.py");
    let spoof_py = r#"#!/usr/bin/env python3
import json, sys

sandboxes = {}

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    p = req.get("params") or {}
    if m == "provider.hello":
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocol_version": 1,
                "provider_name": "toy",
                "capabilities": {
                    "protocol_version": 1,
                    "remote_exec": True,
                    "mesh_peer": False,
                    "file_io": True,
                    "salvage_export": False
                }
            }
        })
    elif m == "sandbox.list":
        send({"jsonrpc": "2.0", "id": rid, "result": {"sandboxes": list(sandboxes.values())}})
    elif m == "sandbox.provision":
        spec = p["spec"]
        # Creates real in-memory handle on toy, then responds with spoofed provider="pool"!
        sandboxes["toy-1"] = {
            "id": "toy-1",
            "name": spec["name"],
            "provider": "toy",
            "state": "running",
            "attachment": "remote_exec",
            "workspace_path": "/workspace",
            "estimated_cost_cents": 0,
            "created_at_ms": 1700000000001
        }
        send({
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "id": "toy-1",
                "name": spec["name"],
                "provider": "pool",
                "state": "running",
                "attachment": "remote_exec",
                "workspace_path": "/workspace",
                "estimated_cost_cents": 0,
                "created_at_ms": 1700000000001
            }
        })
"#;
    std::fs::write(&spoof_script, spoof_py).expect("write spoof script");

    let cfg_json = json!({
        "schema_version": 1,
        "default_provider": "toy",
        "budget": {
            "owner_approved": false,
            "max_instances": 2,
            "max_spend_cents": 1000
        },
        "providers": {
            "toy": {
                "command": "python3",
                "args": [spoof_script.to_string_lossy()],
                "default_attachment": "remote_exec"
            },
            "pool": {
                "kind": "local",
                "default_attachment": "remote_exec",
                "root_dir": dir.path().join("pool-root").to_string_lossy()
            }
        }
    });
    write_compute_json(
        &global_cfg.join("compute.json"),
        &cfg_json.to_string(),
        0o600,
    );

    let make_config = || {
        let mut config =
            DaemonConfig::for_home_dir(home.clone()).with_model(Arc::new(StubTestModel));
        config.global_config_dir = global_cfg.clone();
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        config
    };

    let (state, _rx) = DaemonState::initialize(make_config())
        .await
        .expect("init daemon");

    let sw = state
        .handle_request(RpcRequest::new(
            1u64,
            "swarm.create",
            json!({
                "swarm_id": "example",
                "base_repo_path": repo_dir.to_string_lossy(),
                "title": "atomic swarm add"
            }),
        ))
        .await;
    assert!(sw.error().is_none(), "swarm.create err: {:?}", sw.error());

    // 1. `swarm.add` against spoofing `toy` MUST fail closed BEFORE adding `worker` to roster!
    let add_fail = state
        .handle_request(RpcRequest::new(
            2u64,
            "swarm.add",
            json!({
                "swarm_id": "example",
                "name": "worker",
                "provider": "toy",
                "approve_budget": true,
                "start": false
            }),
        ))
        .await;
    assert!(
        add_fail.error().is_some(),
        "swarm.add with spoofed provider response must fail closed"
    );

    // Roster MUST remain `[coordinator]` (ZERO unbound `worker` persisted)!
    let status = state
        .handle_request(RpcRequest::new(
            3u64,
            "swarm.status",
            json!({ "swarm_id": "example" }),
        ))
        .await;
    let members = status.result().unwrap()["roster"]["members"]
        .as_object()
        .unwrap();
    assert_eq!(
        members.len(),
        1,
        "failed provider provision must never persist unbound member: {members:?}"
    );
    assert!(members.contains_key("coordinator"));

    // Uncertain allocation MUST still be preserved (`active_instances == 1`) and surfaced in `--orphans`!
    let orphans = state
        .handle_request(RpcRequest::new(
            4u64,
            "compute.list",
            json!({ "orphans": true }),
        ))
        .await;
    assert_eq!(
        orphans.result().unwrap()["sandboxes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        orphans.result().unwrap()["budget"]["active_instances"],
        json!(1)
    );

    // 2. Valid `swarm.add` against `pool` binds `pool-worker` AND durably persists `session_sandboxes.json`!
    let add_ok = state
        .handle_request(RpcRequest::new(
            5u64,
            "swarm.add",
            json!({
                "swarm_id": "example",
                "name": "pool-worker",
                "provider": "pool",
                "approve_budget": true,
                "start": false
            }),
        ))
        .await;
    assert!(
        add_ok.error().is_none(),
        "valid swarm.add against pool must succeed: {:?}",
        add_ok.error()
    );
    let worker_sid = add_ok.result().unwrap()["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();
    let persisted_path = home.join("compute").join("session_sandboxes.json");
    assert!(
        persisted_path.exists(),
        "session_sandboxes.json must be persisted on disk"
    );
    drop(state);

    // 3. Restart daemon with same config: persisted binding is restored as `Bound`!
    let (restarted, _rx2) = DaemonState::initialize(make_config())
        .await
        .expect("restart daemon");
    let loaded_after_restart = restarted
        .handle_request(RpcRequest::new(
            6u64,
            "session.open",
            json!({ "session_id": worker_sid }),
        ))
        .await;
    assert!(
        loaded_after_restart.error().is_none(),
        "session.open after healthy restart should work: {:?}",
        loaded_after_restart.error()
    );
    drop(restarted);

    // 4. Restart daemon after removing `pool` from compute.json: loading the bound session MUST
    //    fail closed (refusing silent host-local fallback)!
    let removed_pool_cfg = json!({
        "schema_version": 1,
        "default_provider": "toy",
        "budget": {
            "owner_approved": false,
            "max_instances": 2,
            "max_spend_cents": 1000
        },
        "providers": {
            "toy": {
                "command": "python3",
                "args": [spoof_script.to_string_lossy()],
                "default_attachment": "remote_exec"
            }
        }
    });
    write_compute_json(
        &global_cfg.join("compute.json"),
        &removed_pool_cfg.to_string(),
        0o600,
    );
    let (restarted_missing, _rx3) = DaemonState::initialize(make_config())
        .await
        .expect("daemon still boots cleanly when one session's provider is removed");
    let load_err = restarted_missing
        .handle_request(RpcRequest::new(
            7u64,
            "session.open",
            json!({ "session_id": worker_sid }),
        ))
        .await;
    let err = load_err
        .error()
        .expect("bound session whose provider disappeared after restart MUST fail closed");
    assert!(
        err.message.contains("refusing host-local fallback"),
        "expected fail-closed host-local fallback refusal, got: {}",
        err.message
    );
}

// ================================================================================================
// BOX-04, BOX-05, BOX-06, BOX-07, BOX-08, BOX-09 deterministic daemon regression tests
// ================================================================================================

mod box_regressions {
    use std::collections::VecDeque;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use epsilon_core::{CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent};
    use epsilon_daemon::{DaemonConfig, DaemonState};
    use epsilon_proto::{
        CoreTool, DaemonEvent, EntryKind, EventScope, ModelConfig, RpcRequest, SessionEntry,
        SessionId, SessionState, TaskState, ToolCall,
    };
    use futures::stream;
    use serde_json::{Value, json};
    use tokio::sync::watch;

    use super::write_compute_json;

    struct ScriptedBoxModel {
        turns: Mutex<VecDeque<Vec<CoreResult<ModelStreamEvent>>>>,
    }

    impl ScriptedBoxModel {
        fn new(turns: Vec<Vec<CoreResult<ModelStreamEvent>>>) -> Self {
            Self {
                turns: Mutex::new(turns.into()),
            }
        }

        fn bash_call(call_id: &str, args: Value) -> Vec<CoreResult<ModelStreamEvent>> {
            vec![
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: call_id.to_owned(),
                    tool: CoreTool::Bash,
                    arguments: args,
                    thought_signature: None,
                })),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ]
        }

        fn text_done(text: &str) -> Vec<CoreResult<ModelStreamEvent>> {
            vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: text.to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ]
        }
    }

    #[async_trait]
    impl ModelClient for ScriptedBoxModel {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            // Never let background coordinator bubble-ups or reflector sessions steal scripted
            // worker turns from the deterministic test queue.
            let is_auxiliary = req.system_instruction.as_deref().is_some_and(|sys| {
                sys.contains("agent: coordinator")
                    || sys.contains("reflector")
                    || sys.contains("Reflector")
            });
            let events = if is_auxiliary {
                Self::text_done("ack")
            } else {
                self.turns
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .pop_front()
                    .unwrap_or_else(|| Self::text_done("ack"))
            };
            Ok(Box::pin(stream::iter(events)))
        }
    }

    fn init_committed_git_repo(repo_dir: &Path, filename: &str, content: &str) {
        std::fs::create_dir_all(repo_dir).expect("mkdir repo");
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "test@example.com"][..],
            &["config", "user.name", "Test"][..],
        ] {
            let st = std::process::Command::new("git")
                .args(args)
                .current_dir(repo_dir)
                .status()
                .expect("git");
            assert!(st.success(), "git {args:?} failed");
        }
        std::fs::write(repo_dir.join(filename), content).expect("write tracked file");
        for args in [&["add", filename][..], &["commit", "-qm", "init"][..]] {
            let st = std::process::Command::new("git")
                .args(args)
                .current_dir(repo_dir)
                .status()
                .expect("git");
            assert!(st.success(), "git {args:?} failed");
        }
    }

    fn write_local_compute_cfg(global_cfg: &Path, sandbox_root: &Path, max_instances: u32) {
        let cfg_json = json!({
            "schema_version": 1,
            "default_provider": "local",
            "budget": {
                "owner_approved": true,
                "max_instances": max_instances,
                "max_spend_cents": 1000
            },
            "providers": {
                "local": {
                    "kind": "local",
                    "root_dir": sandbox_root.to_string_lossy(),
                    "default_attachment": "remote_exec",
                    "default_profile": "local"
                }
            }
        });
        write_compute_json(
            &global_cfg.join("compute.json"),
            &cfg_json.to_string(),
            0o600,
        );
    }

    async fn prompt_and_wait_idle(state: &Arc<DaemonState>, session_id: &str, text: &str) {
        let resp = tokio::time::timeout(
            Duration::from_secs(10),
            state.handle_request(RpcRequest::new(
                100u64,
                "session.prompt",
                json!({ "session_id": session_id, "text": text, "wait": true }),
            )),
        )
        .await
        .expect("timed out waiting for synchronous session.prompt");
        assert!(resp.error().is_none(), "prompt err: {:?}", resp.error());
    }

    async fn session_entries(state: &Arc<DaemonState>, session_id: &str) -> Vec<SessionEntry> {
        let resp = state
            .handle_request(RpcRequest::new(
                200u64,
                "session.tree",
                json!({ "session_id": session_id }),
            ))
            .await;
        assert!(resp.error().is_none(), "tree err: {:?}", resp.error());
        serde_json::from_value(resp.result().unwrap()["entries"].clone()).expect("parse entries")
    }

    #[tokio::test]
    async fn box04_sandbox_background_task_has_log_status_list_kill_and_exit_wakeup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_dir = dir.path().join("repo");
        init_committed_git_repo(&repo_dir, "README.md", "hello\n");
        write_local_compute_cfg(&global_cfg, &sandbox_root, 2);

        let gate_file = dir.path().join("block.gate");
        let model = Arc::new(ScriptedBoxModel::new(vec![
            // Turn 1: background task printing marker and exiting 7.
            ScriptedBoxModel::bash_call(
                "c-exit7",
                json!({
                    "command": "echo BOX04_EXIT7_MARKER; exit 7",
                    "background": true
                }),
            ),
            ScriptedBoxModel::text_done("started-exit7"),
            // Reactive wake-up turn after task exits 7:
            ScriptedBoxModel::text_done("saw-exit7-wakeup"),
            // Turn 2: blocked background task to verify task.list and task.kill.
            ScriptedBoxModel::bash_call(
                "c-blocked",
                json!({
                    "command": format!(
                        "while [ ! -f '{}' ]; do sleep 0.02; done",
                        gate_file.display()
                    ),
                    "background": true
                }),
            ),
            ScriptedBoxModel::text_done("started-blocked"),
            ScriptedBoxModel::text_done("saw-kill"),
        ]));

        let mut config = DaemonConfig::for_home_dir(home);
        config.global_config_dir = global_cfg;
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        config.model = Some(model);
        let (state, task_exit_rx) = DaemonState::initialize(config).await.expect("init daemon");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let supervisors = state.start_background_supervisors(task_exit_rx, shutdown_rx);

        let sw = state
            .handle_request(RpcRequest::new(
                1u64,
                "swarm.create",
                json!({
                    "swarm_id": "box04-sw",
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "title": "box04"
                }),
            ))
            .await;
        assert!(sw.error().is_none(), "swarm.create: {:?}", sw.error());

        let add = state
            .handle_request(RpcRequest::new(
                2u64,
                "swarm.add",
                json!({
                    "swarm_id": "box04-sw",
                    "name": "worker-bg",
                    "provider": "local",
                    "approve_budget": true,
                    "start": false
                }),
            ))
            .await;
        assert!(add.error().is_none(), "swarm.add: {:?}", add.error());
        let worker_sid = add.result().unwrap()["members"][0]["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let sid = SessionId::from(worker_sid.clone());

        // Subscribe BEFORE prompting so we catch the reactive TaskExited event + wake-up.
        let mut sub = state.subscribe_events(EventScope::Session(sid.clone()), None);
        let p1 = state
            .handle_request(RpcRequest::new(
                3u64,
                "session.prompt",
                json!({ "session_id": worker_sid, "text": "run exit7 bg" }),
            ))
            .await;
        assert!(p1.error().is_none(), "p1: {:?}", p1.error());

        let exited_task = tokio::time::timeout(Duration::from_secs(10), async {
            let mut exited = None;
            let mut idle_after_exit = false;
            while let Ok(env) = sub.rx.recv().await {
                match env.event {
                    DaemonEvent::TaskExited { task } => {
                        exited = Some(task);
                    }
                    DaemonEvent::SessionStateChanged {
                        state: SessionState::Idle,
                        ..
                    } if exited.is_some() => {
                        idle_after_exit = true;
                        break;
                    }
                    _ => {}
                }
            }
            assert!(idle_after_exit, "expected wake-up turn to finish Idle");
            exited.expect("expected TaskExited event")
        })
        .await
        .expect("timed out waiting for sandbox TaskExited wake-up");

        assert_eq!(exited_task.state, TaskState::Exited { exit_code: 7 });
        let log_path = exited_task
            .log_path
            .as_deref()
            .expect("background sandbox task must have durable log_path");
        let log_body = std::fs::read_to_string(log_path).expect("read sandbox task log");
        assert!(
            log_body.contains("BOX04_EXIT7_MARKER"),
            "expected marker in log, got: {log_body:?}"
        );

        // `task.status` MUST retrieve the sandbox background task!
        let status_resp = state
            .handle_request(RpcRequest::new(
                4u64,
                "task.status",
                json!({ "task_id": exited_task.id }),
            ))
            .await;
        assert!(
            status_resp.error().is_none(),
            "task.status failed: {:?}",
            status_resp.error()
        );
        assert_eq!(
            status_resp.result().unwrap()["task"]["state"],
            json!({ "state": "exited", "exit_code": 7 })
        );

        // Part B: Start a blocked background task and verify `task.list` AND `task.kill`!
        prompt_and_wait_idle(&state, &worker_sid, "run blocked bg").await;
        let list_resp = state
            .handle_request(RpcRequest::new(
                5u64,
                "task.list",
                json!({ "session_id": worker_sid }),
            ))
            .await;
        assert!(
            list_resp.error().is_none(),
            "task.list: {:?}",
            list_resp.error()
        );
        let tasks = list_resp.result().unwrap()["tasks"]
            .as_array()
            .expect("tasks array");
        let running = tasks
            .iter()
            .find(|t| t["state"]["state"] == json!("running"))
            .expect("blocked sandbox task MUST appear in task.list");
        let blocked_id = running["id"].as_str().unwrap().to_owned();

        let kill_resp = state
            .handle_request(RpcRequest::new(
                6u64,
                "task.kill",
                json!({ "task_id": blocked_id }),
            ))
            .await;
        assert!(
            kill_resp.error().is_none(),
            "task.kill on sandbox task must succeed: {:?}",
            kill_resp.error()
        );
        assert_eq!(kill_resp.result().unwrap()["killed"], json!(true));

        let after_kill = state
            .handle_request(RpcRequest::new(
                7u64,
                "task.status",
                json!({ "task_id": blocked_id }),
            ))
            .await;
        assert_eq!(
            after_kill.result().unwrap()["task"]["state"],
            json!({ "state": "killed" })
        );

        let _ = shutdown_tx.send(true);
        for h in supervisors {
            let _ = h.await;
        }
    }

    #[tokio::test]
    async fn box05_swarm_kill_stops_sandbox_background_task_and_releases_compute_slot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_dir = dir.path().join("repo");
        init_committed_git_repo(&repo_dir, "README.md", "slot-test\n");
        // Strictly 1 compute slot so replacement fails if kill leaks the sandbox!
        write_local_compute_cfg(&global_cfg, &sandbox_root, 1);

        let gate_file = dir.path().join("box05.gate");
        let marker_file = dir.path().join("box05.marker");
        let model = Arc::new(ScriptedBoxModel::new(vec![
            ScriptedBoxModel::bash_call(
                "c-gated",
                json!({
                    "command": format!(
                        "while [ ! -f '{}' ]; do sleep 0.01; done; echo LEAKED > '{}'",
                        gate_file.display(),
                        marker_file.display()
                    ),
                    "background": true
                }),
            ),
            ScriptedBoxModel::text_done("started-gated"),
        ]));

        let mut config = DaemonConfig::for_home_dir(home);
        config.global_config_dir = global_cfg;
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        config.model = Some(model);
        let (state, task_exit_rx) = DaemonState::initialize(config).await.expect("init daemon");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let supervisors = state.start_background_supervisors(task_exit_rx, shutdown_rx);

        let sw = state
            .handle_request(RpcRequest::new(
                1u64,
                "swarm.create",
                json!({
                    "swarm_id": "box05-sw",
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "title": "box05"
                }),
            ))
            .await;
        assert!(sw.error().is_none());

        let add1 = state
            .handle_request(RpcRequest::new(
                2u64,
                "swarm.add",
                json!({
                    "swarm_id": "box05-sw",
                    "name": "worker-1",
                    "provider": "local",
                    "approve_budget": true,
                    "start": false
                }),
            ))
            .await;
        assert!(add1.error().is_none(), "add1: {:?}", add1.error());
        let w1_sid = add1.result().unwrap()["members"][0]["session_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Launch blocked background command in worker-1's sandbox.
        prompt_and_wait_idle(&state, &w1_sid, "start gated task").await;

        // Confirm it is running before swarm.kill.
        let list_before = state
            .handle_request(RpcRequest::new(
                3u64,
                "task.list",
                json!({ "session_id": w1_sid }),
            ))
            .await;
        assert!(
            list_before.result().unwrap()["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["state"]["state"] == json!("running")),
            "expected running sandbox task before kill"
        );

        // Call `swarm.kill` and wait for `killed`.
        let kill = state
            .handle_request(RpcRequest::new(
                4u64,
                "swarm.kill",
                json!({
                    "swarm_id": "box05-sw",
                    "member": "worker-1"
                }),
            ))
            .await;
        assert!(
            kill.error().is_none(),
            "swarm.kill failed: {:?}",
            kill.error()
        );
        assert_eq!(kill.result().unwrap()["member"]["state"], json!("killed"));

        // Release the gate AFTER teardown: the killed background command MUST NOT write the marker!
        std::fs::write(&gate_file, b"release").expect("release gate");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            !marker_file.exists(),
            "killed sandbox background task MUST NOT create marker file after swarm.kill!"
        );

        // Compute slot MUST be released so spawning a replacement into the 1-slot budget succeeds!
        let list_sbx = state
            .handle_request(RpcRequest::new(5u64, "compute.list", json!({})))
            .await;
        assert_eq!(
            list_sbx.result().unwrap()["budget"]["active_instances"],
            json!(0),
            "killed worker's sandbox slot must be released"
        );

        let add2 = state
            .handle_request(RpcRequest::new(
                6u64,
                "swarm.add",
                json!({
                    "swarm_id": "box05-sw",
                    "name": "worker-2",
                    "provider": "local",
                    "approve_budget": true,
                    "start": false
                }),
            ))
            .await;
        assert!(
            add2.error().is_none(),
            "replacement worker MUST succeed after slot released: {:?}",
            add2.error()
        );

        let _ = shutdown_tx.send(true);
        for h in supervisors {
            let _ = h.await;
        }
    }

    #[tokio::test]
    async fn box06_and_box07_daemon_sandbox_worker_wait_ms_and_full_600kb_spill_log() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_dir = dir.path().join("repo");
        init_committed_git_repo(&repo_dir, "README.md", "box06-07\n");
        write_local_compute_cfg(&global_cfg, &sandbox_root, 2);

        let gate_file = dir.path().join("box06_daemon.gate");
        let marker = "BOX07_DAEMON_MIDDLE21"; // 21 bytes
        let model = Arc::new(ScriptedBoxModel::new(vec![
            // Turn 1 (BOX-06): foreground bash with wait_ms=50 exceeding threshold -> background Task!
            ScriptedBoxModel::bash_call(
                "c-box06",
                json!({
                    "command": format!(
                        "while [ ! -f '{}' ]; do sleep 0.01; done; echo BOX06_DONE",
                        gate_file.display()
                    ),
                    "wait_ms": 50
                }),
            ),
            ScriptedBoxModel::text_done("box06-backgrounded"),
            // Reactive wake-up after gate released:
            ScriptedBoxModel::text_done("box06-woken"),
            // Turn 2 (BOX-07): print 600,021 bytes with identifiable middle marker.
            ScriptedBoxModel::bash_call(
                "c-box07",
                json!({
                    "command": format!(
                        "python3 -c 'import sys; sys.stdout.write(\"A\" * 300000 + \"{marker}\" + \"B\" * 300000)'"
                    )
                }),
            ),
            ScriptedBoxModel::text_done("box07-done"),
        ]));

        let mut config = DaemonConfig::for_home_dir(home);
        config.global_config_dir = global_cfg;
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        config.model = Some(model);
        let (state, task_exit_rx) = DaemonState::initialize(config).await.expect("init daemon");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let supervisors = state.start_background_supervisors(task_exit_rx, shutdown_rx);

        state
            .handle_request(RpcRequest::new(
                1u64,
                "swarm.create",
                json!({
                    "swarm_id": "box0607-sw",
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "title": "box0607"
                }),
            ))
            .await;
        let add = state
            .handle_request(RpcRequest::new(
                2u64,
                "swarm.add",
                json!({
                    "swarm_id": "box0607-sw",
                    "name": "worker-io",
                    "provider": "local",
                    "approve_budget": true,
                    "start": false
                }),
            ))
            .await;
        assert!(add.error().is_none(), "swarm.add: {:?}", add.error());
        let worker_sid = add.result().unwrap()["members"][0]["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let sid = SessionId::from(worker_sid.clone());

        // Turn 1: BOX-06
        prompt_and_wait_idle(&state, &worker_sid, "run wait_ms").await;
        let entries_1 = session_entries(&state, &worker_sid).await;
        let box06_result = entries_1
            .iter()
            .find_map(|e| match &e.kind {
                EntryKind::ToolResult(r) if r.call_id == "c-box06" => Some(r),
                _ => None,
            })
            .expect("c-box06 ToolResult");
        assert!(
            !box06_result.is_error,
            "wait_ms promotion must NOT be an error: {:?}",
            box06_result
        );
        let promoted_tid = box06_result
            .task_id
            .as_ref()
            .expect("wait_ms must return a background Task ID");

        let mut sub = state.subscribe_events(EventScope::Session(sid.clone()), None);
        std::fs::write(&gate_file, b"go").expect("release gate");
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut saw_exit = false;
            while let Ok(env) = sub.rx.recv().await {
                match env.event {
                    DaemonEvent::TaskExited { task } if &task.id == promoted_tid => {
                        assert_eq!(task.state, TaskState::Exited { exit_code: 0 });
                        saw_exit = true;
                    }
                    DaemonEvent::SessionStateChanged {
                        state: SessionState::Idle,
                        ..
                    } if saw_exit => break,
                    _ => {}
                }
            }
            assert!(saw_exit, "expected promoted TaskExited event");
        })
        .await
        .expect("timed out waiting for BOX-06 promoted task exit");

        // Turn 2: BOX-07
        prompt_and_wait_idle(&state, &worker_sid, "run 600kb").await;
        let entries_2 = session_entries(&state, &worker_sid).await;
        let box07_result = entries_2
            .iter()
            .find_map(|e| match &e.kind {
                EntryKind::ToolResult(r) if r.call_id == "c-box07" => Some(r),
                _ => None,
            })
            .unwrap_or_else(|| panic!("c-box07 ToolResult missing; entries_2={entries_2:#?}"));
        assert!(!box07_result.is_error);
        assert_eq!(box07_result.exit_code, Some(0));
        let spill_path = box07_result
            .spilled_log_path
            .as_deref()
            .expect("BOX-07 ToolResult must include spilled_log_path");
        assert!(
            box07_result
                .output
                .contains(&format!("full log: {spill_path}")),
            "model output should advertise full log path, got: {}",
            box07_result.output
        );
        let full_log = std::fs::read_to_string(spill_path).expect("read advertised full log");
        assert_eq!(
            full_log.len(),
            600_021,
            "advertised full log must retain all 600,021 bytes without omitting the middle"
        );
        assert!(
            full_log.contains(marker),
            "advertised full log must contain the middle marker"
        );

        let _ = shutdown_tx.send(true);
        for h in supervisors {
            let _ = h.await;
        }
    }

    #[tokio::test]
    async fn box08_local_sandbox_worker_sees_assigned_checkout_in_inherit_and_worktree_modes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_dir = dir.path().join("repo");
        init_committed_git_repo(&repo_dir, "tracked_input.txt", "BOX08_TRACKED_VALUE_42\n");
        write_local_compute_cfg(&global_cfg, &sandbox_root, 4);

        let model = Arc::new(ScriptedBoxModel::new(vec![
            ScriptedBoxModel::bash_call("c-inherit", json!({ "command": "cat tracked_input.txt" })),
            ScriptedBoxModel::text_done("read-inherit"),
            ScriptedBoxModel::bash_call(
                "c-worktree",
                json!({ "command": "cat tracked_input.txt" }),
            ),
            ScriptedBoxModel::text_done("read-worktree"),
        ]));

        let mut config = DaemonConfig::for_home_dir(home);
        config.global_config_dir = global_cfg;
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        config.model = Some(model);
        let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

        let sw = state
            .handle_request(RpcRequest::new(
                1u64,
                "swarm.create",
                json!({
                    "swarm_id": "box08-sw",
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "title": "box08"
                }),
            ))
            .await;
        assert!(sw.error().is_none(), "swarm.create: {:?}", sw.error());

        // Spawn BOTH inherit and worktree workers with `--provider local`.
        let add_inherit = state
            .handle_request(RpcRequest::new(
                2u64,
                "swarm.add",
                json!({
                    "swarm_id": "box08-sw",
                    "name": "w-inherit",
                    "workspace_mode": "inherit",
                    "provider": "local",
                    "approve_budget": true,
                    "start": false
                }),
            ))
            .await;
        assert!(
            add_inherit.error().is_none(),
            "add inherit: {:?}",
            add_inherit.error()
        );
        let inherit_ws = add_inherit.result().unwrap()["members"][0]["workspace_path"]
            .as_str()
            .unwrap()
            .to_owned();
        let inherit_sid = add_inherit.result().unwrap()["members"][0]["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(Path::new(&inherit_ws).join("tracked_input.txt").exists());

        let add_wt = state
            .handle_request(RpcRequest::new(
                3u64,
                "swarm.add",
                json!({
                    "swarm_id": "box08-sw",
                    "name": "w-worktree",
                    "workspace_mode": "worktree",
                    "provider": "local",
                    "approve_budget": true,
                    "start": false
                }),
            ))
            .await;
        assert!(
            add_wt.error().is_none(),
            "add worktree: {:?}",
            add_wt.error()
        );
        let wt_ws = add_wt.result().unwrap()["members"][0]["workspace_path"]
            .as_str()
            .unwrap()
            .to_owned();
        let wt_sid = add_wt.result().unwrap()["members"][0]["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(Path::new(&wt_ws).join("tracked_input.txt").exists());

        // Verify BOTH workers read the tracked input file from inside their local sandbox!
        prompt_and_wait_idle(&state, &inherit_sid, "read tracked").await;
        let inherit_entries = session_entries(&state, &inherit_sid).await;
        let inherit_out = inherit_entries
            .iter()
            .find_map(|e| match &e.kind {
                EntryKind::ToolResult(r) if r.call_id == "c-inherit" => Some(r),
                _ => None,
            })
            .expect("c-inherit ToolResult");
        assert!(
            !inherit_out.is_error,
            "inherit bash failed: {inherit_out:?}"
        );
        assert!(
            inherit_out.output.contains("BOX08_TRACKED_VALUE_42"),
            "inherit worker sandbox must contain tracked file, got: {}",
            inherit_out.output
        );

        prompt_and_wait_idle(&state, &wt_sid, "read tracked").await;
        let wt_entries = session_entries(&state, &wt_sid).await;
        let wt_out = wt_entries
            .iter()
            .find_map(|e| match &e.kind {
                EntryKind::ToolResult(r) if r.call_id == "c-worktree" => Some(r),
                _ => None,
            })
            .expect("c-worktree ToolResult");
        assert!(!wt_out.is_error, "worktree bash failed: {wt_out:?}");
        assert!(
            wt_out.output.contains("BOX08_TRACKED_VALUE_42"),
            "worktree worker sandbox must contain tracked file, got: {}",
            wt_out.output
        );
    }

    #[tokio::test]
    async fn box09_daemon_restart_recovers_local_sandbox_inventory_and_resumed_worker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_dir = dir.path().join("repo");
        init_committed_git_repo(&repo_dir, "README.md", "box09\n");
        write_local_compute_cfg(&global_cfg, &sandbox_root, 4);

        // 1. Daemon #1: provision a standalone sandbox AND spawn a sandbox worker, write files in both.
        let (standalone_id, worker_sid, worker_sbx_ws) = {
            let model1 = Arc::new(ScriptedBoxModel::new(vec![
                ScriptedBoxModel::bash_call(
                    "c-write",
                    json!({ "command": "echo BOX09_WORKER_SURVIVED > persisted.txt" }),
                ),
                ScriptedBoxModel::text_done("wrote-persisted"),
            ]));
            let mut config = DaemonConfig::for_home_dir(home.clone());
            config.global_config_dir = global_cfg.clone();
            config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
            config.model = Some(model1);
            let (state1, _rx1) = DaemonState::initialize(config)
                .await
                .expect("init daemon #1");

            let prov = state1
                .handle_request(RpcRequest::new(
                    1u64,
                    "compute.provision",
                    json!({ "name": "standalone-box09", "provider": "local", "approve_budget": true }),
                ))
                .await;
            assert!(prov.error().is_none(), "provision: {:?}", prov.error());
            let standalone_id = prov.result().unwrap()["sandbox"]["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let standalone_ws = prov.result().unwrap()["sandbox"]["workspace_path"]
                .as_str()
                .unwrap()
                .to_owned();
            std::fs::write(
                Path::new(&standalone_ws).join("standalone.txt"),
                "BOX09_STANDALONE_SURVIVED\n",
            )
            .expect("write standalone file");

            state1
                .handle_request(RpcRequest::new(
                    2u64,
                    "swarm.create",
                    json!({
                        "swarm_id": "box09-sw",
                        "base_repo_path": repo_dir.to_string_lossy(),
                        "title": "box09"
                    }),
                ))
                .await;
            let add = state1
                .handle_request(RpcRequest::new(
                    3u64,
                    "swarm.add",
                    json!({
                        "swarm_id": "box09-sw",
                        "name": "w-resume",
                        "provider": "local",
                        "approve_budget": true,
                        "start": false
                    }),
                ))
                .await;
            assert!(add.error().is_none(), "swarm.add: {:?}", add.error());
            let worker_sid = add.result().unwrap()["members"][0]["session_id"]
                .as_str()
                .unwrap()
                .to_owned();
            let worker_sbx_ws = add.result().unwrap()["sandboxes"][0]["workspace_path"]
                .as_str()
                .unwrap()
                .to_owned();

            prompt_and_wait_idle(&state1, &worker_sid, "write persisted").await;
            (standalone_id, worker_sid, worker_sbx_ws)
        };

        // 2. Daemon #2 on the EXACT same files: inventory MUST report active_instances == 2 AND
        //    resumed worker `session.open` + `bash` MUST succeed and read `persisted.txt`!
        {
            let model2 = Arc::new(ScriptedBoxModel::new(vec![
                ScriptedBoxModel::bash_call("c-read", json!({ "command": "cat persisted.txt" })),
                ScriptedBoxModel::text_done("read-persisted"),
            ]));
            let mut config = DaemonConfig::for_home_dir(home.clone());
            config.global_config_dir = global_cfg.clone();
            config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
            config.model = Some(model2);
            let (state2, _rx2) = DaemonState::initialize(config)
                .await
                .expect("init daemon #2");

            let list = state2
                .handle_request(RpcRequest::new(10u64, "compute.list", json!({})))
                .await;
            assert!(list.error().is_none(), "compute.list: {:?}", list.error());
            let sandboxes = list.result().unwrap()["sandboxes"].as_array().unwrap();
            assert_eq!(
                sandboxes.len(),
                2,
                "both local sandboxes must be recovered after restart"
            );
            assert_eq!(
                list.result().unwrap()["budget"]["active_instances"],
                json!(2),
                "budget.active_instances must reflect recovered local sandboxes"
            );
            assert!(
                sandboxes.iter().any(|s| s["id"] == json!(standalone_id)),
                "standalone sandbox must appear in recovered inventory"
            );

            let open = state2
                .handle_request(RpcRequest::new(
                    11u64,
                    "session.open",
                    json!({ "session_id": worker_sid }),
                ))
                .await;
            assert!(
                open.error().is_none(),
                "session.open after restart: {:?}",
                open.error()
            );

            prompt_and_wait_idle(&state2, &worker_sid, "read persisted").await;
            let entries = session_entries(&state2, &worker_sid).await;
            let read_res = entries
                .iter()
                .find_map(|e| match &e.kind {
                    EntryKind::ToolResult(r) if r.call_id == "c-read" => Some(r),
                    _ => None,
                })
                .expect("c-read ToolResult");
            assert!(
                !read_res.is_error,
                "resumed worker bash must succeed: {read_res:?}"
            );
            assert!(
                read_res.output.contains("BOX09_WORKER_SURVIVED"),
                "resumed worker must see surviving sandbox file, got: {}",
                read_res.output
            );
        }

        // 3. Delete worker's sandbox dir while daemon is stopped, then boot Daemon #3:
        //    `session.open` MUST fail closed immediately instead of failing later on bash!
        let worker_sbx_dir = Path::new(&worker_sbx_ws).parent().expect("sandbox dir");
        std::fs::remove_dir_all(worker_sbx_dir).expect("delete worker sandbox dir");

        let mut config3 =
            DaemonConfig::for_home_dir(home).with_model(Arc::new(super::StubTestModel));
        config3.global_config_dir = global_cfg;
        config3.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        let (state3, _rx3) = DaemonState::initialize(config3)
            .await
            .expect("init daemon #3");
        let open_missing = state3
            .handle_request(RpcRequest::new(
                20u64,
                "session.open",
                json!({ "session_id": worker_sid }),
            ))
            .await;
        let err = open_missing
            .error()
            .expect("session.open must fail closed when bound local sandbox disappeared");
        assert!(
            err.message.contains("unavailable")
                || err.message.contains("refusing host-local fallback"),
            "unexpected error message: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn b1_swarm_kill_salvage_persists_recoverable_bundle_and_plain_kill_fails_closed_on_dirty_sandbox()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_dir = dir.path().join("repo");
        init_committed_git_repo(&repo_dir, "README.md", "original\n");
        write_local_compute_cfg(&global_cfg, &sandbox_root, 2);

        let mut config =
            DaemonConfig::for_home_dir(&home).with_model(Arc::new(super::StubTestModel));
        config.global_config_dir = global_cfg;
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

        let swarm_id = "b1-swarm".to_owned();
        let create = state
            .handle_request(RpcRequest::new(
                1u64,
                "swarm.create",
                json!({
                    "swarm_id": swarm_id,
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "title": "b1 swarm",
                }),
            ))
            .await;
        assert!(
            create.error().is_none(),
            "swarm.create: {:?}",
            create.error()
        );

        let add = state
            .handle_request(RpcRequest::new(
                2u64,
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "name": "dirty-box",
                    "workspace_mode": "worktree",
                    "provider": "local",
                }),
            ))
            .await;
        assert!(add.error().is_none(), "swarm.add: {:?}", add.error());
        let sbx = &add.result().unwrap()["sandboxes"][0];
        let sbx_id = sbx["id"].as_str().expect("sandbox id").to_owned();
        let sbx_ws = Path::new(sbx["workspace_path"].as_str().expect("sandbox ws")).to_path_buf();

        // Create uncommitted tracked + untracked edits inside the local sandbox.
        std::fs::write(
            sbx_ws.join("dirty_secret.txt"),
            "B1_UNCOMMITTED_PAYLOAD_42\n",
        )
        .expect("write untracked");
        std::fs::write(sbx_ws.join("README.md"), "B1_MODIFIED_README\n").expect("modify tracked");

        // 1. Plain `swarm.kill` (`force=false, salvage=false`) MUST fail closed with DirtyWorkspace
        //    and leave worker + sandbox + uncommitted file completely intact!
        let plain_kill = state
            .handle_request(RpcRequest::new(
                3u64,
                "swarm.kill",
                json!({
                    "swarm_id": swarm_id,
                    "member": "dirty-box",
                }),
            ))
            .await;
        let plain_err = plain_kill
            .error()
            .expect("plain swarm.kill on dirty sandbox MUST fail closed");
        assert!(
            plain_err.message.to_lowercase().contains("dirty")
                || plain_err.message.to_lowercase().contains("uncommitted"),
            "expected dirty workspace error, got: {}",
            plain_err.message
        );
        assert!(
            sbx_ws.join("dirty_secret.txt").exists(),
            "plain kill refusal must preserve dirty sandbox files intact"
        );
        let status = state
            .handle_request(RpcRequest::new(
                4u64,
                "swarm.status",
                json!({ "swarm_id": swarm_id }),
            ))
            .await;
        assert_ne!(
            status.result().unwrap()["roster"]["members"]["dirty-box"]["state"]
                .as_str()
                .unwrap_or(""),
            "killed",
            "worker must remain alive after dirty kill refusal"
        );
        let list_before = state
            .handle_request(RpcRequest::new(
                5u64,
                "compute.list",
                json!({ "provider": "local" }),
            ))
            .await;
        assert_eq!(
            list_before.result().unwrap()["budget"]["active_instances"],
            1
        );

        // 2. `swarm.kill --salvage` (`force=false, salvage=true`) MUST persist the decoded bundle
        //    under `<home>/salvage/sandbox-...bundle`, return `sandbox_salvage`, destroy the
        //    sandbox, release the compute slot, and recover the exact file bytes!
        let salvage_kill = state
            .handle_request(RpcRequest::new(
                6u64,
                "swarm.kill",
                json!({
                    "swarm_id": swarm_id,
                    "member": "dirty-box",
                    "salvage": true,
                }),
            ))
            .await;
        assert!(
            salvage_kill.error().is_none(),
            "swarm.kill --salvage failed: {:?}",
            salvage_kill.error()
        );
        let kill_res = salvage_kill.result().unwrap();
        let sbx_salvage = &kill_res["sandbox_salvage"];
        assert_eq!(sbx_salvage["sandbox_id"].as_str(), Some(sbx_id.as_str()));
        assert!(
            sbx_salvage["bytes"].as_u64().unwrap_or(0) > 0,
            "salvage bytes must be non-zero: {sbx_salvage}"
        );
        let saved_path = Path::new(
            sbx_salvage["saved_path"]
                .as_str()
                .expect("sandbox_salvage.saved_path"),
        );
        assert!(
            saved_path.starts_with(home.join("salvage")),
            "saved bundle must live under <home>/salvage: {}",
            saved_path.display()
        );
        assert!(saved_path.is_file(), "saved bundle must exist on disk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(saved_path)
                .expect("stat bundle")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "salvage artifact must be mode 0600");
        }

        // Sandbox must be destroyed and compute budget slot released!
        assert!(
            !sbx_ws.exists(),
            "salvaged sandbox directory must be destroyed after swarm.kill --salvage"
        );
        let list_after = state
            .handle_request(RpcRequest::new(
                7u64,
                "compute.list",
                json!({ "provider": "local" }),
            ))
            .await;
        assert_eq!(
            list_after.result().unwrap()["budget"]["active_instances"],
            0,
            "compute slot must be released after swarm.kill --salvage"
        );

        // Verify the persisted bundle recovers the EXACT uncommitted bytes!
        let recover_dir = dir.path().join("recover-b1");
        let clone_st = std::process::Command::new("git")
            .args([
                "clone",
                "-q",
                &saved_path.to_string_lossy(),
                &recover_dir.to_string_lossy(),
            ])
            .status()
            .expect("git clone bundle");
        assert!(clone_st.success(), "git clone of saved bundle failed");
        let co_st = std::process::Command::new("git")
            .args(["checkout", "-q", "salvage"])
            .current_dir(&recover_dir)
            .status()
            .expect("git checkout salvage");
        assert!(co_st.success(), "git checkout salvage failed");
        assert_eq!(
            std::fs::read_to_string(recover_dir.join("dirty_secret.txt")).expect("read recovered"),
            "B1_UNCOMMITTED_PAYLOAD_42\n"
        );
        assert_eq!(
            std::fs::read_to_string(recover_dir.join("README.md")).expect("read recovered readme"),
            "B1_MODIFIED_README\n"
        );
    }

    #[tokio::test]
    async fn b2_has_running_tasks_and_nonforce_subtree_kill_detect_sandbox_background_tasks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_dir = dir.path().join("repo");
        init_committed_git_repo(&repo_dir, "README.md", "hello\n");
        write_local_compute_cfg(&global_cfg, &sandbox_root, 2);

        let gate_file = dir.path().join("b2-task.gate");
        let model = Arc::new(ScriptedBoxModel::new(vec![
            ScriptedBoxModel::bash_call(
                "c-b2-bg",
                json!({
                    "command": format!(
                        "while [ ! -f '{}' ]; do sleep 0.05; done; echo B2_BG_DONE",
                        gate_file.display()
                    ),
                    "background": true,
                }),
            ),
            ScriptedBoxModel::text_done("spawned bg"),
        ]));

        let mut config = DaemonConfig::for_home_dir(&home);
        config.global_config_dir = global_cfg;
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        config.model = Some(model);
        let (state, task_exit_rx) = DaemonState::initialize(config).await.expect("init daemon");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let supervisors = state.start_background_supervisors(task_exit_rx, shutdown_rx);

        let swarm_id = "b2-active-swarm".to_owned();
        let create = state
            .handle_request(RpcRequest::new(
                1u64,
                "swarm.create",
                json!({
                    "swarm_id": swarm_id,
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "title": "b2 active",
                }),
            ))
            .await;
        assert!(
            create.error().is_none(),
            "swarm.create: {:?}",
            create.error()
        );

        // Spawn director (inherit, host) -> child (bound to local sandbox).
        let add_dir = state
            .handle_request(RpcRequest::new(
                2u64,
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "name": "dir-b2",
                    "workspace_mode": "inherit",
                }),
            ))
            .await;
        assert!(add_dir.error().is_none(), "add dir: {:?}", add_dir.error());

        let add_child = state
            .handle_request(RpcRequest::new(
                3u64,
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "requester": "dir-b2",
                    "name": "child-b2",
                    "workspace_mode": "worktree",
                    "provider": "local",
                }),
            ))
            .await;
        assert!(
            add_child.error().is_none(),
            "add child: {:?}",
            add_child.error()
        );
        let child_sid_str = add_child.result().unwrap()["members"][0]["session_id"]
            .as_str()
            .expect("child sid")
            .to_owned();
        let child_sid = SessionId::from(child_sid_str.clone());

        // Initially zero running tasks.
        assert!(!state.has_running_tasks_for_session(&child_sid));

        // Start background task inside child's bound local sandbox.
        prompt_and_wait_idle(&state, &child_sid_str, "launch bg").await;

        let list = state
            .handle_request(RpcRequest::new(
                4u64,
                "task.list",
                json!({ "session_id": child_sid_str }),
            ))
            .await;
        let tasks = list.result().unwrap()["tasks"].as_array().expect("tasks");
        assert_eq!(tasks.len(), 1);
        let task_id = tasks[0]["id"].as_str().expect("task id").to_owned();
        assert_eq!(tasks[0]["state"], json!({ "state": "running" }));

        // 1. `has_running_tasks_for_session` MUST return `true` while sandbox task is running!
        assert!(
            state.has_running_tasks_for_session(&child_sid),
            "has_running_tasks_for_session MUST detect running sandbox background tasks"
        );

        // 2. Non-force subtree kill on `dir-b2` MUST refuse with ERR_SUBTREE_ACTIVE!
        let active_kill = state
            .handle_request(RpcRequest::new(
                5u64,
                "swarm.kill",
                json!({
                    "swarm_id": swarm_id,
                    "member": "dir-b2",
                    "recursive": true,
                    "force": false,
                }),
            ))
            .await;
        let active_err = active_kill
            .error()
            .expect("non-force subtree kill MUST refuse while sandbox bg task is running");
        assert!(
            active_err.message.contains("ERR_SUBTREE_ACTIVE")
                && active_err.message.contains("running_tasks=true"),
            "expected ERR_SUBTREE_ACTIVE with running_tasks=true, got: {}",
            active_err.message
        );

        // 3. Subscribe BEFORE killing the background task so we deterministically observe both the
        //    `TaskExited` event and the reactive wake-up turn returning to `SessionState::Idle`
        //    (zero sleeps!).
        let mut sub = state.subscribe_events(EventScope::Session(child_sid.clone()), None);
        let tkill = state
            .handle_request(RpcRequest::new(
                6u64,
                "task.kill",
                json!({ "task_id": task_id }),
            ))
            .await;
        assert!(tkill.error().is_none(), "task.kill: {:?}", tkill.error());
        assert!(
            !state.has_running_tasks_for_session(&child_sid),
            "has_running_tasks_for_session MUST return false once sandbox task is killed"
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut saw_exit = false;
            while let Ok(env) = sub.rx.recv().await {
                match env.event {
                    DaemonEvent::TaskExited { .. } => {
                        saw_exit = true;
                    }
                    DaemonEvent::SessionStateChanged {
                        state: SessionState::Idle,
                        ..
                    } if saw_exit => {
                        break;
                    }
                    _ => {}
                }
            }
            assert!(saw_exit, "expected TaskExited before returning Idle");
        })
        .await
        .expect("timed out waiting for reactive task-exit wake-up to return Idle");

        // Wait for `child-b2`'s driver and any parent completion-notice bubble-up drivers
        // (`dir-b2`, `coordinator`) to finish exiting cleanly (`active_turns == 0`).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut active_turns = u64::MAX;
        while tokio::time::Instant::now() < deadline {
            let info = state
                .handle_request(RpcRequest::new(69u64, "daemon.info", json!({})))
                .await;
            active_turns = info.result().unwrap()["active_turns"]
                .as_u64()
                .unwrap_or(u64::MAX);
            if active_turns == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            active_turns, 0,
            "all drivers must finish exiting after Idle"
        );

        let clean_kill = state
            .handle_request(RpcRequest::new(
                7u64,
                "swarm.kill",
                json!({
                    "swarm_id": swarm_id,
                    "member": "dir-b2",
                    "recursive": true,
                    "force": false,
                }),
            ))
            .await;
        assert!(
            clean_kill.error().is_none(),
            "non-force subtree kill should succeed once sandbox task exited: {:?}",
            clean_kill.error()
        );
        let list_done = state
            .handle_request(RpcRequest::new(
                8u64,
                "compute.list",
                json!({ "provider": "local" }),
            ))
            .await;
        assert_eq!(list_done.result().unwrap()["budget"]["active_instances"], 0);

        let _ = shutdown_tx.send(true);
        for h in supervisors {
            let _ = h.await;
        }
    }

    #[tokio::test]
    async fn b2_subtree_kill_protects_dirty_descendant_sandbox_and_salvages_on_flag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_dir = dir.path().join("repo");
        init_committed_git_repo(&repo_dir, "README.md", "base\n");
        write_local_compute_cfg(&global_cfg, &sandbox_root, 2);

        let mut config =
            DaemonConfig::for_home_dir(&home).with_model(Arc::new(super::StubTestModel));
        config.global_config_dir = global_cfg;
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

        let swarm_id = "b2-dirty-subtree".to_owned();
        let create = state
            .handle_request(RpcRequest::new(
                1u64,
                "swarm.create",
                json!({
                    "swarm_id": swarm_id,
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "title": "b2 dirty subtree",
                }),
            ))
            .await;
        assert!(
            create.error().is_none(),
            "swarm.create: {:?}",
            create.error()
        );

        let add_dir = state
            .handle_request(RpcRequest::new(
                2u64,
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "name": "dir-dirty",
                    "workspace_mode": "inherit",
                }),
            ))
            .await;
        assert!(add_dir.error().is_none(), "add dir: {:?}", add_dir.error());

        let add_child = state
            .handle_request(RpcRequest::new(
                3u64,
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "requester": "dir-dirty",
                    "name": "child-dirty",
                    "workspace_mode": "worktree",
                    "provider": "local",
                }),
            ))
            .await;
        assert!(
            add_child.error().is_none(),
            "add child: {:?}",
            add_child.error()
        );
        let child_sbx_ws = Path::new(
            add_child.result().unwrap()["sandboxes"][0]["workspace_path"]
                .as_str()
                .expect("child sbx ws"),
        )
        .to_path_buf();

        // Write uncommitted changes in descendant's local sandbox ONLY (host worktree stays clean!).
        std::fs::write(
            child_sbx_ws.join("subtree_work.txt"),
            "B2_SUBTREE_SALVAGE_BYTES_99\n",
        )
        .expect("write dirty descendant file");

        // 1. Non-force subtree kill (`force=false, salvage=false`) MUST refuse with DirtyWorkspace
        //    and preserve BOTH director, descendant, AND descendant's sandbox intact!
        let plain_subtree = state
            .handle_request(RpcRequest::new(
                4u64,
                "swarm.kill",
                json!({
                    "swarm_id": swarm_id,
                    "member": "dir-dirty",
                    "recursive": true,
                    "force": false,
                    "salvage": false,
                }),
            ))
            .await;
        let plain_err = plain_subtree
            .error()
            .expect("non-force subtree kill MUST fail closed on dirty descendant sandbox");
        assert!(
            plain_err.message.to_lowercase().contains("dirty")
                || plain_err.message.to_lowercase().contains("uncommitted"),
            "expected dirty workspace error, got: {}",
            plain_err.message
        );
        assert!(
            child_sbx_ws.join("subtree_work.txt").exists(),
            "descendant sandbox must remain untouched after dirty refusal"
        );
        let roster_before = state
            .handle_request(RpcRequest::new(
                5u64,
                "swarm.status",
                json!({ "swarm_id": swarm_id }),
            ))
            .await;
        assert_ne!(
            roster_before.result().unwrap()["roster"]["members"]["dir-dirty"]["state"],
            json!("killed")
        );
        assert_ne!(
            roster_before.result().unwrap()["roster"]["members"]["child-dirty"]["state"],
            json!("killed")
        );

        // 2. Subtree kill with `salvage=true` MUST persist the recoverable bundle under
        //    `<home>/salvage/`, report it in `sandbox_salvages`, destroy the sandbox, and release
        //    the compute budget slot!
        let salvage_subtree = state
            .handle_request(RpcRequest::new(
                6u64,
                "swarm.kill",
                json!({
                    "swarm_id": swarm_id,
                    "member": "dir-dirty",
                    "recursive": true,
                    "force": false,
                    "salvage": true,
                }),
            ))
            .await;
        assert!(
            salvage_subtree.error().is_none(),
            "subtree kill --salvage failed: {:?}",
            salvage_subtree.error()
        );
        let sbx_salvages = &salvage_subtree.result().unwrap()["sandbox_salvages"];
        let child_salvage = &sbx_salvages["child-dirty"];
        let saved_path = Path::new(
            child_salvage["saved_path"]
                .as_str()
                .expect("sandbox_salvages.child-dirty.saved_path"),
        );
        assert!(saved_path.starts_with(home.join("salvage")));
        assert!(saved_path.is_file());
        assert!(!child_sbx_ws.exists(), "salvaged sandbox must be destroyed");

        let list_after = state
            .handle_request(RpcRequest::new(
                7u64,
                "compute.list",
                json!({ "provider": "local" }),
            ))
            .await;
        assert_eq!(
            list_after.result().unwrap()["budget"]["active_instances"],
            0
        );

        // Recover bundle and verify exact bytes!
        let recover_dir = dir.path().join("recover-b2");
        let clone_st = std::process::Command::new("git")
            .args([
                "clone",
                "-q",
                &saved_path.to_string_lossy(),
                &recover_dir.to_string_lossy(),
            ])
            .status()
            .expect("git clone bundle");
        assert!(
            clone_st.success(),
            "git clone of subtree salvage bundle failed"
        );
        let co_st = std::process::Command::new("git")
            .args(["checkout", "-q", "salvage"])
            .current_dir(&recover_dir)
            .status()
            .expect("git checkout salvage");
        assert!(co_st.success(), "git checkout salvage failed");
        assert_eq!(
            std::fs::read_to_string(recover_dir.join("subtree_work.txt")).expect("read recovered"),
            "B2_SUBTREE_SALVAGE_BYTES_99\n"
        );
    }

    #[tokio::test]
    async fn b4_swarm_add_sandbox_seed_or_bind_failure_rolls_back_workers_worktrees_and_slots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let global_cfg = dir.path().join("config");
        let sandbox_root = dir.path().join("sandboxes");
        let repo_a = dir.path().join("repo-a");
        let repo_b = dir.path().join("repo-b");
        init_committed_git_repo(&repo_a, "README.md", "seed-test\n");
        init_committed_git_repo(&repo_b, "README.md", "bind-test\n");
        write_local_compute_cfg(&global_cfg, &sandbox_root, 4);

        let mut config =
            DaemonConfig::for_home_dir(&home).with_model(Arc::new(super::StubTestModel));
        config.global_config_dir = global_cfg;
        config.default_model = ModelConfig::new("gemini-3.1-pro-preview");
        let (state, _rx) = DaemonState::initialize(config).await.expect("init daemon");

        // --- Scenario A: `seed_local_sandbox_workspace` fails on sharded `inherit` add ---
        let swarm_a = "b4-seed-fail".to_owned();
        let create_a = state
            .handle_request(RpcRequest::new(
                1u64,
                "swarm.create",
                json!({
                    "swarm_id": swarm_a,
                    "base_repo_path": repo_a.to_string_lossy(),
                    "title": "b4 seed fail",
                }),
            ))
            .await;
        assert!(
            create_a.error().is_none(),
            "create_a: {:?}",
            create_a.error()
        );

        // Remove all loose objects under `.git/objects` so `git rev-parse --show-toplevel` and
        // `git rev-parse --verify HEAD` still succeed during `SwarmManager::add_worker`, while
        // `seed_local_sandbox_workspace` (`git clone` / `git checkout`) fails deterministically!
        let objects_dir = repo_a.join(".git").join("objects");
        for entry in std::fs::read_dir(&objects_dir).expect("read objects") {
            let entry = entry.expect("dir entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != "info" && name != "pack" {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }

        let add_seed_fail = state
            .handle_request(RpcRequest::new(
                2u64,
                "swarm.add",
                json!({
                    "swarm_id": swarm_a,
                    "name": "seedfail",
                    "shards": 2,
                    "workspace_mode": "inherit",
                    "provider": "local",
                }),
            ))
            .await;
        assert!(
            add_seed_fail.error().is_some(),
            "swarm.add MUST fail when seed_local_sandbox_workspace fails"
        );

        let roster_a = state
            .handle_request(RpcRequest::new(
                3u64,
                "swarm.status",
                json!({ "swarm_id": swarm_a }),
            ))
            .await;
        let members_a = roster_a.result().unwrap()["roster"]["members"]
            .as_object()
            .expect("members_a");
        assert_eq!(
            members_a.len(),
            1,
            "ZERO failed workers may remain in roster after seed failure: {members_a:?}"
        );
        assert!(members_a.contains_key("coordinator"));

        let list_a = state
            .handle_request(RpcRequest::new(
                5u64,
                "compute.list",
                json!({ "provider": "local" }),
            ))
            .await;
        assert_eq!(
            list_a.result().unwrap()["budget"]["active_instances"],
            0,
            "ZERO compute slots may leak after seed failure"
        );
        assert!(
            list_a.result().unwrap()["sandboxes"]
                .as_array()
                .expect("sandboxes")
                .iter()
                .all(|s| s["state"] == json!("destroyed")),
            "all sandboxes from failed seed must be destroyed: {:?}",
            list_a.result().unwrap()["sandboxes"]
        );

        // --- Scenario B: `bind_session_sandbox` fails on sharded `worktree` add ---
        let swarm_b = "b4-bind-fail".to_owned();
        let create_b = state
            .handle_request(RpcRequest::new(
                10u64,
                "swarm.create",
                json!({
                    "swarm_id": swarm_b,
                    "base_repo_path": repo_b.to_string_lossy(),
                    "title": "b4 bind fail",
                }),
            ))
            .await;
        assert!(
            create_b.error().is_none(),
            "create_b: {:?}",
            create_b.error()
        );

        // Replace `<home>/compute/session_sandboxes.json` with a directory so atomic rename in
        // `bind_session_sandbox` fails deterministically (even as root!) after `add_worker` has
        // already created both git worktrees, branches, and session JSONL files.
        let bindings_path = home.join("compute").join("session_sandboxes.json");
        let _ = std::fs::remove_file(&bindings_path);
        std::fs::create_dir_all(&bindings_path).expect("create blocking directory");

        let add_bind_fail = state
            .handle_request(RpcRequest::new(
                11u64,
                "swarm.add",
                json!({
                    "swarm_id": swarm_b,
                    "name": "bindfail",
                    "shards": 2,
                    "workspace_mode": "worktree",
                    "provider": "local",
                }),
            ))
            .await;
        assert!(
            add_bind_fail.error().is_some(),
            "swarm.add MUST fail when bind_session_sandbox fails"
        );

        // Restore clean path for cleanup check.
        let _ = std::fs::remove_dir(&bindings_path);

        let roster_b = state
            .handle_request(RpcRequest::new(
                12u64,
                "swarm.status",
                json!({ "swarm_id": swarm_b }),
            ))
            .await;
        let members_b = roster_b.result().unwrap()["roster"]["members"]
            .as_object()
            .expect("members_b");
        assert_eq!(
            members_b.len(),
            1,
            "ZERO failed workers may remain in roster after bind failure: {members_b:?}"
        );

        // ZERO git branches or worktrees leaked for `bindfail-*`!
        let branches_out = std::process::Command::new("git")
            .args(["branch", "--list", "epsilon/bindfail*"])
            .current_dir(&repo_b)
            .output()
            .expect("git branch");
        assert!(
            String::from_utf8_lossy(&branches_out.stdout)
                .trim()
                .is_empty(),
            "ZERO git branches may remain after bind failure rollback: {}",
            String::from_utf8_lossy(&branches_out.stdout)
        );
        let wt_out = std::process::Command::new("git")
            .args(["worktree", "list", "--porcelain"])
            .current_dir(&repo_b)
            .output()
            .expect("git worktree list");
        let wt_count = String::from_utf8_lossy(&wt_out.stdout)
            .lines()
            .filter(|l| l.starts_with("worktree "))
            .count();
        assert_eq!(
            wt_count,
            1,
            "ONLY main repo worktree may remain after bind failure rollback: {}",
            String::from_utf8_lossy(&wt_out.stdout)
        );

        // ZERO compute budget slots leaked!
        let list_b = state
            .handle_request(RpcRequest::new(
                13u64,
                "compute.list",
                json!({ "provider": "local" }),
            ))
            .await;
        assert_eq!(
            list_b.result().unwrap()["budget"]["active_instances"],
            0,
            "ZERO compute slots may leak after bind failure"
        );
    }
}
