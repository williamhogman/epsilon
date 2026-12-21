use std::sync::Arc;

use epsilon_daemon::{DaemonConfig, DaemonState};
use epsilon_proto::{ModelConfig, RpcRequest};
use serde_json::json;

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

    let mut config = DaemonConfig::for_home_dir(home);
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

    let mut config = DaemonConfig::for_home_dir(home);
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

    let mut config = DaemonConfig::for_home_dir(home);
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

    let mut config = DaemonConfig::for_home_dir(home);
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

    let mut config = DaemonConfig::for_home_dir(home);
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
        let mut config = DaemonConfig::for_home_dir(home.clone());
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
