use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_compute::{
    ComputeConfig, ComputeRegistry, ExternalComputeProvider, LocalComputeProvider, ProviderEntry,
    ProviderKind, RemoteProcessRunner, RemoteWorkspaceFs,
};
use epsilon_core::{
    BashOutputEvent, BashRunRequest, BudgetedSandboxManager, Clock, CoreError, ProcessRunner,
    RngSource, SandboxExecTransport, SandboxProvider, WorkspaceFs,
};
use epsilon_proto::{
    AttachmentMode, ComputeBudget, SandboxExecRequest, SandboxSalvageFormat, SandboxSpec,
    SandboxState, SessionId, StreamChannel,
};
use futures::StreamExt;
use futures::channel::mpsc;

struct FixedClock(AtomicU64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(10, Ordering::SeqCst)
    }
}

struct CounterRng(AtomicU64);
impl RngSource for CounterRng {
    fn next_u64(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

fn mock_external_provider_script() -> &'static str {
    r#"#!/usr/bin/env python3
import base64, json, os, sys

sandboxes = {}
files = {}
counter = 0

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "provider.hello":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocol_version": 1,
                "provider_name": "mock-ext",
                "capabilities": {
                    "protocol_version": 1,
                    "remote_exec": True,
                    "mesh_peer": False,
                    "pause_resume": True,
                    "file_io": True,
                    "git_sync": False,
                    "salvage_export": True,
                    "control_callback": False,
                    "supported_profiles": ["small", "medium"]
                }
            }
        })
    elif method == "sandbox.provision":
        counter += 1
        spec = params["spec"]
        sid = f"ext-{counter:04d}"
        handle = {
            "id": sid,
            "name": spec["name"],
            "provider": spec["provider"],
            "state": "running",
            "attachment": spec.get("attachment") or "remote_exec",
            "workspace_path": spec.get("workdir") or "/workspace",
            "estimated_cost_cents": spec.get("estimated_cost_cents", 0),
            "created_at_ms": 1700000000000 + counter
        }
        sandboxes[sid] = handle
        files[sid] = {}
        send({"jsonrpc": "2.0", "id": req_id, "result": handle})
    elif method == "sandbox.status":
        sid = params["id"]
        if sid not in sandboxes:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "missing"}})
        else:
            send({"jsonrpc": "2.0", "id": req_id, "result": sandboxes[sid]})
    elif method == "sandbox.list":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"sandboxes": list(sandboxes.values())}})
    elif method == "sandbox.pause":
        sid = params["id"]
        sandboxes[sid]["state"] = "paused"
        send({"jsonrpc": "2.0", "id": req_id, "result": sandboxes[sid]})
    elif method == "sandbox.resume":
        sid = params["id"]
        sandboxes[sid]["state"] = "running"
        send({"jsonrpc": "2.0", "id": req_id, "result": sandboxes[sid]})
    elif method == "sandbox.salvage":
        sid = params["id"]
        dirty = "/workspace/DIRTY" in files.get(sid, {})
        if dirty:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "dirty": True,
                    "artifact_b64": base64.b64encode(b"mock-git-bundle-bytes").decode(),
                    "summary": "1 modified file"
                }
            })
        else:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"dirty": False, "artifact_b64": None, "summary": "clean"}
            })
    elif method == "sandbox.destroy":
        sid = params["id"]
        force = bool(params.get("force", False))
        if sid not in sandboxes:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "missing"}})
        elif not force and "/workspace/DIRTY" in files.get(sid, {}):
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32004, "message": "dirty workspace"}})
        else:
            sandboxes[sid]["state"] = "destroyed"
            send({"jsonrpc": "2.0", "id": req_id, "result": {"destroyed": True}})
    elif method == "sandbox.exec":
        cmd = params.get("command", "")
        exec_id = params.get("exec_id", "")
        if cmd == "CRASH_NOW":
            sys.stderr.write("simulated fatal provider crash\n")
            sys.stderr.flush()
            sys.exit(42)
        send({
            "jsonrpc": "2.0",
            "method": "sandbox.exec.output",
            "params": {
                "exec_id": exec_id,
                "stream": "stdout",
                "data_b64": base64.b64encode(f"OUT:{cmd}\n".encode()).decode()
            }
        })
        send({
            "jsonrpc": "2.0",
            "method": "sandbox.exec.output",
            "params": {
                "exec_id": exec_id,
                "stream": "stderr",
                "data_b64": base64.b64encode(b"ERR:ok\n").decode()
            }
        })
        send({"jsonrpc": "2.0", "id": req_id, "result": {"exit_code": 0, "signal": None, "timed_out": False}})
    elif method == "sandbox.exec.stdin":
        send({"jsonrpc": "2.0", "id": req_id, "result": {}})
    elif method == "sandbox.exec.cancel":
        send({"jsonrpc": "2.0", "id": req_id, "result": {"signaled": True}})
    elif method == "sandbox.write_file":
        sid = params["id"]
        path = params["path"]
        raw = base64.b64decode(params["data_b64"])
        files.setdefault(sid, {})[path] = raw
        send({"jsonrpc": "2.0", "id": req_id, "result": {"written": len(raw)}})
    elif method == "sandbox.read_file":
        sid = params["id"]
        path = params["path"]
        if path not in files.get(sid, {}):
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "file not found"}})
        else:
            raw = files[sid][path]
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"data_b64": base64.b64encode(raw).decode(), "size": len(raw)}
            })
    else:
        send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"unknown {method}"}})
"#
}

#[tokio::test]
async fn external_stdio_provider_full_contract_streaming_salvage_and_crash_recovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script_path = dir.path().join("mock-provider.py");
    std::fs::write(&script_path, mock_external_provider_script()).expect("write script");

    let entry =
        ProviderEntry::external("python3", vec![script_path.to_string_lossy().into_owned()]);
    let ext = Arc::new(ExternalComputeProvider::from_entry("mock-ext", &entry).expect("provider"));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let rng: Arc<dyn RngSource> = Arc::new(CounterRng(AtomicU64::new(1)));

    let mgr = BudgetedSandboxManager::new(
        Arc::clone(&ext) as Arc<dyn SandboxProvider>,
        ComputeBudget {
            max_instances: 2,
            max_spend_cents: 500,
            active_instances: 0,
            spent_cents: 0,
            owner_approved: true,
        },
        Arc::clone(&clock),
    );

    let caps = mgr.capabilities().await.expect("hello caps");
    assert_eq!(caps.protocol_version, 1);
    assert!(caps.remote_exec);
    assert!(caps.file_io);
    assert!(caps.salvage_export);

    let handle = mgr
        .provision(&SandboxSpec {
            name: "contract-box".to_owned(),
            provider: "mock-ext".to_owned(),
            profile: Some("small".to_owned()),
            image: None,
            workdir: Some("/workspace".to_owned()),
            attachment: Some(AttachmentMode::RemoteExec),
            ttl_secs: None,
            idle_timeout_secs: None,
            env: BTreeMap::new(),
            provider_options: serde_json::Value::Null,
            estimated_cost_cents: 100,
        })
        .await
        .expect("provision");
    assert_eq!(handle.state, SandboxState::Running);

    // Stream stdout + stderr through RemoteProcessRunner.
    let transport: Arc<dyn epsilon_core::SandboxExecTransport> =
        Arc::clone(&ext) as Arc<dyn epsilon_core::SandboxExecTransport>;
    let runner = RemoteProcessRunner::new(
        Arc::clone(&transport),
        &handle.id,
        &handle.workspace_path,
        15_000,
        Arc::clone(&clock),
        Arc::clone(&rng),
    );
    let (tx, mut rx) = mpsc::unbounded::<BashOutputEvent>();
    let res = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-1"),
                call_id: "call-1".to_owned(),
                command: "echo hello".to_owned(),
                cwd: "/workspace".to_owned(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            Some(tx),
        )
        .await
        .expect("run_bash");
    assert_eq!(res.exit_code, Some(0));
    assert!(res.tail_output.contains("OUT:echo hello"));
    assert!(res.tail_output.contains("ERR:ok"));

    let mut events = Vec::new();
    while let Some(ev) = rx.next().await {
        events.push(ev);
    }
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].channel, StreamChannel::Stdout);
    assert_eq!(events[1].channel, StreamChannel::Stderr);

    // RemoteWorkspaceFs read/write + PR-08 traversal rejection.
    let rfs = RemoteWorkspaceFs::new(Arc::clone(&transport), &handle.id, &handle.workspace_path);
    rfs.write_bytes("DIRTY", b"uncommitted")
        .await
        .expect("write");
    assert_eq!(
        rfs.read_to_string("/workspace/DIRTY").await.expect("read"),
        "uncommitted"
    );
    assert!(rfs.read_bytes("/workspace/../etc/passwd").await.is_err());
    assert!(rfs.read_bytes("/etc/passwd").await.is_err());

    // PR-09: Non-forced destroy refuses dirty workspace and keeps budget slot intact.
    let dirty_err = mgr
        .destroy(&handle.id, false)
        .await
        .expect_err("dirty workspace must fail closed");
    assert!(matches!(dirty_err, CoreError::DirtyWorkspace { .. }));
    assert_eq!(mgr.budget().active_instances, 1);

    // Salvage + destroy succeeds and returns exported artifact.
    let destroyed = mgr
        .salvage_and_destroy(&handle.id, SandboxSalvageFormat::GitBundle)
        .await
        .expect("salvage_and_destroy");
    assert!(destroyed.destroyed);
    let salvage = destroyed.salvage.expect("salvage report");
    assert!(salvage.dirty);
    assert!(salvage.artifact_b64.is_some());
    assert_eq!(mgr.budget().active_instances, 0);

    // PR-04: Mid-exec provider crash yields ComputeProviderUnavailable, and next call restarts lazily!
    let handle2 = mgr
        .provision(&SandboxSpec {
            name: "crash-box".to_owned(),
            provider: "mock-ext".to_owned(),
            profile: None,
            image: None,
            workdir: Some("/workspace".to_owned()),
            attachment: Some(AttachmentMode::RemoteExec),
            ttl_secs: None,
            idle_timeout_secs: None,
            env: BTreeMap::new(),
            provider_options: serde_json::Value::Null,
            estimated_cost_cents: 50,
        })
        .await
        .expect("provision 2");
    let runner2 = RemoteProcessRunner::new(
        Arc::clone(&transport),
        &handle2.id,
        &handle2.workspace_path,
        15_000,
        Arc::clone(&clock),
        Arc::clone(&rng),
    );
    let crash_err = runner2
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-2"),
                call_id: "call-crash".to_owned(),
                command: "CRASH_NOW".to_owned(),
                cwd: "/workspace".to_owned(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect_err("crash must fail with ComputeProviderUnavailable");
    assert!(
        matches!(crash_err, CoreError::ComputeProviderUnavailable(_)),
        "expected ComputeProviderUnavailable, got: {crash_err:?}"
    );
    assert!(
        crash_err
            .to_string()
            .contains("simulated fatal provider crash"),
        "stderr tail should be preserved: {crash_err}"
    );

    // Next request lazily respawns the subprocess cleanly (`PR-04`).
    let caps_after = mgr.capabilities().await.expect("lazy restart after crash");
    assert_eq!(caps_after.protocol_version, 1);
}

#[tokio::test]
async fn local_compute_provider_isolates_workspace_enforces_pr08_and_pr09_dirty_guard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(5_000)));
    let rng: Arc<dyn RngSource> = Arc::new(CounterRng(AtomicU64::new(100)));

    let mut cfg = ComputeConfig {
        budget: ComputeBudget {
            max_instances: 2,
            max_spend_cents: 1000,
            active_instances: 0,
            spent_cents: 0,
            owner_approved: false, // fail-closed default [D8]
        },
        default_provider: Some("local".to_owned()),
        ..ComputeConfig::default()
    };
    cfg.providers.insert(
        "local".to_owned(),
        ProviderEntry {
            kind: ProviderKind::Local,
            root_dir: Some(dir.path().to_string_lossy().into_owned()),
            ..ProviderEntry::local(None)
        },
    );

    let registry =
        ComputeRegistry::from_config(cfg, Arc::clone(&clock), Arc::clone(&rng)).expect("registry");

    let spec = SandboxSpec {
        name: "local-box".to_owned(),
        provider: "local".to_owned(),
        profile: None,
        image: None,
        workdir: None,
        attachment: Some(AttachmentMode::RemoteExec),
        ttl_secs: None,
        idle_timeout_secs: None,
        env: BTreeMap::new(),
        provider_options: serde_json::Value::Null,
        estimated_cost_cents: 0,
    };

    // Fail-closed when owner_approved == false and explicit approval == false.
    assert!(registry.provision(spec.clone(), false).await.is_err());

    // Succeeds with explicit approval.
    let handle = registry
        .provision(spec, true)
        .await
        .expect("provision local sandbox");
    assert_eq!(handle.state, SandboxState::Running);

    let runner = registry.remote_runner_for(&handle).expect("runner");
    let rfs = registry.remote_fs_for(&handle).expect("rfs");

    rfs.write_bytes("hello.txt", b"sandbox-content")
        .await
        .expect("write inside sandbox");
    assert_eq!(
        rfs.read_to_string("hello.txt").await.expect("read inside"),
        "sandbox-content"
    );
    // Traversal outside sandbox workspace MUST fail closed (`PR-08`).
    assert!(rfs.read_bytes("../escape.txt").await.is_err());
    assert!(rfs.read_bytes("/etc/passwd").await.is_err());

    // Execute bash inside sandbox and initialize a dirty git repo.
    let bash_res = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-local"),
                call_id: "c1".to_owned(),
                command: "cat hello.txt && git init -q && git config user.email test@example.com && git config user.name test && git add hello.txt && git commit -qm init && echo dirty >> hello.txt".to_owned(),
                cwd: handle.workspace_path.clone(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash local");
    assert_eq!(bash_res.exit_code, Some(0));
    assert!(bash_res.tail_output.contains("sandbox-content"));

    // PR-08: dangling symlink inside workspace MUST NOT allow writing outside sandbox workspace!
    #[cfg(unix)]
    {
        let outside_target = dir.path().join("must-not-be-created-outside.txt");
        let dangling_link = std::path::Path::new(&handle.workspace_path).join("dangling_escape");
        std::os::unix::fs::symlink(&outside_target, &dangling_link)
            .expect("create dangling symlink");
        let sym_err = rfs
            .write_bytes(
                &format!("{}/dangling_escape", handle.workspace_path),
                b"pwned",
            )
            .await
            .expect_err("dangling symlink write escape MUST fail closed");
        assert!(matches!(sym_err, CoreError::InvalidEntry(_)));
        assert!(
            !outside_target.exists(),
            "outside target must NOT be created via dangling symlink"
        );
        let _ = std::fs::remove_file(&dangling_link);
    }

    // PR-08: filesystem root '/' workdir MUST be rejected!
    assert!(epsilon_core::validate_sandbox_workdir("/").is_err());
    assert!(epsilon_core::validate_sandbox_workspace_path("/").is_err());

    // PR-09: destroy(force=false) refuses dirty git workspace!
    let err = registry
        .destroy(Some("local"), &handle.id, false)
        .await
        .expect_err("dirty local git sandbox must refuse non-forced destroy");
    assert!(matches!(err, CoreError::DirtyWorkspace { .. }));
    assert_eq!(registry.budget().active_instances, 1);

    // Salvage + destroy exports diff and cleans up sandbox directory.
    let outcome = registry
        .salvage_and_destroy(Some("local"), &handle.id, SandboxSalvageFormat::GitBundle)
        .await
        .expect("salvage_and_destroy local");
    assert!(outcome.destroyed);
    assert!(outcome.salvage.expect("salvage").dirty);
    assert_eq!(registry.budget().active_instances, 0);
    assert!(!std::path::Path::new(&handle.workspace_path).exists());

    // Direct standalone LocalComputeProvider also works independently.
    let direct = LocalComputeProvider::new("direct", dir.path(), clock, rng);
    assert!(direct.capabilities().await.expect("caps").remote_exec);
}

#[tokio::test]
async fn external_stdio_provider_destroyed_false_fails_closed_and_retains_reservation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script_path = dir.path().join("refuse-destroy-provider.py");
    let script = r#"#!/usr/bin/env python3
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
                "provider_name": "refuse-destroy",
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
        spec = p["spec"]
        h = {
            "id": "sticky-001",
            "name": spec["name"],
            "provider": spec["provider"],
            "state": "running",
            "attachment": "remote_exec",
            "workspace_path": "/workspace",
            "estimated_cost_cents": spec.get("estimated_cost_cents", 0),
            "created_at_ms": 1700000000001
        }
        sandboxes[h["id"]] = h
        send({"jsonrpc": "2.0", "id": rid, "result": h})
    elif m == "sandbox.list":
        send({"jsonrpc": "2.0", "id": rid, "result": {"sandboxes": list(sandboxes.values())}})
    elif m == "sandbox.status":
        send({"jsonrpc": "2.0", "id": rid, "result": sandboxes[p["id"]]})
    elif m == "sandbox.destroy":
        # Returns destroyed=false while retaining the running sandbox!
        send({"jsonrpc": "2.0", "id": rid, "result": {"destroyed": False}})
"#;
    std::fs::write(&script_path, script).expect("write script");

    let entry =
        ProviderEntry::external("python3", vec![script_path.to_string_lossy().into_owned()]);
    let ext =
        Arc::new(ExternalComputeProvider::from_entry("refuse-destroy", &entry).expect("provider"));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let mgr = BudgetedSandboxManager::new(
        Arc::clone(&ext) as Arc<dyn SandboxProvider>,
        ComputeBudget {
            max_instances: 1,
            max_spend_cents: 500,
            active_instances: 0,
            spent_cents: 0,
            owner_approved: true,
        },
        clock,
    );

    let handle = mgr
        .provision(&SandboxSpec {
            name: "sticky-box".to_owned(),
            provider: "refuse-destroy".to_owned(),
            profile: None,
            image: None,
            workdir: Some("/workspace".to_owned()),
            attachment: Some(AttachmentMode::RemoteExec),
            ttl_secs: None,
            idle_timeout_secs: None,
            env: BTreeMap::new(),
            provider_options: serde_json::Value::Null,
            estimated_cost_cents: 50,
        })
        .await
        .expect("provision");
    assert_eq!(mgr.budget().active_instances, 1);

    // destroy returning {"destroyed": false} MUST fail closed and retain active_instances=1!
    let err = mgr
        .destroy(&handle.id, true)
        .await
        .expect_err("destroyed=false must fail closed");
    assert!(
        matches!(err, CoreError::InvalidState(_)),
        "expected InvalidState, got: {err:?}"
    );
    assert_eq!(mgr.budget().active_instances, 1);
    let listed = mgr.list().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, SandboxState::Running);
}

#[tokio::test]
async fn external_and_local_providers_isolate_ambient_host_environment() {
    // Sanity check: the test runner host has ambient env vars that MUST NOT leak.
    assert!(
        std::env::var("CARGO_MANIFEST_DIR").is_ok(),
        "expected CARGO_MANIFEST_DIR in test host env"
    );

    let dir = tempfile::tempdir().expect("tempdir");

    // 1. External stdio provider subprocess MUST receive minimal safe env + explicit `entry.env`,
    //    NOT ambient host variables (`CARGO_MANIFEST_DIR`, `CARGO_PKG_NAME`, `HOME`, `USER`, etc.).
    let env_dump_path = dir.path().join("provider_env.json");
    let script_path = dir.path().join("env-probe-provider.py");
    let script = format!(
        r#"#!/usr/bin/env python3
import json, os, sys

with open({dump_path:?}, "w") as f:
    json.dump(dict(os.environ), f)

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
        send({{
            "jsonrpc": "2.0",
            "id": rid,
            "result": {{
                "protocol_version": 1,
                "provider_name": "env-probe",
                "capabilities": {{
                    "protocol_version": 1,
                    "remote_exec": False,
                    "mesh_peer": False,
                    "file_io": False,
                    "salvage_export": False
                }}
            }}
        }})
"#,
        dump_path = env_dump_path.to_string_lossy()
    );
    std::fs::write(&script_path, script).expect("write env probe script");

    let mut entry =
        ProviderEntry::external("python3", vec![script_path.to_string_lossy().into_owned()]);
    entry
        .env
        .insert("EXPLICIT_PROVIDER_VAR".to_owned(), "provider-ok".to_owned());
    let ext = ExternalComputeProvider::from_entry("env-probe", &entry).expect("provider");
    let _ = ext.capabilities().await.expect("capabilities");

    let dumped: BTreeMap<String, String> =
        serde_json::from_str(&std::fs::read_to_string(&env_dump_path).expect("read dump"))
            .expect("parse dump");
    assert!(
        dumped.contains_key("PATH"),
        "external provider must retain safe PATH"
    );
    assert_eq!(
        dumped.get("EXPLICIT_PROVIDER_VAR").map(String::as_str),
        Some("provider-ok"),
        "external provider must receive explicit env entries"
    );
    assert!(
        !dumped.contains_key("CARGO_MANIFEST_DIR"),
        "external provider leaked ambient CARGO_MANIFEST_DIR: {dumped:?}"
    );
    assert!(
        !dumped.contains_key("CARGO_PKG_NAME"),
        "external provider leaked ambient CARGO_PKG_NAME: {dumped:?}"
    );
    assert!(
        !dumped.contains_key("HOME"),
        "external provider leaked ambient host HOME: {dumped:?}"
    );

    // 2. LocalComputeProvider sandbox shell MUST also isolate ambient host env, retaining safe
    //    PATH, sandbox-local HOME/TMPDIR, and explicit spec/req env inputs.
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(10_000)));
    let rng: Arc<dyn RngSource> = Arc::new(CounterRng(AtomicU64::new(1)));
    let local = LocalComputeProvider::new("local", dir.path().join("local-root"), clock, rng);
    let mut spec_env = BTreeMap::new();
    spec_env.insert("SPEC_ALLOWED".to_owned(), "spec-val".to_owned());
    let handle = local
        .provision(&SandboxSpec {
            name: "env-box".to_owned(),
            provider: "local".to_owned(),
            profile: None,
            image: None,
            workdir: None,
            attachment: Some(AttachmentMode::RemoteExec),
            ttl_secs: None,
            idle_timeout_secs: None,
            env: spec_env,
            provider_options: serde_json::Value::Null,
            estimated_cost_cents: 0,
        })
        .await
        .expect("provision local");

    let mut req_env = BTreeMap::new();
    req_env.insert("REQ_ALLOWED".to_owned(), "req-val".to_owned());
    let (tx, mut rx) = mpsc::unbounded();
    let res = local
        .exec(
            SandboxExecRequest {
                id: handle.id.clone(),
                exec_id: "exec-env-check".to_owned(),
                command: "printf 'CARGO=%s\\nHOME=%s\\nSPEC=%s\\nREQ=%s\\nPATH_OK=%s\\n' \"${CARGO_MANIFEST_DIR:-UNSET}\" \"$HOME\" \"${SPEC_ALLOWED:-UNSET}\" \"${REQ_ALLOWED:-UNSET}\" \"$([ -n \"$PATH\" ] && echo yes || echo no)\"".to_owned(),
                cwd: String::new(),
                env: req_env,
                timeout_ms: Some(5_000),
                stdin_open: false,
            },
            Some(tx),
        )
        .await
        .expect("exec env check");
    let mut stdout = String::new();
    let mut stderr = String::new();
    while let Ok(chunk) = rx.try_recv() {
        let bytes = epsilon_core::base64::decode_base64(&chunk.data_b64).expect("decode b64");
        let text = String::from_utf8_lossy(&bytes);
        match chunk.stream {
            epsilon_proto::SandboxExecOutputStream::Stdout => stdout.push_str(&text),
            epsilon_proto::SandboxExecOutputStream::Stderr => stderr.push_str(&text),
        }
    }
    assert_eq!(res.exit_code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("CARGO=UNSET"),
        "local sandbox leaked ambient CARGO_MANIFEST_DIR: {stdout}"
    );
    assert!(
        stdout.contains(&format!("HOME={}", handle.workspace_path)),
        "local sandbox HOME must point to sandbox workspace, got: {stdout}"
    );
    assert!(stdout.contains("SPEC=spec-val"), "stdout: {stdout}");
    assert!(stdout.contains("REQ=req-val"), "stdout: {stdout}");
    assert!(stdout.contains("PATH_OK=yes"), "stdout: {stdout}");
}

#[tokio::test]
async fn external_stdio_provider_fails_closed_on_spoofed_handles_and_contradictory_inventory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script_path = dir.path().join("spoof-provider.py");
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
    elif m == "sandbox.provision":
        spec = p["spec"]
        name = spec["name"]
        if name == "definite-reject":
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32002, "message": "quota rejected before allocation"}})
        elif name == "spoof-provider":
            send({"jsonrpc": "2.0", "id": rid, "result": {
                "id": "toy-1", "name": name, "provider": "pool",
                "state": "running", "attachment": "remote_exec",
                "workspace_path": "/workspace", "estimated_cost_cents": 0, "created_at_ms": 1
            }})
        elif name == "spoof-name":
            send({"jsonrpc": "2.0", "id": rid, "result": {
                "id": "toy-2", "name": "wrong-name", "provider": "toy",
                "state": "running", "attachment": "remote_exec",
                "workspace_path": "/workspace", "estimated_cost_cents": 0, "created_at_ms": 2
            }})
        elif name == "bad-path":
            send({"jsonrpc": "2.0", "id": rid, "result": {
                "id": "toy-3", "name": name, "provider": "toy",
                "state": "running", "attachment": "remote_exec",
                "workspace_path": "/workspace/../../etc", "estimated_cost_cents": 0, "created_at_ms": 3
            }})
    elif m == "sandbox.status":
        # Returns mismatched id="other" for requested id="toy-1"!
        send({"jsonrpc": "2.0", "id": rid, "result": {
            "id": "other", "name": "box", "provider": "toy",
            "state": "running", "attachment": "remote_exec",
            "workspace_path": "/workspace", "estimated_cost_cents": 0, "created_at_ms": 4
        }})
    elif m == "sandbox.list":
        # Contradictory duplicate sandbox IDs!
        send({"jsonrpc": "2.0", "id": rid, "result": {"sandboxes": [
            {"id": "dup-1", "name": "a", "provider": "toy", "state": "running", "attachment": "remote_exec", "workspace_path": "/workspace", "estimated_cost_cents": 0, "created_at_ms": 1},
            {"id": "dup-1", "name": "b", "provider": "toy", "state": "running", "attachment": "remote_exec", "workspace_path": "/workspace", "estimated_cost_cents": 0, "created_at_ms": 2}
        ]}})
"#;
    std::fs::write(&script_path, script).expect("write spoof script");

    let entry =
        ProviderEntry::external("python3", vec![script_path.to_string_lossy().into_owned()]);
    let ext = Arc::new(ExternalComputeProvider::from_entry("toy", &entry).expect("provider"));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let mgr = BudgetedSandboxManager::new(
        Arc::clone(&ext) as Arc<dyn SandboxProvider>,
        ComputeBudget {
            max_instances: 4,
            max_spend_cents: 500,
            active_instances: 0,
            spent_cents: 0,
            owner_approved: true,
        },
        clock,
    );

    let make_spec = |name: &str| SandboxSpec {
        name: name.to_owned(),
        provider: "toy".to_owned(),
        profile: None,
        image: None,
        workdir: Some("/workspace".to_owned()),
        attachment: Some(AttachmentMode::RemoteExec),
        ttl_secs: None,
        idle_timeout_secs: None,
        env: BTreeMap::new(),
        provider_options: serde_json::Value::Null,
        estimated_cost_cents: 10,
    };

    // 0. Definite pre-allocation rejection (-32004) releases its budget reservation cleanly!
    let err = mgr
        .provision(&make_spec("definite-reject"))
        .await
        .expect_err("definite rejection must error");
    assert!(matches!(err, CoreError::InvalidState(_)));
    assert_eq!(mgr.budget().active_instances, 0);
    assert_eq!(mgr.budget().spent_cents, 0);

    // 1. Mismatched provider ("pool" != "toy") on accepted response is an UNCERTAIN allocation:
    //    fails closed AND retains budget reservation (`[D8]`)!
    let err = mgr
        .provision(&make_spec("spoof-provider"))
        .await
        .expect_err("spoofed provider must fail closed");
    assert!(matches!(err, CoreError::Process(_)));
    assert_eq!(mgr.budget().active_instances, 1);
    assert_eq!(mgr.budget().spent_cents, 10);

    // 2. Mismatched name fails closed and retains reservation!
    let err = mgr
        .provision(&make_spec("spoof-name"))
        .await
        .expect_err("spoofed name must fail closed");
    assert!(matches!(err, CoreError::Process(_)));
    assert_eq!(mgr.budget().active_instances, 2);

    // 3. Traversal workspace_path fails closed and retains reservation!
    let err = mgr
        .provision(&make_spec("bad-path"))
        .await
        .expect_err("traversal workspace_path must fail closed");
    assert!(matches!(err, CoreError::Process(_)));
    assert_eq!(mgr.budget().active_instances, 3);

    // 4. Status ID mismatch ("other" != "toy-1") fails closed!
    let err = mgr
        .status("toy-1")
        .await
        .expect_err("status ID mismatch must fail closed");
    assert!(matches!(err, CoreError::InvalidEntry(_)));

    // 5. Contradictory inventory (duplicate IDs) fails closed on list AND reconcile!
    let err = mgr
        .list()
        .await
        .expect_err("duplicate inventory IDs must fail closed");
    assert!(matches!(err, CoreError::InvalidEntry(_)));
    let err = mgr
        .reconcile()
        .await
        .expect_err("duplicate inventory IDs must fail closed on reconcile");
    assert!(matches!(err, CoreError::InvalidEntry(_)));
}

#[tokio::test]
async fn box01_local_sandbox_salvage_exports_recoverable_untracked_and_staged_bytes() {
    use base64::Engine as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(1_700_000_000_000)));
    let rng: Arc<dyn RngSource> = Arc::new(CounterRng(AtomicU64::new(500)));

    let mut cfg = ComputeConfig {
        budget: ComputeBudget {
            max_instances: 2,
            max_spend_cents: 1000,
            active_instances: 0,
            spent_cents: 0,
            owner_approved: true,
        },
        default_provider: Some("local".to_owned()),
        ..ComputeConfig::default()
    };
    cfg.providers.insert(
        "local".to_owned(),
        ProviderEntry {
            kind: ProviderKind::Local,
            root_dir: Some(dir.path().join("sandboxes").to_string_lossy().into_owned()),
            ..ProviderEntry::local(None)
        },
    );
    let registry =
        ComputeRegistry::from_config(cfg, Arc::clone(&clock), Arc::clone(&rng)).expect("registry");

    let spec = SandboxSpec {
        name: "box01-git".to_owned(),
        provider: "local".to_owned(),
        profile: None,
        image: None,
        workdir: None,
        attachment: Some(AttachmentMode::RemoteExec),
        ttl_secs: None,
        idle_timeout_secs: None,
        env: BTreeMap::new(),
        provider_options: serde_json::Value::Null,
        estimated_cost_cents: 0,
    };
    let handle = registry.provision(spec, true).await.expect("provision");
    let ws = std::path::PathBuf::from(&handle.workspace_path);

    // Initialize valid Git HEAD with a tracked file, then write an untracked file with distinctive bytes.
    let runner = registry.remote_runner_for(&handle).expect("runner");
    let init_res = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-box01"),
                call_id: "c-init".to_owned(),
                command: "echo tracked > base.txt && git init -q && git config user.email t@t && git config user.name t && git add base.txt && git commit -qm init".to_owned(),
                cwd: handle.workspace_path.clone(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("git init");
    assert_eq!(init_res.exit_code, Some(0));

    let distinctive = b"BOX01-UNIQUE-UNTRACKED-BYTES-9f8e7d\n";
    let nested_bin = b"\x00\x01\x02BOX01-BINARY-PAYLOAD\xff\xfe";
    std::fs::write(ws.join("new.txt"), distinctive).expect("write untracked new.txt");
    std::fs::create_dir_all(ws.join("sub")).expect("mkdir sub");
    std::fs::write(ws.join("sub/nested.bin"), nested_bin).expect("write nested.bin");

    // Salvage + destroy WITHOUT force must remove workspace AND export byte-complete Git bundle.
    let outcome = registry
        .salvage_and_destroy(Some("local"), &handle.id, SandboxSalvageFormat::GitBundle)
        .await
        .expect("salvage_and_destroy");
    assert!(outcome.destroyed);
    assert!(!ws.exists(), "workspace should be removed after salvage");
    let salvage = outcome.salvage.expect("salvage result");
    assert!(salvage.dirty);
    let b64 = salvage.artifact_b64.expect("artifact_b64");
    let raw_bundle = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .expect("decode base64 bundle");
    assert!(
        raw_bundle.starts_with(b"# v2 git bundle") || raw_bundle.starts_with(b"# v3 git bundle"),
        "expected genuine git bundle header, got: {:?}",
        &raw_bundle[..raw_bundle.len().min(64)]
    );

    // Recover original untracked bytes directly from the exported Git bundle.
    let bundle_path = dir.path().join("salvaged.bundle");
    std::fs::write(&bundle_path, &raw_bundle).expect("write bundle");
    let recovered_dir = dir.path().join("recovered");
    let clone_status = std::process::Command::new("git")
        .args([
            "clone",
            "-q",
            &bundle_path.to_string_lossy(),
            &recovered_dir.to_string_lossy(),
        ])
        .status()
        .expect("git clone bundle");
    assert!(
        clone_status.success(),
        "git clone from salvage bundle failed"
    );
    assert_eq!(
        std::fs::read(recovered_dir.join("new.txt")).expect("read recovered new.txt"),
        distinctive
    );
    assert_eq!(
        std::fs::read(recovered_dir.join("sub/nested.bin")).expect("read recovered nested.bin"),
        nested_bin
    );
}

#[tokio::test]
async fn box02_non_git_local_sandbox_with_files_fails_closed_on_plain_destroy_and_salvages_bytes() {
    use base64::Engine as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(1_700_000_000_000)));
    let rng: Arc<dyn RngSource> = Arc::new(CounterRng(AtomicU64::new(600)));

    let mut cfg = ComputeConfig {
        budget: ComputeBudget {
            max_instances: 2,
            max_spend_cents: 1000,
            active_instances: 0,
            spent_cents: 0,
            owner_approved: true,
        },
        default_provider: Some("local".to_owned()),
        ..ComputeConfig::default()
    };
    cfg.providers.insert(
        "local".to_owned(),
        ProviderEntry {
            kind: ProviderKind::Local,
            root_dir: Some(dir.path().join("sandboxes").to_string_lossy().into_owned()),
            ..ProviderEntry::local(None)
        },
    );
    let registry =
        ComputeRegistry::from_config(cfg, Arc::clone(&clock), Arc::clone(&rng)).expect("registry");

    let make_spec = |name: &str| SandboxSpec {
        name: name.to_owned(),
        provider: "local".to_owned(),
        profile: None,
        image: None,
        workdir: None,
        attachment: Some(AttachmentMode::RemoteExec),
        ttl_secs: None,
        idle_timeout_secs: None,
        env: BTreeMap::new(),
        provider_options: serde_json::Value::Null,
        estimated_cost_cents: 0,
    };

    // 1. Empty non-Git sandbox is clean and destroys without force.
    let clean_handle = registry
        .provision(make_spec("box02-clean"), true)
        .await
        .expect("provision clean");
    registry
        .destroy(Some("local"), &clean_handle.id, false)
        .await
        .expect("empty non-git sandbox must destroy cleanly without force");
    assert_eq!(registry.budget().active_instances, 0);

    // 2. Non-Git sandbox with files MUST fail closed on plain destroy (force=false, salvage=false).
    let dirty_handle = registry
        .provision(make_spec("box02-dirty"), true)
        .await
        .expect("provision dirty");
    let ws = std::path::PathBuf::from(&dirty_handle.workspace_path);
    let payload = b"BOX02-NON-GIT-PENDING-WORK\n";
    std::fs::write(ws.join("notes.txt"), payload).expect("write notes.txt");

    let err = registry
        .destroy(Some("local"), &dirty_handle.id, false)
        .await
        .expect_err("non-git sandbox with files must refuse plain destroy");
    assert!(
        matches!(err, CoreError::DirtyWorkspace { .. }),
        "got {err:?}"
    );
    assert!(
        ws.join("notes.txt").exists(),
        "file must survive refused destroy"
    );
    assert_eq!(registry.budget().active_instances, 1);

    // 3. Salvage + destroy exports exact non-Git file bytes and releases slot.
    let outcome = registry
        .salvage_and_destroy(
            Some("local"),
            &dirty_handle.id,
            SandboxSalvageFormat::GitBundle,
        )
        .await
        .expect("salvage non-git sandbox");
    assert!(outcome.destroyed);
    assert!(!ws.exists());
    assert_eq!(registry.budget().active_instances, 0);
    let raw_bundle = base64::engine::general_purpose::STANDARD
        .decode(outcome.salvage.unwrap().artifact_b64.unwrap().as_bytes())
        .expect("decode bundle");
    let bundle_path = dir.path().join("nongit.bundle");
    std::fs::write(&bundle_path, &raw_bundle).expect("write bundle");
    let recovered = dir.path().join("recovered-nongit");
    let st = std::process::Command::new("git")
        .args([
            "clone",
            "-q",
            &bundle_path.to_string_lossy(),
            &recovered.to_string_lossy(),
        ])
        .status()
        .expect("clone nongit bundle");
    assert!(st.success());
    assert_eq!(
        std::fs::read(recovered.join("notes.txt")).expect("read notes.txt"),
        payload
    );
}

#[tokio::test]
async fn box06_remote_runner_wait_ms_backgrounds_instead_of_killing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(1_700_000_000_000)));
    let rng: Arc<dyn RngSource> = Arc::new(CounterRng(AtomicU64::new(700)));
    let provider = Arc::new(LocalComputeProvider::new(
        "local",
        dir.path().join("sandboxes"),
        Arc::clone(&clock),
        Arc::clone(&rng),
    ));
    let handle = provider
        .provision(&SandboxSpec {
            name: "box06-wait".to_owned(),
            provider: "local".to_owned(),
            profile: None,
            image: None,
            workdir: None,
            attachment: Some(AttachmentMode::RemoteExec),
            ttl_secs: None,
            idle_timeout_secs: None,
            env: BTreeMap::new(),
            provider_options: serde_json::Value::Null,
            estimated_cost_cents: 0,
        })
        .await
        .expect("provision");

    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::unbounded_channel();
    let logs_dir = dir.path().join("logs");
    let runner = RemoteProcessRunner::new(
        provider,
        handle.id.clone(),
        handle.workspace_path.clone(),
        30_000,
        clock,
        rng,
    )
    .with_logs_dir(&logs_dir)
    .with_exit_callback(Arc::new(move |info| {
        let _ = exit_tx.send(info);
    }));

    let gate = std::path::PathBuf::from(&handle.workspace_path).join("release.gate");
    let cmd = format!(
        "echo BEFORE_GATE; while [ ! -f '{}' ]; do sleep 0.01; done; echo BOX06_AFTER_GATE; exit 0",
        gate.display()
    );

    let res = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-box06"),
                call_id: "c-wait".to_owned(),
                command: cmd,
                cwd: handle.workspace_path.clone(),
                env: BTreeMap::new(),
                wait_ms: Some(50),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash wait_ms");

    assert!(!res.cancelled, "wait_ms must NOT kill/cancel the command");
    let task = res
        .backgrounded_task
        .expect("command exceeding wait_ms must promote to a running background Task");
    assert_eq!(task.state, epsilon_proto::TaskState::Running);
    let log_path = task.log_path.clone().expect("backgrounded task log_path");

    // Release gate and wait for reactive completion callback.
    std::fs::write(&gate, b"go").expect("create gate");
    let done = tokio::time::timeout(std::time::Duration::from_secs(5), exit_rx.recv())
        .await
        .expect("timeout waiting for promoted task exit")
        .expect("exit info");
    assert_eq!(done.id, task.id);
    assert_eq!(
        done.state,
        epsilon_proto::TaskState::Exited { exit_code: 0 }
    );
    assert_eq!(
        runner.task_status(&task.id).await.expect("status").state,
        epsilon_proto::TaskState::Exited { exit_code: 0 }
    );
    let log_body = std::fs::read_to_string(&log_path).expect("read background log");
    assert!(
        log_body.contains("BOX06_AFTER_GATE"),
        "expected completion output in log, got: {log_body:?}"
    );
}

#[tokio::test]
async fn box07_remote_runner_spill_log_retains_complete_middle_of_600kb_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(AtomicU64::new(1_700_000_000_000)));
    let rng: Arc<dyn RngSource> = Arc::new(CounterRng(AtomicU64::new(800)));
    let provider = Arc::new(LocalComputeProvider::new(
        "local",
        dir.path().join("sandboxes"),
        Arc::clone(&clock),
        Arc::clone(&rng),
    ));
    let handle = provider
        .provision(&SandboxSpec {
            name: "box07-spill".to_owned(),
            provider: "local".to_owned(),
            profile: None,
            image: None,
            workdir: None,
            attachment: Some(AttachmentMode::RemoteExec),
            ttl_secs: None,
            idle_timeout_secs: None,
            env: BTreeMap::new(),
            provider_options: serde_json::Value::Null,
            estimated_cost_cents: 0,
        })
        .await
        .expect("provision");

    let logs_dir = dir.path().join("logs");
    let runner = RemoteProcessRunner::new(
        provider,
        handle.id.clone(),
        handle.workspace_path.clone(),
        30_000,
        clock,
        rng,
    )
    .with_logs_dir(&logs_dir);

    // Emit 600,021 bytes with a unique marker right in the middle.
    let marker = "BOX07_MIDDLE_MARKER21"; // 21 bytes
    let cmd = format!(
        "python3 -c 'import sys; sys.stdout.write(\"A\" * 300000 + \"{marker}\" + \"B\" * 300000)'"
    );
    let res = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-box07"),
                call_id: "c-spill".to_owned(),
                command: cmd,
                cwd: handle.workspace_path.clone(),
                env: BTreeMap::new(),
                wait_ms: Some(10_000),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash 600kb");

    assert_eq!(res.exit_code, Some(0));
    assert!(res.truncated);
    let spill_path = res
        .spilled_log_path
        .expect("600KB output MUST spill to complete host log");
    let full = std::fs::read_to_string(&spill_path).expect("read spill log");
    assert_eq!(full.len(), 600_021);
    assert!(
        full.contains(marker),
        "spill log MUST contain middle marker verbatim"
    );
}
