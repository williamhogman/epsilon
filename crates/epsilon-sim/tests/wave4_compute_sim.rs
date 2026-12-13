//! Deterministic simulation tests for Wave 4b (`ADR 0018`, `[D8]`, `[D50]`, `[D60]`, `PR-01`, `PR-08`):
//! 1. Fail-closed owner approval gate (`owner_approved == false`) with 0 provider calls.
//! 2. `max_instances` cap enforcement and `max_spend_cents` / `u64` overflow protection.
//! 3. Provider failure (`fail_next_provision`) clean budget rollback and retry recovery.
//! 4. `destroy` freeing instance slots without refunding `spent_cents`, underflow safety,
//!    destroy-failure safety, and double-destroy protection.
//! 5. Strict `VmSpec` validation and `build_nixos_anywhere_bootstrap_plan` safe argv generation
//!    rejecting flag injection, control characters, whitespace, and `/nix/store` secret paths.
//! 6. Concurrent reservation safety and `PR-01` double-run seeded determinism.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    BudgetedComputeManager, ComputeProvider, CoreError, CoreResult,
    build_nixos_anywhere_bootstrap_plan,
};
use epsilon_proto::{BootstrapCommandPlan, ComputeBudget, VmHandle, VmSpec, VmState};
use epsilon_sim::{FakeComputeProvider, SeededRng, VirtualClock};

fn sample_spec(name: &str, cost_cents: u64) -> VmSpec {
    VmSpec {
        name: name.to_owned(),
        provider: "gcp".to_owned(),
        machine_type: "e2-standard-4".to_owned(),
        region: "us-central1-a".to_owned(),
        nix_flake_ref: "/home/operator/infra#epsilon-vm".to_owned(),
        ssh_user: "nixos".to_owned(),
        ssh_key_path: "/home/operator/.ssh/id_ed25519".to_owned(),
        join_cert_runtime_path: "/var/lib/epsilon/join-cert.json".to_owned(),
        estimated_cost_cents: cost_cents,
        enable_gcp_oslogin: true,
    }
}

fn approved_budget(max_instances: u32, max_spend_cents: u64) -> ComputeBudget {
    ComputeBudget {
        max_instances,
        max_spend_cents,
        active_instances: 0,
        spent_cents: 0,
        owner_approved: true,
    }
}

#[tokio::test]
async fn unapproved_budget_fails_closed_with_zero_provider_calls() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(42));
    let provider = Arc::new(FakeComputeProvider::with_provider_name(
        "gcp",
        clock.clone(),
        rng,
    ));

    // Default ComputeBudget has owner_approved == false.
    let budget = ComputeBudget {
        max_instances: 2,
        max_spend_cents: 1_000,
        ..ComputeBudget::default()
    };
    assert!(!budget.owner_approved);

    let manager = BudgetedComputeManager::new(provider.clone(), budget, clock);
    let err = manager
        .provision(&sample_spec("worker-01", 100))
        .await
        .expect_err("unapproved provision must fail closed");

    match err {
        CoreError::InvalidState(msg) => {
            assert_eq!(
                msg,
                "owner approval required for external compute spend ([D8])"
            );
        }
        other => panic!("expected InvalidState error, got {other:?}"),
    }
    assert_eq!(provider.provision_calls(), 0);
    assert_eq!(manager.budget().active_instances, 0);
    assert_eq!(manager.budget().spent_cents, 0);
}

#[tokio::test]
async fn max_instances_cap_enforced_fail_closed() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(7));
    let provider = Arc::new(FakeComputeProvider::with_provider_name(
        "gcp",
        clock.clone(),
        rng,
    ));
    let manager =
        BudgetedComputeManager::new(provider.clone(), approved_budget(2, 1_000), clock.clone());

    let vm1 = manager
        .provision(&sample_spec("worker-01", 100))
        .await
        .expect("vm1 provisions");
    clock.advance(1_000);
    let vm2 = manager
        .provision(&sample_spec("worker-02", 150))
        .await
        .expect("vm2 provisions");

    assert_ne!(vm1.id, vm2.id);
    assert_eq!(provider.provision_calls(), 2);
    assert_eq!(manager.budget().active_instances, 2);
    assert_eq!(manager.budget().spent_cents, 250);

    // Third instance must fail closed before reaching provider.
    let err = manager
        .provision(&sample_spec("worker-03", 50))
        .await
        .expect_err("instance cap must fail closed");
    assert!(matches!(err, CoreError::InvalidState(_)));
    assert_eq!(provider.provision_calls(), 2);
    assert_eq!(manager.budget().active_instances, 2);
    assert_eq!(manager.budget().spent_cents, 250);
}

#[tokio::test]
async fn max_spend_cap_and_u64_overflow_fail_closed() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(99));
    let provider = Arc::new(FakeComputeProvider::new(clock.clone(), rng));
    let manager =
        BudgetedComputeManager::new(provider.clone(), approved_budget(5, 500), clock.clone());

    manager
        .provision(&sample_spec("worker-01", 300))
        .await
        .expect("first provision fits spend cap");
    assert_eq!(manager.budget().spent_cents, 300);

    // Exceeds cap (300 + 201 = 501 > 500).
    let err = manager
        .provision(&sample_spec("worker-02", 201))
        .await
        .expect_err("exceeding max_spend_cents must fail closed");
    assert!(matches!(err, CoreError::InvalidState(_)));
    assert_eq!(provider.provision_calls(), 1);
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 300);

    // Exact remaining budget (300 + 200 == 500) succeeds.
    manager
        .provision(&sample_spec("worker-02", 200))
        .await
        .expect("exact budget boundary succeeds");
    assert_eq!(provider.provision_calls(), 2);
    assert_eq!(manager.budget().spent_cents, 500);

    // u64 arithmetic overflow must fail closed even with max_spend_cents == u64::MAX.
    let overflow_budget = ComputeBudget {
        max_instances: 5,
        max_spend_cents: u64::MAX,
        active_instances: 0,
        spent_cents: u64::MAX - 10,
        owner_approved: true,
    };
    let overflow_provider = Arc::new(FakeComputeProvider::new(
        clock.clone(),
        Arc::new(SeededRng::new(100)),
    ));
    let overflow_manager =
        BudgetedComputeManager::new(overflow_provider.clone(), overflow_budget, clock);

    let err = overflow_manager
        .provision(&sample_spec("worker-overflow", 25))
        .await
        .expect_err("u64 overflow must fail closed");
    assert!(matches!(err, CoreError::InvalidState(_)));
    assert_eq!(overflow_provider.provision_calls(), 0);
    assert_eq!(overflow_manager.budget().active_instances, 0);
    assert_eq!(overflow_manager.budget().spent_cents, u64::MAX - 10);
}

#[tokio::test]
async fn provider_failure_rolls_back_budget_cleanly() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(1234));
    let provider = Arc::new(FakeComputeProvider::with_provider_name(
        "gcp",
        clock.clone(),
        rng,
    ));
    let manager =
        BudgetedComputeManager::new(provider.clone(), approved_budget(1, 200), clock.clone());

    provider.fail_next_provision(true);
    let err = manager
        .provision(&sample_spec("worker-flaky", 200))
        .await
        .expect_err("injected provider failure must surface");
    assert!(matches!(err, CoreError::Process(_)));
    assert_eq!(provider.provision_calls(), 1);
    assert_eq!(manager.budget().active_instances, 0);
    assert_eq!(manager.budget().spent_cents, 0);

    // Retry immediately succeeds within the same 1-instance, 200-cent budget.
    clock.advance(500);
    let handle = manager
        .provision(&sample_spec("worker-flaky", 200))
        .await
        .expect("retry after rollback must succeed");
    assert_eq!(handle.state, VmState::Running);
    assert_eq!(handle.created_at_ms, 1_700_000_000_500);
    assert_eq!(provider.provision_calls(), 2);
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 200);
}

#[tokio::test]
async fn destroy_frees_instance_slot_without_refunding_spend_and_prevents_underflow() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(55));
    let provider = Arc::new(FakeComputeProvider::with_provider_name(
        "gcp",
        clock.clone(),
        rng,
    ));
    let manager =
        BudgetedComputeManager::new(provider.clone(), approved_budget(1, 350), clock.clone());

    let vm1 = manager
        .provision(&sample_spec("worker-01", 200))
        .await
        .expect("vm1 provisions");
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 200);

    // Destroy failure must NOT release the instance slot.
    provider.fail_next_destroy(true);
    let err = manager
        .destroy(&vm1.id)
        .await
        .expect_err("injected destroy failure must surface");
    assert!(matches!(err, CoreError::Process(_)));
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 200);

    // Successful destroy frees the slot, never refunds spent_cents.
    manager.destroy(&vm1.id).await.expect("destroy succeeds");
    assert_eq!(manager.budget().active_instances, 0);
    assert_eq!(manager.budget().spent_cents, 200);
    assert_eq!(
        manager.status(&vm1.id).await.expect("status").state,
        VmState::Destroyed
    );

    // Second destroy on FakeComputeProvider fails closed.
    assert!(manager.destroy(&vm1.id).await.is_err());
    assert_eq!(manager.budget().active_instances, 0);

    // New VM can reuse the freed instance slot if remaining spend suffices (200 + 150 == 350).
    let vm2 = manager
        .provision(&sample_spec("worker-02", 150))
        .await
        .expect("new VM fits remaining spend and freed slot");
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 350);

    // After destroying vm2, spend is exhausted (350/350), so another paid VM fails closed.
    manager.destroy(&vm2.id).await.expect("destroy vm2");
    assert_eq!(manager.budget().active_instances, 0);
    assert_eq!(manager.budget().spent_cents, 350);
    assert!(
        manager
            .provision(&sample_spec("worker-03", 1))
            .await
            .is_err()
    );
}

struct IdempotentDestroyProvider {
    next_id: AtomicU64,
}

#[async_trait]
impl ComputeProvider for IdempotentDestroyProvider {
    fn provider_name(&self) -> &str {
        "idempotent"
    }

    async fn provision(&self, spec: &VmSpec) -> CoreResult<VmHandle> {
        let seq = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(VmHandle {
            id: format!("vm-{seq}"),
            name: spec.name.clone(),
            provider: spec.provider.clone(),
            address: format!("203.0.113.{seq}"),
            state: VmState::Running,
            estimated_cost_cents: spec.estimated_cost_cents,
            created_at_ms: 1_000 * seq,
        })
    }

    async fn status(&self, id: &str) -> CoreResult<VmHandle> {
        Err(CoreError::NotFound(id.to_owned()))
    }

    async fn destroy(&self, _id: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn list(&self) -> CoreResult<Vec<VmHandle>> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn idempotent_provider_double_destroy_cannot_corrupt_active_instance_count() {
    let clock = Arc::new(VirtualClock::new(1_000));
    let provider = Arc::new(IdempotentDestroyProvider {
        next_id: AtomicU64::new(0),
    });
    let manager = BudgetedComputeManager::new(provider, approved_budget(2, 1_000), clock);

    let vm1 = manager
        .provision(&sample_spec("worker-01", 100))
        .await
        .expect("vm1");
    let _vm2 = manager
        .provision(&sample_spec("worker-02", 100))
        .await
        .expect("vm2");
    assert_eq!(manager.budget().active_instances, 2);

    manager.destroy(&vm1.id).await.expect("first destroy");
    assert_eq!(manager.budget().active_instances, 1);

    // Second destroy on the same ID must NOT decrement vm2's active slot.
    manager
        .destroy(&vm1.id)
        .await
        .expect("idempotent second destroy");
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 200);
}

#[tokio::test]
async fn unknown_destroy_against_idempotent_provider_cannot_bypass_max_instances() {
    let clock = Arc::new(VirtualClock::new(2_000));
    let provider = Arc::new(IdempotentDestroyProvider {
        next_id: AtomicU64::new(0),
    });
    let manager = BudgetedComputeManager::new(provider, approved_budget(1, 1_000), clock);

    let vm1 = manager
        .provision(&sample_spec("worker-01", 100))
        .await
        .expect("vm1");
    assert_eq!(manager.budget().active_instances, 1);

    // Destroying an unknown ID on an idempotent provider must NOT release vm1's slot.
    manager
        .destroy("unknown-1")
        .await
        .expect("idempotent provider returns Ok for unknown id");
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 100);

    // With max_instances == 1, a 2nd provision must still be refused fail-closed.
    let err = manager
        .provision(&sample_spec("worker-02", 100))
        .await
        .expect_err("max_instances == 1 must still reject 2nd provision");
    assert!(matches!(err, CoreError::InvalidState(_)));
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 100);

    // Destroying the real active VM releases the slot.
    manager.destroy(&vm1.id).await.expect("destroy vm1");
    assert_eq!(manager.budget().active_instances, 0);
}

#[tokio::test]
async fn preexisting_untracked_instances_destroy_at_most_initial_count() {
    let clock = Arc::new(VirtualClock::new(2_500));
    let provider = Arc::new(IdempotentDestroyProvider {
        next_id: AtomicU64::new(0),
    });
    let initial = ComputeBudget {
        max_instances: 2,
        max_spend_cents: 1_000,
        active_instances: 1,
        spent_cents: 100,
        owner_approved: true,
    };
    let manager = BudgetedComputeManager::new(provider, initial, clock);

    let vm1 = manager
        .provision(&sample_spec("worker-01", 100))
        .await
        .expect("vm1 occupies second slot");
    assert_eq!(manager.budget().active_instances, 2);

    // First destroy of a preexisting untracked VM consumes the 1 preexisting slot.
    manager
        .destroy("legacy-vm-1")
        .await
        .expect("destroy preexisting vm");
    assert_eq!(manager.budget().active_instances, 1);

    // Repeating legacy-vm-1 or passing another unknown ID must NOT decrement vm1's slot.
    manager
        .destroy("legacy-vm-1")
        .await
        .expect("repeat destroy legacy vm");
    manager
        .destroy("unknown-99")
        .await
        .expect("unknown destroy after preexisting exhausted");
    assert_eq!(manager.budget().active_instances, 1);

    manager.destroy(&vm1.id).await.expect("destroy vm1");
    assert_eq!(manager.budget().active_instances, 0);
}

struct PanickingOnceProvider {
    should_panic: AtomicBool,
    next_id: AtomicU64,
}

#[async_trait]
impl ComputeProvider for PanickingOnceProvider {
    fn provider_name(&self) -> &str {
        "panicking"
    }

    async fn provision(&self, spec: &VmSpec) -> CoreResult<VmHandle> {
        if self.should_panic.swap(false, Ordering::SeqCst) {
            panic!("simulated provider panic during provision");
        }
        let seq = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(VmHandle {
            id: format!("recovered-vm-{seq}"),
            name: spec.name.clone(),
            provider: spec.provider.clone(),
            address: format!("203.0.113.{seq}"),
            state: VmState::Running,
            estimated_cost_cents: spec.estimated_cost_cents,
            created_at_ms: 3_000 * seq,
        })
    }

    async fn status(&self, id: &str) -> CoreResult<VmHandle> {
        Err(CoreError::NotFound(id.to_owned()))
    }

    async fn destroy(&self, _id: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn list(&self) -> CoreResult<Vec<VmHandle>> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn panicking_provider_rolls_back_budget_reservation_via_raii_guard() {
    let clock = Arc::new(VirtualClock::new(3_000));
    let provider = Arc::new(PanickingOnceProvider {
        should_panic: AtomicBool::new(true),
        next_id: AtomicU64::new(0),
    });
    let manager = Arc::new(BudgetedComputeManager::new(
        provider,
        approved_budget(1, 200),
        clock,
    ));

    let mgr_for_task = manager.clone();
    let join_err = tokio::spawn(async move {
        let _ = mgr_for_task
            .provision(&sample_spec("worker-panic", 200))
            .await;
    })
    .await
    .expect_err("panicking provider must unwind spawned task");
    assert!(join_err.is_panic());

    // RAII Drop guard must have rolled back both active_instances and spent_cents.
    assert_eq!(manager.budget().active_instances, 0);
    assert_eq!(manager.budget().spent_cents, 0);

    // Subsequent provision within the same 1-instance / 200-cent budget must succeed.
    let vm = manager
        .provision(&sample_spec("worker-recovered", 200))
        .await
        .expect("subsequent provision succeeds after panic rollback");
    assert_eq!(vm.id, "recovered-vm-1");
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 200);
}

struct PendingProvisionProvider {
    started: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl ComputeProvider for PendingProvisionProvider {
    fn provider_name(&self) -> &str {
        "pending"
    }

    async fn provision(&self, _spec: &VmSpec) -> CoreResult<VmHandle> {
        self.started.notify_one();
        std::future::pending::<CoreResult<VmHandle>>().await
    }

    async fn status(&self, id: &str) -> CoreResult<VmHandle> {
        Err(CoreError::NotFound(id.to_owned()))
    }

    async fn destroy(&self, _id: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn list(&self) -> CoreResult<Vec<VmHandle>> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn cancelled_provision_retains_reservation_fail_closed() {
    let clock = Arc::new(VirtualClock::new(4_000));
    let started = Arc::new(tokio::sync::Notify::new());
    let provider = Arc::new(PendingProvisionProvider {
        started: started.clone(),
    });
    let manager = Arc::new(BudgetedComputeManager::new(
        provider,
        approved_budget(1, 300),
        clock,
    ));

    let mgr_for_task = manager.clone();
    let handle = tokio::spawn(async move {
        let _ = mgr_for_task
            .provision(&sample_spec("worker-cancel", 150))
            .await;
    });

    started.notified().await;
    handle.abort();
    let join_err = handle.await.expect_err("aborted task returns JoinError");
    assert!(join_err.is_cancelled());

    // Normal async cancellation must NOT refund reservation (in-flight cloud VM may exist).
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 150);
}

#[tokio::test]
async fn invalid_vm_spec_fails_closed_before_provider_and_bootstrap_plan_rejects_injections() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(77));
    let provider = Arc::new(FakeComputeProvider::with_provider_name(
        "gcp",
        clock.clone(),
        rng,
    ));
    let manager = BudgetedComputeManager::new(provider.clone(), approved_budget(3, 1_000), clock);

    // Valid plan builds exact shell-free argv arrays.
    let valid = sample_spec("worker-vm-01", 100);
    let plan = build_nixos_anywhere_bootstrap_plan(&valid, "203.0.113.42", "/tmp/epsilon-extra")
        .expect("valid bootstrap plan");
    assert_eq!(plan.argv.len(), 2);
    assert_eq!(
        plan.argv[0],
        vec![
            "gcloud",
            "compute",
            "instances",
            "create",
            "worker-vm-01",
            "--zone",
            "us-central1-a",
            "--machine-type",
            "e2-standard-4",
            "--metadata=enable-oslogin=TRUE",
        ]
    );
    assert_eq!(
        plan.argv[1],
        vec![
            "nixos-anywhere",
            "--flake",
            "/home/operator/infra#epsilon-vm",
            "--build-on",
            "remote",
            "--extra-files",
            "/tmp/epsilon-extra",
            "--ssh-option",
            "BatchMode=yes",
            "--ssh-option",
            "IdentitiesOnly=yes",
            "-i",
            "/home/operator/.ssh/id_ed25519",
            "nixos@203.0.113.42",
        ]
    );
    assert_eq!(
        plan.extra_files_rel_paths
            .get("join_cert")
            .map(String::as_str),
        Some("var/lib/epsilon/join-cert.json")
    );

    // Bad specs rejected by both BudgetedComputeManager::provision (0 provider calls) and planner.
    let mut bad_specs = Vec::new();

    let mut flag_name = valid.clone();
    flag_name.name = "-oProxyCommand=id".to_owned();
    bad_specs.push(flag_name);

    let mut space_machine = valid.clone();
    space_machine.machine_type = "e2-standard-4 --evil".to_owned();
    bad_specs.push(space_machine);

    let mut newline_region = valid.clone();
    newline_region.region = "us-central1-a\n--metadata=evil".to_owned();
    bad_specs.push(newline_region);

    let mut ctrl_user = valid.clone();
    ctrl_user.ssh_user = "nixos\0root".to_owned();
    bad_specs.push(ctrl_user);

    let mut flag_flake = valid.clone();
    flag_flake.nix_flake_ref = "--build-on=local".to_owned();
    bad_specs.push(flag_flake);

    for bad_flake_ref in ["/home/operator/../../etc#vm", "path:/tmp/../etc#vm"] {
        let mut traversal_flake = valid.clone();
        traversal_flake.nix_flake_ref = bad_flake_ref.to_owned();
        bad_specs.push(traversal_flake);
    }

    for bad_path in [
        "/nix/store/abc123-secret-key",
        "/NIX/STORE/abc123-secret-key",
        "//nix/store/abc123-secret-key",
        "/nix/./store/abc123-secret-key",
        "/tmp/../nix/store/abc123-secret-key",
        "-i/etc/shadow",
        "/home/operator/.ssh/id\nid",
        "/home/operator/.ssh/id key",
    ] {
        let mut bad_key = valid.clone();
        bad_key.ssh_key_path = bad_path.to_owned();
        bad_specs.push(bad_key);

        let mut bad_cert = valid.clone();
        bad_cert.join_cert_runtime_path = bad_path.to_owned();
        bad_specs.push(bad_cert);
    }

    for spec in &bad_specs {
        assert!(
            manager.provision(spec).await.is_err(),
            "manager must reject invalid spec: {spec:?}"
        );
        assert!(
            build_nixos_anywhere_bootstrap_plan(spec, "203.0.113.42", "/tmp/epsilon-extra")
                .is_err(),
            "planner must reject invalid spec: {spec:?}"
        );
    }

    assert_eq!(provider.provision_calls(), 0);
    assert_eq!(manager.budget().active_instances, 0);
    assert_eq!(manager.budget().spent_cents, 0);

    // Reject target_host and extra_files_dir injections (including non-IPv6 colon hosts).
    for bad_host in [
        "",
        "-oProxyCommand=id",
        "203.0.113.1\n-oEvil=1",
        "user@203.0.113.1",
        "host with space",
        "host;id",
        "203.0.113.10:2222",
        "example.com:evil",
        "a:::::",
        "[::1]",
    ] {
        assert!(
            build_nixos_anywhere_bootstrap_plan(&valid, bad_host, "/tmp/epsilon-extra").is_err(),
            "planner must reject target_host '{bad_host}'"
        );
    }

    for bad_dir in [
        "",
        "/",
        "-extra",
        "/nix/store/extra",
        "/tmp/../nix/store/extra",
        "/tmp/extra\nline",
        "/tmp/extra dir",
    ] {
        assert!(
            build_nixos_anywhere_bootstrap_plan(&valid, "203.0.113.42", bad_dir).is_err(),
            "planner must reject extra_files_dir '{bad_dir}'"
        );
    }

    // Valid bare IPv6 target_host addresses remain accepted.
    for valid_ipv6 in ["::1", "2001:db8::1"] {
        let ipv6_plan =
            build_nixos_anywhere_bootstrap_plan(&valid, valid_ipv6, "/tmp/epsilon-extra")
                .expect("valid bare IPv6 target_host must succeed");
        assert_eq!(
            ipv6_plan.argv[1].last().map(String::as_str),
            Some(format!("nixos@{valid_ipv6}").as_str())
        );
    }
}

#[tokio::test]
async fn concurrent_provisions_cannot_race_past_budget_caps() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(314));
    let provider = Arc::new(FakeComputeProvider::with_provider_name(
        "gcp",
        clock.clone(),
        rng,
    ));
    let manager = Arc::new(BudgetedComputeManager::new(
        provider.clone(),
        approved_budget(1, 500),
        clock,
    ));

    let spec_a = sample_spec("worker-a", 250);
    let spec_b = sample_spec("worker-b", 250);
    let spec_c = sample_spec("worker-c", 250);
    let (r1, r2, r3) = tokio::join!(
        manager.provision(&spec_a),
        manager.provision(&spec_b),
        manager.provision(&spec_c),
    );

    let ok_count = [r1.is_ok(), r2.is_ok(), r3.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(ok_count, 1);
    assert_eq!(provider.provision_calls(), 1);
    assert_eq!(manager.budget().active_instances, 1);
    assert_eq!(manager.budget().spent_cents, 250);
}

#[derive(Debug, PartialEq, Eq)]
struct DeterminismSnapshot {
    handles: Vec<VmHandle>,
    plans: Vec<BootstrapCommandPlan>,
    final_list: Vec<VmHandle>,
    final_budget: ComputeBudget,
    last_updated_ms: u64,
}

async fn run_deterministic_compute_scenario(seed: u64) -> DeterminismSnapshot {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(seed));
    let provider = Arc::new(FakeComputeProvider::with_provider_name(
        "gcp",
        clock.clone(),
        rng,
    ));
    let manager =
        BudgetedComputeManager::new(provider.clone(), approved_budget(2, 600), clock.clone());

    let spec1 = sample_spec("worker-01", 200);
    let spec2 = sample_spec("worker-02", 180);
    let mut spec3 = sample_spec("worker-03", 150);
    spec3.provider = "hetzner".to_owned();
    spec3.enable_gcp_oslogin = false;

    // 1. Provision first VM and plan its bootstrap.
    let vm1 = manager.provision(&spec1).await.expect("vm1");
    let plan1 =
        build_nixos_anywhere_bootstrap_plan(&spec1, &vm1.address, "/tmp/extra-1").expect("plan1");

    // 2. Inject failure on next provision -> rolls back cleanly.
    clock.advance(2_500);
    provider.fail_next_provision(true);
    assert!(manager.provision(&spec2).await.is_err());

    // 3. Retry second VM.
    clock.advance(500);
    let vm2 = manager.provision(&spec2).await.expect("vm2");
    let plan2 =
        build_nixos_anywhere_bootstrap_plan(&spec2, &vm2.address, "/tmp/extra-2").expect("plan2");

    // 4. Destroy first VM, freeing slot without refunding spend.
    clock.advance(10_000);
    manager.destroy(&vm1.id).await.expect("destroy vm1");

    // 5. Provision third VM into freed slot.
    clock.advance(1_000);
    let vm3 = manager.provision(&spec3).await.expect("vm3");
    let plan3 =
        build_nixos_anywhere_bootstrap_plan(&spec3, &vm3.address, "/tmp/extra-3").expect("plan3");

    let final_list = manager.list().await.expect("list");
    DeterminismSnapshot {
        handles: vec![vm1, vm2, vm3],
        plans: vec![plan1, plan2, plan3],
        final_list,
        final_budget: manager.budget(),
        last_updated_ms: manager.last_updated_ms(),
    }
}

#[tokio::test]
async fn pr01_double_run_compute_simulation_is_byte_identical() {
    let run_a = run_deterministic_compute_scenario(0x5EED_C0DE_u64).await;
    let run_b = run_deterministic_compute_scenario(0x5EED_C0DE_u64).await;
    assert_eq!(run_a, run_b);

    let json_a = serde_json::to_string(&(&run_a.handles, &run_a.plans, &run_a.final_budget))
        .expect("serialize run_a");
    let json_b = serde_json::to_string(&(&run_b.handles, &run_b.plans, &run_b.final_budget))
        .expect("serialize run_b");
    assert_eq!(json_a, json_b);

    assert_eq!(run_a.final_budget.active_instances, 2);
    assert_eq!(run_a.final_budget.spent_cents, 530);
    assert_eq!(run_a.plans[0].argv.len(), 2);
    assert_eq!(run_a.plans[2].argv.len(), 1);
}
