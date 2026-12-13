use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Fail-closed compute spend and instance cap budget (`[D8]`, `[D50]`, ADR 0018).
///
/// `owner_approved` defaults to `false` so external compute spend always fails closed
/// until explicitly authorized by the owner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeBudget {
    pub max_instances: u32,
    pub max_spend_cents: u64,
    #[serde(default)]
    pub active_instances: u32,
    #[serde(default)]
    pub spent_cents: u64,
    #[serde(default)]
    pub owner_approved: bool,
}

/// Lifecycle state of a compute VM instance managed behind `ComputeProvider` (`[D50]`, ADR 0018).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Provisioning,
    Running,
    Stopped,
    Destroyed,
    Failed,
}

/// Declarative specification for provisioning and bootstrapping a single VM (`[D50]`, `[D60]`, ADR 0018).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSpec {
    pub name: String,
    pub provider: String,
    pub machine_type: String,
    pub region: String,
    pub nix_flake_ref: String,
    pub ssh_user: String,
    pub ssh_key_path: String,
    pub join_cert_runtime_path: String,
    pub estimated_cost_cents: u64,
    #[serde(default)]
    pub enable_gcp_oslogin: bool,
}

/// Handle returned by a `ComputeProvider` identifying a provisioned VM instance (`[D50]`, ADR 0018).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHandle {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub address: String,
    pub state: VmState,
    pub estimated_cost_cents: u64,
    pub created_at_ms: u64,
}

/// Pure, shell-free argv bootstrap plan produced for `nixos-anywhere` and optional GCP OS Login
/// (`[D60]`, ADR 0018).
///
/// `argv` holds ordered executable argument vectors (never shell command strings).
/// `extra_files_rel_paths` maps logical staged secret roles (such as `"join_cert"`) to their
/// deterministic relative destination paths inside `--extra-files` (outside `/nix/store`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapCommandPlan {
    pub argv: Vec<Vec<String>>,
    #[serde(default)]
    pub extra_files_rel_paths: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_budget_defaults_fail_closed_for_owner_approval() {
        let default_budget = ComputeBudget::default();
        assert!(!default_budget.owner_approved);
        assert_eq!(default_budget.max_instances, 0);
        assert_eq!(default_budget.max_spend_cents, 0);
        assert_eq!(default_budget.active_instances, 0);
        assert_eq!(default_budget.spent_cents, 0);

        // Deserializing JSON without `owner_approved` also fails closed (`false`).
        let parsed: ComputeBudget =
            serde_json::from_str(r#"{"max_instances":1,"max_spend_cents":500}"#)
                .expect("deserialize ComputeBudget");
        assert!(!parsed.owner_approved);
        assert_eq!(parsed.active_instances, 0);
        assert_eq!(parsed.spent_cents, 0);
    }

    #[test]
    fn compute_protocol_types_round_trip_deterministically() {
        let spec = VmSpec {
            name: "worker-vm-01".to_owned(),
            provider: "gcp".to_owned(),
            machine_type: "e2-standard-4".to_owned(),
            region: "us-central1-a".to_owned(),
            nix_flake_ref: "/home/operator/infra#epsilon-vm".to_owned(),
            ssh_user: "nixos".to_owned(),
            ssh_key_path: "/home/operator/.ssh/id_ed25519".to_owned(),
            join_cert_runtime_path: "/var/lib/epsilon/join-cert.json".to_owned(),
            estimated_cost_cents: 250,
            enable_gcp_oslogin: true,
        };
        let encoded = serde_json::to_string(&spec).expect("serialize VmSpec");
        let decoded: VmSpec = serde_json::from_str(&encoded).expect("deserialize VmSpec");
        assert_eq!(decoded, spec);

        let handle = VmHandle {
            id: "vm-0001".to_owned(),
            name: spec.name.clone(),
            provider: spec.provider.clone(),
            address: "203.0.113.10".to_owned(),
            state: VmState::Running,
            estimated_cost_cents: 250,
            created_at_ms: 1_700_000_000_000,
        };
        let encoded_handle = serde_json::to_string(&handle).expect("serialize VmHandle");
        assert!(encoded_handle.contains("\"running\""));
        let decoded_handle: VmHandle =
            serde_json::from_str(&encoded_handle).expect("deserialize VmHandle");
        assert_eq!(decoded_handle, handle);

        let mut extra = BTreeMap::new();
        extra.insert(
            "join_cert".to_owned(),
            "var/lib/epsilon/join-cert.json".to_owned(),
        );
        let plan = BootstrapCommandPlan {
            argv: vec![vec!["nixos-anywhere".to_owned(), "--flake".to_owned()]],
            extra_files_rel_paths: extra,
        };
        let encoded_plan = serde_json::to_string(&plan).expect("serialize BootstrapCommandPlan");
        let decoded_plan: BootstrapCommandPlan =
            serde_json::from_str(&encoded_plan).expect("deserialize BootstrapCommandPlan");
        assert_eq!(decoded_plan, plan);
    }
}
