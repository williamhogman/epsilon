//! Fail-closed `epsilon policy` and `epsilon inbox` CLI subcommands (`[D68]`, `[D70]`, `PR-08`,
//! ADR 0019):
//! - `epsilon policy show [--json]`
//! - `epsilon policy set [--dev-server <off|ask|auto>] [--ephemeral-vm <off|ask>] [--project <SLUG> <off|ask|auto>] [--peer <PEER_ID> <off|ask|auto>] [--max-ttl <DURATION>] [--max-workers <N>] [--json]`
//! - `epsilon inbox list [--all] [--json]`
//! - `epsilon inbox approve <APPROVAL_ID> [--for-swarm] [--json]`
//! - `epsilon inbox deny <APPROVAL_ID> [--reason <TEXT>] [--json]`

use clap::{Args, Subcommand, ValueEnum};
use epsilon_proto::{ApprovalRecord, InboundPolicyConfig, InboundPolicyMode, PeerId, ProjectSlug};
use serde_json::{Map, Value, json};

use crate::commands::{CliError, CliResult, connect_rpc, parse_duration_ms, print_json};
use crate::connect::DaemonEndpoints;

// -----------------------------------------------------------------------------
// `epsilon policy` CLI Argument Types
// -----------------------------------------------------------------------------

#[derive(Debug, Args)]
pub struct PolicyArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: PolicyCommands,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommands {
    /// Show this node's local-only inbound execution policy (`policy.get`).
    Show,
    /// Update this node's local-only inbound execution policy (`policy.set`).
    Set(PolicySetArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliInboundPolicyMode {
    Off,
    Ask,
    Auto,
}

impl From<CliInboundPolicyMode> for InboundPolicyMode {
    fn from(mode: CliInboundPolicyMode) -> Self {
        match mode {
            CliInboundPolicyMode::Off => Self::Off,
            CliInboundPolicyMode::Ask => Self::Ask,
            CliInboundPolicyMode::Auto => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliEphemeralPolicyMode {
    Off,
    Ask,
}

impl From<CliEphemeralPolicyMode> for InboundPolicyMode {
    fn from(mode: CliEphemeralPolicyMode) -> Self {
        match mode {
            CliEphemeralPolicyMode::Off => Self::Off,
            CliEphemeralPolicyMode::Ask => Self::Ask,
        }
    }
}

#[derive(Debug, Args)]
pub struct PolicySetArgs {
    /// Default inbound policy mode for paired `dev_server` peers (`off`, `ask`, or `auto`).
    #[arg(long, value_enum)]
    pub dev_server: Option<CliInboundPolicyMode>,
    /// Default inbound policy mode for paired `ephemeral_vm` peers (`off` or `ask`; `auto` is forbidden on OwnerDevice).
    #[arg(long, value_enum)]
    pub ephemeral_vm: Option<CliEphemeralPolicyMode>,
    /// Set a per-project inbound policy mode: `--project <SLUG> <off|ask|auto>`.
    #[arg(long, num_args = 2, value_names = ["SLUG", "MODE"])]
    pub project: Option<Vec<String>>,
    /// Set a per-peer inbound policy mode: `--peer <PEER_ID> <off|ask|auto>`.
    #[arg(long, num_args = 2, value_names = ["PEER_ID", "MODE"])]
    pub peer: Option<Vec<String>>,
    /// Maximum accepted remote dispatch TTL duration (e.g. `5m`, `60s`, `300000`).
    #[arg(long, value_name = "DURATION")]
    pub max_ttl: Option<String>,
    /// Maximum concurrent remote-dispatched workers admitted on this node.
    #[arg(long, value_name = "N")]
    pub max_workers: Option<usize>,
}

// -----------------------------------------------------------------------------
// `epsilon inbox` CLI Argument Types
// -----------------------------------------------------------------------------

#[derive(Debug, Args)]
pub struct InboxArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: InboxCommands,
}

#[derive(Debug, Subcommand)]
pub enum InboxCommands {
    /// List inbound dispatch approval requests (`inbox.list`).
    List {
        /// Include already-decided and expired approval items in addition to pending items.
        #[arg(long)]
        all: bool,
    },
    /// Approve a pending inbound dispatch request (`inbox.approve`).
    Approve {
        /// Approval identifier from `epsilon inbox list`.
        approval_id: String,
        /// Grant approval for all subsequent dispatches from this peer for the same swarm and project.
        #[arg(long)]
        for_swarm: bool,
    },
    /// Deny a pending inbound dispatch request (`inbox.deny`).
    Deny {
        /// Approval identifier from `epsilon inbox list`.
        approval_id: String,
        /// Optional human-readable denial reason sent back to the requester.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
}

// -----------------------------------------------------------------------------
// Command Execution
// -----------------------------------------------------------------------------

pub async fn run_policy_command(
    ssh_host: Option<&str>,
    ssh_key: Option<&std::path::Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: PolicyArgs,
) -> CliResult<()> {
    let json_out = args.json;
    let connected = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let client = &connected.client;

    match args.command {
        PolicyCommands::Show => {
            let val = client.call("policy.get", json!({})).await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_policy_human(&val);
            }
        }
        PolicyCommands::Set(set_args) => {
            let params = build_policy_set_params(&set_args)?;
            let val = client.call("policy.set", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_policy_human(&val);
            }
        }
    }
    Ok(())
}

pub async fn run_inbox_command(
    ssh_host: Option<&str>,
    ssh_key: Option<&std::path::Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: InboxArgs,
) -> CliResult<()> {
    let json_out = args.json;
    let connected = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let client = &connected.client;

    match args.command {
        InboxCommands::List { all } => {
            let val = client
                .call("inbox.list", json!({ "pending_only": !all }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let approvals: Vec<ApprovalRecord> = val
                    .get("approvals")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if approvals.is_empty() {
                    println!("no approval requests");
                } else {
                    for rec in approvals {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            rec.approval_id,
                            rec.status,
                            rec.requester_label,
                            rec.project,
                            rec.swarm_id,
                            rec.op_summary
                        );
                    }
                }
            }
        }
        InboxCommands::Approve {
            approval_id,
            for_swarm,
        } => {
            let mode = if for_swarm { "swarm" } else { "once" };
            let val = client
                .call(
                    "inbox.approve",
                    json!({
                        "approval_id": approval_id,
                        "mode": mode,
                    }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let status = val
                    .get("approval")
                    .and_then(|a| a.get("status"))
                    .and_then(Value::as_str)
                    .unwrap_or("approved");
                let ack_status = val
                    .get("ack")
                    .and_then(|a| a.get("status"))
                    .and_then(|s| s.get("status"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                println!(
                    "approved {} ({}) -> ack={}",
                    approval_id, status, ack_status
                );
            }
        }
        InboxCommands::Deny {
            approval_id,
            reason,
        } => {
            let mut obj = Map::new();
            obj.insert("approval_id".to_owned(), Value::String(approval_id.clone()));
            if let Some(r) = reason {
                obj.insert("reason".to_owned(), Value::String(r));
            }
            let val = client.call("inbox.deny", Value::Object(obj)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("denied {}", approval_id);
            }
        }
    }
    Ok(())
}

fn parse_policy_mode_str(raw: &str) -> CliResult<InboundPolicyMode> {
    match raw.trim() {
        "off" => Ok(InboundPolicyMode::Off),
        "ask" => Ok(InboundPolicyMode::Ask),
        "auto" => Ok(InboundPolicyMode::Auto),
        other => Err(CliError::Usage(format!(
            "invalid policy mode '{other}' (expected 'off', 'ask', or 'auto')"
        ))),
    }
}

pub(crate) fn build_policy_set_params(args: &PolicySetArgs) -> CliResult<Value> {
    let mut obj = Map::new();
    if let Some(mode) = args.dev_server {
        obj.insert(
            "default_dev_server".to_owned(),
            json!(InboundPolicyMode::from(mode)),
        );
    }
    if let Some(mode) = args.ephemeral_vm {
        obj.insert(
            "default_ephemeral_vm".to_owned(),
            json!(InboundPolicyMode::from(mode)),
        );
    }
    if let Some(ref pair) = args.project {
        if pair.len() != 2 {
            return Err(CliError::Usage(
                "`--project` requires exactly 2 arguments: <SLUG> <off|ask|auto>".to_owned(),
            ));
        }
        let slug = ProjectSlug::parse(pair[0].as_str()).map_err(CliError::Usage)?;
        let mode = parse_policy_mode_str(&pair[1])?;
        obj.insert(
            "project".to_owned(),
            json!({
                "slug": slug,
                "mode": mode,
            }),
        );
    }
    if let Some(ref pair) = args.peer {
        if pair.len() != 2 {
            return Err(CliError::Usage(
                "`--peer` requires exactly 2 arguments: <PEER_ID> <off|ask|auto>".to_owned(),
            ));
        }
        let peer_id = PeerId::parse(pair[0].as_str()).map_err(CliError::Usage)?;
        let mode = parse_policy_mode_str(&pair[1])?;
        obj.insert(
            "peer".to_owned(),
            json!({
                "peer_id": peer_id,
                "mode": mode,
            }),
        );
    }
    if let Some(ref raw_ttl) = args.max_ttl {
        let ttl_ms = parse_duration_ms(raw_ttl)?;
        obj.insert("max_dispatch_ttl_ms".to_owned(), json!(ttl_ms));
    }
    if let Some(workers) = args.max_workers {
        if workers == 0 {
            return Err(CliError::Usage(
                "`--max-workers` must be greater than 0".to_owned(),
            ));
        }
        obj.insert("max_concurrent_remote_workers".to_owned(), json!(workers));
    }
    if obj.is_empty() {
        return Err(CliError::Usage(
            "`epsilon policy set` requires at least one flag (--dev-server, --ephemeral-vm, --project, --peer, --max-ttl, --max-workers)"
                .to_owned(),
        ));
    }
    Ok(Value::Object(obj))
}

fn print_policy_human(val: &Value) {
    let tier = val
        .get("local_tier")
        .and_then(Value::as_str)
        .unwrap_or("owner_device");
    if let Some(policy) = val
        .get("policy")
        .and_then(|v| serde_json::from_value::<InboundPolicyConfig>(v.clone()).ok())
    {
        println!("local_tier: {tier}");
        println!("default_unknown: {}", policy.default_unknown);
        println!("default_dev_server: {}", policy.default_dev_server);
        println!("default_ephemeral_vm: {}", policy.default_ephemeral_vm);
        println!("max_dispatch_ttl_ms: {}", policy.max_dispatch_ttl_ms);
        println!(
            "max_concurrent_remote_workers: {}",
            policy.max_concurrent_remote_workers
        );
        if !policy.per_project.is_empty() {
            println!("per_project:");
            for (slug, proj) in &policy.per_project {
                println!("  {slug}: {}", proj.mode);
            }
        }
        if !policy.per_peer.is_empty() {
            println!("per_peer:");
            for (peer, mode) in &policy.per_peer {
                println!("  {peer}: {mode}");
            }
        }
    } else if let Ok(pretty) = serde_json::to_string_pretty(val) {
        println!("{pretty}");
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::commands::{Cli, Commands, SwarmCommands};

    #[test]
    fn cli_parses_policy_inbox_and_remote_swarm_add_flags() {
        let c1 = Cli::try_parse_from(["epsilon", "policy", "show", "--json"]).expect("policy show");
        match c1.command {
            Some(Commands::Policy(p)) => {
                assert!(p.json);
                assert!(matches!(p.command, PolicyCommands::Show));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let c2 = Cli::try_parse_from([
            "epsilon",
            "policy",
            "set",
            "--dev-server",
            "auto",
            "--ephemeral-vm",
            "ask",
            "--project",
            "epsilon",
            "auto",
            "--max-ttl",
            "5m",
            "--max-workers",
            "4",
        ])
        .expect("policy set");
        match c2.command {
            Some(Commands::Policy(PolicyArgs {
                command: PolicyCommands::Set(set_args),
                ..
            })) => {
                let params = build_policy_set_params(&set_args).expect("build params");
                assert_eq!(params["default_dev_server"], json!("auto"));
                assert_eq!(params["default_ephemeral_vm"], json!("ask"));
                assert_eq!(params["project"]["slug"], json!("epsilon"));
                assert_eq!(params["project"]["mode"], json!("auto"));
                assert_eq!(params["max_dispatch_ttl_ms"], json!(300_000));
                assert_eq!(params["max_concurrent_remote_workers"], json!(4));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // EphemeralVm `auto` is rejected at CLI parse time.
        assert!(
            Cli::try_parse_from(["epsilon", "policy", "set", "--ephemeral-vm", "auto"]).is_err()
        );

        let c3 = Cli::try_parse_from([
            "epsilon",
            "inbox",
            "approve",
            "appr-123",
            "--for-swarm",
            "--json",
        ])
        .expect("inbox approve");
        match c3.command {
            Some(Commands::Inbox(i)) => {
                assert!(i.json);
                assert!(matches!(
                    i.command,
                    InboxCommands::Approve {
                        ref approval_id,
                        for_swarm: true,
                    } if approval_id == "appr-123"
                ));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let c4 = Cli::try_parse_from([
            "epsilon",
            "swarm",
            "add",
            "worker-1",
            "--swarm",
            "sw-1",
            "--workspace",
            "worktree",
            "--node",
            "laptop",
        ])
        .expect("swarm add --node");
        match c4.command {
            Some(Commands::Swarm(sw)) => match sw.command {
                SwarmCommands::Add {
                    name,
                    node,
                    node_selector,
                    ..
                } => {
                    assert_eq!(name, "worker-1");
                    assert_eq!(node.as_deref(), Some("laptop"));
                    assert!(node_selector.is_none());
                }
                other => panic!("unexpected swarm subcommand: {other:?}"),
            },
            other => panic!("unexpected: {other:?}"),
        }
    }
}
