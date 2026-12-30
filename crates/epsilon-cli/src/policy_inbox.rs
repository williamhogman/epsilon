//! Fail-closed `epsilon policy` and `epsilon inbox` CLI subcommands (`[D68]`, `[D70]`, `PR-08`,
//! ADR 0019):
//! - `epsilon policy show [--json]`
//! - `epsilon policy set [--dev-server <off|ask|auto>] [--ephemeral-vm <off|ask>] [--project <SLUG> <off|ask|auto>] [--peer <PEER_ID> <off|ask|auto>] [--max-ttl <DURATION>] [--max-workers <N>] [--json]`
//! - `epsilon inbox [list [--all]] [--json]`
//! - `epsilon inbox show <CARD_ID> [--swarm <ID>] [--json]`
//! - `epsilon inbox ask <PROMPT...> [--swarm <ID>] [--choice <SPEC>...] [--wait] [--json]`
//! - `epsilon inbox reply|respond <CARD_ID> ...`
//! - `epsilon inbox approve <APPROVAL_ID> [--for-swarm] [--json]`
//! - `epsilon inbox deny <APPROVAL_ID> [--reason <TEXT>] [--json]`
//! - `epsilon inbox resolve <CARD_ID> ...`
//! - `epsilon inbox cancel <CARD_ID> ...`
//! - `epsilon inbox snooze <CARD_ID> ...`
//! - `epsilon inbox unsnooze <CARD_ID> [--node <PEER_ID|LABEL>]`
//! - `epsilon inbox recommend <CARD_ID> --recommendation <TEXT> ...`
//! - `epsilon inbox wait|await <CARD_ID> [--swarm <ID>] [--timeout <DUR>] [--json]`
//! - `epsilon inbox stream [--swarm <ID>] [--since <SEQ>] [--limit <N>] [--open-only] [--json]`

use clap::{Args, Subcommand, ValueEnum};
use epsilon_proto::{ApprovalRecord, InboundPolicyConfig, InboundPolicyMode, PeerId, ProjectSlug};
use serde_json::{Map, Value, json};

use crate::commands::{CliError, CliResult, parse_duration_ms, print_json, resolve_swarm_id};
use crate::transport::DaemonTransport;

// -----------------------------------------------------------------------------
// `epsilon policy` CLI Argument Types
// -----------------------------------------------------------------------------

#[derive(Debug, Args)]
pub struct PolicyArgs {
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
    #[command(subcommand)]
    pub command: Option<InboxCommands>,
}

#[derive(Debug, Subcommand)]
pub enum InboxCommands {
    /// List the unified 5-tier Attention Inbox (Board Cards, alerts, and dispatch approvals).
    List {
        /// Include already-decided, resolved, and expired items in addition to open items.
        #[arg(long)]
        all: bool,
    },
    /// Show full details of a Card in the Attention Inbox (`card.read`).
    Show {
        /// Target card ID (bare or `<scope>:<card_id>`).
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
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
    /// Ask a structured question Card in the unified Inbox (`card.create`).
    Ask {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Sender name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Honest non-impersonating delegator provenance.
        #[arg(long, value_name = "NAME")]
        delegated_by: Option<String>,
        /// Recipient(s) (defaults to `@user`); repeatable.
        #[arg(long, value_name = "NAME")]
        to: Vec<String>,
        /// Selectable option (`label` or `id=label`); repeatable.
        #[arg(long = "choice", value_name = "SPEC")]
        choices: Vec<String>,
        /// Allow selecting multiple choices.
        #[arg(long)]
        multi: bool,
        /// Disallow freeform text replies (requires at least one `--choice`).
        #[arg(long)]
        no_freeform: bool,
        /// Optional parent card ID for hierarchical nesting.
        #[arg(long, value_name = "CARD_ID")]
        parent: Option<String>,
        /// Optional thread ID.
        #[arg(long, value_name = "THREAD_ID")]
        thread: Option<String>,
        /// Optional short card title.
        #[arg(long, value_name = "TEXT")]
        title: Option<String>,
        /// Optional expiry timestamp in epoch milliseconds.
        #[arg(long, value_name = "MS")]
        expires_ms: Option<u64>,
        /// Wait for a response via `events.subscribe` (zero busy-polling).
        #[arg(long)]
        wait: bool,
        /// Bounded timeout when `--wait` is set (e.g. `30s`, `5m`, `500ms`; default `5m`).
        #[arg(long, value_name = "DUR")]
        timeout: Option<String>,
        /// Question prompt text.
        #[arg(required = true)]
        prompt: Vec<String>,
    },
    /// Submit an append-only response to an Inbox Card (`card.respond` / `inbox.respond`).
    #[command(visible_alias = "reply")]
    Respond {
        /// Target card ID (bare or `<scope>:<card_id>`).
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Responder name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Honest non-impersonating delegator provenance.
        #[arg(long, value_name = "NAME")]
        delegated_by: Option<String>,
        /// Selected choice ID(s); repeatable.
        #[arg(long = "choice", value_name = "ID")]
        choices: Vec<String>,
        /// Optional structured action.
        #[arg(long, value_name = "ACTION")]
        action: Option<String>,
        /// Optional next lifecycle state (`responded`, `resolved`, `cancelled`).
        #[arg(long, value_name = "STATE")]
        state: Option<String>,
        /// Optional structured JSON response data.
        #[arg(long, value_name = "JSON")]
        data_json: Option<String>,
        /// Target remote Personal Mesh peer by `PeerId` or node label.
        #[arg(long, value_name = "PEER_ID|LABEL")]
        node: Option<String>,
        /// Freeform response text.
        text: Vec<String>,
    },
    /// Resolve an Inbox Card causally on its ScopeSyncLog (`card.resolve`).
    Resolve {
        /// Target card ID (bare or `<scope>:<card_id>`).
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Resolver name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Chosen option for decision/question Cards.
        #[arg(long, value_name = "OPTION")]
        choice: Option<String>,
        /// Optional rationale text.
        #[arg(long, value_name = "TEXT")]
        rationale: Option<String>,
    },
    /// Cancel an open Inbox Card (`card.cancel`).
    Cancel {
        /// Target card ID (bare or `<scope>:<card_id>`).
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Actor name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Optional cancellation rationale.
        #[arg(long, value_name = "TEXT")]
        rationale: Option<String>,
    },
    /// Durably snooze an Inbox item on its ScopeSyncLog (`inbox.triage`).
    Snooze {
        /// Target item/card ID.
        card_id: String,
        /// Relative duration (`30m`, `1h`, `4h`, `1d`, `2d`) or absolute epoch ms (default `1h`).
        #[arg(long, value_name = "DURATION|MS", conflicts_with = "unsnooze")]
        until: Option<String>,
        /// Clear snooze immediately (`snoozed_until_ms = null`).
        #[arg(long)]
        unsnooze: bool,
        /// Do not automatically wake this item early when new causal activity arrives.
        #[arg(long)]
        no_wake_on_activity: bool,
        /// Target remote Personal Mesh peer by `PeerId` or node label.
        #[arg(long, value_name = "PEER_ID|LABEL")]
        node: Option<String>,
    },
    /// Clear snooze immediately on an Inbox item (`inbox.triage` with `snoozed_until_ms = null`).
    Unsnooze {
        /// Target item/card ID.
        card_id: String,
        /// Target remote Personal Mesh peer by `PeerId` or node label.
        #[arg(long, value_name = "PEER_ID|LABEL")]
        node: Option<String>,
    },
    /// Attach an advisory pre-triage recommendation to an Inbox item without mutating its state.
    Recommend {
        /// Target item/card ID (bare or `<scope>:<card_id>`).
        card_id: String,
        /// Concise recommendation text (`<= 280` chars).
        #[arg(long, value_name = "TEXT")]
        recommendation: String,
        /// Optional target swarm ID.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Optional target scope ID.
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
        /// Actor identity (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Optional delegation provenance chain.
        #[arg(long, value_name = "CHAIN")]
        delegated_by: Option<String>,
    },
    /// Wait reactively for a response to an Inbox Card (`events.subscribe`, zero busy-polling).
    #[command(visible_alias = "await")]
    Wait {
        /// Target card ID (bare or `<scope>:<card_id>`).
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`, or discovered via `card.read`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Bounded timeout (e.g. `30s`, `5m`, `500ms`; default `5m`).
        #[arg(long, value_name = "DUR")]
        timeout: Option<String>,
    },
    /// Read the unified causal scope stream for a swarm (`board.read`).
    Stream {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Only return entries with `seq > since`.
        #[arg(long, value_name = "SEQ")]
        since: Option<u64>,
        /// Return only the last `N` entries (must be >= 1).
        #[arg(short = 'n', long, value_name = "N")]
        limit: Option<usize>,
        /// Filter by thread identifier.
        #[arg(long, value_name = "THREAD_ID")]
        thread: Option<String>,
        /// Show only unresolved entries.
        #[arg(long)]
        open_only: bool,
    },
}

// -----------------------------------------------------------------------------
// Command Execution
// -----------------------------------------------------------------------------

pub async fn run_policy_command(
    transport: &DaemonTransport,
    args: PolicyArgs,
    json_out: bool,
) -> CliResult<()> {
    if matches!(args.command, PolicyCommands::Set(_)) {
        transport.reject_mesh_for_policy_set()?;
    }
    let connected = transport.connect().await?;
    let client = connected.client();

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
    transport: &DaemonTransport,
    args: InboxArgs,
    json_out: bool,
) -> CliResult<()> {
    let connected = transport.connect().await?;
    let client = connected.client();
    let remote_label = connected.remote_label();
    let command = args.command.unwrap_or(InboxCommands::List { all: false });
    match command {
        InboxCommands::Show { card_id, swarm } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Show { card_id, swarm },
                },
                json_out,
            )
            .await;
        }
        InboxCommands::Ask {
            swarm,
            from,
            delegated_by,
            to,
            choices,
            multi,
            no_freeform,
            parent,
            thread,
            title,
            expires_ms,
            wait,
            timeout,
            prompt,
        } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Ask {
                        swarm,
                        from,
                        delegated_by,
                        to,
                        choices,
                        multi,
                        no_freeform,
                        parent,
                        thread,
                        title,
                        expires_ms,
                        wait,
                        timeout,
                        prompt,
                    },
                },
                json_out,
            )
            .await;
        }
        InboxCommands::Respond {
            card_id,
            swarm,
            from,
            delegated_by,
            choices,
            action,
            state,
            data_json,
            node,
            text,
        } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Respond {
                        card_id,
                        swarm,
                        from,
                        delegated_by,
                        choices,
                        action,
                        state,
                        data_json,
                        node,
                        text,
                    },
                },
                json_out,
            )
            .await;
        }
        InboxCommands::Resolve {
            card_id,
            swarm,
            from,
            choice,
            rationale,
        } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Resolve {
                        card_id,
                        swarm,
                        from,
                        choice,
                        rationale,
                    },
                },
                json_out,
            )
            .await;
        }
        InboxCommands::Cancel {
            card_id,
            swarm,
            from,
            rationale,
        } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Cancel {
                        card_id,
                        swarm,
                        from,
                        rationale,
                    },
                },
                json_out,
            )
            .await;
        }
        InboxCommands::Snooze {
            card_id,
            until,
            unsnooze,
            no_wake_on_activity,
            node,
        } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Snooze {
                        card_id,
                        until,
                        unsnooze,
                        no_wake_on_activity,
                        node,
                    },
                },
                json_out,
            )
            .await;
        }
        InboxCommands::Unsnooze { card_id, node } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Snooze {
                        card_id,
                        until: None,
                        unsnooze: true,
                        no_wake_on_activity: false,
                        node,
                    },
                },
                json_out,
            )
            .await;
        }
        InboxCommands::Recommend {
            card_id,
            recommendation,
            swarm,
            scope,
            from,
            delegated_by,
        } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Recommend {
                        card_id,
                        recommendation,
                        swarm,
                        scope,
                        from,
                        delegated_by,
                    },
                },
                json_out,
            )
            .await;
        }
        InboxCommands::Wait {
            card_id,
            swarm,
            timeout,
        } => {
            return crate::card::run_card_command_inner(
                client,
                remote_label,
                crate::card::CardArgs {
                    command: crate::card::CardCommands::Await {
                        card_id,
                        swarm,
                        timeout,
                    },
                },
                json_out,
            )
            .await;
        }
        command => {
            match command {
                InboxCommands::List { all } => {
                    let mut val = client
                        .call(
                            "inbox.list",
                            json!({
                                "pending_only": !all,
                                "include_snoozed": true,
                                "include_resolved": all,
                            }),
                        )
                        .await?;
                    // Fallback for older daemons that predate unified `projection` on `inbox.list`.
                    let fallback_cards: Vec<Value> = if val.get("projection").is_none() {
                        client
                            .call("card.list", json!({ "open_only": !all }))
                            .await
                            .ok()
                            .and_then(|v| v.get("cards").and_then(Value::as_array).cloned())
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    if json_out {
                        if !fallback_cards.is_empty()
                            && let Some(obj) = val.as_object_mut()
                            && !obj.contains_key("open_cards")
                        {
                            obj.insert("open_cards".to_owned(), Value::Array(fallback_cards));
                        }
                        print_json(&val)?;
                    } else {
                        let rendered =
                            format_attention_inbox_human(&val, &fallback_cards, remote_label);
                        println!("{rendered}");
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
                InboxCommands::Stream {
                    swarm,
                    since,
                    limit,
                    thread,
                    open_only,
                } => {
                    if limit == Some(0) {
                        return Err(CliError::Usage(
                            "`--limit` / `-n` must be greater than 0".to_owned(),
                        ));
                    }
                    let swarm_id = resolve_swarm_id(swarm)?;
                    let mut params = json!({ "swarm_id": swarm_id });
                    if let Some(obj) = params.as_object_mut() {
                        if let Some(s) = since {
                            obj.insert("since_seq".to_owned(), json!(s));
                        }
                        if let Some(lim) = limit {
                            obj.insert("limit".to_owned(), json!(lim));
                        }
                        if let Some(tid) = thread {
                            obj.insert("thread_id".to_owned(), json!(tid));
                        }
                        if open_only {
                            obj.insert("open_only".to_owned(), json!(true));
                        }
                    }
                    let val = client.call("board.read", params).await?;
                    if json_out {
                        print_json(&val)?;
                    } else {
                        let entries = val
                            .get("entries")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        if entries.is_empty() {
                            println!("no stream entries");
                        } else {
                            for item in &entries {
                                let entry = item.get("entry").unwrap_or(item);
                                let seq = entry.get("seq").and_then(Value::as_u64).unwrap_or(0);
                                let from = entry
                                    .get("from")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown");
                                let kind = entry
                                    .get("kind")
                                    .and_then(Value::as_str)
                                    .unwrap_or("message");
                                let body = entry.get("body").and_then(Value::as_str).unwrap_or("");
                                let resolved_mark = if item
                                    .get("is_resolved")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false)
                                {
                                    " [resolved]"
                                } else {
                                    ""
                                };
                                println!("#{seq} [{kind}{resolved_mark}] @{from}: {body}");
                            }
                        }
                    }
                }
                _ => unreachable!("card-routed inbox subcommands handled above"),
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

/// Format the unified 5-tier Attention Inbox (Board Cards + dispatch approvals) sorted by
/// canonical tier priority matching GUI semantics.
pub(crate) fn format_attention_inbox_human(
    val: &Value,
    fallback_cards: &[Value],
    remote_label: Option<&str>,
) -> String {
    use epsilon_proto::{InboxProjectionItem, InboxProjectionSnapshot, InboxTier};
    use std::collections::BTreeSet;

    let mut items: Vec<InboxProjectionItem> = val
        .get("projection")
        .cloned()
        .and_then(|v| serde_json::from_value::<InboxProjectionSnapshot>(v).ok())
        .map(|p| p.items)
        .unwrap_or_default();

    let covered_approvals: BTreeSet<String> = items
        .iter()
        .filter_map(|it| it.approval_id.clone().or_else(|| Some(it.id.clone())))
        .collect();

    let approvals: Vec<ApprovalRecord> = val
        .get("approvals")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    for rec in approvals {
        if covered_approvals.contains(&rec.approval_id) {
            continue;
        }
        let tier = if rec.status.to_string().eq_ignore_ascii_case("pending") {
            InboxTier::NeedsApproval
        } else {
            InboxTier::Resolved
        };
        items.push(InboxProjectionItem {
            id: rec.approval_id.clone(),
            approval_id: Some(rec.approval_id),
            tier,
            project_slug: Some(rec.project),
            swarm_id: Some(rec.swarm_id),
            title: rec.op_summary,
            from: Some(rec.requester_label),
            status: rec.status.to_string(),
            created_at_ms: rec.created_at_ms,
            updated_at_ms: rec.created_at_ms,
            ..InboxProjectionItem::default()
        });
    }

    if items.is_empty() && !fallback_cards.is_empty() {
        for card in fallback_cards {
            let id = card
                .get("card_id")
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_owned();
            let kind = card.get("kind").and_then(Value::as_str).unwrap_or("note");
            let tier = match kind {
                "approval" | "permission" => InboxTier::NeedsApproval,
                "decision_request" | "question" => InboxTier::Questions,
                _ => InboxTier::AlertsAndUpdates,
            };
            let title = card
                .get("title")
                .or_else(|| card.get("summary"))
                .and_then(Value::as_str)
                .unwrap_or("(untitled card)")
                .to_owned();
            let from = card.get("from").and_then(Value::as_str).map(str::to_owned);
            let created_at_ms = card
                .get("created_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            items.push(InboxProjectionItem {
                id: id.clone(),
                card_id: Some(id),
                tier,
                card_kind: Some(kind.to_owned()),
                title,
                from,
                created_at_ms,
                updated_at_ms: created_at_ms,
                ..InboxProjectionItem::default()
            });
        }
    }

    if items.is_empty() {
        return "attention inbox is empty".to_owned();
    }

    items.sort_by(InboxProjectionItem::canonical_cmp);

    let mut lines = Vec::with_capacity(items.len());
    for item in &items {
        let node_tag = item
            .node_label
            .as_deref()
            .or(remote_label)
            .map(|l| format!("[{l}] "))
            .unwrap_or_default();
        let delegated = item
            .delegated_by
            .as_deref()
            .map(|d| format!(" (delegated by {d})"))
            .unwrap_or_default();
        let status_suffix = if item.status.is_empty() {
            String::new()
        } else {
            format!("\t{}", item.status)
        };
        let is_quiet_handoff = item
            .card_kind
            .as_deref()
            .is_some_and(|k| k.trim().eq_ignore_ascii_case("handoff"))
            || item
                .metadata
                .get("quiet_handoff")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let quiet_tag = if is_quiet_handoff {
            " [quiet handoff]"
        } else {
            ""
        };
        let delivery_tag = format_inbox_answer_delivery_tag(&item.metadata);
        lines.push(format!(
            "{node_tag}{}\t[{}]{status_suffix}\t{}{delegated}\t{}{quiet_tag}{delivery_tag}",
            item.id,
            item.tier,
            item.from.as_deref().unwrap_or("-"),
            item.title,
        ));
        if let Some(rec) = item
            .metadata
            .get("cos_triage_recommendation")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let actor = item
                .metadata
                .get("cos_triage_by")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("cos");
            lines.push(format!("  Advisory · {actor}: {rec}"));
        }
    }
    lines.join("\n")
}

fn format_inbox_answer_delivery_tag(
    metadata: &std::collections::BTreeMap<String, String>,
) -> String {
    let Some(status) = metadata
        .get("answer_delivery_status")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return String::new();
    };
    if status.eq_ignore_ascii_case("recorded") {
        return " [answer: recorded (not resumed)]".to_owned();
    }
    if status.eq_ignore_ascii_case("resumed") {
        let targets: Vec<String> = metadata
            .get("answer_resumed_targets")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|t| format!("@{}", t.trim_start_matches('@')))
                    .collect()
            })
            .unwrap_or_default();
        if targets.is_empty() {
            return " [answer: resumed]".to_owned();
        }
        return format!(" [answer: resumed {}]", targets.join(", "));
    }
    format!(" [answer: {status}]")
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
    fn cli_parses_unified_o1_inbox_subcommands() {
        let bare = Cli::try_parse_from(["epsilon", "inbox"]).expect("bare inbox");
        assert!(matches!(
            bare.command,
            Some(Commands::Inbox(InboxArgs { command: None }))
        ));

        for argv in [
            vec!["epsilon", "inbox", "show", "card-1"],
            vec![
                "epsilon", "inbox", "respond", "card-1", "--choice", "a", "ok",
            ],
            vec!["epsilon", "inbox", "resolve", "card-1", "--choice", "a"],
            vec![
                "epsilon",
                "inbox",
                "cancel",
                "card-1",
                "--rationale",
                "done",
            ],
            vec!["epsilon", "inbox", "snooze", "card-1", "--until", "1h"],
            vec!["epsilon", "inbox", "unsnooze", "card-1"],
            vec![
                "epsilon",
                "inbox",
                "recommend",
                "card-1",
                "--recommendation",
                "approve",
            ],
        ] {
            let parsed = Cli::try_parse_from(&argv).expect("parse unified inbox subcommand");
            assert!(
                matches!(
                    parsed.command,
                    Some(Commands::Inbox(InboxArgs { command: Some(_) }))
                ),
                "failed for {argv:?}"
            );
        }
    }

    #[test]
    fn cli_parses_policy_inbox_and_remote_swarm_add_flags() {
        let c1 = Cli::try_parse_from(["epsilon", "policy", "show", "--json"]).expect("policy show");
        assert!(c1.json);
        match c1.command {
            Some(Commands::Policy(p)) => {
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
        assert!(c3.json);
        match c3.command {
            Some(Commands::Inbox(i)) => {
                assert!(matches!(
                    i.command,
                    Some(InboxCommands::Approve {
                        ref approval_id,
                        for_swarm: true,
                    }) if approval_id == "appr-123"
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

    #[test]
    fn cli_parses_unified_o1_inbox_ask_reply_wait_stream_and_rejects_retired_pair_mobile() {
        // Retired `epsilon inbox pair-mobile` is rejected cleanly (superseded by `epsilon pair`).
        assert!(
            Cli::try_parse_from([
                "epsilon",
                "inbox",
                "pair-mobile",
                "--url",
                "https://rendezvous.example.invalid",
                "--swarm",
                "sw-mobile",
                "--generate-key",
            ])
            .is_err()
        );

        // Unified O1 `epsilon inbox ask`
        let ask = Cli::try_parse_from([
            "epsilon",
            "inbox",
            "ask",
            "--swarm",
            "sw-1",
            "--choice",
            "Yes",
            "--choice",
            "No",
            "--wait",
            "--timeout",
            "10s",
            "Ship",
            "now?",
        ])
        .expect("inbox ask");
        assert!(matches!(
            ask.command,
            Some(Commands::Inbox(InboxArgs {
                command: Some(InboxCommands::Ask { wait: true, .. }),
            }))
        ));

        // Unified O1 `epsilon inbox reply` (alias for `respond`)
        let reply = Cli::try_parse_from(["epsilon", "inbox", "reply", "card-1", "LGTM"])
            .expect("inbox reply");
        assert!(matches!(
            reply.command,
            Some(Commands::Inbox(InboxArgs {
                command: Some(InboxCommands::Respond { .. }),
            }))
        ));

        // Unified O1 `epsilon inbox wait`
        let wait = Cli::try_parse_from(["epsilon", "inbox", "wait", "card-1", "--timeout", "5s"])
            .expect("inbox wait");
        assert!(matches!(
            wait.command,
            Some(Commands::Inbox(InboxArgs {
                command: Some(InboxCommands::Wait { .. }),
            }))
        ));

        // Unified O1 `epsilon inbox stream`
        let stream = Cli::try_parse_from([
            "epsilon", "inbox", "stream", "--swarm", "sw-1", "--since", "2", "-n", "10", "--json",
        ])
        .expect("inbox stream");
        assert!(stream.json);
        assert!(matches!(
            stream.command,
            Some(Commands::Inbox(InboxArgs {
                command: Some(InboxCommands::Stream {
                    since: Some(2),
                    limit: Some(10),
                    ..
                }),
            }))
        ));
    }

    #[test]
    fn format_attention_inbox_human_renders_advisory_answer_delivery_and_quiet_handoff() {
        use epsilon_proto::{InboxProjectionItem, InboxProjectionSnapshot, InboxTier};
        use std::collections::BTreeMap;

        let mut q_meta = BTreeMap::new();
        q_meta.insert("cos_triage_by".to_owned(), "cos.atlas".to_owned());
        q_meta.insert(
            "cos_triage_recommendation".to_owned(),
            "Safe to merge after green verify.".to_owned(),
        );
        q_meta.insert("answer_delivery_status".to_owned(), "recorded".to_owned());

        let mut h_meta = BTreeMap::new();
        h_meta.insert("quiet_handoff".to_owned(), "true".to_owned());
        h_meta.insert("answer_delivery_status".to_owned(), "resumed".to_owned());
        h_meta.insert(
            "answer_resumed_targets".to_owned(),
            "coordinator, maker-1".to_owned(),
        );

        let snap = InboxProjectionSnapshot::from_items(
            vec![
                InboxProjectionItem {
                    id: "card-q".to_owned(),
                    tier: InboxTier::Questions,
                    card_kind: Some("question".to_owned()),
                    title: "Ship Phase 1?".to_owned(),
                    from: Some("maker-1".to_owned()),
                    status: "responded".to_owned(),
                    created_at_ms: 100,
                    updated_at_ms: 100,
                    metadata: q_meta,
                    ..InboxProjectionItem::default()
                },
                InboxProjectionItem {
                    id: "card-h".to_owned(),
                    tier: InboxTier::AlertsAndUpdates,
                    card_kind: Some("handoff".to_owned()),
                    title: "Slice complete".to_owned(),
                    from: Some("maker-2".to_owned()),
                    status: "open".to_owned(),
                    created_at_ms: 200,
                    updated_at_ms: 200,
                    metadata: h_meta,
                    ..InboxProjectionItem::default()
                },
            ],
            300,
            1,
            None,
        );
        let rendered = format_attention_inbox_human(&json!({ "projection": snap }), &[], None);
        assert!(
            rendered.contains("[answer: recorded (not resumed)]"),
            "rendered:\n{rendered}"
        );
        assert!(
            rendered.contains("Advisory · cos.atlas: Safe to merge after green verify."),
            "rendered:\n{rendered}"
        );
        assert!(
            rendered.contains("[quiet handoff]"),
            "rendered:\n{rendered}"
        );
        assert!(
            rendered.contains("[answer: resumed @coordinator, @maker-1]"),
            "rendered:\n{rendered}"
        );
    }
}
