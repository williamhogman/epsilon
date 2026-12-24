//! Fail-closed `epsilon policy` and `epsilon inbox` CLI subcommands (`[D68]`, `[D70]`, `PR-08`,
//! ADR 0019):
//! - `epsilon policy show [--json]`
//! - `epsilon policy set [--dev-server <off|ask|auto>] [--ephemeral-vm <off|ask>] [--project <SLUG> <off|ask|auto>] [--peer <PEER_ID> <off|ask|auto>] [--max-ttl <DURATION>] [--max-workers <N>] [--json]`
//! - `epsilon inbox list [--all] [--json]`
//! - `epsilon inbox approve <APPROVAL_ID> [--for-swarm] [--json]`
//! - `epsilon inbox deny <APPROVAL_ID> [--reason <TEXT>] [--json]`

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use epsilon_bus::SwarmKey;
use epsilon_proto::{ApprovalRecord, InboundPolicyConfig, InboundPolicyMode, PeerId, ProjectSlug};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde_json::{Map, Value, json};

const MAX_PAIR_KEY_FILE_BYTES: u64 = 256;

use crate::commands::{CliError, CliResult, parse_duration_ms, print_json};
use crate::transport::DaemonTransport;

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
    /// List the unified 5-tier Attention Inbox (Board Cards, alerts, and dispatch approvals).
    List {
        /// Include already-decided, resolved, and expired items in addition to open items.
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
    /// Generate a `#fragment`-only zero-knowledge mobile pairing URI (`inbox.pairing_uri`).
    PairMobile(PairMobileArgs),
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("key_source")
        .required(true)
        .args(["key_hex", "key_file", "key_env", "generate_key"])
))]
pub struct PairMobileArgs {
    /// Zero-knowledge rendezvous service base URL (`https://...` or loopback `http://...`).
    #[arg(long, value_name = "URL")]
    pub url: String,
    /// Target swarm identifier for the mobile pairing bundle.
    #[arg(long, value_name = "SWARM_ID")]
    pub swarm: String,
    /// 64-character lowercase hex symmetric SwarmKey (prefer `--key-file`, `--key-env`, or `--generate-key`).
    #[arg(long, value_name = "HEX")]
    pub key_hex: Option<String>,
    /// Read 64-character lowercase hex SwarmKey from a regular file path or `-` for stdin.
    #[arg(long, value_name = "PATH|-")]
    pub key_file: Option<String>,
    /// Read 64-character lowercase hex SwarmKey from an environment variable.
    #[arg(long, value_name = "VAR")]
    pub key_env: Option<String>,
    /// Generate a fresh 32-byte OS CSPRNG SwarmKey for pairing.
    #[arg(long)]
    pub generate_key: bool,
    /// Write the `#fragment`-only pairing URI atomically to a `0600` file (never echoes secret to stdout).
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
}

impl fmt::Debug for PairMobileArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairMobileArgs")
            .field("url", &self.url)
            .field("swarm", &self.swarm)
            .field("key_hex", &self.key_hex.as_ref().map(|_| "<redacted>"))
            .field("key_file", &self.key_file)
            .field("key_env", &self.key_env)
            .field("generate_key", &self.generate_key)
            .field("out", &self.out)
            .finish()
    }
}

// -----------------------------------------------------------------------------
// Command Execution
// -----------------------------------------------------------------------------

pub async fn run_policy_command(transport: &DaemonTransport, args: PolicyArgs) -> CliResult<()> {
    let json_out = args.json;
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

pub async fn run_inbox_command(transport: &DaemonTransport, args: InboxArgs) -> CliResult<()> {
    let json_out = args.json;
    let connected = transport.connect().await?;
    let client = connected.client();
    let remote_label = connected.remote_label();

    match args.command {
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
                let rendered = format_attention_inbox_human(&val, &fallback_cards, remote_label);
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
        InboxCommands::PairMobile(mut pair_args) => {
            let key_secret = resolve_pair_mobile_key(&mut pair_args)?;
            let val = client
                .call(
                    "inbox.pairing_uri",
                    json!({
                        "url": pair_args.url,
                        "swarm_id": pair_args.swarm,
                        "key_hex": key_secret.0.as_str(),
                    }),
                )
                .await?;
            drop(key_secret);

            let pairing_uri = ZeroizingString(
                val.get("pairing_uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CliError::Usage("daemon response missing pairing_uri".to_owned())
                    })?
                    .to_owned(),
            );

            if let Some(out_path) = pair_args.out.as_deref() {
                let mut file_bytes = pairing_uri.0.as_bytes().to_vec();
                file_bytes.push(b'\n');
                let write_res = write_private_file_atomic(out_path, &file_bytes);
                zeroize_bytes(&mut file_bytes);
                write_res?;

                // Strictly NEVER emit `pairing_uri` or `key` to stdout when `--out` is passed!
                let redacted = json!({
                    "written_to": out_path.display().to_string(),
                    "rendezvous_url": val.get("rendezvous_url").cloned().unwrap_or(Value::Null),
                    "swarm_id": val.get("swarm_id").cloned().unwrap_or(Value::Null),
                    "swarm_id_hash": val.get("swarm_id_hash").cloned().unwrap_or(Value::Null),
                    "target_peer_id": val.get("target_peer_id").cloned().unwrap_or(Value::Null),
                });
                if json_out {
                    print_json(&redacted)?;
                } else {
                    println!(
                        "wrote zero-knowledge mobile pairing URI (mode 0600) to {}",
                        out_path.display()
                    );
                }
            } else if json_out {
                print_json(&val)?;
            } else {
                println!("{}", pairing_uri.0);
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

struct ZeroizingString(String);

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, writable byte inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(s: &mut String) {
    // SAFETY: writing `0u8` to every initialized byte preserves valid UTF-8.
    let bytes = unsafe { s.as_bytes_mut() };
    zeroize_bytes(bytes);
    s.clear();
}

fn strip_trailing_crlf(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
    }
    if s.ends_with('\r') {
        s.pop();
    }
}

fn is_strict_64_lower_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn read_bounded_reader(mut reader: impl Read, max_bytes: u64, label: &str) -> CliResult<Vec<u8>> {
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        zeroize_bytes(&mut buf);
        return Err(CliError::Usage(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(buf)
}

fn read_regular_key_file_bounded(path: &Path) -> CliResult<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CliError::Usage(format!(
            "swarm key file '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    let file = fs::File::open(path)?;
    read_bounded_reader(file, MAX_PAIR_KEY_FILE_BYTES, "swarm key file")
}

fn resolve_pair_mobile_key(args: &mut PairMobileArgs) -> CliResult<ZeroizingString> {
    let mut secret = if args.generate_key {
        let key = SwarmKey::try_generate()
            .map_err(|err| CliError::Usage(format!("failed to generate SwarmKey: {err}")))?;
        ZeroizingString(encode_lower_hex(key.as_bytes()))
    } else if let Some(raw) = args.key_hex.take() {
        ZeroizingString(raw)
    } else if let Some(path) = args.key_file.take() {
        let mut bytes = if path == "-" {
            read_bounded_reader(io::stdin(), MAX_PAIR_KEY_FILE_BYTES, "swarm key stdin")?
        } else {
            read_regular_key_file_bounded(Path::new(&path))?
        };
        let text = match std::str::from_utf8(&bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => {
                zeroize_bytes(&mut bytes);
                return Err(CliError::Usage(
                    "swarm key file contains non-UTF-8 bytes".to_owned(),
                ));
            }
        };
        zeroize_bytes(&mut bytes);
        let mut s = ZeroizingString(text);
        strip_trailing_crlf(&mut s.0);
        s
    } else if let Some(var) = args.key_env.take() {
        if var.trim().is_empty() {
            return Err(CliError::Usage(
                "`--key-env` variable name must not be empty".to_owned(),
            ));
        }
        let raw = std::env::var(&var).map_err(|_| {
            CliError::Usage(format!(
                "environment variable `{var}` referenced by `--key-env` is unset or not valid UTF-8"
            ))
        })?;
        let mut s = ZeroizingString(raw);
        strip_trailing_crlf(&mut s.0);
        s
    } else {
        return Err(CliError::Usage(
            "specify exactly one of `--key-hex`, `--key-file`, `--key-env`, or `--generate-key`"
                .to_owned(),
        ));
    };

    if !is_strict_64_lower_hex(&secret.0) {
        zeroize_string(&mut secret.0);
        return Err(CliError::Usage(
            "invalid swarm key: expected exactly 64 lowercase hexadecimal characters (32-byte key)"
                .to_owned(),
        ));
    }
    Ok(secret)
}

pub(crate) fn write_private_file_atomic(target: &Path, content: &[u8]) -> CliResult<()> {
    if let Ok(meta) = fs::symlink_metadata(target)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(CliError::Usage(format!(
            "refusing to write pairing URI to non-regular or symlink path '{}'",
            target.display()
        )));
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut rand_bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|err| CliError::Io(io::Error::other(format!("OS CSPRNG failed: {err}"))))?;
    let suffix = encode_lower_hex(&rand_bytes);
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("pair-mobile");
    let tmp_path = parent.join(format!(".{base}.tmp.{}.{suffix}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    Ok(())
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

    #[test]
    fn cli_parses_inbox_pair_mobile_and_writes_0600_atomic_file() {
        let parsed = Cli::try_parse_from([
            "epsilon",
            "inbox",
            "pair-mobile",
            "--url",
            "https://rendezvous.example.invalid",
            "--swarm",
            "sw-mobile",
            "--generate-key",
            "--out",
            "/tmp/pair.uri",
            "--json",
        ])
        .expect("inbox pair-mobile");
        match parsed.command {
            Some(Commands::Inbox(InboxArgs {
                json: true,
                command: InboxCommands::PairMobile(mut args),
            })) => {
                assert_eq!(args.url, "https://rendezvous.example.invalid");
                assert_eq!(args.swarm, "sw-mobile");
                assert!(args.generate_key);
                assert_eq!(args.out, Some(PathBuf::from("/tmp/pair.uri")));
                let key = resolve_pair_mobile_key(&mut args).expect("generate key");
                assert!(is_strict_64_lower_hex(&key.0));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Multiple key sources rejected at CLI parse time.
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
                "--key-hex",
                &"ab".repeat(32),
            ])
            .is_err()
        );

        // Atomic 0600 write test.
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("pairing.uri");
        write_private_file_atomic(
            &out_path,
            b"epsilon-pair://v1#url=a&swarm=b&target=c&key=d\n",
        )
        .expect("write 0600");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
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
