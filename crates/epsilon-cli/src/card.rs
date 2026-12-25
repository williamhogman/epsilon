//! First-class `epsilon card` CLI for structured causal Board Cards (`[D10]`, `[D78]`, ADR 0020).
//!
//! Default `ask`/`post` returns `card_id` immediately (waking the author reactively with zero
//! tokens while waiting). Explicit `epsilon card await` (or `--wait`) subscribes via daemon
//! `events.subscribe` with zero busy-polling and returns structured response JSON or a clean
//! bounded timeout.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use epsilon_daemon::RpcClient;
use epsilon_proto::{
    AlertSeverity, Card, CardChoice, CardKind, CardLifecycleState, CardResponsePayload,
    DaemonEvent, EventScope, PeerId, ScopeId, SwarmId,
};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::commands::{
    CliError, CliResult, ENV_EPSILON_AGENT, ENV_EPSILON_SWARM, non_empty_env_string,
    parse_duration_ms, print_json, resolve_swarm_id,
};

/// Default relative snooze window (1 hour) when `epsilon card snooze <id>` omits `--until`.
pub const DEFAULT_CARD_SNOOZE_MS: u64 = 60 * 60 * 1000;

/// Threshold distinguishing epoch milliseconds (13+ digits, >= 2001-09-09) from relative ms.
const EPOCH_MS_THRESHOLD: u64 = 1_000_000_000_000;

/// Default bounded timeout for `epsilon card await` / `--wait` when `--timeout` is omitted.
pub const DEFAULT_CARD_AWAIT_TIMEOUT: Duration = Duration::from_secs(300);

/// Arguments for `epsilon card`.
#[derive(Debug, Subcommand)]
pub enum CardTriageCommands {
    /// Attach an advisory pre-triage recommendation (`<= 280` chars) without changing card state.
    Recommend {
        /// Target card ID (bare or `<scope>:<card_id>`).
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
}

#[derive(Debug, Args)]
pub struct CardArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: CardCommands,
}

#[derive(Debug, Subcommand)]
pub enum CardCommands {
    /// Ask a structured question card (base case; addressed to `@user` by default).
    Ask {
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Sender name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Honest non-impersonating delegator provenance (e.g. `--from chief-of-staff --delegated-by user`).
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
    /// Post a typed extensible Card (`question`, `handoff`, `review`, `artifact`, `alert`, `custom`, `approval`).
    Post {
        /// Target swarm ID (defaults to `$EPSILON_SWARM` when `--scope` is omitted).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Optional generalized target scope ID (`ScopeId`, Spec §3.3).
        #[arg(long, value_name = "ID")]
        scope: Option<String>,
        /// Attach one or more workspace files (`PATH[:START[-END]]`) as CAS-backed `CardKind::Artifact` entries (repeatable).
        #[arg(long = "attach", value_name = "PATH[:START[-END]]")]
        attach: Vec<String>,
        /// Sender name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Honest non-impersonating delegator provenance (e.g. `--from chief-of-staff --delegated-by user`).
        #[arg(long, value_name = "NAME")]
        delegated_by: Option<String>,
        /// Card kind (`question`, `handoff`, `review`, `artifact`, `alert`, `custom`, `approval`).
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Recipient(s); repeatable.
        #[arg(long, value_name = "NAME")]
        to: Vec<String>,
        /// Optional parent card ID for hierarchical nesting.
        #[arg(long, value_name = "CARD_ID")]
        parent: Option<String>,
        /// Optional thread ID.
        #[arg(long, value_name = "THREAD_ID")]
        thread: Option<String>,
        /// Optional short card title.
        #[arg(long, value_name = "TEXT")]
        title: Option<String>,
        /// Full `CardKind` JSON object (or custom `data_json` when `--kind custom` + `--type-tag` are used).
        #[arg(long, value_name = "JSON")]
        data_json: Option<String>,
        /// Custom card `type_tag` (used with `--kind custom`).
        #[arg(long, value_name = "TAG")]
        type_tag: Option<String>,
        /// Optional expiry timestamp in epoch milliseconds.
        #[arg(long, value_name = "MS")]
        expires_ms: Option<u64>,
        /// Wait for a response via `events.subscribe` (zero busy-polling).
        #[arg(long)]
        wait: bool,
        /// Bounded timeout when `--wait` is set (e.g. `30s`, `5m`, `500ms`; default `5m`).
        #[arg(long, value_name = "DUR")]
        timeout: Option<String>,
        /// Summary or body text.
        body: Vec<String>,
    },
    /// Submit an append-only `CardResponse` to an existing Card.
    Respond {
        /// Target card ID.
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Responder name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Honest non-impersonating delegator provenance (e.g. `--from chief-of-staff --delegated-by user`).
        #[arg(long, value_name = "NAME")]
        delegated_by: Option<String>,
        /// Selected choice ID(s); repeatable.
        #[arg(long = "choice", value_name = "ID")]
        choices: Vec<String>,
        /// Optional structured action (e.g. `approve_once`, `approve_swarm`, `deny`, or custom action).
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
    /// Durably snooze or unsnooze a Card via `inbox.triage`.
    Snooze {
        /// Target card ID.
        card_id: String,
        /// Relative duration (`30m`, `1h`, `4h`, `1d`, `2d`) or absolute epoch ms (default `1h`).
        #[arg(long, value_name = "DURATION|MS", conflicts_with = "unsnooze")]
        until: Option<String>,
        /// Clear snooze immediately (`snoozed_until_ms = null`).
        #[arg(long)]
        unsnooze: bool,
        /// Do not automatically wake this Card early when new causal activity arrives.
        #[arg(long)]
        no_wake_on_activity: bool,
        /// Target remote Personal Mesh peer by `PeerId` or node label.
        #[arg(long, value_name = "PEER_ID|LABEL")]
        node: Option<String>,
    },
    /// Advisory card triage subcommands (`epsilon card triage recommend ...`).
    Triage {
        #[command(subcommand)]
        command: CardTriageCommands,
    },
    /// Attach an advisory pre-triage recommendation to a Card without changing its state.
    Recommend {
        /// Target card ID (bare or `<scope>:<card_id>`).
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
    /// Resolve a Card causally on the Board.
    Resolve {
        /// Target card ID.
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Resolver name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Optional chosen option label.
        #[arg(long, value_name = "OPTION")]
        choice: Option<String>,
        /// Optional rationale text.
        #[arg(long, value_name = "TEXT")]
        rationale: Option<String>,
    },
    /// Cancel a Card causally on the Board.
    Cancel {
        /// Target card ID.
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Canceller name (defaults to `$EPSILON_AGENT`, else `user`).
        #[arg(long, value_name = "NAME")]
        from: Option<String>,
        /// Optional cancellation rationale.
        #[arg(long, value_name = "TEXT")]
        rationale: Option<String>,
    },
    /// List Cards across a swarm or all swarms.
    List {
        /// Optional swarm ID filter (defaults to `$EPSILON_SWARM` if set, else all swarms).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Filter by recipient (e.g. `user`).
        #[arg(long, value_name = "NAME")]
        to: Option<String>,
        /// Filter by lifecycle state (`open`, `responded`, `resolved`, `expired`, `cancelled`).
        #[arg(long, value_name = "STATE")]
        state: Option<String>,
        /// Filter by card kind (`question`, `approval`, `handoff`, `review`, `artifact`, `alert`, `custom`).
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Filter by parent card ID.
        #[arg(long, value_name = "CARD_ID")]
        parent: Option<String>,
        /// Filter by thread ID.
        #[arg(long, value_name = "THREAD_ID")]
        thread: Option<String>,
        /// Show only open cards.
        #[arg(long, alias = "open-only")]
        open: bool,
    },
    /// Show full details, responses, and child cards for one Card.
    #[command(alias = "get")]
    Show {
        /// Target card ID.
        card_id: String,
        /// Optional swarm ID (searches all swarms if omitted).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
    },
    /// Wait for a `CardResponse` (or terminal state) via `events.subscribe` with zero busy-polling.
    Await {
        /// Target card ID.
        card_id: String,
        /// Target swarm ID (defaults to `$EPSILON_SWARM`, or discovered via `card.show`).
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Bounded timeout (e.g. `30s`, `5m`, `500ms`; default `5m`).
        #[arg(long, value_name = "DUR")]
        timeout: Option<String>,
    },
}

/// Parse a `--until` snooze argument as either an absolute epoch millisecond timestamp
/// (`>= 1_000_000_000_000`) or a positive relative duration (`30m`, `1h`, `4h`, `1d`, `2d`, etc.)
/// added to `now_ms` (`PR-08`, ADR 0021).
pub fn parse_snooze_until_ms(raw: &str, now_ms: u64) -> CliResult<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage("`--until` must not be empty".to_owned()));
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let val: u64 = trimmed
            .parse()
            .map_err(|_| CliError::Usage(format!("invalid `--until` value '{raw}'")))?;
        if val == 0 {
            return Err(CliError::Usage(
                "`--until` must be greater than 0".to_owned(),
            ));
        }
        if val >= EPOCH_MS_THRESHOLD {
            return Ok(val);
        }
        return now_ms
            .checked_add(val)
            .ok_or_else(|| CliError::Usage(format!("`--until` '{raw}' overflows u64 ms")));
    }
    let dur_ms = parse_duration_ms(trimmed)?;
    now_ms
        .checked_add(dur_ms)
        .ok_or_else(|| CliError::Usage(format!("`--until` '{raw}' overflows u64 ms")))
}

/// Deterministically build the `inbox.triage` RPC payload for `epsilon card snooze` (`PR-01`).
pub fn build_card_snooze_params(
    card_id: &str,
    until: Option<&str>,
    unsnooze: bool,
    no_wake_on_activity: bool,
    peer_id: Option<&PeerId>,
    now_ms: u64,
) -> CliResult<Value> {
    let cid = card_id.trim();
    if cid.is_empty() {
        return Err(CliError::Usage("card_id must not be empty".to_owned()));
    }
    let snoozed_until_ms = if unsnooze {
        None
    } else if let Some(raw) = until {
        Some(parse_snooze_until_ms(raw, now_ms)?)
    } else {
        Some(now_ms.saturating_add(DEFAULT_CARD_SNOOZE_MS))
    };
    let mut params = json!({
        "card_id": cid,
        "snoozed_until_ms": snoozed_until_ms,
        "wake_on_activity": !no_wake_on_activity,
        "actor": "user",
    });
    if let Some(peer) = peer_id
        && let Some(obj) = params.as_object_mut()
    {
        obj.insert(
            "peer_id".to_owned(),
            Value::String(peer.as_str().to_owned()),
        );
    }
    Ok(params)
}

/// Parse a bounded positive human duration (`500ms`, `30s`, `5m`, `1h`, or bare seconds) (`PR-08`).
pub fn parse_duration_str(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("timeout duration must not be empty".to_owned());
    }
    let dur = if let Some(num) = s.strip_suffix("ms") {
        let ms: u64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid millisecond duration '{raw}'"))?;
        Duration::from_millis(ms)
    } else if let Some(num) = s.strip_suffix('s') {
        let secs: u64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid second duration '{raw}'"))?;
        Duration::from_secs(secs)
    } else if let Some(num) = s.strip_suffix('m') {
        let mins: u64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid minute duration '{raw}'"))?;
        Duration::from_secs(mins.saturating_mul(60))
    } else if let Some(num) = s.strip_suffix('h') {
        let hrs: u64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid hour duration '{raw}'"))?;
        Duration::from_secs(hrs.saturating_mul(3600))
    } else {
        let secs: u64 = s
            .parse()
            .map_err(|_| format!("invalid duration '{raw}' (use e.g. 500ms, 30s, 5m, 1h)"))?;
        Duration::from_secs(secs)
    };
    if dur.is_zero() {
        return Err("timeout duration must be greater than 0".to_owned());
    }
    Ok(dur)
}

/// Parse a CLI `--choice` spec (`"id=label"` or `"label"` with deterministic slugified ID).
pub fn parse_choice_spec(raw: &str, idx: usize) -> Result<CardChoice, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("choice must not be empty".to_owned());
    }
    if let Some((id_part, label_part)) = trimmed.split_once('=') {
        let id = id_part.trim();
        let label = label_part.trim();
        if id.is_empty() || label.is_empty() {
            return Err(format!("invalid choice '{raw}' (expected 'id=label')"));
        }
        return Ok(CardChoice {
            id: id.to_owned(),
            label: label.to_owned(),
            description: None,
        });
    }
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_matches('-').to_owned();
    let id = if slug.is_empty() {
        format!("choice-{}", idx + 1)
    } else {
        slug
    };
    Ok(CardChoice {
        id,
        label: trimmed.to_owned(),
        description: None,
    })
}

/// Outcome returned by [`await_card_response`] over daemon `events.subscribe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardAwaitOutcome {
    Responded(Card),
    TimedOut(Card),
}

/// Normalize either a bare `card_id` or a qualified `card:<scope_or_swarm>:<card_id>` projection
/// ID emitted by `epsilon inbox list` (`CARD-03`).
pub fn parse_qualified_card_id(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("card:")
        && let Some((scope_part, card_part)) = rest.rsplit_once(':')
    {
        let scope_trimmed = scope_part.trim();
        let card_trimmed = card_part.trim();
        if !scope_trimmed.is_empty() && !card_trimmed.is_empty() {
            return (card_trimmed.to_owned(), Some(scope_trimmed.to_owned()));
        }
    }
    (trimmed.to_owned(), None)
}

/// Wait for a `Card` to receive at least one `CardResponse` or reach a terminal state using
/// daemon `events.subscribe` with zero busy-polling (`[D78]`, `PR-05`).
pub async fn await_card_response(
    client: &RpcClient,
    swarm_id: &SwarmId,
    card_id: &str,
    timeout: Duration,
) -> CliResult<CardAwaitOutcome> {
    let scope_id = ScopeId::from(swarm_id.as_str());
    await_card_response_in_scope(client, &scope_id, Some(swarm_id), card_id, timeout).await
}

/// Reactively await a response (or terminal/expired state) for `card_id` in either a Swarm scope
/// or a standalone non-Swarm [`ScopeId`] (`CARD-02`, `CARD-04`).
pub async fn await_card_response_in_scope(
    client: &RpcClient,
    scope_id: &ScopeId,
    swarm_id: Option<&SwarmId>,
    card_id: &str,
    timeout: Duration,
) -> CliResult<CardAwaitOutcome> {
    // 1. Register atomic subscription BEFORE initial `card.show` so no response can race past.
    let (_scope_ack, mut scope_rx) = client
        .subscribe(EventScope::Scope(scope_id.clone()), None)
        .await?;
    let mut swarm_rx = match swarm_id {
        Some(sw) if !sw.as_str().trim().is_empty() => {
            let (_ack, rx) = client
                .subscribe(EventScope::Swarm(sw.clone()), None)
                .await?;
            Some(rx)
        }
        _ => None,
    };

    let fetch_card = || async {
        let val = client
            .call(
                "card.show",
                json!({
                    "scope_id": scope_id,
                    "card_id": card_id,
                }),
            )
            .await?;
        let card: Card = serde_json::from_value(val.get("card").cloned().unwrap_or(Value::Null))
            .map_err(|err| CliError::Usage(format!("invalid card.show response: {err}")))?;
        Ok::<Card, CliError>(card)
    };

    let mut latest = fetch_card().await?;
    if !latest.responses.is_empty() || latest.state.is_terminal() {
        return Ok(CardAwaitOutcome::Responded(latest));
    }

    let deadline = Instant::now() + timeout;
    // Allow at most 2 wall-clock expiry boundary rechecks (5ms + 25ms) so real daemons return
    // promptly upon expiry (`CARD-04`) while frozen simulated clocks never busy-spin.
    let mut expiry_skew_retries: u8 = 0;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(CardAwaitOutcome::TimedOut(latest));
        }

        let (wait_dur, expiry_boundary) = if expiry_skew_retries < 2
            && let Some(exp_ms) = latest.expires_at_ms
        {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let slack_ms = if expiry_skew_retries == 0 { 5 } else { 25 };
            let until_expiry =
                Duration::from_millis(exp_ms.saturating_sub(now_ms).saturating_add(slack_ms));
            if until_expiry < remaining {
                (until_expiry, true)
            } else {
                (remaining, false)
            }
        } else {
            (remaining, false)
        };

        let next_event = tokio::time::timeout(wait_dur, async {
            if let Some(ref mut sw_rx) = swarm_rx {
                tokio::select! {
                    ev = scope_rx.recv() => ev,
                    ev = sw_rx.recv() => ev,
                }
            } else {
                scope_rx.recv().await
            }
        })
        .await;

        match next_event {
            Err(_) => {
                // Check card state at either the expiry boundary or the overall timeout boundary.
                latest = fetch_card().await?;
                if !latest.responses.is_empty() || latest.state.is_terminal() {
                    return Ok(CardAwaitOutcome::Responded(latest));
                }
                if expiry_boundary {
                    expiry_skew_retries = expiry_skew_retries.saturating_add(1);
                    continue;
                }
                return Ok(CardAwaitOutcome::TimedOut(latest));
            }
            Ok(None) => {
                return Err(CliError::Usage(
                    "daemon event stream closed while awaiting card response".to_owned(),
                ));
            }
            Ok(Some(env)) => {
                let relevant = match &env.event {
                    DaemonEvent::BoardPosted { .. } => true,
                    DaemonEvent::CardUpserted { card, .. } => card.card_id == card_id,
                    _ => false,
                };
                if relevant {
                    latest = fetch_card().await?;
                    if !latest.responses.is_empty() || latest.state.is_terminal() {
                        return Ok(CardAwaitOutcome::Responded(latest));
                    }
                }
            }
        }
    }
}

/// Format a deterministic human-readable list of [`Card`]s (`PR-01`).
pub fn format_card_list(cards: &[Card]) -> String {
    format_card_list_with_node(cards, None)
}

/// Format a deterministic human-readable list of [`Card`]s with optional `node_label` origin tag
/// (`PR-01`, ADR 0021).
pub fn format_card_list_with_node(cards: &[Card], node_label: Option<&str>) -> String {
    if cards.is_empty() {
        return "no cards".to_owned();
    }
    let mut lines = Vec::with_capacity(cards.len());
    for card in cards {
        let to_str = if card.to.is_empty() {
            "-".to_owned()
        } else {
            card.to.join(",")
        };
        let label = card
            .title
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| card.kind.summary_text());
        let delegated_suffix = card
            .delegated_by
            .as_deref()
            .map(|d| format!(" [delegated by {d}]"))
            .unwrap_or_default();
        let origin_prefix = format_card_origin_tag(node_label);
        lines.push(format!(
            "{}{} [{}|{}] {}{} -> {} (responses={}): {}",
            origin_prefix,
            card.card_id,
            card.kind.kind_name(),
            card.state,
            card.from,
            delegated_suffix,
            to_str,
            card.responses.len(),
            label
        ));
    }
    lines.join("\n")
}

/// Format one [`Card`] with its causal responses and nested child cards.
pub fn format_card_detail(card: &Card, children: &[Card]) -> String {
    format_card_detail_with_node(card, children, None)
}

/// Format one [`Card`] with optional `node_label` origin tag, causal responses, and nested children.
pub fn format_card_detail_with_node(
    card: &Card,
    children: &[Card],
    node_label: Option<&str>,
) -> String {
    let mut out = Vec::new();
    let node_suffix = node_label
        .filter(|l| !l.trim().is_empty())
        .map(|l| format!(" node={l}"))
        .unwrap_or_default();
    out.push(format!(
        "card: {} (swarm={} seq={} kind={} state={}{})",
        card.card_id,
        card.swarm_id,
        card.seq,
        card.kind.kind_name(),
        card.state,
        node_suffix
    ));
    let card_delegated_suffix = card
        .delegated_by
        .as_deref()
        .map(|d| format!(" [delegated by {d}]"))
        .unwrap_or_default();
    out.push(format!(
        "from: {}{}  to: {}",
        card.from,
        card_delegated_suffix,
        if card.to.is_empty() {
            "-".to_owned()
        } else {
            card.to.join(", ")
        }
    ));
    if let Some(ref title) = card.title {
        out.push(format!("title: {title}"));
    }
    if let Some(ref parent) = card.parent_card_id {
        out.push(format!("parent: {parent}"));
    }
    if let Some(ref thread) = card.thread_id {
        out.push(format!("thread: {thread}"));
    }
    out.push(format!("summary: {}", card.kind.summary_text()));
    if let CardKind::Question {
        choices,
        multi_select,
        allow_freeform,
        ..
    } = &card.kind
        && !choices.is_empty()
    {
        let rendered: Vec<String> = choices
            .iter()
            .map(|c| format!("{}={}", c.id, c.label))
            .collect();
        out.push(format!(
            "choices (multi={}, freeform={}): {}",
            multi_select,
            allow_freeform,
            rendered.join(", ")
        ));
    }
    if !card.responses.is_empty() {
        out.push(format!("responses ({}):", card.responses.len()));
        for r in &card.responses {
            let mut parts = Vec::new();
            if let Some(ref act) = r.action {
                parts.push(format!("action={act}"));
            }
            if !r.selected_choices.is_empty() {
                parts.push(format!("choices=[{}]", r.selected_choices.join(",")));
            }
            if let Some(ref txt) = r.text {
                parts.push(txt.clone());
            }
            let resp_delegated_suffix = r
                .delegated_by
                .as_deref()
                .map(|d| format!(" [delegated by {d}]"))
                .unwrap_or_default();
            let delivery_suffix = r
                .data_json
                .as_ref()
                .and_then(format_response_delivery_suffix)
                .unwrap_or_default();
            out.push(format!(
                "  - {} [{}]{}{}: {}",
                r.response_id,
                r.from,
                resp_delegated_suffix,
                delivery_suffix,
                parts.join(" | ")
            ));
        }
    }
    if !children.is_empty() {
        out.push(format!("children ({}):", children.len()));
        for child in children {
            out.push(format!(
                "  - {} [{}|{}]: {}",
                child.card_id,
                child.kind.kind_name(),
                child.state,
                child.kind.summary_text()
            ));
        }
    }
    out.join("\n")
}

fn extract_resumed_targets_from_json(val: &Value) -> Vec<String> {
    let Some(rt) = val
        .get("resumed_targets")
        .or_else(|| val.get("answer_resumed_targets"))
    else {
        return Vec::new();
    };
    match rt {
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn format_response_delivery_suffix(val: &Value) -> Option<String> {
    let status = val
        .get("delivery_status")
        .or_else(|| val.get("answer_delivery_status"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let targets = extract_resumed_targets_from_json(val);
    if status.eq_ignore_ascii_case("recorded") {
        Some(" [answer: recorded (not resumed)]".to_owned())
    } else if status.eq_ignore_ascii_case("resumed") {
        if targets.is_empty() {
            Some(" [answer: resumed]".to_owned())
        } else {
            let formatted = targets
                .iter()
                .map(|t| format!("@{}", t.trim_start_matches('@')))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!(" [answer: resumed {formatted}]"))
        }
    } else {
        Some(format!(" [answer: {status}]"))
    }
}

fn extract_show_triage_advisory(val: &Value) -> Option<(String, String)> {
    if let Some(triage) = val.get("triage") {
        if let Some(obj) = triage.as_object()
            && let Some(rec) = obj
                .get("recommendation")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let actor = obj
                .get("actor")
                .or_else(|| obj.get("by"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("cos");
            return Some((actor.to_owned(), rec.to_owned()));
        }
        if let Some(arr) = triage.as_array() {
            for entry in arr.iter().rev() {
                if let Some(rec) = entry
                    .get("recommendation")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let actor = entry
                        .get("actor")
                        .or_else(|| entry.get("by"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("cos");
                    return Some((actor.to_owned(), rec.to_owned()));
                }
            }
        }
    }
    let meta = val
        .get("card")
        .and_then(|c| c.get("metadata"))
        .or_else(|| val.get("metadata"))
        .and_then(Value::as_object)?;
    let rec = meta
        .get("cos_triage_recommendation")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let actor = meta
        .get("cos_triage_by")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cos");
    Some((actor.to_owned(), rec.to_owned()))
}

/// Format a `card.show` JSON response for human output, including optional `Advisory · <actor>: <rec>`
/// pre-triage note and per-response `delivery_status` (`recorded` vs `resumed`) + `resumed_targets`.
pub fn format_card_show_human(val: &Value, remote_label: Option<&str>) -> CliResult<String> {
    let card: Card = serde_json::from_value(val.get("card").cloned().unwrap_or(Value::Null))
        .map_err(|err| CliError::Usage(format!("invalid card.show response: {err}")))?;
    let children: Vec<Card> = val
        .get("children")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let label = val
        .get("node_label")
        .and_then(Value::as_str)
        .or(remote_label);

    let mut base = format_card_detail_with_node(&card, &children, label);

    // Annotate any response whose top-level JSON carried `delivery_status` / `resumed_targets`
    // (when not already present inside `data_json`).
    if let Some(raw_resps) = val
        .get("card")
        .and_then(|c| c.get("responses"))
        .and_then(Value::as_array)
    {
        let mut lines: Vec<String> = base.lines().map(str::to_owned).collect();
        for raw_r in raw_resps {
            let Some(resp_id) = raw_r.get("response_id").and_then(Value::as_str) else {
                continue;
            };
            let Some(suffix) = format_response_delivery_suffix(raw_r) else {
                continue;
            };
            let prefix = format!("  - {resp_id} ");
            for line in &mut lines {
                if line.starts_with(&prefix) && !line.contains("[answer:") {
                    if let Some(colon_idx) = line.find(": ") {
                        line.insert_str(colon_idx, &suffix);
                    } else {
                        line.push_str(&suffix);
                    }
                }
            }
        }
        base = lines.join("\n");
    }

    if let Some((actor, rec)) = extract_show_triage_advisory(val) {
        let mut lines: Vec<String> = base.lines().map(str::to_owned).collect();
        let insert_idx = lines
            .iter()
            .position(|l| l.starts_with("summary:"))
            .map(|i| i + 1)
            .unwrap_or(lines.len());
        lines.insert(insert_idx, format!("Advisory · {actor}: {rec}"));
        base = lines.join("\n");
    }

    Ok(base)
}

/// Format a `card.respond` / `inbox.respond` JSON response for human output, clearly displaying
/// `recorded (target not resumed)` vs `resumed (@target1, ...)` when present and degrading
/// gracefully when older daemons omit `delivery_status`.
pub fn format_card_respond_human(card_id: &str, val: &Value, node_label: Option<&str>) -> String {
    let val = val.get("remote_result").unwrap_or(val);
    let st = val
        .get("card")
        .and_then(|c| c.get("state"))
        .and_then(Value::as_str);
    let delivery_src = if val.get("delivery_status").is_some() {
        Some(val)
    } else {
        val.get("response")
            .filter(|r| r.get("delivery_status").is_some())
    };
    let delivery_part = delivery_src.and_then(|src| {
        let status = src
            .get("delivery_status")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let targets = extract_resumed_targets_from_json(src);
        if status.eq_ignore_ascii_case("recorded") {
            Some("recorded (target not resumed)".to_owned())
        } else if status.eq_ignore_ascii_case("resumed") {
            if targets.is_empty() {
                Some("resumed".to_owned())
            } else {
                let formatted = targets
                    .iter()
                    .map(|t| format!("@{}", t.trim_start_matches('@')))
                    .collect::<Vec<_>>()
                    .join(", ");
                Some(format!("resumed ({formatted})"))
            }
        } else {
            Some(status.to_owned())
        }
    });

    let mut message = format!("responded to card {card_id}");
    let state = if let Some(label) = node_label.filter(|l| !l.trim().is_empty()) {
        message.push_str(&format!(" on node {label}"));
        st
    } else {
        st.or(Some("responded"))
    };
    match (state, delivery_part) {
        (Some(state), Some(delivery)) => format!("{message} (state={state}, delivery={delivery})"),
        (Some(state), None) => format!("{message} (state={state})"),
        (None, Some(delivery)) => format!("{message} (delivery={delivery})"),
        (None, None) => message,
    }
}

pub async fn run_card_command(
    client: &RpcClient,
    remote_label: Option<&str>,
    args: CardArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        CardCommands::Ask {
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
            let swarm_id = resolve_swarm_id(swarm)?;
            let sender = from
                .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
                .unwrap_or_else(|| "user".to_owned());
            let prompt_text = prompt.join(" ");
            if prompt_text.trim().is_empty() {
                return Err(CliError::Usage(
                    "`epsilon card ask` requires a non-empty prompt".to_owned(),
                ));
            }
            let parsed_choices: Vec<CardChoice> = choices
                .iter()
                .enumerate()
                .map(|(idx, raw)| parse_choice_spec(raw, idx).map_err(CliError::Usage))
                .collect::<CliResult<Vec<_>>>()?;

            let timeout_dur = match timeout.as_deref() {
                Some(raw) => parse_duration_str(raw).map_err(CliError::Usage)?,
                None => DEFAULT_CARD_AWAIT_TIMEOUT,
            };

            let mut params = json!({
                "swarm_id": swarm_id,
                "from": sender,
                "prompt": prompt_text,
                "choices": parsed_choices,
                "multi_select": multi,
                "allow_freeform": !no_freeform,
            });
            if let Some(obj) = params.as_object_mut() {
                if !to.is_empty() {
                    obj.insert("to".to_owned(), json!(to));
                }
                if let Some(p) = parent {
                    obj.insert("parent_card_id".to_owned(), json!(p));
                }
                if let Some(t) = thread {
                    obj.insert("thread_id".to_owned(), json!(t));
                }
                if let Some(ti) = title {
                    obj.insert("title".to_owned(), json!(ti));
                }
                if let Some(exp) = expires_ms {
                    obj.insert("expires_at_ms".to_owned(), json!(exp));
                }
                if let Some(d) = delegated_by {
                    obj.insert("delegated_by".to_owned(), json!(d));
                }
            }

            let val = client.call("card.ask", params).await?;
            let card_id = val
                .get("card_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            if wait {
                let scope_id = ScopeId::from(swarm_id.as_str());
                return finish_await_output_in_scope(
                    client,
                    &scope_id,
                    Some(&swarm_id),
                    &card_id,
                    timeout_dur,
                    json_out,
                )
                .await
                .map_err(|err| {
                    CliError::Usage(format!(
                        "card '{card_id}' was posted, but awaiting response failed: {err}"
                    ))
                });
            }

            if json_out {
                print_json(&val)?;
            } else {
                println!("card {card_id} posted (question)");
            }
        }
        CardCommands::Post {
            swarm,
            scope,
            attach,
            from,
            delegated_by,
            kind,
            to,
            parent,
            thread,
            title,
            data_json,
            type_tag,
            expires_ms,
            wait,
            timeout,
            body,
        } => {
            let (resolved_scope, resolved_swarm) = if let Some(ref sc_raw) = scope {
                let sc = epsilon_proto::ScopeId::new(sc_raw.trim()).map_err(CliError::Usage)?;
                if let Some(ref sw_raw) = swarm
                    && sw_raw.trim() != sc.as_str()
                {
                    return Err(CliError::Usage(format!(
                        "conflicting `--scope {sc_raw}` and `--swarm {sw_raw}`"
                    )));
                }
                (sc, swarm.as_deref().map(|s| SwarmId::from(s.trim())))
            } else {
                let sw = resolve_swarm_id(swarm)?;
                let sc = epsilon_proto::ScopeId::new(sw.as_str()).map_err(CliError::Usage)?;
                (sc, Some(sw))
            };
            let sender = from
                .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
                .unwrap_or_else(|| "user".to_owned());
            let timeout_dur = match timeout.as_deref() {
                Some(raw) => parse_duration_str(raw).map_err(CliError::Usage)?,
                None => DEFAULT_CARD_AWAIT_TIMEOUT,
            };

            let body_text = body.join(" ");
            let card_kind = if !attach.is_empty() {
                if let Some(ref k) = kind
                    && !k.eq_ignore_ascii_case("artifact")
                {
                    return Err(CliError::Usage(format!(
                        "`--attach` is only supported with `--kind artifact` (got `--kind {k}`)"
                    )));
                }
                crate::commands::show::build_attached_artifact_card_kind(
                    client,
                    &attach,
                    &resolved_scope,
                    &sender,
                    title.as_deref(),
                    (!body_text.trim().is_empty()).then_some(body_text.as_str()),
                )
                .await?
            } else {
                build_card_kind_from_cli(
                    kind.as_deref(),
                    data_json.as_deref(),
                    type_tag.as_deref(),
                    title.as_deref(),
                    &body_text,
                )?
            };

            let mut params = json!({
                "scope_id": resolved_scope,
                "from": sender,
                "kind": card_kind,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(ref sw) = resolved_swarm {
                    obj.insert("swarm_id".to_owned(), json!(sw));
                }
                if !to.is_empty() {
                    obj.insert("to".to_owned(), json!(to));
                }
                if let Some(p) = parent {
                    obj.insert("parent_card_id".to_owned(), json!(p));
                }
                if let Some(t) = thread {
                    obj.insert("thread_id".to_owned(), json!(t));
                }
                if let Some(ti) = title {
                    obj.insert("title".to_owned(), json!(ti));
                }
                if let Some(exp) = expires_ms {
                    obj.insert("expires_at_ms".to_owned(), json!(exp));
                }
                if !body_text.trim().is_empty() {
                    obj.insert("body".to_owned(), json!(body_text));
                }
                if let Some(d) = delegated_by {
                    obj.insert("delegated_by".to_owned(), json!(d));
                }
            }

            let val = client.call("card.post", params).await?;
            let card_id = val
                .get("card_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            if wait {
                let actual_scope = val
                    .get("scope_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(ScopeId::from)
                    .unwrap_or(resolved_scope);
                let actual_swarm = val
                    .get("card")
                    .and_then(|c| c.get("swarm_id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(SwarmId::from)
                    .or(resolved_swarm);
                return finish_await_output_in_scope(
                    client,
                    &actual_scope,
                    actual_swarm.as_ref(),
                    &card_id,
                    timeout_dur,
                    json_out,
                )
                .await
                .map_err(|err| {
                    CliError::Usage(format!(
                        "card '{card_id}' was posted, but awaiting response failed: {err}"
                    ))
                });
            }

            if json_out {
                print_json(&val)?;
            } else {
                println!("card {card_id} posted ({})", card_kind.kind_name());
            }
        }
        CardCommands::Respond {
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
            let (bare_card_id, inferred_scope) = parse_qualified_card_id(&card_id);
            let explicit_swarm = swarm.or_else(|| non_empty_env_string(ENV_EPSILON_SWARM));
            if let (Some(sw), Some(inferred)) =
                (explicit_swarm.as_deref(), inferred_scope.as_deref())
                && sw.trim() != inferred
            {
                return Err(CliError::Usage(format!(
                    "conflicting `--swarm {sw}` and qualified card scope '{inferred}'"
                )));
            }

            let sender = from
                .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
                .unwrap_or_else(|| "user".to_owned());
            let joined = text.join(" ");
            let next_state: Option<CardLifecycleState> = state
                .as_deref()
                .map(str::parse)
                .transpose()
                .map_err(CliError::Usage)?;
            let data_json = data_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|err| CliError::Usage(format!("invalid `--data-json`: {err}")))?;
            let target = if let Some(selector) = node {
                let snapshot = crate::status::fetch_gateway_snapshot(client, false).await?;
                crate::status::resolve_node_target(&selector, &snapshot)?
            } else {
                crate::status::ResolvedNodeTarget::Local
            };

            // Validate before a receiver can apply an approval decision. Mirror the daemon's
            // first-seen choices and inbox trimming without rewriting valid wire arguments.
            let remote = matches!(target, crate::status::ResolvedNodeTarget::Remote { .. });
            let trimmed = |s: &str| {
                let s = s.trim();
                (!s.is_empty()).then(|| s.to_owned())
            };
            let mut seen = BTreeSet::new();
            let response = CardResponsePayload {
                card_id: bare_card_id.clone(),
                selected_choices: match (remote, choices.as_slice()) {
                    (true, [choice]) => trimmed(choice).into_iter().collect(),
                    _ => choices
                        .iter()
                        .filter(|&choice| seen.insert(choice))
                        .cloned()
                        .collect(),
                },
                action: if remote {
                    action.as_deref().and_then(trimmed)
                } else {
                    action.clone()
                },
                text: if remote {
                    trimmed(&joined)
                } else {
                    (!joined.trim().is_empty()).then(|| joined.clone())
                },
                data_json,
                next_state,
                delivery_status: None,
                resumed_targets: Vec::new(),
            };
            response.validate().map_err(CliError::Usage)?;

            let mut params = json!({ "from": sender });
            if let Some(act) = action {
                params["action"] = Value::String(act);
            }
            if let Some(st) = next_state {
                params["next_state"] = json!(st);
            }
            if let Some(data) = response.data_json {
                params["data_json"] = data;
            }
            if let Some(d) = delegated_by {
                params["delegated_by"] = Value::String(d);
            }
            if let Some(sw) = explicit_swarm {
                params["swarm_id"] = json!(SwarmId::from(sw));
            } else if target == crate::status::ResolvedNodeTarget::Local {
                if let Some(sc) = inferred_scope {
                    params["scope_id"] = json!(ScopeId::from(sc));
                } else {
                    let shown = client
                        .call("card.show", json!({ "card_id": bare_card_id }))
                        .await?;
                    let discovered_scope = shown
                        .get("card")
                        .and_then(|c| {
                            c.get("scope_id")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    c.get("swarm_id")
                                        .and_then(Value::as_str)
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                })
                        })
                        .ok_or_else(|| {
                            CliError::Usage(format!(
                                "could not determine scope_id or swarm_id for card '{bare_card_id}'; pass --swarm <ID> or set $EPSILON_SWARM"
                            ))
                        })?;
                    params["scope_id"] = json!(ScopeId::from(discovered_scope));
                }
            }

            let (method, label) =
                if let crate::status::ResolvedNodeTarget::Remote { peer_id, label } = target {
                    // inbox.respond takes the qualified ID and resolves its scope on the peer.
                    params["card_id"] = json!(card_id);
                    params["peer_id"] = json!(peer_id);
                    match choices.as_slice() {
                        [] => {}
                        [choice] => params["selected_choice"] = json!(choice),
                        _ => params["selected_choices"] = json!(choices),
                    }
                    if !joined.trim().is_empty() {
                        params["answer"] = json!(joined);
                        params["body"] = Value::String(joined);
                    }
                    ("inbox.respond", Some(label))
                } else {
                    params["card_id"] = json!(bare_card_id);
                    params["selected_choices"] = json!(choices);
                    if !joined.trim().is_empty() {
                        params["text"] = Value::String(joined);
                    }
                    ("card.respond", None)
                };

            let val = client.call(method, params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!(
                    "{}",
                    format_card_respond_human(&card_id, &val, label.as_deref())
                );
            }
        }
        CardCommands::Snooze {
            card_id,
            until,
            unsnooze,
            no_wake_on_activity,
            node,
        } => {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let resolved_peer = match node.as_deref() {
                Some(selector) => {
                    let snapshot = crate::status::fetch_gateway_snapshot(client, false).await?;
                    match crate::status::resolve_node_target(selector, &snapshot)? {
                        crate::status::ResolvedNodeTarget::Local => None,
                        crate::status::ResolvedNodeTarget::Remote { peer_id, .. } => Some(peer_id),
                    }
                }
                None => None,
            };
            let params = build_card_snooze_params(
                &card_id,
                until.as_deref(),
                unsnooze,
                no_wake_on_activity,
                resolved_peer.as_ref(),
                now_ms,
            )?;
            let val = client.call("inbox.triage", params).await?;
            if json_out {
                print_json(&val)?;
            } else if unsnooze {
                println!("unsnoozed card {card_id}");
            } else if val.get("snoozed").and_then(Value::as_bool) == Some(false) {
                println!("card {card_id} not snoozed (deadline already passed)");
            } else {
                let ts = val
                    .get("snoozed_until_ms")
                    .and_then(Value::as_u64)
                    .or_else(|| {
                        val.get("triage")
                            .and_then(|t| t.get("snoozed_until_ms"))
                            .and_then(Value::as_u64)
                    });
                match ts {
                    Some(until_ms) => println!("snoozed card {card_id} until {until_ms}"),
                    None => println!("snoozed card {card_id}"),
                }
            }
        }
        CardCommands::Triage {
            command:
                CardTriageCommands::Recommend {
                    card_id,
                    recommendation,
                    swarm,
                    scope,
                    from,
                    delegated_by,
                },
        }
        | CardCommands::Recommend {
            card_id,
            recommendation,
            swarm,
            scope,
            from,
            delegated_by,
        } => {
            let actor = from
                .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
                .unwrap_or_else(|| "user".to_owned());
            let mut map = serde_json::Map::new();
            map.insert("card_id".to_owned(), Value::String(card_id.clone()));
            map.insert("actor".to_owned(), Value::String(actor));
            map.insert("recommendation".to_owned(), Value::String(recommendation));
            if let Some(sw) = swarm {
                map.insert("swarm_id".to_owned(), Value::String(sw));
            }
            if let Some(sc) = scope {
                map.insert("scope_id".to_owned(), Value::String(sc));
            }
            if let Some(db) = delegated_by {
                map.insert("delegated_by".to_owned(), Value::String(db));
            }
            let val = client.call("card.triage", Value::Object(map)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("recorded advisory recommendation on card {card_id}");
            }
        }
        CardCommands::Resolve {
            card_id,
            swarm,
            from,
            choice,
            rationale,
        } => {
            let (bare_card_id, inferred_scope) = parse_qualified_card_id(&card_id);
            let explicit_swarm = swarm.or_else(|| non_empty_env_string(ENV_EPSILON_SWARM));
            let sender = from
                .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
                .unwrap_or_else(|| "user".to_owned());
            let mut params = json!({
                "card_id": bare_card_id,
                "from": sender,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(sw) = explicit_swarm {
                    obj.insert("swarm_id".to_owned(), json!(SwarmId::from(sw)));
                } else if let Some(sc) = inferred_scope {
                    obj.insert("scope_id".to_owned(), json!(ScopeId::from(sc)));
                }
                if let Some(c) = choice {
                    obj.insert("chosen_option".to_owned(), json!(c));
                }
                if let Some(r) = rationale {
                    obj.insert("rationale".to_owned(), json!(r));
                }
            }
            let val = client.call("card.resolve", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("resolved card {bare_card_id}");
            }
        }
        CardCommands::Cancel {
            card_id,
            swarm,
            from,
            rationale,
        } => {
            let (bare_card_id, inferred_scope) = parse_qualified_card_id(&card_id);
            let explicit_swarm = swarm.or_else(|| non_empty_env_string(ENV_EPSILON_SWARM));
            let sender = from
                .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
                .unwrap_or_else(|| "user".to_owned());
            let mut params = json!({
                "card_id": bare_card_id,
                "from": sender,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(sw) = explicit_swarm {
                    obj.insert("swarm_id".to_owned(), json!(SwarmId::from(sw)));
                } else if let Some(sc) = inferred_scope {
                    obj.insert("scope_id".to_owned(), json!(ScopeId::from(sc)));
                }
                if let Some(r) = rationale {
                    obj.insert("rationale".to_owned(), json!(r));
                }
            }
            let val = client.call("card.cancel", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("cancelled card {bare_card_id}");
            }
        }
        CardCommands::List {
            swarm,
            to,
            state,
            kind,
            parent,
            thread,
            open,
        } => {
            let resolved_swarm = swarm.or_else(|| non_empty_env_string(ENV_EPSILON_SWARM));
            let mut params = serde_json::Map::new();
            if let Some(ref sw) = resolved_swarm {
                params.insert("swarm_id".to_owned(), json!(sw));
            }
            if let Some(t) = to {
                params.insert("to".to_owned(), json!(t));
            }
            if let Some(s) = state {
                params.insert("state".to_owned(), json!(s));
            }
            if let Some(k) = kind {
                params.insert("kind".to_owned(), json!(k));
            }
            if let Some(p) = parent {
                params.insert("parent_card_id".to_owned(), json!(p));
            }
            if let Some(th) = thread {
                params.insert("thread_id".to_owned(), json!(th));
            }
            if open {
                params.insert("open_only".to_owned(), json!(true));
            }
            let val = client.call("card.list", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let cards: Vec<Card> = val
                    .get("cards")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                let label = val
                    .get("node_label")
                    .and_then(Value::as_str)
                    .or(remote_label);
                println!("{}", format_card_list_with_node(&cards, label));
            }
        }
        CardCommands::Show { card_id, swarm } => {
            let (bare_card_id, inferred_scope) = parse_qualified_card_id(&card_id);
            let resolved_swarm = swarm.or_else(|| non_empty_env_string(ENV_EPSILON_SWARM));
            if let (Some(sw), Some(inferred)) =
                (resolved_swarm.as_deref(), inferred_scope.as_deref())
                && sw.trim() != inferred
            {
                return Err(CliError::Usage(format!(
                    "conflicting `--swarm {sw}` and qualified card scope '{inferred}'"
                )));
            }
            let mut params = json!({ "card_id": bare_card_id });
            if let Some(obj) = params.as_object_mut() {
                if let Some(ref sw) = resolved_swarm {
                    obj.insert("swarm_id".to_owned(), json!(sw));
                } else if let Some(ref sc) = inferred_scope {
                    obj.insert("scope_id".to_owned(), json!(sc));
                }
            }
            let val = client.call("card.show", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("{}", format_card_show_human(&val, remote_label)?);
            }
        }
        CardCommands::Await {
            card_id,
            swarm,
            timeout,
        } => {
            let (bare_card_id, inferred_scope) = parse_qualified_card_id(&card_id);
            let timeout_dur = match timeout.as_deref() {
                Some(raw) => parse_duration_str(raw).map_err(CliError::Usage)?,
                None => DEFAULT_CARD_AWAIT_TIMEOUT,
            };
            let explicit_swarm = swarm.or_else(|| non_empty_env_string(ENV_EPSILON_SWARM));
            if let (Some(sw), Some(inferred)) =
                (explicit_swarm.as_deref(), inferred_scope.as_deref())
                && sw.trim() != inferred
            {
                return Err(CliError::Usage(format!(
                    "conflicting `--swarm {sw}` and qualified card scope '{inferred}'"
                )));
            }
            let (scope_id, swarm_id) = if let Some(sw) = explicit_swarm {
                let sw_id = SwarmId::from(sw);
                (ScopeId::from(sw_id.as_str()), Some(sw_id))
            } else {
                // Discover the owning scope (and optional Swarm) from `card.show` before subscribing.
                let mut show_params = json!({ "card_id": bare_card_id });
                if let Some(ref sc) = inferred_scope
                    && let Some(obj) = show_params.as_object_mut()
                {
                    obj.insert("scope_id".to_owned(), json!(sc));
                }
                let val = client.call("card.show", show_params).await?;
                let card: Card =
                    serde_json::from_value(val.get("card").cloned().unwrap_or(Value::Null))
                        .map_err(|err| {
                            CliError::Usage(format!("invalid card.show response: {err}"))
                        })?;
                let discovered_scope = ScopeId::from(card.effective_scope_id());
                let discovered_swarm =
                    (!card.swarm_id.as_str().trim().is_empty()).then_some(card.swarm_id);
                (discovered_scope, discovered_swarm)
            };
            finish_await_output_in_scope(
                client,
                &scope_id,
                swarm_id.as_ref(),
                &bare_card_id,
                timeout_dur,
                json_out,
            )
            .await?;
        }
    }
    Ok(())
}

async fn finish_await_output_in_scope(
    client: &RpcClient,
    scope_id: &ScopeId,
    swarm_id: Option<&SwarmId>,
    card_id: &str,
    timeout: Duration,
    json_out: bool,
) -> CliResult<()> {
    match await_card_response_in_scope(client, scope_id, swarm_id, card_id, timeout).await? {
        CardAwaitOutcome::Responded(card) => {
            let latest_response = card.responses.last().cloned();
            if json_out {
                print_json(&json!({
                    "timed_out": false,
                    "card_id": card.card_id,
                    "state": card.state,
                    "response": latest_response,
                    "card": card,
                }))?;
            } else {
                println!("{}", format_card_detail(&card, &[]));
            }
            Ok(())
        }
        CardAwaitOutcome::TimedOut(card) => {
            if json_out {
                print_json(&json!({
                    "timed_out": true,
                    "card_id": card.card_id,
                    "state": card.state,
                    "card": card,
                }))?;
            }
            Err(CliError::Usage(format!(
                "timed out awaiting response for card '{}' after {}ms",
                card.card_id,
                timeout.as_millis()
            )))
        }
    }
}

fn format_card_origin_tag(node_label: Option<&str>) -> String {
    if let Some(label) = node_label.filter(|l| !l.trim().is_empty()) {
        return format!("[{label}] ");
    }
    String::new()
}

fn build_card_kind_from_cli(
    kind: Option<&str>,
    data_json: Option<&str>,
    type_tag: Option<&str>,
    title: Option<&str>,
    body_text: &str,
) -> CliResult<CardKind> {
    if let Some(raw) = data_json {
        let parsed_val: Value = serde_json::from_str(raw)
            .map_err(|err| CliError::Usage(format!("invalid `--data-json`: {err}")))?;
        if parsed_val.get("card_kind").is_some() {
            return serde_json::from_value::<CardKind>(parsed_val)
                .map_err(|err| CliError::Usage(format!("invalid CardKind `--data-json`: {err}")));
        }
        if kind.is_some_and(|k| k.eq_ignore_ascii_case("custom")) {
            let tag = type_tag.unwrap_or("custom.card").to_owned();
            return Ok(CardKind::Custom {
                type_tag: tag,
                schema_version: 1,
                body_md: body_text.to_owned(),
                actions: Vec::new(),
                data_json: Some(parsed_val),
            });
        }
        return Err(CliError::Usage(
            "`--data-json` must include `\"card_kind\"` unless `--kind custom` is specified"
                .to_owned(),
        ));
    }

    match kind
        .unwrap_or("question")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "question" => Ok(CardKind::Question {
            prompt: body_text.to_owned(),
            choices: Vec::new(),
            multi_select: false,
            allow_freeform: true,
        }),
        "handoff" => Ok(CardKind::Handoff {
            branch: None,
            commit: None,
            tree: None,
            checks: Vec::new(),
            summary: body_text.to_owned(),
        }),
        "artifact" => Ok(CardKind::Artifact {
            title: title.unwrap_or("Artifact").to_owned(),
            media_type: "text/markdown".to_owned(),
            path: None,
            preview: Some(body_text.to_owned()),
            reference: None,
            files: Vec::new(),
            source_session_id: None,
            source_entry_id: None,
            pinned: false,
        }),
        "alert" => Ok(CardKind::Alert {
            severity: AlertSeverity::Warning,
            code: "alert".to_owned(),
            summary: body_text.to_owned(),
            details: BTreeMap::new(),
        }),
        "custom" => Ok(CardKind::Custom {
            type_tag: type_tag.unwrap_or("custom.card").to_owned(),
            schema_version: 1,
            body_md: body_text.to_owned(),
            actions: Vec::new(),
            data_json: None,
        }),
        other => Err(CliError::Usage(format!(
            "`--kind {other}` requires `--data-json` with structured fields"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{Cli, Commands};
    use clap::Parser;

    #[test]
    fn parse_duration_str_handles_units_and_rejects_zero() {
        assert_eq!(
            parse_duration_str("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(parse_duration_str("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration_str("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration_str("1h").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse_duration_str("45").unwrap(), Duration::from_secs(45));
        assert!(parse_duration_str("0s").is_err());
        assert!(parse_duration_str("").is_err());
        assert!(parse_duration_str("abc").is_err());
    }

    #[test]
    fn parse_choice_spec_supports_explicit_id_and_auto_slug() {
        let explicit = parse_choice_spec("hr=Hyperrepo backend", 0).unwrap();
        assert_eq!(explicit.id, "hr");
        assert_eq!(explicit.label, "Hyperrepo backend");

        let auto = parse_choice_spec("Git Worktree", 1).unwrap();
        assert_eq!(auto.id, "git-worktree");
        assert_eq!(auto.label, "Git Worktree");

        assert!(parse_choice_spec("   ", 0).is_err());
        assert!(parse_choice_spec("=Missing id", 0).is_err());
    }

    #[test]
    fn cli_parses_card_ask_and_await_subcommands() {
        let cli = Cli::try_parse_from([
            "epsilon",
            "card",
            "ask",
            "--swarm",
            "sw-1",
            "--choice",
            "a=Option A",
            "--choice",
            "b=Option B",
            "--wait",
            "--timeout",
            "15s",
            "--json",
            "Which",
            "option?",
        ])
        .expect("parse card ask");
        match cli.command {
            Some(Commands::Card(card_args)) => {
                assert!(card_args.json);
                match card_args.command {
                    CardCommands::Ask {
                        swarm,
                        choices,
                        wait,
                        timeout,
                        prompt,
                        ..
                    } => {
                        assert_eq!(swarm.as_deref(), Some("sw-1"));
                        assert_eq!(choices, vec!["a=Option A", "b=Option B"]);
                        assert!(wait);
                        assert_eq!(timeout.as_deref(), Some("15s"));
                        assert_eq!(prompt, vec!["Which", "option?"]);
                    }
                    other => panic!("expected Ask, got {other:?}"),
                }
            }
            other => panic!("expected Card command, got {other:?}"),
        }

        let cli_await = Cli::try_parse_from([
            "epsilon",
            "card",
            "await",
            "op-card-1",
            "--timeout",
            "2s",
            "--json",
        ])
        .expect("parse card await");
        match cli_await.command {
            Some(Commands::Card(card_args)) => match card_args.command {
                CardCommands::Await {
                    card_id, timeout, ..
                } => {
                    assert_eq!(card_id, "op-card-1");
                    assert_eq!(timeout.as_deref(), Some("2s"));
                }
                other => panic!("expected Await, got {other:?}"),
            },
            other => panic!("expected Card command, got {other:?}"),
        }
    }

    #[test]
    fn card_03_parse_qualified_card_id_handles_bare_swarm_and_scope_ids() {
        assert_eq!(
            super::parse_qualified_card_id("op-123"),
            ("op-123".to_owned(), None)
        );
        assert_eq!(
            super::parse_qualified_card_id("card:sw-main:op-123"),
            ("op-123".to_owned(), Some("sw-main".to_owned()))
        );
        assert_eq!(
            super::parse_qualified_card_id("card:demo:card-42"),
            ("card-42".to_owned(), Some("demo".to_owned()))
        );
        assert_eq!(
            super::parse_qualified_card_id("card:scope:demo:card-42"),
            ("card-42".to_owned(), Some("scope:demo".to_owned()))
        );
    }

    async fn dispatch_respond(args: &[&str]) -> (CliResult<()>, Vec<(String, Value)>) {
        use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let prefix = ["epsilon", "card", "respond", "--swarm", "sw-1"];
        let cli = crate::commands::parse_cli_from(prefix.into_iter().chain(args.iter().copied()))
            .unwrap();
        assert!(cli.node.is_none());
        let Some(Commands::Card(cmd)) = cli.command else {
            panic!("expected card")
        };
        let (client, server) = tokio::io::duplex(1024);
        let (reader, writer) = tokio::io::split(client);
        let rpc =
            RpcClient::connect_io(reader, writer).with_default_caller_token(Some("test".into()));
        let mut calls = Vec::new();
        let (result, ()) = tokio::join!(
            async move { run_card_command(&rpc, None, cmd).await },
            async {
                let (reader, mut writer) = tokio::io::split(server);
                let mut lines = BufReader::new(reader).lines();
                while let Some(line) = lines.next_line().await.unwrap() {
                    let req: RpcRequest = serde_json::from_str(&line).unwrap();
                    let result = match req.method.as_str() {
                        "mesh.gateway.snapshot" => json!({"local_peer_id":"local","nodes":[{
                            "peer_id":"other","label":"remote","trust_tier":"dev_server",
                            "is_local":false,"online":true
                        }]}),
                        "inbox.respond" => json!({"remote_result":{"card":{"state":"resolved"}}}),
                        "card.respond" => json!({"card":{"state":"responded"}}),
                        method => panic!("unexpected RPC {method}"),
                    };
                    calls.push((req.method, req.params));
                    let frame = ServerFrame::response(RpcResponse::ok(req.id, result));
                    let mut wire = serde_json::to_vec(&frame).unwrap();
                    wire.push(b'\n');
                    writer.write_all(&wire).await.unwrap();
                }
            }
        );
        (result, calls)
    }

    #[tokio::test]
    async fn remote_respond_forwards_all_choices_state_data_and_provenance() {
        let (result, calls) = dispatch_respond(&[
            "card:sw-1:op-1",
            "--node=remote",
            "--from=worker",
            "--choice=b",
            "--choice=a",
            "--state=resolved",
            r#"--data-json={"notes":[1,2]}"#,
            "--action=archive",
            "--delegated-by=user",
            "all",
            "done",
        ])
        .await;
        result.unwrap();
        assert_eq!(
            calls,
            [
                (
                    "mesh.gateway.snapshot".into(),
                    json!({"refresh_remote":false})
                ),
                (
                    "inbox.respond".into(),
                    json!({
                        "card_id":"card:sw-1:op-1", "swarm_id":"sw-1", "peer_id":"other",
                        "from":"worker", "delegated_by":"user", "caller_token":"test",
                        "selected_choices":["b","a"], "next_state":"resolved", "data_json":{"notes":[1,2]},
                        "action":"archive", "answer":"all done", "body":"all done"
                    })
                ),
            ]
        );
    }

    #[tokio::test]
    async fn single_choice_preserves_local_and_remote_routes() {
        let args = |node| {
            [
                "card:sw-1:op-1",
                "--node",
                node,
                "--from=worker",
                "--choice=a",
                "done",
            ]
        };
        let (result, remote) = dispatch_respond(&args("remote")).await;
        result.unwrap();
        assert_eq!(remote[1].0, "inbox.respond");
        assert_eq!(remote[1].1["selected_choice"], "a");
        assert!(remote[1].1.get("selected_choices").is_none());

        let (result, local) = dispatch_respond(&args("local")).await;
        result.unwrap();
        assert_eq!(local[1].0, "card.respond");
        assert_eq!(
            local[1].1,
            json!({
                "card_id":"op-1", "swarm_id":"sw-1", "from":"worker", "caller_token":"test",
                "selected_choices":["a"], "text":"done"
            })
        );
    }

    #[tokio::test]
    async fn remote_respond_rejects_bad_inputs_before_rpc() {
        for (id, flag, expected) in [
            ("op-1", "--state=invalid", "unknown card lifecycle state"),
            ("op-1", "--data-json={", "invalid `--data-json`"),
            ("card:sw-2:op-1", "--choice=a", "conflicting `--swarm"),
        ] {
            let (result, calls) = dispatch_respond(&[id, "--node", "remote", flag, "done"]).await;
            assert!(matches!(result, Err(CliError::Usage(msg)) if msg.contains(expected)));
            assert!(calls.is_empty(), "{calls:?}");
        }
    }

    #[tokio::test]
    async fn respond_validates_payload_before_sending_an_approval_action() {
        use epsilon_proto::{MAX_CARD_BODY_BYTES, MAX_CARD_CHOICES, MAX_CARD_DATA_JSON_BYTES};

        async fn rejected(args: &[&str], field: &str) {
            let (result, calls) = dispatch_respond(args).await;
            assert!(matches!(result, Err(CliError::Usage(msg))
                if msg.contains(field) && !msg.contains("private-content")));
            assert!(
                calls
                    .iter()
                    .all(|(method, _)| method == "mesh.gateway.snapshot")
            );
        }

        let data = json!({"private-content": "x".repeat(MAX_CARD_DATA_JSON_BYTES)});
        let json_flag = format!("--data-json={data}");
        let text = format!("private-content{}", "x".repeat(MAX_CARD_BODY_BYTES));
        for (arg, field) in [
            ("--state=open", "next_state"),
            ("--state=expired", "next_state"),
            (json_flag.as_str(), "data_json"),
            (text.as_str(), "text"),
        ] {
            rejected(
                &["op-1", "--from=user", "--action=deny", "--node=remote", arg],
                field,
            )
            .await;
            rejected(&["op-1", "--from=user", "--action=deny", arg], field).await;
        }

        let choices: Vec<_> = (0..=MAX_CARD_CHOICES)
            .map(|i| format!("--choice={i}"))
            .collect();
        let mut args = vec!["op-1", "--from=user", "--action=deny", "--node=remote"];
        args.extend(choices.iter().map(String::as_str));
        rejected(&args, "selected_choices").await;

        // A repeated flag does not exceed the limit and stays intact on the wire.
        *args.last_mut().unwrap() = "--choice=0";
        let (result, calls) = dispatch_respond(&args).await;
        result.unwrap();
        assert_eq!(calls[1].0, "inbox.respond");
        assert_eq!(calls[1].1["selected_choices"][MAX_CARD_CHOICES], "0");
    }

    #[test]
    fn remote_respond_reports_wrapped_state_and_delivery() {
        let format = |result| {
            format_card_respond_human("op-1", &json!({"remote_result":result}), Some("remote"))
        };
        let message = "responded to card op-1 on node remote";
        assert_eq!(
            format(json!({"card":{"state":"resolved"}, "delivery_status":"recorded"})),
            format!("{message} (state=resolved, delivery=recorded (target not resumed))")
        );
        assert_eq!(
            format(json!({"card":{"state":"responded"}, "response":{
                "delivery_status":"resumed","resumed_targets":["worker"]
            }})),
            format!("{message} (state=responded, delivery=resumed (@worker))")
        );
        assert_eq!(
            format(json!({"card":{"state":"resolved"}})),
            format!("{message} (state=resolved)")
        );
    }

    #[test]
    fn card_show_and_respond_render_advisory_and_recorded_vs_resumed_delivery() {
        let show_payload = json!({
            "card": {
                "card_id": "card-1",
                "swarm_id": "sw-1",
                "seq": 2,
                "from": "maker-1",
                "to": ["@user"],
                "title": "Confirm schema",
                "kind": {
                    "card_kind": "question",
                    "prompt": "Use v2?",
                    "choices": [],
                    "multi_select": false,
                    "allow_freeform": true
                },
                "state": "responded",
                "created_at_ms": 100,
                "responses": [
                    {
                        "response_id": "r-1",
                        "card_id": "card-1",
                        "from": "user",
                        "selected_choices": [],
                        "text": "Yes",
                        "created_at_ms": 110,
                        "delivery_status": "recorded"
                    },
                    {
                        "response_id": "r-2",
                        "card_id": "card-1",
                        "from": "user",
                        "selected_choices": [],
                        "text": "Proceed",
                        "created_at_ms": 120,
                        "delivery_status": "resumed",
                        "resumed_targets": ["coordinator", "maker-1"]
                    }
                ]
            },
            "triage": {
                "actor": "cos.atlas",
                "recommendation": "Schema v2 is backwards compatible."
            },
            "children": []
        });
        let shown = super::format_card_show_human(&show_payload, None).expect("format show");
        assert!(
            shown.contains("Advisory · cos.atlas: Schema v2 is backwards compatible."),
            "shown:\n{shown}"
        );
        assert!(
            shown.contains("r-1 [user] [answer: recorded (not resumed)]: Yes"),
            "shown:\n{shown}"
        );
        assert!(
            shown.contains("r-2 [user] [answer: resumed @coordinator, @maker-1]: Proceed"),
            "shown:\n{shown}"
        );

        let recorded_resp = super::format_card_respond_human(
            "card-1",
            &json!({ "card": { "state": "responded" }, "delivery_status": "recorded" }),
            None,
        );
        assert!(
            recorded_resp.contains("recorded (target not resumed)"),
            "recorded_resp: {recorded_resp}"
        );

        let resumed_resp = super::format_card_respond_human(
            "card-1",
            &json!({
                "card": { "state": "responded" },
                "delivery_status": "resumed",
                "resumed_targets": ["coordinator"]
            }),
            None,
        );
        assert!(
            resumed_resp.contains("resumed (@coordinator)"),
            "resumed_resp: {resumed_resp}"
        );

        let legacy_resp = super::format_card_respond_human(
            "card-1",
            &json!({ "card": { "state": "responded" } }),
            None,
        );
        assert_eq!(legacy_resp, "responded to card card-1 (state=responded)");
    }
}
