//! Pure deterministic CLI-side Board routing visibility and causal response analysis.
//!
//! Zero I/O, zero wall-clock reads, deterministic `BTreeMap`/`BTreeSet` ordering only.
//! Preserves daemon routing semantics and intentional CommonMark code-quoting without
//! mutating message bodies or auto-reposting.
//!
//! Clearly distinguishes four separate states:
//! 1. Routing (addressed `effective_mentions` from `--to` and body prose)
//! 2. Wake (daemon wake-up list on `board.post`; not recorded in `board.list` history)
//! 3. Direct causal response (`resolves_op_id == target.op_id` or `reply_to == target.op_id`,
//!    which records a direct response and does NOT prove acceptance, since a reply may be a refusal)
//! 4. Unconfirmed delivery (routed recipients with no direct causal response to the entry;
//!    shared `thread_id` chatter and later unlinked posts NEVER clear `unconfirmed`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use epsilon_core::{CanonicalBoardKind, canonical_board_kind, parse_mentions};
use epsilon_proto::{BoardEntry, BoardEntryKind};
use serde::Serialize;
use serde_json::Value;

/// Mentions appearing inside CommonMark inline code spans or fenced code blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct CodeQuotedMentions {
    pub inline: Vec<String>,
    pub fenced: Vec<String>,
}

/// Deterministic routing breakdown for a single board post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BoardRoutingAnalysis {
    pub effective_mentions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_to: Option<Vec<String>>,
    pub body_mentions: Vec<String>,
    pub body_routing_ignored: bool,
    pub explicit_only_mentions: Vec<String>,
    pub zero_routed: bool,
    pub unrouted_inline_code_mentions: Vec<String>,
    pub unrouted_fenced_code_mentions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub woken_members: Option<Vec<String>>,
}

/// Honest daemon wake-up provenance for historical `board.list` inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WakeStatus {
    NotRecordedInBoardLog,
}

/// Direct causal link from a subsequent board entry to the exact target `op_id`.
///
/// Only exact `resolves_op_id == target.op_id` or `reply_to == target.op_id` establish
/// a direct causal response. Shared `thread_id` or unlinked posts never count.
/// Note that a direct causal response may still be a refusal and does not prove acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExplicitResponseKind {
    Resolves,
    ReplyTo,
}

impl ExplicitResponseKind {
    fn priority_rank(self) -> u8 {
        match self {
            Self::Resolves => 0,
            Self::ReplyTo => 1,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Resolves => "resolves",
            Self::ReplyTo => "reply_to",
        }
    }
}

/// Strongest direct causal response from one member targeting the exact `target.op_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ExplicitResponse {
    pub member: String,
    pub seq: u64,
    pub kind: ExplicitResponseKind,
}

/// Earliest subsequent unlinked board post by an unconfirmed member (diagnostic only;
/// never clears `unconfirmed` and never implies acceptance or acknowledgment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnlinkedPostActivity {
    pub member: String,
    pub seq: u64,
}

/// Read-only wake/response/unconfirmed status derived from durable board history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BoardDeliveryStatus {
    pub wake_status: WakeStatus,
    pub is_broadcast: bool,
    pub self_mentioned: bool,
    pub tracked_recipients: Vec<String>,
    pub explicit_responses: Vec<ExplicitResponse>,
    pub unconfirmed: Vec<String>,
    pub later_unlinked_posts: Vec<UnlinkedPostActivity>,
    pub broadcast_explicit_responses: Vec<ExplicitResponse>,
    pub broadcast_unlinked_posts: Vec<UnlinkedPostActivity>,
}

/// Read-only routing and delivery/response report for one durable board entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BoardRoutingReport {
    pub seq: u64,
    pub kind: BoardEntryKind,
    pub from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub routing: BoardRoutingAnalysis,
    pub delivery: BoardDeliveryStatus,
}

/// Extract `@name` tokens inside CommonMark inline code spans (`inline`) and fenced code
/// blocks (`fenced`), mirroring the exact fence, paragraph, backtick-run, and token boundary
/// rules of `epsilon_core::parse_mentions`.
pub(crate) fn extract_code_quoted_mentions(body: &str) -> CodeQuotedMentions {
    let mut inline_targets = BTreeSet::new();
    let mut fenced_targets = BTreeSet::new();

    let bytes = body.as_bytes();
    let mut fence: Option<(u8, usize)> = None;
    let mut para_start: Option<usize> = None;
    let mut line_start = 0usize;

    while line_start < bytes.len() {
        let mut line_end = line_start;
        while line_end < bytes.len() && bytes[line_end] != b'\n' {
            line_end += 1;
        }
        let next_line_start = if line_end < bytes.len() {
            line_end + 1
        } else {
            line_end
        };
        let raw_line = &bytes[line_start..line_end];
        let content_end = if raw_line.ends_with(b"\r") {
            line_end - 1
        } else {
            line_end
        };
        let line = &bytes[line_start..content_end];

        if let Some((fence_char, fence_len)) = fence {
            if is_closing_fence(line, fence_char, fence_len) {
                fence = None;
            } else {
                scan_mention_tokens(&body[line_start..content_end], &mut fenced_targets);
            }
        } else if let Some(opened) = parse_opening_fence(line) {
            if let Some(start) = para_start.take() {
                scan_inline_code_mentions_in_paragraph(
                    &body[start..line_start],
                    &mut inline_targets,
                );
            }
            fence = Some(opened);
        } else if is_blank_line(line) {
            if let Some(start) = para_start.take() {
                scan_inline_code_mentions_in_paragraph(
                    &body[start..line_start],
                    &mut inline_targets,
                );
            }
        } else if para_start.is_none() {
            para_start = Some(line_start);
        }

        line_start = next_line_start;
    }

    if let Some(start) = para_start {
        scan_inline_code_mentions_in_paragraph(&body[start..], &mut inline_targets);
    }

    CodeQuotedMentions {
        inline: inline_targets.into_iter().collect(),
        fenced: fenced_targets.into_iter().collect(),
    }
}

/// Extract normalized, sorted, deduplicated member names from `wake_ups[*].member`
/// in a `board.post` RPC response when the `wake_ups` array is present.
pub(crate) fn extract_woken_members_from_post_response(val: &Value) -> Option<Vec<String>> {
    let arr = val.get("wake_ups")?.as_array()?;
    let raw: Vec<String> = arr
        .iter()
        .filter_map(|item| {
            item.get("member")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    Some(parse_mentions("", &raw))
}

/// Derive a deterministic routing breakdown for a board post from its body, kind,
/// optional explicit `--to` recipients, effective mentions, and optional woken members.
pub(crate) fn analyze_post_routing(
    body: &str,
    kind: BoardEntryKind,
    explicit_to: Option<&[String]>,
    effective_mentions: &[String],
    woken_members: Option<Vec<String>>,
) -> BoardRoutingAnalysis {
    let normalized_explicit_to = explicit_to.map(|raw| parse_mentions("", raw));
    let body_routing_ignored = matches!(kind, BoardEntryKind::Card | BoardEntryKind::CardResponse);
    let body_mentions = if body_routing_ignored {
        Vec::new()
    } else {
        parse_mentions(body, &[])
    };
    let normalized_effective = parse_mentions("", effective_mentions);

    let effective_set: BTreeSet<&str> = normalized_effective.iter().map(String::as_str).collect();
    let body_set: BTreeSet<&str> = body_mentions.iter().map(String::as_str).collect();

    let explicit_only_mentions: Vec<String> = normalized_effective
        .iter()
        .filter(|m| !body_set.contains(m.as_str()))
        .cloned()
        .collect();

    let zero_routed = normalized_effective.is_empty();

    let (unrouted_inline_code_mentions, unrouted_fenced_code_mentions) = if body_routing_ignored {
        (Vec::new(), Vec::new())
    } else {
        let code_quoted = extract_code_quoted_mentions(body);
        let inline = code_quoted
            .inline
            .into_iter()
            .filter(|m| !effective_set.contains(m.as_str()))
            .collect();
        let fenced = code_quoted
            .fenced
            .into_iter()
            .filter(|m| !effective_set.contains(m.as_str()))
            .collect();
        (inline, fenced)
    };

    let normalized_woken = woken_members.map(|raw| parse_mentions("", &raw));

    BoardRoutingAnalysis {
        effective_mentions: normalized_effective,
        explicit_to: normalized_explicit_to,
        body_mentions,
        body_routing_ignored,
        explicit_only_mentions,
        zero_routed,
        unrouted_inline_code_mentions,
        unrouted_fenced_code_mentions,
        woken_members: normalized_woken,
    }
}

/// Format post-send human-readable pure-ASCII routing and wake visibility lines
/// for `epsilon board post`, keeping routing distinct from wake and unconfirmed delivery.
pub(crate) fn format_post_routing_lines(analysis: &BoardRoutingAnalysis) -> Vec<String> {
    let effective_part = if analysis.zero_routed {
        "none (0 routed)".to_owned()
    } else {
        format_mention_list(&analysis.effective_mentions)
    };
    let explicit_part = analysis
        .explicit_to
        .as_deref()
        .map_or_else(|| "none".to_owned(), format_mention_list);
    let body_part = if analysis.body_routing_ignored {
        "ignored for card".to_owned()
    } else {
        format_mention_list(&analysis.body_mentions)
    };

    let mut lines = vec![format!(
        "  routing: effective=[{effective_part}] | explicit --to=[{explicit_part}] | body=[{body_part}]"
    )];

    if let Some(ref woke) = analysis.woken_members {
        if woke.is_empty() {
            lines.push("  wake: woke=[none]".to_owned());
        } else {
            lines.push(format!(
                "  wake: woke=[{}] (unconfirmed; wake is not a direct response or acceptance)",
                format_mention_list(woke)
            ));
        }
    }

    if let Some(note_line) = format_unrouted_code_note(analysis) {
        lines.push(note_line);
    }
    lines
}

/// Canonical swarm-qualified board actor identity `(swarm_id, member)` normalized to ASCII lowercase.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BoardActorIdentity {
    swarm_id: String,
    member: String,
}

impl BoardActorIdentity {
    fn parse(raw_from: &str, default_swarm_lower: &str) -> Self {
        let normalized = raw_from.trim().trim_start_matches('@').to_ascii_lowercase();
        if let Some(rest) = normalized.strip_prefix("swarm:")
            && let Some((src_swarm, member)) = rest.split_once('/')
            && !src_swarm.is_empty()
            && !member.is_empty()
            && !member.contains('/')
            && !member.contains(':')
            && !src_swarm.chars().any(char::is_whitespace)
            && !member.chars().any(char::is_whitespace)
        {
            return Self {
                swarm_id: src_swarm.to_owned(),
                member: member.to_owned(),
            };
        }
        Self {
            swarm_id: default_swarm_lower.to_owned(),
            member: normalized,
        }
    }

    fn canonical_qualified(&self) -> String {
        format!("swarm:{}/{}", self.swarm_id, self.member)
    }
}

fn synced_message(entry: &BoardEntry) -> bool {
    entry.kind == BoardEntryKind::Message
        && entry.payload.is_none()
        && entry
            .op_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty() && !id.chars().any(char::is_control))
        && entry.lamport_ts.is_some_and(|ts| ts > 0)
}

/// A local cursor can hide a reply to a synced Message. Legacy messages, Cards
/// and resolution targets retain their existing local-sequence behavior.
pub(super) fn may_have_earlier_response(entry: &BoardEntry) -> bool {
    entry.seq > 1
        && !entry.is_resolution_op()
        && !entry.mentions.is_empty()
        && synced_message(entry)
}

/// `seq` records local append order. A reply or Resolve can arrive before
/// its target during sync. Require an exact link and strictly later Lamport
/// time for that case. A clock or canonical tie-break alone proves no link.
fn is_reordered_response(entries: &[BoardEntry], target: &BoardEntry, other: &BoardEntry) -> bool {
    other.seq > 0
        && other.seq < target.seq
        && other.swarm_id == target.swarm_id
        && other.resolves_op_id.as_ref().or(other.reply_to.as_ref()) == target.op_id.as_ref()
        && other.op_id != target.op_id
        && synced_message(other)
        && other.lamport_ts > target.lamport_ts
        // An ambiguous operation ID cannot identify an exact pair.
        && !entries.iter().any(|e| {
            e.swarm_id == target.swarm_id
                && ((e.seq != target.seq && e.op_id == target.op_id)
                    || (e.seq != other.seq && e.op_id == other.op_id))
        })
}

/// Compute read-only routing and causal delivery/response status for `entries[index]`
/// against the full ordered board slice `entries`.
pub(crate) fn analyze_board_entry_routing_report(
    entries: &[BoardEntry],
    index: usize,
) -> BoardRoutingReport {
    let target = &entries[index];
    let routing = analyze_post_routing(&target.body, target.kind, None, &target.mentions, None);

    let target_swarm_lower = target.swarm_id.as_str().trim().to_ascii_lowercase();
    let sender_id = BoardActorIdentity::parse(&target.from, &target_swarm_lower);
    let is_self_mention =
        |m: &str| sender_id.swarm_id == target_swarm_lower && sender_id.member == m;

    let is_broadcast = routing.effective_mentions.iter().any(|m| m == "all");
    let self_mentioned = !sender_id.member.is_empty()
        && routing
            .effective_mentions
            .iter()
            .any(|m| is_self_mention(m));

    let tracked_recipients: Vec<String> = routing
        .effective_mentions
        .iter()
        .filter(|m| m.as_str() != "all" && !is_self_mention(m))
        .cloned()
        .collect();
    let tracked_set: BTreeSet<&str> = tracked_recipients.iter().map(String::as_str).collect();

    let mut best_tracked_explicit: BTreeMap<String, ExplicitResponse> = BTreeMap::new();
    let mut best_broadcast_explicit: BTreeMap<String, ExplicitResponse> = BTreeMap::new();
    let mut earliest_tracked_unlinked: BTreeMap<String, u64> = BTreeMap::new();
    let mut earliest_broadcast_unlinked: BTreeMap<String, u64> = BTreeMap::new();

    let check_earlier = may_have_earlier_response(target);
    for other in entries {
        if other.seq <= target.seq
            && !(check_earlier && is_reordered_response(entries, target, other))
        {
            continue;
        }
        if canonical_board_kind(other) == CanonicalBoardKind::Event {
            continue;
        }
        let other_id = BoardActorIdentity::parse(&other.from, &target_swarm_lower);
        if other_id.member.is_empty() || other_id == sender_id {
            continue;
        }
        let is_local_member = other_id.swarm_id == target_swarm_lower;
        let other_qualified = other_id.canonical_qualified();
        let broadcast_label = if is_local_member {
            other_id.member.as_str()
        } else {
            other_qualified.as_str()
        };

        // 1. Direct resolution targeting exact `target.op_id`.
        if target.op_id.is_some() && other.resolves_op_id == target.op_id {
            if is_local_member && tracked_set.contains(other_id.member.as_str()) {
                record_best_explicit(
                    &mut best_tracked_explicit,
                    &other_id.member,
                    other.seq,
                    ExplicitResponseKind::Resolves,
                );
            }
            if is_broadcast {
                record_best_explicit(
                    &mut best_broadcast_explicit,
                    broadcast_label,
                    other.seq,
                    ExplicitResponseKind::Resolves,
                );
            }
            continue;
        }

        // Skip resolution ops targeting a different entry completely.
        if other.is_resolution_op() {
            continue;
        }

        // 2. Direct reply targeting exact `target.op_id`.
        if target.op_id.is_some() && other.reply_to == target.op_id {
            if is_local_member && tracked_set.contains(other_id.member.as_str()) {
                record_best_explicit(
                    &mut best_tracked_explicit,
                    &other_id.member,
                    other.seq,
                    ExplicitResponseKind::ReplyTo,
                );
            }
            if is_broadcast {
                record_best_explicit(
                    &mut best_broadcast_explicit,
                    broadcast_label,
                    other.seq,
                    ExplicitResponseKind::ReplyTo,
                );
            }
            continue;
        }

        // Omit replies explicitly targeting a different op_id (e.g. a sibling instruction
        // in the same thread).
        if other.reply_to.is_some() {
            continue;
        }

        // Exclude posts explicitly placed in a different thread.
        if target.thread_id.is_some()
            && other.thread_id.is_some()
            && other.thread_id != target.thread_id
        {
            continue;
        }

        // Unlinked subsequent activity (including plain same-thread chatter):
        // NEVER clears `unconfirmed`; tracked strictly as a separate diagnostic.
        if is_local_member && tracked_set.contains(other_id.member.as_str()) {
            record_earliest_unlinked(&mut earliest_tracked_unlinked, &other_id.member, other.seq);
        }
        if is_broadcast {
            record_earliest_unlinked(&mut earliest_broadcast_unlinked, broadcast_label, other.seq);
        }
    }

    let mut explicit_responses = Vec::new();
    let mut unconfirmed = Vec::new();
    let mut later_unlinked_posts = Vec::new();
    for recipient in &tracked_recipients {
        if let Some(resp) = best_tracked_explicit.remove(recipient) {
            explicit_responses.push(resp);
        } else {
            unconfirmed.push(recipient.clone());
            if let Some(seq) = earliest_tracked_unlinked.remove(recipient) {
                later_unlinked_posts.push(UnlinkedPostActivity {
                    member: recipient.clone(),
                    seq,
                });
            }
        }
    }

    let broadcast_unlinked_posts: Vec<UnlinkedPostActivity> = earliest_broadcast_unlinked
        .into_iter()
        .filter(|(member, _)| !best_broadcast_explicit.contains_key(member))
        .map(|(member, seq)| UnlinkedPostActivity { member, seq })
        .collect();
    let broadcast_explicit_responses: Vec<ExplicitResponse> =
        best_broadcast_explicit.into_values().collect();

    BoardRoutingReport {
        seq: target.seq,
        kind: target.kind,
        from: target.from.clone(),
        op_id: target.op_id.clone(),
        thread_id: target.thread_id.clone(),
        routing,
        delivery: BoardDeliveryStatus {
            wake_status: WakeStatus::NotRecordedInBoardLog,
            is_broadcast,
            self_mentioned,
            tracked_recipients,
            explicit_responses,
            unconfirmed,
            later_unlinked_posts,
            broadcast_explicit_responses,
            broadcast_unlinked_posts,
        },
    }
}

/// Format a read-only routing and delivery/response report as pure ASCII lines.
pub(crate) fn format_board_routing_report(report: &BoardRoutingReport) -> String {
    let mut header = format!("#{} [{}] from @{}", report.seq, report.kind, report.from);
    if let Some(ref oid) = report.op_id {
        header.push_str(&format!(" (op: {oid})"));
    }
    if let Some(ref tid) = report.thread_id {
        header.push_str(&format!(" (thread: {tid})"));
    }

    let effective_part = if report.routing.zero_routed {
        "none (0 routed)".to_owned()
    } else {
        format_mention_list(&report.routing.effective_mentions)
    };
    let body_part = if report.routing.body_routing_ignored {
        "ignored for card".to_owned()
    } else {
        format_mention_list(&report.routing.body_mentions)
    };
    let explicit_only_part = format_mention_list(&report.routing.explicit_only_mentions);

    let mut lines = vec![
        header,
        format!(
            "  routing: effective=[{effective_part}] | body=[{body_part}] | explicit-only=[{explicit_only_part}]"
        ),
    ];
    if let Some(note_line) = format_unrouted_code_note(&report.routing) {
        lines.push(note_line);
    }

    let mut delivery_line = if report.routing.zero_routed {
        "  delivery: wake=not-in-board-log | none (0 routed recipients)".to_owned()
    } else if report.delivery.is_broadcast && report.delivery.tracked_recipients.is_empty() {
        format!(
            "  delivery: wake=not-in-board-log | broadcast @all | explicit-responses=[{}]",
            format_explicit_response_list(&report.delivery.broadcast_explicit_responses)
        )
    } else if report.delivery.is_broadcast {
        format!(
            "  delivery: wake=not-in-board-log | explicit-responses=[{}] | unconfirmed=[{}] | broadcast @all | broadcast-explicit-responses=[{}]",
            format_explicit_response_list(&report.delivery.explicit_responses),
            format_mention_list(&report.delivery.unconfirmed),
            format_explicit_response_list(&report.delivery.broadcast_explicit_responses)
        )
    } else if report.delivery.tracked_recipients.is_empty() && report.delivery.self_mentioned {
        "  delivery: wake=not-in-board-log | none (self-mention only)".to_owned()
    } else {
        format!(
            "  delivery: wake=not-in-board-log | explicit-responses=[{}] | unconfirmed=[{}]",
            format_explicit_response_list(&report.delivery.explicit_responses),
            format_mention_list(&report.delivery.unconfirmed)
        )
    };

    let unlinked_items =
        if report.delivery.is_broadcast && report.delivery.tracked_recipients.is_empty() {
            &report.delivery.broadcast_unlinked_posts
        } else {
            &report.delivery.later_unlinked_posts
        };
    if !unlinked_items.is_empty() {
        delivery_line.push_str(&format!(
            " | later-unlinked=[{}]",
            format_unlinked_post_list(unlinked_items)
        ));
    }
    lines.push(delivery_line);
    if report.kind == BoardEntryKind::Message
        && report.op_id.is_none()
        && !report.delivery.unconfirmed.is_empty()
    {
        lines.push(
            "  note: This message has no operation ID, so Epsilon cannot match direct replies or resolutions to it."
                .to_owned(),
        );
    }

    lines.join("\n")
}

fn record_best_explicit(
    best: &mut BTreeMap<String, ExplicitResponse>,
    member: &str,
    seq: u64,
    kind: ExplicitResponseKind,
) {
    let candidate_key = (kind.priority_rank(), seq);
    let should_replace = match best.get(member) {
        None => true,
        Some(existing) => candidate_key < (existing.kind.priority_rank(), existing.seq),
    };
    if should_replace {
        best.insert(
            member.to_owned(),
            ExplicitResponse {
                member: member.to_owned(),
                seq,
                kind,
            },
        );
    }
}

fn record_earliest_unlinked(earliest: &mut BTreeMap<String, u64>, member: &str, seq: u64) {
    earliest
        .entry(member.to_owned())
        .and_modify(|existing| {
            if seq < *existing {
                *existing = seq;
            }
        })
        .or_insert(seq);
}

fn format_mention_list(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names
            .iter()
            .map(|name| format!("@{name}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn format_explicit_response_list(items: &[ExplicitResponse]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items
            .iter()
            .map(|ev| format!("@{} (#{} {})", ev.member, ev.seq, ev.kind.label()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn format_unlinked_post_list(items: &[UnlinkedPostActivity]) -> String {
    items
        .iter()
        .map(|item| {
            format!(
                "@{} (#{}; unconfirmed, not a direct response)",
                item.member, item.seq
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_unrouted_code_note(analysis: &BoardRoutingAnalysis) -> Option<String> {
    let mut segments = Vec::new();
    if !analysis.unrouted_inline_code_mentions.is_empty() {
        segments.push(format!(
            "inline=[{}]",
            format_mention_list(&analysis.unrouted_inline_code_mentions)
        ));
    }
    if !analysis.unrouted_fenced_code_mentions.is_empty() {
        segments.push(format!(
            "fenced=[{}]",
            format_mention_list(&analysis.unrouted_fenced_code_mentions)
        ));
    }
    if segments.is_empty() {
        None
    } else {
        Some(format!(
            "  note: unrouted code-quoted mentions (preserved as code, NOT routed): {}",
            segments.join(" | ")
        ))
    }
}

fn trim_leading_ws(line: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
        i += 1;
    }
    &line[i..]
}

fn is_blank_line(line: &[u8]) -> bool {
    trim_leading_ws(line).is_empty()
}

fn parse_opening_fence(line: &[u8]) -> Option<(u8, usize)> {
    let rest = trim_leading_ws(line);
    let first = *rest.first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let mut count = 0usize;
    while count < rest.len() && rest[count] == first {
        count += 1;
    }
    if count < 3 {
        return None;
    }
    let info = &rest[count..];
    // Per CommonMark, a backtick fence info string cannot contain backticks
    // (otherwise the line contains an inline code span such as ```@worker-1```).
    if first == b'`' && info.contains(&b'`') {
        return None;
    }
    Some((first, count))
}

fn is_closing_fence(line: &[u8], fence_char: u8, fence_len: usize) -> bool {
    let rest = trim_leading_ws(line);
    let mut count = 0usize;
    while count < rest.len() && rest[count] == fence_char {
        count += 1;
    }
    count >= fence_len && trim_leading_ws(&rest[count..]).is_empty()
}

fn scan_inline_code_mentions_in_paragraph(para: &str, inline_targets: &mut BTreeSet<String>) {
    let bytes = para.as_bytes();

    // Pre-index contiguous backtick runs by length for linear-pass matching with
    // zero quadratic backtracking on unclosed backticks.
    let mut runs_by_len: BTreeMap<usize, VecDeque<(usize, usize)>> = BTreeMap::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'`' {
            let start = idx;
            while idx < bytes.len() && bytes[idx] == b'`' {
                idx += 1;
            }
            runs_by_len
                .entry(idx - start)
                .or_default()
                .push_back((start, idx));
        } else {
            idx += 1;
        }
    }

    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let open_end = i;
            let run_len = open_end - run_start;
            if let Some(queue) = runs_by_len.get_mut(&run_len) {
                while let Some(&(pos, _)) = queue.front() {
                    if pos <= run_start {
                        queue.pop_front();
                    } else {
                        break;
                    }
                }
                if let Some(&(close_start, close_end)) = queue.front() {
                    queue.pop_front();
                    scan_mention_tokens(&para[open_end..close_start], inline_targets);
                    i = close_end;
                }
            }
            continue;
        }
        i += 1;
    }
}

fn scan_mention_tokens(slice: &str, targets: &mut BTreeSet<String>) {
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let preceded_by_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if !preceded_by_ident {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'-'
                        || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    let token = slice[start..end].to_ascii_lowercase();
                    targets.insert(token);
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_core::{
        BOARD_EVENT_TYPE_TAG, BoardEventPayload, CanonicalBoardKind, canonical_board_kind,
        parse_mentions,
    };
    use epsilon_proto::{
        BoardEntry, BoardEntryKind, BoardEventKind, BoardPayload, BoardResolution,
        BoardResolutionStatus, CardKind, CardPayload, SwarmId,
    };
    use serde_json::json;

    use super::{
        CodeQuotedMentions, ExplicitResponse, ExplicitResponseKind, UnlinkedPostActivity,
        WakeStatus, analyze_board_entry_routing_report, analyze_post_routing,
        extract_code_quoted_mentions, extract_woken_members_from_post_response,
        format_board_routing_report, format_post_routing_lines,
    };

    fn synth_entry(seq: u64, from: &str, mentions: &[&str], body: &str) -> BoardEntry {
        BoardEntry {
            seq,
            swarm_id: SwarmId::from("sw-synth"),
            from: from.to_owned(),
            delegated_by: None,
            mentions: mentions.iter().map(|s| (*s).to_owned()).collect(),
            body: body.to_owned(),
            ts_ms: 1_000 + seq * 10,
            op_id: Some(format!("op-{seq}")),
            origin_peer: None,
            lamport_ts: Some(seq),
            kind: BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        }
    }

    #[test]
    fn explicit_to_vs_body_mentions_normalization_and_separate_wake_line() {
        let explicit = vec![
            "@Lead-Alpha".to_owned(),
            " worker-1 ".to_owned(),
            "@worker-1".to_owned(),
        ];
        let body = "Checking in with @Worker-1 and @worker-2 on slice progress.";
        let effective = parse_mentions(body, &explicit);

        let analysis = analyze_post_routing(
            body,
            BoardEntryKind::Message,
            Some(&explicit),
            &effective,
            Some(vec![
                "Worker-2".to_owned(),
                "@lead-alpha".to_owned(),
                "worker-2".to_owned(),
            ]),
        );

        assert_eq!(
            analysis.effective_mentions,
            vec!["lead-alpha", "worker-1", "worker-2"]
        );
        assert_eq!(
            analysis.explicit_to,
            Some(vec!["lead-alpha".to_owned(), "worker-1".to_owned()])
        );
        assert_eq!(analysis.body_mentions, vec!["worker-1", "worker-2"]);
        assert_eq!(analysis.explicit_only_mentions, vec!["lead-alpha"]);
        assert!(!analysis.zero_routed);
        assert!(!analysis.body_routing_ignored);
        assert!(analysis.unrouted_inline_code_mentions.is_empty());
        assert!(analysis.unrouted_fenced_code_mentions.is_empty());
        assert_eq!(
            analysis.woken_members,
            Some(vec!["lead-alpha".to_owned(), "worker-2".to_owned()])
        );

        let lines = format_post_routing_lines(&analysis);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "  routing: effective=[@lead-alpha, @worker-1, @worker-2] | explicit --to=[@lead-alpha, @worker-1] | body=[@worker-1, @worker-2]"
        );
        assert_eq!(
            lines[1],
            "  wake: woke=[@lead-alpha, @worker-2] (unconfirmed; wake is not a direct response or acceptance)"
        );
    }

    #[test]
    fn synthetic_incident_analog_surfaces_four_unrouted_inline_workers() {
        let explicit = vec!["@lead-alpha".to_owned()];
        let body = "Assigning synthetic slices: `@worker-1`, `@worker-2`, `@worker-3`, and `@worker-4` please pick up your queued tasks.";
        let effective = parse_mentions(body, &explicit);
        assert_eq!(effective, vec!["lead-alpha"]);

        let analysis = analyze_post_routing(
            body,
            BoardEntryKind::Message,
            Some(&explicit),
            &effective,
            Some(vec!["lead-alpha".to_owned()]),
        );

        assert_eq!(analysis.effective_mentions, vec!["lead-alpha"]);
        assert!(analysis.body_mentions.is_empty());
        assert_eq!(analysis.explicit_only_mentions, vec!["lead-alpha"]);
        assert_eq!(
            analysis.unrouted_inline_code_mentions,
            vec!["worker-1", "worker-2", "worker-3", "worker-4"]
        );
        assert!(analysis.unrouted_fenced_code_mentions.is_empty());

        let lines = format_post_routing_lines(&analysis);
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "  routing: effective=[@lead-alpha] | explicit --to=[@lead-alpha] | body=[none]"
        );
        assert_eq!(
            lines[1],
            "  wake: woke=[@lead-alpha] (unconfirmed; wake is not a direct response or acceptance)"
        );
        assert_eq!(
            lines[2],
            "  note: unrouted code-quoted mentions (preserved as code, NOT routed): inline=[@worker-1, @worker-2, @worker-3, @worker-4]"
        );
        assert!(lines.iter().all(|l| l.is_ascii()));
    }

    #[test]
    fn markdown_fences_inline_spans_unclosed_backticks_emails_and_linear_time() {
        let body = concat!(
            "Prose ping @lead-alpha and email alice@example.com.\r\n",
            "Inline multi `` `@worker-1` `` and triple ```@worker-2``` plus `bob@example.com`.\r\n",
            "```sh\r\n",
            "epsilon board post --to @worker-3 \"hi alice@example.com\"\r\n",
            "```\r\n",
            "~~~txt\n",
            "Notify @worker-4 inside tilde fence\n",
            "~~~\n",
        );
        let routed = parse_mentions(body, &[]);
        assert_eq!(routed, vec!["lead-alpha"]);

        let quoted = extract_code_quoted_mentions(body);
        assert_eq!(
            quoted,
            CodeQuotedMentions {
                inline: vec!["worker-1".to_owned(), "worker-2".to_owned()],
                fenced: vec!["worker-3".to_owned(), "worker-4".to_owned()],
            }
        );

        let unclosed_fence = "Start\n```\n@worker-2 in unclosed fence\nStill fenced @worker-3";
        assert!(parse_mentions(unclosed_fence, &[]).is_empty());
        assert_eq!(
            extract_code_quoted_mentions(unclosed_fence),
            CodeQuotedMentions {
                inline: vec![],
                fenced: vec!["worker-2".to_owned(), "worker-3".to_owned()],
            }
        );

        let unclosed_inline = "Literal backtick `@worker-1 without closing";
        assert_eq!(parse_mentions(unclosed_inline, &[]), vec!["worker-1"]);
        assert_eq!(
            extract_code_quoted_mentions(unclosed_inline),
            CodeQuotedMentions::default()
        );

        let split_para = "Open `@worker-1\n\nClose @worker-2`";
        assert_eq!(
            parse_mentions(split_para, &[]),
            vec!["worker-1", "worker-2"]
        );
        assert_eq!(
            extract_code_quoted_mentions(split_para),
            CodeQuotedMentions::default()
        );

        let mut adversarial = String::new();
        for k in 1..=250 {
            for _ in 0..k {
                adversarial.push('`');
            }
            adversarial.push(' ');
        }
        adversarial.push_str("@worker-1");
        assert_eq!(parse_mentions(&adversarial, &[]), vec!["worker-1"]);
        assert_eq!(
            extract_code_quoted_mentions(&adversarial),
            CodeQuotedMentions::default()
        );
    }

    #[test]
    fn already_routed_mention_inside_code_is_not_flagged_as_unrouted() {
        let body = "Ping @worker-1 (`@worker-1` and `@worker-2`)\n```\n@worker-1 @worker-3\n```";
        let effective = parse_mentions(body, &[]);
        assert_eq!(effective, vec!["worker-1"]);

        let analysis =
            analyze_post_routing(body, BoardEntryKind::Message, Some(&[]), &effective, None);
        assert_eq!(analysis.unrouted_inline_code_mentions, vec!["worker-2"]);
        assert_eq!(analysis.unrouted_fenced_code_mentions, vec!["worker-3"]);

        // No wake line when woken_members is None.
        let lines = format_post_routing_lines(&analysis);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[1],
            "  note: unrouted code-quoted mentions (preserved as code, NOT routed): inline=[@worker-2] | fenced=[@worker-3]"
        );
    }

    #[test]
    fn zero_routed_and_card_body_routing_ignored() {
        let zero = analyze_post_routing(
            "Plain status note with no recipients.",
            BoardEntryKind::Message,
            Some(&[]),
            &[],
            Some(vec![]),
        );
        assert!(zero.zero_routed);
        let zero_lines = format_post_routing_lines(&zero);
        assert_eq!(zero_lines.len(), 2);
        assert_eq!(
            zero_lines[0],
            "  routing: effective=[none (0 routed)] | explicit --to=[none] | body=[none]"
        );
        assert_eq!(zero_lines[1], "  wake: woke=[none]");

        for kind in [BoardEntryKind::Card, BoardEntryKind::CardResponse] {
            let explicit = vec!["@lead-alpha".to_owned()];
            let card_body = "Body mentions @worker-1 and `@worker-2`\n```\n@worker-3\n```";
            let effective = parse_mentions("", &explicit);
            let card = analyze_post_routing(card_body, kind, Some(&explicit), &effective, None);
            assert!(card.body_routing_ignored);
            assert!(card.body_mentions.is_empty());
            assert!(card.unrouted_inline_code_mentions.is_empty());
            assert!(card.unrouted_fenced_code_mentions.is_empty());
            assert_eq!(card.explicit_only_mentions, vec!["lead-alpha"]);
            let lines = format_post_routing_lines(&card);
            assert_eq!(lines.len(), 1);
            assert_eq!(
                lines[0],
                "  routing: effective=[@lead-alpha] | explicit --to=[@lead-alpha] | body=[ignored for card]"
            );
        }
    }

    #[test]
    fn extract_woken_members_handles_present_empty_and_absent() {
        assert_eq!(extract_woken_members_from_post_response(&json!({})), None);
        assert_eq!(
            extract_woken_members_from_post_response(&json!({ "wake_ups": [] })),
            Some(vec![])
        );
        assert_eq!(
            extract_woken_members_from_post_response(&json!({
                "wake_ups": [
                    { "member": "Worker-2", "session_id": "s2" },
                    { "member": "worker-1", "session_id": "s1" },
                    { "member": "worker-2", "session_id": "s2" }
                ]
            })),
            Some(vec!["worker-1".to_owned(), "worker-2".to_owned()])
        );
    }

    #[test]
    fn direct_causal_responses_vs_unlinked_posts_and_unrelated_resolutions() {
        // #1: Earlier entry before target must never count.
        let e1 = synth_entry(1, "worker-1", &[], "earlier unrelated message");

        // #2: Target routed to worker-1..worker-4 plus self (lead-alpha) in thr-main.
        let mut e2 = synth_entry(
            2,
            "lead-alpha",
            &["lead-alpha", "worker-1", "worker-2", "worker-3", "worker-4"],
            "Task brief for @worker-1 @worker-2 @worker-3 @worker-4",
        );
        e2.thread_id = Some("thr-main".to_owned());

        // #3: Event entry from worker-4 must be ignored.
        let mut e3 = synth_entry(3, "worker-4", &[], "[event:member_state_changed] synthetic");
        e3.kind = BoardEntryKind::Card;
        e3.payload = Some(BoardPayload::Card(Box::new(CardPayload {
            title: Some("Synthetic event".to_owned()),
            parent_card_id: None,
            to: vec![],
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Custom {
                type_tag: BOARD_EVENT_TYPE_TAG.to_owned(),
                schema_version: 1,
                body_md: "synthetic event".to_owned(),
                actions: vec![],
                data_json: Some(
                    serde_json::to_value(BoardEventPayload {
                        event_kind: BoardEventKind::MemberStateChanged,
                        summary: "synthetic event".to_owned(),
                        details: BTreeMap::new(),
                    })
                    .expect("serialize board event"),
                ),
            },
        })));
        assert_eq!(canonical_board_kind(&e3), CanonicalBoardKind::Event);

        // #4: Unrelated explicit thread from worker-4 must be skipped completely.
        let mut e4 = synth_entry(4, "worker-4", &[], "different thread chatter");
        e4.thread_id = Some("thr-other".to_owned());

        // #5: Unrelated resolution op for a DIFFERENT op_id (op-999) from worker-4 in same
        // thread must be skipped completely (neither explicit response nor unlinked activity).
        let mut e5 = synth_entry(5, "worker-4", &[], "resolving unrelated op");
        e5.thread_id = Some("thr-main".to_owned());
        e5.resolves_op_id = Some("op-999".to_owned());
        e5.resolution = Some(BoardResolution {
            status: BoardResolutionStatus::Resolved,
            chosen_option: None,
            rationale: None,
            resolved_by: Some("worker-4".to_owned()),
            resolved_at_ms: Some(1_050),
            resolver_op_id: Some("op-5".to_owned()),
        });

        // #6: worker-1 posts an unlinked message, then #8 resolves op-2 directly (Resolves wins!).
        let e6 = synth_entry(6, "worker-1", &[], "general update");
        let mut e8 = synth_entry(8, "worker-1", &[], "resolved op-2");
        e8.resolves_op_id = Some("op-2".to_owned());
        e8.resolution = Some(BoardResolution {
            status: BoardResolutionStatus::Resolved,
            chosen_option: None,
            rationale: None,
            resolved_by: Some("worker-1".to_owned()),
            resolved_at_ms: Some(1_080),
            resolver_op_id: Some("op-8".to_owned()),
        });

        // #7: worker-2 replies directly to op-2 (ReplyTo clears unconfirmed).
        let mut e7 = synth_entry(7, "worker-2", &[], "direct reply to op-2");
        e7.reply_to = Some("op-2".to_owned());

        // #9: worker-3 posts a later unlinked message (no reply_to / resolves_op_id):
        // MUST NOT clear worker-3 from `unconfirmed`; recorded only in `later_unlinked_posts`.
        let e9 = synth_entry(9, "worker-3", &[], "unrelated status update");

        // #10: sender lead-alpha posts again (must not count).
        let e10 = synth_entry(10, "lead-alpha", &[], "follow-up from sender");

        let entries = vec![e1, e2, e3, e4, e5, e6, e7, e8, e9, e10];
        let report = analyze_board_entry_routing_report(&entries, 1);

        assert_eq!(
            report.delivery.wake_status,
            WakeStatus::NotRecordedInBoardLog
        );
        assert!(report.delivery.self_mentioned);
        assert!(!report.delivery.is_broadcast);
        assert_eq!(
            report.delivery.tracked_recipients,
            vec!["worker-1", "worker-2", "worker-3", "worker-4"]
        );
        assert_eq!(
            report.delivery.explicit_responses,
            vec![
                ExplicitResponse {
                    member: "worker-1".to_owned(),
                    seq: 8,
                    kind: ExplicitResponseKind::Resolves,
                },
                ExplicitResponse {
                    member: "worker-2".to_owned(),
                    seq: 7,
                    kind: ExplicitResponseKind::ReplyTo,
                },
            ]
        );
        // Both worker-3 (later unlinked post) and worker-4 (event + other thread + unrelated
        // resolution op) MUST remain unconfirmed!
        assert_eq!(report.delivery.unconfirmed, vec!["worker-3", "worker-4"]);
        assert_eq!(
            report.delivery.later_unlinked_posts,
            vec![UnlinkedPostActivity {
                member: "worker-3".to_owned(),
                seq: 9,
            }]
        );

        let formatted = format_board_routing_report(&report);
        assert!(formatted.is_ascii());
        assert!(formatted.contains("#2 [message] from @lead-alpha (op: op-2) (thread: thr-main)"));
        assert!(formatted.contains(
            "  delivery: wake=not-in-board-log | explicit-responses=[@worker-1 (#8 resolves), @worker-2 (#7 reply_to)] | unconfirmed=[@worker-3, @worker-4] | later-unlinked=[@worker-3 (#9; unconfirmed, not a direct response)]"
        ));

        // JSON schema exposes the 4-way distinction cleanly.
        let report_json = serde_json::to_value(&report).expect("serialize report");
        assert_eq!(
            report_json["delivery"]["wake_status"],
            json!("not_recorded_in_board_log")
        );
        assert_eq!(
            report_json["delivery"]["unconfirmed"],
            json!(["worker-3", "worker-4"])
        );
        assert_eq!(
            report_json["delivery"]["later_unlinked_posts"],
            json!([{ "member": "worker-3", "seq": 9 }])
        );
    }

    #[test]
    fn unconfirmed_message_without_operation_id_explains_response_matching() {
        let mut message = synth_entry(1, "coordinator", &["worker-1"], "@worker-1 please check");
        message.op_id = None;
        message.thread_id = Some("thr-a".to_owned());
        let mut update = synth_entry(2, "worker-1", &[], "General update");
        update.thread_id = message.thread_id.clone();
        let entries = [message, update];

        for history in [&entries[..1], &entries[..]] {
            let report = analyze_board_entry_routing_report(history, 0);
            let text = format_board_routing_report(&report);
            assert!(text.contains("explicit-responses=[none] | unconfirmed=[@worker-1]"));
            assert!(text.ends_with(
                "\n  note: This message has no operation ID, so Epsilon cannot match direct replies or resolutions to it."
            ));
        }
    }

    #[test]
    fn missing_operation_id_note_excludes_identified_messages_cards_and_broadcast_only() {
        let identified = synth_entry(1, "coordinator", &["worker-1"], "Please check");
        let mut card = identified.clone();
        card.kind = BoardEntryKind::Card;
        card.op_id = None;
        let mut broadcast = synth_entry(2, "coordinator", &["all"], "Update for @all");
        broadcast.op_id = None;

        for entry in [identified, card, broadcast] {
            let report = analyze_board_entry_routing_report(&[entry], 0);
            let text = format_board_routing_report(&report);
            assert!(!text.contains("  note:"), "{text}");
        }
    }

    #[test]
    fn two_instructions_in_same_thread_require_exact_target_op_id() {
        // Two distinct instructions op-10 and op-11 in shared thread `thr-a`, both addressing
        // `@worker-1`.
        let mut op10 = synth_entry(
            10,
            "lead-alpha",
            &["worker-1"],
            "Instruction A for @worker-1",
        );
        op10.thread_id = Some("thr-a".to_owned());

        let mut op11 = synth_entry(
            11,
            "lead-alpha",
            &["worker-1"],
            "Instruction B for @worker-1",
        );
        op11.thread_id = Some("thr-a".to_owned());

        // worker-1 replies directly to op-11 (may even be a refusal) AND posts plain same-thread
        // chatter without `reply_to`.
        let mut reply_to_11 = synth_entry(
            12,
            "worker-1",
            &["lead-alpha"],
            "Cannot take Instruction B right now",
        );
        reply_to_11.thread_id = Some("thr-a".to_owned());
        reply_to_11.reply_to = Some("op-11".to_owned());

        let mut same_thread_chatter = synth_entry(13, "worker-1", &[], "General note in thr-a");
        same_thread_chatter.thread_id = Some("thr-a".to_owned());

        let entries = vec![op10, op11, reply_to_11, same_thread_chatter];

        // op-10 MUST stay unconfirmed: neither `reply_to: op-11` nor plain same-thread chatter
        // establishes a direct response to op-10!
        let r10 = analyze_board_entry_routing_report(&entries, 0);
        assert!(r10.delivery.explicit_responses.is_empty());
        assert_eq!(r10.delivery.unconfirmed, vec!["worker-1"]);
        assert_eq!(
            r10.delivery.later_unlinked_posts,
            vec![UnlinkedPostActivity {
                member: "worker-1".to_owned(),
                seq: 13,
            }]
        );

        // op-11 receives the direct causal response from #12 (`reply_to`), without claiming
        // acceptance.
        let r11 = analyze_board_entry_routing_report(&entries, 1);
        assert_eq!(
            r11.delivery.explicit_responses,
            vec![ExplicitResponse {
                member: "worker-1".to_owned(),
                seq: 12,
                kind: ExplicitResponseKind::ReplyTo,
            }]
        );
        assert!(r11.delivery.unconfirmed.is_empty());
        assert!(r11.delivery.later_unlinked_posts.is_empty());

        // Plain same-thread chatter alone (without any reply_to) leaves op-10 unconfirmed too.
        let chatter_only = vec![entries[0].clone(), entries[3].clone()];
        let r10_chatter = analyze_board_entry_routing_report(&chatter_only, 0);
        assert!(r10_chatter.delivery.explicit_responses.is_empty());
        assert_eq!(r10_chatter.delivery.unconfirmed, vec!["worker-1"]);
    }

    #[test]
    fn broadcast_all_and_zero_routed_delivery_reports() {
        let b1 = synth_entry(1, "lead-alpha", &["all"], "Broadcast @all update");
        let b2 = synth_entry(2, "lead-alpha", &[], "sender note");
        let mut b3 = synth_entry(3, "worker-2", &[], "direct reply to broadcast");
        b3.reply_to = Some("op-1".to_owned());
        let b4 = synth_entry(4, "worker-1", &[], "unlinked post by worker-1");
        let b5 = synth_entry(5, "worker-1", &[], "second unlinked post by worker-1");
        let entries = vec![b1, b2, b3, b4, b5];

        let report = analyze_board_entry_routing_report(&entries, 0);
        assert!(report.delivery.is_broadcast);
        assert!(report.delivery.tracked_recipients.is_empty());
        assert!(report.delivery.unconfirmed.is_empty());
        assert_eq!(
            report.delivery.broadcast_explicit_responses,
            vec![ExplicitResponse {
                member: "worker-2".to_owned(),
                seq: 3,
                kind: ExplicitResponseKind::ReplyTo,
            }]
        );
        assert_eq!(
            report.delivery.broadcast_unlinked_posts,
            vec![UnlinkedPostActivity {
                member: "worker-1".to_owned(),
                seq: 4,
            }]
        );
        let formatted = format_board_routing_report(&report);
        assert!(formatted.contains(
            "  delivery: wake=not-in-board-log | broadcast @all | explicit-responses=[@worker-2 (#3 reply_to)] | later-unlinked=[@worker-1 (#4; unconfirmed, not a direct response)]"
        ));

        let zero_entries = vec![synth_entry(1, "lead-alpha", &[], "No mentions here")];
        let zero_report = analyze_board_entry_routing_report(&zero_entries, 0);
        let zero_fmt = format_board_routing_report(&zero_report);
        assert!(zero_fmt.contains("  routing: effective=[none (0 routed)]"));
        assert!(
            zero_fmt.contains("  delivery: wake=not-in-board-log | none (0 routed recipients)")
        );
    }

    #[test]
    fn parity_with_epsilon_core_parse_mentions_across_fixtures() {
        let fixtures = [
            "Plain @worker-1 and `@worker-2`",
            "```rs\nlet x = \"@worker-1\";\n```\nOutside @worker-2",
            "~~~md\n@worker-1\n~~~\nInline `` `@worker-2` `` and prose @worker-3",
            "Unclosed `@worker-1 still prose",
            "Triple inline ```@worker-1``` vs prose @worker-2",
            "Email alice@example.com and `bob@example.com` and @lead-alpha",
            "Multi\n\nParagraph `@worker-1\n\n@worker-2`",
        ];

        for body in fixtures {
            let core_routed = parse_mentions(body, &[]);
            let analysis =
                analyze_post_routing(body, BoardEntryKind::Message, None, &core_routed, None);
            assert_eq!(analysis.body_mentions, core_routed, "fixture: {body}");
            assert_eq!(analysis.effective_mentions, core_routed, "fixture: {body}");
            for m in &analysis.unrouted_inline_code_mentions {
                assert!(!core_routed.contains(m), "inline overlap {m} on {body}");
            }
            for m in &analysis.unrouted_fenced_code_mentions {
                assert!(!core_routed.contains(m), "fenced overlap {m} on {body}");
            }
        }
    }

    #[test]
    fn cross_swarm_coordinator_routing_tracks_local_recipient_and_prevents_collision() {
        let mut cross_post = synth_entry(
            1,
            "swarm:quality/coordinator",
            &["coordinator"],
            "@coordinator please verify build status",
        );
        cross_post.swarm_id = SwarmId::from("build");

        // Follow-up from the same cross-swarm sender is skipped as same sender.
        let mut same_sender_followup = synth_entry(
            2,
            "swarm:quality/coordinator",
            &[],
            "additional context from quality",
        );
        same_sender_followup.swarm_id = SwarmId::from("build");
        same_sender_followup.reply_to = Some("op-1".to_owned());

        // Reply from a third swarm's coordinator MUST NOT clear build's local coordinator.
        let mut third_swarm_reply = synth_entry(
            3,
            "swarm:docs/coordinator",
            &[],
            "docs coordinator chiming in",
        );
        third_swarm_reply.swarm_id = SwarmId::from("build");
        third_swarm_reply.reply_to = Some("op-1".to_owned());

        let before_local_reply = vec![
            cross_post.clone(),
            same_sender_followup.clone(),
            third_swarm_reply.clone(),
        ];
        let report_before = analyze_board_entry_routing_report(&before_local_reply, 0);
        assert!(!report_before.delivery.self_mentioned);
        assert_eq!(
            report_before.delivery.tracked_recipients,
            vec!["coordinator"]
        );
        assert!(report_before.delivery.explicit_responses.is_empty());
        assert_eq!(report_before.delivery.unconfirmed, vec!["coordinator"]);
        assert!(report_before.delivery.later_unlinked_posts.is_empty());

        // Local `build` coordinator replying via `reply_to` clears `unconfirmed`.
        let mut local_reply = synth_entry(4, "coordinator", &[], "ack from build coordinator");
        local_reply.swarm_id = SwarmId::from("build");
        local_reply.reply_to = Some("op-1".to_owned());

        let after_local_reply = vec![
            cross_post,
            same_sender_followup,
            third_swarm_reply,
            local_reply,
        ];
        let report_after = analyze_board_entry_routing_report(&after_local_reply, 0);
        assert!(!report_after.delivery.self_mentioned);
        assert_eq!(
            report_after.delivery.tracked_recipients,
            vec!["coordinator"]
        );
        assert_eq!(
            report_after.delivery.explicit_responses,
            vec![ExplicitResponse {
                member: "coordinator".to_owned(),
                seq: 4,
                kind: ExplicitResponseKind::ReplyTo,
            }]
        );
        assert!(report_after.delivery.unconfirmed.is_empty());
    }

    #[test]
    fn same_swarm_and_self_qualified_self_mention_still_detected() {
        let mut plain_self =
            synth_entry(1, "coordinator", &["coordinator"], "self note @coordinator");
        plain_self.swarm_id = SwarmId::from("build");
        let r_plain = analyze_board_entry_routing_report(&[plain_self], 0);
        assert!(r_plain.delivery.self_mentioned);
        assert!(r_plain.delivery.tracked_recipients.is_empty());
        assert!(r_plain.delivery.unconfirmed.is_empty());

        let mut qualified_self = synth_entry(
            2,
            "swarm:build/coordinator",
            &["coordinator"],
            "self-qualified note @coordinator",
        );
        qualified_self.swarm_id = SwarmId::from("build");
        let r_qual = analyze_board_entry_routing_report(&[qualified_self], 0);
        assert!(r_qual.delivery.self_mentioned);
        assert!(r_qual.delivery.tracked_recipients.is_empty());
        assert!(r_qual.delivery.unconfirmed.is_empty());
    }

    #[test]
    fn broadcast_all_keeps_local_and_cross_swarm_responders_distinct() {
        let mut b1 = synth_entry(1, "user", &["all"], "Broadcast @all status check");
        b1.swarm_id = SwarmId::from("build");

        let mut local_coord = synth_entry(2, "coordinator", &[], "build coordinator ack");
        local_coord.swarm_id = SwarmId::from("build");
        local_coord.reply_to = Some("op-1".to_owned());

        let mut cross_coord = synth_entry(
            3,
            "swarm:quality/coordinator",
            &[],
            "quality coordinator ack",
        );
        cross_coord.swarm_id = SwarmId::from("build");
        cross_coord.reply_to = Some("op-1".to_owned());

        let report = analyze_board_entry_routing_report(&[b1, local_coord, cross_coord], 0);
        assert!(report.delivery.is_broadcast);
        assert_eq!(
            report.delivery.broadcast_explicit_responses,
            vec![
                ExplicitResponse {
                    member: "coordinator".to_owned(),
                    seq: 2,
                    kind: ExplicitResponseKind::ReplyTo,
                },
                ExplicitResponse {
                    member: "swarm:quality/coordinator".to_owned(),
                    seq: 3,
                    kind: ExplicitResponseKind::ReplyTo,
                },
            ]
        );
    }
}
