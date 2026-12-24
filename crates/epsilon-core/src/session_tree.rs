use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{EntryId, EntryKind, ModelConfig, SessionEntry, SessionMeta};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Strictly validated internal append-only metadata record in `session.jsonl` (`TREE-01`, `PR-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum SessionLogMetaRecord {
    BranchHead { head_id: EntryId },
}

/// Parsed non-empty line from an append-only `session.jsonl` log.
#[derive(Debug, Clone)]
pub(crate) enum ParsedJsonlLine {
    Entry(Box<SessionEntry>),
    BranchHead(EntryId),
}

/// Tail-first window slice of a session's active branch for paginated RPC reads.
#[derive(Debug, Clone)]
pub struct ActiveBranchTail<'a> {
    pub entries: Vec<&'a SessionEntry>,
    pub has_more: bool,
    pub next_before_id: Option<EntryId>,
}

/// In-memory projection of an append-only JSONL session tree (ADR 0004, PR-01, PR-02).
///
/// Uses `BTreeMap` and explicit append order so serialization and traversal are
/// completely deterministic across runs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionTree {
    entries: BTreeMap<EntryId, SessionEntry>,
    order: Vec<EntryId>,
    head_id: Option<EntryId>,
    idempotency_keys: BTreeMap<String, EntryId>,
}

impl SessionTree {
    /// Create an empty session tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Encode a durable branch-head selection metadata line for append-only `session.jsonl`
    /// (`TREE-01`, `PR-02`).
    pub fn encode_branch_head_line(head_id: &EntryId) -> CoreResult<String> {
        serde_json::to_string(&SessionLogMetaRecord::BranchHead {
            head_id: head_id.clone(),
        })
        .map_err(|err| CoreError::InvalidEntry(err.to_string()))
    }

    pub(crate) fn parse_jsonl_line(trimmed: &str) -> Result<ParsedJsonlLine, serde_json::Error> {
        match serde_json::from_str::<SessionEntry>(trimmed) {
            Ok(entry) => Ok(ParsedJsonlLine::Entry(Box::new(entry))),
            Err(entry_err) => match serde_json::from_str::<SessionLogMetaRecord>(trimmed) {
                Ok(SessionLogMetaRecord::BranchHead { head_id }) => {
                    Ok(ParsedJsonlLine::BranchHead(head_id))
                }
                Err(_) => Err(entry_err),
            },
        }
    }

    pub(crate) fn apply_parsed_jsonl_line(&mut self, record: ParsedJsonlLine) -> CoreResult<()> {
        match record {
            ParsedJsonlLine::Entry(entry) => {
                self.append(*entry)?;
                Ok(())
            }
            ParsedJsonlLine::BranchHead(head_id) => {
                self.switch_branch(&head_id)?;
                Ok(())
            }
        }
    }

    /// Parse and apply a single trimmed non-empty JSONL line to this tree, failing closed on
    /// unknown/malformed JSON or invalid structural references (`TREE-01`, `PR-08`).
    pub fn apply_jsonl_line(&mut self, trimmed: &str) -> CoreResult<()> {
        let parsed = Self::parse_jsonl_line(trimmed)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.apply_parsed_jsonl_line(parsed)
    }

    /// Parse a session tree from append-only JSONL lines, failing closed on any corrupt line (`PR-08`).
    pub fn from_jsonl(content: &str) -> CoreResult<Self> {
        let mut tree = Self::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed =
                Self::parse_jsonl_line(trimmed).map_err(|err| CoreError::CorruptSessionLog {
                    line: line_no,
                    message: err.to_string(),
                })?;
            tree.apply_parsed_jsonl_line(parsed)
                .map_err(|err| CoreError::CorruptSessionLog {
                    line: line_no,
                    message: err.to_string(),
                })?;
        }
        Ok(tree)
    }

    /// Serialize the entire tree in deterministic append order as newline-delimited JSON (`PR-01`).
    pub fn to_jsonl(&self) -> CoreResult<String> {
        let mut out = String::new();
        for id in &self.order {
            let entry = self
                .entries
                .get(id)
                .ok_or_else(|| CoreError::EntryNotFound(id.clone()))?;
            let line = serde_json::to_string(entry)
                .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
            out.push_str(&line);
            out.push('\n');
        }
        if let Some(head) = self.head_id.as_ref()
            && self.order.last() != Some(head)
        {
            let line = Self::encode_branch_head_line(head)?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }

    /// Current active branch head pointer.
    pub fn head_id(&self) -> Option<&EntryId> {
        self.head_id.as_ref()
    }

    /// Look up an entry by ID.
    pub fn get(&self, id: &EntryId) -> Option<&SessionEntry> {
        self.entries.get(id)
    }

    /// Entry IDs in exact append order.
    pub fn entry_ids(&self) -> &[EntryId] {
        &self.order
    }

    /// Total number of entries in the tree.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Returns true when the tree contains no entries.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Returns `true` iff any committed entry in this session tree carries `idempotency_key == Some(key)`
    /// (`#7 §1.3`, `F2-C3`, `F2-C8`).
    pub fn contains_idempotency_key(&self, key: &str) -> bool {
        self.idempotency_keys.contains_key(key)
    }

    /// Return the committed [`EntryId`] carrying `idempotency_key == Some(key)` if present
    /// (`#7 §4.2`, `F2-C8`).
    pub fn entry_id_by_idempotency_key(&self, key: &str) -> Option<&EntryId> {
        self.idempotency_keys.get(key)
    }

    /// Validate that `entry` can be appended to this tree without mutating state.
    ///
    /// Fails closed on empty or duplicate IDs, missing parents, non-root entries missing
    /// a `parent_id`, invalid `Compaction::replaces_through_id` pointers (missing or off
    /// the entry's ancestor chain), and missing `BranchSummary::abandoned_head_id` pointers.
    pub fn validate_append(&self, entry: &SessionEntry) -> CoreResult<()> {
        if entry.id.as_str().trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "session entry id must not be empty".to_owned(),
            ));
        }
        if self.entries.contains_key(&entry.id) {
            return Err(CoreError::DuplicateEntry(entry.id.clone()));
        }
        match &entry.parent_id {
            Some(parent_id) => {
                if !self.entries.contains_key(parent_id) {
                    return Err(CoreError::EntryNotFound(parent_id.clone()));
                }
            }
            None => {
                if !self.order.is_empty() {
                    return Err(CoreError::InvalidEntry(
                        "non-root session entry must specify parent_id".to_owned(),
                    ));
                }
            }
        }
        match &entry.kind {
            EntryKind::Compaction {
                replaces_through_id,
                ..
            } => {
                if !self.entries.contains_key(replaces_through_id) {
                    return Err(CoreError::EntryNotFound(replaces_through_id.clone()));
                }
                if !self.is_on_ancestor_chain(entry.parent_id.as_ref(), replaces_through_id)? {
                    return Err(CoreError::InvalidEntry(format!(
                        "compaction replaces_through_id '{replaces_through_id}' is not on the ancestor chain of '{}'",
                        entry.id
                    )));
                }
            }
            EntryKind::BranchSummary {
                abandoned_head_id, ..
            } if !self.entries.contains_key(abandoned_head_id) => {
                return Err(CoreError::EntryNotFound(abandoned_head_id.clone()));
            }
            _ => {}
        }
        Ok(())
    }

    /// Append a new entry to the tree and advance `head_id` to it.
    ///
    /// Fails closed on empty or duplicate IDs, missing parents, non-root entries missing
    /// a `parent_id`, invalid `Compaction::replaces_through_id` pointers (missing or off
    /// the entry's ancestor chain), and missing `BranchSummary::abandoned_head_id` pointers.
    pub fn append(&mut self, entry: SessionEntry) -> CoreResult<&SessionEntry> {
        self.validate_append(&entry)?;
        let id = entry.id.clone();
        if let Some(ref key) = entry.idempotency_key
            && !key.is_empty()
        {
            self.idempotency_keys.insert(key.clone(), id.clone());
        }
        self.entries.insert(id.clone(), entry);
        self.order.push(id.clone());
        self.head_id = Some(id.clone());
        self.entries.get(&id).ok_or(CoreError::EntryNotFound(id))
    }

    /// Idempotently append `entry`: if `entry.idempotency_key` is `Some(k)` and already present
    /// in this tree, returns `Ok(None)` without mutating history (`F2-C3`, `F2-C8`).
    pub fn append_idempotent(&mut self, entry: SessionEntry) -> CoreResult<Option<&SessionEntry>> {
        if let Some(ref key) = entry.idempotency_key
            && !key.is_empty()
            && self.idempotency_keys.contains_key(key)
        {
            return Ok(None);
        }
        self.append(entry).map(Some)
    }

    fn is_on_ancestor_chain(&self, start: Option<&EntryId>, target: &EntryId) -> CoreResult<bool> {
        let mut cursor = start;
        let mut visited = BTreeSet::new();
        while let Some(id) = cursor {
            if !visited.insert(id) {
                return Err(CoreError::InvalidState(format!(
                    "cycle detected in session tree at entry '{id}'"
                )));
            }
            if id == target {
                return Ok(true);
            }
            let entry = self
                .entries
                .get(id)
                .ok_or_else(|| CoreError::EntryNotFound(id.clone()))?;
            cursor = entry.parent_id.as_ref();
        }
        Ok(false)
    }

    /// Switch the active branch pointer to an existing historical entry without mutating history.
    pub fn switch_branch(&mut self, target_id: &EntryId) -> CoreResult<Option<EntryId>> {
        if !self.entries.contains_key(target_id) {
            return Err(CoreError::EntryNotFound(target_id.clone()));
        }
        let previous = self.head_id.replace(target_id.clone());
        Ok(previous)
    }

    /// Return the active branch from root to `head_id` in chronological order.
    pub fn active_branch(&self) -> CoreResult<Vec<&SessionEntry>> {
        let Some(mut cursor) = self.head_id.as_ref() else {
            return Ok(Vec::new());
        };
        let mut branch = Vec::new();
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert(cursor) {
                return Err(CoreError::InvalidState(format!(
                    "cycle detected in session tree at entry '{cursor}'"
                )));
            }
            let entry = self
                .entries
                .get(cursor)
                .ok_or_else(|| CoreError::EntryNotFound(cursor.clone()))?;
            branch.push(entry);
            match entry.parent_id.as_ref() {
                Some(parent) => cursor = parent,
                None => break,
            }
        }
        branch.reverse();
        Ok(branch)
    }

    /// Return the root `SessionMeta` entry in O(1) if present.
    pub fn root_meta(&self) -> Option<&SessionMeta> {
        let first_id = self.order.first()?;
        let entry = self.entries.get(first_id)?;
        match &entry.kind {
            EntryKind::SessionMeta(meta) => Some(meta),
            _ => None,
        }
    }

    /// Return the effective [`ModelConfig`] along the active branch: the root `SessionMeta.model`
    /// overridden by the most recent `EntryKind::ModelChange` entry on the active branch.
    pub fn active_model(&self) -> CoreResult<Option<ModelConfig>> {
        let branch = self.active_branch()?;
        let Some(EntryKind::SessionMeta(meta)) = branch.first().map(|e| &e.kind) else {
            return Ok(None);
        };
        let mut active = meta.model.clone();
        for entry in &branch {
            if let EntryKind::ModelChange { model } = &entry.kind {
                active = model.clone();
            }
        }
        Ok(Some(active))
    }

    /// Walk backwards from `head_id` (or strictly before `before_entry_id`) on the active branch,
    /// collecting entries while `accept(entry, page_len)` returns `Ok(true)` and (if `limit` is
    /// `Some(max)`) fewer than `max` entries have been collected.
    ///
    /// Returns entries in strictly chronological order (oldest -> newest) along with `has_more`
    /// and `next_before_id`. Validates `before_entry_id` fail-closed even when `limit == Some(0)`.
    pub fn active_branch_tail_while<F>(
        &self,
        before_entry_id: Option<&EntryId>,
        limit: Option<usize>,
        mut accept: F,
    ) -> CoreResult<ActiveBranchTail<'_>>
    where
        F: FnMut(&SessionEntry, usize) -> CoreResult<bool>,
    {
        if let Some(before_id) = before_entry_id {
            if !self.entries.contains_key(before_id) {
                return Err(CoreError::EntryNotFound(before_id.clone()));
            }
            if !self.is_on_ancestor_chain(self.head_id.as_ref(), before_id)? {
                return Err(CoreError::InvalidState(format!(
                    "pagination cursor '{before_id}' is not on the active branch"
                )));
            }
        }

        let start_cursor = match before_entry_id {
            Some(before_id) => {
                let anchor = self
                    .entries
                    .get(before_id)
                    .ok_or_else(|| CoreError::EntryNotFound(before_id.clone()))?;
                anchor.parent_id.as_ref()
            }
            None => self.head_id.as_ref(),
        };

        if limit == Some(0) {
            let has_more = start_cursor.is_some();
            return Ok(ActiveBranchTail {
                entries: Vec::new(),
                has_more,
                next_before_id: if has_more {
                    before_entry_id.cloned()
                } else {
                    None
                },
            });
        }

        let Some(mut cursor) = start_cursor else {
            return Ok(ActiveBranchTail {
                entries: Vec::new(),
                has_more: false,
                next_before_id: None,
            });
        };

        let initial_cap = limit
            .map(|max| max.min(self.order.len()))
            .unwrap_or_else(|| self.order.len().min(64));
        let mut page = Vec::with_capacity(initial_cap);
        let mut visited = BTreeSet::new();
        let has_more = loop {
            if !visited.insert(cursor) {
                return Err(CoreError::InvalidState(format!(
                    "cycle detected in session tree at entry '{cursor}'"
                )));
            }
            let entry = self
                .entries
                .get(cursor)
                .ok_or_else(|| CoreError::EntryNotFound(cursor.clone()))?;
            if !accept(entry, page.len())? {
                break true;
            }
            page.push(entry);
            match entry.parent_id.as_ref() {
                Some(parent) => {
                    if limit.is_some_and(|max| page.len() >= max) {
                        break true;
                    }
                    cursor = parent;
                }
                None => break false,
            }
        };
        page.reverse();
        let next_before_id = if has_more {
            page.first()
                .map(|e| e.id.clone())
                .or_else(|| before_entry_id.cloned())
        } else {
            None
        };
        Ok(ActiveBranchTail {
            entries: page,
            has_more,
            next_before_id,
        })
    }

    /// Walk backwards from `head_id` (or strictly before `before_entry_id`) collecting up to
    /// `limit` entries on the active branch in chronological order (`O(limit)`).
    pub fn active_branch_tail(
        &self,
        before_entry_id: Option<&EntryId>,
        limit: usize,
    ) -> CoreResult<ActiveBranchTail<'_>> {
        self.active_branch_tail_while(before_entry_id, Some(limit), |_, _| Ok(true))
    }

    /// Project the active context window for model execution (ADR 0004, PR-02).
    ///
    /// When the active branch contains a `Compaction` node, returns the latest
    /// `Compaction` node followed by all entries on the active branch strictly
    /// after `replaces_through_id` (excluding the compaction node itself from
    /// duplication), so any unreplaced entries between `replaces_through_id` and
    /// the compaction node are never silently dropped. When no compaction node
    /// exists on the active branch, returns the full active branch from root to
    /// `head_id`.
    pub fn project_context(&self) -> CoreResult<Vec<&SessionEntry>> {
        let branch = self.active_branch()?;
        let last_compaction_idx = branch
            .iter()
            .rposition(|entry| matches!(entry.kind, EntryKind::Compaction { .. }));
        let Some(compaction_idx) = last_compaction_idx else {
            return Ok(branch);
        };
        let compaction_entry = branch[compaction_idx];
        let EntryKind::Compaction {
            replaces_through_id,
            ..
        } = &compaction_entry.kind
        else {
            return Err(CoreError::InvalidState(
                "expected Compaction entry at compaction index".to_owned(),
            ));
        };
        let replaces_idx = branch[..compaction_idx]
            .iter()
            .position(|entry| &entry.id == replaces_through_id)
            .ok_or_else(|| {
                CoreError::InvalidState(format!(
                    "compaction '{}' references replaces_through_id '{}' not found before it on active branch",
                    compaction_entry.id, replaces_through_id
                ))
            })?;

        let mut projected = Vec::with_capacity(branch.len() - replaces_idx - 1);
        projected.push(compaction_entry);
        for (idx, entry) in branch.iter().enumerate().skip(replaces_idx + 1) {
            if idx != compaction_idx {
                projected.push(entry);
            }
        }
        Ok(projected)
    }
}

#[cfg(test)]
mod tail_tests {
    use super::*;
    use epsilon_proto::PromptMode;

    #[test]
    fn active_branch_tail_paginates_backwards_in_chronological_order() {
        let mut tree = SessionTree::new();
        let mut prev: Option<EntryId> = None;
        for i in 1..=10 {
            let id = EntryId::from(format!("e{i}"));
            tree.append(SessionEntry {
                id: id.clone(),
                parent_id: prev.clone(),
                ts_ms: i,
                kind: EntryKind::UserMessage {
                    text: format!("msg {i}"),
                    mode: PromptMode::Normal,
                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            })
            .expect("append");
            prev = Some(id);
        }

        let page1 = tree.active_branch_tail(None, 4).expect("page1");
        let ids1: Vec<&str> = page1.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids1, vec!["e7", "e8", "e9", "e10"]);
        assert!(page1.has_more);
        assert_eq!(
            page1.next_before_id.as_ref().map(|e| e.as_str()),
            Some("e7")
        );

        let page2 = tree
            .active_branch_tail(page1.next_before_id.as_ref(), 4)
            .expect("page2");
        let ids2: Vec<&str> = page2.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids2, vec!["e3", "e4", "e5", "e6"]);
        assert!(page2.has_more);
        assert_eq!(
            page2.next_before_id.as_ref().map(|e| e.as_str()),
            Some("e3")
        );

        let page3 = tree
            .active_branch_tail(page2.next_before_id.as_ref(), 4)
            .expect("page3");
        let ids3: Vec<&str> = page3.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids3, vec!["e1", "e2"]);
        assert!(!page3.has_more);
        assert_eq!(page3.next_before_id, None);
    }

    #[test]
    fn active_branch_tail_while_budget_paginates_with_zero_gaps_or_duplicates() {
        let mut tree = SessionTree::new();
        let mut prev: Option<EntryId> = None;
        for i in 1..=9 {
            let id = EntryId::from(format!("e{i}"));
            tree.append(SessionEntry {
                id: id.clone(),
                parent_id: prev.clone(),
                ts_ms: i,
                kind: EntryKind::UserMessage {
                    text: "x".repeat(i as usize * 10),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            })
            .expect("append");
            prev = Some(id);
        }

        // Paginate with a synthetic budget of 120 chars per page (always accepting page_len == 0).
        let mut cursor: Option<EntryId> = None;
        let mut pages_rev: Vec<Vec<String>> = Vec::new();
        loop {
            let mut used = 0usize;
            let tail = tree
                .active_branch_tail_while(cursor.as_ref(), None, |entry, page_len| {
                    let cost = match &entry.kind {
                        EntryKind::UserMessage { text, .. } => text.len(),
                        _ => 0,
                    };
                    if used + cost > 120 && page_len > 0 {
                        Ok(false)
                    } else {
                        used += cost;
                        Ok(true)
                    }
                })
                .expect("tail_while");
            assert!(!tail.entries.is_empty());
            pages_rev.push(
                tail.entries
                    .iter()
                    .map(|e| e.id.as_str().to_owned())
                    .collect(),
            );
            if !tail.has_more {
                assert_eq!(tail.next_before_id, None);
                break;
            }
            let next = tail.next_before_id.expect("next_before_id when has_more");
            assert_eq!(next.as_str(), tail.entries[0].id.as_str());
            cursor = Some(next);
        }

        let assembled: Vec<String> = pages_rev.into_iter().rev().flatten().collect();
        let expected: Vec<String> = (1..=9).map(|i| format!("e{i}")).collect();
        assert_eq!(assembled, expected);
    }

    #[test]
    fn active_branch_tail_while_limit_zero_and_root_and_unknown_anchor_fail_closed() {
        let mut tree = SessionTree::new();
        tree.append(SessionEntry {
            id: EntryId::from("e1"),
            parent_id: None,
            ts_ms: 1,
            kind: EntryKind::UserMessage {
                text: "root".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .expect("append e1");
        tree.append(SessionEntry {
            id: EntryId::from("e2"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 2,
            kind: EntryKind::UserMessage {
                text: "child".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .expect("append e2");

        // Unknown before_entry_id fails closed EVEN when limit == Some(0).
        let err = tree
            .active_branch_tail_while(Some(&EntryId::from("missing")), Some(0), |_, _| Ok(true))
            .expect_err("unknown before_entry_id must fail closed");
        assert!(matches!(err, CoreError::EntryNotFound(id) if id.as_str() == "missing"));

        // limit == Some(0) with None reports has_more == true and empty entries.
        let zero_head = tree
            .active_branch_tail_while(None, Some(0), |_, _| Ok(true))
            .expect("limit 0");
        assert!(zero_head.entries.is_empty());
        assert!(zero_head.has_more);
        assert_eq!(zero_head.next_before_id, None);

        // limit == Some(0) at e2 reports has_more == true with next_before_id == Some("e2").
        let zero_e2 = tree
            .active_branch_tail_while(Some(&EntryId::from("e2")), Some(0), |_, _| Ok(true))
            .expect("limit 0 at e2");
        assert!(zero_e2.entries.is_empty());
        assert!(zero_e2.has_more);
        assert_eq!(zero_e2.next_before_id, Some(EntryId::from("e2")));

        // before_entry_id at root returns empty with has_more == false, next_before_id == None.
        let at_root = tree
            .active_branch_tail_while(Some(&EntryId::from("e1")), None, |_, _| Ok(true))
            .expect("before root");
        assert!(at_root.entries.is_empty());
        assert!(!at_root.has_more);
        assert_eq!(at_root.next_before_id, None);

        let at_root_zero = tree
            .active_branch_tail_while(Some(&EntryId::from("e1")), Some(0), |_, _| Ok(true))
            .expect("limit 0 before root");
        assert!(at_root_zero.entries.is_empty());
        assert!(!at_root_zero.has_more);
        assert_eq!(at_root_zero.next_before_id, None);
    }

    #[test]
    fn tree01_branch_head_record_round_trips_and_fails_closed_on_invalid_records() {
        let mut tree = SessionTree::new();
        let mut prev: Option<EntryId> = None;
        for i in 1..=3 {
            let id = EntryId::from(format!("e{i}"));
            tree.append(SessionEntry {
                id: id.clone(),
                parent_id: prev.clone(),
                ts_ms: i,
                kind: EntryKind::UserMessage {
                    text: format!("msg {i}"),
                    mode: PromptMode::Normal,
                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            })
            .expect("append");
            prev = Some(id);
        }

        // Unswitched tree does NOT emit a trailing branch_head line.
        let unswitched = tree.to_jsonl().expect("to_jsonl");
        assert!(!unswitched.contains("branch_head"));
        assert_eq!(unswitched.lines().count(), 3);

        // Switched tree emits one branch_head line and round-trips losslessly.
        tree.switch_branch(&EntryId::from("e1")).expect("switch");
        let switched = tree.to_jsonl().expect("to_jsonl switched");
        assert_eq!(switched.lines().count(), 4);
        assert!(switched.contains(r#"{"type":"branch_head","head_id":"e1"}"#));
        let reloaded = SessionTree::from_jsonl(&switched).expect("from_jsonl");
        assert_eq!(reloaded, tree);
        assert_eq!(reloaded.head_id(), Some(&EntryId::from("e1")));
        assert_eq!(reloaded.len(), 3);

        // Nonexistent head_id fails closed.
        let bad_missing =
            format!("{unswitched}{{\"type\":\"branch_head\",\"head_id\":\"ghost\"}}\n");
        let err = SessionTree::from_jsonl(&bad_missing).unwrap_err();
        assert!(matches!(err, CoreError::CorruptSessionLog { line: 4, .. }));

        // Unknown field fails closed (deny_unknown_fields).
        let bad_extra =
            format!("{unswitched}{{\"type\":\"branch_head\",\"head_id\":\"e1\",\"extra\":true}}\n");
        let err = SessionTree::from_jsonl(&bad_extra).unwrap_err();
        assert!(matches!(err, CoreError::CorruptSessionLog { line: 4, .. }));
    }

    #[test]
    fn tree02_active_branch_tail_rejects_cursors_outside_active_ancestry() {
        let mut tree = SessionTree::new();
        let make = |id: &str, parent: Option<&str>, ts: u64| SessionEntry {
            id: EntryId::from(id),
            parent_id: parent.map(EntryId::from),
            ts_ms: ts,
            kind: EntryKind::UserMessage {
                text: id.to_owned(),
                mode: PromptMode::Normal,
                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        };
        tree.append(make("e1", None, 1)).unwrap();
        tree.append(make("e2", Some("e1"), 2)).unwrap();
        tree.append(make("e3", Some("e2"), 3)).unwrap();
        tree.append(make("e4", Some("e3"), 4)).unwrap();

        let page1 = tree.active_branch_tail(None, 2).expect("page1");
        let saved_cursor = page1.next_before_id.expect("cursor");
        assert_eq!(saved_cursor.as_str(), "e3");

        // Switch back to e2 without appending: e3 is now a descendant of head, not an ancestor.
        tree.switch_branch(&EntryId::from("e2")).unwrap();
        let err_desc = tree.active_branch_tail(Some(&saved_cursor), 2).unwrap_err();
        assert!(
            matches!(err_desc, CoreError::InvalidState(ref m) if m.contains("not on the active branch"))
        );
        let err_desc_zero = tree.active_branch_tail(Some(&saved_cursor), 0).unwrap_err();
        assert!(matches!(err_desc_zero, CoreError::InvalidState(_)));

        // Append sibling branch e5 off e2: e3 is now on an abandoned sibling branch.
        tree.append(make("e5", Some("e2"), 5)).unwrap();
        let err_sib = tree.active_branch_tail(Some(&saved_cursor), 2).unwrap_err();
        assert!(
            matches!(err_sib, CoreError::InvalidState(ref m) if m.contains("not on the active branch"))
        );

        // Valid cursor on the new active branch still works.
        let valid_page = tree
            .active_branch_tail(Some(&EntryId::from("e5")), 2)
            .expect("valid cursor");
        let ids: Vec<&str> = valid_page.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["e1", "e2"]);
    }
}
