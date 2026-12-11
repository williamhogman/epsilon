use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{EntryId, EntryKind, SessionEntry};

use crate::error::{CoreError, CoreResult};

/// In-memory projection of an append-only JSONL session tree (ADR 0004, PR-01, PR-02).
///
/// Uses `BTreeMap` and explicit append order so serialization and traversal are
/// completely deterministic across runs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionTree {
    entries: BTreeMap<EntryId, SessionEntry>,
    order: Vec<EntryId>,
    head_id: Option<EntryId>,
}

impl SessionTree {
    /// Create an empty session tree.
    pub fn new() -> Self {
        Self::default()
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
            let entry: SessionEntry =
                serde_json::from_str(trimmed).map_err(|err| CoreError::CorruptSessionLog {
                    line: line_no,
                    message: err.to_string(),
                })?;
            tree.append(entry)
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
        self.entries.insert(id.clone(), entry);
        self.order.push(id.clone());
        self.head_id = Some(id.clone());
        self.entries.get(&id).ok_or(CoreError::EntryNotFound(id))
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
