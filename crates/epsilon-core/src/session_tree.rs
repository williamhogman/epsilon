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
            tree.append(entry)?;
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

    /// Append a new entry to the tree and advance `head_id` to it.
    ///
    /// Fails closed on duplicate IDs, missing parents, or non-root entries missing a `parent_id`.
    pub fn append(&mut self, entry: SessionEntry) -> CoreResult<&SessionEntry> {
        if self.entries.contains_key(&entry.id) {
            return Err(CoreError::DuplicateEntry(entry.id));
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
        let id = entry.id.clone();
        self.entries.insert(id.clone(), entry);
        self.order.push(id.clone());
        self.head_id = Some(id.clone());
        self.entries.get(&id).ok_or(CoreError::EntryNotFound(id))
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

    /// Project the active context window for model execution (ADR 0004).
    ///
    /// Reads along the active branch from the latest `Compaction` node (inclusive)
    /// to `head_id`, or from root to `head_id` when no compaction node exists on
    /// the active branch.
    pub fn project_context(&self) -> CoreResult<Vec<&SessionEntry>> {
        let branch = self.active_branch()?;
        let last_compaction_idx = branch
            .iter()
            .rposition(|entry| matches!(entry.kind, EntryKind::Compaction { .. }));
        match last_compaction_idx {
            Some(idx) => Ok(branch[idx..].to_vec()),
            None => Ok(branch),
        }
    }
}
