use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, WorkspaceFs};

#[derive(Debug, Default)]
struct FakeFsState {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    append_failures: VecDeque<String>,
    write_failures: VecDeque<String>,
    atomic_rename_failures: VecDeque<String>,
    durable_syncs: u64,
}

/// Deterministic in-memory filesystem implementing `WorkspaceFs` (`PR-01`).
#[derive(Debug)]
pub struct FakeFs {
    state: Mutex<FakeFsState>,
}

impl Default for FakeFs {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeFs {
    pub fn new() -> Self {
        let mut state = FakeFsState::default();
        state.dirs.insert("/".to_owned());
        Self {
            state: Mutex::new(state),
        }
    }

    /// Inject a transient I/O error on the next `append_line` call (for durability/rollback tests).
    pub fn fail_next_append(&self, message: impl Into<String>) {
        self.lock().append_failures.push_back(message.into());
    }

    /// Inject a transient I/O error on the next `write_bytes` call (ADR 0021, `PR-01`).
    pub fn fail_next_write(&self, message: impl Into<String>) {
        self.lock().write_failures.push_back(message.into());
    }

    /// Inject a crash fault on the next [`FakeFs::write_atomic_with_fault`] rename step,
    /// leaving the staged temp file intact and the target file untouched (ADR 0021, `PR-01`).
    pub fn fail_next_atomic_rename(&self, message: impl Into<String>) {
        self.lock().atomic_rename_failures.push_back(message.into());
    }

    /// Append a torn, unterminated trailing line directly to `path` (without a trailing `\n`) to
    /// simulate a mid-append crash leaving partial JSONL bytes at EOF (ADR 0021, `PR-01`, `PR-08`).
    pub fn inject_torn_trailing_line(&self, path: &str, partial_line: &str) {
        self.inject_torn_trailing_bytes(path, partial_line.as_bytes());
    }

    /// Append arbitrary raw torn bytes directly to the tail of `path` without adding a newline
    /// (supports both truncated JSON fragments and mid-codepoint UTF-8 tears, ADR 0021, `PR-01`).
    pub fn inject_torn_trailing_bytes(&self, path: &str, partial_bytes: &[u8]) {
        let norm = Self::normalize(path);
        let mut guard = self.lock();
        Self::ensure_parents(&mut guard.dirs, &norm);
        let entry = guard.files.entry(norm).or_default();
        entry.extend_from_slice(partial_bytes);
    }

    /// Deterministically overwrite one existing line at 0-based `line_index` with `corrupted_line`
    /// to simulate interior on-disk corruption (`PR-08`, ADR 0021).
    ///
    /// Fails closed if `path` does not exist, is invalid UTF-8, or `line_index` is out of bounds.
    pub fn corrupt_interior_line(
        &self,
        path: &str,
        line_index: usize,
        corrupted_line: &str,
    ) -> CoreResult<()> {
        let norm = Self::normalize(path);
        let mut guard = self.lock();
        let bytes = guard
            .files
            .get(&norm)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(norm.clone()))?;
        let text = String::from_utf8(bytes).map_err(|err| CoreError::Io(err.to_string()))?;
        let had_trailing_newline = text.ends_with('\n');
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        if line_index >= lines.len() {
            return Err(CoreError::InvalidEntry(format!(
                "corrupt_interior_line index {line_index} out of bounds for {norm} ({} lines)",
                lines.len()
            )));
        }
        lines[line_index] = corrupted_line.to_owned();
        let mut rebuilt = lines.join("\n");
        if had_trailing_newline {
            rebuilt.push('\n');
        }
        guard.files.insert(norm, rebuilt.into_bytes());
        Ok(())
    }

    /// Simulate a durable write-temp + `sync_data()` + atomic `rename(2)` + parent-dir `fsync`
    /// sequence with deterministic crash-before-rename fault injection (ADR 0021, `PR-01`).
    ///
    /// If a rename fault was queued via [`FakeFs::fail_next_atomic_rename`], `tmp_path` is written
    /// and left behind while `final_path` remains untouched, returning `Err(CoreError::Io(_))`.
    pub fn write_atomic_with_fault(
        &self,
        tmp_path: &str,
        final_path: &str,
        data: &[u8],
    ) -> CoreResult<()> {
        let norm_tmp = Self::normalize(tmp_path);
        let norm_final = Self::normalize(final_path);
        let mut guard = self.lock();
        if let Some(msg) = guard.write_failures.pop_front() {
            return Err(CoreError::Io(msg));
        }
        Self::ensure_parents(&mut guard.dirs, &norm_tmp);
        Self::ensure_parents(&mut guard.dirs, &norm_final);
        // Step 1: write + sync staged temp file.
        guard.files.insert(norm_tmp.clone(), data.to_vec());
        // Step 2: optional crash fault right before atomic rename(2).
        if let Some(msg) = guard.atomic_rename_failures.pop_front() {
            return Err(CoreError::Io(msg));
        }
        // Step 3: atomic rename + parent dir fsync accounting.
        let staged = guard
            .files
            .remove(&norm_tmp)
            .ok_or(CoreError::NotFound(norm_tmp))?;
        guard.files.insert(norm_final, staged);
        guard.durable_syncs = guard.durable_syncs.saturating_add(1);
        Ok(())
    }

    /// Number of completed durable atomic rename + fsync operations recorded on this `FakeFs`.
    pub fn durable_sync_count(&self) -> u64 {
        self.lock().durable_syncs
    }

    /// Synchronously inspect raw bytes stored at `path` (for deterministic test assertions).
    pub fn raw_bytes(&self, path: &str) -> Option<Vec<u8>> {
        let norm = Self::normalize(path);
        self.lock().files.get(&norm).cloned()
    }

    fn normalize(path: &str) -> String {
        let trimmed = path.trim();
        if trimmed.is_empty() || trimmed == "/" {
            return "/".to_owned();
        }
        let mut parts = Vec::new();
        for seg in trimmed.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                parts.pop();
            } else {
                parts.push(seg);
            }
        }
        format!("/{}", parts.join("/"))
    }

    fn ensure_parents(dirs: &mut BTreeSet<String>, norm_path: &str) {
        dirs.insert("/".to_owned());
        let mut current = String::new();
        let parts: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return;
        }
        for seg in &parts[..parts.len() - 1] {
            current.push('/');
            current.push_str(seg);
            dirs.insert(current.clone());
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeFsState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[async_trait]
impl WorkspaceFs for FakeFs {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        let norm = Self::normalize(path);
        let guard = self.lock();
        guard
            .files
            .get(&norm)
            .cloned()
            .ok_or(CoreError::NotFound(norm))
    }

    async fn read_to_string(&self, path: &str) -> CoreResult<String> {
        let bytes = self.read_bytes(path).await?;
        String::from_utf8(bytes).map_err(|err| CoreError::Io(err.to_string()))
    }

    async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
        let norm = Self::normalize(path);
        let mut guard = self.lock();
        if let Some(msg) = guard.write_failures.pop_front() {
            return Err(CoreError::Io(msg));
        }
        Self::ensure_parents(&mut guard.dirs, &norm);
        guard.files.insert(norm, data.to_vec());
        Ok(())
    }

    async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
        let norm = Self::normalize(path);
        let mut guard = self.lock();
        if let Some(msg) = guard.append_failures.pop_front() {
            return Err(CoreError::Io(msg));
        }
        Self::ensure_parents(&mut guard.dirs, &norm);
        let entry = guard.files.entry(norm).or_default();
        entry.extend_from_slice(line.as_bytes());
        if !line.ends_with('\n') {
            entry.push(b'\n');
        }
        Ok(())
    }

    async fn exists(&self, path: &str) -> CoreResult<bool> {
        let norm = Self::normalize(path);
        let guard = self.lock();
        Ok(guard.files.contains_key(&norm) || guard.dirs.contains(&norm))
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
        let norm = Self::normalize(path);
        let guard = self.lock();
        if !guard.dirs.contains(&norm) {
            return Err(CoreError::NotFound(norm));
        }
        let prefix = if norm == "/" {
            "/".to_owned()
        } else {
            format!("{norm}/")
        };
        let mut entries = BTreeSet::new();
        for file_path in guard.files.keys() {
            if let Some(rest) = file_path.strip_prefix(&prefix)
                && let Some(first) = rest.split('/').next()
                && !first.is_empty()
            {
                entries.insert(first.to_owned());
            }
        }
        for dir_path in &guard.dirs {
            if let Some(rest) = dir_path.strip_prefix(&prefix)
                && let Some(first) = rest.split('/').next()
                && !first.is_empty()
            {
                entries.insert(first.to_owned());
            }
        }
        Ok(entries.into_iter().collect())
    }

    async fn create_dir_all(&self, path: &str) -> CoreResult<()> {
        let norm = Self::normalize(path);
        let mut guard = self.lock();
        Self::ensure_parents(&mut guard.dirs, &norm);
        guard.dirs.insert(norm);
        Ok(())
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let norm = Self::normalize(path);
        let mut guard = self.lock();
        guard
            .files
            .remove(&norm)
            .map(|_| ())
            .ok_or(CoreError::NotFound(norm))
    }
}
