//! `RemoteWorkspaceFs` implementing [`WorkspaceFs`] over [`SandboxExecTransport`] (`PR-08`).

use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, SandboxExecTransport, WorkspaceFs};

/// Default maximum bytes permitted for a single `sandbox.read_file` call (10 MiB, RFC §4.3).
pub const DEFAULT_REMOTE_READ_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Default POSIX file mode for `sandbox.write_file` (`0644`).
pub const DEFAULT_REMOTE_WRITE_MODE: u32 = 0o644;

/// Workspace-tree filesystem seam backed by `sandbox.read_file` / `sandbox.write_file`.
///
/// Strictly normalizes paths and rejects `..` traversal, NUL bytes, backslashes, or escapes
/// outside `workspace_root` (`PR-08`) before issuing any provider RPC.
pub struct RemoteWorkspaceFs {
    transport: Arc<dyn SandboxExecTransport>,
    sandbox_id: String,
    workspace_root: String,
    max_read_bytes: u64,
    allow_spill_tmp_writes: bool,
}

impl RemoteWorkspaceFs {
    /// Construct a new remote workspace filesystem bound to `sandbox_id` and `workspace_root`.
    pub fn new(
        transport: Arc<dyn SandboxExecTransport>,
        sandbox_id: impl Into<String>,
        workspace_root: impl Into<String>,
    ) -> Self {
        let root = workspace_root.into();
        let normalized_root = if root == "/" {
            "/".to_owned()
        } else {
            root.trim_end_matches('/').to_owned()
        };
        Self {
            transport,
            sandbox_id: sandbox_id.into(),
            workspace_root: normalized_root,
            max_read_bytes: DEFAULT_REMOTE_READ_MAX_BYTES,
            allow_spill_tmp_writes: true,
        }
    }

    /// Override maximum read size in bytes.
    pub fn with_max_read_bytes(mut self, max_read_bytes: u64) -> Self {
        self.max_read_bytes = max_read_bytes;
        self
    }

    /// Configure whether mirrored bash spill logs under `/tmp/epsilon-logs/` may be written.
    pub fn with_spill_tmp_writes(mut self, allow: bool) -> Self {
        self.allow_spill_tmp_writes = allow;
        self
    }

    /// Return the sandbox identifier bound to this workspace filesystem.
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    /// Return the normalized workspace root path inside the sandbox.
    pub fn workspace_root(&self) -> &str {
        &self.workspace_root
    }

    /// Validate and normalize `raw_path` strictly inside `workspace_root` (`PR-08`).
    pub fn validate_path(&self, raw_path: &str, for_write: bool) -> CoreResult<String> {
        if raw_path.is_empty() || raw_path.contains('\0') || raw_path.contains('\\') {
            return Err(CoreError::InvalidEntry(format!(
                "remote workspace path '{raw_path}' is empty or contains forbidden characters"
            )));
        }
        if raw_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(CoreError::InvalidEntry(format!(
                "remote workspace path '{raw_path}' contains control characters"
            )));
        }

        // Explicit controlled exception for mirrored bash spill logs (RFC §4.4.1).
        if for_write && self.allow_spill_tmp_writes && raw_path.starts_with("/tmp/epsilon-logs/") {
            let tail = raw_path
                .strip_prefix("/tmp/epsilon-logs/")
                .unwrap_or_default();
            if !tail.is_empty()
                && !tail.contains('/')
                && tail != "."
                && tail != ".."
                && !tail.contains("..")
            {
                return Ok(format!("/tmp/epsilon-logs/{tail}"));
            }
            return Err(CoreError::InvalidEntry(format!(
                "invalid remote spill mirror path '{raw_path}'"
            )));
        }

        // Split relative remainder from workspace_root (rejecting any escape or `..`).
        let rel = if raw_path == self.workspace_root {
            ""
        } else if let Some(stripped) = raw_path.strip_prefix(&format!("{}/", self.workspace_root)) {
            stripped
        } else if !raw_path.starts_with('/') {
            raw_path
        } else {
            return Err(CoreError::InvalidEntry(format!(
                "remote path '{raw_path}' escapes sandbox workspace root '{}'",
                self.workspace_root
            )));
        };

        let mut clean_segments = Vec::new();
        for seg in rel.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(CoreError::InvalidEntry(format!(
                    "remote path '{raw_path}' contains forbidden '..' traversal"
                )));
            }
            clean_segments.push(seg);
        }

        if clean_segments.is_empty() {
            Ok(self.workspace_root.clone())
        } else if self.workspace_root == "/" {
            Ok(format!("/{}", clean_segments.join("/")))
        } else {
            Ok(format!(
                "{}/{}",
                self.workspace_root,
                clean_segments.join("/")
            ))
        }
    }
}

#[async_trait]
impl WorkspaceFs for RemoteWorkspaceFs {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        let normalized = self.validate_path(path, false)?;
        self.transport
            .read_file(&self.sandbox_id, &normalized, self.max_read_bytes)
            .await
    }

    async fn read_to_string(&self, path: &str) -> CoreResult<String> {
        let bytes = self.read_bytes(path).await?;
        String::from_utf8(bytes)
            .map_err(|err| CoreError::Io(format!("remote file '{path}' is not valid UTF-8: {err}")))
    }

    async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
        let normalized = self.validate_path(path, true)?;
        let _ = self
            .transport
            .write_file(
                &self.sandbox_id,
                &normalized,
                data,
                DEFAULT_REMOTE_WRITE_MODE,
            )
            .await?;
        Ok(())
    }

    async fn append_line(&self, path: &str, _line: &str) -> CoreResult<()> {
        Err(CoreError::Io(format!(
            "append_line('{path}') is not supported on RemoteWorkspaceFs; session logs belong on host state_fs"
        )))
    }

    async fn exists(&self, path: &str) -> CoreResult<bool> {
        let normalized = self.validate_path(path, false)?;
        match self
            .transport
            .read_file(&self.sandbox_id, &normalized, 1)
            .await
        {
            Ok(_) => Ok(true),
            Err(CoreError::NotFound(_)) | Err(CoreError::Io(_)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
        Err(CoreError::Io(format!(
            "list_dir('{path}') is not supported over RemoteWorkspaceFs"
        )))
    }

    async fn create_dir_all(&self, path: &str) -> CoreResult<()> {
        Err(CoreError::Io(format!(
            "create_dir_all('{path}') is not supported over RemoteWorkspaceFs"
        )))
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        Err(CoreError::Io(format!(
            "remove_file('{path}') is not supported over RemoteWorkspaceFs"
        )))
    }
}
