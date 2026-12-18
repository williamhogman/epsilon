//! Persistent MCP pool, chunked peer file transfer, and git-bundle sync JSON-RPC handlers
//! (`[D61]`, ADR 0009, ADR 0016).

use std::sync::atomic::Ordering;

use epsilon_core::{FileTransferReceiver, encode_base64, sha256_hex, validate_transfer_rel_path};
use epsilon_proto::{
    FileTransferChunk, FileTransferHeader, MeshErrorKind, PeerId, ProjectSlug, RpcError,
};
use serde_json::{Value, json};

use crate::transfer::{
    ActiveTransfer, DEFAULT_TRANSFER_CHUNK_BYTES, GIT_SYNC_STAGING_DIR, MAX_TRANSFER_CHUNK_BYTES,
    canonicalize_existing_workspace, cleanup_staging_bundle, ensure_git_repo, ensure_staging_dir,
    normalize_and_validate_git_branch, parse_single_bundle_head, precheck_transfer_upload_path,
    read_workspace_transfer_file, run_git, validate_git_ref, validate_git_sync_staging_rel_path,
    validate_transfer_id, write_transfer_file_atomic,
};

use super::DaemonState;
use super::params::{
    GitBundleApplyParams, GitBundleCleanupParams, GitBundleCreateParams, McpCallParams,
    McpRestartParams, McpServersParams, McpToolsParams, TransferAbortParams, TransferBeginParams,
    TransferChunkParams, TransferGetParams, error_codes, map_core_err, mesh_rpc_error,
    parse_optional_params, parse_params,
};

impl DaemonState {
    pub(super) async fn rpc_mcp_servers(&self, params: Value) -> Result<Value, RpcError> {
        let params: McpServersParams = parse_optional_params(params)?;
        let client = self
            .mcp_client_for(params.workspace_path.as_deref())
            .await
            .map_err(map_core_err)?;
        let servers = client.list_servers().await.map_err(map_core_err)?;
        Ok(json!({ "servers": servers }))
    }

    pub(super) async fn rpc_mcp_tools(&self, params: Value) -> Result<Value, RpcError> {
        let params: McpToolsParams = parse_params(params)?;
        let client = self
            .mcp_client_for(params.workspace_path.as_deref())
            .await
            .map_err(map_core_err)?;
        let tools = client
            .list_tools(&params.server, params.filter.as_deref())
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "tools": tools }))
    }

    pub(super) async fn rpc_mcp_call(&self, params: Value) -> Result<Value, RpcError> {
        let params: McpCallParams = parse_params(params)?;
        let client = self
            .mcp_client_for(params.workspace_path.as_deref())
            .await
            .map_err(map_core_err)?;
        let args = params.arguments.unwrap_or_else(|| json!({}));
        let result = client
            .call_tool(&params.server, &params.tool, args)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "result": result }))
    }

    pub(super) async fn rpc_mcp_restart(&self, params: Value) -> Result<Value, RpcError> {
        let params: McpRestartParams = parse_params(params)?;
        let client = self
            .mcp_client_for(params.workspace_path.as_deref())
            .await
            .map_err(map_core_err)?;
        let server = client
            .restart_server(&params.server)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "server": server }))
    }

    // -------------------------------------------------------------------------
    // Chunked Peer File Transfer & Git-Bundle Sync RPCs (`[D61]`, ADR 0016)
    // -------------------------------------------------------------------------

    pub(super) async fn rpc_transfer_begin(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_transfer_begin_owned(params, None, None).await
    }

    pub(crate) async fn rpc_transfer_begin_owned(
        &self,
        params: Value,
        owner_peer: Option<PeerId>,
        owner_project: Option<ProjectSlug>,
    ) -> Result<Value, RpcError> {
        let params: TransferBeginParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        let receiver = FileTransferReceiver::new(params.header, self.config.max_transfer_bytes)
            .map_err(map_core_err)?;
        let transfer_id = receiver.header().transfer_id.clone();
        let rel_path = receiver.header().rel_path.clone();
        let total_bytes = receiver.header().total_bytes;

        precheck_transfer_upload_path(&canon_workspace, &rel_path).await?;

        let now_ms = self.clock.now_ms();
        let mut transfers = self.active_transfers.lock().await;
        transfers.retain(|_, entry| {
            now_ms.saturating_sub(entry.last_activity_ms) < self.config.transfer_idle_timeout_ms
        });
        if transfers.contains_key(&transfer_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("file transfer '{transfer_id}' is already active"),
            ));
        }
        if transfers.len() >= self.config.max_concurrent_transfers {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "concurrent file transfer limit ({}) reached",
                    self.config.max_concurrent_transfers
                ),
            ));
        }
        transfers.insert(
            transfer_id.clone(),
            ActiveTransfer {
                canon_workspace,
                receiver,
                last_activity_ms: now_ms,
                owner_peer,
                owner_project,
            },
        );
        drop(transfers);

        Ok(json!({
            "transfer_id": transfer_id,
            "rel_path": rel_path,
            "total_bytes": total_bytes,
            "max_bytes": self.config.max_transfer_bytes,
        }))
    }

    pub(super) async fn rpc_transfer_chunk(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_transfer_chunk_owned(params, None).await
    }

    pub(crate) async fn rpc_transfer_chunk_owned(
        &self,
        params: Value,
        caller_peer: Option<&PeerId>,
    ) -> Result<Value, RpcError> {
        let params: TransferChunkParams = parse_params(params)?;
        validate_transfer_id(&params.transfer_id)?;
        if params.transfer_id != params.chunk.transfer_id {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "transfer_id '{}' does not match chunk.transfer_id '{}'",
                    params.transfer_id, params.chunk.transfer_id
                ),
            ));
        }

        let now_ms = self.clock.now_ms();
        let completed_transfer = {
            let mut transfers = self.active_transfers.lock().await;
            let Some(active) = transfers.get_mut(&params.transfer_id) else {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("file transfer '{}' not found", params.transfer_id),
                ));
            };
            if let Some(peer) = caller_peer
                && active.owner_peer.as_ref() != Some(peer)
            {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "peer '{peer}' is not authorized to push chunks to transfer '{}'",
                        params.transfer_id
                    ),
                ));
            }
            match active.receiver.push_chunk(&params.chunk) {
                Ok(false) => {
                    active.last_activity_ms = now_ms;
                    let received_bytes = active.receiver.received_bytes();
                    let total_bytes = active.receiver.header().total_bytes;
                    return Ok(json!({
                        "transfer_id": params.transfer_id,
                        "received_bytes": received_bytes,
                        "total_bytes": total_bytes,
                        "complete": false,
                    }));
                }
                Ok(true) => transfers.remove(&params.transfer_id).ok_or_else(|| {
                    RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("file transfer '{}' disappeared on EOF", params.transfer_id),
                    )
                })?,
                Err(err) => {
                    // Drop failed transfer immediately on any fatal push_chunk error so slots
                    // and buffered memory never leak.
                    transfers.remove(&params.transfer_id);
                    return Err(map_core_err(err));
                }
            }
        };

        let rel_path = completed_transfer.receiver.header().rel_path.clone();
        let sha256_hex_expected = completed_transfer.receiver.header().sha256_hex.clone();
        let total_bytes = completed_transfer.receiver.header().total_bytes;
        let canon_workspace = completed_transfer.canon_workspace;
        let payload = completed_transfer.receiver.finish().map_err(map_core_err)?;
        if payload.len() as u64 != total_bytes {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "file transfer '{}' payload length {} does not match declared total_bytes {total_bytes}",
                    params.transfer_id,
                    payload.len()
                ),
            ));
        }

        write_transfer_file_atomic(
            &canon_workspace,
            &rel_path,
            &payload,
            &self.transfer_temp_seq,
        )
        .await?;

        Ok(json!({
            "transfer_id": params.transfer_id,
            "rel_path": rel_path,
            "received_bytes": total_bytes,
            "total_bytes": total_bytes,
            "sha256_hex": sha256_hex_expected,
            "complete": true,
        }))
    }

    pub(super) async fn rpc_transfer_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: TransferGetParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        validate_transfer_rel_path(&params.rel_path).map_err(map_core_err)?;

        let chunk_size = params.chunk_size.unwrap_or(DEFAULT_TRANSFER_CHUNK_BYTES);
        if chunk_size == 0 || chunk_size > MAX_TRANSFER_CHUNK_BYTES {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "chunk_size must be between 1 and {MAX_TRANSFER_CHUNK_BYTES} bytes, got {chunk_size}"
                ),
            ));
        }

        let transfer_id = match params.transfer_id {
            Some(id) => {
                validate_transfer_id(&id)?;
                id
            }
            None => format!(
                "get-{}-{}",
                std::process::id(),
                self.transfer_temp_seq.fetch_add(1, Ordering::Relaxed)
            ),
        };

        let bytes = read_workspace_transfer_file(
            &canon_workspace,
            &params.rel_path,
            self.config.max_transfer_bytes,
        )
        .await?;

        let total_bytes = bytes.len() as u64;
        if params.offset > total_bytes {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "transfer offset {} exceeds file size {total_bytes} for '{}'",
                    params.offset, params.rel_path
                ),
            ));
        }

        let start = usize::try_from(params.offset)
            .map_err(|_| RpcError::new(RpcError::INVALID_PARAMS, "transfer offset out of range"))?;
        let end = start.saturating_add(chunk_size).min(bytes.len());
        let eof = end == bytes.len();
        let data_b64 = encode_base64(&bytes[start..end]);

        let header = FileTransferHeader {
            transfer_id: transfer_id.clone(),
            rel_path: params.rel_path,
            total_bytes,
            sha256_hex: sha256_hex(&bytes),
        };
        let chunk = FileTransferChunk {
            transfer_id,
            offset: params.offset,
            data_b64,
            eof,
        };

        Ok(json!({
            "header": header,
            "chunk": chunk,
        }))
    }

    pub(super) async fn rpc_transfer_abort(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_transfer_abort_owned(params, None).await
    }

    pub(crate) async fn rpc_transfer_abort_owned(
        &self,
        params: Value,
        caller_peer: Option<&PeerId>,
    ) -> Result<Value, RpcError> {
        let params: TransferAbortParams = parse_params(params)?;
        validate_transfer_id(&params.transfer_id)?;
        let mut transfers = self.active_transfers.lock().await;
        if let Some(peer) = caller_peer {
            let Some(active) = transfers.get(&params.transfer_id) else {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "peer '{peer}' is not authorized to abort transfer '{}'",
                        params.transfer_id
                    ),
                ));
            };
            if active.owner_peer.as_ref() != Some(peer) {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "peer '{peer}' is not authorized to abort transfer '{}'",
                        params.transfer_id
                    ),
                ));
            }
        }
        let removed = transfers.remove(&params.transfer_id);
        Ok(json!({
            "transfer_id": params.transfer_id,
            "aborted": removed.is_some(),
        }))
    }

    pub(super) async fn rpc_git_bundle_apply(&self, params: Value) -> Result<Value, RpcError> {
        let params: GitBundleApplyParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        validate_git_sync_staging_rel_path(&params.bundle_rel_path)?;
        let target_branch = normalize_and_validate_git_branch(&params.target_branch)?;

        let apply_res: Result<Value, RpcError> = async {
            ensure_git_repo(&canon_workspace).await?;

            // Verify staging directory itself is a real (non-symlink) directory inside workspace.
            let staging_dir = canon_workspace.join(GIT_SYNC_STAGING_DIR);
            let staging_meta = tokio::fs::symlink_metadata(&staging_dir)
                .await
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        RpcError::new(
                            error_codes::NOT_FOUND,
                            format!("staging bundle '{}' not found", params.bundle_rel_path),
                        )
                    } else {
                        RpcError::new(
                            error_codes::IO_ERROR,
                            format!("failed to stat staging directory: {err}"),
                        )
                    }
                })?;
            if staging_meta.file_type().is_symlink() || !staging_meta.is_dir() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "git-sync staging directory '{GIT_SYNC_STAGING_DIR}' must not be a symlink"
                    ),
                ));
            }

            // Validate bundle file containment, non-symlink, regular file (FIFO-safe).
            let candidate = canon_workspace.join(&params.bundle_rel_path);
            let meta = tokio::fs::symlink_metadata(&candidate)
                .await
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        RpcError::new(
                            error_codes::NOT_FOUND,
                            format!("staging bundle '{}' not found", params.bundle_rel_path),
                        )
                    } else {
                        RpcError::new(
                            error_codes::IO_ERROR,
                            format!(
                                "failed to stat staging bundle '{}': {err}",
                                params.bundle_rel_path
                            ),
                        )
                    }
                })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "staging bundle '{}' must be a regular non-symlink file",
                        params.bundle_rel_path
                    ),
                ));
            }
            let canon_bundle = tokio::fs::canonicalize(&candidate).await.map_err(|err| {
                RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to canonicalize staging bundle: {err}"),
                )
            })?;
            if !canon_bundle.starts_with(&canon_workspace) {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "staging bundle escapes workspace",
                ));
            }
            let bundle_str = canon_bundle.to_str().ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "staging bundle path is not valid UTF-8",
                )
            })?;

            // 1. Verify bundle packfile integrity and prerequisites inside target repo.
            let verify_out = run_git(&canon_workspace, &["bundle", "verify", bundle_str]).await?;
            if !verify_out.status.success() {
                let stderr = String::from_utf8_lossy(&verify_out.stderr)
                    .trim()
                    .to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git bundle verify failed: {stderr}"),
                ));
            }

            // 2. Inspect bundled ref head and validate refname fail-closed before fetching.
            let heads_out =
                run_git(&canon_workspace, &["bundle", "list-heads", bundle_str]).await?;
            if !heads_out.status.success() {
                let stderr = String::from_utf8_lossy(&heads_out.stderr).trim().to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git bundle list-heads failed: {stderr}"),
                ));
            }
            let (commit_oid, source_ref) = parse_single_bundle_head(&heads_out.stdout)?;

            // 3. Fetch into target branch (fast-forward/create only; never corrupt checked-out branch).
            let refspec = format!("{source_ref}:refs/heads/{target_branch}");
            let fetch_out = run_git(
                &canon_workspace,
                &["fetch", "--no-tags", "--", bundle_str, &refspec],
            )
            .await?;
            if !fetch_out.status.success() {
                let stderr = String::from_utf8_lossy(&fetch_out.stderr).trim().to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git fetch from bundle failed: {stderr}"),
                ));
            }

            Ok(json!({
                "workspace": canon_workspace.to_string_lossy(),
                "target_branch": target_branch,
                "source_ref": source_ref,
                "commit": commit_oid,
                "cleaned_up": true,
            }))
        }
        .await;

        // Always remove staging bundle and empty staging dir regardless of apply outcome.
        cleanup_staging_bundle(&canon_workspace, &params.bundle_rel_path).await;
        apply_res
    }

    pub(super) async fn rpc_git_bundle_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: GitBundleCreateParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        validate_git_ref(&params.git_ref)?;
        ensure_git_repo(&canon_workspace).await?;

        let canon_staging = ensure_staging_dir(&canon_workspace).await?;
        let seq = self.transfer_temp_seq.fetch_add(1, Ordering::Relaxed);
        let file_name = format!("pull-{}-{seq}.bundle", std::process::id());
        let bundle_rel_path = format!("{GIT_SYNC_STAGING_DIR}/{file_name}");
        let bundle_abs = canon_staging.join(&file_name);
        let bundle_str = bundle_abs.to_str().ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "staging bundle path is not valid UTF-8",
            )
        })?;

        let create_out = run_git(
            &canon_workspace,
            &["bundle", "create", bundle_str, &params.git_ref],
        )
        .await?;
        if !create_out.status.success() {
            cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
            let stderr = String::from_utf8_lossy(&create_out.stderr)
                .trim()
                .to_owned();
            return Err(RpcError::new(
                error_codes::PROCESS_ERROR,
                format!(
                    "git bundle create failed for '{}': {stderr}",
                    params.git_ref
                ),
            ));
        }

        let heads_out = run_git(&canon_workspace, &["bundle", "list-heads", bundle_str]).await?;
        if !heads_out.status.success() {
            cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
            let stderr = String::from_utf8_lossy(&heads_out.stderr).trim().to_owned();
            return Err(RpcError::new(
                error_codes::PROCESS_ERROR,
                format!("git bundle list-heads failed: {stderr}"),
            ));
        }
        let (resolved_oid, bundled_ref) = match parse_single_bundle_head(&heads_out.stdout) {
            Ok(pair) => pair,
            Err(err) => {
                cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
                return Err(err);
            }
        };

        let bytes = match read_workspace_transfer_file(
            &canon_workspace,
            &bundle_rel_path,
            self.config.max_transfer_bytes,
        )
        .await
        {
            Ok(b) => b,
            Err(err) => {
                cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
                return Err(err);
            }
        };

        Ok(json!({
            "workspace": canon_workspace.to_string_lossy(),
            "bundle_rel_path": bundle_rel_path,
            "total_bytes": bytes.len() as u64,
            "sha256_hex": sha256_hex(&bytes),
            "git_ref": params.git_ref,
            "bundled_ref": bundled_ref,
            "commit": resolved_oid,
        }))
    }

    pub(super) async fn rpc_git_bundle_cleanup(&self, params: Value) -> Result<Value, RpcError> {
        let params: GitBundleCleanupParams = parse_params(params)?;
        let canon_workspace = canonicalize_existing_workspace(&params.workspace).await?;
        validate_git_sync_staging_rel_path(&params.bundle_rel_path)?;
        cleanup_staging_bundle(&canon_workspace, &params.bundle_rel_path).await;
        Ok(json!({
            "bundle_rel_path": params.bundle_rel_path,
            "cleaned_up": true,
        }))
    }
}
