//! L1 CAS `artifact.*` and L2 live workspace `file.*` JSON-RPC handlers (`GAP-1`, `GAP-2`,
//! `SEC-10`, `SEC-11`, ADR 0020, ADR 0021, Spec §5.1–5.4).
//!
//! All live workspace reads pin strictly to daemon-resolved [`FileRootRef`] roots via
//! [`SafeFileReader`], enforce anti-oracle project ACLs and `SEC-11` UserAgent isolation, and
//! restrict 1-hop `/epsilon/rpc/1` `origin_peer` pulls strictly to `LocalUnix` callers.

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_core::{
    SafeFileError, USER_AGENT_SCOPE_ID, check_tier0_and_tier1_rel_path, check_tier0_root_path,
    scan_content_for_secrets, sha256_hex,
};
use epsilon_proto::{
    ArtifactBlobMeta, ArtifactGcParams, ArtifactGetParams, ArtifactListParams,
    ArtifactListResponse, ArtifactPinParams, ArtifactProvenance, ArtifactPublishParams,
    ArtifactPublishResponse, ArtifactPublishSource, ArtifactPutBeginParams, ArtifactPutChunkParams,
    ArtifactReadParams, ArtifactReadResponse, ArtifactReadSlice, ArtifactRef, ArtifactRetention,
    ArtifactStatParams, ArtifactStatResponse, ArtifactUnpinParams, CardKind, FileDiffParams,
    FileDiffResponse, FileReadParams, FileReadResponse, FileRef, FileRootRef, FileStatParams,
    FileStatResponse, LiveFileStatus, MAX_ARTIFACT_INLINE_BYTES, MAX_FILE_READ_LINE_BYTES,
    MAX_FILE_READ_LINES, MAX_PRESENTATION_CHUNK_BYTES, NodeTrustTier, PeerId, ProjectSlug,
    RpcError, ScopeId, SessionId, Sha256Digest, SwarmId, is_valid_git_oid,
    validate_artifact_filename, validate_media_type, validate_presentation_rel_path,
};
use serde_json::{Value, json};
use tokio::process::Command;

use crate::blob_store::BlobStoreError;
use crate::mesh_authz::RpcCallerContext;
use crate::state::{
    ActiveArtifactUploadAuth, DaemonState, error_codes, map_core_err, parse_optional_params,
    parse_params, validate_id_slug,
};

/// Bounded output cap for `file.diff` (`512 KiB`; Spec §5.1).
pub const MAX_FILE_DIFF_BYTES: usize = 512 * 1024;

/// Maximum unified diff context lines accepted by `file.diff`.
pub const MAX_FILE_DIFF_CONTEXT_LINES: u32 = 50;

/// Server-side resolved workspace root derived strictly from daemon registries (never client paths).
#[derive(Debug, Clone)]
pub(crate) struct ResolvedFileRoot {
    pub(crate) root_path: String,
    pub(crate) project: Option<ProjectSlug>,
    pub(crate) scope_id: Option<ScopeId>,
    pub(crate) swarm_id: Option<SwarmId>,
    pub(crate) session_id: Option<SessionId>,
    pub(crate) repo_path: Option<String>,
    pub(crate) is_user_agent: bool,
}

/// Map [`SafeFileError`] into a structured [`RpcError`] preserving exact security error codes
/// (`SECRET_PATH_DENIED`, `SECRET_CONTENT_DETECTED`, etc.) so the CLI exits with code `3`.
pub(crate) fn map_safe_file_err(err: SafeFileError) -> RpcError {
    let code_str = err.error_code_str();
    let is_security = err.is_security_denial();
    let rpc_code = match &err {
        SafeFileError::NotFound(_) => error_codes::NOT_FOUND,
        SafeFileError::InvalidPath(_)
        | SafeFileError::UnsupportedRoot(_)
        | SafeFileError::NotRegularFile(_) => RpcError::INVALID_PARAMS,
        SafeFileError::Io(_) => error_codes::IO_ERROR,
        _ if is_security => error_codes::SECURITY_DENIED,
        _ => RpcError::INTERNAL_ERROR,
    };
    RpcError::new(rpc_code, err.to_string()).with_data(json!({
        "error_code": code_str,
        "security_denial": is_security,
    }))
}

/// Map [`BlobStoreError`] into a structured [`RpcError`] preserving `SECRET_CONTENT_DETECTED`,
/// `CORRUPT_LOG`, `NOT_FOUND`, and `TOO_LARGE`.
pub(crate) fn map_blob_store_err(err: BlobStoreError) -> RpcError {
    let (rpc_code, code_str, is_security) = match &err {
        BlobStoreError::NotFound(_) => (error_codes::NOT_FOUND, "NOT_FOUND", false),
        BlobStoreError::InvalidInput(_) => (RpcError::INVALID_PARAMS, "INVALID_INPUT", false),
        BlobStoreError::SecretContentDetected { .. } => (
            error_codes::SECURITY_DENIED,
            "SECRET_CONTENT_DETECTED",
            true,
        ),
        BlobStoreError::TooLarge { .. } => (error_codes::SECURITY_DENIED, "TOO_LARGE", true),
        BlobStoreError::HashMismatch { .. } => (RpcError::INVALID_PARAMS, "HASH_MISMATCH", false),
        BlobStoreError::CorruptBlob { .. } => (error_codes::CORRUPT_LOG, "CORRUPT_BLOB", false),
        BlobStoreError::CorruptLog(_) => (error_codes::CORRUPT_LOG, "CORRUPT_LOG", false),
        BlobStoreError::Io(_) => (error_codes::IO_ERROR, "IO_ERROR", false),
    };
    RpcError::new(rpc_code, err.to_string()).with_data(json!({
        "error_code": code_str,
        "security_denial": is_security,
    }))
}

pub(crate) fn validate_read_slice(slice: &ArtifactReadSlice) -> Result<(), RpcError> {
    match slice {
        ArtifactReadSlice::Bytes { max_bytes, .. } => {
            if *max_bytes == 0 || *max_bytes > MAX_PRESENTATION_CHUNK_BYTES {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "slice.max_bytes must be in 1..={MAX_PRESENTATION_CHUNK_BYTES} (got {max_bytes})"
                    ),
                ));
            }
        }
        ArtifactReadSlice::Lines {
            start_line,
            end_line,
        } => {
            if *start_line == 0 || *end_line < *start_line {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("invalid line slice {start_line}..={end_line}"),
                ));
            }
            let span = end_line.saturating_sub(*start_line).saturating_add(1);
            if span > MAX_FILE_READ_LINES {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("line slice span {span} exceeds max {MAX_FILE_READ_LINES} lines"),
                ));
            }
        }
        ArtifactReadSlice::TablePreview { max_rows, max_cols } => {
            if *max_rows == 0 || *max_rows > 1000 || *max_cols == 0 || *max_cols > 128 {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "table_preview bounds must be rows in 1..=1000 and cols in 1..=128",
                ));
            }
        }
    }
    Ok(())
}

fn caller_allowed_projects(caller: &RpcCallerContext) -> Option<BTreeSet<ProjectSlug>> {
    let RpcCallerContext::MeshPeer(peer) = caller else {
        return None;
    };
    let peer_allowed: Option<BTreeSet<ProjectSlug>> = if peer.auth_node.trust_tier
        == NodeTrustTier::EphemeralVm
        || !peer.auth_node.allowed_projects.is_empty()
    {
        Some(peer.auth_node.allowed_projects.iter().cloned().collect())
    } else {
        None
    };
    // Must-Fix #1 (`PR-08`): clamp remote Project CoS (`cos.<slug>`) strictly to `{slug}` even
    // when the transport peer is an unscoped `OwnerDevice`.
    if let Some(cos) = crate::state::current_verified_mesh_cos_caller()
        && let Some(slug) = epsilon_core::parse_project_cos_scope_id(&cos.identity.scope_id)
    {
        return match peer_allowed {
            Some(set) if !set.contains(&slug) => Some(BTreeSet::new()),
            _ => Some(BTreeSet::from([slug])),
        };
    }
    peer_allowed
}

fn caller_can_access_user_agent(caller: &RpcCallerContext) -> bool {
    if let Some(cos) = crate::state::current_verified_mesh_cos_caller()
        && epsilon_core::parse_project_cos_scope_id(&cos.identity.scope_id).is_some()
    {
        return false;
    }
    match caller {
        RpcCallerContext::LocalUnix => true,
        RpcCallerContext::MeshPeer(peer) => {
            peer.auth_node.trust_tier == NodeTrustTier::OwnerDevice
                && peer.auth_node.allowed_projects.is_empty()
        }
    }
}

/// Deterministically slice in-memory bytes (used for `git show` historical fallback).
fn slice_bytes_in_memory(
    bytes: &[u8],
    slice: &ArtifactReadSlice,
) -> (Vec<u8>, u64, bool, Option<u32>) {
    let total_bytes = bytes.len() as u64;
    match slice {
        ArtifactReadSlice::Bytes { offset, max_bytes } => {
            let start = usize::try_from(*offset)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            let end = start.saturating_add(*max_bytes).min(bytes.len());
            let eof = end >= bytes.len();
            (bytes[start..end].to_vec(), *offset, eof, None)
        }
        ArtifactReadSlice::Lines {
            start_line,
            end_line,
        } => {
            let mut out = Vec::new();
            let mut line_no: u32 = 0;
            let mut byte_offset: u64 = 0;
            let mut start_offset: Option<u64> = None;
            let mut total_lines: u32 = 0;
            let mut truncated_by_bytes = false;

            for chunk in bytes.split_inclusive(|&b| b == b'\n') {
                line_no = line_no.saturating_add(1);
                total_lines = line_no;
                if line_no >= *start_line && line_no <= *end_line {
                    if start_offset.is_none() {
                        start_offset = Some(byte_offset);
                    }
                    if out.len().saturating_add(chunk.len()) <= MAX_FILE_READ_LINE_BYTES {
                        out.extend_from_slice(chunk);
                    } else {
                        let remaining = MAX_FILE_READ_LINE_BYTES.saturating_sub(out.len());
                        out.extend_from_slice(&chunk[..remaining]);
                        truncated_by_bytes = true;
                    }
                }
                byte_offset = byte_offset.saturating_add(chunk.len() as u64);
            }
            let eof = !truncated_by_bytes && *end_line >= total_lines;
            (
                out,
                start_offset.unwrap_or(total_bytes),
                eof,
                Some(total_lines),
            )
        }
        ArtifactReadSlice::TablePreview { max_rows, .. } => {
            let mut out = Vec::new();
            let mut rows = 0u32;
            let limit = max_rows.saturating_add(1);
            for chunk in bytes.split_inclusive(|&b| b == b'\n') {
                if rows >= limit {
                    break;
                }
                if out.len().saturating_add(chunk.len()) > MAX_FILE_READ_LINE_BYTES {
                    break;
                }
                out.extend_from_slice(chunk);
                rows = rows.saturating_add(1);
            }
            let eof = out.len() >= bytes.len();
            (out, 0, eof, None)
        }
    }
}

fn count_lines_if_text(bytes: &[u8], is_binary: bool) -> Option<u32> {
    if is_binary {
        return None;
    }
    if bytes.is_empty() {
        return Some(0);
    }
    let count = bytes.split_inclusive(|&b| b == b'\n').count();
    u32::try_from(count).ok()
}

fn truncate_utf8_prefix(bytes: &[u8], max_bytes: usize) -> (String, bool) {
    if bytes.len() <= max_bytes {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && std::str::from_utf8(&bytes[..end]).is_err() {
        end -= 1;
        if max_bytes - end >= 4 {
            break;
        }
    }
    (String::from_utf8_lossy(&bytes[..end]).into_owned(), true)
}

async fn try_git_head_rev(root_path: &str) -> Option<String> {
    let out = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(root_path)
        .args(["rev-parse", "HEAD"])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let rev = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    is_valid_git_oid(&rev).then_some(rev)
}

impl DaemonState {
    /// Return `true` iff `scope_id` represents ANY persistent Chief of Staff scope or session
    /// (`"user-agent"`, `"cos.<slug>"`, or any CoS `session_id`; `SEC-11`).
    pub(crate) async fn is_user_agent_scope(&self, scope_id: &ScopeId) -> bool {
        if epsilon_core::is_cos_scope_id(scope_id) {
            return true;
        }
        self.all_cos_session_ids()
            .await
            .contains(&SessionId::from(scope_id.as_str()))
    }

    /// Resolve the owning registered [`ProjectSlug`] for a generalized [`ScopeId`], if any.
    pub(crate) async fn scope_project_for(&self, scope_id: &ScopeId) -> Option<ProjectSlug> {
        if self.is_user_agent_scope(scope_id).await {
            return None;
        }
        // 1. Check active swarm rosters.
        let swarm_id = SwarmId::from(scope_id.as_str());
        if let Some(proj) = self.swarm_project_for(&swarm_id).await {
            return Some(proj);
        }
        // 2. Check registered ScopeStore metadata (Project scope or Agent scope with parent).
        if let Some(node) = self.scope_store().lock().await.get_scope(scope_id).cloned()
            && node.kind == epsilon_proto::ScopeKind::Project
            && let Ok(slug) = ProjectSlug::parse(&node.label)
            && self
                .project_store()
                .lock()
                .await
                .get(slug.as_str())
                .await
                .is_ok()
        {
            return Some(slug);
        }
        // 3. Check `project-<slug>` scope convention.
        if let Some(raw_slug) = scope_id.as_str().strip_prefix("project-")
            && let Ok(slug) = ProjectSlug::parse(raw_slug)
            && self
                .project_store()
                .lock()
                .await
                .get(slug.as_str())
                .await
                .is_ok()
        {
            return Some(slug);
        }
        // 4. Check session-bound scope (`scope_id == session_id`).
        let session_id = SessionId::from(scope_id.as_str());
        self.session_project_for(&session_id).await
    }

    /// Strictly resolve a [`FileRootRef`] against daemon registries (`ProjectStore`,
    /// `SwarmManager`, `SessionMeta`). Never accepts arbitrary host paths (`GAP-1`).
    pub(crate) async fn resolve_file_root(
        &self,
        root: &FileRootRef,
    ) -> Result<ResolvedFileRoot, RpcError> {
        root.validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        match root {
            FileRootRef::Project { slug } => {
                let rec = self
                    .project_store()
                    .lock()
                    .await
                    .get(slug.as_str())
                    .await
                    .map_err(map_core_err)?;
                let scope_id = ScopeId::new(format!("project-{}", slug.as_str())).ok();
                let is_sealed = self.is_project_sealed(slug).await;
                Ok(ResolvedFileRoot {
                    root_path: rec.repo_path.clone(),
                    project: Some(slug.clone()),
                    scope_id,
                    swarm_id: None,
                    session_id: None,
                    repo_path: Some(rec.repo_path),
                    is_user_agent: is_sealed,
                })
            }
            FileRootRef::SwarmWorktree { swarm_id, member } => {
                validate_id_slug("swarm_id", swarm_id.as_str())?;
                let swarm_arc = self.get_swarm(swarm_id).await?;
                let (root_path, project, session_id, base_repo_path) = {
                    let swarm = swarm_arc.lock().await;
                    let roster = swarm.roster();
                    let m = roster.members.get(member).ok_or_else(|| {
                        RpcError::new(
                            error_codes::NOT_FOUND,
                            format!("member '{}' not found in swarm '{}'", member, swarm_id),
                        )
                    })?;
                    (
                        m.workspace_path.clone(),
                        roster.project.clone(),
                        m.session_id.clone(),
                        roster.base_repo_path.clone(),
                    )
                };
                let (repo_path, is_sealed) = if let Some(ref slug) = project {
                    let sealed = self.is_project_sealed(slug).await;
                    let repo = match self.project_store().lock().await.get(slug.as_str()).await {
                        Ok(p) => Some(p.repo_path.clone()),
                        Err(_) => Some(base_repo_path),
                    };
                    (repo, sealed)
                } else {
                    (Some(base_repo_path), false)
                };
                Ok(ResolvedFileRoot {
                    root_path,
                    project,
                    scope_id: ScopeId::new(swarm_id.as_str()).ok(),
                    swarm_id: Some(swarm_id.clone()),
                    session_id: Some(session_id),
                    repo_path,
                    is_user_agent: is_sealed,
                })
            }
            FileRootRef::SessionWorkspace { session_id } => {
                validate_id_slug("session_id", session_id.as_str())?;
                let is_cos_session = self.is_user_agent_session(session_id).await;
                let root_path = self
                    .session_workspace_path_for(session_id)
                    .await
                    .ok_or_else(|| {
                        RpcError::new(
                            error_codes::NOT_FOUND,
                            format!("session '{}' workspace not found", session_id),
                        )
                    })?;
                let project = self.session_project_for(session_id).await;
                let is_sealed = if let Some(ref slug) = project {
                    self.is_project_sealed(slug).await
                } else {
                    false
                };
                let repo_path = if let Some(ref slug) = project {
                    self.project_store()
                        .lock()
                        .await
                        .get(slug.as_str())
                        .await
                        .ok()
                        .map(|p| p.repo_path)
                        .or_else(|| Some(root_path.clone()))
                } else {
                    Some(root_path.clone())
                };
                let swarm_id = self.swarm_id_for_session(session_id).await;
                let cos_scope_id = if is_cos_session {
                    self.cos_id_for_session(session_id)
                        .await
                        .or_else(|| ScopeId::new(USER_AGENT_SCOPE_ID).ok())
                } else {
                    None
                };
                let scope_id = if let Some(cid) = cos_scope_id {
                    Some(cid)
                } else if let Some(ref sw) = swarm_id {
                    ScopeId::new(sw.as_str()).ok()
                } else {
                    ScopeId::new(session_id.as_str()).ok()
                };
                Ok(ResolvedFileRoot {
                    root_path,
                    project,
                    scope_id,
                    swarm_id,
                    session_id: Some(session_id.clone()),
                    repo_path,
                    is_user_agent: is_cos_session || is_sealed,
                })
            }
        }
    }

    async fn swarm_id_for_session(&self, session_id: &SessionId) -> Option<SwarmId> {
        let arcs: Vec<_> = self.swarms_map().lock().await.values().cloned().collect();
        for swarm_arc in arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster.members.values().any(|m| &m.session_id == session_id) {
                return Some(roster.swarm_id.clone());
            }
        }
        None
    }

    /// Anti-oracle ACL & `SEC-11` isolation check on an [`ArtifactBlobMeta`].
    ///
    /// Returns uniform `NOT_FOUND` on unauthorized access so remote peers cannot probe blob
    /// existence across projects or UserAgent isolation boundaries.
    pub(crate) async fn check_blob_acl(
        &self,
        caller: &RpcCallerContext,
        meta: &ArtifactBlobMeta,
        is_mutating: bool,
        op_name: &str,
    ) -> Result<(), RpcError> {
        let not_found = || {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("artifact '{}' not found", meta.sha256),
            )
        };
        let remote_cos = crate::state::current_verified_mesh_cos_caller();
        if let Some(ref cos) = remote_cos {
            if let Some(cos_slug) = epsilon_core::parse_project_cos_scope_id(&cos.identity.scope_id)
            {
                let owned_by_self = meta.provenance.project.as_ref() == Some(&cos_slug);
                let pure_user_agent =
                    meta.provenance.is_user_agent && meta.provenance.project.is_none();
                if pure_user_agent || !owned_by_self {
                    return Err(not_found());
                }
            } else if cos.identity.scope_id.as_str() == epsilon_core::USER_AGENT_SCOPE_ID {
                if let Some(ref slug) = meta.provenance.project
                    && self.is_project_sealed(slug).await
                {
                    return Err(not_found());
                }
                if is_mutating {
                    self.enforce_single_voice_and_project_boundary(
                        &crate::state::CallerKind::Agent(cos.identity.clone()),
                        meta.provenance.project.as_ref(),
                        true,
                        op_name,
                        Some(&format!("artifact '{}' not found", meta.sha256)),
                    )
                    .await?;
                }
            }
        } else if meta.provenance.is_user_agent && !caller_can_access_user_agent(caller) {
            return Err(not_found());
        }
        if let Some(allowed) = caller_allowed_projects(caller)
            && !meta
                .provenance
                .project
                .as_ref()
                .is_some_and(|p| allowed.contains(p))
        {
            return Err(not_found());
        }
        Ok(())
    }

    /// Enforce `SEC-11` UserAgent isolation and `allowed_projects` scoping on a resolved root.
    pub(crate) async fn check_root_acl(
        &self,
        caller: &RpcCallerContext,
        resolved: &ResolvedFileRoot,
        is_mutating: bool,
        op_name: &str,
    ) -> Result<(), RpcError> {
        let remote_cos = crate::state::current_verified_mesh_cos_caller();
        if let Some(ref cos) = remote_cos {
            if let Some(cos_slug) = epsilon_core::parse_project_cos_scope_id(&cos.identity.scope_id)
            {
                let owned_by_self = resolved.project.as_ref() == Some(&cos_slug);
                let pure_user_agent = resolved.is_user_agent && resolved.project.is_none();
                if pure_user_agent || !owned_by_self {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        "workspace root not found",
                    ));
                }
            } else if cos.identity.scope_id.as_str() == epsilon_core::USER_AGENT_SCOPE_ID {
                if let Some(ref slug) = resolved.project
                    && self.is_project_sealed(slug).await
                {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        "workspace root not found",
                    ));
                }
                if is_mutating {
                    self.enforce_single_voice_and_project_boundary(
                        &crate::state::CallerKind::Agent(cos.identity.clone()),
                        resolved.project.as_ref(),
                        true,
                        op_name,
                        Some("workspace root not found"),
                    )
                    .await?;
                }
            }
        } else if resolved.is_user_agent && !caller_can_access_user_agent(caller) {
            return Err(RpcError::new(
                error_codes::MESH_AUTH_DENIED,
                "non-owner peers are forbidden from accessing UserAgent workspace files (SEC-11)",
            ));
        }
        if let Some(allowed) = caller_allowed_projects(caller)
            && !resolved
                .project
                .as_ref()
                .is_some_and(|p| allowed.contains(p))
        {
            return Err(RpcError::new(
                error_codes::MESH_AUTH_DENIED,
                "caller is not authorized for the requested workspace project",
            ));
        }
        Ok(())
    }

    async fn check_provenance_acl_and_enrich(
        &self,
        caller: &RpcCallerContext,
        provenance: &mut ArtifactProvenance,
    ) -> Result<(), RpcError> {
        provenance
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        if provenance.origin_peer.is_none()
            && let Ok(kp) = self.load_or_generate_bus_identity_key().await
        {
            provenance.origin_peer = Some(kp.peer_id());
        }

        // Detect UserAgent provenance from scope_id or session_id (`SEC-11`).
        if let Some(ref sc) = provenance.scope_id
            && self.is_user_agent_scope(sc).await
        {
            provenance.is_user_agent = true;
        }
        if let Some(ref sid) = provenance.session_id
            && self.is_user_agent_session(sid).await
        {
            provenance.is_user_agent = true;
        }

        // Derive project when omitted but scope/swarm/session is known.
        if provenance.project.is_none() {
            if let Some(ref sw) = provenance.swarm_id {
                provenance.project = self.swarm_project_for(sw).await;
            } else if let Some(ref sc) = provenance.scope_id {
                provenance.project = self.scope_project_for(sc).await;
            } else if let Some(ref sid) = provenance.session_id {
                provenance.project = self.session_project_for(sid).await;
            }
        }

        // Enforce `Sealed` project containment (`SEC-11`): artifacts belonging to a `Sealed`
        // project are treated as owner-only (`is_user_agent = true`) so `DevServer`/`EphemeralVm`
        // peers can neither publish nor read/list them.
        if let Some(ref slug) = provenance.project
            && self.is_project_sealed(slug).await
        {
            provenance.is_user_agent = true;
        }

        if let Some(cos) = crate::state::current_verified_mesh_cos_caller() {
            if let Some(cos_slug) = epsilon_core::parse_project_cos_scope_id(&cos.identity.scope_id)
            {
                let owned_by_self = provenance.project.as_ref() == Some(&cos_slug);
                let pure_user_agent = provenance.is_user_agent && provenance.project.is_none();
                if pure_user_agent || !owned_by_self {
                    return Err(RpcError::new(
                        error_codes::MESH_AUTH_DENIED,
                        "project CoS cannot publish artifacts outside its owning project ([D58])",
                    ));
                }
            } else if cos.identity.scope_id.as_str() == epsilon_core::USER_AGENT_SCOPE_ID {
                self.enforce_single_voice_and_project_boundary(
                    &crate::state::CallerKind::Agent(cos.identity.clone()),
                    provenance.project.as_ref(),
                    true,
                    "artifact.publish",
                    Some("resource not found"),
                )
                .await?;
            }
        } else if provenance.is_user_agent && !caller_can_access_user_agent(caller) {
            return Err(RpcError::new(
                error_codes::MESH_AUTH_DENIED,
                "non-owner peers cannot publish or mutate UserAgent artifacts (SEC-11)",
            ));
        }
        if let Some(allowed) = caller_allowed_projects(caller)
            && !provenance
                .project
                .as_ref()
                .is_some_and(|p| allowed.contains(p))
        {
            return Err(RpcError::new(
                error_codes::MESH_AUTH_DENIED,
                "caller is not authorized for artifact provenance project",
            ));
        }
        Ok(())
    }

    async fn local_peer_id_opt(&self) -> Option<PeerId> {
        self.load_or_generate_bus_identity_key()
            .await
            .ok()
            .map(|kp| kp.peer_id())
    }

    /// Snapshot a live [`FileRef`] through `SafeFileReader` into L1 CAS (`artifact.publish` and
    /// `card.promote` auto-snapshot path).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn snapshot_live_file_to_cas(
        &self,
        caller: &RpcCallerContext,
        file: &FileRef,
        filename_override: Option<&str>,
        declared_media_type: Option<&str>,
        expected_sha256: Option<&Sha256Digest>,
        retention: ArtifactRetention,
        mut provenance: ArtifactProvenance,
        preview_sha256: Option<Sha256Digest>,
        preview_media_type: Option<String>,
        labels: std::collections::BTreeMap<String, String>,
    ) -> Result<ArtifactPublishResponse, RpcError> {
        file.validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        let resolved = self.resolve_file_root(&file.root).await?;
        self.check_root_acl(caller, &resolved, true, "artifact.publish")
            .await?;

        let filename = filename_override
            .map(str::to_owned)
            .or_else(|| file.rel_path.rsplit('/').next().map(str::to_owned))
            .ok_or_else(|| {
                RpcError::new(RpcError::INVALID_PARAMS, "unable to determine filename")
            })?;
        validate_artifact_filename(&filename)
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let (bytes, stat) = self
            .safe_file_reader()
            .read_full_bounded(
                &resolved.root_path,
                &file.rel_path,
                self.blob_store().max_artifact_bytes(),
            )
            .await
            .map_err(map_safe_file_err)?;

        if provenance.project.is_none() {
            provenance.project = resolved.project.clone();
        } else if let (Some(prov_p), Some(root_p)) = (&provenance.project, &resolved.project)
            && prov_p != root_p
        {
            return Err(RpcError::new(
                error_codes::MESH_AUTH_DENIED,
                format!(
                    "artifact provenance project '{prov_p}' does not match file root project '{root_p}'"
                ),
            ));
        }
        if provenance.scope_id.is_none() {
            provenance.scope_id = resolved.scope_id.clone();
        }
        if provenance.swarm_id.is_none() {
            provenance.swarm_id = resolved.swarm_id.clone();
        }
        if provenance.session_id.is_none() {
            provenance.session_id = resolved.session_id.clone();
        }
        provenance.source_rel_path = Some(file.rel_path.clone());
        if provenance.source_git_rev.is_none() {
            provenance.source_git_rev = file.snapshot_hint.as_ref().and_then(|h| h.git_rev.clone());
        }
        if resolved.is_user_agent {
            provenance.is_user_agent = true;
        }
        self.check_provenance_acl_and_enrich(caller, &mut provenance)
            .await?;

        let media = declared_media_type.or(Some(stat.media_type.as_str()));
        let res = self
            .blob_store()
            .put_bytes(
                &filename,
                media,
                &bytes,
                expected_sha256,
                retention,
                provenance,
                preview_sha256,
                preview_media_type,
                labels,
            )
            .await
            .map_err(map_blob_store_err)?;

        Ok(ArtifactPublishResponse {
            artifact: res.artifact,
            meta: res.meta,
            deduplicated: res.deduplicated,
        })
    }

    // -------------------------------------------------------------------------
    // L1 CAS RPC Handlers (`artifact.*`)
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_artifact_publish(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactPublishParams = parse_params(params)?;
        validate_artifact_filename(&params.filename)
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        if let Some(ref mt) = params.media_type {
            validate_media_type(mt).map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }
        if let Some(ref sha) = params.expected_sha256 {
            sha.validate()
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }
        if let Some(ref psha) = params.preview_sha256 {
            psha.validate()
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }
        if let Some(ref pmt) = params.preview_media_type {
            validate_media_type(pmt).map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }

        let resp = match params.source {
            ArtifactPublishSource::WorkspaceFile { file } => {
                self.snapshot_live_file_to_cas(
                    caller,
                    &file,
                    Some(&params.filename),
                    params.media_type.as_deref(),
                    params.expected_sha256.as_ref(),
                    params.retention,
                    params.provenance,
                    params.preview_sha256,
                    params.preview_media_type,
                    params.labels,
                )
                .await?
            }
            ArtifactPublishSource::InlineBase64 { data_b64 } => {
                check_tier0_and_tier1_rel_path(&params.filename).map_err(map_safe_file_err)?;
                if let Some(ref rel) = params.provenance.source_rel_path {
                    check_tier0_and_tier1_rel_path(rel).map_err(map_safe_file_err)?;
                }
                let bytes = BASE64_STANDARD.decode(&data_b64).map_err(|err| {
                    RpcError::new(RpcError::INVALID_PARAMS, format!("invalid base64: {err}"))
                })?;
                if bytes.len() > MAX_ARTIFACT_INLINE_BYTES {
                    return Err(RpcError::new(
                        error_codes::SECURITY_DENIED,
                        format!(
                            "inline artifact payload {} bytes exceeds max {} bytes",
                            bytes.len(),
                            MAX_ARTIFACT_INLINE_BYTES
                        ),
                    )
                    .with_data(json!({
                        "error_code": "TOO_LARGE",
                        "security_denial": true,
                    })));
                }
                let mut provenance = params.provenance;
                self.check_provenance_acl_and_enrich(caller, &mut provenance)
                    .await?;
                let res = self
                    .blob_store()
                    .put_bytes(
                        &params.filename,
                        params.media_type.as_deref(),
                        &bytes,
                        params.expected_sha256.as_ref(),
                        params.retention,
                        provenance,
                        params.preview_sha256,
                        params.preview_media_type,
                        params.labels,
                    )
                    .await
                    .map_err(map_blob_store_err)?;
                ArtifactPublishResponse {
                    artifact: res.artifact,
                    meta: res.meta,
                    deduplicated: res.deduplicated,
                }
            }
        };

        serde_json::to_value(resp)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }

    pub(crate) async fn rpc_artifact_put_begin(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let mut params: ArtifactPutBeginParams = parse_params(params)?;
        validate_artifact_filename(&params.filename)
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        check_tier0_and_tier1_rel_path(&params.filename).map_err(map_safe_file_err)?;
        if let Some(ref rel) = params.provenance.source_rel_path {
            check_tier0_and_tier1_rel_path(rel).map_err(map_safe_file_err)?;
        }
        if let Some(ref mt) = params.media_type {
            validate_media_type(mt).map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }
        if let Some(ref sha) = params.expected_sha256 {
            sha.validate()
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }
        if let Some(total) = params.total_bytes
            && total > self.blob_store().max_artifact_bytes()
        {
            return Err(RpcError::new(
                error_codes::SECURITY_DENIED,
                format!(
                    "artifact total_bytes {} exceeds max {} bytes",
                    total,
                    self.blob_store().max_artifact_bytes()
                ),
            )
            .with_data(json!({
                "error_code": "TOO_LARGE",
                "security_denial": true,
            })));
        }

        self.check_provenance_acl_and_enrich(caller, &mut params.provenance)
            .await?;

        let owner_peer = caller.mesh_peer().map(|p| p.auth_node.peer_id.clone());
        let owner_project = params.provenance.project.clone();
        let is_user_agent = params.provenance.is_user_agent;

        let resp = self
            .blob_store()
            .put_begin(params)
            .await
            .map_err(map_blob_store_err)?;

        self.active_artifact_uploads_map().lock().await.insert(
            resp.upload_id.clone(),
            ActiveArtifactUploadAuth {
                owner_peer,
                owner_project,
                is_user_agent,
            },
        );

        serde_json::to_value(resp)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }

    pub(crate) async fn rpc_artifact_put_chunk(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactPutChunkParams = parse_params(params)?;
        if params.upload_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "artifact.put_chunk 'upload_id' must not be empty",
            ));
        }

        // Enforce upload ownership for remote peers.
        if let RpcCallerContext::MeshPeer(peer) = caller {
            let uploads = self.active_artifact_uploads_map().lock().await;
            let Some(auth) = uploads.get(&params.upload_id) else {
                return Err(RpcError::new(
                    error_codes::MESH_AUTH_DENIED,
                    format!("unknown or unauthorized upload_id '{}'", params.upload_id),
                ));
            };
            if auth.owner_peer.as_ref() != Some(&peer.auth_node.peer_id) {
                return Err(RpcError::new(
                    error_codes::MESH_AUTH_DENIED,
                    format!(
                        "peer '{}' is not the owner of upload '{}'",
                        peer.auth_node.peer_id, params.upload_id
                    ),
                ));
            }
        }

        // Bound decoded chunk size before delegating.
        let decoded_len = BASE64_STANDARD
            .decode(&params.data_b64)
            .map_err(|err| {
                RpcError::new(RpcError::INVALID_PARAMS, format!("invalid base64: {err}"))
            })?
            .len();
        if decoded_len > MAX_PRESENTATION_CHUNK_BYTES {
            return Err(RpcError::new(
                error_codes::SECURITY_DENIED,
                format!(
                    "chunk size {decoded_len} exceeds max {MAX_PRESENTATION_CHUNK_BYTES} bytes"
                ),
            )
            .with_data(json!({
                "error_code": "TOO_LARGE",
                "security_denial": true,
            })));
        }

        let upload_id = params.upload_id.clone();
        let is_eof = params.eof;
        let res = self
            .blob_store()
            .put_chunk(params)
            .await
            .map_err(map_blob_store_err);
        if is_eof {
            self.active_artifact_uploads_map()
                .lock()
                .await
                .remove(&upload_id);
        }
        let resp = res?;
        serde_json::to_value(resp)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }

    pub(crate) async fn rpc_artifact_stat(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactStatParams = parse_params(params)?;
        params
            .sha256
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        if let Some(meta) = self
            .blob_store()
            .stat(&params.sha256)
            .await
            .map_err(map_blob_store_err)?
        {
            self.check_blob_acl(caller, &meta, false, "artifact.stat")
                .await?;
            let resp = ArtifactStatResponse {
                present_locally: true,
                meta,
            };
            return serde_json::to_value(resp)
                .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()));
        }

        // 1-hop read-only proxy pull strictly for LocalUnix callers (SEC-10 anti-hop).
        if matches!(caller, RpcCallerContext::LocalUnix)
            && let Some(ref origin_peer) = params.origin_peer
        {
            let local_peer = self.local_peer_id_opt().await;
            if local_peer.as_ref() != Some(origin_peer) {
                let proxied = self
                    .rpc_mesh_gateway_proxy(json!({
                        "peer_id": origin_peer.as_str(),
                        "method": "artifact.stat",
                        "params": {
                            "sha256": params.sha256.as_str(),
                            "scope_id": params.scope_id,
                            "project": params.project,
                        }
                    }))
                    .await?;
                let remote_res = proxied.get("result").cloned().unwrap_or(Value::Null);
                let mut remote_stat: ArtifactStatResponse = serde_json::from_value(remote_res)
                    .map_err(|e| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            format!("invalid remote artifact.stat response: {e}"),
                        )
                    })?;
                remote_stat.present_locally = false;
                return serde_json::to_value(remote_stat)
                    .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()));
            }
        }

        Err(RpcError::new(
            error_codes::NOT_FOUND,
            format!("artifact '{}' not found", params.sha256),
        ))
    }

    pub(crate) async fn rpc_artifact_read(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactReadParams = parse_params(params)?;
        self.read_artifact_inner(caller, params).await
    }

    async fn read_artifact_inner(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: ArtifactReadParams,
    ) -> Result<Value, RpcError> {
        params
            .sha256
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        validate_read_slice(&params.slice)?;

        if let Some(meta) = self
            .blob_store()
            .stat(&params.sha256)
            .await
            .map_err(map_blob_store_err)?
        {
            self.check_blob_acl(caller, &meta, false, "artifact.read")
                .await?;
            let slice_res = self
                .blob_store()
                .read_slice(&params.sha256, &params.slice)
                .await
                .map_err(map_blob_store_err)?;
            let resp = ArtifactReadResponse {
                sha256: params.sha256,
                meta: slice_res.meta,
                data_b64: BASE64_STANDARD.encode(&slice_res.bytes),
                offset: slice_res.offset,
                total_bytes: slice_res.total_bytes,
                eof: slice_res.eof,
                total_lines: slice_res.total_lines,
            };
            return serde_json::to_value(resp)
                .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()));
        }

        // 1-hop read-only proxy pull strictly for LocalUnix callers (SEC-10 anti-hop).
        if matches!(caller, RpcCallerContext::LocalUnix)
            && let Some(ref origin_peer) = params.origin_peer
        {
            let local_peer = self.local_peer_id_opt().await;
            if local_peer.as_ref() != Some(origin_peer) {
                let proxied = self
                    .rpc_mesh_gateway_proxy(json!({
                        "peer_id": origin_peer.as_str(),
                        "method": "artifact.read",
                        "params": {
                            "sha256": params.sha256.as_str(),
                            "slice": params.slice,
                            "scope_id": params.scope_id,
                            "project": params.project,
                        }
                    }))
                    .await?;
                let remote_res = proxied.get("result").cloned().unwrap_or(Value::Null);
                let parsed: ArtifactReadResponse =
                    serde_json::from_value(remote_res).map_err(|e| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            format!("invalid remote artifact.read response: {e}"),
                        )
                    })?;
                return serde_json::to_value(parsed)
                    .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()));
            }
        }

        Err(RpcError::new(
            error_codes::NOT_FOUND,
            format!("artifact '{}' not found", params.sha256),
        ))
    }

    pub(crate) async fn rpc_artifact_get(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactGetParams = parse_params(params)?;
        let slice = params.slice.unwrap_or(ArtifactReadSlice::Bytes {
            offset: 0,
            max_bytes: MAX_PRESENTATION_CHUNK_BYTES,
        });
        validate_read_slice(&slice)?;

        let (sha256, origin_peer, scope_id) = if let Some(sha) = params.sha256 {
            (sha, params.origin_peer, params.scope_id)
        } else if let Some(ref card_id) = params.card_id {
            if card_id.trim().is_empty() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "artifact.get 'card_id' must not be empty",
                ));
            }
            let card = self
                .find_card_in_scopes(card_id, params.scope_id.as_ref())
                .await?
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("artifact card '{card_id}' not found"),
                    )
                })?;

            // Enforce caller scope ACL on card lookup (`SEC-11` + `allowed_projects`).
            if let Ok(card_scope) = ScopeId::new(card.effective_scope_id()) {
                if self.is_user_agent_scope(&card_scope).await
                    && !caller_can_access_user_agent(caller)
                {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("artifact card '{card_id}' not found"),
                    ));
                }
                if let Some(allowed) = caller_allowed_projects(caller)
                    && !self
                        .scope_project_for(&card_scope)
                        .await
                        .is_some_and(|p| allowed.contains(&p))
                {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("artifact card '{card_id}' not found"),
                    ));
                }
            }

            let art_ref = extract_artifact_ref_from_card(&card.kind, params.item_idx)?;
            let card_scope = ScopeId::new(card.effective_scope_id()).ok();
            (
                art_ref.sha256.clone(),
                params.origin_peer.or_else(|| art_ref.origin_peer.clone()),
                params.scope_id.or(card_scope),
            )
        } else {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "artifact.get requires either 'sha256' or 'card_id'",
            ));
        };

        self.read_artifact_inner(
            caller,
            ArtifactReadParams {
                sha256,
                slice,
                scope_id,
                project: params.project,
                origin_peer,
            },
        )
        .await
    }

    pub(crate) async fn rpc_artifact_list(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactListParams = parse_optional_params(params)?;
        let items = self
            .blob_store()
            .list(
                params.scope_id.as_ref(),
                params.project.as_ref(),
                params.session_id.as_ref(),
                None,
            )
            .await
            .map_err(map_blob_store_err)?;

        let mut kept = Vec::with_capacity(items.len());
        for meta in items {
            if self
                .check_blob_acl(caller, &meta, false, "artifact.list")
                .await
                .is_ok()
            {
                kept.push(meta);
            }
        }
        let mut items = kept;
        if let Some(limit) = params.limit {
            items.truncate(limit);
        }

        serde_json::to_value(ArtifactListResponse { items })
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }

    pub(crate) async fn rpc_artifact_pin(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactPinParams = parse_params(params)?;
        params
            .sha256
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        let existing = self
            .blob_store()
            .stat(&params.sha256)
            .await
            .map_err(map_blob_store_err)?
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("artifact '{}' not found", params.sha256),
                )
            })?;
        self.check_blob_acl(caller, &existing, true, "artifact.pin")
            .await?;

        let meta = self
            .blob_store()
            .pin(&params.sha256, params.expires_at_ms)
            .await
            .map_err(map_blob_store_err)?;
        Ok(json!({ "meta": meta }))
    }

    pub(crate) async fn rpc_artifact_unpin(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactUnpinParams = parse_params(params)?;
        params
            .sha256
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        let existing = self
            .blob_store()
            .stat(&params.sha256)
            .await
            .map_err(map_blob_store_err)?
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("artifact '{}' not found", params.sha256),
                )
            })?;
        self.check_blob_acl(caller, &existing, true, "artifact.unpin")
            .await?;

        let meta = self
            .blob_store()
            .unpin(&params.sha256)
            .await
            .map_err(map_blob_store_err)?;
        Ok(json!({ "meta": meta }))
    }

    pub(crate) async fn rpc_artifact_gc(
        self: &Arc<Self>,
        _caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ArtifactGcParams = parse_optional_params(params)?;
        let report = self
            .blob_store()
            .gc(params.dry_run, None)
            .await
            .map_err(map_blob_store_err)?;
        serde_json::to_value(report)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }

    // -------------------------------------------------------------------------
    // L2 Live Workspace File RPC Handlers (`file.*`)
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_file_stat(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: FileStatParams = parse_params(params)?;
        params
            .file
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let resolved = match self.resolve_file_root(&params.file.root).await {
            Ok(r) => r,
            Err(err) if err.code == error_codes::NOT_FOUND && params.allow_git_fallback => {
                return self
                    .try_git_fallback_stat(caller, &params.file, None, params.compute_sha256)
                    .await;
            }
            Err(err) => return Err(err),
        };
        self.check_root_acl(caller, &resolved, false, "file.stat")
            .await?;

        let expected_sha = params
            .file
            .snapshot_hint
            .as_ref()
            .and_then(|h| h.content_sha256.as_ref());
        let need_sha = params.compute_sha256 || expected_sha.is_some();

        match self
            .safe_file_reader()
            .stat_file(&resolved.root_path, &params.file.rel_path, need_sha)
            .await
        {
            Ok(stat) => {
                let status = match (expected_sha, &stat.sha256) {
                    (Some(exp), Some(cur)) if exp != cur => LiveFileStatus::Drifted {
                        current_sha256: cur.clone(),
                        current_git_rev: try_git_head_rev(&resolved.root_path).await,
                    },
                    _ => LiveFileStatus::Fresh,
                };
                let resp = FileStatResponse {
                    status,
                    size_bytes: Some(stat.size_bytes),
                    media_type: Some(stat.media_type),
                    is_binary: stat.is_binary,
                    line_count: stat.line_count,
                    sha256: stat.sha256,
                    etag: Some(stat.etag),
                    modified_at_ms: stat.modified_at_ms,
                };
                serde_json::to_value(resp)
                    .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
            }
            Err(SafeFileError::NotFound(_)) => {
                if params.allow_git_fallback {
                    self.try_git_fallback_stat(
                        caller,
                        &params.file,
                        resolved.repo_path.as_deref(),
                        params.compute_sha256,
                    )
                    .await
                } else {
                    let resp = FileStatResponse {
                        status: LiveFileStatus::Missing,
                        size_bytes: None,
                        media_type: None,
                        is_binary: false,
                        line_count: None,
                        sha256: None,
                        etag: None,
                        modified_at_ms: None,
                    };
                    serde_json::to_value(resp)
                        .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
                }
            }
            Err(err) => Err(map_safe_file_err(err)),
        }
    }

    async fn try_git_fallback_stat(
        &self,
        caller: &RpcCallerContext,
        file: &FileRef,
        repo_path_hint: Option<&str>,
        compute_sha256: bool,
    ) -> Result<Value, RpcError> {
        let Some(rev) = file
            .snapshot_hint
            .as_ref()
            .and_then(|h| h.git_rev.as_deref())
        else {
            return serde_json::to_value(FileStatResponse {
                status: LiveFileStatus::Missing,
                size_bytes: None,
                media_type: None,
                is_binary: false,
                line_count: None,
                sha256: None,
                etag: None,
                modified_at_ms: None,
            })
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()));
        };
        let repo_path = match repo_path_hint {
            Some(p) => Some(p.to_owned()),
            None => self.resolve_fallback_repo_path(caller, &file.root).await?,
        };
        let Some(repo_path) = repo_path else {
            return serde_json::to_value(FileStatResponse {
                status: LiveFileStatus::Missing,
                size_bytes: None,
                media_type: None,
                is_binary: false,
                line_count: None,
                sha256: None,
                etag: None,
                modified_at_ms: None,
            })
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()));
        };

        match self
            .safe_file_reader()
            .git_show_file(
                &repo_path,
                rev,
                &file.rel_path,
                self.blob_store().max_artifact_bytes(),
            )
            .await
        {
            Ok((bytes, media_type, is_binary)) => {
                let digest_hex = sha256_hex(&bytes);
                let sha = Sha256Digest::parse(digest_hex.clone()).ok();
                let resp = FileStatResponse {
                    status: LiveFileStatus::HistoricalGit {
                        resolved_git_rev: rev.to_owned(),
                    },
                    size_bytes: Some(bytes.len() as u64),
                    media_type: Some(media_type),
                    is_binary,
                    line_count: count_lines_if_text(&bytes, is_binary),
                    sha256: if compute_sha256 { sha } else { None },
                    etag: Some(digest_hex),
                    modified_at_ms: None,
                };
                serde_json::to_value(resp)
                    .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
            }
            Err(SafeFileError::NotFound(_)) => serde_json::to_value(FileStatResponse {
                status: LiveFileStatus::Missing,
                size_bytes: None,
                media_type: None,
                is_binary: false,
                line_count: None,
                sha256: None,
                etag: None,
                modified_at_ms: None,
            })
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string())),
            Err(err) => Err(map_safe_file_err(err)),
        }
    }

    pub(crate) async fn rpc_file_read(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: FileReadParams = parse_params(params)?;
        params
            .file
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        validate_read_slice(&params.slice)?;

        let resolved = match self.resolve_file_root(&params.file.root).await {
            Ok(r) => r,
            Err(err) if err.code == error_codes::NOT_FOUND && params.allow_git_fallback => {
                return self
                    .try_git_fallback_read(
                        caller,
                        &params.file,
                        &params.slice,
                        params.if_none_match.as_deref(),
                        None,
                    )
                    .await;
            }
            Err(err) => return Err(err),
        };
        self.check_root_acl(caller, &resolved, false, "file.read")
            .await?;

        let expected_sha = params
            .file
            .snapshot_hint
            .as_ref()
            .and_then(|h| h.content_sha256.as_ref());

        // Support `if_none_match` ETag/sha256 short-circuit without reading slice payload.
        if let Some(ref tag) = params.if_none_match {
            let unquoted = tag.trim().trim_matches('"');
            let need_sha = expected_sha.is_some() || Sha256Digest::is_valid(unquoted);
            match self
                .safe_file_reader()
                .stat_file(&resolved.root_path, &params.file.rel_path, need_sha)
                .await
            {
                Ok(stat) => {
                    let matched = stat.etag == *tag
                        || stat.etag.trim_matches('"') == unquoted
                        || stat.sha256.as_ref().is_some_and(|s| s.as_str() == unquoted);
                    if matched {
                        let status = match (expected_sha, &stat.sha256) {
                            (Some(exp), Some(cur)) if exp != cur => LiveFileStatus::Drifted {
                                current_sha256: cur.clone(),
                                current_git_rev: try_git_head_rev(&resolved.root_path).await,
                            },
                            _ => LiveFileStatus::Fresh,
                        };
                        let resp = FileReadResponse {
                            status,
                            not_modified: true,
                            media_type: Some(stat.media_type),
                            is_binary: stat.is_binary,
                            etag: Some(stat.etag),
                            sha256: stat.sha256,
                            data_b64: String::new(),
                            offset: 0,
                            total_bytes: stat.size_bytes,
                            eof: true,
                            total_lines: stat.line_count,
                        };
                        return serde_json::to_value(resp)
                            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()));
                    }
                }
                Err(SafeFileError::NotFound(_)) => {
                    if params.allow_git_fallback {
                        return self
                            .try_git_fallback_read(
                                caller,
                                &params.file,
                                &params.slice,
                                params.if_none_match.as_deref(),
                                resolved.repo_path.as_deref(),
                            )
                            .await;
                    }
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("file '{}' not found", params.file.rel_path),
                    ));
                }
                Err(err) => return Err(map_safe_file_err(err)),
            }
        }

        match self
            .safe_file_reader()
            .read_slice(
                &resolved.root_path,
                &params.file.rel_path,
                &params.slice,
                self.blob_store().max_artifact_bytes(),
            )
            .await
        {
            Ok(slice_res) => {
                // Compute sha256 if needed for drift detection and not returned by read_slice.
                let effective_sha = if let Some(sha) = slice_res.sha256 {
                    Some(sha)
                } else if expected_sha.is_some() {
                    self.safe_file_reader()
                        .stat_file(&resolved.root_path, &params.file.rel_path, true)
                        .await
                        .ok()
                        .and_then(|s| s.sha256)
                } else {
                    None
                };
                let status = match (expected_sha, &effective_sha) {
                    (Some(exp), Some(cur)) if exp != cur => LiveFileStatus::Drifted {
                        current_sha256: cur.clone(),
                        current_git_rev: try_git_head_rev(&resolved.root_path).await,
                    },
                    _ => LiveFileStatus::Fresh,
                };
                let resp = FileReadResponse {
                    status,
                    not_modified: false,
                    media_type: Some(slice_res.media_type),
                    is_binary: slice_res.is_binary,
                    etag: Some(slice_res.etag),
                    sha256: effective_sha,
                    data_b64: BASE64_STANDARD.encode(&slice_res.bytes),
                    offset: slice_res.offset,
                    total_bytes: slice_res.total_bytes,
                    eof: slice_res.eof,
                    total_lines: slice_res.total_lines,
                };
                serde_json::to_value(resp)
                    .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
            }
            Err(SafeFileError::NotFound(_)) => {
                if params.allow_git_fallback {
                    self.try_git_fallback_read(
                        caller,
                        &params.file,
                        &params.slice,
                        params.if_none_match.as_deref(),
                        resolved.repo_path.as_deref(),
                    )
                    .await
                } else {
                    Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("file '{}' not found", params.file.rel_path),
                    ))
                }
            }
            Err(err) => Err(map_safe_file_err(err)),
        }
    }

    async fn try_git_fallback_read(
        &self,
        caller: &RpcCallerContext,
        file: &FileRef,
        slice: &ArtifactReadSlice,
        if_none_match: Option<&str>,
        repo_path_hint: Option<&str>,
    ) -> Result<Value, RpcError> {
        let rev = file
            .snapshot_hint
            .as_ref()
            .and_then(|h| h.git_rev.as_deref())
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("file '{}' not found (no git_rev fallback)", file.rel_path),
                )
            })?;
        let repo_path = match repo_path_hint {
            Some(p) => Some(p.to_owned()),
            None => self.resolve_fallback_repo_path(caller, &file.root).await?,
        }
        .ok_or_else(|| {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("file '{}' not found (no fallback repo)", file.rel_path),
            )
        })?;

        let (bytes, media_type, is_binary) = self
            .safe_file_reader()
            .git_show_file(
                &repo_path,
                rev,
                &file.rel_path,
                self.blob_store().max_artifact_bytes(),
            )
            .await
            .map_err(map_safe_file_err)?;

        let digest_hex = sha256_hex(&bytes);
        let sha = Sha256Digest::parse(digest_hex.clone()).ok();
        if if_none_match.is_some_and(|tag| tag.trim().trim_matches('"') == digest_hex) {
            let resp = FileReadResponse {
                status: LiveFileStatus::HistoricalGit {
                    resolved_git_rev: rev.to_owned(),
                },
                not_modified: true,
                media_type: Some(media_type),
                is_binary,
                etag: Some(digest_hex),
                sha256: sha,
                data_b64: String::new(),
                offset: 0,
                total_bytes: bytes.len() as u64,
                eof: true,
                total_lines: count_lines_if_text(&bytes, is_binary),
            };
            return serde_json::to_value(resp)
                .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()));
        }

        let (chunk, offset, eof, total_lines) = slice_bytes_in_memory(&bytes, slice);
        let resp = FileReadResponse {
            status: LiveFileStatus::HistoricalGit {
                resolved_git_rev: rev.to_owned(),
            },
            not_modified: false,
            media_type: Some(media_type),
            is_binary,
            etag: Some(digest_hex),
            sha256: sha,
            data_b64: BASE64_STANDARD.encode(&chunk),
            offset,
            total_bytes: bytes.len() as u64,
            eof,
            total_lines,
        };
        serde_json::to_value(resp)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }

    async fn resolve_fallback_repo_path(
        &self,
        caller: &RpcCallerContext,
        root: &FileRootRef,
    ) -> Result<Option<String>, RpcError> {
        match root {
            FileRootRef::Project { slug } => {
                if let Some(allowed) = caller_allowed_projects(caller)
                    && !allowed.contains(slug)
                {
                    return Err(RpcError::new(
                        error_codes::MESH_AUTH_DENIED,
                        "caller is not authorized for project",
                    ));
                }
                Ok(self
                    .project_store()
                    .lock()
                    .await
                    .get(slug.as_str())
                    .await
                    .ok()
                    .map(|p| p.repo_path))
            }
            FileRootRef::SwarmWorktree { swarm_id, .. } => {
                let Ok(swarm_arc) = self.get_swarm(swarm_id).await else {
                    return Ok(None);
                };
                let (proj, base_repo) = {
                    let swarm = swarm_arc.lock().await;
                    let r = swarm.roster();
                    (r.project.clone(), r.base_repo_path.clone())
                };
                if let Some(allowed) = caller_allowed_projects(caller)
                    && !proj.as_ref().is_some_and(|p| allowed.contains(p))
                {
                    return Err(RpcError::new(
                        error_codes::MESH_AUTH_DENIED,
                        "caller is not authorized for swarm project",
                    ));
                }
                if let Some(ref slug) = proj
                    && let Ok(p) = self.project_store().lock().await.get(slug.as_str()).await
                {
                    return Ok(Some(p.repo_path));
                }
                Ok(Some(base_repo))
            }
            FileRootRef::SessionWorkspace { session_id } => {
                if self.is_user_agent_session(session_id).await
                    && !caller_can_access_user_agent(caller)
                {
                    return Err(RpcError::new(
                        error_codes::MESH_AUTH_DENIED,
                        "non-owner peers are forbidden from accessing UserAgent workspace",
                    ));
                }
                let proj = self.session_project_for(session_id).await;
                if let Some(allowed) = caller_allowed_projects(caller)
                    && !proj.as_ref().is_some_and(|p| allowed.contains(p))
                {
                    return Err(RpcError::new(
                        error_codes::MESH_AUTH_DENIED,
                        "caller is not authorized for session project",
                    ));
                }
                if let Some(ref slug) = proj
                    && let Ok(p) = self.project_store().lock().await.get(slug.as_str()).await
                {
                    return Ok(Some(p.repo_path));
                }
                Ok(None)
            }
        }
    }

    pub(crate) async fn rpc_file_diff(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: FileDiffParams = parse_params(params)?;
        params
            .file
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        validate_presentation_rel_path(&params.file.rel_path)
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        check_tier0_and_tier1_rel_path(&params.file.rel_path).map_err(map_safe_file_err)?;

        if let Some(ref base) = params.base_rev
            && !is_valid_git_oid(base)
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid base_rev git OID '{base}'"),
            ));
        }
        if let Some(ref head) = params.head_rev
            && !is_valid_git_oid(head)
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid head_rev git OID '{head}'"),
            ));
        }

        let resolved = self.resolve_file_root(&params.file.root).await?;
        self.check_root_acl(caller, &resolved, false, "file.diff")
            .await?;

        let outer_tmpdir = crate::workspace_file::active_outer_session_tmpdir();
        let home_str = crate::workspace_file::normalize_path_for_tier0_check(
            &self.config().home_dir.to_string_lossy(),
            outer_tmpdir.as_deref(),
        );
        let root_norm = crate::workspace_file::normalize_path_for_tier0_check(
            &resolved.root_path,
            outer_tmpdir.as_deref(),
        );
        check_tier0_root_path(&root_norm, Some(&home_str)).map_err(map_safe_file_err)?;
        let canon_root = std::fs::canonicalize(&resolved.root_path).map_err(|err| {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("failed to canonicalize root: {err}"),
            )
        })?;
        let canon_root_norm = crate::workspace_file::normalize_path_for_tier0_check(
            &canon_root.to_string_lossy(),
            outer_tmpdir.as_deref(),
        );
        check_tier0_root_path(&canon_root_norm, Some(&home_str)).map_err(map_safe_file_err)?;

        // When diffing against the working tree (`head_rev.is_none()`), verify the live leaf
        // through `SafeFileReader` so symlinks, hardlinks (`st_nlink > 1`), and Tier 0/1/2
        // secrets cannot bypass containment via `git diff` (`GAP-2`). Allow `NotFound` so diffs
        // of deleted tracked files still work.
        let canon_root_str = canon_root.to_string_lossy().into_owned();
        if params.head_rev.is_none() {
            match self
                .safe_file_reader()
                .stat_file(&canon_root_str, &params.file.rel_path, false)
                .await
            {
                Ok(_) | Err(SafeFileError::NotFound(_)) => {}
                Err(err) => return Err(map_safe_file_err(err)),
            }
        }

        let ctx = params
            .context_lines
            .unwrap_or(3)
            .min(MAX_FILE_DIFF_CONTEXT_LINES);

        let mut cmd = Command::new("git");
        cmd.env("GIT_TERMINAL_PROMPT", "0")
            .arg("-C")
            .arg(&canon_root)
            .arg("diff")
            .arg(format!("-U{ctx}"))
            .arg("--no-color")
            .arg("--no-ext-diff")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Some(ref base) = params.base_rev {
            cmd.arg(base);
        }
        if let Some(ref head) = params.head_rev {
            cmd.arg(head);
        }
        cmd.arg("--").arg(&params.file.rel_path);

        let mut child = cmd.spawn().map_err(|err| {
            RpcError::new(
                error_codes::PROCESS_ERROR,
                format!("failed to invoke git diff: {err}"),
            )
        })?;

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let max_read = (MAX_FILE_DIFF_BYTES as u64).saturating_add(1);
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let (stdout_res, stderr_res) = tokio::join!(
            async {
                if let Some(out) = stdout_pipe {
                    use tokio::io::AsyncReadExt as _;
                    let mut limited = out.take(max_read);
                    limited.read_to_end(&mut stdout_buf).await
                } else {
                    Ok(0)
                }
            },
            async {
                if let Some(err_pipe) = stderr_pipe {
                    use tokio::io::AsyncReadExt as _;
                    let mut limited = err_pipe.take(8192);
                    limited.read_to_end(&mut stderr_buf).await
                } else {
                    Ok(0)
                }
            }
        );
        stdout_res.map_err(|err| {
            RpcError::new(
                error_codes::PROCESS_ERROR,
                format!("failed reading git diff stdout: {err}"),
            )
        })?;
        let _ = stderr_res;

        let exceeded_cap = stdout_buf.len() > MAX_FILE_DIFF_BYTES;
        if exceeded_cap {
            let _ = child.kill().await;
            let _ = child.wait().await;
        } else {
            let status = child.wait().await.map_err(|err| {
                RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("failed waiting on git diff: {err}"),
                )
            })?;
            if !status.success() {
                let stderr = String::from_utf8_lossy(&stderr_buf);
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git diff failed: {}", stderr.trim()),
                ));
            }
        }

        // Tier 2 secret content scan on diff output before returning (`GAP-2`, Spec §6.2).
        scan_content_for_secrets(&stdout_buf).map_err(map_safe_file_err)?;

        let (diff_text, prefix_truncated) = truncate_utf8_prefix(&stdout_buf, MAX_FILE_DIFF_BYTES);
        let resp = FileDiffResponse {
            rel_path: params.file.rel_path,
            diff_text,
            truncated: exceeded_cap || prefix_truncated,
        };
        serde_json::to_value(resp)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }
}

fn extract_artifact_ref_from_card(
    kind: &CardKind,
    item_idx: Option<u32>,
) -> Result<&ArtifactRef, RpcError> {
    let CardKind::Artifact {
        reference, files, ..
    } = kind
    else {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "target card is not a CardKind::Artifact",
        ));
    };

    if let Some(idx) = item_idx {
        if idx == 0 {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "artifact.get 'item_idx' is 1-based and must be >= 1",
            ));
        }
        let zero_idx = (idx - 1) as usize;
        if let Some(entry) = files.get(zero_idx) {
            return entry.reference.artifact_ref().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("artifact item {idx} has no CAS snapshot (live-only reference)"),
                )
            });
        }
        if idx == 1
            && files.is_empty()
            && let Some(ref r) = *reference
        {
            return r.artifact_ref().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    "artifact card has no CAS snapshot (live-only reference)",
                )
            });
        }
        return Err(RpcError::new(
            error_codes::NOT_FOUND,
            format!("artifact item index {idx} out of range"),
        ));
    }

    if let Some(art) = reference.as_ref().and_then(|r| r.artifact_ref()) {
        return Ok(art);
    }
    if let Some(art) = files.first().and_then(|f| f.reference.artifact_ref()) {
        return Ok(art);
    }
    Err(RpcError::new(
        error_codes::NOT_FOUND,
        "artifact card has no CAS snapshot (live-only reference)",
    ))
}

// ============================================================================
// Tier A `STREAM`-Chunked E2EE `/v1/blobs/*` Staging (`ADR 0029`, `SEC-11`)
// ============================================================================

/// Input describing an artifact being prepared for Tier A blind relay staging (`ADR 0029`).
#[derive(Debug)]
pub struct TierABlobStageInput<'a> {
    pub provenance: &'a ArtifactProvenance,
    pub tree_path: Option<&'a str>,
    pub is_user_agent: bool,
    /// Active Chief-of-Staff / UserAgent session IDs resolved by the daemon so any artifact whose
    /// `provenance.session_id` belongs to a CoS session fails closed (`SEC-11`).
    pub cos_session_ids: &'a BTreeSet<SessionId>,
    pub media_type: &'a str,
    pub plaintext: &'a [u8],
    pub coord_urls: Vec<String>,
    pub chunk_size: usize,
    pub expires_at_ms: u64,
    pub is_thumbnail: bool,
}

/// Encrypted STREAM chunk bundle + capability + pinned ownership claim token ready to upload
/// to Tier A `/v1/blobs/*` coordinators.
pub struct StagedArtifactPackage {
    pub cap: epsilon_coord::relay_ux::StagedBlobCapV1,
    pub claim_token: epsilon_crypto::Zeroizing<String>,
    pub encrypted_chunks: Vec<Vec<u8>>,
}

/// Result of attempting to fetch and decrypt a staged blob from Tier A blind relays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedBlobFetchOutcome {
    /// All chunks fetched, AEAD-authenticated, and plaintext SHA-256 verified.
    Recovered(Vec<u8>),
    /// Staged blob expired or was evicted (`404`/`410`): caller should fall back to live
    /// `artifact.read` over the Noise / iroh tunnel.
    ExpiredFallbackToLiveArtifactRead,
}

/// Fail-closed Tier A relay staging gate (`ADR 0029`, `SEC-11`):
/// 1. Enforces **`SEC-11` `Sealed` project & `UserAgent` exclusion** using normalized
///    case/`..`/delimiter matching — NEVER auto-stages `Sealed` or `UserAgent` blobs to untrusted
///    Tier A public relays.
/// 2. Runs Tier-2 secret scanner (`scan_content_for_secrets`) — fails closed on
///    `SECRET_CONTENT_DETECTED`.
/// 3. Enforces size-bounded eager thumbnail limit (`<= 64 KiB`) when `is_thumbnail == true`.
/// 4. Encrypts using non-convergent random `blob_key` (32B) + `nonce_prefix` (12B) + `blob_id`
///    (16B) via `epsilon_crypto::blobs::seal_blob_chunks`.
pub fn stage_artifact_for_tier_a_relay(
    input: &TierABlobStageInput<'_>,
    sealed_projects: &BTreeSet<ProjectSlug>,
    rng: &mut impl rand::RngCore,
) -> Result<StagedArtifactPackage, RpcError> {
    let scope_str = input.provenance.scope_id.as_ref().map(|s| s.as_str());
    let is_cos_or_user_agent = input.is_user_agent
        || input.provenance.is_user_agent
        || input
            .provenance
            .scope_id
            .as_ref()
            .is_some_and(epsilon_core::is_cos_scope_id)
        || scope_str.is_some_and(|s| s.eq_ignore_ascii_case(USER_AGENT_SCOPE_ID))
        || input
            .provenance
            .creator_agent
            .as_deref()
            .is_some_and(epsilon_core::is_cos_agent_id)
        || input
            .provenance
            .session_id
            .as_ref()
            .is_some_and(|sid| input.cos_session_ids.contains(sid));

    let map_sec11_err = |msg: String| {
        RpcError::new(error_codes::SECURITY_DENIED, msg).with_data(json!({
            "error_code": "SEC11_SEALED_BLOB_FORBIDDEN",
            "security_denial": true,
        }))
    };

    // 1. Strict `SEC-11` `Sealed`, `UserAgent`, and CoS exclusion across project, scope, swarm,
    //    creator_agent, session_id, and tree_path.
    epsilon_coord::relay_ux::ensure_blob_allowed_for_tier_a(
        input.provenance.project.as_ref(),
        scope_str,
        input.tree_path,
        is_cos_or_user_agent,
        sealed_projects,
    )
    .map_err(|err| map_sec11_err(err.to_string()))?;

    if let Some(ref swarm_id) = input.provenance.swarm_id {
        epsilon_coord::relay_ux::ensure_blob_allowed_for_tier_a(
            None,
            Some(swarm_id.as_str()),
            None,
            false,
            sealed_projects,
        )
        .map_err(|err| map_sec11_err(err.to_string()))?;
    }

    // 2. Tier-2 secret content scan fail-closed (`SECRET_CONTENT_DETECTED`).
    scan_content_for_secrets(input.plaintext).map_err(map_safe_file_err)?;

    // 3. Eager thumbnail size bound (`<= 64 KiB`).
    if input.is_thumbnail
        && input.plaintext.len() > epsilon_coord::relay_ux::MAX_EAGER_THUMBNAIL_BYTES
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "eager thumbnail {} bytes exceeds max {} bytes",
                input.plaintext.len(),
                epsilon_coord::relay_ux::MAX_EAGER_THUMBNAIL_BYTES
            ),
        ));
    }

    validate_media_type(input.media_type).map_err(|err| {
        RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid media_type: {err}"),
        )
    })?;

    // 4. Fresh non-convergent random keys & nonce prefix per staged blob.
    let mut raw_key = [0u8; epsilon_crypto::blobs::BLOB_KEY_LEN];
    rng.fill_bytes(&mut raw_key);
    let blob_key = epsilon_crypto::Zeroizing::new(raw_key);

    let mut nonce_prefix = [0u8; epsilon_crypto::blobs::BLOB_NONCE_PREFIX_LEN];
    rng.fill_bytes(&mut nonce_prefix);

    let mut blob_id = [0u8; epsilon_crypto::blobs::BLOB_ID_LEN];
    rng.fill_bytes(&mut blob_id);

    let mut claim_raw = [0u8; 32];
    rng.fill_bytes(&mut claim_raw);
    let claim_token = epsilon_crypto::Zeroizing::new(hex::encode(claim_raw));

    let (meta, encrypted_chunks) = epsilon_crypto::blobs::seal_blob_chunks(
        &blob_key,
        &nonce_prefix,
        &blob_id,
        input.chunk_size,
        input.expires_at_ms,
        input.plaintext,
    )
    .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, err.to_string()))?;

    let cap = epsilon_coord::relay_ux::StagedBlobCapV1 {
        coord_urls: input.coord_urls.clone(),
        blob_slot_id: meta.blob_slot_id,
        blob_key_b64: BASE64_STANDARD.encode(&blob_key[..]),
        nonce_prefix_b64: BASE64_STANDARD.encode(nonce_prefix),
        plaintext_sha256: meta.plaintext_sha256,
        chunk_size: meta.chunk_size,
        total_chunks: meta.total_chunks,
        media_type: input.media_type.to_owned(),
        expires_at_ms: meta.expires_at_ms,
        is_thumbnail: input.is_thumbnail,
    };
    cap.validate()
        .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, err.to_string()))?;

    Ok(StagedArtifactPackage {
        cap,
        claim_token,
        encrypted_chunks,
    })
}

/// Upload every encrypted STREAM chunk of a [`StagedArtifactPackage`] to Tier A coordinators via
/// `MultiCoordClient::put_blob_chunk` with its pinned claim token.
pub async fn upload_staged_artifact_to_tier_a_relay(
    client: &epsilon_coord::client::MultiCoordClient,
    pkg: &StagedArtifactPackage,
) -> Result<epsilon_coord::relay_ux::StagedBlobCapV1, RpcError> {
    pkg.cap
        .validate()
        .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?;
    for (idx, chunk) in pkg.encrypted_chunks.iter().enumerate() {
        client
            .put_blob_chunk(
                &pkg.cap.blob_slot_id,
                idx as u32,
                pkg.cap.total_chunks,
                pkg.cap.expires_at_ms,
                pkg.claim_token.as_str(),
                chunk,
            )
            .await
            .map_err(|err| RpcError::new(error_codes::IO_ERROR, err.to_string()))?;
    }
    Ok(pkg.cap.clone())
}

/// Fetch and reconstruct a staged blob from Tier A blind relays, returning
/// [`StagedBlobFetchOutcome::ExpiredFallbackToLiveArtifactRead`] on `404`/`410` expiry so
/// clients seamlessly fall back to live `artifact.read`.
pub async fn fetch_staged_blob_or_fallback(
    client: &epsilon_coord::client::MultiCoordClient,
    cap: &epsilon_coord::relay_ux::StagedBlobCapV1,
) -> Result<StagedBlobFetchOutcome, RpcError> {
    cap.validate()
        .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?;
    let key_vec = BASE64_STANDARD
        .decode(&cap.blob_key_b64)
        .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?;
    let key_arr: [u8; epsilon_crypto::blobs::BLOB_KEY_LEN] = key_vec
        .try_into()
        .map_err(|_| RpcError::new(RpcError::INVALID_PARAMS, "blob_key must be 32 bytes"))?;
    let blob_key = epsilon_crypto::Zeroizing::new(key_arr);

    let nonce_vec = BASE64_STANDARD
        .decode(&cap.nonce_prefix_b64)
        .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?;
    let nonce_prefix: [u8; epsilon_crypto::blobs::BLOB_NONCE_PREFIX_LEN] = nonce_vec
        .try_into()
        .map_err(|_| RpcError::new(RpcError::INVALID_PARAMS, "nonce_prefix must be 12 bytes"))?;

    let mut chunks = Vec::with_capacity(cap.total_chunks as usize);
    for idx in 0..cap.total_chunks {
        match client.get_blob_chunk(&cap.blob_slot_id, idx).await {
            Ok(bytes) => chunks.push(bytes),
            Err(
                epsilon_coord::error::CoordError::NotFound
                | epsilon_coord::error::CoordError::SlotExpired
                | epsilon_coord::error::CoordError::HttpStatus {
                    status: 404 | 410, ..
                },
            ) => {
                return Ok(StagedBlobFetchOutcome::ExpiredFallbackToLiveArtifactRead);
            }
            Err(err) => {
                return Err(RpcError::new(error_codes::IO_ERROR, err.to_string()));
            }
        }
    }

    let plaintext = epsilon_crypto::blobs::reconstruct_blob_chunks(
        &blob_key,
        &nonce_prefix,
        &cap.blob_slot_id,
        cap.total_chunks,
        cap.expires_at_ms,
        &cap.plaintext_sha256,
        &chunks,
    )
    .map_err(|err| RpcError::new(error_codes::SECURITY_DENIED, err.to_string()))?;

    Ok(StagedBlobFetchOutcome::Recovered(plaintext))
}
