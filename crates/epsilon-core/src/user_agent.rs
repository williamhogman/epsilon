use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use epsilon_proto::{
    AgentKind, AgentLifecycleState, AgentRecord, BootSkillSnapshot, CosBoundaryPolicy, CosRecord,
    CosSummary, EntryId, EntryKind, EpochFenceNotice, MESH_COS_SCOPE_ID, ModelConfig, PeerId,
    ProjectKind, ProjectRecord, ProjectSlug, ReplicationScope, ScopeId, ScopeKind, ScopeNode,
    ScopePolicy, SessionEntry, SessionId, SessionMeta, SkillNamespace, SkillRef,
    UserAgentBackupSnapshot, UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};

use crate::bus::{SignatureSigner, SignatureVerifier, constant_time_eq, sha256_hex};
use crate::discovery::{
    DEFAULT_MAX_MEMORY_MD_BYTES, bound_memory_markdown, bound_owner_context_markdown,
    get_builtin_skill, join_posix_path, normalize_posix_path, read_bounded_memory_markdown,
    read_bounded_owner_context_markdown,
};
use crate::error::{CoreError, CoreResult};
use crate::project::validate_project_slug;
use crate::scope::{
    DEFAULT_MESH_SCOPE_ID, ScopeStore, is_cos_scope_id, parse_project_cos_scope_id,
    project_cos_agent_id, project_cos_scope_id,
};
use crate::seams::{Clock, RngSource, WorkspaceFs};
use crate::session_tree::SessionTree;

/// Canonical `ScopeId` for the persistent Mesh-scoped Chief of Staff / User Agent (`OPP-03`, ADR 0021).
pub const USER_AGENT_SCOPE_ID: &str = MESH_COS_SCOPE_ID;

/// Canonical `agent_id` for the persistent Mesh-scoped Chief of Staff / User Agent (`PR-02`).
pub const USER_AGENT_AGENT_ID: &str = "user-agent";

/// Maximum length in bytes for a pinned User Agent / CoS `server_id`.
pub const MAX_SERVER_ID_LEN: usize = 128;

/// Maximum UTF-8 byte size for `memory/MEMORY.md` embedded inside a signed [`UserAgentBackupSnapshot`]
/// (`PR-08`).
pub const MAX_BACKUP_MEMORY_MD_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte size for a single project's `memory_summary` in `cos.digest` (`PR-01`).
pub const MAX_COS_DIGEST_SUMMARY_BYTES: usize = 512;

/// Maximum cumulative UTF-8 byte budget across all `memory_summary` entries in one `cos.digest`
/// snapshot (`PR-01`).
pub const MAX_COS_DIGEST_TOTAL_MEMORY_BYTES: usize = 8192;

fn truncate_utf8_at_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn parse_h2_heading_name(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("## ")?;
    let trimmed = rest.trim().trim_end_matches('#').trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn extract_h2_section(raw: &str, target_heading_lc: &str) -> Option<String> {
    let mut in_section = false;
    let mut collected: Vec<&str> = Vec::new();
    for line in raw.lines() {
        if let Some(heading) = parse_h2_heading_name(line) {
            if in_section {
                break;
            }
            if heading.eq_ignore_ascii_case(target_heading_lc) {
                in_section = true;
            }
            continue;
        }
        if in_section && (line.starts_with("# ") || line.starts_with("## ")) {
            break;
        }
        if in_section {
            collected.push(line);
        }
    }
    let joined = collected.join("\n");
    let trimmed = joined.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Pure deterministic memory summary extractor for `cos.digest` (`PR-01`):
/// 1. Prefer top-level `## Status` or `## Summary` markdown section (case-insensitive heading match,
///    with `## Status` preferred over `## Summary`).
/// 2. Fallback to first non-empty body lines (skipping leading `# ` title lines).
/// 3. Truncate cleanly at a UTF-8 char boundary (`<= max_bytes`), trimming trailing whitespace.
///    Returns `None` if empty after trim or `max_bytes == 0`.
pub fn extract_cos_memory_digest(raw: &str, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    let candidate = extract_h2_section(raw, "status")
        .or_else(|| extract_h2_section(raw, "summary"))
        .or_else(|| {
            let mut body: Vec<&str> = Vec::new();
            let mut seen_body = false;
            for line in raw.lines() {
                let trimmed = line.trim();
                if !seen_body {
                    if trimmed.is_empty() || line.starts_with("# ") {
                        continue;
                    }
                    seen_body = true;
                }
                body.push(line);
            }
            let joined = body.join("\n");
            let trimmed = joined.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        })?;

    let truncated = truncate_utf8_at_char_boundary(&candidate, max_bytes).trim_end();
    (!truncated.is_empty()).then(|| truncated.to_owned())
}

/// Validate a home server identifier for `UserAgentPlacement::Pinned`.
pub fn validate_server_id(server_id: &str) -> CoreResult<()> {
    let bytes = server_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SERVER_ID_LEN {
        return Err(CoreError::InvalidEntry(format!(
            "user-agent server_id must be 1..={MAX_SERVER_ID_LEN} ASCII characters"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_graphic() && *b != b'/' && *b != b'\\' && *b != b' ' && *b != b'\0')
    {
        return Err(CoreError::InvalidEntry(format!(
            "user-agent server_id '{server_id}' contains invalid characters"
        )));
    }
    Ok(())
}

/// Return `true` iff `raw` is a 64-character lowercase hex Ed25519 public key / `PeerId`.
pub fn is_ed25519_peer_id_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_cos_scope_id(cos_id: &ScopeId) -> CoreResult<()> {
    if !ScopeId::is_valid(cos_id.as_str()) || !is_cos_scope_id(cos_id) {
        return Err(CoreError::InvalidEntry(format!(
            "invalid cos_id '{cos_id}': expected '{USER_AGENT_SCOPE_ID}' or 'cos.<valid-project-slug>'"
        )));
    }
    Ok(())
}

fn validate_sealed_replication_invariant(
    boundary: CosBoundaryPolicy,
    replication_scope: ReplicationScope,
) -> CoreResult<()> {
    if boundary == CosBoundaryPolicy::Sealed
        && replication_scope != ReplicationScope::OwnerDevicesOnly
    {
        return Err(CoreError::InvalidEntry(
            "Sealed CoS boundary requires replication_scope = owner_devices_only".to_owned(),
        ));
    }
    Ok(())
}

fn validate_backup_memory_markdown(md: &str) -> CoreResult<()> {
    if md.as_bytes().contains(&0) {
        return Err(CoreError::InvalidEntry(
            "backup snapshot memory_markdown must not contain NUL bytes".to_owned(),
        ));
    }
    if md.len() > MAX_BACKUP_MEMORY_MD_BYTES {
        return Err(CoreError::InvalidEntry(format!(
            "backup snapshot memory_markdown ({} bytes) exceeds maximum {MAX_BACKUP_MEMORY_MD_BYTES} bytes",
            md.len()
        )));
    }
    Ok(())
}

/// Sign a v1 monotonic [`EpochFenceNotice`] announcing migration of the Mesh User Agent
/// (`cos_id = None`, exact v1 canonical bytes, `[D56]`, `[D71]`, `PR-02`, `PR-08`).
pub fn sign_epoch_fence(
    session_id: SessionId,
    new_home_peer: PeerId,
    new_epoch: u64,
    previous_epoch: u64,
    issued_at_ms: u64,
    signer: &dyn SignatureSigner,
) -> CoreResult<EpochFenceNotice> {
    sign_cos_epoch_fence(
        ScopeId::from(USER_AGENT_SCOPE_ID),
        session_id,
        new_home_peer,
        new_epoch,
        previous_epoch,
        issued_at_ms,
        signer,
    )
}

/// Sign a monotonic [`EpochFenceNotice`] for any CoS scope (`"user-agent"` -> v1 canonical bytes,
/// `"cos.<slug>"` -> domain-separated v2 canonical bytes, `PR-02`, `PR-08`).
pub fn sign_cos_epoch_fence(
    cos_id: ScopeId,
    session_id: SessionId,
    new_home_peer: PeerId,
    new_epoch: u64,
    previous_epoch: u64,
    issued_at_ms: u64,
    signer: &dyn SignatureSigner,
) -> CoreResult<EpochFenceNotice> {
    validate_cos_scope_id(&cos_id)?;
    if session_id.as_str().trim().is_empty() {
        return Err(CoreError::InvalidEntry(
            "epoch fence session_id must not be empty".to_owned(),
        ));
    }
    PeerId::parse(new_home_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    validate_server_id(new_home_peer.as_str())?;
    if previous_epoch == 0 {
        return Err(CoreError::InvalidEntry(
            "epoch fence previous_epoch must be >= 1".to_owned(),
        ));
    }
    if new_epoch <= previous_epoch {
        return Err(CoreError::InvalidEntry(format!(
            "epoch fence new_epoch ({new_epoch}) must be strictly greater than previous_epoch ({previous_epoch})"
        )));
    }
    let issuer_public_key_hex = signer.public_key_hex();
    if issuer_public_key_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
            "epoch fence issuer_public_key_hex must not be empty".to_owned(),
        ));
    }
    let wire_cos_id = if cos_id.as_str() == USER_AGENT_SCOPE_ID {
        None
    } else {
        Some(cos_id)
    };
    let mut notice = EpochFenceNotice {
        cos_id: wire_cos_id,
        session_id,
        new_home_peer,
        new_epoch,
        previous_epoch,
        issued_at_ms,
        issuer_public_key_hex,
        signature_hex: String::new(),
    };
    let payload = notice.canonical_bytes();
    notice.signature_hex = signer.sign(&payload);
    if notice.signature_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
            "epoch fence signature_hex must not be empty".to_owned(),
        ));
    }
    Ok(notice)
}

/// Verify structural invariants and cryptographic signature on an [`EpochFenceNotice`] fail-closed
/// (`[D56]`, `[D71]`, `PR-08`).
pub fn verify_epoch_fence(
    notice: &EpochFenceNotice,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    if let Some(ref cos_id) = notice.cos_id {
        validate_cos_scope_id(cos_id)?;
    }
    if notice.session_id.as_str().trim().is_empty() {
        return Err(CoreError::InvalidEntry(
            "epoch fence session_id must not be empty".to_owned(),
        ));
    }
    PeerId::parse(notice.new_home_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    validate_server_id(notice.new_home_peer.as_str())?;
    if notice.previous_epoch == 0 {
        return Err(CoreError::InvalidEntry(
            "epoch fence previous_epoch must be >= 1".to_owned(),
        ));
    }
    if notice.new_epoch <= notice.previous_epoch {
        return Err(CoreError::InvalidEntry(format!(
            "epoch fence new_epoch ({}) must be strictly greater than previous_epoch ({})",
            notice.new_epoch, notice.previous_epoch
        )));
    }
    if notice.issuer_public_key_hex.is_empty() || notice.signature_hex.is_empty() {
        return Err(CoreError::InvalidState(
            "epoch fence missing issuer public key or signature".to_owned(),
        ));
    }
    let payload = notice.canonical_bytes();
    if !verifier.verify(
        &notice.issuer_public_key_hex,
        &payload,
        &notice.signature_hex,
    ) {
        return Err(CoreError::InvalidState(
            "epoch fence failed cryptographic signature verification".to_owned(),
        ));
    }
    Ok(())
}

/// Build and sign a verifiable v1 [`UserAgentBackupSnapshot`] from the active home server's
/// `SessionEntry` sequence (`[D56]`, `[D71]`, `PR-02`, `PR-08`).
pub fn sign_backup_snapshot(
    session_id: SessionId,
    home_peer: PeerId,
    epoch: u64,
    entries: Vec<SessionEntry>,
    created_at_ms: u64,
    signer: &dyn SignatureSigner,
) -> CoreResult<UserAgentBackupSnapshot> {
    sign_cos_backup_snapshot(
        None,
        session_id,
        home_peer,
        epoch,
        entries,
        None,
        created_at_ms,
        signer,
    )
}

/// Build and sign a verifiable [`UserAgentBackupSnapshot`] (v1 when `cos_id` and `memory_markdown`
/// are both `None`, domain-separated v2 otherwise so `cos.migrate` preserves `memory/MEMORY.md`
/// losslessly, `PR-02`, `PR-08`).
#[allow(clippy::too_many_arguments)]
pub fn sign_cos_backup_snapshot(
    cos_id: Option<ScopeId>,
    session_id: SessionId,
    home_peer: PeerId,
    epoch: u64,
    entries: Vec<SessionEntry>,
    memory_markdown: Option<String>,
    created_at_ms: u64,
    signer: &dyn SignatureSigner,
) -> CoreResult<UserAgentBackupSnapshot> {
    if let Some(ref id) = cos_id {
        validate_cos_scope_id(id)?;
    }
    if session_id.as_str().trim().is_empty() {
        return Err(CoreError::InvalidEntry(
            "backup snapshot session_id must not be empty".to_owned(),
        ));
    }
    PeerId::parse(home_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    validate_server_id(home_peer.as_str())?;
    if epoch == 0 {
        return Err(CoreError::InvalidEntry(
            "backup snapshot epoch must be >= 1".to_owned(),
        ));
    }
    let jsonl = validate_and_encode_backup_entries(&session_id, &entries)?;
    let entries_sha256_hex = sha256_hex(jsonl.as_bytes());
    let memory_sha256_hex = match memory_markdown.as_deref() {
        Some(md) => {
            validate_backup_memory_markdown(md)?;
            Some(sha256_hex(md.as_bytes()))
        }
        None => None,
    };
    let issuer_public_key_hex = signer.public_key_hex();
    if issuer_public_key_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
            "backup snapshot issuer_public_key_hex must not be empty".to_owned(),
        ));
    }
    if is_ed25519_peer_id_hex(home_peer.as_str())
        && !constant_time_eq(
            issuer_public_key_hex.as_bytes(),
            home_peer.as_str().as_bytes(),
        )
    {
        return Err(CoreError::InvalidState(format!(
            "backup snapshot signer '{}' does not match pinned home_peer '{}'",
            issuer_public_key_hex, home_peer
        )));
    }
    let wire_cos_id = match cos_id {
        Some(id) if id.as_str() == USER_AGENT_SCOPE_ID && memory_markdown.is_none() => None,
        other => other,
    };
    let mut snapshot = UserAgentBackupSnapshot {
        cos_id: wire_cos_id,
        session_id,
        home_peer,
        epoch,
        entries_sha256_hex,
        entries,
        memory_markdown,
        memory_sha256_hex,
        created_at_ms,
        issuer_public_key_hex,
        signature_hex: String::new(),
    };
    let payload = snapshot.canonical_bytes();
    snapshot.signature_hex = signer.sign(&payload);
    if snapshot.signature_hex.is_empty() {
        return Err(CoreError::InvalidEntry(
            "backup snapshot signature_hex must not be empty".to_owned(),
        ));
    }
    Ok(snapshot)
}

/// Verify structural invariants, canonical JSONL SHA-256 digest, optional `memory/MEMORY.md`
/// SHA-256 digest, Ed25519 `home_peer` key binding, and cryptographic signature on a
/// [`UserAgentBackupSnapshot`] fail-closed (`[D56]`, `[D71]`, `PR-02`, `PR-08`).
/// Returns the verified canonical JSONL representation.
pub fn verify_backup_snapshot(
    snapshot: &UserAgentBackupSnapshot,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<String> {
    if let Some(ref cos_id) = snapshot.cos_id {
        validate_cos_scope_id(cos_id)?;
    }
    if snapshot.session_id.as_str().trim().is_empty() {
        return Err(CoreError::InvalidEntry(
            "backup snapshot session_id must not be empty".to_owned(),
        ));
    }
    PeerId::parse(snapshot.home_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    validate_server_id(snapshot.home_peer.as_str())?;
    if snapshot.epoch == 0 {
        return Err(CoreError::InvalidEntry(
            "backup snapshot epoch must be >= 1".to_owned(),
        ));
    }
    if snapshot.issuer_public_key_hex.is_empty() || snapshot.signature_hex.is_empty() {
        return Err(CoreError::InvalidState(
            "backup snapshot missing issuer public key or signature".to_owned(),
        ));
    }
    if is_ed25519_peer_id_hex(snapshot.home_peer.as_str())
        && !constant_time_eq(
            snapshot.issuer_public_key_hex.as_bytes(),
            snapshot.home_peer.as_str().as_bytes(),
        )
    {
        return Err(CoreError::InvalidState(format!(
            "backup snapshot issuer '{}' does not match claimed home_peer '{}'",
            snapshot.issuer_public_key_hex, snapshot.home_peer
        )));
    }
    let jsonl = validate_and_encode_backup_entries(&snapshot.session_id, &snapshot.entries)?;
    let actual_digest = sha256_hex(jsonl.as_bytes());
    if !constant_time_eq(
        actual_digest.as_bytes(),
        snapshot.entries_sha256_hex.as_bytes(),
    ) {
        return Err(CoreError::InvalidState(
            "backup snapshot entries_sha256_hex digest mismatch".to_owned(),
        ));
    }
    match (
        snapshot.memory_markdown.as_deref(),
        snapshot.memory_sha256_hex.as_deref(),
    ) {
        (Some(md), Some(digest)) => {
            validate_backup_memory_markdown(md)?;
            let actual_mem_digest = sha256_hex(md.as_bytes());
            if !constant_time_eq(actual_mem_digest.as_bytes(), digest.as_bytes()) {
                return Err(CoreError::InvalidState(
                    "backup snapshot memory_sha256_hex digest mismatch".to_owned(),
                ));
            }
        }
        (None, None) => {}
        (Some(_), None) | (None, Some(_)) => {
            return Err(CoreError::InvalidState(
                "backup snapshot memory_markdown and memory_sha256_hex must both be present or both be absent"
                    .to_owned(),
            ));
        }
    }
    let payload = snapshot.canonical_bytes();
    if !verifier.verify(
        &snapshot.issuer_public_key_hex,
        &payload,
        &snapshot.signature_hex,
    ) {
        return Err(CoreError::InvalidState(
            "backup snapshot failed cryptographic signature verification".to_owned(),
        ));
    }
    Ok(jsonl)
}

fn validate_and_encode_backup_entries(
    expected_session_id: &SessionId,
    entries: &[SessionEntry],
) -> CoreResult<String> {
    if entries.is_empty() {
        return Err(CoreError::InvalidEntry(
            "backup snapshot entries must not be empty".to_owned(),
        ));
    }
    match &entries[0].kind {
        EntryKind::SessionMeta(meta) if &meta.session_id == expected_session_id => {}
        EntryKind::SessionMeta(meta) => {
            return Err(CoreError::InvalidEntry(format!(
                "backup snapshot root SessionMeta session_id '{}' does not match '{}'",
                meta.session_id, expected_session_id
            )));
        }
        _ => {
            return Err(CoreError::InvalidEntry(
                "backup snapshot first entry must be SessionMeta".to_owned(),
            ));
        }
    }
    let mut tree = SessionTree::new();
    for entry in entries {
        tree.append(entry.clone())?;
    }
    tree.to_jsonl()
}

/// Build the canonical [`BootSkillSnapshot`] for `builtin:chief-of-staff` (`OPP-10`, ADR 0021).
pub fn chief_of_staff_boot_snapshot() -> BootSkillSnapshot {
    let prompt_text = get_builtin_skill("chief-of-staff")
        .map(|s| s.prompt_text.to_owned())
        .unwrap_or_default();
    BootSkillSnapshot {
        skill_ref: SkillRef {
            namespace: SkillNamespace::Builtin,
            name: "chief-of-staff".to_owned(),
        },
        sha256_hex: sha256_hex(prompt_text.as_bytes()),
        prompt_text,
    }
}

/// Build the canonical [`BootSkillSnapshot`] for `builtin:project-cos` (`OPP-10`, ADR 0021).
pub fn project_cos_boot_snapshot() -> BootSkillSnapshot {
    let prompt_text = get_builtin_skill("project-cos")
        .map(|s| s.prompt_text.to_owned())
        .unwrap_or_default();
    BootSkillSnapshot {
        skill_ref: SkillRef {
            namespace: SkillNamespace::Builtin,
            name: "project-cos".to_owned(),
        },
        sha256_hex: sha256_hex(prompt_text.as_bytes()),
        prompt_text,
    }
}

/// Project any [`CosRecord`] into its unified [`ScopeNode`] (`Mesh -> user-agent` or
/// `Mesh -> Project -> cos.<slug>`, `OPP-03`, ADR 0021).
pub fn cos_to_scope_node(record: &CosRecord) -> ScopeNode {
    let pinned_node = match &record.placement {
        UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.clone())),
    };
    let parent_id = match &record.project {
        Some(slug) => Some(ScopeId::from(slug.as_str())),
        None => Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
    };
    ScopeNode {
        scope_id: record.cos_id.clone(),
        parent_id,
        kind: ScopeKind::Agent,
        label: record.label.clone(),
        policy: ScopePolicy {
            default_model: Some(record.model.clone()),
            allow_repo_skills: Some(false),
            persistent: Some(true),
            ..ScopePolicy::default()
        },
        workspace_mode: WorkspaceMode::Isolated,
        pinned_node,
        created_at_ms: record.created_at_ms,
    }
}

/// Project any [`CosRecord`] into a unified Layer-2 [`AgentRecord`] (`OPP-03`, ADR 0021).
pub fn cos_to_agent_record(record: &CosRecord, state: AgentLifecycleState) -> AgentRecord {
    let host_peer = match &record.placement {
        UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.clone())),
    };
    let agent_id = match &record.project {
        Some(slug) => {
            project_cos_agent_id(slug).unwrap_or_else(|_| format!("cos/{}", slug.as_str()))
        }
        None => USER_AGENT_AGENT_ID.to_owned(),
    };
    AgentRecord {
        agent_id: agent_id.clone(),
        session_id: record.session_id.clone(),
        kind: AgentKind::UserAgent,
        name: agent_id,
        state,
        model: record.model.clone(),
        workspace_path: record.home_dir.clone(),
        workspace_mode: Some(WorkspaceMode::Isolated),
        branch: None,
        project: record.project.clone(),
        swarm_id: None,
        host_peer,
        parent: None,
        depth: 0,
        epoch: Some(record.epoch),
        created_at_ms: record.created_at_ms,
    }
}

/// Project a [`CosRecord`] into a lightweight [`CosSummary`] for gateway snapshots.
pub fn cos_to_summary(record: &CosRecord) -> CosSummary {
    let pinned_node = match &record.placement {
        UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.clone())),
    };
    CosSummary {
        cos_id: record.cos_id.clone(),
        project: record.project.clone(),
        label: record.label.clone(),
        boundary: record.boundary,
        replication_scope: record.replication_scope,
        enabled: record.enabled,
        session_id: record.session_id.clone(),
        pinned_node,
        epoch: record.epoch,
    }
}

/// Project a [`UserAgentRecord`] into a unified Mesh-scoped [`ScopeNode`] (`OPP-03`, ADR 0021).
pub fn user_agent_to_scope_node(record: &UserAgentRecord) -> ScopeNode {
    cos_to_scope_node(&CosRecord::from_mesh_user_agent(record.clone()))
}

/// Project a [`UserAgentRecord`] into a unified Layer-2 [`AgentRecord`] (`PR-02`, ADR 0021).
pub fn user_agent_to_agent_record(
    record: &UserAgentRecord,
    state: AgentLifecycleState,
) -> AgentRecord {
    cos_to_agent_record(&CosRecord::from_mesh_user_agent(record.clone()), state)
}

/// Convert a unified [`AgentRecord`] for the persistent Mesh-scoped agent back into the legacy
/// PR-02 [`UserAgentRecord`] shim (`PR-02`, ADR 0021).
pub fn user_agent_from_agent_record(
    agent: &AgentRecord,
    updated_at_ms: u64,
) -> CoreResult<UserAgentRecord> {
    let server_id = agent
        .host_peer
        .as_ref()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "local".to_owned());
    validate_server_id(&server_id)?;
    let epoch = agent.epoch.unwrap_or(1);
    if epoch == 0 {
        return Err(CoreError::InvalidEntry(
            "corrupt user-agent AgentRecord: epoch must be >= 1".to_owned(),
        ));
    }
    Ok(UserAgentRecord {
        session_id: agent.session_id.clone(),
        placement: UserAgentPlacement::Pinned { server_id },
        epoch,
        home_dir: agent.workspace_path.clone(),
        model: agent.model.clone(),
        created_at_ms: agent.created_at_ms,
        updated_at_ms,
    })
}

/// Build the concise Chief-of-Staff system prompt for the persistent User Agent (ADR 0014, ADR 0021, `[D57]`).
///
/// Composes directly from the compiled-in `builtin:chief-of-staff` skill blueprint (`OPP-10`),
/// preserving the strict two-tool core (`bash` and `view_image`, `[D10]`).
pub fn build_user_agent_system_prompt(record: &UserAgentRecord) -> String {
    let server_id = match &record.placement {
        UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
    };
    let skill_body = get_builtin_skill("chief-of-staff")
        .map(|s| s.prompt_text)
        .unwrap_or("");
    format!(
        "You are the persistent User Agent (Chief of Staff) for epsilon.\n\
         Placement: pinned to home server '{server_id}' (epoch {}).\n\
         Isolated home directory: {}.\n\n\
         {skill_body}",
        record.epoch, record.home_dir
    )
}

/// Format a deterministic workspace ground-truth summary for Chief of Staff context.
///
/// When 0 projects are registered (Day-1 onboarding), explicitly guides the owner to real
/// `epsilon` commands (`epsilon project add <path>`, `epsilon init`, `epsilon setup`,
/// `epsilon doctor`) and forbids inventing nonexistent CLI flags. When projects are registered,
/// lists their canonical slugs and paths in deterministic sorted order.
pub fn format_user_agent_workspace_context(projects: &[ProjectRecord]) -> String {
    let mut sorted: Vec<&ProjectRecord> = projects.iter().filter(|p| !p.is_sealed()).collect();
    if sorted.is_empty() {
        return "## Current Workspace Ground Truth\n\
                \n\
                - Registered projects: **0** (no projects are registered on this daemon yet).\n\
                - Day-1 onboarding guidance for the owner:\n\
                  - Register a local repository: `epsilon project add <path>` (or run `epsilon init` inside a git repo).\n\
                  - Configure or verify model credentials and daemon health: `epsilon setup` and `epsilon doctor`.\n\
                - Never invent or improvise nonexistent `epsilon` subcommands or CLI flags; check `epsilon <subcommand> --help` before citing flags."
            .to_owned();
    }

    sorted.sort_by(|a, b| a.slug.as_str().cmp(b.slug.as_str()));

    let mut out = format!(
        "## Current Workspace Ground Truth\n\n- Registered projects: **{}**\n",
        sorted.len()
    );
    for proj in sorted {
        out.push_str(&format!("  - `{}` — `{}`", proj.slug, proj.repo_path));
        if proj.kind == ProjectKind::Area {
            out.push_str(" [area]");
        }
        if let Some(ref model) = proj.default_model {
            out.push_str(&format!(" (default model: `{}`)", model.model));
        }
        if proj.cos.as_ref().is_some_and(|c| c.enabled) {
            out.push_str(&format!(" (Project CoS: `cos.{}`)", proj.slug));
        }
        out.push('\n');
    }
    out.push_str(
        "- Verify live swarm, board, and task status with read-only `epsilon` CLI commands before reporting state; never invent nonexistent CLI flags.",
    );
    out
}

fn format_project_cos_workspace_context(
    slug: &ProjectSlug,
    projects: &[ProjectRecord],
    boundary: CosBoundaryPolicy,
) -> String {
    let matching = projects.iter().find(|p| &p.slug == slug);
    let mut out = "## Owning Project Ground Truth\n\n".to_owned();
    if let Some(proj) = matching {
        out.push_str(&format!(
            "- Project slug: `{}` (title: `{}`, kind: `{}`)\n",
            proj.slug, proj.title, proj.kind
        ));
        out.push_str(&format!("- Workspace/repo path: `{}`\n", proj.repo_path));
        out.push_str(&format!("- Boundary policy: `{}`\n", boundary));
        if let Some(ref model) = proj.default_model {
            out.push_str(&format!("- Default model: `{}`\n", model.model));
        }
    } else {
        out.push_str(&format!(
            "- Project slug: `{slug}` (boundary policy: `{boundary}`)\n"
        ));
    }
    out.push_str(
        "- Operate strictly inside this project boundary; verify live swarm, board, and task status with read-only `epsilon` CLI commands before reporting state.",
    );
    out
}

/// Build the full Chief of Staff system prompt with live deterministic workspace ground truth
/// (`projects` registered on the daemon, automatically filtering out `Sealed` projects).
pub fn build_user_agent_system_prompt_with_projects(
    record: &UserAgentRecord,
    projects: &[ProjectRecord],
) -> String {
    let base = build_user_agent_system_prompt(record);
    let workspace_ctx = format_user_agent_workspace_context(projects);
    format!("{base}\n\n{workspace_ctx}")
}

/// Build the full system prompt for any CoS instance (Mesh CoS or Project/Area CoS), injecting:
/// - Appropriate built-in skill (`builtin:chief-of-staff` vs `builtin:project-cos`),
/// - Deterministic workspace ground truth (strictly excluding `Sealed` projects for Mesh CoS, and
///   injecting ONLY the owning project's metadata for a Project CoS),
/// - Optional bounded read-only `~/.epsilon/owner-context.md` (<= 2 KiB), and
/// - Optional bounded isolated `<cos_home>/memory/MEMORY.md` (`DEFAULT_MAX_MEMORY_MD_BYTES`).
pub fn build_cos_system_prompt(
    record: &CosRecord,
    projects: &[ProjectRecord],
    memory_markdown: Option<&str>,
    owner_context_md: Option<&str>,
) -> String {
    let server_id = match &record.placement {
        UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
    };

    let mut prompt = if let Some(ref slug) = record.project {
        let skill_body = get_builtin_skill("project-cos")
            .map(|s| s.prompt_text)
            .unwrap_or("");
        let base = format!(
            "You are the persistent Project Chief of Staff ('cos/{slug}') for project '{slug}' in epsilon.\n\
             Scope: {} (boundary: {}, replication: {}).\n\
             Placement: pinned to home server '{server_id}' (epoch {}).\n\
             Isolated home directory: {}.\n\n\
             {skill_body}",
            record.cos_id, record.boundary, record.replication_scope, record.epoch, record.home_dir
        );
        let workspace_ctx = format_project_cos_workspace_context(slug, projects, record.boundary);
        format!("{base}\n\n{workspace_ctx}")
    } else {
        build_user_agent_system_prompt_with_projects(&record.to_user_agent_record(), projects)
    };

    if let Some(bounded_owner_ctx) = owner_context_md.and_then(bound_owner_context_markdown) {
        prompt.push_str("\n\n## Shared Owner Context (owner-context.md, read-only)\n\n");
        prompt.push_str(&bounded_owner_ctx);
    }

    if let Some(bounded_mem) =
        memory_markdown.and_then(|raw| bound_memory_markdown(raw, DEFAULT_MAX_MEMORY_MD_BYTES))
    {
        prompt.push_str("\n\n## Durable Memory (memory/MEMORY.md)\n\n");
        prompt.push_str(&bounded_mem);
    }

    prompt
}

/// Pure deterministic manager and persistence store for the singleton persistent User Agent
/// under `<home>/user-agent/meta.json` and `<home>/user-agent/session.jsonl`
/// (`PR-01`, `PR-02`, `PR-08`, `[D56]`, `[D57]`, ADR 0014).
///
/// Crash-recoverable staging record persisted before `meta.json` during an epoch fence
/// transition (`PR-02`, `PR-08`). `meta.json` serves as the single atomic commit point.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingEpochFenceCommit {
    session_id: SessionId,
    epoch: u64,
    notice: EpochFenceNotice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    promoted_session_jsonl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    promoted_memory_markdown: Option<String>,
    #[serde(default)]
    clear_memory_on_promote: bool,
}

/// Pure deterministic persistence store for a single Chief of Staff instance — either Mesh CoS
/// (`cos_id = "user-agent"`, `base_dir = <home>/user-agent`) or a Project/Area CoS
/// (`cos_id = "cos.<slug>"`, `base_dir = <home>/projects/<slug>/cos`) (`PR-01`, `PR-02`, `PR-08`).
///
/// Enforces monotonic `epoch` fencing, crash-recoverable `fence-pending.json` commits (covering
/// both `session.jsonl` and `memory/MEMORY.md`), and cross-CoS anti-replay on every transition.
pub struct CosInstanceStore<F: WorkspaceFs + ?Sized> {
    home_dir: String,
    cos_id: ScopeId,
    project: Option<ProjectSlug>,
    base_dir: String,
    fs: Arc<F>,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
}

impl<F: WorkspaceFs + ?Sized> Clone for CosInstanceStore<F> {
    fn clone(&self) -> Self {
        Self {
            home_dir: self.home_dir.clone(),
            cos_id: self.cos_id.clone(),
            project: self.project.clone(),
            base_dir: self.base_dir.clone(),
            fs: Arc::clone(&self.fs),
            clock: Arc::clone(&self.clock),
            rng: Arc::clone(&self.rng),
        }
    }
}

impl<F: WorkspaceFs + ?Sized> CosInstanceStore<F> {
    /// Construct a store targeting the Mesh CoS (`"user-agent"`, `<home>/user-agent`).
    pub fn mesh(
        home_dir: impl Into<String>,
        fs: Arc<F>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        let norm_home = normalize_posix_path(&home_dir.into());
        let base_dir = join_posix_path(&norm_home, "user-agent");
        Self {
            home_dir: norm_home,
            cos_id: ScopeId::from(USER_AGENT_SCOPE_ID),
            project: None,
            base_dir,
            fs,
            clock,
            rng,
        }
    }

    /// Construct a store targeting a Project/Area CoS (`"cos.<slug>"`, `<home>/projects/<slug>/cos`).
    pub fn for_project(
        home_dir: impl Into<String>,
        slug: ProjectSlug,
        fs: Arc<F>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> CoreResult<Self> {
        validate_project_slug(slug.as_str())?;
        let cos_id = project_cos_scope_id(&slug)?;
        let norm_home = normalize_posix_path(&home_dir.into());
        let base_dir = join_posix_path(
            &join_posix_path(&join_posix_path(&norm_home, "projects"), slug.as_str()),
            "cos",
        );
        Ok(Self {
            home_dir: norm_home,
            cos_id,
            project: Some(slug),
            base_dir,
            fs,
            clock,
            rng,
        })
    }

    pub fn cos_id(&self) -> &ScopeId {
        &self.cos_id
    }

    pub fn project(&self) -> Option<&ProjectSlug> {
        self.project.as_ref()
    }

    pub fn is_mesh_cos(&self) -> bool {
        self.project.is_none() && self.cos_id.as_str() == USER_AGENT_SCOPE_ID
    }

    pub fn cos_dir(&self) -> &str {
        &self.base_dir
    }

    pub fn meta_path(&self) -> String {
        join_posix_path(&self.base_dir, "meta.json")
    }

    pub fn session_path(&self) -> String {
        join_posix_path(&self.base_dir, "session.jsonl")
    }

    pub fn backup_session_path(&self) -> String {
        join_posix_path(&self.base_dir, "backup.jsonl")
    }

    pub fn backup_memory_path(&self) -> String {
        join_posix_path(&self.base_dir, "backup-memory.md")
    }

    pub fn memory_dir(&self) -> String {
        join_posix_path(&self.base_dir, "memory")
    }

    pub fn memory_path(&self) -> String {
        join_posix_path(&self.memory_dir(), "MEMORY.md")
    }

    pub fn fence_path(&self) -> String {
        join_posix_path(&self.base_dir, "fence.json")
    }

    pub fn pending_fence_path(&self) -> String {
        join_posix_path(&self.base_dir, "fence-pending.json")
    }

    /// Canonical [`ScopeStore`] path backing unified persistent CoS agents (`OPP-03`, ADR 0021).
    pub fn scope_store_path(&self) -> String {
        ScopeStore::store_path(&self.home_dir)
    }

    async fn sync_scope_store(&self, record: &CosRecord) -> CoreResult<()> {
        let path = self.scope_store_path();
        let mut store = ScopeStore::load_or_new(self.fs.as_ref(), &path).await?;
        store.ensure_mesh_root(record.created_at_ms);
        if let Some(ref slug) = record.project {
            let proj_scope_id = ScopeId::new(slug.as_str()).map_err(CoreError::InvalidEntry)?;
            if store.get_scope(&proj_scope_id).is_none() {
                store.upsert_scope(ScopeNode {
                    scope_id: proj_scope_id,
                    parent_id: Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
                    kind: ScopeKind::Project,
                    label: slug.as_str().to_owned(),
                    policy: ScopePolicy::default(),
                    workspace_mode: WorkspaceMode::Inherit,
                    pinned_node: None,
                    created_at_ms: record.created_at_ms,
                })?;
            }
        }
        let agent = cos_to_agent_record(record, AgentLifecycleState::Idle);
        let agent_id = agent.agent_id.clone();
        let mut cos_node = cos_to_scope_node(record);
        if let Some(existing) = store.get_scope(&record.cos_id) {
            let mut merged = existing.policy.clone();
            merged.default_model = cos_node.policy.default_model;
            merged.allow_repo_skills = cos_node.policy.allow_repo_skills;
            merged.persistent = cos_node.policy.persistent;
            cos_node.policy = merged;
        }
        store.upsert_scope(cos_node)?;
        store.upsert_agent(agent)?;
        store.set_agent_scope(&agent_id, record.cos_id.clone())?;
        if store.agent_boot_skills(&agent_id).is_empty() {
            let boot_skill = if record.is_mesh_cos() {
                chief_of_staff_boot_snapshot()
            } else {
                project_cos_boot_snapshot()
            };
            store.set_agent_boot_skills(&agent_id, vec![boot_skill])?;
        }
        store.save(self.fs.as_ref(), &path).await
    }

    async fn read_meta_raw(&self) -> CoreResult<Option<CosRecord>> {
        let meta_path = self.meta_path();
        if self.fs.exists(&meta_path).await? {
            let raw = self.fs.read_to_string(&meta_path).await?;
            let record: CosRecord = if self.is_mesh_cos() {
                let val: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
                    CoreError::InvalidEntry(format!(
                        "corrupt user-agent metadata '{meta_path}': {err}"
                    ))
                })?;
                let has_cos_fields = val.as_object().is_some_and(|obj| {
                    const COS_ONLY_KEYS: &[&str] = &[
                        "cos_id",
                        "project",
                        "label",
                        "boundary",
                        "replication_scope",
                        "enabled",
                    ];
                    COS_ONLY_KEYS.iter().any(|k| obj.contains_key(*k))
                });
                if has_cos_fields {
                    serde_json::from_value::<CosRecord>(val).map_err(|err| {
                        CoreError::InvalidEntry(format!(
                            "corrupt cos metadata '{meta_path}': {err}"
                        ))
                    })?
                } else {
                    let legacy: UserAgentRecord = serde_json::from_value(val).map_err(|err| {
                        CoreError::InvalidEntry(format!(
                            "corrupt user-agent metadata '{meta_path}': {err}"
                        ))
                    })?;
                    CosRecord::from_mesh_user_agent(legacy)
                }
            } else {
                serde_json::from_str(&raw).map_err(|err| {
                    CoreError::InvalidEntry(format!("corrupt cos metadata '{meta_path}': {err}"))
                })?
            };

            if record.label.trim().is_empty() {
                return Err(CoreError::InvalidEntry(format!(
                    "corrupt cos metadata '{meta_path}': label must not be empty"
                )));
            }
            if record.cos_id != self.cos_id {
                return Err(CoreError::InvalidEntry(format!(
                    "corrupt cos metadata '{meta_path}': expected cos_id '{}', found '{}'",
                    self.cos_id, record.cos_id
                )));
            }
            if record.project != self.project {
                return Err(CoreError::InvalidEntry(format!(
                    "corrupt cos metadata '{meta_path}': project mismatch"
                )));
            }
            if record.epoch == 0 {
                return Err(CoreError::InvalidEntry(format!(
                    "corrupt cos metadata '{meta_path}': epoch must be >= 1"
                )));
            }
            match &record.placement {
                UserAgentPlacement::Pinned { server_id } => validate_server_id(server_id)?,
            }
            validate_sealed_replication_invariant(record.boundary, record.replication_scope)?;
            return Ok(Some(record));
        }

        // Fall back to unified ScopeStore for Mesh CoS when booted solely through `ScopeStore` (`OPP-03`).
        if self.is_mesh_cos() {
            let scope_path = self.scope_store_path();
            if self.fs.exists(&scope_path).await? {
                let store = ScopeStore::load(self.fs.as_ref(), &scope_path).await?;
                if let Some(agent) = store.get_agent(USER_AGENT_AGENT_ID) {
                    let ua = user_agent_from_agent_record(agent, agent.created_at_ms)?;
                    return Ok(Some(CosRecord::from_mesh_user_agent(ua)));
                }
            }
        }

        Ok(None)
    }

    async fn reconcile_pending_fence(&self) -> CoreResult<Option<CosRecord>> {
        let pending_path = self.pending_fence_path();
        if !self.fs.exists(&pending_path).await? {
            return self.read_meta_raw().await;
        }

        let pending_raw = self.fs.read_to_string(&pending_path).await?;
        let pending: PendingEpochFenceCommit =
            serde_json::from_str(&pending_raw).map_err(|err| {
                CoreError::InvalidEntry(format!(
                    "corrupt pending epoch fence '{pending_path}': {err}"
                ))
            })?;
        if pending.epoch == 0
            || pending.notice.new_epoch != pending.epoch
            || pending.notice.session_id != pending.session_id
            || pending.notice.effective_cos_id() != self.cos_id.as_str()
        {
            return Err(CoreError::InvalidEntry(format!(
                "corrupt pending epoch fence '{pending_path}': inconsistent epoch/session/cos metadata"
            )));
        }

        let current_meta = self.read_meta_raw().await?;
        let committed = current_meta.as_ref().is_some_and(|meta| {
            meta.session_id == pending.session_id && meta.epoch == pending.epoch
        });

        if let Some(ref meta) = current_meta
            && committed
        {
            let fence_path = self.fence_path();
            let already_finalized = if self.fs.exists(&fence_path).await? {
                let raw = self.fs.read_to_string(&fence_path).await?;
                let existing_fence: EpochFenceNotice =
                    serde_json::from_str(&raw).map_err(|err| {
                        CoreError::InvalidEntry(format!(
                            "corrupt epoch fence '{fence_path}': {err}"
                        ))
                    })?;
                existing_fence.session_id == pending.session_id
                    && existing_fence.effective_cos_id() == self.cos_id.as_str()
                    && existing_fence.new_epoch >= pending.epoch
            } else {
                false
            };

            if !already_finalized {
                if let Some(ref promoted_raw) = pending.promoted_session_jsonl {
                    let _ = SessionTree::from_jsonl(promoted_raw)?;
                    self.fs
                        .write_bytes(&self.session_path(), promoted_raw.as_bytes())
                        .await?;
                }
                if let Some(ref promoted_mem) = pending.promoted_memory_markdown {
                    validate_backup_memory_markdown(promoted_mem)?;
                    self.fs.create_dir_all(&self.memory_dir()).await?;
                    self.fs
                        .write_bytes(&self.memory_path(), promoted_mem.as_bytes())
                        .await?;
                } else if pending.clear_memory_on_promote {
                    match self.fs.remove_file(&self.memory_path()).await {
                        Ok(()) | Err(CoreError::NotFound(_)) => {}
                        Err(err) => return Err(err),
                    }
                }
                let fence_json = serde_json::to_string_pretty(&pending.notice)
                    .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
                self.fs
                    .write_bytes(&fence_path, fence_json.as_bytes())
                    .await?;
            }

            // Always sync ScopeStore BEFORE deleting `fence-pending.json` so a crash between
            // `fence.json` write and `scopes/store.json` update is crash-recoverable (`PR-08`).
            self.sync_scope_store(meta).await?;
        }

        match self.fs.remove_file(&pending_path).await {
            Ok(()) | Err(CoreError::NotFound(_)) => {}
            Err(err) => return Err(err),
        }

        Ok(current_meta)
    }

    /// Return the persisted [`CosRecord`] if initialized, reconciling any incomplete staged fence.
    pub async fn status(&self) -> CoreResult<Option<CosRecord>> {
        self.reconcile_pending_fence().await
    }

    /// Load the initialized [`CosRecord`] or fail closed with `NotFound`.
    pub async fn require_record(&self) -> CoreResult<CosRecord> {
        self.status().await?.ok_or_else(|| {
            if self.is_mesh_cos() {
                CoreError::NotFound(
                    "user agent is not initialized (run `epsilon user-agent init --server <id>`)"
                        .to_owned(),
                )
            } else {
                CoreError::NotFound(format!("CoS '{}' is not initialized", self.cos_id))
            }
        })
    }

    /// Initialize this CoS instance pinned to `server_id` at `epoch = 1` with a durable JSONL
    /// session tree under `<base_dir>/session.jsonl`.
    pub async fn init_pinned_cos(
        &self,
        label: impl Into<String>,
        server_id: impl Into<String>,
        model: ModelConfig,
        boundary: CosBoundaryPolicy,
        replication_scope: ReplicationScope,
    ) -> CoreResult<CosRecord> {
        let server_id = server_id.into();
        validate_server_id(&server_id)?;
        validate_sealed_replication_invariant(boundary, replication_scope)?;
        let label = label.into();
        let trimmed_label = label.trim();
        if trimmed_label.is_empty() {
            return Err(CoreError::InvalidEntry(
                "CoS label must not be empty".to_owned(),
            ));
        }

        if self.status().await?.is_some() {
            return Err(CoreError::InvalidState(format!(
                "CoS '{}' is already initialized; use migrate to change home server",
                self.cos_id
            )));
        }

        self.fs.create_dir_all(&self.base_dir).await?;

        let now_ms = self.clock.now_ms();
        let session_prefix = if self.is_mesh_cos() {
            "ua-sess"
        } else {
            "cos-sess"
        };
        let session_id = SessionId::from(self.rng.next_id(session_prefix));
        let root_id = EntryId::from(self.rng.next_id("ent"));

        let agent_name = match &self.project {
            Some(slug) => project_cos_agent_id(slug)?,
            None => USER_AGENT_AGENT_ID.to_owned(),
        };
        let project_key = match &self.project {
            Some(slug) => slug.as_str().to_owned(),
            None => USER_AGENT_SCOPE_ID.to_owned(),
        };

        let mut tree = SessionTree::new();
        tree.append(SessionEntry {
            id: root_id.clone(),
            parent_id: None,
            ts_ms: now_ms,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: session_id.clone(),
                project_key,
                workspace_path: self.base_dir.clone(),
                title: Some(trimmed_label.to_owned()),
                model: model.clone(),
                created_at_ms: now_ms,
                head_id: Some(root_id),
                swarm_id: None,
                agent_name: Some(agent_name),
                is_reflector: false,
                direnv_mode: None,
            }),
            idempotency_key: None,
        })?;

        self.fs
            .write_bytes(&self.session_path(), tree.to_jsonl()?.as_bytes())
            .await?;

        let record = CosRecord {
            cos_id: self.cos_id.clone(),
            project: self.project.clone(),
            label: trimmed_label.to_owned(),
            boundary,
            replication_scope,
            enabled: true,
            session_id,
            placement: UserAgentPlacement::Pinned { server_id },
            epoch: 1,
            home_dir: self.base_dir.clone(),
            model,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        self.write_meta(&record).await?;
        Ok(record)
    }

    /// Toggle `enabled` without touching `session.jsonl` or `memory/MEMORY.md` (`PR-02`).
    pub async fn set_enabled(&self, enabled: bool) -> CoreResult<CosRecord> {
        let mut current = self.require_record().await?;
        current.enabled = enabled;
        current.updated_at_ms = self.clock.now_ms();
        self.write_meta(&current).await?;
        Ok(current)
    }

    /// Update mutable CoS configuration fields (`boundary`, `replication_scope`, optional `model`,
    /// optional `enabled`) in `meta.json` and mirror into `ScopeStore` without bumping `epoch`.
    pub async fn update_config(
        &self,
        boundary: CosBoundaryPolicy,
        replication_scope: ReplicationScope,
        model: Option<ModelConfig>,
        enabled: Option<bool>,
    ) -> CoreResult<CosRecord> {
        validate_sealed_replication_invariant(boundary, replication_scope)?;
        let mut current = self.require_record().await?;
        current.boundary = boundary;
        current.replication_scope = replication_scope;
        if let Some(m) = model {
            current.model = m;
        }
        if let Some(flag) = enabled {
            current.enabled = flag;
        }
        current.updated_at_ms = self.clock.now_ms();
        self.write_meta(&current).await?;
        Ok(current)
    }

    /// Remove `meta.json` and `fence-pending.json` for a deleted project so no zombie CoS remains.
    pub async fn remove_meta_for_deleted_project(&self) -> CoreResult<()> {
        for path in [self.meta_path(), self.pending_fence_path()] {
            if self.fs.exists(&path).await? {
                self.fs.remove_file(&path).await?;
            }
        }
        Ok(())
    }

    /// Persist an updated active [`ModelConfig`] into `meta.json` and mirror it into `ScopeStore`
    /// without bumping `epoch` (epoch fences home-server placement, not model switches).
    /// Preserves all other [`CosRecord`] fields (`enabled`, `label`, `boundary`, `replication_scope`).
    pub async fn update_model(&self, model: ModelConfig) -> CoreResult<CosRecord> {
        let mut current = self.require_record().await?;
        if current.model == model {
            return Ok(current);
        }
        current.model = model;
        current.updated_at_ms = self.clock.now_ms();
        self.write_meta(&current).await?;
        Ok(current)
    }

    /// Return the persisted [`CosRecord`], reconciling `meta.json` and `ScopeStore` if a local
    /// `session.jsonl` exists whose active branch model differs from `meta.json` (e.g. after a
    /// crash between appending `ModelChange` to `session.jsonl` and writing `meta.json`, or when
    /// restarting against a pre-existing drifted state directory).
    pub async fn reconcile_model_from_session(&self) -> CoreResult<Option<CosRecord>> {
        let Some(record) = self.status().await? else {
            return Ok(None);
        };
        let session_path = self.session_path();
        if !self.fs.exists(&session_path).await? {
            return Ok(Some(record));
        }
        let raw = self.fs.read_bytes(&session_path).await?;
        let report = crate::agent_loop::parse_jsonl_bytes_with_tail_quarantine(&raw)?;
        if let Some(active_model) = report.tree.active_model()?
            && active_model != record.model
        {
            return Ok(Some(self.update_model(active_model).await?));
        }
        Ok(Some(record))
    }

    /// Verify that `expected_epoch == current.epoch`; fails closed on stale or future epochs.
    pub async fn assert_epoch(&self, expected_epoch: u64) -> CoreResult<CosRecord> {
        let current = self.require_record().await?;
        if expected_epoch != current.epoch {
            return Err(CoreError::InvalidState(format!(
                "CoS '{}' epoch fence rejected: expected epoch {expected_epoch}, current epoch is {}",
                self.cos_id, current.epoch
            )));
        }
        Ok(current)
    }

    /// Atomically persist an updated [`CosRecord`] enforcing BOTH `expected_epoch == current.epoch`
    /// and strictly monotonic `next.epoch > current.epoch`.
    pub async fn write_fenced_epoch_transition(
        &self,
        expected_epoch: u64,
        next: CosRecord,
    ) -> CoreResult<CosRecord> {
        let current = self.assert_epoch(expected_epoch).await?;
        if next.cos_id != self.cos_id || next.project != self.project {
            return Err(CoreError::InvalidEntry(format!(
                "CoS epoch transition identity mismatch for '{}'",
                self.cos_id
            )));
        }
        if next.epoch <= current.epoch {
            return Err(CoreError::InvalidState(format!(
                "CoS '{}' epoch must strictly increase: attempted epoch {} <= current epoch {}",
                self.cos_id, next.epoch, current.epoch
            )));
        }
        match &next.placement {
            UserAgentPlacement::Pinned { server_id } => validate_server_id(server_id)?,
        }
        validate_sealed_replication_invariant(next.boundary, next.replication_scope)?;
        self.write_meta(&next).await?;
        Ok(next)
    }

    /// Migrate this CoS's pinned home server, bumping `epoch += 1` (`[D56]`).
    pub async fn migrate_home(
        &self,
        expected_epoch: u64,
        new_server_id: impl Into<String>,
    ) -> CoreResult<CosRecord> {
        let new_server_id = new_server_id.into();
        validate_server_id(&new_server_id)?;

        let current = self.assert_epoch(expected_epoch).await?;
        let new_epoch = current
            .epoch
            .checked_add(1)
            .ok_or_else(|| CoreError::InvalidState("CoS epoch overflow".to_owned()))?;
        let next = CosRecord {
            placement: UserAgentPlacement::Pinned {
                server_id: new_server_id,
            },
            epoch: new_epoch,
            updated_at_ms: self.clock.now_ms(),
            ..current
        };
        self.write_fenced_epoch_transition(expected_epoch, next)
            .await
    }

    /// Load this CoS's durable JSONL session tree (`PR-02`).
    pub async fn load_session_tree(&self) -> CoreResult<SessionTree> {
        let _ = self.require_record().await?;
        let raw = self.fs.read_to_string(&self.session_path()).await?;
        SessionTree::from_jsonl(&raw)
    }

    /// Append a validated [`SessionEntry`] to `session.jsonl`, fenced on `expected_epoch`.
    pub async fn append_entry_fenced(
        &self,
        expected_epoch: u64,
        entry: SessionEntry,
    ) -> CoreResult<CosRecord> {
        let current = self.assert_epoch(expected_epoch).await?;
        let session_path = self.session_path();
        let raw = self.fs.read_to_string(&session_path).await?;
        let tree = SessionTree::from_jsonl(&raw)?;
        tree.validate_append(&entry)?;
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs.append_line(&session_path, &line).await?;
        Ok(current)
    }

    /// Read bounded `<cos_home>/memory/MEMORY.md` (`DEFAULT_MAX_MEMORY_MD_BYTES`).
    pub async fn read_memory_markdown(&self) -> CoreResult<Option<String>> {
        read_bounded_memory_markdown(self.fs.as_ref(), &self.base_dir).await
    }

    /// Read raw `<cos_home>/memory/MEMORY.md` for lossless backup snapshot export (`PR-02`, `PR-08`).
    pub async fn read_raw_memory_markdown(&self) -> CoreResult<Option<String>> {
        let path = self.memory_path();
        if !self.fs.exists(&path).await? {
            return Ok(None);
        }
        let bytes = self.fs.read_bytes(&path).await?;
        if bytes.contains(&0) {
            return Err(CoreError::InvalidEntry(format!(
                "memory file '{path}' must not contain NUL bytes"
            )));
        }
        let raw = String::from_utf8(bytes).map_err(|err| {
            CoreError::InvalidEntry(format!("memory file '{path}' invalid UTF-8: {err}"))
        })?;
        validate_backup_memory_markdown(&raw)?;
        Ok(Some(raw))
    }

    /// Read raw `<cos_home>/backup-memory.md` (replicated standby backup memory) if present.
    pub async fn read_backup_memory_markdown(&self) -> CoreResult<Option<String>> {
        let path = self.backup_memory_path();
        if !self.fs.exists(&path).await? {
            return Ok(None);
        }
        let bytes = self.fs.read_bytes(&path).await?;
        if bytes.contains(&0) {
            return Err(CoreError::InvalidEntry(format!(
                "backup memory file '{path}' must not contain NUL bytes"
            )));
        }
        let raw = String::from_utf8(bytes).map_err(|err| {
            CoreError::InvalidEntry(format!("backup memory file '{path}' invalid UTF-8: {err}"))
        })?;
        validate_backup_memory_markdown(&raw)?;
        Ok(Some(raw))
    }

    /// Read bounded shared `~/.epsilon/owner-context.md` (<= 2 KiB).
    pub async fn read_owner_context_markdown(&self) -> CoreResult<Option<String>> {
        read_bounded_owner_context_markdown(self.fs.as_ref(), &self.home_dir).await
    }

    /// Build the live system prompt for this CoS reading `<cos_home>/memory/MEMORY.md` and
    /// optional `~/.epsilon/owner-context.md` directly from [`WorkspaceFs`] (fixing V1-1).
    pub async fn build_live_system_prompt(&self, projects: &[ProjectRecord]) -> CoreResult<String> {
        let record = self.require_record().await?;
        let memory_md = self.read_memory_markdown().await?;
        let owner_ctx = self.read_owner_context_markdown().await?;
        Ok(build_cos_system_prompt(
            &record,
            projects,
            memory_md.as_deref(),
            owner_ctx.as_deref(),
        ))
    }

    /// Export and sign a verifiable backup snapshot covering both `session.jsonl` and any present
    /// `memory/MEMORY.md` (`PR-02`, `PR-08`).
    pub async fn export_backup_snapshot(
        &self,
        local_peer: PeerId,
        signer: &dyn SignatureSigner,
    ) -> CoreResult<UserAgentBackupSnapshot> {
        self.assert_active_home_writer(local_peer.as_str()).await?;
        let current = self.require_record().await?;
        let tree = self.load_session_tree().await?;
        let entries: Vec<SessionEntry> = tree
            .entry_ids()
            .iter()
            .filter_map(|id| tree.get(id).cloned())
            .collect();
        let memory_md = self.read_raw_memory_markdown().await?;
        let wire_cos_id = if self.is_mesh_cos() && memory_md.is_none() {
            None
        } else {
            Some(self.cos_id.clone())
        };
        sign_cos_backup_snapshot(
            wire_cos_id,
            current.session_id,
            local_peer,
            current.epoch,
            entries,
            memory_md,
            self.clock.now_ms(),
            signer,
        )
    }

    /// Verify and apply a signed [`EpochFenceNotice`] (`PR-02`, `PR-08`).
    pub async fn apply_epoch_fence(
        &mut self,
        notice: &EpochFenceNotice,
        local_peer: Option<&str>,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<CosRecord> {
        self.apply_epoch_fence_with_allowlist(notice, local_peer, None, verifier)
            .await
    }

    /// Verify and apply a signed [`EpochFenceNotice`] with optional issuer allowlist, promoting
    /// BOTH `backup.jsonl` -> `session.jsonl` AND `backup-memory.md` -> `memory/MEMORY.md`
    /// atomically via `fence-pending.json` (`PR-02`, `PR-08`).
    pub async fn apply_epoch_fence_with_allowlist(
        &mut self,
        notice: &EpochFenceNotice,
        local_peer: Option<&str>,
        allowed_issuers: Option<&BTreeSet<String>>,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<CosRecord> {
        verify_epoch_fence(notice, verifier)?;
        if notice.effective_cos_id() != self.cos_id.as_str() {
            return Err(CoreError::InvalidState(format!(
                "epoch fence cos_id '{}' does not match target CoS '{}'",
                notice.effective_cos_id(),
                self.cos_id
            )));
        }
        let current = self.require_record().await?;
        if notice.session_id != current.session_id {
            return Err(CoreError::InvalidState(format!(
                "epoch fence session_id '{}' does not match local CoS '{}' session '{}'",
                notice.session_id, self.cos_id, current.session_id
            )));
        }
        if notice.new_epoch <= current.epoch {
            return Err(CoreError::InvalidState(format!(
                "stale epoch fence rejected for '{}': notice epoch {} <= current epoch {}",
                self.cos_id, notice.new_epoch, current.epoch
            )));
        }

        let previous_home = match &current.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.clone(),
        };

        match allowed_issuers {
            Some(allowlist) => {
                let permitted = allowlist.iter().any(|allowed_key| {
                    constant_time_eq(
                        allowed_key.as_bytes(),
                        notice.issuer_public_key_hex.as_bytes(),
                    )
                });
                if !permitted {
                    return Err(CoreError::InvalidState(format!(
                        "epoch fence issuer '{}' is not in the authorized issuer allowlist",
                        notice.issuer_public_key_hex
                    )));
                }
            }
            None => {
                if !is_ed25519_peer_id_hex(&previous_home) {
                    return Err(CoreError::InvalidState(format!(
                        "epoch fence rejected without explicit allowlist: pinned home '{previous_home}' is not a 64-hex Ed25519 peer ID"
                    )));
                }
                let is_current_home = constant_time_eq(
                    previous_home.as_bytes(),
                    notice.issuer_public_key_hex.as_bytes(),
                );
                let is_local = local_peer.is_some_and(|lp| {
                    is_ed25519_peer_id_hex(lp)
                        && constant_time_eq(lp.as_bytes(), notice.issuer_public_key_hex.as_bytes())
                });
                if !is_current_home && !is_local {
                    return Err(CoreError::InvalidState(format!(
                        "epoch fence issuer '{}' is not the current pinned home '{}' or local peer",
                        notice.issuer_public_key_hex, previous_home
                    )));
                }
            }
        }

        let is_new_home = local_peer.is_some_and(|lp| lp == notice.new_home_peer.as_str());
        let was_already_home = local_peer.is_some_and(|lp| lp == previous_home.as_str());

        let (promoted_backup_raw, promoted_backup_model, promoted_memory_raw) =
            if is_new_home && !was_already_home {
                let backup_path = self.backup_session_path();
                let (sess, sess_model) = if self.fs.exists(&backup_path).await? {
                    let raw = self.fs.read_to_string(&backup_path).await?;
                    let tree = SessionTree::from_jsonl(&raw)?;
                    let active_model = tree.active_model()?;
                    (Some(raw), active_model)
                } else {
                    (None, None)
                };
                let backup_mem_path = self.backup_memory_path();
                let mem = if self.fs.exists(&backup_mem_path).await? {
                    let raw = self.fs.read_to_string(&backup_mem_path).await?;
                    validate_backup_memory_markdown(&raw)?;
                    Some(raw)
                } else {
                    None
                };
                (sess, sess_model, mem)
            } else {
                (None, None, None)
            };

        let next = CosRecord {
            placement: UserAgentPlacement::Pinned {
                server_id: notice.new_home_peer.as_str().to_owned(),
            },
            epoch: notice.new_epoch,
            model: promoted_backup_model.unwrap_or_else(|| current.model.clone()),
            updated_at_ms: self.clock.now_ms(),
            ..current
        };

        let clear_memory_on_promote =
            promoted_backup_raw.is_some() && promoted_memory_raw.is_none();
        let pending = PendingEpochFenceCommit {
            session_id: next.session_id.clone(),
            epoch: next.epoch,
            notice: notice.clone(),
            promoted_session_jsonl: promoted_backup_raw,
            promoted_memory_markdown: promoted_memory_raw,
            clear_memory_on_promote,
        };
        let pending_json = serde_json::to_string_pretty(&pending)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        let meta_json = self.serialize_meta(&next)?;
        let fence_json = serde_json::to_string_pretty(notice)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;

        self.fs.create_dir_all(&self.base_dir).await?;

        let pending_path = self.pending_fence_path();
        self.fs
            .write_bytes(&pending_path, pending_json.as_bytes())
            .await?;

        if let Err(err) = self
            .fs
            .write_bytes(&self.meta_path(), meta_json.as_bytes())
            .await
        {
            let _ = self.fs.remove_file(&pending_path).await;
            return Err(err);
        }

        if let Some(ref backup_raw) = pending.promoted_session_jsonl {
            self.fs
                .write_bytes(&self.session_path(), backup_raw.as_bytes())
                .await?;
        }
        if let Some(ref promoted_mem) = pending.promoted_memory_markdown {
            self.fs.create_dir_all(&self.memory_dir()).await?;
            self.fs
                .write_bytes(&self.memory_path(), promoted_mem.as_bytes())
                .await?;
        } else if pending.clear_memory_on_promote {
            match self.fs.remove_file(&self.memory_path()).await {
                Ok(()) | Err(CoreError::NotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
        self.fs
            .write_bytes(&self.fence_path(), fence_json.as_bytes())
            .await?;
        // Sync ScopeStore strictly BEFORE deleting `fence-pending.json` so any I/O fault in
        // `scopes/store.json` is recovered on the very next read/write (`PR-08`).
        self.sync_scope_store(&next).await?;
        match self.fs.remove_file(&pending_path).await {
            Ok(()) | Err(CoreError::NotFound(_)) => {}
            Err(err) => return Err(err),
        }

        Ok(next)
    }

    /// Fail-closed guard refusing writes on a fenced or non-home server (`[D56]`, `[D71]`, `PR-08`).
    pub async fn assert_active_home_writer(&self, local_server_id: &str) -> CoreResult<()> {
        validate_server_id(local_server_id)?;
        let current = self.require_record().await?;
        let active_server = match &current.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };
        if active_server != local_server_id {
            return Err(CoreError::InvalidState(format!(
                "CoS '{}' writer '{local_server_id}' is fenced: active pinned home is '{active_server}' at epoch {}",
                self.cos_id, current.epoch
            )));
        }
        Ok(())
    }

    /// Verify and atomically persist a read-only [`UserAgentBackupSnapshot`] (including optional
    /// `memory/MEMORY.md` staged at `backup-memory.md`, `PR-02`, `PR-08`).
    ///
    /// On a cold standby (`status() == None`), Mesh CoS initializes as `Standard` + `MeshWide`,
    /// whereas a Project/Area CoS defaults **fail-closed** to `Sealed` + `OwnerDevicesOnly` so a
    /// `Sealed` CoS can never be silently downgraded to `Standard`/`MeshWide`! Callers holding an
    /// authenticated `ProjectRecord` should call [`Self::apply_backup_snapshot_with_policy`].
    pub async fn apply_backup_snapshot(
        &mut self,
        snapshot: &UserAgentBackupSnapshot,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<u64> {
        let (default_boundary, default_repl) = if self.is_mesh_cos() {
            (CosBoundaryPolicy::Standard, ReplicationScope::MeshWide)
        } else {
            (
                CosBoundaryPolicy::Sealed,
                ReplicationScope::OwnerDevicesOnly,
            )
        };
        self.apply_backup_snapshot_with_policy(snapshot, default_boundary, default_repl, verifier)
            .await
    }

    /// Same as [`Self::apply_backup_snapshot`], applying an explicit validated
    /// `(boundary, replication_scope)` when initializing a cold standby (`PR-08`).
    pub async fn apply_backup_snapshot_with_policy(
        &mut self,
        snapshot: &UserAgentBackupSnapshot,
        cold_start_boundary: CosBoundaryPolicy,
        cold_start_replication_scope: ReplicationScope,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<u64> {
        validate_sealed_replication_invariant(cold_start_boundary, cold_start_replication_scope)?;
        let jsonl = verify_backup_snapshot(snapshot, verifier)?;
        let snapshot_tree = SessionTree::from_jsonl(&jsonl)?;
        let snapshot_active_model = snapshot_tree.active_model()?;
        if snapshot.effective_cos_id() != self.cos_id.as_str() {
            return Err(CoreError::InvalidState(format!(
                "backup snapshot cos_id '{}' does not match target CoS '{}'",
                snapshot.effective_cos_id(),
                self.cos_id
            )));
        }
        self.fs.create_dir_all(&self.base_dir).await?;

        match self.status().await? {
            Some(mut current) => {
                if snapshot.session_id != current.session_id {
                    return Err(CoreError::InvalidState(format!(
                        "backup snapshot session_id '{}' does not match local CoS '{}' session '{}'",
                        snapshot.session_id, self.cos_id, current.session_id
                    )));
                }
                if snapshot.epoch < current.epoch {
                    return Err(CoreError::InvalidState(format!(
                        "stale backup snapshot rejected for '{}': snapshot epoch {} < current epoch {}",
                        self.cos_id, snapshot.epoch, current.epoch
                    )));
                }
                let active_home = match &current.placement {
                    UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
                };
                if snapshot.home_peer.as_str() != active_home {
                    return Err(CoreError::InvalidState(format!(
                        "backup snapshot from fenced/non-home peer '{}' rejected (active pinned home is '{active_home}')",
                        snapshot.home_peer
                    )));
                }
                let mut meta_changed = false;
                if snapshot.epoch > current.epoch {
                    current.epoch = snapshot.epoch;
                    meta_changed = true;
                }
                if let Some(ref active_model) = snapshot_active_model
                    && &current.model != active_model
                {
                    current.model = active_model.clone();
                    meta_changed = true;
                }
                if meta_changed {
                    current.updated_at_ms = self.clock.now_ms();
                    self.write_meta(&current).await?;
                }
            }
            None => {
                let EntryKind::SessionMeta(meta) = &snapshot.entries[0].kind else {
                    return Err(CoreError::InvalidEntry(
                        "backup snapshot missing root SessionMeta".to_owned(),
                    ));
                };
                let now_ms = self.clock.now_ms();
                let default_label = match &self.project {
                    Some(slug) => format!("{slug} CoS"),
                    None => "Chief of Staff".to_owned(),
                };
                let label = meta
                    .title
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned)
                    .unwrap_or(default_label);
                let record = CosRecord {
                    cos_id: self.cos_id.clone(),
                    project: self.project.clone(),
                    label,
                    boundary: cold_start_boundary,
                    replication_scope: cold_start_replication_scope,
                    enabled: true,
                    session_id: snapshot.session_id.clone(),
                    placement: UserAgentPlacement::Pinned {
                        server_id: snapshot.home_peer.as_str().to_owned(),
                    },
                    epoch: snapshot.epoch,
                    home_dir: self.base_dir.clone(),
                    model: snapshot_active_model.unwrap_or_else(|| meta.model.clone()),
                    created_at_ms: meta.created_at_ms,
                    updated_at_ms: now_ms,
                };
                self.write_meta(&record).await?;
            }
        }

        self.fs
            .write_bytes(&self.backup_session_path(), jsonl.as_bytes())
            .await?;
        let backup_mem_path = self.backup_memory_path();
        if let Some(ref md) = snapshot.memory_markdown {
            self.fs.write_bytes(&backup_mem_path, md.as_bytes()).await?;
        } else {
            match self.fs.remove_file(&backup_mem_path).await {
                Ok(()) | Err(CoreError::NotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(snapshot.epoch)
    }

    fn serialize_meta(&self, record: &CosRecord) -> CoreResult<String> {
        // Persist full `CosRecord` for both Mesh CoS and Project CoS. Because `CosRecord` is a
        // strict superset of `UserAgentRecord` (which has no `deny_unknown_fields`), legacy
        // readers deserialize `user-agent/meta.json` losslessly while `enabled`, `label`,
        // `boundary`, and `replication_scope` are never silently dropped (`PR-02`, `[D4]`).
        serde_json::to_string_pretty(record).map_err(|err| CoreError::InvalidEntry(err.to_string()))
    }

    async fn write_meta(&self, record: &CosRecord) -> CoreResult<()> {
        if record.label.trim().is_empty() {
            return Err(CoreError::InvalidEntry(format!(
                "CoS '{}' label must not be empty",
                record.cos_id
            )));
        }
        let json = self.serialize_meta(record)?;
        self.fs
            .write_bytes(&self.meta_path(), json.as_bytes())
            .await?;
        self.sync_scope_store(record).await
    }
}

/// Deterministic registry enumerating and managing all Chief of Staff instances under `<home>`:
/// Mesh CoS (`<home>/user-agent/`) plus every opt-in Project/Area CoS (`<home>/projects/<slug>/cos/`)
/// (`PR-01`, `PR-02`, `PR-08`).
pub struct CosRegistryStore<F: WorkspaceFs + ?Sized> {
    home_dir: String,
    fs: Arc<F>,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
}

impl<F: WorkspaceFs + ?Sized> Clone for CosRegistryStore<F> {
    fn clone(&self) -> Self {
        Self {
            home_dir: self.home_dir.clone(),
            fs: Arc::clone(&self.fs),
            clock: Arc::clone(&self.clock),
            rng: Arc::clone(&self.rng),
        }
    }
}

impl<F: WorkspaceFs + ?Sized> CosRegistryStore<F> {
    pub fn new(
        home_dir: impl Into<String>,
        fs: Arc<F>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        Self {
            home_dir: normalize_posix_path(&home_dir.into()),
            fs,
            clock,
            rng,
        }
    }

    pub fn home_dir(&self) -> &str {
        &self.home_dir
    }

    /// Return the store for the Mesh CoS (`"user-agent"`).
    pub fn mesh_cos(&self) -> CosInstanceStore<F> {
        CosInstanceStore::mesh(
            self.home_dir.clone(),
            Arc::clone(&self.fs),
            Arc::clone(&self.clock),
            Arc::clone(&self.rng),
        )
    }

    /// Return the store for a specific Project/Area CoS (`"cos.<slug>"`).
    pub fn project_cos(&self, slug: &ProjectSlug) -> CoreResult<CosInstanceStore<F>> {
        CosInstanceStore::for_project(
            self.home_dir.clone(),
            slug.clone(),
            Arc::clone(&self.fs),
            Arc::clone(&self.clock),
            Arc::clone(&self.rng),
        )
    }

    /// Resolve a [`ScopeId`] (`"user-agent"` or `"cos.<slug>"`) into its [`CosInstanceStore`],
    /// failing closed on any other scope identifier (`PR-08`).
    pub fn instance(&self, cos_id: &ScopeId) -> CoreResult<CosInstanceStore<F>> {
        validate_cos_scope_id(cos_id)?;
        if cos_id.as_str() == USER_AGENT_SCOPE_ID {
            return Ok(self.mesh_cos());
        }
        let slug = parse_project_cos_scope_id(cos_id).ok_or_else(|| {
            CoreError::InvalidEntry(format!("invalid project CoS scope_id '{cos_id}'"))
        })?;
        self.project_cos(&slug)
    }

    fn project_file_path(&self, slug: &ProjectSlug) -> String {
        join_posix_path(
            &join_posix_path(&join_posix_path(&self.home_dir, "projects"), slug.as_str()),
            "project.json",
        )
    }

    /// Look up one CoS record by `cos_id`.
    ///
    /// Ignores orphaned `<home>/projects/<slug>/cos/meta.json` whose owning
    /// `<home>/projects/<slug>/project.json` does not exist (prevents zombie CoS resurrection
    /// after `project.delete`).
    pub async fn get(&self, cos_id: &ScopeId) -> CoreResult<Option<CosRecord>> {
        let store = self.instance(cos_id)?;
        if let Some(slug) = store.project()
            && !self.fs.exists(&self.project_file_path(slug)).await?
        {
            return Ok(None);
        }
        store.status().await
    }

    /// List all persisted CoS instances in deterministic order: Mesh CoS (`"user-agent"`) first if
    /// initialized, followed by Project/Area CoS records sorted by `ProjectSlug` (`PR-01`).
    ///
    /// Ignores orphaned `<home>/projects/<slug>/cos/meta.json` directories whose
    /// `<home>/projects/<slug>/project.json` does not exist (prevents zombie CoS resurrection
    /// after `project.delete`).
    pub async fn list(&self) -> CoreResult<Vec<CosRecord>> {
        let mut out = Vec::new();
        if let Some(mesh) = self.mesh_cos().status().await? {
            out.push(mesh);
        }

        let projects_root = join_posix_path(&self.home_dir, "projects");
        if self.fs.exists(&projects_root).await? {
            let entries = match self.fs.list_dir(&projects_root).await {
                Ok(entries) => entries,
                Err(CoreError::NotFound(_)) => Vec::new(),
                Err(err) => return Err(err),
            };
            let mut by_slug: BTreeMap<ProjectSlug, CosRecord> = BTreeMap::new();
            for entry in entries {
                if validate_project_slug(&entry).is_err() {
                    continue;
                }
                let slug = ProjectSlug(entry);
                if !self.fs.exists(&self.project_file_path(&slug)).await? {
                    continue;
                }
                let store = self.project_cos(&slug)?;
                if !self.fs.exists(&store.meta_path()).await?
                    && !self.fs.exists(&store.pending_fence_path()).await?
                {
                    continue;
                }
                if let Some(record) = store.status().await? {
                    by_slug.insert(slug, record);
                }
            }
            out.extend(by_slug.into_values());
        }

        Ok(out)
    }

    /// Project all persisted CoS instances into lightweight [`CosSummary`] records.
    pub async fn list_summaries(&self) -> CoreResult<Vec<CosSummary>> {
        Ok(self.list().await?.iter().map(cos_to_summary).collect())
    }

    /// Enable (or losslessly re-enable) a Project/Area CoS for `project`, preserving any existing
    /// `session.jsonl` and `memory/MEMORY.md` when re-enabling a previously disabled CoS (`PR-02`).
    pub async fn enable_project_cos(
        &self,
        project: &ProjectRecord,
        server_id: impl Into<String>,
        model: ModelConfig,
        boundary: CosBoundaryPolicy,
        replication_scope: ReplicationScope,
    ) -> CoreResult<CosRecord> {
        let server_id = server_id.into();
        validate_server_id(&server_id)?;
        validate_sealed_replication_invariant(boundary, replication_scope)?;
        if boundary == CosBoundaryPolicy::Sealed && project.inherit_global_mcp == Some(true) {
            return Err(CoreError::InvalidEntry(format!(
                "cannot enable Sealed CoS for project '{}' while project.inherit_global_mcp is true",
                project.slug
            )));
        }
        let store = self.project_cos(&project.slug)?;
        if let Some(mut existing) = store.status().await? {
            let existing_server = match &existing.placement {
                UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
            };
            if existing_server != server_id.as_str() {
                return Err(CoreError::InvalidState(format!(
                    "CoS '{}' is already pinned to '{existing_server}' (epoch {}); migrate with an epoch fence instead of re-enabling on '{server_id}'",
                    existing.cos_id, existing.epoch
                )));
            }
            existing.enabled = true;
            existing.boundary = boundary;
            existing.replication_scope = replication_scope;
            existing.model = model;
            existing.updated_at_ms = self.clock.now_ms();
            store.write_meta(&existing).await?;
            return Ok(existing);
        }
        let label = format!("{} CoS", project.title);
        store
            .init_pinned_cos(label, server_id, model, boundary, replication_scope)
            .await
    }

    /// Disable a Project/Area CoS while preserving `session.jsonl` and `memory/MEMORY.md`
    /// losslessly on disk (`PR-02`).
    pub async fn disable_project_cos(&self, slug: &ProjectSlug) -> CoreResult<CosRecord> {
        self.project_cos(slug)?.set_enabled(false).await
    }
}

/// Zero-break wrapper over [`CosInstanceStore`] for the singleton Mesh User Agent
/// (`<home>/user-agent/meta.json`, `PR-02`, ADR 0014).
pub struct UserAgentStore<F: WorkspaceFs + ?Sized> {
    inner: CosInstanceStore<F>,
}

/// Alias emphasizing orchestration semantics alongside persistence.
pub type UserAgentManager<F = dyn WorkspaceFs> = UserAgentStore<F>;

impl<F: WorkspaceFs + ?Sized> Clone for UserAgentStore<F> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<F: WorkspaceFs + ?Sized> UserAgentStore<F> {
    pub fn new(
        home_dir: impl Into<String>,
        fs: Arc<F>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        Self {
            inner: CosInstanceStore::mesh(home_dir, fs, clock, rng),
        }
    }

    pub fn as_cos_store(&self) -> &CosInstanceStore<F> {
        &self.inner
    }

    pub fn user_agent_dir(&self) -> String {
        self.inner.cos_dir().to_owned()
    }

    pub fn meta_path(&self) -> String {
        self.inner.meta_path()
    }

    pub fn session_path(&self) -> String {
        self.inner.session_path()
    }

    pub fn backup_session_path(&self) -> String {
        self.inner.backup_session_path()
    }

    pub fn fence_path(&self) -> String {
        self.inner.fence_path()
    }

    pub fn pending_fence_path(&self) -> String {
        self.inner.pending_fence_path()
    }

    pub fn scope_store_path(&self) -> String {
        self.inner.scope_store_path()
    }

    pub async fn status(&self) -> CoreResult<Option<UserAgentRecord>> {
        Ok(self.inner.status().await?.map(|r| r.to_user_agent_record()))
    }

    pub async fn require_record(&self) -> CoreResult<UserAgentRecord> {
        Ok(self.inner.require_record().await?.to_user_agent_record())
    }

    pub async fn update_model(&self, model: ModelConfig) -> CoreResult<UserAgentRecord> {
        Ok(self.inner.update_model(model).await?.to_user_agent_record())
    }

    pub async fn reconcile_model_from_session(&self) -> CoreResult<Option<UserAgentRecord>> {
        Ok(self
            .inner
            .reconcile_model_from_session()
            .await?
            .map(|r| r.to_user_agent_record()))
    }

    pub async fn init_pinned(
        &self,
        server_id: impl Into<String>,
        model: ModelConfig,
    ) -> CoreResult<UserAgentRecord> {
        let rec = self
            .inner
            .init_pinned_cos(
                "Persistent User Agent",
                server_id,
                model,
                CosBoundaryPolicy::Standard,
                ReplicationScope::MeshWide,
            )
            .await?;
        Ok(rec.to_user_agent_record())
    }

    pub async fn assert_epoch(&self, expected_epoch: u64) -> CoreResult<UserAgentRecord> {
        Ok(self
            .inner
            .assert_epoch(expected_epoch)
            .await?
            .to_user_agent_record())
    }

    pub async fn write_fenced_epoch_transition(
        &self,
        expected_epoch: u64,
        next: UserAgentRecord,
    ) -> CoreResult<UserAgentRecord> {
        let current = self.inner.assert_epoch(expected_epoch).await?;
        let merged = CosRecord {
            session_id: next.session_id,
            placement: next.placement,
            epoch: next.epoch,
            home_dir: next.home_dir,
            model: next.model,
            created_at_ms: next.created_at_ms,
            updated_at_ms: next.updated_at_ms,
            ..current
        };
        let rec = self
            .inner
            .write_fenced_epoch_transition(expected_epoch, merged)
            .await?;
        Ok(rec.to_user_agent_record())
    }

    pub async fn migrate_home(
        &self,
        expected_epoch: u64,
        new_server_id: impl Into<String>,
    ) -> CoreResult<UserAgentRecord> {
        let rec = self
            .inner
            .migrate_home(expected_epoch, new_server_id)
            .await?;
        Ok(rec.to_user_agent_record())
    }

    pub async fn load_session_tree(&self) -> CoreResult<SessionTree> {
        self.inner.load_session_tree().await
    }

    pub async fn append_entry_fenced(
        &self,
        expected_epoch: u64,
        entry: SessionEntry,
    ) -> CoreResult<UserAgentRecord> {
        let rec = self
            .inner
            .append_entry_fenced(expected_epoch, entry)
            .await?;
        Ok(rec.to_user_agent_record())
    }

    pub async fn apply_epoch_fence(
        &mut self,
        notice: &EpochFenceNotice,
        local_peer: Option<&str>,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<UserAgentRecord> {
        let rec = self
            .inner
            .apply_epoch_fence(notice, local_peer, verifier)
            .await?;
        Ok(rec.to_user_agent_record())
    }

    pub async fn apply_epoch_fence_with_allowlist(
        &mut self,
        notice: &EpochFenceNotice,
        local_peer: Option<&str>,
        allowed_issuers: Option<&BTreeSet<String>>,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<UserAgentRecord> {
        let rec = self
            .inner
            .apply_epoch_fence_with_allowlist(notice, local_peer, allowed_issuers, verifier)
            .await?;
        Ok(rec.to_user_agent_record())
    }

    pub async fn assert_active_home_writer(&self, local_server_id: &str) -> CoreResult<()> {
        self.inner.assert_active_home_writer(local_server_id).await
    }

    pub async fn apply_backup_snapshot(
        &mut self,
        snapshot: &UserAgentBackupSnapshot,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<u64> {
        self.inner.apply_backup_snapshot(snapshot, verifier).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_system_prompt_uses_non_impersonating_delegated_provenance() {
        let record = UserAgentRecord {
            session_id: SessionId::from("sess-ua-1"),
            placement: UserAgentPlacement::Pinned {
                server_id: "home-server".to_owned(),
            },
            epoch: 1,
            home_dir: "/tmp/ua".to_owned(),
            model: ModelConfig::new("gemini-3.1-pro-preview"),
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        let prompt = build_user_agent_system_prompt(&record);
        assert!(prompt.contains("--from chief-of-staff --delegated-by user"));
        assert!(!prompt.contains("--from user"));
    }

    struct TestClock(std::sync::atomic::AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(10, std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct TestRng(std::sync::atomic::AtomicU64);
    impl RngSource for TestRng {
        fn next_u64(&self) -> u64 {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct TestSigner(String);
    impl SignatureSigner for TestSigner {
        fn public_key_hex(&self) -> String {
            self.0.clone()
        }
        fn sign(&self, payload: &[u8]) -> String {
            format!("sig-{}-{}", self.0, sha256_hex(payload))
        }
    }

    struct TestVerifier;
    impl SignatureVerifier for TestVerifier {
        fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
            signature_hex == format!("sig-{public_key_hex}-{}", sha256_hex(payload))
        }
    }

    #[derive(Default)]
    struct FaultInjectingFs {
        files: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
        fail_next_write_suffix: std::sync::Mutex<Option<String>>,
    }

    impl FaultInjectingFs {
        fn fail_next_write_ending_with(&self, suffix: &str) {
            *self.fail_next_write_suffix.lock().unwrap() = Some(suffix.to_owned());
        }
    }

    #[async_trait::async_trait]
    impl WorkspaceFs for FaultInjectingFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| CoreError::NotFound(path.to_owned()))
        }
        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            let bytes = self.read_bytes(path).await?;
            String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
        }
        async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
            let should_fail = {
                let mut slot = self.fail_next_write_suffix.lock().unwrap();
                if slot.as_deref().is_some_and(|suffix| path.ends_with(suffix)) {
                    *slot = None;
                    true
                } else {
                    false
                }
            };
            if should_fail {
                return Err(CoreError::Io(format!("injected write failure on '{path}'")));
            }
            self.files
                .lock()
                .unwrap()
                .insert(path.to_owned(), data.to_vec());
            Ok(())
        }
        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut guard = self.files.lock().unwrap();
            let entry = guard.entry(path.to_owned()).or_default();
            entry.extend_from_slice(line.as_bytes());
            entry.push(b'\n');
            Ok(())
        }
        async fn exists(&self, path: &str) -> CoreResult<bool> {
            let norm = normalize_posix_path(path);
            let prefix = format!("{norm}/");
            let guard = self.files.lock().unwrap();
            Ok(guard.contains_key(&norm) || guard.keys().any(|k| k.starts_with(&prefix)))
        }
        async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
            let norm = normalize_posix_path(path);
            let prefix = format!("{norm}/");
            let guard = self.files.lock().unwrap();
            let mut names = BTreeSet::new();
            for key in guard.keys() {
                if let Some(rest) = key.strip_prefix(&prefix)
                    && let Some(first) = rest.split('/').next()
                    && !first.is_empty()
                {
                    names.insert(first.to_owned());
                }
            }
            Ok(names.into_iter().collect())
        }
        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.files
                .lock()
                .unwrap()
                .remove(path)
                .map(|_| ())
                .ok_or_else(|| CoreError::NotFound(path.to_owned()))
        }
    }

    fn hex_peer(byte_char: char) -> String {
        std::iter::repeat_n(byte_char, 64).collect()
    }

    fn make_store(fs: Arc<FaultInjectingFs>) -> UserAgentStore<FaultInjectingFs> {
        UserAgentStore::new(
            "/home/test/.epsilon",
            fs,
            Arc::new(TestClock(std::sync::atomic::AtomicU64::new(1_000))),
            Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1))),
        )
    }

    #[test]
    fn epoch_fence_fails_closed_for_non_64_hex_server_id_when_allowlist_is_none() {
        futures::executor::block_on(async {
            let fs = Arc::new(FaultInjectingFs::default());
            let mut store = make_store(Arc::clone(&fs));
            let rec = store
                .init_pinned("home-label-1", ModelConfig::new("gemini-3.1-pro-preview"))
                .await
                .expect("init with label server_id");

            let peer_b = hex_peer('b');
            let rogue_key = hex_peer('f');
            let rogue_signer = TestSigner(rogue_key);
            let rogue_notice = sign_epoch_fence(
                rec.session_id.clone(),
                PeerId::from(peer_b.as_str()),
                2,
                1,
                2_000,
                &rogue_signer,
            )
            .expect("sign rogue notice");

            // allowed_issuers == None with non-64-hex pinned home MUST fail closed for rogue key.
            let err = store
                .apply_epoch_fence_with_allowlist(&rogue_notice, Some(&peer_b), None, &TestVerifier)
                .await
                .expect_err("rogue issuer must be rejected when server_id is non-64-hex");
            assert!(err.to_string().contains("explicit allowlist"), "err={err}");
            assert_eq!(store.status().await.unwrap().unwrap().epoch, 1);

            // Even when issuer matches local_peer, non-64-hex server_id without allowlist fails closed.
            let local_signer = TestSigner(peer_b.clone());
            let local_notice = sign_epoch_fence(
                rec.session_id.clone(),
                PeerId::from(peer_b.as_str()),
                2,
                1,
                2_100,
                &local_signer,
            )
            .expect("sign local notice");
            store
                .apply_epoch_fence_with_allowlist(&local_notice, Some(&peer_b), None, &TestVerifier)
                .await
                .expect_err("non-64-hex server_id requires explicit allowlist");
            assert_eq!(store.status().await.unwrap().unwrap().epoch, 1);

            // Empty explicit allowlist also fails closed.
            let empty = BTreeSet::new();
            store
                .apply_epoch_fence_with_allowlist(
                    &local_notice,
                    Some(&peer_b),
                    Some(&empty),
                    &TestVerifier,
                )
                .await
                .expect_err("empty allowlist must fail closed");

            // Explicit allowlist containing unauthorized key fails closed.
            let mut other_allowlist = BTreeSet::new();
            other_allowlist.insert(hex_peer('c'));
            store
                .apply_epoch_fence_with_allowlist(
                    &local_notice,
                    Some(&peer_b),
                    Some(&other_allowlist),
                    &TestVerifier,
                )
                .await
                .expect_err("issuer outside allowlist must fail closed");

            // Explicit allowlist containing issuer key succeeds even when previous home was a label.
            let mut allowlist = BTreeSet::new();
            allowlist.insert(peer_b.clone());
            let updated = store
                .apply_epoch_fence_with_allowlist(
                    &local_notice,
                    Some(&peer_b),
                    Some(&allowlist),
                    &TestVerifier,
                )
                .await
                .expect("explicit allowlist authorizes migration from label server_id");
            assert_eq!(updated.epoch, 2);
            assert_eq!(
                updated.placement,
                UserAgentPlacement::Pinned { server_id: peer_b }
            );
        });
    }

    #[test]
    fn epoch_fence_with_none_allowlist_enforces_64_hex_home_or_local_key() {
        futures::executor::block_on(async {
            let fs = Arc::new(FaultInjectingFs::default());
            let mut store = make_store(Arc::clone(&fs));
            let peer_a = hex_peer('a');
            let peer_b = hex_peer('b');
            let peer_c = hex_peer('c');
            let rogue = hex_peer('e');

            let rec = store
                .init_pinned(peer_a.clone(), ModelConfig::new("gemini-3.1-pro-preview"))
                .await
                .expect("init with 64-hex peer_a");

            // Unrelated 64-hex rogue key fails closed.
            let rogue_notice = sign_epoch_fence(
                rec.session_id.clone(),
                PeerId::from(peer_b.as_str()),
                2,
                1,
                2_000,
                &TestSigner(rogue),
            )
            .expect("sign rogue");
            store
                .apply_epoch_fence(&rogue_notice, Some(&peer_b), &TestVerifier)
                .await
                .expect_err("rogue key must be rejected");

            // Current pinned 64-hex home key succeeds with allowlist == None.
            let home_notice = sign_epoch_fence(
                rec.session_id.clone(),
                PeerId::from(peer_b.as_str()),
                2,
                1,
                2_100,
                &TestSigner(peer_a),
            )
            .expect("sign from pinned home");
            let rec2 = store
                .apply_epoch_fence(&home_notice, Some(&peer_b), &TestVerifier)
                .await
                .expect("pinned home key authorized");
            assert_eq!(rec2.epoch, 2);

            // Local 64-hex peer key succeeds with allowlist == None.
            let local_notice = sign_epoch_fence(
                rec.session_id.clone(),
                PeerId::from(peer_c.as_str()),
                3,
                2,
                2_200,
                &TestSigner(peer_c.clone()),
            )
            .expect("sign from local peer");
            let rec3 = store
                .apply_epoch_fence(&local_notice, Some(&peer_c), &TestVerifier)
                .await
                .expect("local peer key authorized");
            assert_eq!(rec3.epoch, 3);
        });
    }

    #[test]
    fn epoch_fence_persistence_is_atomic_and_crash_recoverable_across_all_failure_points() {
        futures::executor::block_on(async {
            let fs = Arc::new(FaultInjectingFs::default());
            let mut store = make_store(Arc::clone(&fs));
            let peer_a = hex_peer('a');
            let peer_b = hex_peer('b');
            let signer_a = TestSigner(peer_a.clone());

            let rec = store
                .init_pinned(peer_a.clone(), ModelConfig::new("gemini-3.1-pro-preview"))
                .await
                .expect("init pinned");
            let orig_session = fs
                .read_to_string(&store.session_path())
                .await
                .expect("read orig session");
            let orig_tree = SessionTree::from_jsonl(&orig_session).expect("parse orig");
            let root_id = orig_tree.head_id().cloned().expect("root id");

            // Seed a valid backup.jsonl with an extra UserMessage entry to be promoted on B.
            let mut backup_tree = orig_tree.clone();
            backup_tree
                .append(SessionEntry {
                    id: EntryId::from("ent-promoted"),
                    parent_id: Some(root_id),
                    ts_ms: 1_500,
                    kind: EntryKind::UserMessage {
                        text: "promoted history".to_owned(),
                        mode: epsilon_proto::PromptMode::Normal,

                        from: None,
                        delegated_by: None,
                    },
                    idempotency_key: None,
                })
                .expect("append backup entry");
            let backup_jsonl = backup_tree.to_jsonl().expect("serialize backup");
            fs.write_bytes(&store.backup_session_path(), backup_jsonl.as_bytes())
                .await
                .expect("seed backup.jsonl");

            let fence_2 = sign_epoch_fence(
                rec.session_id.clone(),
                PeerId::from(peer_b.as_str()),
                2,
                1,
                2_000,
                &signer_a,
            )
            .expect("sign fence 2");

            // 1. Failure on `meta.json` commit: `session.jsonl` MUST NOT be overwritten, `meta.json`
            //    remains at epoch 1, and `fence-pending.json` is cleaned up.
            fs.fail_next_write_ending_with("meta.json");
            store
                .apply_epoch_fence(&fence_2, Some(&peer_b), &TestVerifier)
                .await
                .expect_err("injected meta.json failure");
            assert_eq!(
                fs.read_to_string(&store.session_path()).await.unwrap(),
                orig_session,
                "session.jsonl must remain untouched when meta.json write fails"
            );
            assert!(!fs.exists(&store.pending_fence_path()).await.unwrap());
            assert_eq!(store.status().await.unwrap().unwrap().epoch, 1);

            // 2. Simulated crash AFTER staging `fence-pending.json` BEFORE `meta.json` commit:
            //    next `status()` cleans up uncommitted staging record without mutating session.jsonl.
            let uncommitted = PendingEpochFenceCommit {
                session_id: rec.session_id.clone(),
                epoch: 2,
                notice: fence_2.clone(),
                promoted_session_jsonl: Some(backup_jsonl.clone()),
                promoted_memory_markdown: None,
                clear_memory_on_promote: false,
            };
            fs.write_bytes(
                &store.pending_fence_path(),
                serde_json::to_string(&uncommitted).unwrap().as_bytes(),
            )
            .await
            .unwrap();
            assert_eq!(store.status().await.unwrap().unwrap().epoch, 1);
            assert!(!fs.exists(&store.pending_fence_path()).await.unwrap());
            assert_eq!(
                fs.read_to_string(&store.session_path()).await.unwrap(),
                orig_session
            );

            // 3. Failure / simulated crash AFTER `meta.json` commit BEFORE `session.jsonl` write:
            //    `meta.json` is at epoch 2, `fence-pending.json` remains, and the very next
            //    `load_session_tree()` reconciles and promotes `session.jsonl` + writes `fence.json`!
            fs.fail_next_write_ending_with("session.jsonl");
            store
                .apply_epoch_fence(&fence_2, Some(&peer_b), &TestVerifier)
                .await
                .expect_err("injected post-commit session.jsonl failure");
            assert!(fs.exists(&store.pending_fence_path()).await.unwrap());
            let reconciled_tree = store
                .load_session_tree()
                .await
                .expect("load_session_tree reconciles pending fence");
            assert_eq!(
                reconciled_tree.head_id(),
                Some(&EntryId::from("ent-promoted"))
            );
            assert_eq!(store.status().await.unwrap().unwrap().epoch, 2);
            assert!(fs.exists(&store.fence_path()).await.unwrap());
            assert!(!fs.exists(&store.pending_fence_path()).await.unwrap());

            // 4. Power-loss resurrection of `fence-pending.json` AFTER `fence.json` is already
            //    persisted and newer post-migration entries have been appended to `session.jsonl`
            //    MUST NOT overwrite `session.jsonl` (only remove `fence-pending.json`).
            let post_migration_entry = SessionEntry {
                id: EntryId::from("ent-post-migration"),
                parent_id: Some(EntryId::from("ent-promoted")),
                ts_ms: 4_500,
                kind: EntryKind::UserMessage {
                    text: "brand new post-migration turn".to_owned(),
                    mode: epsilon_proto::PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            };
            let post_line = serde_json::to_string(&post_migration_entry).unwrap();
            fs.append_line(&store.session_path(), &post_line)
                .await
                .unwrap();
            let resurrected = PendingEpochFenceCommit {
                session_id: rec.session_id.clone(),
                epoch: 2,
                notice: fence_2.clone(),
                promoted_session_jsonl: Some(backup_jsonl.clone()),
                promoted_memory_markdown: None,
                clear_memory_on_promote: false,
            };
            fs.write_bytes(
                &store.pending_fence_path(),
                serde_json::to_string(&resurrected).unwrap().as_bytes(),
            )
            .await
            .unwrap();
            let post_tree = store
                .load_session_tree()
                .await
                .expect("reconcile must preserve post-migration entries");
            assert_eq!(
                post_tree.head_id(),
                Some(&EntryId::from("ent-post-migration")),
                "resurrected fence-pending.json must NEVER wipe post-migration session.jsonl"
            );
            assert!(!fs.exists(&store.pending_fence_path()).await.unwrap());

            // 5. Corrupt `fence-pending.json` fails closed.
            fs.write_bytes(&store.pending_fence_path(), b"{not-valid-json")
                .await
                .unwrap();
            let err = store
                .status()
                .await
                .expect_err("corrupt fence-pending.json must fail closed");
            assert!(
                err.to_string().contains("corrupt pending epoch fence"),
                "err={err}"
            );
        });
    }

    #[test]
    fn user_agent_workspace_context_handles_zero_and_registered_projects_deterministically() {
        let record = UserAgentRecord {
            session_id: SessionId::from("sess-ua-ctx"),
            placement: UserAgentPlacement::Pinned {
                server_id: "home-server".to_owned(),
            },
            epoch: 1,
            home_dir: "/tmp/ua".to_owned(),
            model: ModelConfig::new("gpt-5"),
            created_at_ms: 100,
            updated_at_ms: 100,
        };

        // 0 registered projects -> explicit Day-1 onboarding guidance with real CLI commands.
        let zero_prompt = build_user_agent_system_prompt_with_projects(&record, &[]);
        assert!(zero_prompt.contains("# Chief of Staff Meta-Agent"));
        assert!(zero_prompt.contains("Registered projects: **0**"));
        assert!(zero_prompt.contains("epsilon project add <path>"));
        assert!(zero_prompt.contains("epsilon init"));
        assert!(zero_prompt.contains("epsilon setup"));
        assert!(zero_prompt.contains("epsilon doctor"));
        assert!(zero_prompt.contains("Never invent or improvise nonexistent"));

        // Non-empty projects -> deterministic sorted output by slug.
        let proj_b = ProjectRecord {
            slug: epsilon_proto::ProjectSlug::parse("zeta-service").unwrap(),
            title: "Zeta".to_owned(),
            repo_path: "/srv/zeta".to_owned(),
            kind: ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: Some(ModelConfig::new("gpt-5")),
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        };
        let proj_a = ProjectRecord {
            slug: epsilon_proto::ProjectSlug::parse("alpha-core").unwrap(),
            title: "Alpha".to_owned(),
            repo_path: "/srv/alpha".to_owned(),
            kind: ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 2,
            updated_at_ms: 2,
        };
        let prompt_1 = build_user_agent_system_prompt_with_projects(
            &record,
            &[proj_b.clone(), proj_a.clone()],
        );
        let prompt_2 = build_user_agent_system_prompt_with_projects(&record, &[proj_a, proj_b]);
        assert_eq!(
            prompt_1, prompt_2,
            "project summary ordering must be deterministic"
        );
        assert!(prompt_1.contains("Registered projects: **2**"));
        let idx_alpha = prompt_1
            .find("`alpha-core` — `/srv/alpha`")
            .expect("alpha listed");
        let idx_zeta = prompt_1
            .find("`zeta-service` — `/srv/zeta` (default model: `gpt-5`)")
            .expect("zeta listed");
        assert!(idx_alpha < idx_zeta);
    }

    #[test]
    fn cos_system_prompt_excludes_sealed_projects_isolates_project_cos_and_injects_memory_and_owner_context()
     {
        let fs = Arc::new(FaultInjectingFs::default());
        let registry = CosRegistryStore::new(
            "/home/sim/.epsilon",
            fs.clone(),
            Arc::new(TestClock(std::sync::atomic::AtomicU64::new(1_000))),
            Arc::new(TestRng(std::sync::atomic::AtomicU64::new(100))),
        );

        let proj_standard = ProjectRecord {
            slug: ProjectSlug::parse("lovable").unwrap(),
            title: "Lovable".to_owned(),
            repo_path: "/srv/lovable".to_owned(),
            kind: ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: Some(ModelConfig::new("gemini-4-neon")),
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: Some(true),
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: Some(epsilon_proto::ProjectCosConfig {
                enabled: true,
                boundary: CosBoundaryPolicy::Standard,
                replication_scope: ReplicationScope::MeshWide,
                pinned_node: Some(PeerId::from("orcrist")),
                model: None,
                schedule_model: None,
            }),
            created_at_ms: 10,
            updated_at_ms: 10,
        };
        let proj_sealed = ProjectRecord {
            slug: ProjectSlug::parse("finances").unwrap(),
            title: "Secret Finances".to_owned(),
            repo_path: "/home/sim/.epsilon/projects/finances/workspace".to_owned(),
            kind: ProjectKind::Area,
            area_uuid: Some("11111111-2222-4333-8444-555555555555".to_owned()),
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: Some(false),
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: Some(epsilon_proto::ProjectCosConfig {
                enabled: true,
                boundary: CosBoundaryPolicy::Sealed,
                replication_scope: ReplicationScope::OwnerDevicesOnly,
                pinned_node: Some(PeerId::from("local")),
                model: None,
                schedule_model: None,
            }),
            created_at_ms: 20,
            updated_at_ms: 20,
        };

        futures::executor::block_on(async {
            let mesh_store = registry.mesh_cos();
            mesh_store
                .init_pinned_cos(
                    "Chief of Staff",
                    "local",
                    ModelConfig::new("gemini-4-neon"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .expect("init mesh cos");
            fs.write_bytes(
                &mesh_store.memory_path(),
                b"- Mesh CoS priority: keep builds green",
            )
            .await
            .unwrap();
            let oversized_owner_ctx = format!("Timezone: Europe/Stockholm\n{}", "A".repeat(4096));
            fs.write_bytes(
                "/home/sim/.epsilon/owner-context.md",
                oversized_owner_ctx.as_bytes(),
            )
            .await
            .unwrap();

            let all_projects = vec![proj_standard.clone(), proj_sealed.clone()];
            let mesh_prompt = mesh_store
                .build_live_system_prompt(&all_projects)
                .await
                .expect("mesh prompt");
            assert!(mesh_prompt.contains("`lovable`"));
            assert!(mesh_prompt.contains("Project CoS: `cos.lovable`"));
            assert!(
                !mesh_prompt.contains("finances") && !mesh_prompt.contains("Secret Finances"),
                "Sealed project must NEVER appear in Mesh CoS system prompt"
            );
            assert!(mesh_prompt.contains("Mesh CoS priority: keep builds green"));
            assert!(mesh_prompt.contains("Timezone: Europe/Stockholm"));
            assert!(mesh_prompt.contains("owner-context.md truncated at 2048 bytes"));

            // When ALL registered projects are Sealed, Mesh CoS sees 0 projects (never leaks count).
            let sealed_only_prompt = mesh_store
                .build_live_system_prompt(std::slice::from_ref(&proj_sealed))
                .await
                .expect("sealed-only mesh prompt");
            assert!(sealed_only_prompt.contains("Registered projects: **0**"));
            assert!(!sealed_only_prompt.contains("finances"));

            // Project CoS gets ONLY its own project metadata + builtin:project-cos + its own MEMORY.md.
            registry
                .enable_project_cos(
                    &proj_standard,
                    "orcrist",
                    ModelConfig::new("gemini-4-neon"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .expect("enable lovable cos");
            let lovable_store = registry.project_cos(&proj_standard.slug).unwrap();
            fs.write_bytes(
                &lovable_store.memory_path(),
                b"- Lovable CoS note: SuperFS Phase A1 complete",
            )
            .await
            .unwrap();
            let lovable_prompt = lovable_store
                .build_live_system_prompt(&all_projects)
                .await
                .expect("lovable prompt");
            assert!(lovable_prompt.contains("cos/lovable"));
            assert!(lovable_prompt.contains("# Project / Area Chief of Staff Meta-Agent"));
            assert!(lovable_prompt.contains("Lovable CoS note: SuperFS Phase A1 complete"));
            assert!(lovable_prompt.contains("Timezone: Europe/Stockholm"));
            assert!(
                !lovable_prompt.contains("finances")
                    && !lovable_prompt.contains("Mesh CoS priority"),
                "Project CoS must never receive sibling projects or Mesh CoS memory"
            );
        });
    }

    #[test]
    fn cos_registry_v2_fence_backup_memory_migration_anti_replay_and_crash_recovery() {
        let fs_a = Arc::new(FaultInjectingFs::default());
        let fs_b = Arc::new(FaultInjectingFs::default());
        let peer_a = "a".repeat(64);
        let peer_b = "b".repeat(64);
        let signer_a = TestSigner(peer_a.clone());

        let reg_a = CosRegistryStore::new(
            "/home/a/.epsilon",
            fs_a.clone(),
            Arc::new(TestClock(std::sync::atomic::AtomicU64::new(1_000))),
            Arc::new(TestRng(std::sync::atomic::AtomicU64::new(10))),
        );
        let reg_b = CosRegistryStore::new(
            "/home/b/.epsilon",
            fs_b.clone(),
            Arc::new(TestClock(std::sync::atomic::AtomicU64::new(2_000))),
            Arc::new(TestRng(std::sync::atomic::AtomicU64::new(20))),
        );

        let proj_alpha = ProjectRecord {
            slug: ProjectSlug::parse("alpha").unwrap(),
            title: "Alpha".to_owned(),
            repo_path: "/srv/alpha".to_owned(),
            kind: ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: Some(true),
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        let proj_beta = ProjectRecord {
            slug: ProjectSlug::parse("beta").unwrap(),
            title: "Beta".to_owned(),
            repo_path: "/srv/beta".to_owned(),
            kind: ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: Some(true),
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 100,
            updated_at_ms: 100,
        };

        futures::executor::block_on(async {
            // Persist owning project.json records so CosRegistryStore::list() sees live projects.
            for proj in [&proj_alpha, &proj_beta] {
                let pdir = format!("/home/a/.epsilon/projects/{}", proj.slug);
                fs_a.create_dir_all(&pdir).await.unwrap();
                fs_a.write_bytes(
                    &format!("{pdir}/project.json"),
                    serde_json::to_string(proj).unwrap().as_bytes(),
                )
                .await
                .unwrap();
            }

            // Enable Mesh CoS + beta + alpha on A; verify deterministic list order (Mesh first, then sorted slug).
            reg_a
                .mesh_cos()
                .init_pinned_cos(
                    "Chief of Staff",
                    peer_a.clone(),
                    ModelConfig::new("gpt-5"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .unwrap();
            let rec_beta = reg_a
                .enable_project_cos(
                    &proj_beta,
                    peer_a.clone(),
                    ModelConfig::new("gpt-5"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .unwrap();
            let rec_alpha = reg_a
                .enable_project_cos(
                    &proj_alpha,
                    peer_a.clone(),
                    ModelConfig::new("gpt-5"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .unwrap();

            let listed = reg_a.list().await.unwrap();
            let listed_ids: Vec<&str> = listed.iter().map(|r| r.cos_id.as_str()).collect();
            assert_eq!(listed_ids, vec!["user-agent", "cos.alpha", "cos.beta"]);
            assert_eq!(reg_a.list_summaries().await.unwrap().len(), 3);

            // Write durable MEMORY.md for cos.alpha and verify disable/re-enable preserves it losslessly.
            let alpha_a = reg_a.project_cos(&proj_alpha.slug).unwrap();
            let memory_content = "# Alpha Durable Memory\n- Ship v2 backup with MEMORY.md\n";
            fs_a.write_bytes(&alpha_a.memory_path(), memory_content.as_bytes())
                .await
                .unwrap();
            let disabled = reg_a.disable_project_cos(&proj_alpha.slug).await.unwrap();
            assert!(!disabled.enabled);
            assert_eq!(
                alpha_a.read_raw_memory_markdown().await.unwrap().as_deref(),
                Some(memory_content)
            );
            let reenabled = reg_a
                .enable_project_cos(
                    &proj_alpha,
                    peer_a.clone(),
                    ModelConfig::new("gpt-5"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .unwrap();
            assert!(reenabled.enabled);
            assert_eq!(reenabled.session_id, rec_alpha.session_id);

            // Export v2 backup snapshot containing BOTH session.jsonl and memory/MEMORY.md.
            let snap = alpha_a
                .export_backup_snapshot(PeerId::from(peer_a.clone()), &signer_a)
                .await
                .expect("export v2 snapshot");
            assert_eq!(snap.cos_id, Some(ScopeId::from("cos.alpha")));
            assert_eq!(snap.memory_markdown.as_deref(), Some(memory_content));
            assert!(snap.memory_sha256_hex.is_some());

            // Tampering memory_markdown or stripping digest fails verification fail-closed.
            let mut tampered_mem = snap.clone();
            tampered_mem.memory_markdown = Some("TAMPERED".to_owned());
            assert!(verify_backup_snapshot(&tampered_mem, &TestVerifier).is_err());
            let mut stripped_digest = snap.clone();
            stripped_digest.memory_sha256_hex = None;
            assert!(verify_backup_snapshot(&stripped_digest, &TestVerifier).is_err());

            // Cross-CoS anti-replay: snapshot for cos.alpha MUST be rejected on cos.beta and Mesh CoS!
            let mut beta_b = reg_b.project_cos(&proj_beta.slug).unwrap();
            assert!(
                beta_b
                    .apply_backup_snapshot(&snap, &TestVerifier)
                    .await
                    .is_err()
            );
            let mut mesh_b = reg_b.mesh_cos();
            assert!(
                mesh_b
                    .apply_backup_snapshot(&snap, &TestVerifier)
                    .await
                    .is_err()
            );

            // Standby B applies cos.alpha backup snapshot cleanly (stages backup.jsonl + backup-memory.md).
            let mut alpha_b = reg_b.project_cos(&proj_alpha.slug).unwrap();
            alpha_b
                .apply_backup_snapshot(&snap, &TestVerifier)
                .await
                .expect("standby B applies v2 snapshot");

            // Sign v2 EpochFenceNotice for cos.alpha -> peer_b at epoch 2.
            let fence_alpha = sign_cos_epoch_fence(
                ScopeId::from("cos.alpha"),
                rec_alpha.session_id.clone(),
                PeerId::from(peer_b.clone()),
                2,
                1,
                2_500,
                &signer_a,
            )
            .expect("sign v2 fence");
            assert_eq!(fence_alpha.cos_id, Some(ScopeId::from("cos.alpha")));

            // Cross-CoS fence replay MUST fail closed on cos.beta and on Mesh CoS!
            let mut beta_a = reg_a.project_cos(&proj_beta.slug).unwrap();
            assert!(
                beta_a
                    .apply_epoch_fence(&fence_alpha, Some(&peer_b), &TestVerifier)
                    .await
                    .is_err()
            );
            let v1_mesh_fence = sign_epoch_fence(
                rec_beta.session_id.clone(),
                PeerId::from(peer_b.clone()),
                2,
                1,
                2_500,
                &signer_a,
            )
            .unwrap();
            assert!(
                beta_a
                    .apply_epoch_fence(&v1_mesh_fence, Some(&peer_b), &TestVerifier)
                    .await
                    .is_err(),
                "v1 Mesh fence MUST NOT apply to Project CoS"
            );

            // Crash-recovery test on Standby B: fail MEMORY.md write AFTER meta.json commits!
            fs_b.fail_next_write_ending_with("MEMORY.md");
            alpha_b
                .apply_epoch_fence(&fence_alpha, Some(&peer_b), &TestVerifier)
                .await
                .expect_err("injected MEMORY.md crash");
            assert!(fs_b.exists(&alpha_b.pending_fence_path()).await.unwrap());

            // Next status() reconciles fence-pending.json and promotes BOTH session.jsonl and MEMORY.md!
            let recovered = alpha_b
                .status()
                .await
                .expect("reconcile status")
                .expect("present");
            assert_eq!(recovered.epoch, 2);
            assert!(!fs_b.exists(&alpha_b.pending_fence_path()).await.unwrap());
            assert!(fs_b.exists(&alpha_b.fence_path()).await.unwrap());
            assert_eq!(
                alpha_b.read_raw_memory_markdown().await.unwrap().as_deref(),
                Some(memory_content),
                "MEMORY.md must be promoted losslessly after post-commit crash recovery"
            );
            assert_eq!(
                alpha_b
                    .load_session_tree()
                    .await
                    .expect("promoted session tree")
                    .root_meta()
                    .expect("root meta")
                    .session_id,
                rec_alpha.session_id
            );

            // Sealed CoS with MeshWide rejected fail-closed in registry.
            assert!(
                reg_a
                    .enable_project_cos(
                        &proj_beta,
                        peer_a.clone(),
                        ModelConfig::new("gpt-5"),
                        CosBoundaryPolicy::Sealed,
                        ReplicationScope::MeshWide,
                    )
                    .await
                    .is_err()
            );

            // Sealed CoS rejected fail-closed when project.inherit_global_mcp == Some(true).
            assert!(
                reg_a
                    .enable_project_cos(
                        &proj_beta,
                        peer_a.clone(),
                        ModelConfig::new("gpt-5"),
                        CosBoundaryPolicy::Sealed,
                        ReplicationScope::OwnerDevicesOnly,
                    )
                    .await
                    .is_err(),
                "Sealed CoS must fail closed when project.inherit_global_mcp == Some(true)"
            );

            // Re-enabling an existing CoS with a mismatched server_id fails closed instead of silently ignoring it.
            assert!(
                reg_a
                    .enable_project_cos(
                        &proj_alpha,
                        peer_b.clone(),
                        ModelConfig::new("gpt-5"),
                        CosBoundaryPolicy::Standard,
                        ReplicationScope::MeshWide,
                    )
                    .await
                    .is_err(),
                "re-enable with mismatched server_id must fail closed"
            );

            // Cold-start `apply_backup_snapshot` on a Project CoS defaults fail-closed to Sealed + OwnerDevicesOnly.
            assert_eq!(recovered.boundary, CosBoundaryPolicy::Sealed);
            assert_eq!(
                recovered.replication_scope,
                ReplicationScope::OwnerDevicesOnly
            );

            // Mesh CoS `set_enabled(false)` persists honestly across reload AND remains PR-02 compatible with UserAgentRecord.
            let mesh_a = reg_a.mesh_cos();
            let mesh_disabled = mesh_a.set_enabled(false).await.unwrap();
            assert!(!mesh_disabled.enabled);
            let mesh_reloaded = mesh_a.status().await.unwrap().unwrap();
            assert!(!mesh_reloaded.enabled);
            let mesh_raw = fs_a.read_to_string(&mesh_a.meta_path()).await.unwrap();
            let legacy_ua: UserAgentRecord =
                serde_json::from_str(&mesh_raw).expect("PR-02 legacy UserAgentRecord decode");
            assert_eq!(legacy_ua.session_id, mesh_reloaded.session_id);

            // Crash-recovery of ScopeStore sync: fail `scopes/store.json` write AFTER `fence.json` writes,
            // verify `fence-pending.json` remains and next `status()` reconciles ScopeStore to the new epoch!
            let signer_b = TestSigner(peer_b.clone());
            let fence_3 = sign_cos_epoch_fence(
                ScopeId::from("cos.alpha"),
                rec_alpha.session_id.clone(),
                PeerId::from(peer_a.clone()),
                3,
                2,
                3_500,
                &signer_b,
            )
            .unwrap();
            // Ping-pong migration back to A after deleting MEMORY.md on B: stale MEMORY.md on A MUST be cleared!
            fs_b.remove_file(&alpha_b.memory_path()).await.unwrap();
            let snap_b_no_mem = alpha_b
                .export_backup_snapshot(PeerId::from(peer_b.clone()), &signer_b)
                .await
                .unwrap();
            assert!(snap_b_no_mem.memory_markdown.is_none());

            let mut alpha_a_mut = reg_a.project_cos(&proj_alpha.slug).unwrap();
            // First advance A's fence to epoch 2 (so A knows B is active home at epoch 2), then apply B's no-mem backup!
            alpha_a_mut
                .apply_epoch_fence(&fence_alpha, Some(&peer_a), &TestVerifier)
                .await
                .unwrap();
            alpha_a_mut
                .apply_backup_snapshot_with_policy(
                    &snap_b_no_mem,
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                    &TestVerifier,
                )
                .await
                .unwrap();

            // Inject write failure on `store.json` during A's takeover at epoch 3.
            fs_a.fail_next_write_ending_with("store.json");
            let mut allow_b = BTreeSet::new();
            allow_b.insert(peer_b.clone());
            alpha_a_mut
                .apply_epoch_fence_with_allowlist(
                    &fence_3,
                    Some(&peer_a),
                    Some(&allow_b),
                    &TestVerifier,
                )
                .await
                .expect_err("injected ScopeStore write failure");
            assert!(
                fs_a.exists(&alpha_a_mut.pending_fence_path())
                    .await
                    .unwrap(),
                "fence-pending.json must remain until ScopeStore sync succeeds"
            );
            let reconciled_a = alpha_a_mut.status().await.unwrap().unwrap();
            assert_eq!(reconciled_a.epoch, 3);
            assert!(
                !fs_a
                    .exists(&alpha_a_mut.pending_fence_path())
                    .await
                    .unwrap()
            );
            assert_eq!(
                alpha_a_mut.read_raw_memory_markdown().await.unwrap(),
                None,
                "stale epoch-1 MEMORY.md on A must be cleared when ping-pong backup has no MEMORY.md"
            );
            let synced_scopes = ScopeStore::load(fs_a.as_ref(), &alpha_a_mut.scope_store_path())
                .await
                .unwrap();
            assert_eq!(
                synced_scopes.get_agent("cos/alpha").and_then(|a| a.epoch),
                Some(3),
                "reconcile_pending_fence must sync ScopeStore to epoch 3"
            );

            // sign_cos_backup_snapshot(Some("user-agent"), ..., None, ...) normalizes to exact v1 wire/bytes.
            let mesh_tree = mesh_a.load_session_tree().await.unwrap();
            let mesh_entries: Vec<SessionEntry> = mesh_tree
                .entry_ids()
                .iter()
                .filter_map(|id| mesh_tree.get(id).cloned())
                .collect();
            let mesh_v1_snap = sign_cos_backup_snapshot(
                Some(ScopeId::from(USER_AGENT_SCOPE_ID)),
                mesh_reloaded.session_id.clone(),
                PeerId::from(peer_a.clone()),
                1,
                mesh_entries,
                None,
                4_000,
                &signer_a,
            )
            .unwrap();
            assert_eq!(mesh_v1_snap.cos_id, None);
            assert!(
                mesh_v1_snap
                    .canonical_bytes()
                    .starts_with(b"epsilon.user_agent.backup_snapshot.v1\0")
            );
            verify_backup_snapshot(&mesh_v1_snap, &TestVerifier).unwrap();

            // Tampered Mesh CoS meta.json with corrupt CosRecord field MUST fail closed (no silent legacy fallback).
            let tampered_meta = serde_json::json!({
                "cos_id": "user-agent",
                "label": "Chief of Staff",
                "boundary": "bogus_policy",
                "session_id": mesh_reloaded.session_id,
                "placement": { "kind": "pinned", "server_id": peer_a },
                "epoch": 1,
                "home_dir": mesh_a.cos_dir(),
                "model": ModelConfig::new("gpt-5"),
                "created_at_ms": 1,
                "updated_at_ms": 1
            });
            fs_a.write_bytes(
                &mesh_a.meta_path(),
                serde_json::to_string(&tampered_meta).unwrap().as_bytes(),
            )
            .await
            .unwrap();
            assert!(
                mesh_a.status().await.is_err(),
                "corrupt CosRecord field in Mesh CoS meta.json must fail closed without falling back to UserAgentRecord"
            );

            // Cold-start standby receiving a backup snapshot with whitespace-only title falls back cleanly to default label.
            let fs_cold = Arc::new(FaultInjectingFs::default());
            let mut cold_gamma = CosInstanceStore::for_project(
                "/home/cold/.epsilon",
                ProjectSlug::parse("gamma").unwrap(),
                fs_cold.clone(),
                Arc::new(TestClock(std::sync::atomic::AtomicU64::new(5_000))),
                Arc::new(TestRng(std::sync::atomic::AtomicU64::new(50))),
            )
            .unwrap();
            let blank_title_entry = SessionEntry {
                id: EntryId::from("ent-gamma-root"),
                parent_id: None,
                ts_ms: 5_000,
                kind: EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("cos-sess-gamma"),
                    project_key: "gamma".to_owned(),
                    workspace_path: "/home/a/.epsilon/projects/gamma/cos".to_owned(),
                    title: Some("   ".to_owned()),
                    model: ModelConfig::new("gpt-5"),
                    created_at_ms: 5_000,
                    head_id: Some(EntryId::from("ent-gamma-root")),
                    swarm_id: None,
                    agent_name: Some("cos/gamma".to_owned()),
                    is_reflector: false,
                    direnv_mode: None,
                }),
                idempotency_key: None,
            };
            let blank_snap = sign_cos_backup_snapshot(
                Some(ScopeId::from("cos.gamma")),
                SessionId::from("cos-sess-gamma"),
                PeerId::from(peer_a.clone()),
                1,
                vec![blank_title_entry],
                None,
                5_001,
                &signer_a,
            )
            .unwrap();
            cold_gamma
                .apply_backup_snapshot(&blank_snap, &TestVerifier)
                .await
                .expect("whitespace-only title falls back cleanly without poisoning meta.json");
            let cold_rec = cold_gamma.status().await.unwrap().unwrap();
            assert_eq!(cold_rec.label, "gamma CoS");

            // UserAgentStore::write_fenced_epoch_transition preserves CosRecord-only fields (`enabled`, `label`).
            let fs_ua = Arc::new(FaultInjectingFs::default());
            let ua_store = UserAgentStore::new(
                "/home/ua/.epsilon",
                fs_ua,
                Arc::new(TestClock(std::sync::atomic::AtomicU64::new(6_000))),
                Arc::new(TestRng(std::sync::atomic::AtomicU64::new(60))),
            );
            let ua_rec = ua_store
                .init_pinned(peer_a.clone(), ModelConfig::new("gpt-5"))
                .await
                .unwrap();
            ua_store.as_cos_store().set_enabled(false).await.unwrap();
            let next_ua = UserAgentRecord {
                epoch: 2,
                placement: UserAgentPlacement::Pinned {
                    server_id: peer_b.clone(),
                },
                updated_at_ms: 6_500,
                ..ua_rec
            };
            ua_store
                .write_fenced_epoch_transition(1, next_ua)
                .await
                .unwrap();
            let preserved = ua_store.as_cos_store().status().await.unwrap().unwrap();
            assert_eq!(preserved.epoch, 2);
            assert!(!preserved.enabled);
            assert_eq!(preserved.label, "Persistent User Agent");
        });
    }

    #[test]
    fn update_model_reconcile_and_backup_snapshot_keep_cos_model_in_sync() {
        futures::executor::block_on(async {
            let fs = Arc::new(FaultInjectingFs::default());
            let store = make_store(fs.clone());
            let init = store
                .init_pinned("local", ModelConfig::new("gemini-4-neon"))
                .await
                .unwrap();
            assert_eq!(init.epoch, 1);
            assert_eq!(init.model.model, "gemini-4-neon");

            // Preserve CosRecord-only fields (`enabled`) and `epoch` across `update_model`.
            store.as_cos_store().set_enabled(false).await.unwrap();
            let mut switched = ModelConfig::new("gpt-6.3-astra");
            switched.thinking_level = epsilon_proto::ThinkingLevel::Max;
            switched.persistent_mode = true;
            let updated = store.update_model(switched.clone()).await.unwrap();
            assert_eq!(
                updated.epoch, 1,
                "model switch must not bump placement epoch"
            );
            assert_eq!(updated.model, switched);

            let cos_after = store.as_cos_store().status().await.unwrap().unwrap();
            assert!(!cos_after.enabled, "CosRecord.enabled must be preserved");
            assert_eq!(cos_after.model, switched);

            // ScopeStore mirror also updated on disk.
            let scope_store = ScopeStore::load(fs.as_ref(), &store.scope_store_path())
                .await
                .unwrap();
            assert_eq!(
                scope_store
                    .get_agent(USER_AGENT_AGENT_ID)
                    .expect("ua agent")
                    .model,
                switched
            );
            assert_eq!(
                scope_store
                    .get_scope(&ScopeId::from(USER_AGENT_SCOPE_ID))
                    .expect("ua scope")
                    .policy
                    .default_model,
                Some(switched.clone())
            );

            // Simulate drifted meta.json vs session.jsonl with a newer ModelChange.
            let tree = store.load_session_tree().await.unwrap();
            let head_id = tree.head_id().cloned();
            let rollback = ModelConfig::new("gemini-4-neon");
            store
                .append_entry_fenced(
                    1,
                    SessionEntry {
                        id: EntryId::from("ent-model-change-1"),
                        parent_id: head_id,
                        ts_ms: 9_000,
                        kind: EntryKind::ModelChange {
                            model: rollback.clone(),
                        },
                        idempotency_key: None,
                    },
                )
                .await
                .unwrap();
            // Before reconcile, meta.json still holds `switched`.
            assert_eq!(store.status().await.unwrap().unwrap().model, switched);
            let reconciled = store
                .reconcile_model_from_session()
                .await
                .unwrap()
                .expect("reconciled record");
            assert_eq!(reconciled.model, rollback);
            assert_eq!(store.status().await.unwrap().unwrap().model, rollback);

            // Backup snapshot with a ModelChange updates both cold-start and warm standby meta.json.
            let peer_a = "11".repeat(32);
            let signer_a = TestSigner(peer_a.clone());
            let fs_home = Arc::new(FaultInjectingFs::default());
            let home_store = make_store(fs_home.clone());
            let home_rec = home_store
                .init_pinned(peer_a.clone(), ModelConfig::new("gemini-4-neon"))
                .await
                .unwrap();
            let home_tree = home_store.load_session_tree().await.unwrap();
            let root_id = home_tree.head_id().cloned();
            home_store
                .append_entry_fenced(
                    1,
                    SessionEntry {
                        id: EntryId::from("ent-mc-astra"),
                        parent_id: root_id,
                        ts_ms: 10_000,
                        kind: EntryKind::ModelChange {
                            model: switched.clone(),
                        },
                        idempotency_key: None,
                    },
                )
                .await
                .unwrap();
            let entries: Vec<SessionEntry> = {
                let t = home_store.load_session_tree().await.unwrap();
                t.entry_ids()
                    .iter()
                    .filter_map(|id| t.get(id).cloned())
                    .collect()
            };
            let snap1 = sign_backup_snapshot(
                home_rec.session_id.clone(),
                PeerId::from(peer_a.clone()),
                1,
                entries,
                10_001,
                &signer_a,
            )
            .unwrap();

            let fs_standby = Arc::new(FaultInjectingFs::default());
            let mut standby = make_store(fs_standby);
            standby
                .apply_backup_snapshot(&snap1, &TestVerifier)
                .await
                .unwrap();
            assert_eq!(
                standby.status().await.unwrap().unwrap().model,
                switched,
                "cold standby must reflect latest ModelChange in snapshot"
            );

            // Warm standby update at same epoch with rollback ModelChange must also update meta.json.
            home_store
                .append_entry_fenced(
                    1,
                    SessionEntry {
                        id: EntryId::from("ent-mc-rollback"),
                        parent_id: Some(EntryId::from("ent-mc-astra")),
                        ts_ms: 10_500,
                        kind: EntryKind::ModelChange {
                            model: rollback.clone(),
                        },
                        idempotency_key: None,
                    },
                )
                .await
                .unwrap();
            let entries2: Vec<SessionEntry> = {
                let t = home_store.load_session_tree().await.unwrap();
                t.entry_ids()
                    .iter()
                    .filter_map(|id| t.get(id).cloned())
                    .collect()
            };
            let snap2 = sign_backup_snapshot(
                home_rec.session_id,
                PeerId::from(peer_a),
                1,
                entries2,
                10_501,
                &signer_a,
            )
            .unwrap();
            standby
                .apply_backup_snapshot(&snap2, &TestVerifier)
                .await
                .unwrap();
            assert_eq!(
                standby.status().await.unwrap().unwrap().model,
                rollback,
                "warm standby must reflect latest ModelChange in snapshot"
            );
        });
    }

    #[test]
    fn extract_cos_memory_digest_prefers_status_then_summary_then_body_with_utf8_bounds() {
        // 1. Prefers `## Status` over `## Summary` (case-insensitive).
        let md_both = "\
# Project Alpha Memory

## Summary
Older summary line.

## sTaTuS
- Slice A1 in progress
- All gates green

## Next
- Something else
";
        assert_eq!(
            extract_cos_memory_digest(md_both, MAX_COS_DIGEST_SUMMARY_BYTES).as_deref(),
            Some("- Slice A1 in progress\n- All gates green")
        );

        // 2. Falls back to `## Summary` when `## Status` is absent or empty.
        let md_summary = "\
# Alpha
## Status

## SUMMARY ###
Key milestone complete.
";
        assert_eq!(
            extract_cos_memory_digest(md_summary, MAX_COS_DIGEST_SUMMARY_BYTES).as_deref(),
            Some("Key milestone complete.")
        );

        // 3. Fallback skips leading `# ` titles and blank lines.
        let md_fallback = "\
# Title One
# Subtitle

First body line.
Second body line.
";
        assert_eq!(
            extract_cos_memory_digest(md_fallback, MAX_COS_DIGEST_SUMMARY_BYTES).as_deref(),
            Some("First body line.\nSecond body line.")
        );

        // 4. Clean UTF-8 char-boundary truncation & trailing whitespace trim.
        let md_utf8 = "## Status\nabc🦀def";
        // "abc" (3 bytes) + "🦀" (4 bytes) = 7 bytes; cap 5 must truncate before 🦀.
        assert_eq!(
            extract_cos_memory_digest(md_utf8, 5).as_deref(),
            Some("abc")
        );
        assert_eq!(
            extract_cos_memory_digest(md_utf8, 7).as_deref(),
            Some("abc🦀")
        );

        // 5. Empty / title-only / zero cap -> None.
        assert_eq!(extract_cos_memory_digest("", 512), None);
        assert_eq!(
            extract_cos_memory_digest("   \n# Just Title\n  ", 512),
            None
        );
        assert_eq!(extract_cos_memory_digest(md_both, 0), None);
    }

    #[test]
    fn cos_registry_ignores_orphaned_project_cos_without_project_json_and_delete_cleans_meta() {
        use crate::project::{CreateProjectRequest, ProjectStore};

        let fs = Arc::new(FaultInjectingFs::default());
        let clock: Arc<dyn Clock> = Arc::new(TestClock(std::sync::atomic::AtomicU64::new(1_000)));
        let rng: Arc<dyn RngSource> = Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1)));
        let projects = ProjectStore::new("/home/sim/.epsilon", fs.clone(), Arc::clone(&clock));
        let registry = CosRegistryStore::new("/home/sim/.epsilon", fs.clone(), clock, rng);

        futures::executor::block_on(async {
            let proj = projects
                .create(CreateProjectRequest {
                    slug: ProjectSlug::parse("zombie-test").unwrap(),
                    title: "Zombie Test".to_owned(),
                    repo_path: "/srv/zombie".to_owned(),
                    kind: ProjectKind::Repo,
                    area_uuid: None,
                    canonical_git_remote: None,
                    default_model: None,
                    token_budget: None,
                    mcp_config_path: None,
                    inherit_global_mcp: None,
                    skills_paths: Vec::new(),
                    reflection_policy: None,
                    direnv_mode: None,
                    cos: None,
                })
                .await
                .unwrap();

            let cos = registry
                .enable_project_cos(
                    &proj,
                    "local",
                    ModelConfig::new("gpt-5"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .unwrap();
            assert_eq!(registry.list().await.unwrap().len(), 1);
            assert!(registry.get(&cos.cos_id).await.unwrap().is_some());

            // Simulate orphaned cos/meta.json (e.g. crash where project.json is removed directly).
            fs.remove_file(&projects.project_file("zombie-test").unwrap())
                .await
                .unwrap();
            assert!(
                registry.list().await.unwrap().is_empty(),
                "list() must ignore orphaned cos/meta.json without project.json"
            );
            assert!(
                registry.list_summaries().await.unwrap().is_empty(),
                "list_summaries() must ignore orphaned cos/meta.json"
            );
            assert!(
                registry.get(&cos.cos_id).await.unwrap().is_none(),
                "get() must return None when owning project.json is absent"
            );

            // Re-create project and delete through ProjectStore::delete — cos/meta.json is removed.
            let proj2 = projects
                .create(CreateProjectRequest {
                    slug: ProjectSlug::parse("clean-delete").unwrap(),
                    title: "Clean Delete".to_owned(),
                    repo_path: "/srv/clean".to_owned(),
                    kind: ProjectKind::Repo,
                    area_uuid: None,
                    canonical_git_remote: None,
                    default_model: None,
                    token_budget: None,
                    mcp_config_path: None,
                    inherit_global_mcp: None,
                    skills_paths: Vec::new(),
                    reflection_policy: None,
                    direnv_mode: None,
                    cos: None,
                })
                .await
                .unwrap();
            registry
                .enable_project_cos(
                    &proj2,
                    "local",
                    ModelConfig::new("gpt-5"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .unwrap();
            let meta_path = registry.project_cos(&proj2.slug).unwrap().meta_path();
            assert!(fs.exists(&meta_path).await.unwrap());
            projects.delete("clean-delete").await.unwrap();
            assert!(
                !fs.exists(&meta_path).await.unwrap(),
                "ProjectStore::delete must clean up cos/meta.json"
            );
            assert!(registry.list().await.unwrap().is_empty());
        });
    }

    #[test]
    fn cos_store_sync_scope_store_preserves_token_budget_override_across_model_switch() {
        use epsilon_proto::TokenBudget;

        futures::executor::block_on(async {
            let fs = Arc::new(FaultInjectingFs::default());
            let clock: Arc<dyn Clock> =
                Arc::new(TestClock(std::sync::atomic::AtomicU64::new(1_000)));
            let rng: Arc<dyn RngSource> = Arc::new(TestRng(std::sync::atomic::AtomicU64::new(1)));
            let home_dir = "/home/epsilon-budget-test";

            let registry = CosRegistryStore::new(home_dir, fs.clone(), clock, rng);
            let ua = registry.mesh_cos();
            let rec = ua
                .init_pinned_cos(
                    "Chief of Staff",
                    "srv-a",
                    ModelConfig::new("gemini-3.1-pro-preview"),
                    CosBoundaryPolicy::Standard,
                    ReplicationScope::MeshWide,
                )
                .await
                .unwrap();

            // Persist a custom `policy.token_budget` override on the `user-agent` scope on disk.
            let budget = TokenBudget {
                max_total_tokens: Some(42_000),
                ..TokenBudget::default()
            };
            let scope_path = ua.scope_store_path();
            let mut scopes = ScopeStore::load_or_new(fs.as_ref(), &scope_path)
                .await
                .unwrap();
            let mut node = scopes
                .get_scope(&rec.cos_id)
                .expect("user-agent scope exists")
                .clone();
            node.policy.token_budget = Some(budget.clone());
            scopes.upsert_scope(node).unwrap();
            scopes.save(fs.as_ref(), &scope_path).await.unwrap();

            // Switch CoS model (triggers `CosInstanceStore::sync_scope_store`) and reload `ScopeStore`.
            let new_model = ModelConfig::new("gpt-5.4");
            ua.update_model(new_model.clone()).await.unwrap();

            let reloaded = ScopeStore::load_or_new(fs.as_ref(), &scope_path)
                .await
                .unwrap();
            let updated_node = reloaded
                .get_scope(&rec.cos_id)
                .expect("user-agent scope still exists after model switch");
            assert_eq!(
                updated_node.policy.token_budget.as_ref(),
                Some(&budget),
                "CosInstanceStore::sync_scope_store must preserve policy.token_budget override on disk"
            );
            assert_eq!(
                updated_node.policy.default_model.as_ref(),
                Some(&new_model),
                "CosInstanceStore::sync_scope_store must propagate updated default_model"
            );
            assert_eq!(updated_node.policy.allow_repo_skills, Some(false));
            assert_eq!(updated_node.policy.persistent, Some(true));
        });
    }
}
