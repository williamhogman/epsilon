use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use epsilon_proto::{
    AgentKind, AgentLifecycleState, AgentRecord, BootSkillSnapshot, EntryId, EntryKind,
    EpochFenceNotice, ModelConfig, PeerId, ProjectRecord, ScopeId, ScopeKind, ScopeNode,
    ScopePolicy, SessionEntry, SessionId, SessionMeta, SkillNamespace, SkillRef,
    UserAgentBackupSnapshot, UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};

use crate::bus::{SignatureSigner, SignatureVerifier, constant_time_eq, sha256_hex};
use crate::discovery::{get_builtin_skill, join_posix_path, normalize_posix_path};
use crate::error::{CoreError, CoreResult};
use crate::scope::{DEFAULT_MESH_SCOPE_ID, ScopeStore};
use crate::seams::{Clock, RngSource, WorkspaceFs};
use crate::session_tree::SessionTree;

/// Canonical `ScopeId` for the persistent Mesh-scoped Chief of Staff / User Agent (`OPP-03`, ADR 0021).
pub const USER_AGENT_SCOPE_ID: &str = "user-agent";

/// Canonical `agent_id` for the persistent Mesh-scoped Chief of Staff / User Agent (`PR-02`).
pub const USER_AGENT_AGENT_ID: &str = "user-agent";

/// Maximum length in bytes for a pinned User Agent `server_id`.
pub const MAX_SERVER_ID_LEN: usize = 128;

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

/// Sign a monotonic [`EpochFenceNotice`] announcing migration of the persistent User Agent to
/// `new_home_peer` at `new_epoch > previous_epoch` (`[D56]`, `[D71]`, `PR-08`).
pub fn sign_epoch_fence(
    session_id: SessionId,
    new_home_peer: PeerId,
    new_epoch: u64,
    previous_epoch: u64,
    issued_at_ms: u64,
    signer: &dyn SignatureSigner,
) -> CoreResult<EpochFenceNotice> {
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
    let mut notice = EpochFenceNotice {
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

/// Build and sign a verifiable [`UserAgentBackupSnapshot`] from the active home server's
/// `SessionEntry` sequence (`[D56]`, `[D71]`, `PR-02`, `PR-08`).
pub fn sign_backup_snapshot(
    session_id: SessionId,
    home_peer: PeerId,
    epoch: u64,
    entries: Vec<SessionEntry>,
    created_at_ms: u64,
    signer: &dyn SignatureSigner,
) -> CoreResult<UserAgentBackupSnapshot> {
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
    let mut snapshot = UserAgentBackupSnapshot {
        session_id,
        home_peer,
        epoch,
        entries_sha256_hex,
        entries,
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

/// Verify structural invariants, canonical JSONL SHA-256 digest, Ed25519 `home_peer` key binding,
/// and cryptographic signature on a [`UserAgentBackupSnapshot`] fail-closed (`[D56]`, `[D71]`,
/// `PR-02`, `PR-08`). Returns the verified canonical JSONL representation.
pub fn verify_backup_snapshot(
    snapshot: &UserAgentBackupSnapshot,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<String> {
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

/// Project a [`UserAgentRecord`] into a unified Mesh-scoped [`ScopeNode`] (`OPP-03`, ADR 0021).
pub fn user_agent_to_scope_node(record: &UserAgentRecord) -> ScopeNode {
    let pinned_node = match &record.placement {
        UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.clone())),
    };
    ScopeNode {
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        parent_id: Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
        kind: ScopeKind::Agent,
        label: "Chief of Staff".to_owned(),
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

/// Project a [`UserAgentRecord`] into a unified Layer-2 [`AgentRecord`] (`PR-02`, ADR 0021).
pub fn user_agent_to_agent_record(
    record: &UserAgentRecord,
    state: AgentLifecycleState,
) -> AgentRecord {
    let host_peer = match &record.placement {
        UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.clone())),
    };
    AgentRecord {
        agent_id: USER_AGENT_AGENT_ID.to_owned(),
        session_id: record.session_id.clone(),
        kind: AgentKind::UserAgent,
        name: USER_AGENT_AGENT_ID.to_owned(),
        state,
        model: record.model.clone(),
        workspace_path: record.home_dir.clone(),
        workspace_mode: Some(WorkspaceMode::Isolated),
        branch: None,
        project: None,
        swarm_id: None,
        host_peer,
        parent: None,
        depth: 0,
        epoch: Some(record.epoch),
        created_at_ms: record.created_at_ms,
    }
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
    if projects.is_empty() {
        return "## Current Workspace Ground Truth\n\
                \n\
                - Registered projects: **0** (no projects are registered on this daemon yet).\n\
                - Day-1 onboarding guidance for the owner:\n\
                  - Register a local repository: `epsilon project add <path>` (or run `epsilon init` inside a git repo).\n\
                  - Configure or verify model credentials and daemon health: `epsilon setup` and `epsilon doctor`.\n\
                - Never invent or improvise nonexistent `epsilon` subcommands or CLI flags; check `epsilon <subcommand> --help` before citing flags."
            .to_owned();
    }

    let mut sorted: Vec<&ProjectRecord> = projects.iter().collect();
    sorted.sort_by(|a, b| a.slug.as_str().cmp(b.slug.as_str()));

    let mut out = format!(
        "## Current Workspace Ground Truth\n\n- Registered projects: **{}**\n",
        sorted.len()
    );
    for proj in sorted {
        out.push_str(&format!("  - `{}` — `{}`", proj.slug, proj.repo_path));
        if let Some(ref model) = proj.default_model {
            out.push_str(&format!(" (default model: `{}`)", model.model));
        }
        out.push('\n');
    }
    out.push_str(
        "- Verify live swarm, board, and task status with read-only `epsilon` CLI commands before reporting state; never invent nonexistent CLI flags.",
    );
    out
}

/// Build the full Chief of Staff system prompt with live deterministic workspace ground truth
/// (`projects` registered on the daemon).
pub fn build_user_agent_system_prompt_with_projects(
    record: &UserAgentRecord,
    projects: &[ProjectRecord],
) -> String {
    let base = build_user_agent_system_prompt(record);
    let workspace_ctx = format_user_agent_workspace_context(projects);
    format!("{base}\n\n{workspace_ctx}")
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
}

/// Enforces monotonic `epoch` fencing on every write and migration so split-brain stale writers
/// fail closed.
pub struct UserAgentStore<F: WorkspaceFs + ?Sized> {
    home_dir: String,
    fs: Arc<F>,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
}

/// Alias emphasizing orchestration semantics alongside persistence.
pub type UserAgentManager<F = dyn WorkspaceFs> = UserAgentStore<F>;

impl<F: WorkspaceFs + ?Sized> Clone for UserAgentStore<F> {
    fn clone(&self) -> Self {
        Self {
            home_dir: self.home_dir.clone(),
            fs: Arc::clone(&self.fs),
            clock: Arc::clone(&self.clock),
            rng: Arc::clone(&self.rng),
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
            home_dir: normalize_posix_path(&home_dir.into()),
            fs,
            clock,
            rng,
        }
    }

    pub fn user_agent_dir(&self) -> String {
        join_posix_path(&self.home_dir, "user-agent")
    }

    pub fn meta_path(&self) -> String {
        join_posix_path(&self.user_agent_dir(), "meta.json")
    }

    pub fn session_path(&self) -> String {
        join_posix_path(&self.user_agent_dir(), "session.jsonl")
    }

    pub fn backup_session_path(&self) -> String {
        join_posix_path(&self.user_agent_dir(), "backup.jsonl")
    }

    pub fn fence_path(&self) -> String {
        join_posix_path(&self.user_agent_dir(), "fence.json")
    }

    pub fn pending_fence_path(&self) -> String {
        join_posix_path(&self.user_agent_dir(), "fence-pending.json")
    }

    /// Canonical [`ScopeStore`] path backing unified persistent Mesh-scoped agents (`OPP-03`, ADR 0021).
    pub fn scope_store_path(&self) -> String {
        ScopeStore::store_path(&self.home_dir)
    }

    async fn sync_scope_store(&self, record: &UserAgentRecord) -> CoreResult<()> {
        let path = self.scope_store_path();
        let mut store = ScopeStore::load_or_new(self.fs.as_ref(), &path).await?;
        store.ensure_mesh_root(record.created_at_ms);
        store.upsert_scope(user_agent_to_scope_node(record))?;
        store.upsert_agent(user_agent_to_agent_record(
            record,
            AgentLifecycleState::Idle,
        ))?;
        store.set_agent_scope(USER_AGENT_AGENT_ID, ScopeId::from(USER_AGENT_SCOPE_ID))?;
        store.set_agent_boot_skills(USER_AGENT_AGENT_ID, vec![chief_of_staff_boot_snapshot()])?;
        store.save(self.fs.as_ref(), &path).await
    }

    async fn read_meta_raw(&self) -> CoreResult<Option<UserAgentRecord>> {
        let meta_path = self.meta_path();
        if self.fs.exists(&meta_path).await? {
            let raw = self.fs.read_to_string(&meta_path).await?;
            let record: UserAgentRecord = serde_json::from_str(&raw).map_err(|err| {
                CoreError::InvalidEntry(format!("corrupt user-agent metadata '{meta_path}': {err}"))
            })?;
            if record.epoch == 0 {
                return Err(CoreError::InvalidEntry(format!(
                    "corrupt user-agent metadata '{meta_path}': epoch must be >= 1"
                )));
            }
            match &record.placement {
                UserAgentPlacement::Pinned { server_id } => validate_server_id(server_id)?,
            }
            return Ok(Some(record));
        }

        // Fall back to unified ScopeStore when booted solely through `ScopeStore` (`OPP-03`, ADR 0021).
        let scope_path = self.scope_store_path();
        if self.fs.exists(&scope_path).await? {
            let store = ScopeStore::load(self.fs.as_ref(), &scope_path).await?;
            if let Some(agent) = store.get_agent(USER_AGENT_AGENT_ID) {
                return Ok(Some(user_agent_from_agent_record(
                    agent,
                    agent.created_at_ms,
                )?));
            }
        }

        Ok(None)
    }

    /// Reconcile any staged `fence-pending.json` left behind by a mid-commit crash (`PR-02`, `PR-08`).
    ///
    /// `meta.json` is the single atomic commit point:
    /// - If `meta.json` matches `(pending.session_id, pending.epoch)`, the fence committed and we
    ///   finish materializing `session.jsonl` (if promoted) and `fence.json` idempotently.
    /// - Otherwise (`meta.json` missing or still at an older/different epoch), the staged fence
    ///   never committed and we remove `fence-pending.json` without touching `session.jsonl`.
    async fn reconcile_pending_fence(&self) -> CoreResult<Option<UserAgentRecord>> {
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
        {
            return Err(CoreError::InvalidEntry(format!(
                "corrupt pending epoch fence '{pending_path}': inconsistent epoch/session metadata"
            )));
        }

        let current_meta = self.read_meta_raw().await?;
        let committed = current_meta.as_ref().is_some_and(|meta| {
            meta.session_id == pending.session_id && meta.epoch == pending.epoch
        });

        if committed {
            // `session.jsonl` is durably written strictly BEFORE `fence.json` (and `remove_file`
            // fsyncs the parent directory). As defense-in-depth against power-loss resurrection
            // of `fence-pending.json`, if `fence.json` already exists with matching `session_id`
            // and `new_epoch >= pending.epoch`, `session.jsonl` was already materialized and may
            // contain newer post-migration turns — NEVER overwrite `session.jsonl`, only remove
            // `fence-pending.json`.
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
                let fence_json = serde_json::to_string_pretty(&pending.notice)
                    .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
                self.fs
                    .write_bytes(&fence_path, fence_json.as_bytes())
                    .await?;
            }
        }

        match self.fs.remove_file(&pending_path).await {
            Ok(()) | Err(CoreError::NotFound(_)) => {}
            Err(err) => return Err(err),
        }

        Ok(current_meta)
    }

    /// Return the persisted [`UserAgentRecord`] if initialized, or `None` if not yet initialized.
    /// Reconciles any incomplete crash-staged epoch fence and fails closed on corrupt JSON or
    /// invalid epoch (`epoch == 0`).
    pub async fn status(&self) -> CoreResult<Option<UserAgentRecord>> {
        self.reconcile_pending_fence().await
    }

    /// Load the initialized [`UserAgentRecord`] or fail closed with `NotFound`.
    pub async fn require_record(&self) -> CoreResult<UserAgentRecord> {
        self.status().await?.ok_or_else(|| {
            CoreError::NotFound(
                "user agent is not initialized (run `epsilon user-agent init --server <id>`)"
                    .to_owned(),
            )
        })
    }

    /// Initialize the singleton User Agent pinned to `server_id` at `epoch = 1` with a durable
    /// JSONL session tree under `<home>/user-agent/session.jsonl`.
    pub async fn init_pinned(
        &self,
        server_id: impl Into<String>,
        model: ModelConfig,
    ) -> CoreResult<UserAgentRecord> {
        let server_id = server_id.into();
        validate_server_id(&server_id)?;

        if self.status().await?.is_some() {
            return Err(CoreError::InvalidState(
                "user agent is already initialized; use migrate to change home server".to_owned(),
            ));
        }

        let dir = self.user_agent_dir();
        self.fs.create_dir_all(&dir).await?;

        let now_ms = self.clock.now_ms();
        let session_id = SessionId::from(self.rng.next_id("ua-sess"));
        let root_id = EntryId::from(self.rng.next_id("ent"));

        let mut tree = SessionTree::new();
        tree.append(SessionEntry {
            id: root_id.clone(),
            parent_id: None,
            ts_ms: now_ms,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: session_id.clone(),
                project_key: "user-agent".to_owned(),
                workspace_path: dir.clone(),
                title: Some("Persistent User Agent".to_owned()),
                model: model.clone(),
                created_at_ms: now_ms,
                head_id: Some(root_id),
                swarm_id: None,
                agent_name: Some("user-agent".to_owned()),
                is_reflector: false,
                direnv_mode: None,
            }),
            idempotency_key: None,
        })?;

        let session_path = self.session_path();
        self.fs
            .write_bytes(&session_path, tree.to_jsonl()?.as_bytes())
            .await?;

        let record = UserAgentRecord {
            session_id,
            placement: UserAgentPlacement::Pinned { server_id },
            epoch: 1,
            home_dir: dir,
            model,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        self.write_meta(&record).await?;
        Ok(record)
    }

    /// Verify that `expected_epoch == current.epoch`; fails closed on stale or future epochs.
    pub async fn assert_epoch(&self, expected_epoch: u64) -> CoreResult<UserAgentRecord> {
        let current = self.require_record().await?;
        if expected_epoch != current.epoch {
            return Err(CoreError::InvalidState(format!(
                "user-agent epoch fence rejected: expected epoch {expected_epoch}, current epoch is {}",
                current.epoch
            )));
        }
        Ok(current)
    }

    /// Atomically persist an updated [`UserAgentRecord`] enforcing BOTH:
    /// 1. `expected_epoch == current.epoch` (no stale writer), AND
    /// 2. `next.epoch > current.epoch` (strictly monotonic epoch bump).
    pub async fn write_fenced_epoch_transition(
        &self,
        expected_epoch: u64,
        next: UserAgentRecord,
    ) -> CoreResult<UserAgentRecord> {
        let current = self.assert_epoch(expected_epoch).await?;
        if next.epoch <= current.epoch {
            return Err(CoreError::InvalidState(format!(
                "user-agent epoch must strictly increase: attempted epoch {} <= current epoch {}",
                next.epoch, current.epoch
            )));
        }
        match &next.placement {
            UserAgentPlacement::Pinned { server_id } => validate_server_id(server_id)?,
        }
        self.write_meta(&next).await?;
        Ok(next)
    }

    /// Migrate the User Agent's pinned home server, requiring `expected_epoch == current.epoch`
    /// and atomically bumping `epoch += 1` (`[D56]`, ADR 0014).
    pub async fn migrate_home(
        &self,
        expected_epoch: u64,
        new_server_id: impl Into<String>,
    ) -> CoreResult<UserAgentRecord> {
        let new_server_id = new_server_id.into();
        validate_server_id(&new_server_id)?;

        let current = self.assert_epoch(expected_epoch).await?;
        let new_epoch = current
            .epoch
            .checked_add(1)
            .ok_or_else(|| CoreError::InvalidState("user-agent epoch overflow".to_owned()))?;
        let next = UserAgentRecord {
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

    /// Load the User Agent's durable JSONL session tree (`PR-02`).
    pub async fn load_session_tree(&self) -> CoreResult<SessionTree> {
        let _ = self.require_record().await?;
        let raw = self.fs.read_to_string(&self.session_path()).await?;
        SessionTree::from_jsonl(&raw)
    }

    /// Append a validated [`SessionEntry`] to `<home>/user-agent/session.jsonl`, fenced on
    /// `expected_epoch == current.epoch` (`PR-02`, `PR-08`).
    pub async fn append_entry_fenced(
        &self,
        expected_epoch: u64,
        entry: SessionEntry,
    ) -> CoreResult<UserAgentRecord> {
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

    /// Verify and apply a signed [`EpochFenceNotice`] (`[D56]`, `[D71]`, `PR-02`, `PR-08`):
    /// - Strictly enforces cryptographic signature, issuer authority, matching `session_id`, and
    ///   strictly increasing `new_epoch > current.epoch`.
    /// - Updates `placement = Pinned { server_id: notice.new_home_peer }` and `epoch = notice.new_epoch`,
    ///   fencing the previous home server against split-brain writes.
    /// - Promotes verified `backup.jsonl` -> `session.jsonl` (atomically replacing any stale
    ///   pre-fence `session.jsonl`) ONLY when `local_peer == Some(notice.new_home_peer)` and this
    ///   node was not already the active home, preserving lossless history on round-trip
    ///   (`A -> B -> A`) and multi-hop (`A -> B -> C`) migrations (`PR-02`).
    pub async fn apply_epoch_fence(
        &mut self,
        notice: &EpochFenceNotice,
        local_peer: Option<&str>,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<UserAgentRecord> {
        self.apply_epoch_fence_with_allowlist(notice, local_peer, None, verifier)
            .await
    }

    /// Same as [`Self::apply_epoch_fence`], enforcing an explicit fail-closed issuer public-key
    /// allowlist when `allowed_issuers` is `Some` (`PR-08`).
    pub async fn apply_epoch_fence_with_allowlist(
        &mut self,
        notice: &EpochFenceNotice,
        local_peer: Option<&str>,
        allowed_issuers: Option<&BTreeSet<String>>,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<UserAgentRecord> {
        verify_epoch_fence(notice, verifier)?;
        let current = self.require_record().await?;
        if notice.session_id != current.session_id {
            return Err(CoreError::InvalidState(format!(
                "epoch fence session_id '{}' does not match local user-agent session '{}'",
                notice.session_id, current.session_id
            )));
        }
        if notice.new_epoch <= current.epoch {
            return Err(CoreError::InvalidState(format!(
                "stale user-agent epoch fence rejected: notice epoch {} <= current epoch {}",
                notice.new_epoch, current.epoch
            )));
        }

        let previous_home = match &current.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.clone(),
        };

        // Fail-closed issuer allowlist enforcement (`PR-08`).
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

        // Validate backup BEFORE mutating any persisted file if this node is becoming the new home
        // so a corrupt backup fails closed atomically without leaving a partial transition (`PR-02`).
        let promoted_backup_raw = if is_new_home && !was_already_home {
            let backup_path = self.backup_session_path();
            if self.fs.exists(&backup_path).await? {
                let raw = self.fs.read_to_string(&backup_path).await?;
                let _tree = SessionTree::from_jsonl(&raw)?;
                Some(raw)
            } else {
                None
            }
        } else {
            None
        };

        let next = UserAgentRecord {
            placement: UserAgentPlacement::Pinned {
                server_id: notice.new_home_peer.as_str().to_owned(),
            },
            epoch: notice.new_epoch,
            updated_at_ms: self.clock.now_ms(),
            ..current
        };

        // Pre-serialize all outputs before touching disk so serialization errors never tear state.
        let pending = PendingEpochFenceCommit {
            session_id: next.session_id.clone(),
            epoch: next.epoch,
            notice: notice.clone(),
            promoted_session_jsonl: promoted_backup_raw,
        };
        let pending_json = serde_json::to_string_pretty(&pending)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        let meta_json = serde_json::to_string_pretty(&next)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        let fence_json = serde_json::to_string_pretty(notice)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;

        let dir = self.user_agent_dir();
        self.fs.create_dir_all(&dir).await?;

        // Ordered atomic commit (`PR-02`, `PR-08`):
        // 1. Persist single staging record (`fence-pending.json`) WITHOUT touching `session.jsonl`.
        // 2. Atomically commit `meta.json` (single commit point). If this fails, remove the
        //    staging file so `session.jsonl` and `meta.json` remain untouched at the old epoch.
        // 3. Materialize `session.jsonl` (if promoted) and `fence.json`, then remove
        //    `fence-pending.json`. Any crash between steps 2 and 3 is idempotently completed by
        //    `reconcile_pending_fence` on the very next read or write.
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
        self.fs
            .write_bytes(&self.fence_path(), fence_json.as_bytes())
            .await?;
        match self.fs.remove_file(&pending_path).await {
            Ok(()) | Err(CoreError::NotFound(_)) => {}
            Err(err) => return Err(err),
        }
        self.sync_scope_store(&next).await?;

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
                "user-agent writer '{local_server_id}' is fenced: active pinned home is '{active_server}' at epoch {}",
                current.epoch
            )));
        }
        Ok(())
    }

    /// Verify and atomically persist a read-only [`UserAgentBackupSnapshot`] (`[D56]`, `[D71]`,
    /// `PR-02`, `PR-08`).
    ///
    /// Fails closed on invalid signature, digest mismatch, corrupt `SessionTree`, session ID
    /// mismatch, stale epoch (`snapshot.epoch < current.epoch`), or mismatched home peer
    /// (`snapshot.home_peer != active_pinned_home`). Returns the verified snapshot epoch.
    pub async fn apply_backup_snapshot(
        &mut self,
        snapshot: &UserAgentBackupSnapshot,
        verifier: &dyn SignatureVerifier,
    ) -> CoreResult<u64> {
        let jsonl = verify_backup_snapshot(snapshot, verifier)?;
        let dir = self.user_agent_dir();
        self.fs.create_dir_all(&dir).await?;

        match self.status().await? {
            Some(mut current) => {
                if snapshot.session_id != current.session_id {
                    return Err(CoreError::InvalidState(format!(
                        "backup snapshot session_id '{}' does not match local user-agent session '{}'",
                        snapshot.session_id, current.session_id
                    )));
                }
                if snapshot.epoch < current.epoch {
                    return Err(CoreError::InvalidState(format!(
                        "stale backup snapshot rejected: snapshot epoch {} < current epoch {}",
                        snapshot.epoch, current.epoch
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
                if snapshot.epoch > current.epoch {
                    current.epoch = snapshot.epoch;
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
                let record = UserAgentRecord {
                    session_id: snapshot.session_id.clone(),
                    placement: UserAgentPlacement::Pinned {
                        server_id: snapshot.home_peer.as_str().to_owned(),
                    },
                    epoch: snapshot.epoch,
                    home_dir: dir,
                    model: meta.model.clone(),
                    created_at_ms: meta.created_at_ms,
                    updated_at_ms: now_ms,
                };
                self.write_meta(&record).await?;
            }
        }

        self.fs
            .write_bytes(&self.backup_session_path(), jsonl.as_bytes())
            .await?;
        Ok(snapshot.epoch)
    }

    async fn write_meta(&self, record: &UserAgentRecord) -> CoreResult<()> {
        let json = serde_json::to_string_pretty(record)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs
            .write_bytes(&self.meta_path(), json.as_bytes())
            .await?;
        self.sync_scope_store(record).await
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
            Ok(self.files.lock().unwrap().contains_key(path))
        }
        async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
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
            canonical_git_remote: None,
            default_model: Some(ModelConfig::new("gpt-5")),
            token_budget: None,
            mcp_config_path: None,
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        };
        let proj_a = ProjectRecord {
            slug: epsilon_proto::ProjectSlug::parse("alpha-core").unwrap(),
            title: "Alpha".to_owned(),
            repo_path: "/srv/alpha".to_owned(),
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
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
}
