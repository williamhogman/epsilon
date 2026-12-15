use std::collections::BTreeSet;
use std::sync::Arc;

use epsilon_proto::{
    EntryId, EntryKind, EpochFenceNotice, ModelConfig, PeerId, SessionEntry, SessionId,
    SessionMeta, UserAgentBackupSnapshot, UserAgentPlacement, UserAgentRecord,
};

use crate::bus::{SignatureSigner, SignatureVerifier, constant_time_eq, sha256_hex};
use crate::discovery::{join_posix_path, normalize_posix_path};
use crate::error::{CoreError, CoreResult};
use crate::seams::{Clock, RngSource, WorkspaceFs};
use crate::session_tree::SessionTree;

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

/// Build the concise Chief-of-Staff system prompt for the persistent User Agent (ADR 0014, `[D57]`).
///
/// Preserves the strict two-tool core (`bash` and `view_image`, `[D10]`) and guides the User Agent
/// to coordinate across Projects and Swarms via the `epsilon` CLI.
pub fn build_user_agent_system_prompt(record: &UserAgentRecord) -> String {
    let server_id = match &record.placement {
        UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
    };
    format!(
        "You are the persistent User Agent (Chief of Staff) for epsilon.\n\
         Placement: pinned to home server '{server_id}' (epoch {}).\n\
         Isolated home directory: {}.\n\n\
         ## Operating Rules\n\
         - You have ONLY the strict two-tool core: `bash` and `view_image`.\n\
         - Use the `epsilon` CLI inside `bash` to inspect and coordinate across Projects and Swarms:\n\
           - `epsilon project list --json` / `epsilon project show <slug> --json`\n\
           - `epsilon swarm list --json` / `epsilon swarm tree --swarm <id>` / `epsilon swarm status --swarm <id>`\n\
           - `epsilon board tail --swarm <id>` / `epsilon board post --swarm <id> --from chief-of-staff --delegated-by user --to @coordinator \"...\"`\n\
           - `epsilon task list --json`\n\
         - Answer owner questions directly and concisely with verified command evidence.\n\
         - When meta-discussing with other agents, communicate over the durable swarm board rather than modifying project workspaces directly.\n\
         - Respect Project boundaries and never fabricate results or claim unverified state.",
        record.epoch, record.home_dir
    )
}

/// Pure deterministic manager and persistence store for the singleton persistent User Agent
/// under `<home>/user-agent/meta.json` and `<home>/user-agent/session.jsonl`
/// (`PR-01`, `PR-02`, `PR-08`, `[D56]`, `[D57]`, ADR 0014).
///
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

    /// Return the persisted [`UserAgentRecord`] if initialized, or `None` if not yet initialized.
    /// Fails closed on corrupt JSON or invalid epoch (`epoch == 0`).
    pub async fn status(&self) -> CoreResult<Option<UserAgentRecord>> {
        let meta_path = self.meta_path();
        if !self.fs.exists(&meta_path).await? {
            return Ok(None);
        }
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
        Ok(Some(record))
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

        let meta_path = self.meta_path();
        if self.fs.exists(&meta_path).await? {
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
            }),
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
                if is_ed25519_peer_id_hex(&previous_home) {
                    let is_current_home = constant_time_eq(
                        previous_home.as_bytes(),
                        notice.issuer_public_key_hex.as_bytes(),
                    );
                    let is_local = local_peer.is_some_and(|lp| {
                        constant_time_eq(lp.as_bytes(), notice.issuer_public_key_hex.as_bytes())
                    });
                    if !is_current_home && !is_local {
                        return Err(CoreError::InvalidState(format!(
                            "epoch fence issuer '{}' is not the current pinned home '{}' or local peer",
                            notice.issuer_public_key_hex, previous_home
                        )));
                    }
                }
            }
        }

        let is_new_home = local_peer.is_some_and(|lp| lp == notice.new_home_peer.as_str());
        let was_already_home = local_peer.is_some_and(|lp| lp == previous_home.as_str());

        // Validate backup BEFORE mutating `meta.json` if this node is becoming the new home so a
        // corrupt backup fails closed atomically without leaving a partial transition (`PR-02`).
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

        let dir = self.user_agent_dir();
        self.fs.create_dir_all(&dir).await?;
        if let Some(backup_raw) = promoted_backup_raw {
            self.fs
                .write_bytes(&self.session_path(), backup_raw.as_bytes())
                .await?;
        }
        self.write_meta(&next).await?;

        let fence_json = serde_json::to_string_pretty(notice)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs
            .write_bytes(&self.fence_path(), fence_json.as_bytes())
            .await?;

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
            .await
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
}
