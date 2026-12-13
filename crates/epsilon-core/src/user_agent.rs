use std::sync::Arc;

use epsilon_proto::{
    EntryId, EntryKind, ModelConfig, SessionEntry, SessionId, SessionMeta, UserAgentPlacement,
    UserAgentRecord,
};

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
           - `epsilon board tail --swarm <id>` / `epsilon board post --swarm <id> --from user --to @coordinator \"...\"`\n\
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

    async fn write_meta(&self, record: &UserAgentRecord) -> CoreResult<()> {
        let json = serde_json::to_string_pretty(record)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs
            .write_bytes(&self.meta_path(), json.as_bytes())
            .await
    }
}
