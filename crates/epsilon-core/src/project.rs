use std::collections::BTreeMap;
use std::sync::Arc;

use epsilon_proto::{ModelConfig, ProjectRecord, ProjectSlug, TokenBudget, TokenUsage};
use serde::{Deserialize, Serialize};

use crate::discovery::{join_posix_path, normalize_posix_path};
use crate::error::{CoreError, CoreResult};
use crate::seams::{Clock, WorkspaceFs};

/// Validate a project slug strictly against lowercase ASCII `[a-z0-9][a-z0-9_-]{0,63}`
/// so `<home>/projects/<slug>/project.json` is immune to path traversal (`PR-08`, ADR 0014).
pub fn validate_project_slug(slug: &str) -> CoreResult<()> {
    ProjectSlug::parse(slug)
        .map(|_| ())
        .map_err(CoreError::InvalidEntry)
}

/// Request payload for creating a new first-class `Project` boundary (`[D58]`, ADR 0014).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateProjectRequest {
    pub slug: ProjectSlug,
    pub title: String,
    pub repo_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<ModelConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<TokenBudget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_config_path: Option<String>,
    #[serde(default)]
    pub skills_paths: Vec<String>,
}

/// Patch payload for updating an existing `ProjectRecord`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdateProjectRequest {
    pub title: Option<String>,
    pub repo_path: Option<String>,
    /// `Some(Some(cfg))` sets default_model; `Some(None)` clears it; `None` keeps existing.
    pub default_model: Option<Option<ModelConfig>>,
    /// `Some(Some(budget))` sets token_budget; `Some(None)` clears it; `None` keeps existing.
    pub token_budget: Option<Option<TokenBudget>>,
    /// `Some(Some(path))` sets mcp_config_path; `Some(None)` clears it; `None` keeps existing.
    pub mcp_config_path: Option<Option<String>>,
    pub skills_paths: Option<Vec<String>>,
}

/// Pure deterministic persistence store for first-class `Project` records under
/// `<home>/projects/<slug>/project.json` (`PR-01`, `PR-08`, `[D58]`, `[D62]`, ADR 0014).
pub struct ProjectStore<F: WorkspaceFs + ?Sized> {
    home_dir: String,
    fs: Arc<F>,
    clock: Arc<dyn Clock>,
}

impl<F: WorkspaceFs + ?Sized> Clone for ProjectStore<F> {
    fn clone(&self) -> Self {
        Self {
            home_dir: self.home_dir.clone(),
            fs: Arc::clone(&self.fs),
            clock: Arc::clone(&self.clock),
        }
    }
}

impl<F: WorkspaceFs + ?Sized> ProjectStore<F> {
    pub fn new(home_dir: impl Into<String>, fs: Arc<F>, clock: Arc<dyn Clock>) -> Self {
        Self {
            home_dir: normalize_posix_path(&home_dir.into()),
            fs,
            clock,
        }
    }

    pub fn projects_root(&self) -> String {
        join_posix_path(&self.home_dir, "projects")
    }

    pub fn project_dir(&self, slug: &str) -> CoreResult<String> {
        validate_project_slug(slug)?;
        Ok(join_posix_path(&self.projects_root(), slug))
    }

    pub fn project_file(&self, slug: &str) -> CoreResult<String> {
        let dir = self.project_dir(slug)?;
        Ok(join_posix_path(&dir, "project.json"))
    }

    /// Create and atomically persist a new project record; fails closed on invalid slug or duplicate.
    pub async fn create(&self, req: CreateProjectRequest) -> CoreResult<ProjectRecord> {
        validate_project_slug(req.slug.as_str())?;
        let title = req.title.trim();
        if title.is_empty() {
            return Err(CoreError::InvalidEntry(
                "project title must not be empty".to_owned(),
            ));
        }
        let repo_raw = req.repo_path.trim();
        if repo_raw.is_empty() {
            return Err(CoreError::InvalidEntry(
                "project repo_path must not be empty".to_owned(),
            ));
        }

        let dir = self.project_dir(req.slug.as_str())?;
        let path = self.project_file(req.slug.as_str())?;
        if self.fs.exists(&path).await? {
            return Err(CoreError::InvalidState(format!(
                "project '{}' already exists",
                req.slug
            )));
        }

        let now_ms = self.clock.now_ms();
        let record = ProjectRecord {
            slug: req.slug,
            title: title.to_owned(),
            repo_path: normalize_posix_path(repo_raw),
            default_model: req.default_model,
            token_budget: req.token_budget,
            mcp_config_path: req
                .mcp_config_path
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty()),
            skills_paths: req
                .skills_paths
                .into_iter()
                .map(|p| normalize_posix_path(p.trim()))
                .filter(|p| !p.is_empty())
                .collect(),
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        self.fs.create_dir_all(&dir).await?;
        self.write_record(&path, &record).await?;
        Ok(record)
    }

    /// Load one project record by slug, failing closed on missing or corrupt JSON.
    pub async fn get(&self, slug: &str) -> CoreResult<ProjectRecord> {
        let path = self.project_file(slug)?;
        let raw = match self.fs.read_to_string(&path).await {
            Ok(raw) => raw,
            Err(CoreError::NotFound(_)) => {
                return Err(CoreError::NotFound(format!("project '{slug}'")));
            }
            Err(err) => return Err(err),
        };
        let record: ProjectRecord = serde_json::from_str(&raw).map_err(|err| {
            CoreError::InvalidEntry(format!("corrupt project record '{path}': {err}"))
        })?;
        if record.slug.as_str() != slug {
            return Err(CoreError::InvalidEntry(format!(
                "project slug mismatch in '{path}': expected '{slug}', found '{}'",
                record.slug
            )));
        }
        Ok(record)
    }

    /// List all persisted projects in deterministic `ProjectSlug` (`BTreeMap`) order (`PR-01`).
    pub async fn list(&self) -> CoreResult<Vec<ProjectRecord>> {
        let root = self.projects_root();
        if !self.fs.exists(&root).await? {
            return Ok(Vec::new());
        }
        let entries = match self.fs.list_dir(&root).await {
            Ok(entries) => entries,
            Err(CoreError::NotFound(_)) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let mut by_slug: BTreeMap<ProjectSlug, ProjectRecord> = BTreeMap::new();
        for entry in entries {
            if validate_project_slug(&entry).is_err() {
                continue;
            }
            let path = join_posix_path(&join_posix_path(&root, &entry), "project.json");
            if !self.fs.exists(&path).await? {
                continue;
            }
            let record = self.get(&entry).await?;
            by_slug.insert(record.slug.clone(), record);
        }
        Ok(by_slug.into_values().collect())
    }

    /// Update an existing project atomically and bump `updated_at_ms`.
    pub async fn update(&self, slug: &str, req: UpdateProjectRequest) -> CoreResult<ProjectRecord> {
        let mut record = self.get(slug).await?;
        if let Some(title) = req.title {
            let trimmed = title.trim();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidEntry(
                    "project title must not be empty".to_owned(),
                ));
            }
            record.title = trimmed.to_owned();
        }
        if let Some(repo_path) = req.repo_path {
            let trimmed = repo_path.trim();
            if trimmed.is_empty() {
                return Err(CoreError::InvalidEntry(
                    "project repo_path must not be empty".to_owned(),
                ));
            }
            record.repo_path = normalize_posix_path(trimmed);
        }
        if let Some(model_opt) = req.default_model {
            record.default_model = model_opt;
        }
        if let Some(budget_opt) = req.token_budget {
            record.token_budget = budget_opt;
        }
        if let Some(mcp_opt) = req.mcp_config_path {
            record.mcp_config_path = mcp_opt
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty());
        }
        if let Some(skills) = req.skills_paths {
            record.skills_paths = skills
                .into_iter()
                .map(|p| normalize_posix_path(p.trim()))
                .filter(|p| !p.is_empty())
                .collect();
        }
        record.updated_at_ms = self.clock.now_ms();
        let path = self.project_file(slug)?;
        self.write_record(&path, &record).await?;
        Ok(record)
    }

    /// Delete a project's `project.json` record and return the deleted snapshot.
    pub async fn delete(&self, slug: &str) -> CoreResult<ProjectRecord> {
        let record = self.get(slug).await?;
        let path = self.project_file(slug)?;
        self.fs.remove_file(&path).await?;
        Ok(record)
    }

    /// Verify a project's token budget has not been exhausted; fails closed if exceeded (`[D62]`).
    pub async fn check_budget(&self, slug: &str) -> CoreResult<Option<TokenBudget>> {
        let record = self.get(slug).await?;
        if let Some(ref budget) = record.token_budget
            && let Some(reason) = budget.exceeded()
        {
            return Err(CoreError::InvalidState(format!(
                "project '{slug}' {reason}"
            )));
        }
        Ok(record.token_budget)
    }

    /// Record turn token usage atomically into a project's `TokenBudget` (`[D62]`).
    ///
    /// Persists the updated spend first so tokens already consumed are never lost; callers should
    /// pair this with [`Self::check_budget`] before starting new turns.
    pub async fn record_usage(&self, slug: &str, usage: TokenUsage) -> CoreResult<ProjectRecord> {
        let mut record = self.get(slug).await?;
        if let Some(ref mut budget) = record.token_budget {
            budget.saturating_record(usage);
            record.updated_at_ms = self.clock.now_ms();
            let path = self.project_file(slug)?;
            self.write_record(&path, &record).await?;
        }
        Ok(record)
    }

    async fn write_record(&self, path: &str, record: &ProjectRecord) -> CoreResult<()> {
        let json = serde_json::to_string_pretty(record)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs.write_bytes(path, json.as_bytes()).await
    }
}
