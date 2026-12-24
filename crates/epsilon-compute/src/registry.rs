//! Daemon compute provider registry enforcing one unified fail-closed `[D8]` budget across all
//! configured external and local sandbox providers (`epsilon-compute-v1`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_core::{
    BudgetedSandboxManager, Clock, CoreError, CoreResult, RngSource, SandboxDestroyOutcome,
    SandboxExecTransport, SandboxProvider, SandboxReconcileReport, SharedComputeBudget,
    is_definite_pre_allocation_rejection,
};
use epsilon_proto::{
    AttachmentMode, ComputeBudget, ComputeProviderInfo, ProviderCapabilities, SandboxHandle,
    SandboxSalvageFormat, SandboxSalvageResult, SandboxSpec,
};

use crate::config::{ComputeConfig, DEFAULT_EXEC_TIMEOUT_MS, ProviderEntry, ProviderKind};
use crate::local::LocalComputeProvider;
use crate::remote_exec::RemoteProcessRunner;
use crate::remote_fs::RemoteWorkspaceFs;
use crate::stdio::ExternalComputeProvider;

struct RegisteredProvider {
    kind: ProviderKind,
    entry: ProviderEntry,
    manager: Arc<BudgetedSandboxManager>,
    exec_transport: Option<Arc<dyn SandboxExecTransport>>,
    /// Tracks whether startup/lazy inventory reconciliation has succeeded for this provider (`[D8]`).
    reconciled: Arc<tokio::sync::Mutex<bool>>,
}

/// Registry managing all configured compute providers behind one shared fail-closed
/// [`SharedComputeBudget`] (`[D8]`, `PR-04`, `PR-08`, `PR-09`).
pub struct ComputeRegistry {
    budget: Arc<SharedComputeBudget>,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
    default_provider: Option<String>,
    providers: BTreeMap<String, RegisteredProvider>,
    config_error: Option<String>,
}

impl ComputeRegistry {
    /// Construct an empty registry with fail-closed zero budget.
    pub fn empty(clock: Arc<dyn Clock>, rng: Arc<dyn RngSource>) -> Self {
        Self {
            budget: Arc::new(SharedComputeBudget::new(
                ComputeBudget::default(),
                Arc::clone(&clock),
            )),
            clock,
            rng,
            default_provider: None,
            providers: BTreeMap::new(),
            config_error: None,
        }
    }

    /// Construct a fail-closed registry recording a `compute.json` load error (for example
    /// insecure file permissions `0644` or malformed schema) so `compute.*` RPCs report the exact
    /// remediation without crashing the daemon (`PR-08`).
    pub fn with_config_error(
        error: impl Into<String>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        let mut reg = Self::empty(clock, rng);
        reg.config_error = Some(error.into());
        reg
    }

    /// Build a registry from a validated [`ComputeConfig`].
    pub fn from_config(
        config: ComputeConfig,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> CoreResult<Self> {
        config.validate()?;
        let shared_budget = Arc::new(SharedComputeBudget::new(
            config.budget.clone(),
            Arc::clone(&clock),
        ));
        let mut providers = BTreeMap::new();
        for (name, entry) in config.providers {
            match entry.kind {
                ProviderKind::External => {
                    let ext = Arc::new(ExternalComputeProvider::from_entry(&name, &entry)?);
                    let manager = Arc::new(BudgetedSandboxManager::with_shared_budget(
                        Arc::clone(&ext) as Arc<dyn SandboxProvider>,
                        Arc::clone(&shared_budget),
                    ));
                    providers.insert(
                        name,
                        RegisteredProvider {
                            kind: ProviderKind::External,
                            entry,
                            manager,
                            exec_transport: Some(ext as Arc<dyn SandboxExecTransport>),
                            reconciled: Arc::new(tokio::sync::Mutex::new(false)),
                        },
                    );
                }
                ProviderKind::Local => {
                    let root_dir = entry
                        .root_dir
                        .as_ref()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| std::env::temp_dir().join("epsilon-sandboxes"));
                    let local = Arc::new(LocalComputeProvider::new(
                        &name,
                        root_dir,
                        Arc::clone(&clock),
                        Arc::clone(&rng),
                    ));
                    let manager = Arc::new(BudgetedSandboxManager::with_shared_budget(
                        Arc::clone(&local) as Arc<dyn SandboxProvider>,
                        Arc::clone(&shared_budget),
                    ));
                    providers.insert(
                        name,
                        RegisteredProvider {
                            kind: ProviderKind::Local,
                            entry,
                            manager,
                            exec_transport: Some(local as Arc<dyn SandboxExecTransport>),
                            reconciled: Arc::new(tokio::sync::Mutex::new(false)),
                        },
                    );
                }
            }
        }
        Ok(Self {
            budget: shared_budget,
            clock,
            rng,
            default_provider: config.default_provider,
            providers,
            config_error: None,
        })
    }

    /// Load from `~/.config/epsilon/compute.json` if present; missing file yields an empty
    /// registry, while insecure permissions or invalid JSON yields a fail-closed error registry.
    pub fn load_default_or_error(clock: Arc<dyn Clock>, rng: Arc<dyn RngSource>) -> Self {
        let Some(path) = ComputeConfig::default_path() else {
            return Self::empty(clock, rng);
        };
        Self::load_from_path_or_error(&path, clock, rng)
    }

    /// Load from `path` if present; missing file yields an empty registry, while insecure
    /// permissions or invalid JSON yields a fail-closed error registry.
    pub fn load_from_path_or_error(
        path: &Path,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        match ComputeConfig::load_optional_from_path(path) {
            Ok(None) => Self::empty(clock, rng),
            Ok(Some(cfg)) => match Self::from_config(cfg, Arc::clone(&clock), Arc::clone(&rng)) {
                Ok(reg) => reg,
                Err(err) => Self::with_config_error(err.to_string(), clock, rng),
            },
            Err(err) => Self::with_config_error(err.to_string(), clock, rng),
        }
    }

    /// Programmatically register a custom [`SandboxProvider`] (and optional
    /// [`SandboxExecTransport`]) into this registry, sharing its unified [`SharedComputeBudget`].
    pub fn register_custom(
        &mut self,
        name: impl Into<String>,
        kind: ProviderKind,
        entry: ProviderEntry,
        provider: Arc<dyn SandboxProvider>,
        exec_transport: Option<Arc<dyn SandboxExecTransport>>,
    ) {
        let name = name.into();
        let manager = Arc::new(BudgetedSandboxManager::with_shared_budget(
            provider,
            Arc::clone(&self.budget),
        ));
        self.providers.insert(
            name,
            RegisteredProvider {
                kind,
                entry,
                manager,
                exec_transport,
                reconciled: Arc::new(tokio::sync::Mutex::new(false)),
            },
        );
    }

    /// Return any fail-closed config load error captured at startup.
    pub fn config_error(&self) -> Option<&str> {
        self.config_error.as_deref()
    }

    /// Return `true` when zero providers are configured.
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    /// Return the configured default provider name, if any.
    pub fn default_provider(&self) -> Option<&str> {
        self.default_provider.as_deref()
    }

    /// Return a deterministic snapshot of the unified [`ComputeBudget`].
    pub fn budget(&self) -> ComputeBudget {
        self.budget.snapshot()
    }

    /// Toggle owner approval on the unified compute budget (`[D8]`).
    pub fn set_owner_approved(&self, approved: bool) {
        self.budget.set_owner_approved(approved);
    }

    fn ensure_healthy_config(&self) -> CoreResult<()> {
        if let Some(ref err) = self.config_error {
            return Err(CoreError::InvalidState(err.clone()));
        }
        Ok(())
    }

    /// Resolve a provider name (falling back to `default_provider` when `None`).
    pub fn resolve_provider_name(&self, requested: Option<&str>) -> CoreResult<String> {
        self.ensure_healthy_config()?;
        if let Some(name) = requested.map(str::trim).filter(|s| !s.is_empty()) {
            if self.providers.contains_key(name) {
                return Ok(name.to_owned());
            }
            return Err(CoreError::NotFound(format!(
                "compute provider '{name}' is not configured in ~/.config/epsilon/compute.json"
            )));
        }
        if let Some(ref default_name) = self.default_provider {
            return Ok(default_name.clone());
        }
        if self.providers.len() == 1
            && let Some(only) = self.providers.keys().next()
        {
            return Ok(only.clone());
        }
        Err(CoreError::InvalidState(
            "no compute provider specified and no default_provider configured in compute.json"
                .to_owned(),
        ))
    }

    fn get_provider(&self, name: &str) -> CoreResult<&RegisteredProvider> {
        self.ensure_healthy_config()?;
        self.providers.get(name).ok_or_else(|| {
            CoreError::NotFound(format!(
                "compute provider '{name}' is not configured in ~/.config/epsilon/compute.json"
            ))
        })
    }

    /// Query capabilities for a single configured provider (resolving `default_provider` when `None`).
    pub async fn capabilities(&self, provider: Option<&str>) -> CoreResult<ProviderCapabilities> {
        let provider_name = self.resolve_provider_name(provider)?;
        self.get_provider(&provider_name)?
            .manager
            .capabilities()
            .await
    }

    /// Ensure startup/lazy inventory reconciliation has completed for one provider (`[D8]`).
    ///
    /// Idempotent across repeated calls: once a provider's live inventory has been established,
    /// subsequent calls return `Ok(())` without double-counting. If `sandbox.list` fails, returns
    /// an error and leaves the provider unreconciled so allocations fail closed.
    pub async fn ensure_provider_reconciled(&self, name: &str) -> CoreResult<()> {
        let reg = self.get_provider(name)?;
        let mut reconciled = reg.reconciled.lock().await;
        if *reconciled {
            return Ok(());
        }
        reg.manager.reconcile().await?;
        *reconciled = true;
        Ok(())
    }

    /// Ensure inventory has been established across ALL configured providers before accepting any
    /// allocation against the shared [`ComputeBudget`] (`[D8]`, RFC §6.4 & §9.2).
    ///
    /// Fails closed if any configured provider's live inventory cannot be established.
    pub async fn ensure_reconciled_for_allocation(&self) -> CoreResult<()> {
        self.ensure_healthy_config()?;
        let mut failures = Vec::new();
        for name in self.providers.keys() {
            if let Err(err) = self.ensure_provider_reconciled(name).await {
                failures.push(format!("'{name}': {err}"));
            }
        }
        if !failures.is_empty() {
            return Err(CoreError::ComputeProviderUnavailable(format!(
                "refusing compute allocation because live sandbox inventory could not be reconciled for provider(s) {} ([D8])",
                failures.join("; ")
            )));
        }
        Ok(())
    }

    /// Probe all configured providers and return their capabilities and availability (`PR-04`: a
    /// failing provider reports `available: false` with its error without breaking other providers).
    pub async fn list_providers(&self) -> CoreResult<Vec<ComputeProviderInfo>> {
        self.ensure_healthy_config()?;
        let mut out = Vec::with_capacity(self.providers.len());
        for (name, reg) in &self.providers {
            let kind = match reg.kind {
                ProviderKind::External => "external",
                ProviderKind::Local => "local",
            }
            .to_owned();
            match reg.manager.capabilities().await {
                Ok(capabilities) => {
                    // Best-effort lazy reconciliation so budget counts stay accurate once healthy.
                    let _ = self.ensure_provider_reconciled(name).await;
                    out.push(ComputeProviderInfo {
                        name: name.clone(),
                        kind,
                        default_attachment: reg.entry.default_attachment,
                        default_profile: reg.entry.default_profile.clone(),
                        capabilities,
                        available: true,
                        error: None,
                    });
                }
                Err(err) => out.push(ComputeProviderInfo {
                    name: name.clone(),
                    kind,
                    default_attachment: reg.entry.default_attachment,
                    default_profile: reg.entry.default_profile.clone(),
                    capabilities: ProviderCapabilities::default(),
                    available: false,
                    error: Some(err.to_string()),
                }),
            }
        }
        Ok(out)
    }

    /// Provision a sandbox, establishing live inventory first (`[D8]`) and filling in configured
    /// provider defaults (`default_profile`, `default_attachment`) when omitted on `spec`.
    pub async fn provision(
        &self,
        mut spec: SandboxSpec,
        explicit_owner_approval: bool,
    ) -> CoreResult<SandboxHandle> {
        let provider_name = self.resolve_provider_name(if spec.provider.trim().is_empty() {
            None
        } else {
            Some(&spec.provider)
        })?;
        self.ensure_reconciled_for_allocation().await?;
        spec.provider = provider_name.clone();
        let reg = self.get_provider(&provider_name)?;
        if spec.profile.is_none() {
            spec.profile = reg.entry.default_profile.clone();
        }
        if spec.attachment.is_none() {
            spec.attachment = reg
                .entry
                .default_attachment
                .or(Some(AttachmentMode::RemoteExec));
        }
        let result = reg
            .manager
            .provision_with_approval(&spec, explicit_owner_approval)
            .await;
        if let Err(ref err) = result
            && !is_definite_pre_allocation_rejection(err)
        {
            // Uncertain allocation outcome: require fresh inventory reconciliation on subsequent
            // queries/allocations while keeping the conservative budget reservation active (`[D8]`).
            *reg.reconciled.lock().await = false;
        }
        result
    }

    /// Query sandbox status by provider and sandbox ID.
    pub async fn status(&self, provider: Option<&str>, id: &str) -> CoreResult<SandboxHandle> {
        let provider_name = self.resolve_provider_name(provider)?;
        self.get_provider(&provider_name)?.manager.status(id).await
    }

    /// List sandboxes across one provider or all configured providers in deterministic order,
    /// reconciling any not-yet-reconciled provider so pre-existing live handles appear in
    /// `--orphans` and `budget.active_instances` without double-counting.
    pub async fn list(
        &self,
        provider: Option<&str>,
        orphans_only: bool,
    ) -> CoreResult<Vec<SandboxHandle>> {
        self.ensure_healthy_config()?;
        let names: Vec<String> = if let Some(p) = provider.map(str::trim).filter(|s| !s.is_empty())
        {
            let resolved = self.resolve_provider_name(Some(p))?;
            vec![resolved]
        } else {
            self.providers.keys().cloned().collect()
        };

        let mut all = Vec::new();
        for name in names {
            self.ensure_provider_reconciled(&name).await?;
            let reg = self.get_provider(&name)?;
            let handles = reg.manager.list().await?;
            if orphans_only {
                let orphans: std::collections::BTreeSet<String> =
                    reg.manager.orphan_ids().into_iter().collect();
                for h in handles {
                    if orphans.contains(&h.id) {
                        all.push(h);
                    }
                }
            } else {
                all.extend(handles);
            }
        }
        all.sort_by(|a, b| (&a.provider, &a.id).cmp(&(&b.provider, &b.id)));
        Ok(all)
    }

    /// Destroy a sandbox with `PR-09` dirty-workspace protection.
    pub async fn destroy(&self, provider: Option<&str>, id: &str, force: bool) -> CoreResult<()> {
        let provider_name = self.resolve_provider_name(provider)?;
        self.get_provider(&provider_name)?
            .manager
            .destroy(id, force)
            .await
    }

    /// Export salvage archive without destroying the sandbox (`PR-09`).
    pub async fn salvage(
        &self,
        provider: Option<&str>,
        id: &str,
        format: SandboxSalvageFormat,
    ) -> CoreResult<SandboxSalvageResult> {
        let provider_name = self.resolve_provider_name(provider)?;
        self.get_provider(&provider_name)?
            .manager
            .salvage(id, format)
            .await
    }

    /// Export salvage archive and then destroy the sandbox (`PR-09`).
    pub async fn salvage_and_destroy(
        &self,
        provider: Option<&str>,
        id: &str,
        format: SandboxSalvageFormat,
    ) -> CoreResult<SandboxDestroyOutcome> {
        let provider_name = self.resolve_provider_name(provider)?;
        self.get_provider(&provider_name)?
            .manager
            .salvage_and_destroy(id, format)
            .await
    }

    /// Reconcile pre-existing sandboxes across all configured providers on daemon startup (`[D8]`).
    ///
    /// Reconciles every configured provider (recording each provider that succeeds without
    /// double-counting on repeat calls) and returns an error if any provider's inventory could not
    /// be established so callers never silently assume zero active instances.
    pub async fn reconcile_all(&self) -> CoreResult<BTreeMap<String, SandboxReconcileReport>> {
        self.ensure_healthy_config()?;
        let mut reports = BTreeMap::new();
        let mut failures = Vec::new();
        for (name, reg) in &self.providers {
            let mut reconciled = reg.reconciled.lock().await;
            match reg.manager.reconcile().await {
                Ok(report) => {
                    *reconciled = true;
                    reports.insert(name.clone(), report);
                }
                Err(err) => {
                    failures.push(format!("'{name}': {err}"));
                }
            }
        }
        if !failures.is_empty() {
            return Err(CoreError::ComputeProviderUnavailable(format!(
                "compute startup reconciliation failed for provider(s) {}: allocations remain fail-closed until inventory succeeds",
                failures.join("; ")
            )));
        }
        Ok(reports)
    }

    /// Build a [`RemoteProcessRunner`] bound to an active `RemoteExec` sandbox.
    pub fn remote_runner_for(
        &self,
        handle: &SandboxHandle,
    ) -> CoreResult<Arc<RemoteProcessRunner>> {
        self.remote_runner_for_with_options(handle, None, None)
    }

    /// Build a [`RemoteProcessRunner`] bound to an active `RemoteExec` sandbox with optional host
    /// spill/task log directory and reactive task-exit callback (`BOX-04`, `BOX-07`).
    pub fn remote_runner_for_with_options(
        &self,
        handle: &SandboxHandle,
        logs_dir: Option<PathBuf>,
        exit_callback: Option<crate::remote_exec::TaskExitCallback>,
    ) -> CoreResult<Arc<RemoteProcessRunner>> {
        let reg = self.get_provider(&handle.provider)?;
        let transport = reg.exec_transport.as_ref().ok_or_else(|| {
            CoreError::InvalidState(format!(
                "provider '{}' does not expose a RemoteExec transport",
                handle.provider
            ))
        })?;
        let mut runner = RemoteProcessRunner::new(
            Arc::clone(transport),
            handle.id.clone(),
            handle.workspace_path.clone(),
            if reg.entry.exec_timeout_ms > 0 {
                reg.entry.exec_timeout_ms
            } else {
                DEFAULT_EXEC_TIMEOUT_MS
            },
            Arc::clone(&self.clock),
            Arc::clone(&self.rng),
        );
        if let Some(dir) = logs_dir {
            runner = runner.with_logs_dir(dir);
        }
        if let Some(cb) = exit_callback {
            runner = runner.with_exit_callback(cb);
        }
        Ok(Arc::new(runner))
    }

    /// Build a [`RemoteWorkspaceFs`] bound to an active `RemoteExec` sandbox.
    pub fn remote_fs_for(&self, handle: &SandboxHandle) -> CoreResult<Arc<RemoteWorkspaceFs>> {
        let reg = self.get_provider(&handle.provider)?;
        let transport = reg.exec_transport.as_ref().ok_or_else(|| {
            CoreError::InvalidState(format!(
                "provider '{}' does not expose a RemoteExec file transport",
                handle.provider
            ))
        })?;
        Ok(Arc::new(RemoteWorkspaceFs::new(
            Arc::clone(transport),
            handle.id.clone(),
            handle.workspace_path.clone(),
        )))
    }
}
