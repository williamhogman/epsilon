//! Fail-closed loader for user-local `~/.config/epsilon/compute.json` (`PR-08`, `[D8]`, `[D59]`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use epsilon_core::{CoreError, CoreResult, validate_sandbox_env_key, validate_sandbox_slug};
use epsilon_proto::{AttachmentMode, ComputeBudget};
use serde::{Deserialize, Serialize};

/// Supported schema version for `~/.config/epsilon/compute.json`.
pub const COMPUTE_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted size of `compute.json` (512 KiB).
pub const MAX_COMPUTE_CONFIG_BYTES: usize = 512 * 1024;

/// Default deadline for `provider.hello` handshake (milliseconds; `"TBD, measure first"`).
pub const DEFAULT_HELLO_TIMEOUT_MS: u64 = 5_000;

/// Default deadline for `sandbox.status` and `sandbox.list` (milliseconds; `"TBD, measure first"`).
pub const DEFAULT_STATUS_TIMEOUT_MS: u64 = 15_000;

/// Default deadline for `sandbox.provision` and `sandbox.destroy` (milliseconds; `"TBD, measure first"`).
pub const DEFAULT_PROVISION_TIMEOUT_MS: u64 = 120_000;

/// Default deadline for `sandbox.exec` (milliseconds; `"TBD, measure first"`).
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 120_000;

/// Provider backend kind configured in `compute.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// External executable binary speaking `epsilon-compute-v1` NDJSON JSON-RPC 2.0 over stdio.
    #[default]
    External,
    /// Built-in host-local directory/process sandbox provider (zero external binary required).
    Local,
}

/// Validated configuration for a single provider entry in `~/.config/epsilon/compute.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEntry {
    #[serde(default)]
    pub kind: ProviderKind,
    /// Executable path or binary name for `ProviderKind::External` (invoked via argv, never `sh -c`).
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Root directory for `ProviderKind::Local` sandboxes (defaults to `<temp_dir>/epsilon-sandboxes`).
    #[serde(default)]
    pub root_dir: Option<String>,
    #[serde(default)]
    pub default_attachment: Option<AttachmentMode>,
    #[serde(default)]
    pub default_profile: Option<String>,
    #[serde(default = "default_provision_timeout_ms")]
    pub provision_timeout_ms: u64,
    #[serde(default = "default_exec_timeout_ms")]
    pub exec_timeout_ms: u64,
    #[serde(default)]
    pub relay_urls: Vec<String>,
}

const fn default_provision_timeout_ms() -> u64 {
    DEFAULT_PROVISION_TIMEOUT_MS
}

const fn default_exec_timeout_ms() -> u64 {
    DEFAULT_EXEC_TIMEOUT_MS
}

impl ProviderEntry {
    /// Construct an external stdio provider entry with default timeouts.
    pub fn external(command: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            kind: ProviderKind::External,
            command: Some(command.into()),
            args,
            env: BTreeMap::new(),
            root_dir: None,
            default_attachment: Some(AttachmentMode::RemoteExec),
            default_profile: None,
            provision_timeout_ms: DEFAULT_PROVISION_TIMEOUT_MS,
            exec_timeout_ms: DEFAULT_EXEC_TIMEOUT_MS,
            relay_urls: Vec::new(),
        }
    }

    /// Construct a built-in local sandbox provider entry rooted at `root_dir`.
    pub fn local(root_dir: Option<String>) -> Self {
        Self {
            kind: ProviderKind::Local,
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            root_dir,
            default_attachment: Some(AttachmentMode::RemoteExec),
            default_profile: None,
            provision_timeout_ms: DEFAULT_PROVISION_TIMEOUT_MS,
            exec_timeout_ms: DEFAULT_EXEC_TIMEOUT_MS,
            relay_urls: Vec::new(),
        }
    }
}

/// Validated root configuration loaded from user-local `~/.config/epsilon/compute.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub default_provider: Option<String>,
    #[serde(default)]
    pub budget: ComputeBudget,
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderEntry>,
}

impl Default for ComputeConfig {
    fn default() -> Self {
        Self {
            schema_version: COMPUTE_CONFIG_SCHEMA_VERSION,
            default_provider: None,
            budget: ComputeBudget::default(),
            providers: BTreeMap::new(),
        }
    }
}

impl ComputeConfig {
    /// Resolve the default user-local compute config path (`~/.config/epsilon/compute.json`).
    pub fn default_path() -> Option<PathBuf> {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("epsilon")
                .join("compute.json")
        })
    }

    /// Load and validate `compute.json` from disk, enforcing fail-closed Unix `0600`/`0400`
    /// permissions (`PR-08`). Returns `Ok(None)` if the file does not exist.
    pub fn load_optional_from_path(path: &Path) -> CoreResult<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        Self::load_from_path(path).map(Some)
    }

    /// Load and validate `compute.json` from `path`, failing closed on insecure file permissions,
    /// oversized files, unknown fields, or invalid provider entries (`PR-08`).
    pub fn load_from_path(path: &Path) -> CoreResult<Self> {
        let meta = std::fs::metadata(path).map_err(|err| {
            CoreError::Io(format!(
                "failed reading compute config metadata '{}': {err}",
                path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(CoreError::InvalidState(format!(
                "compute config '{}' must be a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_COMPUTE_CONFIG_BYTES as u64 {
            return Err(CoreError::InvalidState(format!(
                "compute config '{}' exceeds maximum size of {MAX_COMPUTE_CONFIG_BYTES} bytes",
                path.display()
            )));
        }
        enforce_private_file_permissions(path, &meta)?;

        let raw = std::fs::read_to_string(path).map_err(|err| {
            CoreError::Io(format!(
                "failed reading compute config '{}': {err}",
                path.display()
            ))
        })?;
        Self::from_json_str(&raw)
    }

    /// Parse and strictly validate a `compute.json` string (`PR-08`).
    pub fn from_json_str(raw: &str) -> CoreResult<Self> {
        if raw.len() > MAX_COMPUTE_CONFIG_BYTES {
            return Err(CoreError::InvalidEntry(format!(
                "compute.json exceeds maximum size of {MAX_COMPUTE_CONFIG_BYTES} bytes"
            )));
        }
        if raw.contains('\0') {
            return Err(CoreError::InvalidEntry(
                "compute.json must not contain NUL bytes".to_owned(),
            ));
        }

        let cfg: Self = serde_json::from_str(raw)
            .map_err(|err| CoreError::InvalidEntry(format!("malformed compute.json: {err}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate schema invariants across all configured providers.
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema_version != COMPUTE_CONFIG_SCHEMA_VERSION {
            return Err(CoreError::InvalidEntry(format!(
                "unsupported compute.json schema_version {} (expected {COMPUTE_CONFIG_SCHEMA_VERSION})",
                self.schema_version
            )));
        }

        if let Some(ref default_name) = self.default_provider {
            validate_sandbox_slug("default_provider", default_name)?;
            if !self.providers.contains_key(default_name) {
                return Err(CoreError::InvalidEntry(format!(
                    "default_provider '{default_name}' is not present in compute.json 'providers'"
                )));
            }
        }

        for (name, entry) in &self.providers {
            validate_sandbox_slug("provider name", name)?;
            validate_provider_entry(name, entry)?;
        }

        Ok(())
    }
}

fn validate_provider_entry(name: &str, entry: &ProviderEntry) -> CoreResult<()> {
    if entry.provision_timeout_ms == 0 {
        return Err(CoreError::InvalidEntry(format!(
            "provider '{name}' provision_timeout_ms must be > 0"
        )));
    }
    if entry.exec_timeout_ms == 0 {
        return Err(CoreError::InvalidEntry(format!(
            "provider '{name}' exec_timeout_ms must be > 0"
        )));
    }

    match entry.kind {
        ProviderKind::External => {
            let cmd = entry.command.as_deref().map(str::trim).unwrap_or("");
            if cmd.is_empty() {
                return Err(CoreError::InvalidEntry(format!(
                    "external provider '{name}' requires non-empty 'command'"
                )));
            }
            if cmd.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(CoreError::InvalidEntry(format!(
                    "external provider '{name}' command contains control characters"
                )));
            }
        }
        ProviderKind::Local => {
            if let Some(ref root) = entry.root_dir
                && (root.trim().is_empty() || root.contains('\0'))
            {
                return Err(CoreError::InvalidEntry(format!(
                    "local provider '{name}' root_dir must be non-empty without NUL"
                )));
            }
        }
    }

    for arg in &entry.args {
        if arg.contains('\0') {
            return Err(CoreError::InvalidEntry(format!(
                "provider '{name}' args must not contain NUL bytes"
            )));
        }
    }
    for (k, v) in &entry.env {
        validate_sandbox_env_key(k)?;
        if v.contains('\0') {
            return Err(CoreError::InvalidEntry(format!(
                "provider '{name}' env value for '{k}' must not contain NUL bytes"
            )));
        }
    }
    if let Some(ref profile) = entry.default_profile {
        validate_sandbox_slug("default_profile", profile)?;
    }
    for url in &entry.relay_urls {
        let trimmed = url.trim();
        if !(trimmed.starts_with("https://") || trimmed.starts_with("wss://"))
            || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(CoreError::InvalidEntry(format!(
                "provider '{name}' relay_url '{url}' must be a valid https:// or wss:// URL"
            )));
        }
    }

    Ok(())
}

#[cfg(unix)]
fn enforce_private_file_permissions(path: &Path, meta: &std::fs::Metadata) -> CoreResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(CoreError::InvalidState(format!(
            "refusing to load compute config '{}' with insecure permissions {:04o}; expected mode 0600 or 0400 (PR-08)",
            path.display(),
            mode
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_private_file_permissions(_path: &Path, _meta: &std::fs::Metadata) -> CoreResult<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_config_fails_closed_on_missing_approval_bad_schema_and_insecure_perms() {
        let raw = r#"{
            "schema_version": 1,
            "default_provider": "docker-local",
            "budget": {
                "max_instances": 4,
                "max_spend_cents": 2000
            },
            "providers": {
                "docker-local": {
                    "command": "epsilon-provider-docker",
                    "args": ["--network", "bridge"],
                    "default_attachment": "remote_exec",
                    "default_profile": "ubuntu-dev"
                }
            }
        }"#;
        let cfg = ComputeConfig::from_json_str(raw).expect("parse valid compute.json");
        assert!(!cfg.budget.owner_approved);
        assert_eq!(cfg.budget.max_instances, 4);
        assert_eq!(cfg.providers["docker-local"].kind, ProviderKind::External);

        // Wrong schema version rejected.
        assert!(ComputeConfig::from_json_str(r#"{"schema_version":2}"#).is_err());

        // Missing default_provider target rejected.
        assert!(
            ComputeConfig::from_json_str(
                r#"{"schema_version":1,"default_provider":"ghost","providers":{}}"#
            )
            .is_err()
        );

        // Unknown fields rejected.
        assert!(
            ComputeConfig::from_json_str(r#"{"schema_version":1,"extra_field":true}"#).is_err()
        );

        // Unix 0600 check.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("compute.json");
            std::fs::write(&path, raw).expect("write");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 0644");
            let err = ComputeConfig::load_from_path(&path)
                .expect_err("0644 compute.json must fail closed");
            assert!(err.to_string().contains("0600"), "err={err}");

            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
            ComputeConfig::load_from_path(&path).expect("0600 compute.json loads");
        }
    }
}
