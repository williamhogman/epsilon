//! Effortless onboarding and diagnostics (`epsilon setup`, `epsilon doctor`, `epsilon init`)
//! plus shared git/project detection helpers used by `epsilon project add`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use epsilon_core::{
    PROJECT_CONFIG_FILENAME, parse_project_config, render_default_epsilon_toml,
    validate_project_slug,
};
use epsilon_daemon::RpcClient;
use serde::Serialize;
use serde_json::{Value, json};

use super::service::{ensure_private_dir, write_file_atomic_mode};
use super::tui_web::{WEB_WASM_BUILD_HINT, resolve_web_wasm_source};
use super::{
    CliError, CliResult, DoctorArgs, InitArgs, SetupArgs, SetupProvider, print_json,
    resolve_local_workspace,
};
use crate::connect::{
    ConnectError, DEFAULT_AUTOSTART_TIMEOUT, DaemonEndpoints, DaemonLaunchOptions,
    connect_local_daemon, connect_local_daemon_with_launch_options,
};

/// Detected local authentication sources (never holding raw secret values in reports).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct DetectedAuthSources {
    pub env_gemini_api_key: bool,
    pub env_google_api_key: bool,
    pub env_google_oauth_access_token: bool,
    pub env_openai_api_key: bool,
    pub env_vertex_adc: bool,
    pub env_vertex_project: bool,
    pub daemon_env_exists: bool,
    pub daemon_env_keys: Vec<String>,
    pub gcloud_adc_path: Option<String>,
}

impl DetectedAuthSources {
    pub fn any_configured(&self) -> bool {
        has_effective_provider_auth(self, &BTreeMap::new(), None)
    }
}

/// Detect existing credentials without reading or logging secret values.
pub fn detect_auth_sources(home_dir: &Path) -> DetectedAuthSources {
    let user_home = dirs::home_dir();
    detect_auth_sources_with(home_dir, |k| std::env::var(k).ok(), user_home.as_deref())
}

/// Pure, hermetic credential-source detector suitable for deterministic unit tests.
pub(crate) fn detect_auth_sources_with<F>(
    home_dir: &Path,
    env_lookup: F,
    user_home: Option<&Path>,
) -> DetectedAuthSources
where
    F: Fn(&str) -> Option<String>,
{
    let non_empty = |key: &str| env_lookup(key).is_some_and(|v| !v.trim().is_empty());
    let env_gemini_api_key = non_empty("GEMINI_API_KEY");
    let env_google_api_key = non_empty("GOOGLE_API_KEY");
    let env_google_oauth_access_token = non_empty("GOOGLE_OAUTH_ACCESS_TOKEN");
    let env_openai_api_key = non_empty("OPENAI_API_KEY");
    let env_vertex_adc = non_empty("GOOGLE_APPLICATION_CREDENTIALS");
    let env_vertex_project = non_empty("GOOGLE_CLOUD_PROJECT") || non_empty("VERTEX_PROJECT");

    let env_path = home_dir.join("daemon.env");
    let (daemon_env_exists, daemon_env_keys) = match fs::read_to_string(&env_path) {
        Ok(raw) => (true, parse_env_file_keys(&raw)),
        Err(_) => (env_path.exists(), Vec::new()),
    };

    let gcloud_adc_path =
        find_gcloud_adc_path_with(&env_lookup, user_home).map(|p| p.display().to_string());

    DetectedAuthSources {
        env_gemini_api_key,
        env_google_api_key,
        env_google_oauth_access_token,
        env_openai_api_key,
        env_vertex_adc,
        env_vertex_project,
        daemon_env_exists,
        daemon_env_keys,
        gcloud_adc_path,
    }
}

fn find_gcloud_adc_path_with<F>(env_lookup: &F, user_home: Option<&Path>) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = env_lookup("GOOGLE_APPLICATION_CREDENTIALS") {
        let trimmed = raw.trim();
        let p = PathBuf::from(trimmed);
        if !trimmed.is_empty() && p.is_file() {
            return Some(p);
        }
    }
    if let Some(raw_cfg) = env_lookup("CLOUDSDK_CONFIG") {
        let trimmed = raw_cfg.trim();
        if !trimmed.is_empty() {
            let adc = PathBuf::from(trimmed).join("application_default_credentials.json");
            if adc.is_file() {
                return Some(adc);
            }
        }
    }
    let home = user_home?;
    let default_adc = home
        .join(".config")
        .join("gcloud")
        .join("application_default_credentials.json");
    if default_adc.is_file() {
        return Some(default_adc);
    }
    None
}

/// Extract non-empty key names from a `daemon.env` file (never returning secret values).
pub fn parse_env_file_keys(raw: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        if let Some((k, v)) = body.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
            if !key.is_empty() && !val.is_empty() {
                keys.push(key.to_owned());
            }
        }
    }
    keys
}

/// Merge key/value updates into an env file payload while preserving comments and unrelated keys.
pub fn merge_daemon_env_contents(
    existing: Option<&str>,
    updates: &BTreeMap<String, String>,
) -> CliResult<String> {
    for (k, v) in updates {
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(CliError::Usage(format!(
                "invalid daemon.env variable name '{k}'"
            )));
        }
        if v.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
            return Err(CliError::Usage(format!(
                "daemon.env value for '{k}' must not contain newlines or NUL bytes"
            )));
        }
    }

    let mut remaining = updates.clone();
    let mut out_lines: Vec<String> = Vec::new();

    if let Some(raw) = existing {
        for line in raw.lines() {
            let trimmed = line.trim();
            let candidate = trimmed.strip_prefix("export ").unwrap_or(trimmed);
            if !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && let Some((lhs, _)) = candidate.split_once('=')
            {
                let key = lhs.trim();
                if updates.contains_key(key) {
                    if let Some(new_val) = remaining.remove(key) {
                        out_lines.push(format!("{key}={}", format_env_value(&new_val)));
                    }
                    // Drop any subsequent duplicate occurrences of an updated key so stale entries
                    // cannot override the freshly written value.
                    continue;
                }
            }
            out_lines.push(line.to_owned());
        }
    } else {
        out_lines.push("# epsilon daemon runtime environment (mode 0600)".to_owned());
        out_lines.push(
            "# Managed by `epsilon setup`. Never commit this file to version control.".to_owned(),
        );
    }

    for (k, v) in remaining {
        out_lines.push(format!("{k}={}", format_env_value(&v)));
    }

    let mut rendered = out_lines.join("\n");
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

fn format_env_value(val: &str) -> String {
    if val
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '@'))
    {
        val.to_owned()
    } else {
        let escaped = val.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

/// Atomically write or update `<home_dir>/daemon.env` with mode `0600`, creating `<home_dir>`
/// as mode `0700` if needed.
pub fn upsert_daemon_env_file(
    home_dir: &Path,
    updates: &BTreeMap<String, String>,
) -> CliResult<PathBuf> {
    ensure_private_dir(home_dir, "epsilon home directory")?;
    let env_path = home_dir.join("daemon.env");
    let existing = match fs::symlink_metadata(&env_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing symlink '{}' for daemon.env",
                    env_path.display()
                )));
            }
            Some(fs::read_to_string(&env_path)?)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(CliError::Io(err)),
    };
    let merged = merge_daemon_env_contents(existing.as_deref(), updates)?;
    write_file_atomic_mode(&env_path, merged.as_bytes(), 0o600, "daemon.env")?;
    Ok(env_path)
}

/// Read a line from stdin with terminal echo disabled when stdin is a Unix TTY (for API keys).
fn read_secret_from_tty(prompt: &str) -> CliResult<String> {
    print!("{prompt}");
    let _ = io::stdout().flush();

    #[cfg(unix)]
    struct EchoGuard {
        fd: libc::c_int,
        orig: libc::termios,
        active: bool,
    }

    #[cfg(unix)]
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.active {
                // SAFETY: `self.orig` was captured from `tcgetattr(self.fd)`.
                unsafe {
                    let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
                }
            }
        }
    }

    #[cfg(unix)]
    let _guard = {
        use std::os::unix::io::AsRawFd;
        let fd = io::stdin().as_raw_fd();
        let mut orig = std::mem::MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: `fd` is stdin; `tcgetattr` initializes `orig` on success.
        let got = unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) };
        if got == 0 {
            let orig = unsafe { orig.assume_init() };
            let mut noecho = orig;
            noecho.c_lflag &= !libc::ECHO;
            let set = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };
            EchoGuard {
                fd,
                orig,
                active: set == 0,
            }
        } else {
            EchoGuard {
                fd,
                orig: unsafe { std::mem::zeroed() },
                active: false,
            }
        }
    };

    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    println!();
    Ok(line.trim().to_owned())
}

fn read_line_prompt(prompt: &str) -> CliResult<String> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

/// Auto-detected git repository metadata for `epsilon project add` and `epsilon setup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedRepoInfo {
    pub repo_root: String,
    pub is_git_repo: bool,
    pub origin_remote: Option<String>,
    pub derived_slug: String,
    pub derived_title: String,
}

/// Sanitize an arbitrary directory or repository name into a valid lowercase `ProjectSlug`.
pub fn derive_project_slug(raw_name: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in raw_name.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' {
            slug.push(lower);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches(|c| c == '-' || c == '_');
    let mut out = if trimmed.is_empty() {
        "project".to_owned()
    } else if !trimmed.as_bytes()[0].is_ascii_alphanumeric() {
        format!("p-{trimmed}")
    } else {
        trimmed.to_owned()
    };
    if out.len() > 64 {
        out.truncate(64);
    }
    if validate_project_slug(&out).is_err() {
        return "project".to_owned();
    }
    out
}

/// Detect repository root (`git rev-parse --show-toplevel`, falling back to canonical path),
/// `origin` remote URL, and clean default slug/title.
pub fn detect_repo_info(path: Option<&Path>) -> CliResult<DetectedRepoInfo> {
    let base = resolve_local_workspace(path)?;
    let git_top = StdCommand::new("git")
        .arg("-C")
        .arg(&base)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let (repo_root, is_git_repo) = match git_top {
        Some(top) => {
            let resolved = resolve_local_workspace(Some(Path::new(&top))).unwrap_or(top);
            (resolved, true)
        }
        None => (base, false),
    };

    let origin_remote = if is_git_repo {
        StdCommand::new("git")
            .arg("-C")
            .arg(&repo_root)
            .args(["remote", "get-url", "origin"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let dir_name = Path::new(&repo_root)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project");
    let derived_slug = derive_project_slug(dir_name);
    let derived_title = dir_name.to_owned();

    Ok(DetectedRepoInfo {
        repo_root,
        is_git_repo,
        origin_remote,
        derived_slug,
        derived_title,
    })
}

fn extract_default_model_str(info: &Value) -> Option<String> {
    super::daemon::extract_daemon_default_model(info)
}

/// Strictly verify actual credential presence (never treating `EPSILON_MODEL` as auth),
/// require BOTH credentials AND project for Vertex AI, and require provider-specific credentials
/// when `--provider` is explicitly specified.
pub(crate) fn has_effective_provider_auth(
    detected: &DetectedAuthSources,
    env_updates: &BTreeMap<String, String>,
    requested_provider: Option<SetupProvider>,
) -> bool {
    let has_key = |name: &str| {
        env_updates.get(name).is_some_and(|v| !v.trim().is_empty())
            || detected.daemon_env_keys.iter().any(|k| k == name)
    };
    let has_gemini = detected.env_gemini_api_key
        || detected.env_google_api_key
        || has_key("GEMINI_API_KEY")
        || has_key("GOOGLE_API_KEY");
    let has_openai = detected.env_openai_api_key || has_key("OPENAI_API_KEY");
    let has_vertex_creds = detected.env_vertex_adc
        || detected.gcloud_adc_path.is_some()
        || detected.env_google_oauth_access_token
        || has_key("GOOGLE_APPLICATION_CREDENTIALS")
        || has_key("GOOGLE_OAUTH_ACCESS_TOKEN");
    let has_vertex_project =
        detected.env_vertex_project || has_key("GOOGLE_CLOUD_PROJECT") || has_key("VERTEX_PROJECT");
    let has_vertex = has_vertex_creds && has_vertex_project;

    match requested_provider {
        Some(SetupProvider::Gemini) => has_gemini,
        Some(SetupProvider::Openai) => has_openai,
        Some(SetupProvider::Vertex) => has_vertex,
        None => has_gemini || has_openai || has_vertex,
    }
}

fn has_daemon_env_provider_auth(detected: &DetectedAuthSources) -> bool {
    let has_key = |name: &str| detected.daemon_env_keys.iter().any(|k| k == name);
    let gemini = has_key("GEMINI_API_KEY") || has_key("GOOGLE_API_KEY");
    let openai = has_key("OPENAI_API_KEY");
    let vertex_creds = has_key("GOOGLE_APPLICATION_CREDENTIALS")
        || has_key("GOOGLE_OAUTH_ACCESS_TOKEN")
        || detected.gcloud_adc_path.is_some();
    let vertex_project = has_key("GOOGLE_CLOUD_PROJECT") || has_key("VERTEX_PROJECT");
    gemini || openai || (vertex_creds && vertex_project)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InteractiveProviderChoice {
    Keep,
    Gemini,
    Openai,
    Vertex,
}

pub(crate) fn format_configured_providers_summary(
    gemini: bool,
    openai: bool,
    vertex: bool,
) -> String {
    format!(
        "gemini {}, openai {}, vertex {}",
        if gemini { "✓" } else { "✗" },
        if openai { "✓" } else { "✗" },
        if vertex { "✓" } else { "✗" },
    )
}

pub(crate) fn parse_interactive_provider_action(raw: &str) -> CliResult<InteractiveProviderChoice> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "k" | "keep" => Ok(InteractiveProviderChoice::Keep),
        "g" | "gemini" | "1" => Ok(InteractiveProviderChoice::Gemini),
        "o" | "openai" | "2" => Ok(InteractiveProviderChoice::Openai),
        "v" | "vertex" | "3" => Ok(InteractiveProviderChoice::Vertex),
        other => Err(CliError::Usage(format!(
            "unknown provider selection '{other}' (choose [k]eep, [g]emini, [o]penai, or [v]ertex)"
        ))),
    }
}

fn read_existing_daemon_env_model(home_dir: &Path) -> Option<String> {
    let env_path = home_dir.join("daemon.env");
    let raw = fs::read_to_string(env_path).ok()?;
    let map = epsilon_daemon::parse_daemon_env_str(&raw).ok()?;
    map.get(epsilon_daemon::ENV_EPSILON_MODEL)
        .or_else(|| map.get(epsilon_daemon::ENV_EPSILON_DEFAULT_MODEL))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Ensure `EPSILON_MODEL` in `env_updates` / `daemon.env` never disagrees with the configured
/// provider(s) when `--model` was not explicitly supplied.
pub(crate) fn reconcile_default_model_update(
    detected: &DetectedAuthSources,
    env_updates: &mut BTreeMap<String, String>,
    requested_provider: Option<SetupProvider>,
    explicit_model: Option<&str>,
    existing_env_model: Option<&str>,
) {
    if explicit_model.is_some() || env_updates.contains_key("EPSILON_MODEL") {
        return;
    }

    let has_gemini =
        has_effective_provider_auth(detected, env_updates, Some(SetupProvider::Gemini))
            || has_effective_provider_auth(detected, env_updates, Some(SetupProvider::Vertex));
    let has_openai =
        has_effective_provider_auth(detected, env_updates, Some(SetupProvider::Openai));
    let existing_provider = existing_env_model
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(epsilon_daemon::provider_for_model);

    match requested_provider {
        Some(SetupProvider::Openai) => {
            if existing_provider != Some(epsilon_daemon::ModelProvider::OpenAi) {
                env_updates.insert(
                    "EPSILON_MODEL".to_owned(),
                    epsilon_daemon::DEFAULT_OPENAI_FALLBACK_MODEL.to_owned(),
                );
            }
        }
        Some(SetupProvider::Gemini | SetupProvider::Vertex) => {
            if existing_provider == Some(epsilon_daemon::ModelProvider::OpenAi) && !has_openai {
                env_updates.insert(
                    "EPSILON_MODEL".to_owned(),
                    epsilon_daemon::DEFAULT_MODEL_NAME.to_owned(),
                );
            }
        }
        None => {
            if has_openai && !has_gemini {
                if existing_provider != Some(epsilon_daemon::ModelProvider::OpenAi) {
                    env_updates.insert(
                        "EPSILON_MODEL".to_owned(),
                        epsilon_daemon::DEFAULT_OPENAI_FALLBACK_MODEL.to_owned(),
                    );
                }
            } else if has_gemini
                && !has_openai
                && existing_provider == Some(epsilon_daemon::ModelProvider::OpenAi)
            {
                env_updates.insert(
                    "EPSILON_MODEL".to_owned(),
                    epsilon_daemon::DEFAULT_MODEL_NAME.to_owned(),
                );
            }
        }
    }
}

fn non_empty_process_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn collect_gemini_credentials(
    env_updates: &mut BTreeMap<String, String>,
    interactive: bool,
) -> CliResult<()> {
    if let Some(key) = non_empty_process_env("GEMINI_API_KEY") {
        env_updates.insert("GEMINI_API_KEY".to_owned(), key);
    } else if let Some(key) = non_empty_process_env("GOOGLE_API_KEY") {
        env_updates.insert("GOOGLE_API_KEY".to_owned(), key);
    } else if interactive {
        let key = read_secret_from_tty("Enter GEMINI_API_KEY (input hidden): ")?;
        if !key.is_empty() {
            env_updates.insert("GEMINI_API_KEY".to_owned(), key);
        }
    }
    Ok(())
}

fn collect_openai_credentials(
    env_updates: &mut BTreeMap<String, String>,
    interactive: bool,
) -> CliResult<()> {
    if let Some(key) = non_empty_process_env("OPENAI_API_KEY") {
        env_updates.insert("OPENAI_API_KEY".to_owned(), key);
    } else if interactive {
        let key = read_secret_from_tty("Enter OPENAI_API_KEY (input hidden): ")?;
        if !key.is_empty() {
            env_updates.insert("OPENAI_API_KEY".to_owned(), key);
        }
    }
    Ok(())
}

fn collect_vertex_credentials(
    env_updates: &mut BTreeMap<String, String>,
    interactive: bool,
) -> CliResult<()> {
    if let Some(creds) = non_empty_process_env("GOOGLE_APPLICATION_CREDENTIALS") {
        env_updates.insert("GOOGLE_APPLICATION_CREDENTIALS".to_owned(), creds);
    }
    if let Some(token) = non_empty_process_env("GOOGLE_OAUTH_ACCESS_TOKEN") {
        env_updates.insert("GOOGLE_OAUTH_ACCESS_TOKEN".to_owned(), token);
    }
    if let Some(proj) = non_empty_process_env("GOOGLE_CLOUD_PROJECT")
        .or_else(|| non_empty_process_env("VERTEX_PROJECT"))
    {
        env_updates.insert("GOOGLE_CLOUD_PROJECT".to_owned(), proj);
    } else if interactive {
        let proj = read_line_prompt("Enter GOOGLE_CLOUD_PROJECT: ")?;
        if !proj.is_empty() {
            env_updates.insert("GOOGLE_CLOUD_PROJECT".to_owned(), proj);
        }
    }
    Ok(())
}

/// Scaffold `epsilon.toml` in `target_dir`. Fails closed on symlinks or existing files unless
/// `force` is `true`.
fn scaffold_epsilon_toml(target_dir: &Path, force: bool) -> CliResult<(PathBuf, String, String)> {
    let config_path = target_dir.join(PROJECT_CONFIG_FILENAME);
    match fs::symlink_metadata(&config_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing symlink '{}' for {}",
                    config_path.display(),
                    PROJECT_CONFIG_FILENAME
                )));
            }
            if !force {
                return Err(CliError::Usage(format!(
                    "'{}' already exists (pass `--force` to overwrite)",
                    config_path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let dir_name = target_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project");
    let slug = derive_project_slug(dir_name);
    let rendered = render_default_epsilon_toml(Some(&slug), Some(dir_name));

    // Self-verify the rendered scaffold passes strict parsing before writing.
    parse_project_config(&rendered)?;
    fs::write(&config_path, rendered.as_bytes())?;
    Ok((config_path, slug, dir_name.to_owned()))
}

/// Idempotently register `repo_info` with the local daemon (`project.list` -> `project.create`).
async fn register_repo_with_daemon(
    client: &RpcClient,
    repo_info: &DetectedRepoInfo,
    slug_override: Option<&str>,
    title_override: Option<&str>,
) -> Result<(String, &'static str), String> {
    let existing_projects = client
        .call("project.list", json!({}))
        .await
        .ok()
        .and_then(|v| v.get("projects").and_then(Value::as_array).cloned())
        .unwrap_or_default();
    let already = existing_projects.iter().find(|p| {
        p.get("repo_path")
            .and_then(Value::as_str)
            .is_some_and(|rp| rp == repo_info.repo_root)
    });
    if let Some(found) = already {
        let slug = found
            .get("slug")
            .and_then(Value::as_str)
            .or(slug_override)
            .unwrap_or(&repo_info.derived_slug);
        return Ok((slug.to_owned(), "already registered"));
    }

    let effective_slug = slug_override.unwrap_or(&repo_info.derived_slug);
    let effective_title = title_override.unwrap_or(&repo_info.derived_title);
    let mut create_params = json!({
        "slug": effective_slug,
        "repo_path": repo_info.repo_root,
        "title": effective_title,
    });
    if let Some(ref remote) = repo_info.origin_remote
        && let Some(obj) = create_params.as_object_mut()
    {
        obj.insert(
            "canonical_git_remote".to_owned(),
            Value::String(remote.clone()),
        );
    }
    match client.call("project.create", create_params).await {
        Ok(created) => {
            let slug = created
                .get("project")
                .and_then(|p| p.get("slug"))
                .and_then(Value::as_str)
                .unwrap_or(effective_slug);
            Ok((slug.to_owned(), "registered"))
        }
        Err(err) => Err(err.to_string()),
    }
}

// -----------------------------------------------------------------------------
// `epsilon setup`
// -----------------------------------------------------------------------------

pub(super) async fn run_setup_command(
    endpoints: &DaemonEndpoints,
    args: SetupArgs,
    json_out: bool,
) -> CliResult<()> {
    let interactive = !args.non_interactive
        && !json_out
        && io::stdin().is_terminal()
        && io::stdout().is_terminal();

    let detected = detect_auth_sources(&endpoints.home_dir);
    let existing_env_model = read_existing_daemon_env_model(&endpoints.home_dir);
    let mut env_updates: BTreeMap<String, String> = BTreeMap::new();

    if let Some(ref model) = args.model {
        let trimmed = model.trim();
        if trimmed.is_empty() {
            return Err(CliError::Usage("`--model` must not be empty".to_owned()));
        }
        env_updates.insert("EPSILON_MODEL".to_owned(), trimmed.to_owned());
    }

    // Carry process-env credentials into mode-0600 `daemon.env` when explicitly selecting a
    // provider or when `daemon.env` does not yet have credentials configured; in interactive mode,
    // allow keeping existing providers or adding/updating a 2nd provider.
    match args.provider {
        Some(SetupProvider::Gemini) => {
            collect_gemini_credentials(&mut env_updates, interactive)?;
        }
        Some(SetupProvider::Openai) => {
            collect_openai_credentials(&mut env_updates, interactive)?;
        }
        Some(SetupProvider::Vertex) => {
            collect_vertex_credentials(&mut env_updates, interactive)?;
        }
        None => {
            if !has_daemon_env_provider_auth(&detected) {
                if let Some(key) = non_empty_process_env("GEMINI_API_KEY") {
                    env_updates.insert("GEMINI_API_KEY".to_owned(), key);
                } else if let Some(key) = non_empty_process_env("GOOGLE_API_KEY") {
                    env_updates.insert("GOOGLE_API_KEY".to_owned(), key);
                }
                if let Some(key) = non_empty_process_env("OPENAI_API_KEY") {
                    env_updates.insert("OPENAI_API_KEY".to_owned(), key);
                }
                if let Some(creds) = non_empty_process_env("GOOGLE_APPLICATION_CREDENTIALS") {
                    env_updates.insert("GOOGLE_APPLICATION_CREDENTIALS".to_owned(), creds);
                }
                if let Some(token) = non_empty_process_env("GOOGLE_OAUTH_ACCESS_TOKEN") {
                    env_updates.insert("GOOGLE_OAUTH_ACCESS_TOKEN".to_owned(), token);
                }
                if let Some(proj) = non_empty_process_env("GOOGLE_CLOUD_PROJECT")
                    .or_else(|| non_empty_process_env("VERTEX_PROJECT"))
                {
                    env_updates.insert("GOOGLE_CLOUD_PROJECT".to_owned(), proj);
                }

                if interactive && !has_effective_provider_auth(&detected, &env_updates, None) {
                    println!("No model provider credentials detected yet.");
                    println!("Choose a provider:");
                    println!("  1) Gemini AI Studio (GEMINI_API_KEY / GOOGLE_API_KEY)");
                    println!("  2) OpenAI (OPENAI_API_KEY)");
                    println!("  3) Google Cloud Vertex AI (gcloud ADC + GOOGLE_CLOUD_PROJECT)");
                    let choice = read_line_prompt("Provider [1]: ")?;
                    match choice.trim().to_ascii_lowercase().as_str() {
                        "" | "1" | "g" | "gemini" => {
                            let key =
                                read_secret_from_tty("Enter GEMINI_API_KEY (input hidden): ")?;
                            if !key.is_empty() {
                                env_updates.insert("GEMINI_API_KEY".to_owned(), key);
                            }
                        }
                        "2" | "o" | "openai" => {
                            let key =
                                read_secret_from_tty("Enter OPENAI_API_KEY (input hidden): ")?;
                            if !key.is_empty() {
                                env_updates.insert("OPENAI_API_KEY".to_owned(), key);
                            }
                        }
                        "3" | "v" | "vertex" => {
                            let proj = read_line_prompt("Enter GOOGLE_CLOUD_PROJECT: ")?;
                            if !proj.is_empty() {
                                env_updates.insert("GOOGLE_CLOUD_PROJECT".to_owned(), proj);
                            }
                        }
                        other => {
                            return Err(CliError::Usage(format!(
                                "unknown provider selection '{other}' (choose 1, 2, or 3)"
                            )));
                        }
                    }
                }
            } else if interactive {
                let gemini_ok = has_effective_provider_auth(
                    &detected,
                    &env_updates,
                    Some(SetupProvider::Gemini),
                );
                let openai_ok = has_effective_provider_auth(
                    &detected,
                    &env_updates,
                    Some(SetupProvider::Openai),
                );
                let vertex_ok = has_effective_provider_auth(
                    &detected,
                    &env_updates,
                    Some(SetupProvider::Vertex),
                );
                println!(
                    "Configured providers: {}",
                    format_configured_providers_summary(gemini_ok, openai_ok, vertex_ok)
                );
                let choice = read_line_prompt(
                    "Keep existing or add/update a provider? [k]eep / [g]emini / [o]penai / [v]ertex [k]: ",
                )?;
                match parse_interactive_provider_action(&choice)? {
                    InteractiveProviderChoice::Keep => {}
                    InteractiveProviderChoice::Gemini => {
                        collect_gemini_credentials(&mut env_updates, true)?;
                    }
                    InteractiveProviderChoice::Openai => {
                        collect_openai_credentials(&mut env_updates, true)?;
                    }
                    InteractiveProviderChoice::Vertex => {
                        collect_vertex_credentials(&mut env_updates, true)?;
                    }
                }
            }
        }
    }

    reconcile_default_model_update(
        &detected,
        &mut env_updates,
        args.provider,
        args.model.as_deref(),
        existing_env_model.as_deref(),
    );

    let have_auth = has_effective_provider_auth(&detected, &env_updates, args.provider);
    if !have_auth && (args.non_interactive || !interactive) {
        let env_path = endpoints.home_dir.join("daemon.env");
        if json_out {
            let report = json!({
                "ok": false,
                "configured": false,
                "env_file": env_path.display().to_string(),
                "detected_auth": detected,
                "next_steps": [
                    "export GEMINI_API_KEY=<your-key> && epsilon setup --non-interactive",
                    "export GOOGLE_API_KEY=<your-key> && epsilon setup --non-interactive",
                    "export OPENAI_API_KEY=<your-key> && epsilon setup --provider openai --non-interactive",
                    "export GOOGLE_CLOUD_PROJECT=<your-project> && epsilon setup --provider vertex --non-interactive",
                    "epsilon setup (in an interactive terminal)",
                ],
            });
            print_json(&report)?;
            return Err(CliError::ExitCode {
                code: 1,
                message: "no provider credentials found in environment, daemon.env, or gcloud ADC + GOOGLE_CLOUD_PROJECT"
                    .to_owned(),
            });
        }
        return Err(CliError::ExitCode {
            code: 1,
            message: format!(
                "no provider credentials detected.\n\
                 Run `epsilon setup` in an interactive terminal, or export credentials and re-run:\n\
                 \x20 export GEMINI_API_KEY=<your-key> && epsilon setup --non-interactive\n\
                 \x20 export GOOGLE_API_KEY=<your-key> && epsilon setup --non-interactive\n\
                 \x20 export OPENAI_API_KEY=<your-key> && epsilon setup --provider openai --non-interactive\n\
                 \x20 export GOOGLE_CLOUD_PROJECT=<your-project> && epsilon setup --provider vertex --non-interactive\n\
                 Credentials are stored privately (mode 0600) in {}.",
                env_path.display()
            ),
        });
    }

    let mut env_file_written = false;
    let env_file_path = endpoints.home_dir.join("daemon.env");
    if !env_updates.is_empty() {
        upsert_daemon_env_file(&endpoints.home_dir, &env_updates)?;
        env_file_written = true;
    }

    // Ensure daemon is running; if already running, hot-reload credentials via `daemon.reload_config`
    // and propagate any reload error fail-closed so a stale daemon never hides broken auth.
    let (client, daemon_reloaded, reload_response) = match RpcClient::connect_unix(
        &endpoints.socket_path,
    )
    .await
    {
        Ok(client) => match client.call("daemon.reload_config", json!({})).await {
            Ok(resp) => (client, true, Some(resp)),
            Err(err) => {
                let reload_err = err.to_string();
                if json_out {
                    let payload = json!({
                        "ok": false,
                        "configured": false,
                        "env_file": env_file_path.display().to_string(),
                        "env_file_written": env_file_written,
                        "daemon_reloaded": false,
                        "reload_error": reload_err,
                        "next_steps": [
                            "epsilon daemon stop && epsilon setup",
                            "epsilon doctor",
                        ],
                    });
                    print_json(&payload)?;
                }
                return Err(CliError::ExitCode {
                    code: 1,
                    message: format!(
                        "failed to hot-reload running daemon via daemon.reload_config: {reload_err}\n\
                             Fix the error above or restart the daemon (`epsilon daemon stop && epsilon setup`)."
                    ),
                });
            }
        },
        Err(_) => {
            let launch_opts = DaemonLaunchOptions {
                model: args.model.as_deref(),
                iroh_relay: None,
                iroh_port: None,
                direnv_mode: None,
            };
            let client = connect_local_daemon_with_launch_options(
                endpoints,
                true,
                None,
                launch_opts,
                DEFAULT_AUTOSTART_TIMEOUT,
            )
            .await?;
            (client, false, None)
        }
    };

    // Optionally scaffold `epsilon.toml` (`--init`) and register the current git repository.
    let repo_info = detect_repo_info(None).ok().filter(|r| r.is_git_repo);
    let mut init_config_path: Option<String> = None;
    let mut init_status: Option<String> = None;
    if args.init
        && let Some(ref repo) = repo_info
    {
        let root_path = Path::new(&repo.repo_root);
        let cfg_path = root_path.join(PROJECT_CONFIG_FILENAME);
        if cfg_path.exists() {
            init_config_path = Some(cfg_path.display().to_string());
            init_status = Some("already exists".to_owned());
        } else {
            let (written_path, _, _) = scaffold_epsilon_toml(root_path, false)?;
            init_config_path = Some(written_path.display().to_string());
            init_status = Some("created".to_owned());
        }
    }

    let mut registered_project: Option<String> = None;
    let mut project_note: Option<String> = None;
    if !args.no_register_project
        && let Some(ref repo) = repo_info
    {
        match register_repo_with_daemon(&client, repo, None, None).await {
            Ok((slug, status)) => {
                registered_project = Some(slug);
                project_note = Some(status.to_owned());
            }
            Err(err) => {
                project_note = Some(format!("skipped ({err})"));
            }
        }
    }

    // Live verification via `daemon.info` (+ `models.list` unless `--skip-verify`).
    let daemon_info = client.call("daemon.info", json!({})).await?;
    let model_configured = daemon_info
        .get("model_configured")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default_model = extract_default_model_str(&daemon_info);
    let default_provider = daemon_info
        .get("default_provider")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let model_auth_error = daemon_info
        .get("model_auth_error")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let (models_verified, models_count, models_error) = if args.skip_verify || !model_configured {
        (false, None, None)
    } else {
        match client.call("models.list", json!({})).await {
            Ok(val) => {
                let count = val
                    .get("models")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                (true, Some(count), None)
            }
            Err(err) => (false, None, Some(err.to_string())),
        }
    };

    let setup_ok = model_configured && (args.skip_verify || models_verified);
    let failure_message = if !model_configured {
        Some(format!(
            "model provider authentication is not configured: {}",
            model_auth_error
                .as_deref()
                .unwrap_or("run `epsilon doctor` for details")
        ))
    } else if !args.skip_verify && !models_verified {
        Some(format!(
            "live model verification failed: {}",
            models_error
                .as_deref()
                .unwrap_or("models.list did not succeed")
        ))
    } else {
        None
    };

    if json_out {
        let payload = json!({
            "ok": setup_ok,
            "configured": model_configured,
            "env_file": env_file_path.display().to_string(),
            "env_file_written": env_file_written,
            "daemon_reloaded": daemon_reloaded,
            "reload_config": reload_response,
            "default_model": default_model,
            "default_provider": default_provider,
            "model_configured": model_configured,
            "model_auth_error": model_auth_error,
            "providers": daemon_info.get("providers").cloned().unwrap_or(Value::Null),
            "init_config_path": init_config_path,
            "init_status": init_status,
            "project": registered_project,
            "project_status": project_note,
            "models_verified": models_verified,
            "models_count": models_count,
            "models_error": models_error,
        });
        print_json(&payload)?;
        if let Some(msg) = failure_message {
            return Err(CliError::ExitCode {
                code: 1,
                message: msg,
            });
        }
        return Ok(());
    }

    if setup_ok {
        println!("epsilon setup complete");
    } else {
        println!("epsilon setup failed");
    }
    println!(
        "  env_file:         {} ({})",
        env_file_path.display(),
        if env_file_written {
            "saved, mode 0600"
        } else if env_file_path.exists() {
            "existing"
        } else {
            "using process env / ADC"
        }
    );
    println!(
        "  daemon:           running ({})",
        if daemon_reloaded {
            "hot-reloaded via daemon.reload_config"
        } else {
            "connected"
        }
    );
    println!(
        "  default_model:    {}",
        default_model.as_deref().unwrap_or("-")
    );
    if let Some(ref provider) = default_provider {
        println!("  default_provider: {provider}");
    }
    println!(
        "  model_auth:       {}",
        if model_configured {
            "configured".to_owned()
        } else {
            format!(
                "not configured ({})",
                model_auth_error
                    .as_deref()
                    .unwrap_or("run `epsilon doctor` for details")
            )
        }
    );
    if models_verified {
        println!(
            "  live_verify:      ok ({} models available)",
            models_count.unwrap_or(0)
        );
    } else if let Some(ref err) = models_error {
        println!("  live_verify:      failed ({err})");
    }
    if let Some(ref cfg_path) = init_config_path {
        println!(
            "  epsilon_toml:     {cfg_path} ({})",
            init_status.as_deref().unwrap_or("ok")
        );
    }
    if let Some(ref slug) = registered_project {
        println!(
            "  project:          {slug} ({})",
            project_note.as_deref().unwrap_or("ok")
        );
    }

    if let Some(msg) = failure_message {
        println!("\nFix steps:");
        println!("  1. Verify your API key / project and re-run `epsilon setup`");
        println!("  2. Run `epsilon doctor` to inspect daemon auth and env permissions");
        println!("  3. If offline, re-run with `epsilon setup --skip-verify`");
        return Err(CliError::ExitCode {
            code: 1,
            message: msg,
        });
    }

    println!("\nNext steps:");
    println!("  epsilon                  # launch the interactive TUI");
    println!("  epsilon digest           # inspect agent tree digest");
    println!("  epsilon doctor           # run read-only diagnostics");
    Ok(())
}

// -----------------------------------------------------------------------------
// `epsilon doctor` (strictly read-only!)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Strictly read-only diagnostic command: NEVER auto-starts the daemon or mutates any files.
pub(super) async fn run_doctor_command(
    endpoints: &DaemonEndpoints,
    _args: DoctorArgs,
    json_out: bool,
) -> CliResult<()> {
    let mut checks: Vec<DoctorCheck> = Vec::with_capacity(6);

    // 1. Daemon health (connect with autostart = false!).
    let daemon_info = match RpcClient::connect_unix(&endpoints.socket_path).await {
        Ok(client) => match client.call("daemon.info", json!({})).await {
            Ok(info) => {
                let pid = info
                    .get("pid")
                    .and_then(Value::as_u64)
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "?".to_owned());
                let ver = info
                    .get("daemon_version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                checks.push(DoctorCheck {
                    name: "daemon".to_owned(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "running (pid={pid}, version={ver}, socket={})",
                        endpoints.socket_path.display()
                    ),
                    remediation: None,
                });
                Some((client, info))
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    name: "daemon".to_owned(),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "socket '{}' exists but daemon.info failed: {err}",
                        endpoints.socket_path.display()
                    ),
                    remediation: Some("epsilon daemon stop && epsilon daemon".to_owned()),
                });
                None
            }
        },
        Err(_) => {
            checks.push(DoctorCheck {
                name: "daemon".to_owned(),
                status: CheckStatus::Warn,
                detail: format!("not running at '{}'", endpoints.socket_path.display()),
                remediation: Some("epsilon daemon install   # or run `epsilon daemon`".to_owned()),
            });
            None
        }
    };

    // 2. `~/.epsilon/daemon.env` existence & permissions check (read-only).
    let env_path = endpoints.home_dir.join("daemon.env");
    checks.push(check_daemon_env_file(&env_path));

    // 3. Active provider/model auth check.
    checks.push(check_provider_auth(
        &endpoints.home_dir,
        daemon_info.as_ref().map(|(_, info)| info),
    ));

    // 4. Git binary & worktree backend availability.
    checks.push(check_git_worktree());

    // 5. Mesh / QUIC listener status (read-only: `ensure_listener: false`!).
    checks.push(check_mesh_quic(&endpoints.home_dir, daemon_info.as_ref()).await);

    // 6. Blind-relay / coordinator infra config check (strictly read-only!).
    checks.push(check_mesh_relay_infra(&endpoints.home_dir, daemon_info.as_ref()).await);

    // 7. Web WASM bundle availability.
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    checks.push(check_web_wasm(exe_dir.as_deref()));

    let fail_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let warn_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let pass_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Pass)
        .count();
    let ok = fail_count == 0;

    if json_out {
        let payload = json!({
            "ok": ok,
            "summary": {
                "pass": pass_count,
                "warn": warn_count,
                "fail": fail_count,
            },
            "checks": checks,
        });
        print_json(&payload)?;
    } else {
        println!("epsilon doctor");
        for check in &checks {
            println!(
                "  [{}] {}: {}",
                check.status.tag(),
                check.name,
                check.detail
            );
            if let Some(ref fix) = check.remediation {
                println!("         fix: {fix}");
            }
        }
        println!("\nsummary: {pass_count} passed, {warn_count} warning(s), {fail_count} failed");
    }

    if !ok {
        return Err(CliError::ExitCode {
            code: 1,
            message: format!("epsilon doctor found {fail_count} failing check(s)"),
        });
    }
    Ok(())
}

pub fn check_daemon_env_file(env_path: &Path) -> DoctorCheck {
    match fs::symlink_metadata(env_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => DoctorCheck {
            name: "daemon_env".to_owned(),
            status: CheckStatus::Warn,
            detail: format!("not found at '{}'", env_path.display()),
            remediation: Some("epsilon setup".to_owned()),
        },
        Err(err) => DoctorCheck {
            name: "daemon_env".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("unable to inspect '{}': {err}", env_path.display()),
            remediation: Some(format!("ls -la {}", env_path.display())),
        },
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return DoctorCheck {
                    name: "daemon_env".to_owned(),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "'{}' is a symlink (symlinks are rejected for credential files)",
                        env_path.display()
                    ),
                    remediation: Some(format!("rm {} && epsilon setup", env_path.display())),
                };
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    return DoctorCheck {
                        name: "daemon_env".to_owned(),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "'{}' has insecure permissions {:04o} (expected 0600 or 0400)",
                            env_path.display(),
                            mode
                        ),
                        remediation: Some(format!("chmod 0600 {}", env_path.display())),
                    };
                }
                DoctorCheck {
                    name: "daemon_env".to_owned(),
                    status: CheckStatus::Pass,
                    detail: format!("present at '{}' (mode {:04o})", env_path.display(), mode),
                    remediation: None,
                }
            }
            #[cfg(not(unix))]
            {
                DoctorCheck {
                    name: "daemon_env".to_owned(),
                    status: CheckStatus::Pass,
                    detail: format!("present at '{}'", env_path.display()),
                    remediation: None,
                }
            }
        }
    }
}

fn check_provider_auth(home_dir: &Path, daemon_info: Option<&Value>) -> DoctorCheck {
    if let Some(info) = daemon_info {
        let configured = info
            .get("model_configured")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let model = extract_default_model_str(info).unwrap_or_else(|| "-".to_owned());
        let provider = info
            .get("default_provider")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let auth_err = info.get("model_auth_error").and_then(Value::as_str);

        if configured {
            DoctorCheck {
                name: "provider_auth".to_owned(),
                status: CheckStatus::Pass,
                detail: format!("configured (provider={provider}, model={model})"),
                remediation: None,
            }
        } else {
            DoctorCheck {
                name: "provider_auth".to_owned(),
                status: CheckStatus::Fail,
                detail: format!(
                    "not configured for model={model}: {}",
                    auth_err.unwrap_or("no active provider credentials")
                ),
                remediation: Some("epsilon setup".to_owned()),
            }
        }
    } else {
        let detected = detect_auth_sources(home_dir);
        if detected.any_configured() {
            let mut sources = Vec::new();
            if detected.env_gemini_api_key {
                sources.push("env:GEMINI_API_KEY");
            }
            if detected.env_google_api_key {
                sources.push("env:GOOGLE_API_KEY");
            }
            if detected.env_openai_api_key {
                sources.push("env:OPENAI_API_KEY");
            }
            if detected.env_google_oauth_access_token {
                sources.push("env:GOOGLE_OAUTH_ACCESS_TOKEN");
            }
            if (detected.gcloud_adc_path.is_some() || detected.env_vertex_adc)
                && detected.env_vertex_project
            {
                sources.push("gcloud:ADC+project");
            }
            if !detected.daemon_env_keys.is_empty() {
                sources.push("daemon.env");
            }
            DoctorCheck {
                name: "provider_auth".to_owned(),
                status: CheckStatus::Pass,
                detail: format!(
                    "local credentials detected ({}; daemon stopped)",
                    sources.join(", ")
                ),
                remediation: None,
            }
        } else {
            DoctorCheck {
                name: "provider_auth".to_owned(),
                status: CheckStatus::Fail,
                detail: "no provider credentials detected in env, daemon.env, or gcloud ADC"
                    .to_owned(),
                remediation: Some("epsilon setup".to_owned()),
            }
        }
    }
}

fn check_git_worktree() -> DoctorCheck {
    match StdCommand::new("git").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let wt_ok = StdCommand::new("git")
                .args(["worktree", "-h"])
                .output()
                .is_ok();
            if wt_ok {
                DoctorCheck {
                    name: "git_worktree".to_owned(),
                    status: CheckStatus::Pass,
                    detail: format!("{ver} (worktree backend available)"),
                    remediation: None,
                }
            } else {
                DoctorCheck {
                    name: "git_worktree".to_owned(),
                    status: CheckStatus::Warn,
                    detail: format!("{ver}, but `git worktree` subcommand could not be probed"),
                    remediation: Some("git --version".to_owned()),
                }
            }
        }
        Ok(out) => DoctorCheck {
            name: "git_worktree".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("`git --version` failed with status {}", out.status),
            remediation: Some("install git >= 2.20 and ensure it is on PATH".to_owned()),
        },
        Err(err) => DoctorCheck {
            name: "git_worktree".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("`git` binary not found: {err}"),
            remediation: Some("install git and ensure it is on PATH".to_owned()),
        },
    }
}

async fn check_mesh_relay_infra(
    home_dir: &Path,
    daemon_info: Option<&(RpcClient, Value)>,
) -> DoctorCheck {
    let mesh_dir = home_dir.join("mesh");
    let infra_path = epsilon_daemon::mesh_infra_path(&mesh_dir);
    match fs::symlink_metadata(&infra_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => DoctorCheck {
            name: "mesh_relay".to_owned(),
            status: CheckStatus::Pass,
            detail: "not configured (local-only mode; run `epsilon mesh relay set <domain>` to configure)".to_owned(),
            remediation: None,
        },
        Err(err) => DoctorCheck {
            name: "mesh_relay".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("cannot read '{}': {err}", infra_path.display()),
            remediation: Some("epsilon mesh relay clear && epsilon mesh relay set <domain>".to_owned()),
        },
        Ok(meta) if meta.file_type().is_symlink() => DoctorCheck {
            name: "mesh_relay".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("'{}' is a symlink (refusing fail-closed)", infra_path.display()),
            remediation: Some(format!("rm '{}'", infra_path.display())),
        },
        Ok(_) => match epsilon_daemon::load_mesh_infra_config(&mesh_dir, false) {
            Err(err) => DoctorCheck {
                name: "mesh_relay".to_owned(),
                status: CheckStatus::Fail,
                detail: format!("invalid '{}': {err}", infra_path.display()),
                remediation: Some(
                    "epsilon mesh relay clear && epsilon mesh relay set <domain>".to_owned(),
                ),
            },
            Ok(None) => DoctorCheck {
                name: "mesh_relay".to_owned(),
                status: CheckStatus::Pass,
                detail: "not configured".to_owned(),
                remediation: None,
            },
            Ok(Some(cfg)) => {
                let coords_str = cfg.coords.join(", ");
                let pwa_str = cfg.pwa_url.as_deref().unwrap_or("none");
                if let Some((client, _)) = daemon_info {
                    match client.call("mesh.relay.get", json!({})).await {
                        Ok(st) => {
                            let tunnels = st["relay_tunnels"].as_array();
                            let total = tunnels.map(|t| t.len()).unwrap_or(0);
                            let connected = tunnels
                                .map(|t| {
                                    t.iter()
                                        .filter(|x| x["connected"].as_bool().unwrap_or(false))
                                        .count()
                                })
                                .unwrap_or(0);
                            let status = if connected > 0 {
                                CheckStatus::Pass
                            } else {
                                CheckStatus::Warn
                            };
                            DoctorCheck {
                                name: "mesh_relay".to_owned(),
                                status,
                                detail: format!(
                                    "configured (coords=[{coords_str}], tunnels={connected}/{total} connected, pwa={pwa_str})"
                                ),
                                remediation: (connected == 0).then(|| {
                                    "epsilon mesh relay show   # check coordinator reachability"
                                        .to_owned()
                                }),
                            }
                        }
                        Err(err) => DoctorCheck {
                            name: "mesh_relay".to_owned(),
                            status: CheckStatus::Warn,
                            detail: format!(
                                "config valid (coords=[{coords_str}], pwa={pwa_str}) but mesh.relay.get failed: {err}"
                            ),
                            remediation: Some("epsilon mesh relay show".to_owned()),
                        },
                    }
                } else {
                    DoctorCheck {
                        name: "mesh_relay".to_owned(),
                        status: CheckStatus::Pass,
                        detail: format!(
                            "config valid (coords=[{coords_str}], pwa={pwa_str}; daemon not running)"
                        ),
                        remediation: None,
                    }
                }
            }
        },
    }
}

async fn check_mesh_quic(home_dir: &Path, daemon_info: Option<&(RpcClient, Value)>) -> DoctorCheck {
    if let Some((client, info)) = daemon_info {
        let relay_mode = info
            .get("iroh_relay_mode")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        match client
            .call("mesh.status", json!({ "ensure_listener": false }))
            .await
        {
            Ok(mesh) => {
                let listening = mesh
                    .get("iroh_listening")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let peer_id = mesh.get("peer_id").and_then(Value::as_str).unwrap_or("-");
                if listening {
                    DoctorCheck {
                        name: "mesh_quic".to_owned(),
                        status: CheckStatus::Pass,
                        detail: format!(
                            "iroh QUIC listening (relay={relay_mode}, peer_id={peer_id})"
                        ),
                        remediation: None,
                    }
                } else {
                    DoctorCheck {
                        name: "mesh_quic".to_owned(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "iroh QUIC listener idle (relay={relay_mode}; activates on mesh init/pair)"
                        ),
                        remediation: Some("epsilon mesh init".to_owned()),
                    }
                }
            }
            Err(_) => DoctorCheck {
                name: "mesh_quic".to_owned(),
                status: CheckStatus::Warn,
                detail: format!("relay={relay_mode} (mesh listener not initialized)"),
                remediation: Some("epsilon mesh init".to_owned()),
            },
        }
    } else {
        let bus_key = home_dir.join("bus.key");
        if bus_key.exists() {
            DoctorCheck {
                name: "mesh_quic".to_owned(),
                status: CheckStatus::Pass,
                detail: format!(
                    "mesh identity present at '{}' (daemon stopped)",
                    bus_key.display()
                ),
                remediation: None,
            }
        } else {
            DoctorCheck {
                name: "mesh_quic".to_owned(),
                status: CheckStatus::Warn,
                detail: "no mesh identity initialized yet (optional for solo use)".to_owned(),
                remediation: Some("epsilon mesh init".to_owned()),
            }
        }
    }
}

fn check_web_wasm(exe_dir: Option<&Path>) -> DoctorCheck {
    match resolve_web_wasm_source(None, exe_dir) {
        Ok((_, true)) => DoctorCheck {
            name: "web_wasm".to_owned(),
            status: CheckStatus::Pass,
            detail: "epsilon_web_ui.wasm bundle found".to_owned(),
            remediation: None,
        },
        Ok((_, false)) => DoctorCheck {
            name: "web_wasm".to_owned(),
            status: CheckStatus::Warn,
            detail: "epsilon_web_ui.wasm not found (only needed for `epsilon web`)".to_owned(),
            remediation: Some(WEB_WASM_BUILD_HINT.to_owned()),
        },
        Err(err) => DoctorCheck {
            name: "web_wasm".to_owned(),
            status: CheckStatus::Warn,
            detail: format!("epsilon_web_ui.wasm probe failed: {err}"),
            remediation: Some(WEB_WASM_BUILD_HINT.to_owned()),
        },
    }
}

// -----------------------------------------------------------------------------
// `epsilon init`
// -----------------------------------------------------------------------------

/// Scaffold a clean, commented `epsilon.toml` (`schema_version = 1`, `[workspace] default_mode = "worktree"`,
/// NO `[budget]` / NO starter budget) and automatically register the repository with the local
/// daemon (idempotent if already registered; opt out via `--no-register`).
pub(super) async fn run_init_command(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: InitArgs,
    json_out: bool,
) -> CliResult<()> {
    let target_dir = match args.path.as_deref() {
        Some(p) => {
            if !p.exists() {
                return Err(CliError::Usage(format!(
                    "target directory '{}' does not exist",
                    p.display()
                )));
            }
            if !p.is_dir() {
                return Err(CliError::Usage(format!(
                    "target path '{}' is not a directory",
                    p.display()
                )));
            }
            fs::canonicalize(p)?
        }
        None => std::env::current_dir()?,
    };

    let (config_path, slug, dir_name) = scaffold_epsilon_toml(&target_dir, args.force)?;
    let repo_info = detect_repo_info(Some(&target_dir))?;

    let mut registered = false;
    let mut registered_project: Option<String> = None;
    let project_status: String;

    if args.no_register {
        project_status = "skipped (--no-register)".to_owned();
    } else {
        match connect_local_daemon(endpoints, autostart).await {
            Ok(client) => {
                match register_repo_with_daemon(&client, &repo_info, Some(&slug), Some(&dir_name))
                    .await
                {
                    Ok((proj_slug, status)) => {
                        registered = true;
                        registered_project = Some(proj_slug);
                        project_status = status.to_owned();
                    }
                    Err(err) => {
                        project_status = format!("failed ({err})");
                    }
                }
            }
            Err(ConnectError::DaemonNotRunning { .. }) if !autostart => {
                project_status = "skipped (daemon not running; --no-autostart set)".to_owned();
            }
            Err(err) => return Err(CliError::Connect(err)),
        }
    }

    if json_out {
        print_json(&json!({
            "path": config_path.display().to_string(),
            "slug": slug,
            "schema_version": epsilon_core::PROJECT_CONFIG_SCHEMA_VERSION,
            "default_workspace_mode": "worktree",
            "budget": Value::Null,
            "registered": registered,
            "project": registered_project,
            "project_status": project_status,
        }))?;
    } else {
        println!("created {}", config_path.display());
        if let Some(ref proj_slug) = registered_project {
            println!("project: {proj_slug} ({project_status})");
        } else {
            println!("project: {project_status}");
        }
        println!("Next steps:");
        if !registered {
            println!("  epsilon project add      # register this repository with the daemon");
        }
        println!("  epsilon                  # launch the interactive TUI");
        println!("  epsilon agent create     # spin up a parallel worktree coordinator");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn derive_project_slug_sanitizes_arbitrary_directory_names() {
        assert_eq!(derive_project_slug("My Cool Repo!"), "my-cool-repo");
        assert_eq!(derive_project_slug("___leading---"), "leading");
        assert_eq!(derive_project_slug("epsilon"), "epsilon");
        assert_eq!(derive_project_slug("..."), "project");
        assert!(validate_project_slug(&derive_project_slug("Foo.Bar/Baz 2026")).is_ok());
    }

    #[test]
    fn merge_daemon_env_preserves_existing_keys_and_deduplicates_updated_keys() {
        let existing =
            "# comment\nEXISTING=keep\nGEMINI_API_KEY=old1\nexport GEMINI_API_KEY=old2\n";
        let mut updates = BTreeMap::new();
        updates.insert("GEMINI_API_KEY".to_owned(), "new-value".to_owned());
        updates.insert("EPSILON_MODEL".to_owned(), "gemini-2.5-pro".to_owned());

        let merged = merge_daemon_env_contents(Some(existing), &updates).expect("merge");
        assert!(merged.contains("# comment"));
        assert!(merged.contains("EXISTING=keep"));
        assert_eq!(merged.matches("GEMINI_API_KEY=").count(), 1);
        assert!(merged.contains("GEMINI_API_KEY=new-value"));
        assert!(!merged.contains("old1"));
        assert!(!merged.contains("old2"));
        assert!(merged.contains("EPSILON_MODEL=gemini-2.5-pro"));
    }

    #[test]
    fn setup_auth_guard_never_treats_model_flag_as_credentials_and_enforces_provider_match() {
        let empty = DetectedAuthSources::default();
        let mut only_model = BTreeMap::new();
        only_model.insert("EPSILON_MODEL".to_owned(), "gpt-5".to_owned());
        assert!(
            !has_effective_provider_auth(&empty, &only_model, None),
            "EPSILON_MODEL alone must never satisfy auth check"
        );
        assert!(
            !has_effective_provider_auth(&empty, &only_model, Some(SetupProvider::Openai)),
            "requested openai without OPENAI_API_KEY must fail closed"
        );

        let gemini_only = DetectedAuthSources {
            env_gemini_api_key: true,
            ..DetectedAuthSources::default()
        };
        assert!(has_effective_provider_auth(&gemini_only, &only_model, None));
        assert!(has_effective_provider_auth(
            &gemini_only,
            &only_model,
            Some(SetupProvider::Gemini)
        ));
        assert!(
            !has_effective_provider_auth(&gemini_only, &only_model, Some(SetupProvider::Openai)),
            "GEMINI_API_KEY must not satisfy explicit --provider openai"
        );
    }

    #[cfg(unix)]
    #[test]
    fn upsert_daemon_env_writes_0600_and_doctor_checks_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let mut updates = BTreeMap::new();
        updates.insert("EPSILON_MODEL".to_owned(), "gemini-2.5-pro".to_owned());

        let env_path = upsert_daemon_env_file(&home, &updates).expect("upsert");
        let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let pass_check = check_daemon_env_file(&env_path);
        assert_eq!(pass_check.status, CheckStatus::Pass);

        fs::set_permissions(&env_path, fs::Permissions::from_mode(0o644)).unwrap();
        let fail_check = check_daemon_env_file(&env_path);
        assert_eq!(fail_check.status, CheckStatus::Fail);
        assert!(
            fail_check
                .remediation
                .as_deref()
                .is_some_and(|r| r.contains("chmod 0600")),
            "expected chmod 0600 remediation: {fail_check:?}"
        );
    }

    #[test]
    fn detect_auth_sources_and_vertex_readiness_require_project_and_support_google_keys() {
        let tmp = TempDir::new().expect("tempdir");
        let eps_home = tmp.path().join("eps-home");
        let fake_home = tmp.path().join("user-home");
        let gcloud_dir = fake_home.join(".config").join("gcloud");
        fs::create_dir_all(&gcloud_dir).expect("mkdir gcloud");
        let adc_file = gcloud_dir.join("application_default_credentials.json");
        fs::write(&adc_file, r#"{"type":"authorized_user"}"#).expect("write adc");

        // 1. Bare gcloud ADC file WITHOUT GOOGLE_CLOUD_PROJECT / VERTEX_PROJECT MUST NOT be ready!
        let bare_adc = detect_auth_sources_with(&eps_home, |_| None, Some(&fake_home));
        assert!(bare_adc.gcloud_adc_path.is_some());
        assert!(!bare_adc.env_vertex_project);
        assert!(
            !bare_adc.any_configured(),
            "bare ADC without Vertex project must not mark configured"
        );
        assert!(!has_effective_provider_auth(
            &bare_adc,
            &BTreeMap::new(),
            Some(SetupProvider::Vertex)
        ));

        // 2. ADC file + GOOGLE_CLOUD_PROJECT in env -> Vertex IS ready!
        let adc_plus_proj = detect_auth_sources_with(
            &eps_home,
            |k| (k == "GOOGLE_CLOUD_PROJECT").then(|| "my-gcp-proj".to_owned()),
            Some(&fake_home),
        );
        assert!(adc_plus_proj.env_vertex_project);
        assert!(adc_plus_proj.any_configured());
        assert!(has_effective_provider_auth(
            &adc_plus_proj,
            &BTreeMap::new(),
            Some(SetupProvider::Vertex)
        ));

        // 3. ADC file + GOOGLE_CLOUD_PROJECT in env_updates -> Vertex IS ready!
        let mut updates = BTreeMap::new();
        updates.insert(
            "GOOGLE_CLOUD_PROJECT".to_owned(),
            "proj-from-update".to_owned(),
        );
        assert!(has_effective_provider_auth(
            &bare_adc,
            &updates,
            Some(SetupProvider::Vertex)
        ));

        // 4. GOOGLE_API_KEY in env -> detected and satisfies Gemini auth.
        let google_key = detect_auth_sources_with(
            &eps_home,
            |k| (k == "GOOGLE_API_KEY").then(|| "AIza-fake-key".to_owned()),
            None,
        );
        assert!(google_key.env_google_api_key);
        assert!(google_key.any_configured());
        assert!(has_effective_provider_auth(
            &google_key,
            &BTreeMap::new(),
            Some(SetupProvider::Gemini)
        ));

        // 5. GOOGLE_OAUTH_ACCESS_TOKEN alone (without project) is NOT enough for Vertex; with project IS ready.
        let oauth_only = detect_auth_sources_with(
            &eps_home,
            |k| (k == "GOOGLE_OAUTH_ACCESS_TOKEN").then(|| "ya29.fake".to_owned()),
            None,
        );
        assert!(oauth_only.env_google_oauth_access_token);
        assert!(!oauth_only.any_configured());
        assert!(has_effective_provider_auth(
            &oauth_only,
            &updates,
            Some(SetupProvider::Vertex)
        ));
    }

    #[test]
    fn reconcile_default_model_keeps_openai_and_gemini_consistent() {
        // 1. OpenAI-only without --model sets EPSILON_MODEL=gpt-5.
        let openai_only = DetectedAuthSources {
            env_openai_api_key: true,
            ..DetectedAuthSources::default()
        };
        let mut updates = BTreeMap::new();
        reconcile_default_model_update(&openai_only, &mut updates, None, None, None);
        assert_eq!(
            updates.get("EPSILON_MODEL").map(String::as_str),
            Some(epsilon_daemon::DEFAULT_OPENAI_FALLBACK_MODEL)
        );

        // 2. Preserves an existing OpenAI model override (e.g. gpt-5-mini).
        let mut updates2 = BTreeMap::new();
        reconcile_default_model_update(&openai_only, &mut updates2, None, None, Some("gpt-5-mini"));
        assert!(!updates2.contains_key("EPSILON_MODEL"));

        // 3. Replaces a stale Gemini model in daemon.env when only OpenAI is configured.
        let mut updates3 = BTreeMap::new();
        reconcile_default_model_update(
            &openai_only,
            &mut updates3,
            None,
            None,
            Some("gemini-2.5-pro"),
        );
        assert_eq!(
            updates3.get("EPSILON_MODEL").map(String::as_str),
            Some(epsilon_daemon::DEFAULT_OPENAI_FALLBACK_MODEL)
        );

        // 4. Never overrides explicit --model.
        let mut updates4 = BTreeMap::new();
        reconcile_default_model_update(
            &openai_only,
            &mut updates4,
            Some(SetupProvider::Openai),
            Some("gpt-5-nano"),
            None,
        );
        assert!(!updates4.contains_key("EPSILON_MODEL"));

        // 5. Replaces stale OpenAI model when only Gemini is configured.
        let gemini_only = DetectedAuthSources {
            env_gemini_api_key: true,
            ..DetectedAuthSources::default()
        };
        let mut updates5 = BTreeMap::new();
        reconcile_default_model_update(&gemini_only, &mut updates5, None, None, Some("gpt-5"));
        assert_eq!(
            updates5.get("EPSILON_MODEL").map(String::as_str),
            Some(epsilon_daemon::DEFAULT_MODEL_NAME)
        );
    }

    #[test]
    fn interactive_second_provider_summary_and_parser_work() {
        assert_eq!(
            format_configured_providers_summary(true, false, false),
            "gemini ✓, openai ✗, vertex ✗"
        );
        assert_eq!(
            format_configured_providers_summary(true, true, true),
            "gemini ✓, openai ✓, vertex ✓"
        );
        assert_eq!(
            parse_interactive_provider_action("").unwrap(),
            InteractiveProviderChoice::Keep
        );
        assert_eq!(
            parse_interactive_provider_action("k").unwrap(),
            InteractiveProviderChoice::Keep
        );
        assert_eq!(
            parse_interactive_provider_action("G").unwrap(),
            InteractiveProviderChoice::Gemini
        );
        assert_eq!(
            parse_interactive_provider_action("openai").unwrap(),
            InteractiveProviderChoice::Openai
        );
        assert_eq!(
            parse_interactive_provider_action("v").unwrap(),
            InteractiveProviderChoice::Vertex
        );
        assert!(parse_interactive_provider_action("nope").is_err());
    }

    #[tokio::test]
    async fn init_scaffolds_valid_epsilon_toml_without_starter_budget_and_refuses_overwrite() {
        let tmp = TempDir::new().expect("tempdir");
        let endpoints =
            DaemonEndpoints::resolve_from(Some(&tmp.path().join("eps-home")), None, None, None);
        run_init_command(
            &endpoints,
            false,
            InitArgs {
                path: Some(tmp.path().to_path_buf()),
                force: false,
                no_register: true,
            },
            false,
        )
        .await
        .expect("init fresh dir");

        let cfg_path = tmp.path().join(PROJECT_CONFIG_FILENAME);
        let raw = fs::read_to_string(&cfg_path).expect("read epsilon.toml");
        assert!(!raw.contains("[budget]"));
        let parsed = parse_project_config(&raw).expect("parse generated epsilon.toml");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.budget.max_tokens, None);

        // Second run without --force must fail closed.
        let err = run_init_command(
            &endpoints,
            false,
            InitArgs {
                path: Some(tmp.path().to_path_buf()),
                force: false,
                no_register: true,
            },
            false,
        )
        .await
        .expect_err("must refuse overwrite without --force");
        assert!(err.to_string().contains("--force"));

        // With --force and --no-autostart (stopped daemon) succeeds cleanly without crashing.
        run_init_command(
            &endpoints,
            false,
            InitArgs {
                path: Some(tmp.path().to_path_buf()),
                force: true,
                no_register: false,
            },
            false,
        )
        .await
        .expect("init --force with stopped daemon and --no-autostart");
    }
}
