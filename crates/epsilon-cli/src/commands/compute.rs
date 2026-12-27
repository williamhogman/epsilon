//! CLI command handlers for `epsilon compute {init,providers,provision,list,status,destroy}`
//! (`epsilon-compute-v1`, `[D8]`, `PR-08`, `PR-09`).

use std::fs;
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_compute::{COMPUTE_CONFIG_SCHEMA_VERSION, ComputeConfig};
use epsilon_daemon::RpcClient;
use epsilon_proto::{
    AttachmentMode, ComputeBudget, ComputeProviderInfo, SandboxHandle, SandboxSalvageFormat,
    SandboxSalvageResult, SandboxState,
};
use serde_json::{Value, json};

use crate::commands::args::{CliAttachmentMode, ComputeArgs, ComputeCommands};
use crate::commands::service::{ensure_private_dir, write_file_atomic_mode};
use crate::commands::{CliError, CliResult, print_json};
use crate::connect::DaemonEndpoints;

/// Resolve the default `compute.json` path matching daemon config resolution:
/// `<home_dir>/config/compute.json` when `--home`/`$EPSILON_HOME` is explicit, or
/// `~/.config/epsilon/compute.json` otherwise.
pub fn resolve_default_compute_config_path(endpoints: &DaemonEndpoints) -> PathBuf {
    endpoints
        .to_daemon_config()
        .global_config_dir
        .join("compute.json")
}

/// Resolve and normalize the target `compute.json` path without following symlinks (`PR-08`).
pub fn resolve_compute_config_path(
    endpoints: &DaemonEndpoints,
    explicit_path: Option<&Path>,
) -> CliResult<PathBuf> {
    let raw = match explicit_path {
        Some(path) => path.to_path_buf(),
        None => resolve_default_compute_config_path(endpoints),
    };
    normalize_compute_config_path(&raw)
}

fn normalize_compute_config_path(raw: &Path) -> CliResult<PathBuf> {
    let raw_bytes = raw.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() {
        return Err(CliError::Usage(
            "compute config path must not be empty".to_owned(),
        ));
    }
    if raw_bytes.iter().any(|&b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(CliError::Usage(
            "compute config path must not contain NUL, newline, or control characters".to_owned(),
        ));
    }
    if raw_bytes.len() > 1 && raw_bytes.ends_with(b"/") {
        return Err(CliError::Usage(format!(
            "compute config path '{}' must name a file, not a trailing-slash directory",
            raw.display()
        )));
    }

    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()?.join(raw)
    };

    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::ParentDir => {
                return Err(CliError::Usage(format!(
                    "compute config path '{}' must not contain '..' traversal segments",
                    raw.display()
                )));
            }
            Component::CurDir => {}
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::Normal(part) => normalized.push(part),
        }
    }

    if normalized.file_name().is_none() || normalized.parent().is_none() {
        return Err(CliError::Usage(format!(
            "compute config path '{}' must include a file name and parent directory",
            raw.display()
        )));
    }
    Ok(normalized)
}

/// Render and self-verify the default fail-closed `compute.json` scaffold against the real
/// `epsilon-compute` parser before touching disk (`PR-08`, `[D8]`).
pub fn render_compute_config_template() -> CliResult<String> {
    let template = ComputeConfig::default();
    let mut rendered = serde_json::to_string_pretty(&template)?;
    rendered.push('\n');
    // Self-verify against the exact daemon config parser before writing to disk.
    let parsed = ComputeConfig::from_json_str(&rendered)?;
    debug_assert_eq!(parsed.schema_version, COMPUTE_CONFIG_SCHEMA_VERSION);
    debug_assert!(!parsed.budget.owner_approved);
    Ok(rendered)
}

/// Local-only `epsilon compute init [--path <PATH>] [--force] [--json]` handler.
///
/// Does not require a running daemon. Fails closed on symlinks, non-regular targets, and existing
/// files unless `--force` is passed. Creates parent directories with mode `0700` and writes
/// atomically with mode `0600` (`PR-08`, `[D8]`).
pub fn run_compute_init_command(
    endpoints: &DaemonEndpoints,
    explicit_path: Option<PathBuf>,
    force: bool,
    json_out: bool,
) -> CliResult<()> {
    let target_path = resolve_compute_config_path(endpoints, explicit_path.as_deref())?;

    let overwritten = match fs::symlink_metadata(&target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite symlink '{}' for compute config",
                    target_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite non-regular file '{}' for compute config",
                    target_path.display()
                )));
            }
            if !force {
                return Err(CliError::Usage(format!(
                    "compute config '{}' already exists; pass `--force` to overwrite",
                    target_path.display()
                )));
            }
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(CliError::Io(err)),
    };

    let parent = target_path.parent().ok_or_else(|| {
        CliError::Usage(format!(
            "compute config '{}' has no parent directory",
            target_path.display()
        ))
    })?;
    ensure_private_dir(parent, "compute config directory")?;

    let rendered = render_compute_config_template()?;
    write_file_atomic_mode(&target_path, rendered.as_bytes(), 0o600, "compute config")?;

    // Verify the written file passes the exact daemon on-disk loader (including 0600 permissions).
    let _ = ComputeConfig::load_from_path(&target_path)?;

    if json_out {
        print_json(&json!({
            "path": target_path.display().to_string(),
            "schema_version": COMPUTE_CONFIG_SCHEMA_VERSION,
            "mode": "0600",
            "overwritten": overwritten,
        }))?;
    } else {
        let verb = if overwritten { "overwrote" } else { "wrote" };
        println!(
            "{verb} compute config template to {} (mode 0600)",
            target_path.display()
        );
        println!("next:");
        println!(
            "  1. Add a provider under \"providers\" (for example `{{\"local\": {{\"kind\": \"local\"}}}}` or an external `epsilon-compute-v1` adapter) and set \"default_provider\""
        );
        println!(
            "  2. For paid external compute, set \"budget.max_instances\", \"budget.max_spend_cents\", and \"budget.owner_approved\": true ([D8])"
        );
        println!(
            "  3. Inspect with `epsilon compute providers` (restart the daemon if already running to reload)"
        );
    }
    Ok(())
}

pub async fn run_compute_command(
    client: &RpcClient,
    endpoints: &DaemonEndpoints,
    args: ComputeArgs,
) -> CliResult<()> {
    let home_dir = endpoints.home_dir.as_path();
    let json_out = args.json;
    match args.command {
        ComputeCommands::Init { path, force } => {
            run_compute_init_command(endpoints, path, force, json_out)?;
        }
        ComputeCommands::Providers => {
            let val = client.call("compute.providers", json!({})).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let default_provider = val
                    .get("default_provider")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let budget: ComputeBudget = val
                    .get("budget")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                let providers: Vec<ComputeProviderInfo> = val
                    .get("providers")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                println!(
                    "compute default_provider={} budget: approved={} instances={}/{} spend={}/{}c",
                    default_provider,
                    budget.owner_approved,
                    budget.active_instances,
                    budget.max_instances,
                    budget.spent_cents,
                    budget.max_spend_cents
                );
                if providers.is_empty() {
                    let cfg_path = resolve_default_compute_config_path(endpoints);
                    println!(
                        "(no compute providers configured in {}; run `epsilon compute init` to scaffold one)",
                        cfg_path.display()
                    );
                } else {
                    for p in providers {
                        let status = if p.available {
                            "available"
                        } else {
                            "unavailable"
                        };
                        let mut modes = Vec::new();
                        if p.capabilities.remote_exec {
                            modes.push("remote_exec");
                        }
                        if p.capabilities.mesh_peer {
                            modes.push("mesh_peer");
                        }
                        let mode_str = if modes.is_empty() {
                            "-".to_owned()
                        } else {
                            modes.join(",")
                        };
                        if let Some(err) = p.error {
                            println!("  {} [{}] status={} error={}", p.name, p.kind, status, err);
                        } else {
                            println!(
                                "  {} [{}] status={} modes={} file_io={} salvage={}",
                                p.name,
                                p.kind,
                                status,
                                mode_str,
                                p.capabilities.file_io,
                                p.capabilities.salvage_export
                            );
                        }
                    }
                }
            }
        }
        ComputeCommands::Provision {
            name,
            provider,
            profile,
            image,
            workdir,
            attachment,
            ttl_secs,
            idle_timeout_secs,
            estimated_cost_cents,
            approve_budget,
        } => {
            let mut params = json!({
                "name": name,
                "estimated_cost_cents": estimated_cost_cents,
                "approve_budget": approve_budget,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(p) = provider {
                    obj.insert("provider".to_owned(), Value::String(p));
                }
                if let Some(prof) = profile {
                    obj.insert("profile".to_owned(), Value::String(prof));
                }
                if let Some(img) = image {
                    obj.insert("image".to_owned(), Value::String(img));
                }
                if let Some(wd) = workdir {
                    obj.insert("workdir".to_owned(), Value::String(wd));
                }
                if let Some(att) = attachment.and_then(CliAttachmentMode::into_wire) {
                    obj.insert("attachment".to_owned(), json!(att));
                }
                if let Some(ttl) = ttl_secs {
                    obj.insert("ttl_secs".to_owned(), json!(ttl));
                }
                if let Some(idle) = idle_timeout_secs {
                    obj.insert("idle_timeout_secs".to_owned(), json!(idle));
                }
            }
            let val = client.call("compute.provision", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(handle) = val
                .get("sandbox")
                .cloned()
                .and_then(|v| serde_json::from_value::<SandboxHandle>(v).ok())
            {
                println!(
                    "provisioned sandbox {} name={} provider={} state={} attachment={} workspace={}",
                    handle.id,
                    handle.name,
                    handle.provider,
                    sandbox_state_str(handle.state),
                    attachment_str(handle.attachment),
                    handle.workspace_path
                );
            } else {
                print_json(&val)?;
            }
        }
        ComputeCommands::List { provider, orphans } => {
            let mut params = json!({ "orphans": orphans });
            if let Some(p) = provider
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("provider".to_owned(), Value::String(p));
            }
            let val = client.call("compute.list", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let sandboxes: Vec<SandboxHandle> = val
                    .get("sandboxes")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if sandboxes.is_empty() {
                    println!("(no sandboxes)");
                } else {
                    for h in sandboxes {
                        println!(
                            "{}  provider={}  name={}  state={}  attachment={}  workspace={}",
                            h.id,
                            h.provider,
                            h.name,
                            sandbox_state_str(h.state),
                            attachment_str(h.attachment),
                            h.workspace_path
                        );
                    }
                }
            }
        }
        ComputeCommands::Status { id, provider } => {
            let mut params = json!({ "id": id });
            if let Some(p) = provider
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("provider".to_owned(), Value::String(p));
            }
            let val = client.call("compute.status", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(h) = val
                .get("sandbox")
                .cloned()
                .and_then(|v| serde_json::from_value::<SandboxHandle>(v).ok())
            {
                println!(
                    "sandbox {} name={} provider={} state={} attachment={} workspace={} cost={}c",
                    h.id,
                    h.name,
                    h.provider,
                    sandbox_state_str(h.state),
                    attachment_str(h.attachment),
                    h.workspace_path,
                    h.estimated_cost_cents
                );
            } else {
                print_json(&val)?;
            }
        }
        ComputeCommands::Destroy {
            id,
            provider,
            force,
            salvage,
        } => {
            let format = SandboxSalvageFormat::GitBundle;
            let mut params = json!({
                "id": id,
                "force": force,
                "salvage": salvage,
                "format": format,
            });
            if let Some(p) = provider
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("provider".to_owned(), Value::String(p));
            }
            let val = client.call("compute.destroy", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let salvage_res = val
                    .get("salvage")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<SandboxSalvageResult>(v).ok());
                if let Some(s) = salvage_res {
                    let b64_opt = s
                        .artifact_b64
                        .as_deref()
                        .map(str::trim)
                        .filter(|raw| !raw.is_empty());
                    if s.dirty || b64_opt.is_some() {
                        let raw_b64 = b64_opt.ok_or_else(|| {
                            CliError::Usage(format!(
                                "sandbox '{id}' reported dirty salvage without an artifact payload"
                            ))
                        })?;
                        let decoded =
                            BASE64_STANDARD.decode(raw_b64.as_bytes()).map_err(|err| {
                                CliError::Usage(format!(
                                    "sandbox '{id}' returned invalid base64 salvage artifact: {err}"
                                ))
                            })?;
                        let saved_path = persist_salvage_artifact(home_dir, &id, format, &decoded)?;
                        println!(
                            "destroyed sandbox {} (salvaged dirty={} summary='{}' bytes={} saved_to={})",
                            id,
                            s.dirty,
                            s.summary,
                            decoded.len(),
                            saved_path.display()
                        );
                    } else {
                        println!(
                            "destroyed sandbox {} (salvaged dirty=false summary='{}')",
                            id, s.summary
                        );
                    }
                } else {
                    println!("destroyed sandbox {}", id);
                }
            }
        }
    }
    Ok(())
}

fn persist_salvage_artifact(
    home_dir: &Path,
    sandbox_id: &str,
    format: SandboxSalvageFormat,
    bytes: &[u8],
) -> CliResult<PathBuf> {
    let salvage_dir = home_dir.join("salvage");
    std::fs::create_dir_all(&salvage_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&salvage_dir, std::fs::Permissions::from_mode(0o700));
    }

    let safe_id: String = sandbox_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let safe_id = if safe_id.is_empty() {
        "sandbox".to_owned()
    } else {
        safe_id
    };
    let ext = match format {
        SandboxSalvageFormat::GitBundle => "bundle",
        SandboxSalvageFormat::TarZst => "tar.zst",
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let nonce: u64 = rand::random();
    let file_name = format!(
        "compute-{safe_id}-{ts_ms}-{}-{nonce:08x}.{ext}",
        std::process::id()
    );
    let target_path = salvage_dir.join(&file_name);
    let tmp_path = salvage_dir.join(format!(".{file_name}.tmp-{nonce:08x}"));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    if let Err(err) = std::fs::rename(&tmp_path, &target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(target_path)
}

fn sandbox_state_str(state: SandboxState) -> &'static str {
    match state {
        SandboxState::Provisioning => "provisioning",
        SandboxState::Running => "running",
        SandboxState::Paused => "paused",
        SandboxState::Stopped => "stopped",
        SandboxState::Destroyed => "destroyed",
        SandboxState::Failed => "failed",
    }
}

fn attachment_str(mode: AttachmentMode) -> &'static str {
    match mode {
        AttachmentMode::RemoteExec => "remote_exec",
        AttachmentMode::MeshPeer => "mesh_peer",
    }
}

/// Validate that `--attachment` on CLI maps cleanly for `swarm add`.
pub fn cli_attachment_to_wire(
    mode: Option<CliAttachmentMode>,
) -> CliResult<Option<AttachmentMode>> {
    match mode {
        None | Some(CliAttachmentMode::Auto) => Ok(None),
        Some(CliAttachmentMode::RemoteExec) => Ok(Some(AttachmentMode::RemoteExec)),
        Some(CliAttachmentMode::MeshPeer) => Ok(Some(AttachmentMode::MeshPeer)),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use crate::commands::args::{Cli, CliAttachmentMode, Commands, ComputeCommands, SwarmCommands};

    #[test]
    fn cli_parses_compute_subcommands_and_swarm_add_provider_flags() {
        let parsed = Cli::try_parse_from(["epsilon", "compute", "providers", "--json"])
            .expect("parse compute providers");
        assert!(matches!(
            parsed.command,
            Some(Commands::Compute(ref args))
                if args.json && matches!(args.command, ComputeCommands::Providers)
        ));

        let parsed = Cli::try_parse_from([
            "epsilon",
            "compute",
            "provision",
            "build-01",
            "--provider",
            "docker-local",
            "--profile",
            "medium",
            "--attachment",
            "remote-exec",
            "--estimated-cost-cents",
            "150",
            "--approve-budget",
        ])
        .expect("parse compute provision");
        assert!(matches!(
            parsed.command,
            Some(Commands::Compute(ref args))
                if matches!(
                    args.command,
                    ComputeCommands::Provision {
                        ref name,
                        provider: Some(ref p),
                        profile: Some(ref prof),
                        attachment: Some(CliAttachmentMode::RemoteExec),
                        estimated_cost_cents: 150,
                        approve_budget: true,
                        ..
                    } if name == "build-01" && p == "docker-local" && prof == "medium"
                )
        ));

        let parsed = Cli::try_parse_from([
            "epsilon",
            "compute",
            "destroy",
            "sbx-1234",
            "--provider",
            "local",
            "--salvage",
        ])
        .expect("parse compute destroy --salvage");
        assert!(matches!(
            parsed.command,
            Some(Commands::Compute(ref args))
                if matches!(
                    args.command,
                    ComputeCommands::Destroy {
                        ref id,
                        salvage: true,
                        force: false,
                        ..
                    } if id == "sbx-1234"
                )
        ));

        let parsed = Cli::try_parse_from([
            "epsilon",
            "swarm",
            "add",
            "worker-1",
            "--swarm",
            "sw-1",
            "--provider",
            "local",
            "--profile",
            "small",
            "--attachment",
            "remote-exec",
            "--approve-budget",
        ])
        .expect("parse swarm add --provider");
        assert!(matches!(
            parsed.command,
            Some(Commands::Swarm(ref sw))
                if matches!(
                    sw.command,
                    SwarmCommands::Add {
                        provider: Some(ref p),
                        profile: Some(ref prof),
                        attachment: Some(CliAttachmentMode::RemoteExec),
                        approve_budget: true,
                        ..
                    } if p == "local" && prof == "small"
                )
        ));

        // Conflicting `--provider` and `--on` must fail closed in clap.
        assert!(
            Cli::try_parse_from([
                "epsilon",
                "swarm",
                "add",
                "worker-1",
                "--provider",
                "local",
                "--on",
                "orcrist",
            ])
            .is_err()
        );

        let parsed = Cli::try_parse_from([
            "epsilon",
            "compute",
            "init",
            "--path",
            "/tmp/custom-compute.json",
            "--force",
            "--json",
        ])
        .expect("parse compute init");
        assert!(matches!(
            parsed.command,
            Some(Commands::Compute(ref args))
                if args.json
                    && matches!(
                        args.command,
                        ComputeCommands::Init {
                            path: Some(ref p),
                            force: true,
                        } if p == std::path::Path::new("/tmp/custom-compute.json")
                    )
        ));
    }

    #[test]
    fn compute_init_scaffolds_private_valid_config_and_enforces_safety_guards() {
        use super::*;

        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("eps-home");
        let endpoints = DaemonEndpoints::resolve_from(Some(&home), None, None, None);

        let default_path = resolve_default_compute_config_path(&endpoints);
        assert_eq!(default_path, home.join("config").join("compute.json"));

        // 1. Fresh init writes valid mode-0600 compute.json under <home>/config/compute.json.
        run_compute_init_command(&endpoints, None, false, false).expect("initial compute init");
        let loaded = ComputeConfig::load_from_path(&default_path)
            .expect("generated compute.json must parse cleanly with daemon loader");
        assert_eq!(loaded.schema_version, COMPUTE_CONFIG_SCHEMA_VERSION);
        assert_eq!(loaded.default_provider, None);
        assert!(!loaded.budget.owner_approved);
        assert!(loaded.providers.is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::symlink_metadata(&default_path)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "compute.json must be mode 0600");
            let dir_mode = fs::symlink_metadata(default_path.parent().unwrap())
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "compute config dir must be mode 0700");
        }

        // 2. Existing file without --force must fail closed.
        let err = run_compute_init_command(&endpoints, None, false, false)
            .expect_err("existing file without --force must fail closed");
        assert!(err.to_string().contains("--force"), "err={err}");

        // 3. Existing file WITH --force overwrites cleanly.
        run_compute_init_command(&endpoints, None, true, false)
            .expect("compute init --force overwrites cleanly");
        ComputeConfig::load_from_path(&default_path).expect("re-load after --force");

        // 4. Symlink target must fail closed even with --force.
        #[cfg(unix)]
        {
            let real_target = tmp.path().join("real.json");
            fs::write(&real_target, "{}").expect("write real target");
            let link_path = tmp.path().join("link-compute.json");
            std::os::unix::fs::symlink(&real_target, &link_path).expect("create symlink");
            let err = run_compute_init_command(&endpoints, Some(link_path.clone()), true, false)
                .expect_err("symlink target must fail closed even with --force");
            assert!(err.to_string().contains("symlink"), "err={err}");
            assert_eq!(
                fs::read_to_string(&real_target).expect("read real target"),
                "{}",
                "symlink target must remain untouched"
            );
        }
    }
}
