//! CLI command handlers for `epsilon compute {providers,provision,list,status,destroy}`
//! (`epsilon-compute-v1`, `[D8]`, `PR-09`).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_daemon::RpcClient;
use epsilon_proto::{
    AttachmentMode, ComputeBudget, ComputeProviderInfo, SandboxHandle, SandboxSalvageFormat,
    SandboxSalvageResult, SandboxState,
};
use serde_json::{Value, json};

use crate::commands::args::{CliAttachmentMode, ComputeArgs, ComputeCommands};
use crate::commands::{CliError, CliResult, print_json};

pub async fn run_compute_command(
    client: &RpcClient,
    home_dir: &Path,
    args: ComputeArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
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
                    println!("(no compute providers configured in ~/.config/epsilon/compute.json)");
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
    }
}
