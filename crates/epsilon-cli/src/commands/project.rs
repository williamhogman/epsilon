//! Project boundary CLI subcommands (`epsilon project ...`, ADR 0014).

use std::str::FromStr;

use epsilon_daemon::RpcClient;
use epsilon_proto::{DirenvMode, ProjectRecord, ProjectSlugResolution, ReflectionPolicy};
use serde_json::{Value, json};

use super::{
    CliError, CliResult, ProjectArgs, ProjectCommands, print_json, resolve_local_workspace,
};

pub(super) async fn run_project_command(
    client: &RpcClient,
    is_remote: bool,
    args: ProjectArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.command {
        ProjectCommands::Init(_) => {
            unreachable!("ProjectCommands::Init is dispatched directly via run_init_command")
        }
        ProjectCommands::Add {
            path,
            slug,
            remote,
            title,
            model,
            max_tokens,
            mcp_config,
            skills_paths,
            reflect,
            direnv,
            trust_repo_config,
        } => {
            if is_remote {
                return Err(CliError::Usage(
                    "`epsilon project add` auto-detects a local repository; for remote nodes use `epsilon project create <slug> --repo <remote-path>`"
                        .to_owned(),
                ));
            }
            let parsed_reflect = reflect
                .as_deref()
                .map(|r| ReflectionPolicy::from_str(r).map_err(CliError::Usage))
                .transpose()?;
            let repo_info = super::setup::detect_repo_info(path.as_deref())?;
            let repo_root_path = std::path::Path::new(&repo_info.repo_root);
            let cfg_path = repo_root_path.join(epsilon_core::PROJECT_CONFIG_FILENAME);
            let parsed_cfg = match std::fs::symlink_metadata(&cfg_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CliError::Usage(format!(
                            "refusing symlink '{}' for {}",
                            cfg_path.display(),
                            epsilon_core::PROJECT_CONFIG_FILENAME
                        )));
                    }
                    let canon_repo = std::fs::canonicalize(repo_root_path)?;
                    let canon_cfg = std::fs::canonicalize(&cfg_path)?;
                    if !canon_cfg.starts_with(&canon_repo) {
                        return Err(CliError::Usage(format!(
                            "'{}' escapes repository root '{}'",
                            cfg_path.display(),
                            canon_repo.display()
                        )));
                    }
                    let raw = std::fs::read_to_string(&canon_cfg)?;
                    let cfg = epsilon_core::parse_project_config(&raw)?;
                    cfg.validate_untrusted_hooks_and_skills(trust_repo_config)?;
                    Some(cfg)
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(CliError::Io(err)),
            };

            let effective_slug = slug
                .or_else(|| parsed_cfg.as_ref().and_then(|c| c.project.slug.clone()))
                .unwrap_or(repo_info.derived_slug);
            let effective_title = title
                .or_else(|| parsed_cfg.as_ref().and_then(|c| c.project.name.clone()))
                .unwrap_or(repo_info.derived_title);
            let effective_remote = remote.or(repo_info.origin_remote);
            let effective_model = model.or_else(|| {
                parsed_cfg
                    .as_ref()
                    .and_then(|c| c.project.default_model.clone())
            });
            let effective_max_tokens =
                max_tokens.or_else(|| parsed_cfg.as_ref().and_then(|c| c.budget.max_tokens));
            let effective_mcp =
                mcp_config.or_else(|| parsed_cfg.as_ref().and_then(|c| c.mcp.config_path.clone()));
            let effective_skills = if !skills_paths.is_empty() {
                skills_paths
            } else {
                parsed_cfg
                    .as_ref()
                    .map(|c| c.skills.paths.clone())
                    .unwrap_or_default()
            };

            let mut params = json!({
                "slug": effective_slug,
                "repo_path": repo_info.repo_root,
                "title": effective_title,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(r) = effective_remote {
                    obj.insert("canonical_git_remote".to_owned(), Value::String(r));
                }
                if let Some(m) = effective_model {
                    obj.insert("default_model".to_owned(), Value::String(m));
                }
                if let Some(v) = effective_max_tokens {
                    obj.insert("max_total_tokens".to_owned(), json!(v));
                }
                if let Some(mcp) = effective_mcp {
                    obj.insert("mcp_config_path".to_owned(), Value::String(mcp));
                }
                if !effective_skills.is_empty() {
                    obj.insert("skills_paths".to_owned(), json!(effective_skills));
                }
                if let Some(policy) = parsed_reflect {
                    obj.insert("reflection_policy".to_owned(), json!(policy));
                }
                if let Some(mode) = direnv {
                    obj.insert("direnv_mode".to_owned(), json!(mode));
                }
                if trust_repo_config {
                    obj.insert("trust_repo_config".to_owned(), json!(true));
                }
            }
            let val = client.call("project.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!(
                    "added project {} ({}) repo={}",
                    proj.slug, proj.title, proj.repo_path
                );
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::Create {
            slug,
            repo,
            remote,
            title,
            model,
            max_tokens,
            max_prompt_tokens,
            max_output_tokens,
            mcp_config,
            skills_paths,
            reflect,
            direnv,
            trust_repo_config,
        } => {
            let parsed_reflect = reflect
                .as_deref()
                .map(|r| ReflectionPolicy::from_str(r).map_err(CliError::Usage))
                .transpose()?;
            let repo_path = if is_remote {
                repo.to_string_lossy().into_owned()
            } else {
                resolve_local_workspace(Some(repo.as_path()))?
            };
            let mut params = json!({
                "slug": slug,
                "repo_path": repo_path,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(r) = remote {
                    obj.insert("canonical_git_remote".to_owned(), Value::String(r));
                }
                if let Some(t) = title {
                    obj.insert("title".to_owned(), Value::String(t));
                }
                if let Some(m) = model {
                    obj.insert("default_model".to_owned(), Value::String(m));
                }
                if let Some(v) = max_tokens {
                    obj.insert("max_total_tokens".to_owned(), json!(v));
                }
                if let Some(v) = max_prompt_tokens {
                    obj.insert("max_prompt_tokens".to_owned(), json!(v));
                }
                if let Some(v) = max_output_tokens {
                    obj.insert("max_output_tokens".to_owned(), json!(v));
                }
                if let Some(mcp) = mcp_config {
                    obj.insert("mcp_config_path".to_owned(), Value::String(mcp));
                }
                if !skills_paths.is_empty() {
                    obj.insert("skills_paths".to_owned(), json!(skills_paths));
                }
                if let Some(policy) = parsed_reflect {
                    obj.insert("reflection_policy".to_owned(), json!(policy));
                }
                if let Some(mode) = direnv {
                    obj.insert("direnv_mode".to_owned(), json!(mode));
                }
                if trust_repo_config {
                    obj.insert("trust_repo_config".to_owned(), json!(true));
                }
            }
            let val = client.call("project.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!(
                    "created project {} ({}) reflect={} repo={}",
                    proj.slug, proj.title, proj.reflection_policy, proj.repo_path
                );
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::Update {
            slug,
            repo,
            remote,
            title,
            model,
            max_tokens,
            clear_budget,
            mcp_config,
            clear_mcp_config,
            skills_paths,
            clear_skills_paths,
            reflect,
            direnv,
            clear_direnv,
        } => {
            let parsed_reflect = reflect
                .as_deref()
                .map(|r| ReflectionPolicy::from_str(r).map_err(CliError::Usage))
                .transpose()?;
            let mut params = json!({ "slug": slug });
            if let Some(obj) = params.as_object_mut() {
                if let Some(repo_p) = repo {
                    let repo_path = if is_remote {
                        repo_p.to_string_lossy().into_owned()
                    } else {
                        resolve_local_workspace(Some(repo_p.as_path()))?
                    };
                    obj.insert("repo_path".to_owned(), Value::String(repo_path));
                }
                if let Some(r) = remote {
                    obj.insert("canonical_git_remote".to_owned(), Value::String(r));
                }
                if let Some(t) = title {
                    obj.insert("title".to_owned(), Value::String(t));
                }
                if let Some(m) = model {
                    obj.insert("default_model".to_owned(), Value::String(m));
                }
                if clear_budget {
                    obj.insert("clear_budget".to_owned(), json!(true));
                } else if let Some(max_tok) = max_tokens {
                    obj.insert("max_total_tokens".to_owned(), json!(max_tok));
                }
                if clear_mcp_config {
                    obj.insert("mcp_config_path".to_owned(), Value::Null);
                } else if let Some(mcp) = mcp_config {
                    obj.insert("mcp_config_path".to_owned(), Value::String(mcp));
                }
                if clear_skills_paths {
                    obj.insert("skills_paths".to_owned(), json!([]));
                } else if !skills_paths.is_empty() {
                    obj.insert("skills_paths".to_owned(), json!(skills_paths));
                }
                if let Some(policy) = parsed_reflect {
                    obj.insert("reflection_policy".to_owned(), json!(policy));
                }
                if clear_direnv {
                    obj.insert("direnv_mode".to_owned(), Value::Null);
                } else if let Some(mode) = direnv {
                    obj.insert("direnv_mode".to_owned(), json!(mode));
                }
            }
            let val = client.call("project.update", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!(
                    "updated project {} ({}) reflect={} repo={}",
                    proj.slug, proj.title, proj.reflection_policy, proj.repo_path
                );
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::List => {
            let val = client.call("project.list", json!({})).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let projects: Vec<ProjectRecord> = val
                    .get("projects")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if projects.is_empty() {
                    println!("no projects");
                } else {
                    for proj in projects {
                        let model = proj
                            .default_model
                            .as_ref()
                            .map(|m| m.model.as_str())
                            .unwrap_or("-");
                        let budget = proj
                            .token_budget
                            .as_ref()
                            .map(|b| {
                                format!(
                                    "{}/{}",
                                    b.spent_total_tokens,
                                    b.max_total_tokens
                                        .map(|m| m.to_string())
                                        .unwrap_or_else(|| "inf".to_owned())
                                )
                            })
                            .unwrap_or_else(|| "-".to_owned());
                        println!(
                            "{}\t{}\tmodel={}\treflect={}\ttokens={}\trepo={}",
                            proj.slug,
                            proj.title,
                            model,
                            proj.reflection_policy,
                            budget,
                            proj.repo_path
                        );
                    }
                }
            }
        }
        ProjectCommands::Show { slug } => {
            let val = client.call("project.get", json!({ "slug": slug })).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!("project {} ({})", proj.slug, proj.title);
                println!("  repo:  {}", proj.repo_path);
                println!("  reflect: {}", proj.reflection_policy);
                println!(
                    "  direnv_mode: {}",
                    proj.direnv_mode
                        .as_ref()
                        .map_or("inherit", DirenvMode::as_str)
                );
                if let Some(ref remote) = proj.canonical_git_remote {
                    println!("  remote: {remote}");
                }
                if let Some(ref model) = proj.default_model {
                    println!("  model: {}", model.model);
                }
                if let Some(ref budget) = proj.token_budget {
                    println!(
                        "  token_budget: spent_total={} max_total={:?} spent_prompt={} max_prompt={:?} spent_output={} max_output={:?}",
                        budget.spent_total_tokens,
                        budget.max_total_tokens,
                        budget.spent_prompt_tokens,
                        budget.max_prompt_tokens,
                        budget.spent_output_tokens,
                        budget.max_output_tokens
                    );
                }
                if let Some(ref mcp) = proj.mcp_config_path {
                    println!("  mcp_config: {mcp}");
                }
                if !proj.skills_paths.is_empty() {
                    println!("  skills_paths: {}", proj.skills_paths.join(", "));
                }
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::Delete { slug } => {
            let val = client
                .call("project.delete", json!({ "slug": slug }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!("deleted project {}", proj.slug);
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::ResolveSlug { repo, remote, slug } => {
            let repo_path = if is_remote {
                repo.to_string_lossy().into_owned()
            } else {
                resolve_local_workspace(Some(repo.as_path()))?
            };
            let mut params = json!({
                "repo_path": repo_path,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(r) = remote {
                    obj.insert("git_remote".to_owned(), Value::String(r));
                }
                if let Some(s) = slug {
                    obj.insert("proposed_slug".to_owned(), Value::String(s));
                }
            }
            let val = client.call("project.resolve_slug", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(res) = val
                .get("resolution")
                .and_then(|v| serde_json::from_value::<ProjectSlugResolution>(v.clone()).ok())
            {
                match res {
                    ProjectSlugResolution::AutoLinked {
                        slug,
                        matched_peers,
                        canonical_remote,
                        ..
                    } => {
                        let peers: Vec<&str> = matched_peers.iter().map(|p| p.as_str()).collect();
                        println!(
                            "auto_linked slug={} remote={} peers={}",
                            slug,
                            canonical_remote,
                            peers.join(",")
                        );
                    }
                    ProjectSlugResolution::New { slug } => {
                        println!("new slug={slug}");
                    }
                    ProjectSlugResolution::Collision {
                        slug,
                        conflicting_peers,
                        suggested_slug,
                    } => {
                        let peers: Vec<&str> =
                            conflicting_peers.iter().map(|p| p.as_str()).collect();
                        println!(
                            "collision slug={} suggested={} conflicting_peers={}",
                            slug,
                            suggested_slug,
                            peers.join(",")
                        );
                    }
                }
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::super::*;
    use clap::Parser;

    #[test]
    fn project_create_remote_and_resolve_slug_cli_flags_parse() {
        let cli = Cli::try_parse_from([
            "epsilon",
            "project",
            "create",
            "app",
            "--repo",
            "/work/app",
            "--remote",
            "git@example.com:Org/App.git",
            "--json",
        ])
        .expect("project create --remote parses");
        assert!(cli.json);
        match cli.command {
            Some(Commands::Project(ProjectArgs {
                command:
                    ProjectCommands::Create {
                        slug, repo, remote, ..
                    },
            })) => {
                assert_eq!(slug, "app");
                assert_eq!(repo, PathBuf::from("/work/app"));
                assert_eq!(remote.as_deref(), Some("git@example.com:Org/App.git"));
            }
            other => panic!("unexpected parse: {other:?}"),
        }

        let cli2 = Cli::try_parse_from([
            "epsilon",
            "project",
            "resolve-slug",
            "--repo",
            "/work/app",
            "--remote",
            "https://example.com/org/app/",
            "--slug",
            "app",
            "--json",
        ])
        .expect("project resolve-slug parses");
        assert!(cli2.json);
        match cli2.command {
            Some(Commands::Project(ProjectArgs {
                command: ProjectCommands::ResolveSlug { repo, remote, slug },
            })) => {
                assert_eq!(repo, PathBuf::from("/work/app"));
                assert_eq!(remote.as_deref(), Some("https://example.com/org/app/"));
                assert_eq!(slug.as_deref(), Some("app"));
            }
            other => panic!("unexpected parse: {other:?}"),
        }
    }
}
