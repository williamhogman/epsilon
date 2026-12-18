//! Gemini CachedContent (`epsilon cache`), File API (`epsilon file`), model discovery
//! (`epsilon models`), and deterministic atomic `epsilon patch` subcommands (ADR 0004, ADR 0008).

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use epsilon_daemon::RpcClient;
use serde_json::{Value, json};

use super::{
    CacheArgs, CacheCommands, CliError, CliResult, FileArgs, FileCommands, ModelsArgs, PatchArgs,
    print_json, read_stdin_to_string,
};
use crate::patch::{
    FileEdit, JsonPatchSpec, PatchOptions, apply_edits_with_options, apply_single_edit_with_options,
};

/// Cumulative inline/file/stdin byte cap for `epsilon cache create` so JSON-escaped RPC frames
/// remain safely below the daemon's 16 MiB `MAX_FRAME_BYTES` limit (`PR-08`).
const MAX_CACHE_CREATE_INLINE_BYTES: usize = 12 * 1024 * 1024;

fn read_bounded_utf8_reader<R: Read>(
    reader: R,
    remaining: usize,
    source_label: &str,
    max_total_bytes: usize,
) -> CliResult<String> {
    let limit = (remaining as u64).saturating_add(1);
    let mut buf = Vec::new();
    reader.take(limit).read_to_end(&mut buf)?;
    if buf.len() > remaining {
        return Err(CliError::Usage(format!(
            "{source_label} exceeded remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)"
        )));
    }
    String::from_utf8(buf)
        .map_err(|err| CliError::Usage(format!("{source_label} is not valid UTF-8: {err}")))
}

fn read_bounded_regular_utf8_file(
    path: &Path,
    remaining: usize,
    flag_name: &str,
    max_total_bytes: usize,
) -> CliResult<String> {
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CliError::Usage(format!(
            "{flag_name} path must not be empty"
        )));
    }

    // 1. Stat before opening (follows symlinks cleanly) so FIFOs, sockets, devices, directories,
    //    and oversized files fail closed without ever invoking `open(2)`.
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() > remaining as u64 {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' ({} bytes) exceeds remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    // 2. Open with O_NONBLOCK on Unix so even a TOCTOU swap to a FIFO/device never blocks `open(2)`.
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;

    // 3. Re-verify via fstat on the opened descriptor before reading.
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' must be a regular file",
            path.display()
        )));
    }
    if fmeta.len() > remaining as u64 {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' ({} bytes) exceeds remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)",
            path.display(),
            fmeta.len()
        )));
    }

    // 4. Read strictly bounded bytes and validate UTF-8.
    let limit = (remaining as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(
        usize::try_from(fmeta.len())
            .unwrap_or(remaining)
            .min(remaining),
    );
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > remaining {
        return Err(CliError::Usage(format!(
            "{flag_name} '{}' exceeded remaining cache create payload budget ({remaining} of {max_total_bytes} bytes) while reading",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|err| {
        CliError::Usage(format!(
            "{flag_name} '{}' is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

pub(super) fn load_cache_create_payloads<R: Read>(
    system: Option<String>,
    system_file: Option<&str>,
    files: &[PathBuf],
    texts: &[String],
    max_total_bytes: usize,
    stdin_reader: R,
) -> CliResult<(Option<String>, Vec<Value>)> {
    let mut remaining = max_total_bytes;

    let system_instruction = if let Some(path) = system_file {
        if path.trim().is_empty() {
            return Err(CliError::Usage(
                "--system-file path must not be empty".to_owned(),
            ));
        }
        let text = if path == "-" {
            read_bounded_utf8_reader(stdin_reader, remaining, "--system-file -", max_total_bytes)?
        } else {
            read_bounded_regular_utf8_file(
                Path::new(path),
                remaining,
                "--system-file",
                max_total_bytes,
            )?
        };
        remaining -= text.len();
        Some(text)
    } else if let Some(text) = system {
        if text.len() > remaining {
            return Err(CliError::Usage(format!(
                "--system ({} bytes) exceeds remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)",
                text.len()
            )));
        }
        remaining -= text.len();
        Some(text)
    } else {
        None
    };

    let mut contents: Vec<Value> = Vec::with_capacity(files.len() + texts.len());
    for path in files {
        let text = read_bounded_regular_utf8_file(path, remaining, "--file", max_total_bytes)?;
        remaining -= text.len();
        contents.push(Value::String(text));
    }
    for text in texts {
        if text.len() > remaining {
            return Err(CliError::Usage(format!(
                "--text ({} bytes) exceeds remaining cache create payload budget ({remaining} of {max_total_bytes} bytes)",
                text.len()
            )));
        }
        remaining -= text.len();
        contents.push(Value::String(text.clone()));
    }

    Ok((system_instruction, contents))
}

pub(super) async fn run_cache_command(client: &RpcClient, args: CacheArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        CacheCommands::Create {
            model,
            ttl,
            expire_time,
            display_name,
            system_file,
            system,
            files,
            texts,
        } => {
            let (system_instruction, contents) = load_cache_create_payloads(
                system,
                system_file.as_deref(),
                &files,
                &texts,
                MAX_CACHE_CREATE_INLINE_BYTES,
                io::stdin(),
            )?;

            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(m) = model {
                    obj.insert("model".to_owned(), Value::String(m));
                }
                if let Some(t) = ttl {
                    obj.insert("ttl".to_owned(), Value::String(t));
                }
                if let Some(exp) = expire_time {
                    obj.insert("expire_time".to_owned(), Value::String(exp));
                }
                if let Some(name) = display_name {
                    obj.insert("display_name".to_owned(), Value::String(name));
                }
                if let Some(sys) = system_instruction {
                    obj.insert("system_instruction".to_owned(), Value::String(sys));
                }
                if !contents.is_empty() {
                    obj.insert("contents".to_owned(), Value::Array(contents));
                }
            }

            let val = client.call("gemini.cache.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_cached_content_summary("created cache", &val);
            }
        }
        CacheCommands::Get { name } => {
            let val = client
                .call("gemini.cache.get", json!({ "name": name }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_cached_content_summary("cache", &val);
            }
        }
        CacheCommands::List {
            page_size,
            page_token,
        } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(ps) = page_size {
                    obj.insert("page_size".to_owned(), json!(ps));
                }
                if let Some(pt) = page_token {
                    obj.insert("page_token".to_owned(), Value::String(pt));
                }
            }
            let val = client.call("gemini.cache.list", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let items = val
                    .get("cachedContents")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if items.is_empty() {
                    println!("no cached contents");
                } else {
                    for item in &items {
                        let name = item.get("name").and_then(Value::as_str).unwrap_or("-");
                        let display = item
                            .get("displayName")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let model = item.get("model").and_then(Value::as_str).unwrap_or("-");
                        let expire = item
                            .get("expireTime")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let tokens = item
                            .get("usageMetadata")
                            .and_then(|u| u.get("totalTokenCount"))
                            .and_then(Value::as_u64)
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "-".to_owned());
                        println!("{name}	{display}	model={model}	tokens={tokens}	expires={expire}");
                    }
                }
            }
        }
        CacheCommands::Ttl { name, ttl } => {
            let val = client
                .call(
                    "gemini.cache.update_ttl",
                    json!({ "name": name, "ttl": ttl }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_cached_content_summary("updated cache", &val);
            }
        }
        CacheCommands::Delete { name } => {
            let val = client
                .call("gemini.cache.delete", json!({ "name": name }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("deleted cache {name}");
            }
        }
    }
    Ok(())
}

fn print_cached_content_summary(prefix: &str, val: &Value) {
    let name = val.get("name").and_then(Value::as_str).unwrap_or("-");
    let model = val.get("model").and_then(Value::as_str).unwrap_or("-");
    let display = val
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let expire = val.get("expireTime").and_then(Value::as_str).unwrap_or("-");
    let tokens = val
        .get("usageMetadata")
        .and_then(|u| u.get("totalTokenCount"))
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".to_owned());
    println!("{prefix} {name} display={display} model={model} tokens={tokens} expires={expire}");
}

// -----------------------------------------------------------------------------
// Gemini File API commands (`epsilon file`)
// -----------------------------------------------------------------------------

pub(super) async fn run_file_command(
    client: &RpcClient,
    is_remote: bool,
    args: FileArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        FileCommands::Upload {
            path,
            mime_type,
            display_name,
        } => {
            let resolved_path = if is_remote {
                path.to_string_lossy().into_owned()
            } else {
                let candidate = if path.is_absolute() {
                    path
                } else {
                    std::env::current_dir()?.join(path)
                };
                fs::canonicalize(&candidate)
                    .unwrap_or(candidate)
                    .to_string_lossy()
                    .into_owned()
            };
            let mut params = json!({ "path": resolved_path });
            if let Some(obj) = params.as_object_mut() {
                if let Some(mime) = mime_type {
                    obj.insert("mime_type".to_owned(), Value::String(mime));
                }
                if let Some(name) = display_name {
                    obj.insert("display_name".to_owned(), Value::String(name));
                }
            }
            let val = client.call("gemini.file.upload", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_gemini_file_summary("uploaded file", &val);
            }
        }
        FileCommands::Get { name } => {
            let val = client
                .call("gemini.file.get", json!({ "name": name }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                print_gemini_file_summary("file", &val);
            }
        }
        FileCommands::List {
            page_size,
            page_token,
        } => {
            let mut params = json!({});
            if let Some(obj) = params.as_object_mut() {
                if let Some(ps) = page_size {
                    obj.insert("page_size".to_owned(), json!(ps));
                }
                if let Some(pt) = page_token {
                    obj.insert("page_token".to_owned(), Value::String(pt));
                }
            }
            let val = client.call("gemini.file.list", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let files = val
                    .get("files")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if files.is_empty() {
                    println!("no uploaded files");
                } else {
                    for file in &files {
                        let name = file.get("name").and_then(Value::as_str).unwrap_or("-");
                        let display = file
                            .get("displayName")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let mime = file.get("mimeType").and_then(Value::as_str).unwrap_or("-");
                        let size = file
                            .get("sizeBytes")
                            .and_then(|v| {
                                v.as_str()
                                    .map(ToOwned::to_owned)
                                    .or_else(|| v.as_u64().map(|n| n.to_string()))
                            })
                            .unwrap_or_else(|| "-".to_owned());
                        let state = file.get("state").and_then(Value::as_str).unwrap_or("-");
                        let uri = file.get("uri").and_then(Value::as_str).unwrap_or("-");
                        println!("{name}	{display}	{mime}	bytes={size}	state={state}	uri={uri}");
                    }
                }
            }
        }
        FileCommands::Delete { name } => {
            let val = client
                .call("gemini.file.delete", json!({ "name": name }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("deleted file {name}");
            }
        }
    }
    Ok(())
}

fn print_gemini_file_summary(prefix: &str, val: &Value) {
    let name = val.get("name").and_then(Value::as_str).unwrap_or("-");
    let display = val
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let mime = val.get("mimeType").and_then(Value::as_str).unwrap_or("-");
    let state = val.get("state").and_then(Value::as_str).unwrap_or("-");
    let uri = val.get("uri").and_then(Value::as_str).unwrap_or("-");
    println!("{prefix} {name} display={display} mime={mime} state={state} uri={uri}");
}

// -----------------------------------------------------------------------------
// Gemini Model Discovery command (`epsilon models`)
// -----------------------------------------------------------------------------

pub(super) async fn run_models_command(client: &RpcClient, args: ModelsArgs) -> CliResult<()> {
    let val = client.call("models.list", json!({})).await?;
    if args.json {
        print_json(&val)?;
        return Ok(());
    }

    let models = val
        .get("models")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if models.is_empty() {
        println!("no models found");
        return Ok(());
    }

    println!(
        "{:<36} {:<30} {:>10} {:>10} {:<8}",
        "MODEL", "DISPLAY NAME", "INPUT", "OUTPUT", "THINKING"
    );
    for model in &models {
        let raw_name = model.get("name").and_then(Value::as_str).unwrap_or("-");
        let short_id = raw_name.strip_prefix("models/").unwrap_or(raw_name);
        let display = model
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let input_limit = model
            .get("inputTokenLimit")
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let output_limit = model
            .get("outputTokenLimit")
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let thinking = match model.get("thinking").and_then(Value::as_bool) {
            Some(true) => "yes",
            Some(false) => "no",
            None => "-",
        };
        println!(
            "{:<36} {:<30} {:>10} {:>10} {:<8}",
            short_id, display, input_limit, output_limit, thinking
        );
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Deterministic atomic `epsilon patch`
// -----------------------------------------------------------------------------

pub(super) fn run_patch_command(args: PatchArgs) -> CliResult<()> {
    let options = PatchOptions {
        strict: args.strict,
        dry_run: args.dry_run,
    };
    let reports = match (args.stdin, args.file) {
        (true, _) | (false, None) => {
            let raw = read_stdin_to_string()?;
            let edits = JsonPatchSpec::parse_json(&raw)?;
            apply_edits_with_options(&edits, options)?
        }
        (false, Some(file)) => {
            let old = match (args.old, args.old_file) {
                (Some(text), None) => text,
                (None, Some(path)) => fs::read_to_string(&path)?,
                _ => {
                    return Err(CliError::Usage(
                        "`epsilon patch --file <path>` requires `--old <text>` or `--old-file <path>`"
                            .to_owned(),
                    ));
                }
            };
            let new = match (args.new, args.new_file) {
                (Some(text), None) => text,
                (None, Some(path)) => fs::read_to_string(&path)?,
                _ => {
                    return Err(CliError::Usage(
                        "`epsilon patch --file <path>` requires `--new <text>` or `--new-file <path>`"
                            .to_owned(),
                    ));
                }
            };
            let report = apply_single_edit_with_options(
                &FileEdit {
                    file,
                    old,
                    new,
                    replace_all: args.replace_all,
                    line_range: None,
                    strict: args.strict,
                    hashline: None,
                },
                options,
            )?;
            vec![report]
        }
    };

    if args.json {
        if args.dry_run {
            print_json(&json!({ "dry_run": true, "patched": reports }))?;
        } else {
            print_json(&json!({ "patched": reports }))?;
        }
    } else {
        let verb = if args.dry_run {
            "would patch"
        } else {
            "patched"
        };
        for r in reports {
            let tiers = r
                .match_tiers
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "{verb} {} ({} replacement{}{})",
                r.file.display(),
                r.replacements,
                if r.replacements == 1 { "" } else { "s" },
                if tiers.is_empty() {
                    String::new()
                } else {
                    format!(", tiers: {tiers}")
                }
            );
        }
    }
    Ok(())
}
