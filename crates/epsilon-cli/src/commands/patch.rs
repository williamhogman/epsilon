//! Deterministic atomic `epsilon patch` CLI handler.

use std::fs;

use serde_json::json;

use crate::patch::{
    FileEdit, JsonPatchSpec, PatchOptions, apply_edits_with_options, apply_single_edit_with_options,
};

use super::{CliError, CliResult, PatchArgs, print_json, read_stdin_to_string};

pub(super) fn run_patch_command(args: PatchArgs, json_out: bool) -> CliResult<()> {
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

    if json_out {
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
