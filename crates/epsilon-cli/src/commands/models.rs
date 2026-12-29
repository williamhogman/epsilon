//! Provider model discovery (`epsilon models`) CLI handler (`[D29]`, `[D92]`).

use epsilon_daemon::RpcClient;
use serde_json::{Value, json};

use super::{CliResult, ModelsArgs, print_json};

pub(super) async fn run_models_command(
    client: &RpcClient,
    _args: ModelsArgs,
    json_out: bool,
) -> CliResult<()> {
    let val = client.call("models.list", json!({})).await?;
    if json_out {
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
