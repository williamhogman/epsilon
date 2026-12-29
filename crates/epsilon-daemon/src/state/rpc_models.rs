//! Multi-provider `models.list` JSON-RPC handler (`[D29]`, `[D92]`).

use epsilon_openai::OpenAiModelInfo;
use epsilon_proto::RpcError;
use serde_json::{Value, json};
use tracing::{debug, warn};

use crate::provider::{ModelProvider, provider_for_model};

use super::DaemonState;
use super::params::{EmptyParams, error_codes, map_core_err, map_serde_err, parse_optional_params};

/// Curated OpenAI Responses API models returned as fallback when an OpenAI-compatible endpoint
/// does not implement `GET /v1/models` (e.g. HTTP 404/405/501) or returns an empty model list.
const CURATED_OPENAI_MODELS: &[(&str, &str, bool)] = &[
    ("gpt-5", "GPT-5", true),
    ("gpt-5-mini", "GPT-5 mini", true),
    ("gpt-4o", "GPT-4o", false),
    ("o3", "o3", true),
    ("o4-mini", "o4-mini", true),
];

fn openai_model_supports_thinking(model_id: &str) -> bool {
    let lower = model_id.trim().to_ascii_lowercase();
    lower.starts_with("gpt-5")
        || lower.starts_with("gpt-6")
        || lower == "o1"
        || lower.starts_with("o1-")
        || lower == "o3"
        || lower.starts_with("o3-")
        || lower == "o4"
        || lower.starts_with("o4-")
}

fn openai_model_to_json(info: &OpenAiModelInfo) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("name".to_owned(), Value::String(info.id.clone()));
    obj.insert("baseModelId".to_owned(), Value::String(info.id.clone()));
    obj.insert("displayName".to_owned(), Value::String(info.id.clone()));
    obj.insert("provider".to_owned(), Value::String("openai".to_owned()));
    obj.insert(
        "thinking".to_owned(),
        Value::Bool(openai_model_supports_thinking(&info.id)),
    );
    if let Some(ref owned_by) = info.owned_by {
        obj.insert("ownedBy".to_owned(), Value::String(owned_by.clone()));
    }
    Value::Object(obj)
}

fn curated_openai_models_json() -> Vec<Value> {
    CURATED_OPENAI_MODELS
        .iter()
        .map(|(id, display, thinking)| {
            json!({
                "name": id,
                "baseModelId": id,
                "displayName": display,
                "provider": "openai",
                "thinking": thinking,
            })
        })
        .collect()
}

fn is_openai_models_endpoint_unsupported(err_msg: &str) -> bool {
    err_msg.contains("HTTP 404") || err_msg.contains("HTTP 405") || err_msg.contains("HTTP 501")
}

impl DaemonState {
    pub(super) async fn rpc_models_list(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let runtime = self.provider_runtime_snapshot();
        let gemini_client = runtime.gemini_client;
        let openai_client = runtime.openai_client;

        if gemini_client.is_none() && openai_client.is_none() {
            let detail = runtime.model_auth_error.as_deref().unwrap_or(
                "run `epsilon setup` or set GEMINI_API_KEY / GOOGLE_API_KEY / OPENAI_API_KEY",
            );
            return Err(RpcError::new(
                error_codes::MODEL_ERROR,
                format!("no model providers configured: {detail}"),
            ));
        }

        let mut combined: Vec<Value> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        if let Some(client) = gemini_client.as_ref() {
            match client.list_all_models().await {
                Ok(models) => {
                    for model in models {
                        let mut val = serde_json::to_value(model).map_err(map_serde_err)?;
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("provider".to_owned(), Value::String("gemini".to_owned()));
                        }
                        combined.push(val);
                    }
                }
                Err(err) => {
                    if openai_client.is_none() {
                        return Err(map_core_err(err));
                    }
                    warn!("models.list Gemini provider query failed: {err}");
                    errors.push(format!("Gemini: {err}"));
                }
            }
        }

        if let Some(client) = openai_client.as_ref() {
            match client.list_models().await {
                Ok(mut openai_models) => {
                    openai_models.retain(|m| !m.id.trim().is_empty());
                    openai_models.sort_by(|a, b| a.id.cmp(&b.id));
                    let chat_routed: Vec<&OpenAiModelInfo> = openai_models
                        .iter()
                        .filter(|m| provider_for_model(&m.id) == ModelProvider::OpenAi)
                        .collect();
                    if !chat_routed.is_empty() {
                        for info in chat_routed {
                            combined.push(openai_model_to_json(info));
                        }
                    } else if !openai_models.is_empty() {
                        for info in &openai_models {
                            combined.push(openai_model_to_json(info));
                        }
                    } else {
                        combined.extend(curated_openai_models_json());
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    if is_openai_models_endpoint_unsupported(&msg) {
                        debug!(
                            error = %msg,
                            "OpenAI endpoint does not support GET /v1/models; returning curated fallback models"
                        );
                        combined.extend(curated_openai_models_json());
                    } else if gemini_client.is_none() {
                        return Err(map_core_err(err));
                    } else {
                        warn!("models.list OpenAI provider query failed: {msg}");
                        errors.push(format!("OpenAI: {msg}"));
                    }
                }
            }
        }

        if combined.is_empty() && !errors.is_empty() {
            return Err(RpcError::new(
                error_codes::MODEL_ERROR,
                format!("failed to list models: {}", errors.join("; ")),
            ));
        }

        Ok(json!({ "models": combined }))
    }
}
