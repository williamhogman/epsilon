//! Wire types, request/response serialization, SSE event conversion, and background response
//! mapping for the native OpenAI Responses API (`/v1/responses`, `[D46]`, `[D48]`, `[D51]`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use epsilon_core::{
    CoreError, CoreResult, ModelMessageRole, ModelPart, ModelRequest, ModelStreamEvent,
    ToolRegistry,
};
use epsilon_proto::{
    ImageAttachment, StreamWatchdogPhase, ThinkingLevel, TokenUsage, ToolCall, ToolResult,
    render_code_execution_result_display, render_executable_code_display,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tracing::debug;

use crate::auth::{redact_secret, validate_response_id};

/// Prefix for synthetic tool call IDs generated when a provider omits `call_id`.
pub const SYNTHETIC_CALL_ID_PREFIX: &str = "openai-call-";

/// Maximum character length enforced for OpenAI `prompt_cache_key` values.
pub const MAX_PROMPT_CACHE_KEY_LEN: usize = 64;

/// Versioned ASCII prefix for deterministic OpenAI `prompt_cache_key` values (`"eps-v1-<48-hex>"` = 55 chars).
pub const PROMPT_CACHE_KEY_PREFIX: &str = "eps-v1-";

const PROMPT_CACHE_KEY_DOMAIN: &[u8] = b"epsilon.openai.prompt_cache_key.v1";

/// Execution mode for an OpenAI `/v1/responses` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestMode {
    /// Normal interactive streaming turn (`stream: true`, includes `reasoning.effort` unless `Off`).
    Streaming,
    /// Persistent / background mode (`background: true`, `store: true`, omits `reasoning.effort`, `[D48]`).
    Background,
}

/// Native OpenAI Responses API `prompt_cache_retention` policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PromptCacheRetention {
    /// Default in-memory prompt cache (`"in_memory"`).
    #[serde(rename = "in_memory")]
    InMemory,
    /// Extended 24-hour prompt cache (`"24h"`).
    #[serde(rename = "24h")]
    TwentyFourHours,
}

impl PromptCacheRetention {
    /// Canonical OpenAI wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InMemory => "in_memory",
            Self::TwentyFourHours => "24h",
        }
    }
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn update_opt_len_prefixed(hasher: &mut Sha256, opt: Option<&str>) {
    match opt {
        Some(text) => {
            hasher.update([1u8]);
            update_len_prefixed(hasher, text.as_bytes());
        }
        None => {
            hasher.update([0u8]);
        }
    }
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            out.push(b'{');
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(encoded_key) = serde_json::to_vec(k) {
                    out.extend_from_slice(&encoded_key);
                }
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        other => {
            if let Ok(encoded) = serde_json::to_vec(other) {
                out.extend_from_slice(&encoded);
            }
        }
    }
}

/// Derive a deterministic, compact, ASCII-safe OpenAI `prompt_cache_key` (`<= 64` chars)
/// from `(model, instructions, canonical tools JSON, optional scope_salt)` using domain-separated,
/// length-prefixed SHA-256 framing.
///
/// The derived key depends exclusively on the stable prompt prefix (`model`, `instructions`,
/// `tools`, and optional `scope_salt`) and intentionally excludes growing conversation `input`,
/// so multi-turn conversations route consistently to the same prompt-cache shard.
pub fn derive_prompt_cache_key(
    model: &str,
    instructions: Option<&str>,
    tools: &[WireTool],
    scope_salt: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    update_len_prefixed(&mut hasher, PROMPT_CACHE_KEY_DOMAIN);
    update_len_prefixed(&mut hasher, model.trim().as_bytes());
    update_opt_len_prefixed(&mut hasher, instructions);

    let tools_value = serde_json::to_value(tools).unwrap_or(Value::Array(Vec::new()));
    let mut canonical_tools = Vec::new();
    write_canonical_json(&tools_value, &mut canonical_tools);
    update_len_prefixed(&mut hasher, &canonical_tools);

    let normalized_salt = scope_salt.map(str::trim).filter(|s| !s.is_empty());
    update_opt_len_prefixed(&mut hasher, normalized_salt);

    let digest = hasher.finalize();
    // 7-char prefix + 48 lowercase hex chars (192 bits of SHA-256) = 55 ASCII chars <= 64.
    let mut key = String::with_capacity(PROMPT_CACHE_KEY_PREFIX.len() + 48);
    key.push_str(PROMPT_CACHE_KEY_PREFIX);
    for byte in &digest[..24] {
        let _ = write!(&mut key, "{byte:02x}");
    }
    debug_assert!(key.len() <= MAX_PROMPT_CACHE_KEY_LEN);
    debug_assert!(key.is_ascii());
    key
}

/// Native OpenAI Responses API reasoning effort enum (`[D46]`, `[D48]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireReasoningEffort {
    Minimal,
    Low,
    Medium,
    High,
    #[serde(rename = "xhigh")]
    XHigh,
    Max,
}

/// Native OpenAI Responses API `reasoning` request block (`[D48]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireReasoningConfig {
    /// Reasoning effort level. Strictly omitted in Persistent / background mode (`[D48]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<WireReasoningEffort>,
    /// Reasoning summary mode (`"auto"` when thinking is enabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl WireReasoningConfig {
    /// Build OpenAI `reasoning` config for `(level, mode)`.
    ///
    /// - In `RequestMode::Background` (Persistent mode, `[D48]`): `effort` is ALWAYS omitted.
    ///   When `ThinkingLevel::Off`, the entire `reasoning` block is omitted; otherwise
    ///   `summary: "auto"` is requested without `effort`.
    /// - In `RequestMode::Streaming`: `ThinkingLevel::Off` omits `reasoning`; all other levels
    ///   map cleanly to `effort` + `summary: "auto"`.
    pub fn from_thinking_level(level: ThinkingLevel, mode: RequestMode) -> Option<Self> {
        if level == ThinkingLevel::Off {
            return None;
        }
        match mode {
            RequestMode::Background => Some(Self {
                effort: None,
                summary: Some("auto".to_owned()),
            }),
            RequestMode::Streaming => {
                let effort = match level {
                    ThinkingLevel::Off => unreachable!(),
                    ThinkingLevel::Minimal => WireReasoningEffort::Minimal,
                    ThinkingLevel::Low => WireReasoningEffort::Low,
                    ThinkingLevel::Medium => WireReasoningEffort::Medium,
                    ThinkingLevel::High => WireReasoningEffort::High,
                    ThinkingLevel::XHigh => WireReasoningEffort::XHigh,
                    ThinkingLevel::Max => WireReasoningEffort::Max,
                };
                Some(Self {
                    effort: Some(effort),
                    summary: Some("auto".to_owned()),
                })
            }
        }
    }
}

/// Native OpenAI Responses API tool declaration (`PR-03`, `[D51]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireTool {
    Function {
        name: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parameters: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        strict: Option<bool>,
    },
    WebSearch,
}

/// Reasoning summary part inside input/output `reasoning` items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireReasoningSummaryPart {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub text: String,
}

impl WireReasoningSummaryPart {
    pub fn summary_text(text: impl Into<String>) -> Self {
        Self {
            kind: "summary_text".to_owned(),
            text: text.into(),
        }
    }
}

/// Content part inside an OpenAI Responses API `message` input item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireInputContentPart {
    InputText { text: String },
    OutputText { text: String },
    InputImage { image_url: String },
}

/// One structured item inside OpenAI Responses API `input` array.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireInputItem {
    Message {
        role: String,
        content: Vec<WireInputContentPart>,
    },
    Reasoning {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default)]
        summary: Vec<WireReasoningSummaryPart>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encrypted_content: Option<String>,
    },
    FunctionCall {
        call_id: String,
        name: String,
        arguments: String,
    },
    FunctionCallOutput {
        call_id: String,
        output: String,
    },
}

/// Native OpenAI `POST /v1/responses` request payload (`[D46]`, `[D48]`, `[D51]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponsesRequest {
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    pub input: Vec<WireInputItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<WireTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<WireReasoningConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_cache_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_cache_retention: Option<PromptCacheRetention>,
}

impl ResponsesRequest {
    /// Convert an `epsilon_core::ModelRequest` into an OpenAI `ResponsesRequest`,
    /// automatically selecting `RequestMode::Background` when `req.model.persistent_mode` is `true`
    /// and `RequestMode::Streaming` otherwise.
    pub fn from_model_request(req: &ModelRequest) -> CoreResult<Self> {
        let mode = if req.model.persistent_mode {
            RequestMode::Background
        } else {
            RequestMode::Streaming
        };
        Self::from_model_request_with_mode(req, mode)
    }

    /// Convert an `epsilon_core::ModelRequest` into a Persistent / background `ResponsesRequest`
    /// (`background: true`, `store: true`, `reasoning.effort` strictly omitted, `[D48]`).
    pub fn for_background(req: &ModelRequest) -> CoreResult<Self> {
        Self::from_model_request_with_mode(req, RequestMode::Background)
    }

    /// Convert an `epsilon_core::ModelRequest` with an explicit [`RequestMode`].
    pub fn from_model_request_with_mode(req: &ModelRequest, mode: RequestMode) -> CoreResult<Self> {
        Self::from_model_request_with_cache(req, mode, None, None)
    }

    /// Convert an `epsilon_core::ModelRequest` with an explicit [`RequestMode`] and optional
    /// prompt-cache routing settings (`retention` and `scope_salt`).
    ///
    /// When `req.model.disable_implicit_cache` is `true`, BOTH `prompt_cache_key` and
    /// `prompt_cache_retention` are strictly omitted on the wire regardless of `retention`/`scope_salt`.
    pub fn from_model_request_with_cache(
        req: &ModelRequest,
        mode: RequestMode,
        retention: Option<PromptCacheRetention>,
        scope_salt: Option<&str>,
    ) -> CoreResult<Self> {
        let model = req.model.model.trim();
        if model.is_empty() {
            return Err(CoreError::Model(
                "configuration error: OpenAI model identifier must not be empty".to_owned(),
            ));
        }
        if let Some(temp) = req.model.temperature
            && !temp.is_finite()
        {
            return Err(CoreError::Model(
                "configuration error: temperature must be finite".to_owned(),
            ));
        }
        if req.model.max_output_tokens == Some(0) {
            return Err(CoreError::Model(
                "configuration error: max_output_tokens must be greater than 0".to_owned(),
            ));
        }

        let instructions = req
            .system_instruction
            .as_deref()
            .filter(|text| !text.is_empty())
            .map(ToOwned::to_owned);

        let input = convert_contents_to_input(&req.contents)?;
        let tools = convert_tools(req)?;
        let reasoning = WireReasoningConfig::from_thinking_level(req.model.thinking_level, mode);

        let (stream, background, store) = match mode {
            RequestMode::Streaming => (Some(true), None, None),
            RequestMode::Background => (None, Some(true), Some(true)),
        };

        let (prompt_cache_key, prompt_cache_retention) = if req.model.disable_implicit_cache {
            (None, None)
        } else {
            (
                Some(derive_prompt_cache_key(
                    model,
                    instructions.as_deref(),
                    &tools,
                    scope_salt,
                )),
                retention,
            )
        };

        Ok(Self {
            model: model.to_owned(),
            instructions,
            input,
            tools,
            reasoning,
            temperature: req.model.temperature,
            max_output_tokens: req.model.max_output_tokens,
            stream,
            background,
            store,
            prompt_cache_key,
            prompt_cache_retention,
        })
    }
}

fn convert_contents_to_input(
    contents: &[epsilon_core::ModelMessage],
) -> CoreResult<Vec<WireInputItem>> {
    let mut input = Vec::new();
    for message in contents {
        match message.role {
            ModelMessageRole::User => {
                let mut user_parts = Vec::new();
                for part in &message.parts {
                    match part {
                        ModelPart::Text { text, .. } => {
                            user_parts.push(WireInputContentPart::InputText { text: text.clone() });
                        }
                        ModelPart::InlineImage(image) => {
                            user_parts.push(WireInputContentPart::InputImage {
                                image_url: format!(
                                    "data:{};base64,{}",
                                    image.mime_type, image.base64_data
                                ),
                            });
                        }
                        ModelPart::Thought { .. } => {}
                        ModelPart::FunctionCall(call) => {
                            flush_message(&mut input, "user", &mut user_parts);
                            input.push(function_call_to_input_item(call)?);
                        }
                        ModelPart::FunctionResponse(result) => {
                            flush_message(&mut input, "user", &mut user_parts);
                            push_function_result_items(&mut input, result)?;
                        }
                        ModelPart::ExecutableCode { language, code, .. } => {
                            user_parts.push(WireInputContentPart::InputText {
                                text: render_executable_code_display(language, code),
                            });
                        }
                        ModelPart::CodeExecutionResult {
                            outcome, output, ..
                        } => {
                            user_parts.push(WireInputContentPart::InputText {
                                text: render_code_execution_result_display(
                                    outcome,
                                    output.as_deref(),
                                ),
                            });
                        }
                    }
                }
                flush_message(&mut input, "user", &mut user_parts);
            }
            ModelMessageRole::Model => {
                let mut assistant_parts = Vec::new();
                let mut pending_unsigned_thought = String::new();
                for part in &message.parts {
                    match part {
                        ModelPart::Thought {
                            text,
                            thought_signature,
                        } => match thought_signature.as_deref() {
                            None => {
                                if !text.is_empty() {
                                    pending_unsigned_thought.push_str(text);
                                }
                            }
                            Some(sig) => {
                                if let Some((id, encrypted_content)) =
                                    decode_reasoning_signature(sig)
                                {
                                    flush_message(&mut input, "assistant", &mut assistant_parts);
                                    let mut combined =
                                        std::mem::take(&mut pending_unsigned_thought);
                                    if !text.is_empty() {
                                        combined.push_str(text);
                                    }
                                    let summary = if combined.is_empty() {
                                        Vec::new()
                                    } else {
                                        vec![WireReasoningSummaryPart::summary_text(combined)]
                                    };
                                    input.push(WireInputItem::Reasoning {
                                        id,
                                        summary,
                                        encrypted_content,
                                    });
                                } else {
                                    pending_unsigned_thought.clear();
                                }
                            }
                        },
                        ModelPart::Text { text, .. } => {
                            pending_unsigned_thought.clear();
                            assistant_parts
                                .push(WireInputContentPart::OutputText { text: text.clone() });
                        }
                        ModelPart::ExecutableCode { language, code, .. } => {
                            pending_unsigned_thought.clear();
                            assistant_parts.push(WireInputContentPart::OutputText {
                                text: render_executable_code_display(language, code),
                            });
                        }
                        ModelPart::CodeExecutionResult {
                            outcome, output, ..
                        } => {
                            pending_unsigned_thought.clear();
                            assistant_parts.push(WireInputContentPart::OutputText {
                                text: render_code_execution_result_display(
                                    outcome,
                                    output.as_deref(),
                                ),
                            });
                        }
                        ModelPart::FunctionCall(call) => {
                            pending_unsigned_thought.clear();
                            flush_message(&mut input, "assistant", &mut assistant_parts);
                            input.push(function_call_to_input_item(call)?);
                        }
                        ModelPart::FunctionResponse(result) => {
                            pending_unsigned_thought.clear();
                            flush_message(&mut input, "assistant", &mut assistant_parts);
                            push_function_result_items(&mut input, result)?;
                        }
                        ModelPart::InlineImage(image) => {
                            pending_unsigned_thought.clear();
                            flush_message(&mut input, "assistant", &mut assistant_parts);
                            input.push(WireInputItem::Message {
                                role: "user".to_owned(),
                                content: vec![WireInputContentPart::InputImage {
                                    image_url: format!(
                                        "data:{};base64,{}",
                                        image.mime_type, image.base64_data
                                    ),
                                }],
                            });
                        }
                    }
                }
                flush_message(&mut input, "assistant", &mut assistant_parts);
            }
            ModelMessageRole::Tool => {
                let mut deferred_user_parts = Vec::new();
                let mut deferred_other_items = Vec::new();
                let mut prev_response_image: Option<(&str, &str)> = None;

                for part in &message.parts {
                    match part {
                        ModelPart::FunctionResponse(result) => {
                            input.push(function_result_to_output_item(result)?);
                            if let Some(ref image) = result.image {
                                deferred_user_parts.push(inline_image_to_content_part(image));
                                prev_response_image =
                                    Some((image.mime_type.as_str(), image.base64_data.as_str()));
                            } else {
                                prev_response_image = None;
                            }
                        }
                        ModelPart::InlineImage(image) => {
                            let is_duplicate_of_prev = prev_response_image
                                == Some((image.mime_type.as_str(), image.base64_data.as_str()));
                            prev_response_image = None;
                            if !is_duplicate_of_prev {
                                deferred_user_parts.push(inline_image_to_content_part(image));
                            }
                        }
                        ModelPart::Text { text, .. } => {
                            prev_response_image = None;
                            deferred_user_parts
                                .push(WireInputContentPart::InputText { text: text.clone() });
                        }
                        ModelPart::Thought { .. } => {
                            prev_response_image = None;
                        }
                        ModelPart::FunctionCall(call) => {
                            prev_response_image = None;
                            deferred_other_items.push(function_call_to_input_item(call)?);
                        }
                        ModelPart::ExecutableCode { language, code, .. } => {
                            prev_response_image = None;
                            deferred_user_parts.push(WireInputContentPart::InputText {
                                text: render_executable_code_display(language, code),
                            });
                        }
                        ModelPart::CodeExecutionResult {
                            outcome, output, ..
                        } => {
                            prev_response_image = None;
                            deferred_user_parts.push(WireInputContentPart::InputText {
                                text: render_code_execution_result_display(
                                    outcome,
                                    output.as_deref(),
                                ),
                            });
                        }
                    }
                }

                flush_message(&mut input, "user", &mut deferred_user_parts);
                input.extend(deferred_other_items);
            }
        }
    }
    Ok(input)
}

fn flush_message(
    input: &mut Vec<WireInputItem>,
    role: &str,
    parts: &mut Vec<WireInputContentPart>,
) {
    if !parts.is_empty() {
        input.push(WireInputItem::Message {
            role: role.to_owned(),
            content: std::mem::take(parts),
        });
    }
}

fn function_call_to_input_item(call: &ToolCall) -> CoreResult<WireInputItem> {
    let arguments = serde_json::to_string(&call.arguments).map_err(|err| {
        CoreError::Model(format!(
            "failed to serialize tool call arguments for '{}': {err}",
            call.tool
        ))
    })?;
    Ok(WireInputItem::FunctionCall {
        call_id: call.id.clone(),
        name: call.tool.as_str().to_owned(),
        arguments,
    })
}

fn inline_image_to_content_part(image: &ImageAttachment) -> WireInputContentPart {
    WireInputContentPart::InputImage {
        image_url: format!("data:{};base64,{}", image.mime_type, image.base64_data),
    }
}

fn function_result_to_output_item(result: &ToolResult) -> CoreResult<WireInputItem> {
    let mut payload = Map::new();
    payload.insert("output".to_owned(), Value::String(result.output.clone()));
    if result.is_error {
        payload.insert("is_error".to_owned(), Value::Bool(true));
    }
    if result.skipped {
        payload.insert("skipped".to_owned(), Value::Bool(true));
    }
    if let Some(code) = result.exit_code {
        payload.insert("exit_code".to_owned(), json!(code));
    }
    if let Some(ref path) = result.spilled_log_path {
        payload.insert("spilled_log_path".to_owned(), Value::String(path.clone()));
    }
    if let Some(ref task_id) = result.task_id {
        payload.insert(
            "task_id".to_owned(),
            Value::String(task_id.as_str().to_owned()),
        );
    }

    let output = serde_json::to_string(&Value::Object(payload)).map_err(|err| {
        CoreError::Model(format!(
            "failed to serialize tool result for '{}': {err}",
            result.call_id
        ))
    })?;

    Ok(WireInputItem::FunctionCallOutput {
        call_id: result.call_id.clone(),
        output,
    })
}

fn push_function_result_items(
    input: &mut Vec<WireInputItem>,
    result: &ToolResult,
) -> CoreResult<()> {
    input.push(function_result_to_output_item(result)?);

    if let Some(ref image) = result.image {
        input.push(WireInputItem::Message {
            role: "user".to_owned(),
            content: vec![inline_image_to_content_part(image)],
        });
    }

    Ok(())
}

fn convert_tools(req: &ModelRequest) -> CoreResult<Vec<WireTool>> {
    // Enforce PR-03: strictly allow only built-in core tools (`bash`, `view_image`).
    let mut seen_tools = BTreeSet::new();
    let mut tools = Vec::with_capacity(req.tools.len() + usize::from(req.model.google_search));
    for def in &req.tools {
        let validated = ToolRegistry::validate_tool_name(&def.name)?;
        if validated != def.tool {
            return Err(CoreError::Model(format!(
                "mismatched tool declaration: name '{}' does not match core tool '{}'",
                def.name, def.tool
            )));
        }
        if !seen_tools.insert(validated) {
            return Err(CoreError::Model(format!(
                "duplicate tool declaration for '{}'",
                def.name
            )));
        }
        tools.push(WireTool::Function {
            name: validated.as_str().to_owned(),
            description: def.description.clone(),
            parameters: Some(def.parameters_schema.clone()),
            strict: Some(false),
        });
    }

    // Native OpenAI web_search tool controlled by shared web-search toggle (`[D51]`).
    if req.model.google_search {
        tools.push(WireTool::WebSearch);
    }

    Ok(tools)
}

/// Lifecycle status of an OpenAI Responses API object (`[D48]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    Queued,
    InProgress,
    Completed,
    Failed,
    #[serde(alias = "canceled")]
    Cancelled,
    Incomplete,
}

impl ResponseStatus {
    /// Returns `true` when polling should stop (`completed`, `failed`, `cancelled`, `incomplete`).
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::Incomplete
        )
    }

    /// Canonical wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Error payload attached to a failed `OpenAiResponseObject` or SSE error event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireResponseError {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
}

impl WireResponseError {
    pub fn format_summary(&self) -> String {
        let mut prefix = Vec::new();
        if let Some(ref error_type) = self.error_type
            && !error_type.trim().is_empty()
        {
            prefix.push(error_type.trim().to_owned());
        }
        if let Some(ref code) = self.code
            && !code.trim().is_empty()
        {
            prefix.push(code.trim().to_owned());
        }
        let msg = if self.message.trim().is_empty() {
            "unknown OpenAI API error"
        } else {
            self.message.trim()
        };
        if prefix.is_empty() {
            msg.to_owned()
        } else {
            format!("[{}] {msg}", prefix.join("/"))
        }
    }
}

/// Alias matching `epsilon-gemini`'s error envelope naming for HTTP error bodies.
pub type WireApiError = WireResponseError;

/// Top-level HTTP error envelope `{ "error": { ... } }` returned by OpenAI REST APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireApiErrorEnvelope {
    pub error: WireApiError,
}

/// Details explaining why an OpenAI response ended with `status: "incomplete"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireIncompleteDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Detailed input token breakdown in OpenAI Responses API `usage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireUsageInputDetails {
    #[serde(default)]
    pub cached_tokens: u64,
}

/// Detailed output token breakdown in OpenAI Responses API `usage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireUsageOutputDetails {
    #[serde(default)]
    pub reasoning_tokens: u64,
}

/// Native OpenAI Responses API `usage` object mapped losslessly to `epsilon_proto::TokenUsage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireResponseUsage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub total_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens_details: Option<WireUsageInputDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens_details: Option<WireUsageOutputDetails>,
}

impl From<WireResponseUsage> for TokenUsage {
    fn from(usage: WireResponseUsage) -> Self {
        Self {
            prompt_tokens: usage.input_tokens,
            cached_tokens: usage
                .input_tokens_details
                .map_or(0, |details| details.cached_tokens),
            thought_tokens: usage
                .output_tokens_details
                .map_or(0, |details| details.reasoning_tokens),
            output_tokens: usage.output_tokens,
            total_tokens: usage.total_tokens,
        }
    }
}

/// Annotation attached to `output_text` parts (e.g., `url_citation` from `web_search`, `[D51]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireAnnotation {
    UrlCitation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_index: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_index: Option<usize>,
    },
    #[serde(other)]
    Unknown,
}

/// One content part inside a `WireOutputItem::Message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireMessageContentPart {
    OutputText {
        #[serde(default)]
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        annotations: Vec<WireAnnotation>,
    },
    Refusal {
        #[serde(default)]
        refusal: String,
    },
    #[serde(other)]
    Unknown,
}

/// One output item inside an `OpenAiResponseObject` or SSE `output_item.*` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireOutputItem {
    Reasoning {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default)]
        summary: Vec<WireReasoningSummaryPart>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encrypted_content: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
    },
    Message {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default)]
        content: Vec<WireMessageContentPart>,
    },
    FunctionCall {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        #[serde(default)]
        name: String,
        #[serde(default)]
        arguments: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
    },
    WebSearchCall {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<Value>,
    },
    #[serde(other)]
    Unknown,
}

/// Native OpenAI Responses API response object returned by `POST /v1/responses` (background),
/// `GET /v1/responses/{id}`, `POST /v1/responses/{id}/cancel`, and `response.completed` SSE events (`[D46]`, `[D48]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenAiResponseObject {
    pub id: String,
    pub status: ResponseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub output: Vec<WireOutputItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<WireResponseUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireResponseError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_details: Option<WireIncompleteDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
}

impl OpenAiResponseObject {
    /// Validate that the server-returned `id` is a safe response identifier (`PR-08`).
    pub fn validated_id(&self) -> CoreResult<&str> {
        validate_response_id(&self.id)
    }

    /// Format a terminal `finish_reason` string for `Completed` or `Incomplete` responses.
    pub fn terminal_finish_reason(&self) -> String {
        match self.status {
            ResponseStatus::Incomplete => {
                if let Some(reason) = self
                    .incomplete_details
                    .as_ref()
                    .and_then(|d| d.reason.as_deref())
                    .map(str::trim)
                    .filter(|r| !r.is_empty())
                {
                    format!("incomplete:{reason}")
                } else {
                    "incomplete".to_owned()
                }
            }
            other => other.as_str().to_owned(),
        }
    }
}

/// Collect all tool call IDs already referenced in a `ModelRequest` so synthetic IDs never collide.
pub fn collect_request_call_ids(req: &ModelRequest) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for msg in &req.contents {
        for part in &msg.parts {
            match part {
                ModelPart::FunctionCall(call) => {
                    if !call.id.trim().is_empty() {
                        ids.insert(call.id.clone());
                    }
                }
                ModelPart::FunctionResponse(result) => {
                    if !result.call_id.trim().is_empty() {
                        ids.insert(result.call_id.clone());
                    }
                }
                ModelPart::Text { .. }
                | ModelPart::Thought { .. }
                | ModelPart::InlineImage(_)
                | ModelPart::ExecutableCode { .. }
                | ModelPart::CodeExecutionResult { .. } => {}
            }
        }
    }
    ids
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpaqueReasoningSignature {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encrypted_content: Option<String>,
}

/// Encode opaque OpenAI reasoning item `id` and/or `encrypted_content` into a self-identifying
/// JSON `thought_signature` string without losing either field.
pub(crate) fn encode_reasoning_signature(
    id: Option<&str>,
    encrypted_content: Option<&str>,
) -> Option<String> {
    let clean_id = id.map(str::trim).filter(|s| !s.is_empty());
    let clean_enc = encrypted_content.map(str::trim).filter(|s| !s.is_empty());
    if clean_id.is_none() && clean_enc.is_none() {
        return None;
    }
    serde_json::to_string(&OpaqueReasoningSignature {
        id: clean_id.map(str::to_owned),
        encrypted_content: clean_enc.map(str::to_owned),
    })
    .ok()
}

/// Decode a stored OpenAI `thought_signature` back into `(id, encrypted_content)` for input
/// round-tripping. Accepts only self-identifying `OpaqueReasoningSignature` JSON objects or
/// legacy OpenAI `rs_*` IDs so foreign provider signatures (e.g. Gemini base64) are rejected.
pub(crate) fn decode_reasoning_signature(sig: &str) -> Option<(Option<String>, Option<String>)> {
    let trimmed = sig.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<OpaqueReasoningSignature>(trimmed)
    {
        let id = parsed
            .id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let enc = parsed
            .encrypted_content
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if id.is_some() || enc.is_some() {
            return Some((id, enc));
        }
        return None;
    }
    if trimmed.starts_with("rs_") && !trimmed.contains(char::is_whitespace) {
        return Some((Some(trimmed.to_owned()), None));
    }
    None
}

/// Convert a terminal [`OpenAiResponseObject`] (e.g. from Persistent mode polling) into the
/// exact canonical sequence of [`ModelStreamEvent`]s (`ThoughtDelta`, `TextDelta`, `ToolCall`,
/// `Usage`, `Done`).
fn ensure_terminal_success_status(
    response: &OpenAiResponseObject,
    secret_to_redact: &str,
) -> CoreResult<()> {
    match response.status {
        ResponseStatus::Failed => {
            let summary = response
                .error
                .as_ref()
                .map(WireResponseError::format_summary)
                .unwrap_or_else(|| "response failed without error details".to_owned());
            let safe = redact_secret(&summary, secret_to_redact);
            Err(CoreError::Model(format!(
                "OpenAI response '{}' failed: {safe}",
                response.id
            )))
        }
        ResponseStatus::Cancelled => Err(CoreError::Cancelled),
        ResponseStatus::Queued | ResponseStatus::InProgress => Err(CoreError::Model(format!(
            "OpenAI response '{}' is not terminal (status: {})",
            response.id,
            response.status.as_str()
        ))),
        ResponseStatus::Completed | ResponseStatus::Incomplete => Ok(()),
    }
}

fn is_incomplete_function_call_status(
    item_status: Option<&str>,
    response_status: Option<ResponseStatus>,
) -> bool {
    match item_status.map(str::trim).filter(|s| !s.is_empty()) {
        Some(status) => !status.eq_ignore_ascii_case("completed"),
        None => matches!(response_status, Some(ResponseStatus::Incomplete)),
    }
}

fn format_incomplete_function_call_error(
    name: &str,
    item_status: Option<&str>,
    response_status: Option<ResponseStatus>,
    incomplete_details: Option<&WireIncompleteDetails>,
    secret_to_redact: &str,
) -> CoreError {
    let tool_label = if name.trim().is_empty() {
        "<unnamed>"
    } else {
        name.trim()
    };
    let status_desc = item_status
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| response_status.map(ResponseStatus::as_str))
        .unwrap_or("incomplete");
    let reason_suffix = incomplete_details
        .and_then(|d| d.reason.as_deref())
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| format!(" (reason: {r})"))
        .unwrap_or_default();
    let msg = format!(
        "OpenAI tool call '{tool_label}' did not complete (status: {status_desc}){reason_suffix}"
    );
    CoreError::Model(redact_secret(&msg, secret_to_redact))
}

fn format_refusal_error(raw: &str, secret_to_redact: &str) -> CoreError {
    let safe = redact_secret(raw.trim(), secret_to_redact);
    let display = if safe.is_empty() {
        "model refused request".to_owned()
    } else {
        safe
    };
    CoreError::Model(format!("OpenAI model refusal: {display}"))
}

pub fn response_object_to_events(
    response: &OpenAiResponseObject,
    used_call_ids: &BTreeSet<String>,
    secret_to_redact: &str,
) -> CoreResult<Vec<ModelStreamEvent>> {
    ensure_terminal_success_status(response, secret_to_redact)?;

    let mut events = Vec::new();
    let mut allocator = CallIdAllocator::new(used_call_ids.clone());

    for item in &response.output {
        match item {
            WireOutputItem::Reasoning {
                id,
                summary,
                encrypted_content,
                ..
            } => {
                let text = join_reasoning_summary(summary);
                let thought_signature =
                    encode_reasoning_signature(id.as_deref(), encrypted_content.as_deref());
                if !text.is_empty() || thought_signature.is_some() {
                    events.push(ModelStreamEvent::ThoughtDelta {
                        text,
                        thought_signature,
                    });
                }
            }
            WireOutputItem::Message { content, .. } => {
                for part in content {
                    match part {
                        WireMessageContentPart::OutputText { text, .. } => {
                            if !text.is_empty() {
                                events.push(ModelStreamEvent::TextDelta {
                                    text: text.clone(),
                                    thought_signature: None,
                                });
                            }
                        }
                        WireMessageContentPart::Refusal { refusal } => {
                            return Err(format_refusal_error(refusal, secret_to_redact));
                        }
                        WireMessageContentPart::Unknown => {}
                    }
                }
            }
            WireOutputItem::FunctionCall {
                id,
                call_id,
                name,
                arguments,
                status,
            } => {
                if is_incomplete_function_call_status(status.as_deref(), Some(response.status)) {
                    return Err(format_incomplete_function_call_error(
                        name,
                        status.as_deref(),
                        Some(response.status),
                        response.incomplete_details.as_ref(),
                        secret_to_redact,
                    ));
                }
                let call = build_validated_tool_call(
                    call_id.as_deref().or(id.as_deref()),
                    name,
                    arguments,
                    &mut allocator,
                    secret_to_redact,
                )?;
                events.push(ModelStreamEvent::ToolCall(call));
            }
            WireOutputItem::WebSearchCall { .. } | WireOutputItem::Unknown => {}
        }
    }

    let usage = response.usage.map(TokenUsage::from);
    if let Some(u) = usage {
        events.push(ModelStreamEvent::Usage(u));
    }

    events.push(ModelStreamEvent::Done {
        usage,
        finish_reason: Some(response.terminal_finish_reason()),
    });

    Ok(events)
}

/// Convert a terminal [`OpenAiResponseObject`] into ordered stream items, preserving reported
/// [`ModelStreamEvent::Usage`] before terminal errors (refusals, failed responses, or incomplete
/// function calls) so callers retain token accounting while never emitting `ToolCall` or `Done`.
pub fn response_object_to_stream_items(
    response: &OpenAiResponseObject,
    used_call_ids: &BTreeSet<String>,
    secret_to_redact: &str,
) -> Vec<CoreResult<ModelStreamEvent>> {
    match response_object_to_events(response, used_call_ids, secret_to_redact) {
        Ok(events) => events.into_iter().map(Ok).collect(),
        Err(err) => {
            let mut items = Vec::with_capacity(2);
            if let Some(usage) = response.usage.map(TokenUsage::from)
                && !matches!(err, CoreError::Cancelled)
            {
                items.push(Ok(ModelStreamEvent::Usage(usage)));
            }
            items.push(Err(err));
            items
        }
    }
}

#[derive(Debug, Default)]
struct CallIdAllocator {
    used: BTreeSet<String>,
    next_index: u64,
}

impl CallIdAllocator {
    fn new(used: BTreeSet<String>) -> Self {
        Self {
            used,
            next_index: 1,
        }
    }

    fn resolve(&mut self, wire_id: Option<&str>) -> String {
        if let Some(raw) = wire_id.map(str::trim).filter(|s| !s.is_empty())
            && self.used.insert(raw.to_owned())
        {
            return raw.to_owned();
        }
        loop {
            let candidate = format!("{SYNTHETIC_CALL_ID_PREFIX}{}", self.next_index);
            self.next_index += 1;
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

fn join_reasoning_summary(parts: &[WireReasoningSummaryPart]) -> String {
    parts
        .iter()
        .map(|p| p.text.as_str())
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_function_arguments(raw: &str, tool_name: &str, secret: &str) -> CoreResult<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str::<Value>(trimmed).map_err(|err| {
        let safe = redact_secret(&err.to_string(), secret);
        CoreError::Model(format!(
            "invalid JSON arguments for OpenAI tool call '{tool_name}': {safe}"
        ))
    })
}

fn build_validated_tool_call(
    wire_call_id: Option<&str>,
    name: &str,
    raw_arguments: &str,
    allocator: &mut CallIdAllocator,
    secret_to_redact: &str,
) -> CoreResult<ToolCall> {
    let tool = ToolRegistry::validate_tool_name(name)?;
    let arguments = parse_function_arguments(raw_arguments, name, secret_to_redact)?;
    let id = allocator.resolve(wire_call_id);
    Ok(ToolCall {
        id,
        tool,
        arguments,
        thought_signature: None,
    })
}

#[derive(Debug, Default)]
struct PendingFunctionCall {
    call_id: Option<String>,
    name: String,
    arguments_buf: String,
    arguments_done: bool,
    emitted: bool,
    incomplete: bool,
    status: Option<String>,
    order: usize,
}

#[derive(Debug, Default)]
struct ReasoningTrack {
    id: Option<String>,
    encrypted_content: Option<String>,
    emitted_summary_indices: BTreeSet<usize>,
    any_summary_text_emitted: bool,
    last_emitted_summary_index: Option<usize>,
    signature_emitted: bool,
}

#[derive(Debug, Default)]
struct MessageTrack {
    emitted_content_indices: BTreeSet<usize>,
}

/// Stateful incremental converter translating OpenAI Responses API SSE JSON events into
/// canonical `epsilon_core::ModelStreamEvent`s (`[D46]`, `[D51]`, `PR-03`, `PR-08`).
#[derive(Debug)]
pub struct ResponsesStreamConverter {
    allocator: CallIdAllocator,
    seen_any_event: bool,
    done_emitted: bool,
    current_phase: StreamWatchdogPhase,
    pending_calls: BTreeMap<String, PendingFunctionCall>,
    call_key_by_index: BTreeMap<usize, String>,
    next_call_order: usize,
    reasoning_items: BTreeMap<String, ReasoningTrack>,
    reasoning_key_by_index: BTreeMap<usize, String>,
    message_items: BTreeMap<String, MessageTrack>,
    message_key_by_index: BTreeMap<usize, String>,
    refusal_seen: bool,
    refusal_buf: String,
    refusal_authoritative: Option<String>,
    refusal_error: Option<CoreError>,
    terminal_error: Option<CoreError>,
}

impl Default for ResponsesStreamConverter {
    fn default() -> Self {
        Self {
            allocator: CallIdAllocator::default(),
            seen_any_event: false,
            done_emitted: false,
            current_phase: StreamWatchdogPhase::AwaitingFirstByte,
            pending_calls: BTreeMap::new(),
            call_key_by_index: BTreeMap::new(),
            next_call_order: 0,
            reasoning_items: BTreeMap::new(),
            reasoning_key_by_index: BTreeMap::new(),
            message_items: BTreeMap::new(),
            message_key_by_index: BTreeMap::new(),
            refusal_seen: false,
            refusal_buf: String::new(),
            refusal_authoritative: None,
            refusal_error: None,
            terminal_error: None,
        }
    }
}

impl ResponsesStreamConverter {
    /// Construct a converter seeded with already-used tool call IDs from the request history.
    pub fn with_used_call_ids(used_call_ids: BTreeSet<String>) -> Self {
        Self {
            allocator: CallIdAllocator::new(used_call_ids),
            ..Self::default()
        }
    }

    /// Returns `true` if a terminal `ModelStreamEvent::Done` (or latched terminal error) has already
    /// finalized this stream.
    pub fn is_done(&self) -> bool {
        self.done_emitted
    }

    /// Take any latched terminal error (e.g. model refusal or incomplete tool call) that must be
    /// yielded immediately after any preceding `ModelStreamEvent::Usage` emitted by the terminal
    /// response frame.
    pub fn take_terminal_error(&mut self) -> Option<CoreError> {
        self.terminal_error.take()
    }

    /// Most recent stream watchdog phase observed by this converter.
    pub const fn current_phase(&self) -> StreamWatchdogPhase {
        self.current_phase
    }

    fn is_refused(&self) -> bool {
        self.refusal_seen
    }

    fn latch_refusal_delta(&mut self, delta: &str, secret_to_redact: &str) {
        self.refusal_seen = true;
        self.refusal_buf.push_str(delta);
        if self.refusal_authoritative.is_none() {
            self.refusal_error = Some(format_refusal_error(&self.refusal_buf, secret_to_redact));
        }
    }

    fn latch_refusal_authoritative(&mut self, text: &str, secret_to_redact: &str) {
        self.refusal_seen = true;
        let trimmed = text.trim();
        let effective = if !trimmed.is_empty() {
            self.refusal_authoritative = Some(trimmed.to_owned());
            trimmed
        } else if let Some(ref auth) = self.refusal_authoritative {
            auth.as_str()
        } else {
            self.refusal_buf.as_str()
        };
        self.refusal_error = Some(format_refusal_error(effective, secret_to_redact));
    }

    fn take_refusal_error_or_default(&mut self) -> CoreError {
        self.refusal_error.take().unwrap_or_else(|| {
            CoreError::Model("OpenAI model refusal: model refused request".to_owned())
        })
    }

    fn entry_for_call_key(&mut self, key: String) -> &mut PendingFunctionCall {
        let next_order = &mut self.next_call_order;
        self.pending_calls.entry(key).or_insert_with(|| {
            let order = *next_order;
            *next_order += 1;
            PendingFunctionCall {
                order,
                ..PendingFunctionCall::default()
            }
        })
    }

    /// Process one SSE event frame (`event:` header + `data:` JSON string).
    pub fn push_sse_event(
        &mut self,
        sse_event: Option<&str>,
        raw_json: &str,
        secret_to_redact: &str,
    ) -> CoreResult<Vec<ModelStreamEvent>> {
        let payload: Value = serde_json::from_str(raw_json).map_err(|err| {
            let safe = redact_secret(&err.to_string(), secret_to_redact);
            CoreError::Model(format!("malformed OpenAI SSE JSON payload: {safe}"))
        })?;

        let event_type = payload
            .get("type")
            .and_then(Value::as_str)
            .or(sse_event)
            .ok_or_else(|| {
                CoreError::Model(
                    "malformed OpenAI SSE event: missing 'type' field and SSE event header"
                        .to_owned(),
                )
            })?
            .to_owned();

        self.seen_any_event = true;
        let mut events = Vec::new();

        match event_type.as_str() {
            "response.created" | "response.in_progress" | "response.queued" => {
                self.current_phase = StreamWatchdogPhase::AwaitingFirstByte;
            }
            "response.output_item.added" => {
                self.handle_output_item_added(&payload, secret_to_redact)?;
            }
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                self.current_phase = StreamWatchdogPhase::StreamingThinking;
                self.handle_reasoning_delta(&payload, &mut events);
            }
            "response.reasoning_summary_text.done" | "response.reasoning_text.done" => {
                self.current_phase = StreamWatchdogPhase::StreamingThinking;
                self.handle_reasoning_text_done(&payload, &mut events);
            }
            "response.output_text.delta" => {
                self.current_phase = StreamWatchdogPhase::StreamingContent;
                self.handle_output_text_delta(&payload, &mut events);
            }
            "response.output_text.done" => {
                self.current_phase = StreamWatchdogPhase::StreamingContent;
                self.handle_output_text_done(&payload, &mut events);
            }
            "response.refusal.delta" => {
                self.current_phase = StreamWatchdogPhase::StreamingContent;
                let delta = payload
                    .get("delta")
                    .or_else(|| payload.get("refusal"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                self.latch_refusal_delta(delta, secret_to_redact);
            }
            "response.refusal.done" => {
                self.current_phase = StreamWatchdogPhase::StreamingContent;
                let text = payload
                    .get("refusal")
                    .or_else(|| payload.get("delta"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                self.latch_refusal_authoritative(text, secret_to_redact);
            }
            "response.function_call_arguments.delta" => {
                self.current_phase = StreamWatchdogPhase::StreamingToolCallArgs;
                self.handle_function_call_args_delta(&payload);
            }
            "response.function_call_arguments.done" => {
                self.current_phase = StreamWatchdogPhase::StreamingToolCallArgs;
                self.handle_function_call_args_done(&payload)?;
            }
            "response.output_item.done" => {
                self.handle_output_item_done(&payload, secret_to_redact, &mut events)?;
                // `output_item.done` fires between reasoning/message/tool items in multi-item
                // responses; do NOT collapse phase to `AwaitingDone` mid-turn.
                if self.current_phase == StreamWatchdogPhase::StreamingToolCallArgs {
                    self.current_phase = StreamWatchdogPhase::StreamingContent;
                }
            }
            "response.completed" | "response.incomplete" => {
                self.handle_terminal_response(&payload, secret_to_redact, &mut events)?;
                self.current_phase = StreamWatchdogPhase::Idle;
            }
            "response.cancelled" | "response.canceled" => {
                return Err(CoreError::Cancelled);
            }
            "response.failed" => {
                let err_summary = payload
                    .get("response")
                    .and_then(|r| r.get("error"))
                    .and_then(|e| serde_json::from_value::<WireResponseError>(e.clone()).ok())
                    .map(|e| e.format_summary())
                    .unwrap_or_else(|| "response failed".to_owned());
                let safe = redact_secret(&err_summary, secret_to_redact);
                let err = CoreError::Model(format!("OpenAI response failed: {safe}"));
                if let Some(usage) = payload
                    .get("response")
                    .and_then(|r| r.get("usage"))
                    .and_then(|u| serde_json::from_value::<WireResponseUsage>(u.clone()).ok())
                    .map(TokenUsage::from)
                {
                    events.push(ModelStreamEvent::Usage(usage));
                    self.terminal_error = Some(err);
                    self.done_emitted = true;
                    self.current_phase = StreamWatchdogPhase::Idle;
                } else {
                    return Err(err);
                }
            }
            "error" => {
                let err_summary = payload
                    .get("error")
                    .and_then(|e| serde_json::from_value::<WireResponseError>(e.clone()).ok())
                    .or_else(|| serde_json::from_value::<WireResponseError>(payload.clone()).ok())
                    .map(|e| e.format_summary())
                    .unwrap_or_else(|| "OpenAI stream error".to_owned());
                let safe = redact_secret(&err_summary, secret_to_redact);
                return Err(CoreError::Model(format!("OpenAI SSE error: {safe}")));
            }
            "response.reasoning_summary_part.added" => {
                self.current_phase = StreamWatchdogPhase::StreamingThinking;
            }
            "response.reasoning_summary_part.done" => {
                self.current_phase = StreamWatchdogPhase::StreamingThinking;
                self.handle_reasoning_summary_part_done(&payload, &mut events);
            }
            "response.content_part.added" | "response.output_text.annotation.added" => {
                self.current_phase = StreamWatchdogPhase::StreamingContent;
            }
            "response.content_part.done" => {
                self.current_phase = StreamWatchdogPhase::StreamingContent;
                self.handle_content_part_done(&payload, secret_to_redact, &mut events);
            }
            "response.web_search_call.in_progress"
            | "response.web_search_call.searching"
            | "response.web_search_call.completed" => {
                self.current_phase = StreamWatchdogPhase::ServerToolInProgress;
            }
            other => {
                debug!(
                    event_type = other,
                    "ignoring unhandled OpenAI SSE event type"
                );
            }
        }

        Ok(events)
    }

    /// Finalize when an explicit `[DONE]` sentinel frame arrives.
    ///
    /// Returns `Ok(None)` when a terminal `response.completed` / `response.incomplete` event
    /// has already emitted [`ModelStreamEvent::Done`], and fails closed otherwise (`PR-08`).
    pub fn finish_on_done(&mut self) -> CoreResult<Option<ModelStreamEvent>> {
        if let Some(err) = self.terminal_error.take() {
            return Err(err);
        }
        if self.done_emitted {
            return Ok(None);
        }
        if let Some(err) = self.refusal_error.take() {
            return Err(err);
        }
        self.check_no_incomplete_calls()?;
        Err(CoreError::Model(
            "OpenAI SSE stream ended with [DONE] before terminal response event".to_owned(),
        ))
    }

    /// Finalize when the underlying HTTP body hits EOF.
    ///
    /// Fails closed if EOF arrived before `response.completed` / `response.incomplete`
    /// so truncated streams are never misreported as successful turns (`PR-08`).
    pub fn finish_on_eof(&mut self) -> CoreResult<Option<ModelStreamEvent>> {
        if let Some(err) = self.terminal_error.take() {
            return Err(err);
        }
        if self.done_emitted {
            return Ok(None);
        }
        if let Some(err) = self.refusal_error.take() {
            return Err(err);
        }
        self.check_no_incomplete_calls()?;
        if !self.seen_any_event {
            return Err(CoreError::Model(
                "OpenAI SSE stream ended without any response events".to_owned(),
            ));
        }
        Err(CoreError::Model(
            "OpenAI SSE stream ended unexpectedly before response.completed".to_owned(),
        ))
    }

    fn check_no_incomplete_calls(&self) -> CoreResult<()> {
        for (key, call) in &self.pending_calls {
            if !call.emitted {
                return Err(CoreError::Model(format!(
                    "OpenAI SSE stream ended with incomplete function call '{}' (slot {key})",
                    call.name
                )));
            }
        }
        Ok(())
    }

    fn handle_output_item_added(
        &mut self,
        payload: &Value,
        secret_to_redact: &str,
    ) -> CoreResult<()> {
        let output_index = extract_output_index(payload);
        let item_val = payload.get("item").ok_or_else(|| {
            CoreError::Model("malformed response.output_item.added: missing 'item'".to_owned())
        })?;
        let item: WireOutputItem = serde_json::from_value(item_val.clone()).map_err(|err| {
            let safe = redact_secret(&err.to_string(), secret_to_redact);
            CoreError::Model(format!("malformed OpenAI output item: {safe}"))
        })?;

        match item {
            WireOutputItem::Reasoning {
                id,
                encrypted_content,
                ..
            } => {
                self.current_phase = StreamWatchdogPhase::StreamingThinking;
                let key = item_slot_key(id.as_deref(), output_index, "reasoning");
                if let Some(idx) = output_index {
                    self.reasoning_key_by_index.insert(idx, key.clone());
                }
                let entry = self.reasoning_items.entry(key).or_default();
                if id.is_some() {
                    entry.id = id;
                }
                if encrypted_content.is_some() {
                    entry.encrypted_content = encrypted_content;
                }
            }
            WireOutputItem::FunctionCall {
                id,
                call_id,
                name,
                arguments,
                ..
            } => {
                self.current_phase = StreamWatchdogPhase::StreamingToolCallArgs;
                // Enforce PR-03 early as soon as a function call item is announced.
                if !name.is_empty() {
                    ToolRegistry::validate_tool_name(&name)?;
                }
                let key = item_slot_key(id.as_deref().or(call_id.as_deref()), output_index, "call");
                if let Some(idx) = output_index {
                    self.call_key_by_index.insert(idx, key.clone());
                }
                let entry = self.entry_for_call_key(key);
                if call_id.is_some() {
                    entry.call_id = call_id;
                } else if entry.call_id.is_none() {
                    entry.call_id = id;
                }
                if !name.is_empty() {
                    entry.name = name;
                }
                if !arguments.is_empty() && entry.arguments_buf.is_empty() {
                    entry.arguments_buf = arguments;
                }
            }
            WireOutputItem::Message { id, content, .. } => {
                self.current_phase = StreamWatchdogPhase::StreamingContent;
                let key = item_slot_key(id.as_deref(), output_index, "msg");
                if let Some(idx) = output_index {
                    self.message_key_by_index.insert(idx, key.clone());
                }
                self.message_items.entry(key).or_default();
                for part in &content {
                    if let WireMessageContentPart::Refusal { refusal } = part {
                        self.latch_refusal_authoritative(refusal, secret_to_redact);
                    }
                }
            }
            WireOutputItem::WebSearchCall { .. } => {
                self.current_phase = StreamWatchdogPhase::ServerToolInProgress;
            }
            WireOutputItem::Unknown => {
                if item_val
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.ends_with("_call"))
                {
                    self.current_phase = StreamWatchdogPhase::ServerToolInProgress;
                }
            }
        }

        Ok(())
    }

    fn resolve_reasoning_key(
        &mut self,
        item_id: Option<&str>,
        output_index: Option<usize>,
    ) -> String {
        if let Some(id) = item_id.map(str::trim).filter(|s| !s.is_empty())
            && self.reasoning_items.contains_key(id)
        {
            return id.to_owned();
        }
        if let Some(idx) = output_index
            && let Some(existing) = self.reasoning_key_by_index.get(&idx)
        {
            return existing.clone();
        }
        let key = item_slot_key(item_id, output_index, "reasoning");
        if let Some(idx) = output_index {
            self.reasoning_key_by_index.insert(idx, key.clone());
        }
        key
    }

    fn emit_reasoning_summary_chunk(
        track: &mut ReasoningTrack,
        summary_index: usize,
        text: &str,
        events: &mut Vec<ModelStreamEvent>,
    ) {
        let chunk = if track.any_summary_text_emitted
            && track.last_emitted_summary_index != Some(summary_index)
        {
            format!("\n{text}")
        } else {
            text.to_owned()
        };
        track.emitted_summary_indices.insert(summary_index);
        track.any_summary_text_emitted = true;
        track.last_emitted_summary_index = Some(summary_index);
        events.push(ModelStreamEvent::ThoughtDelta {
            text: chunk,
            thought_signature: None,
        });
    }

    fn handle_reasoning_delta(&mut self, payload: &Value, events: &mut Vec<ModelStreamEvent>) {
        if self.is_refused() {
            return;
        }
        let delta = payload
            .get("delta")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if delta.is_empty() {
            return;
        }
        let item_id = payload.get("item_id").and_then(Value::as_str);
        let output_index = extract_output_index(payload);
        let summary_index = extract_summary_index(payload);
        let key = self.resolve_reasoning_key(item_id, output_index);
        let track = self.reasoning_items.entry(key).or_default();
        if track.id.is_none()
            && let Some(id) = item_id
        {
            track.id = Some(id.to_owned());
        }
        Self::emit_reasoning_summary_chunk(track, summary_index, delta, events);
    }

    fn handle_reasoning_text_done(&mut self, payload: &Value, events: &mut Vec<ModelStreamEvent>) {
        if self.is_refused() {
            return;
        }
        let text = payload
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if text.is_empty() {
            return;
        }
        let item_id = payload.get("item_id").and_then(Value::as_str);
        let output_index = extract_output_index(payload);
        let summary_index = extract_summary_index(payload);
        let key = self.resolve_reasoning_key(item_id, output_index);
        let track = self.reasoning_items.entry(key).or_default();
        if track.id.is_none()
            && let Some(id) = item_id
        {
            track.id = Some(id.to_owned());
        }
        if !track.emitted_summary_indices.contains(&summary_index) {
            Self::emit_reasoning_summary_chunk(track, summary_index, text, events);
        }
    }

    fn handle_reasoning_summary_part_done(
        &mut self,
        payload: &Value,
        events: &mut Vec<ModelStreamEvent>,
    ) {
        if self.is_refused() {
            return;
        }
        let text = payload
            .get("part")
            .and_then(|part| part.get("text"))
            .and_then(Value::as_str)
            .or_else(|| payload.get("text").and_then(Value::as_str))
            .unwrap_or_default();
        if text.is_empty() {
            return;
        }
        let item_id = payload.get("item_id").and_then(Value::as_str);
        let output_index = extract_output_index(payload);
        let summary_index = extract_summary_index(payload);
        let key = self.resolve_reasoning_key(item_id, output_index);
        let track = self.reasoning_items.entry(key).or_default();
        if track.id.is_none()
            && let Some(id) = item_id
        {
            track.id = Some(id.to_owned());
        }
        if !track.emitted_summary_indices.contains(&summary_index) {
            Self::emit_reasoning_summary_chunk(track, summary_index, text, events);
        }
    }

    fn resolve_message_key(
        &mut self,
        item_id: Option<&str>,
        output_index: Option<usize>,
    ) -> String {
        if let Some(id) = item_id.map(str::trim).filter(|s| !s.is_empty())
            && self.message_items.contains_key(id)
        {
            return id.to_owned();
        }
        if let Some(idx) = output_index
            && let Some(existing) = self.message_key_by_index.get(&idx)
        {
            return existing.clone();
        }
        let key = item_slot_key(item_id, output_index, "msg");
        if let Some(idx) = output_index {
            self.message_key_by_index.insert(idx, key.clone());
        }
        key
    }

    fn handle_output_text_delta(&mut self, payload: &Value, events: &mut Vec<ModelStreamEvent>) {
        if self.is_refused() {
            return;
        }
        let delta = payload
            .get("delta")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if delta.is_empty() {
            return;
        }
        let item_id = payload.get("item_id").and_then(Value::as_str);
        let output_index = extract_output_index(payload);
        let content_index = extract_content_index(payload);
        let key = self.resolve_message_key(item_id, output_index);
        let track = self.message_items.entry(key).or_default();
        track.emitted_content_indices.insert(content_index);
        events.push(ModelStreamEvent::TextDelta {
            text: delta.to_owned(),
            thought_signature: None,
        });
    }

    fn handle_output_text_done(&mut self, payload: &Value, events: &mut Vec<ModelStreamEvent>) {
        if self.is_refused() {
            return;
        }
        let text = payload
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if text.is_empty() {
            return;
        }
        let item_id = payload.get("item_id").and_then(Value::as_str);
        let output_index = extract_output_index(payload);
        let content_index = extract_content_index(payload);
        let key = self.resolve_message_key(item_id, output_index);
        let track = self.message_items.entry(key).or_default();
        if track.emitted_content_indices.insert(content_index) {
            events.push(ModelStreamEvent::TextDelta {
                text: text.to_owned(),
                thought_signature: None,
            });
        }
    }

    fn handle_content_part_done(
        &mut self,
        payload: &Value,
        secret_to_redact: &str,
        events: &mut Vec<ModelStreamEvent>,
    ) {
        let Some(part_val) = payload.get("part") else {
            return;
        };
        let Ok(part) = serde_json::from_value::<WireMessageContentPart>(part_val.clone()) else {
            return;
        };
        match part {
            WireMessageContentPart::OutputText { text, .. } => {
                if self.is_refused() || text.is_empty() {
                    return;
                }
                let item_id = payload.get("item_id").and_then(Value::as_str);
                let output_index = extract_output_index(payload);
                let content_index = extract_content_index(payload);
                let key = self.resolve_message_key(item_id, output_index);
                let track = self.message_items.entry(key).or_default();
                if track.emitted_content_indices.insert(content_index) {
                    events.push(ModelStreamEvent::TextDelta {
                        text,
                        thought_signature: None,
                    });
                }
            }
            WireMessageContentPart::Refusal { refusal } => {
                self.latch_refusal_authoritative(&refusal, secret_to_redact);
            }
            WireMessageContentPart::Unknown => {}
        }
    }

    fn resolve_call_key(&mut self, item_id: Option<&str>, output_index: Option<usize>) -> String {
        if let Some(id) = item_id.map(str::trim).filter(|s| !s.is_empty())
            && self.pending_calls.contains_key(id)
        {
            return id.to_owned();
        }
        if let Some(idx) = output_index
            && let Some(existing) = self.call_key_by_index.get(&idx)
        {
            return existing.clone();
        }
        let key = item_slot_key(item_id, output_index, "call");
        if let Some(idx) = output_index {
            self.call_key_by_index.insert(idx, key.clone());
        }
        key
    }

    fn handle_function_call_args_delta(&mut self, payload: &Value) {
        let delta = payload
            .get("delta")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let item_id = payload.get("item_id").and_then(Value::as_str);
        let output_index = extract_output_index(payload);
        let key = self.resolve_call_key(item_id, output_index);
        let entry = self.entry_for_call_key(key);
        entry.arguments_buf.push_str(delta);
    }

    fn handle_function_call_args_done(&mut self, payload: &Value) -> CoreResult<()> {
        let item_id = payload.get("item_id").and_then(Value::as_str);
        let output_index = extract_output_index(payload);
        let key = self.resolve_call_key(item_id, output_index);
        let entry = self.entry_for_call_key(key);
        if entry.emitted {
            return Ok(());
        }
        if let Some(args) = payload.get("arguments").and_then(Value::as_str) {
            entry.arguments_buf = args.to_owned();
        }
        if let Some(name) = payload.get("name").and_then(Value::as_str)
            && !name.is_empty()
        {
            entry.name = name.to_owned();
        }
        if let Some(call_id) = payload.get("call_id").and_then(Value::as_str)
            && !call_id.is_empty()
        {
            entry.call_id = Some(call_id.to_owned());
        }
        entry.arguments_done = true;

        // Enforce PR-03 early as soon as the tool name is known, without eagerly emitting
        // `ModelStreamEvent::ToolCall` before `output_item.done` / terminal response confirms
        // completion status (MODEL-01).
        if !entry.name.is_empty() {
            ToolRegistry::validate_tool_name(&entry.name)?;
        }
        Ok(())
    }

    fn handle_output_item_done(
        &mut self,
        payload: &Value,
        secret_to_redact: &str,
        events: &mut Vec<ModelStreamEvent>,
    ) -> CoreResult<()> {
        let output_index = extract_output_index(payload);
        let item_val = payload.get("item").ok_or_else(|| {
            CoreError::Model("malformed response.output_item.done: missing 'item'".to_owned())
        })?;
        let item: WireOutputItem = serde_json::from_value(item_val.clone()).map_err(|err| {
            let safe = redact_secret(&err.to_string(), secret_to_redact);
            CoreError::Model(format!("malformed OpenAI output item: {safe}"))
        })?;

        self.finalize_output_item(output_index, &item, None, secret_to_redact, events)
    }

    fn finalize_output_item(
        &mut self,
        output_index: Option<usize>,
        item: &WireOutputItem,
        response_status: Option<ResponseStatus>,
        secret_to_redact: &str,
        events: &mut Vec<ModelStreamEvent>,
    ) -> CoreResult<()> {
        match item {
            WireOutputItem::Reasoning {
                id,
                summary,
                encrypted_content,
                ..
            } => {
                if self.is_refused() {
                    return Ok(());
                }
                let key = self.resolve_reasoning_key(id.as_deref(), output_index);
                let track = self.reasoning_items.entry(key).or_default();
                if id.is_some() {
                    track.id = id.clone();
                }
                if encrypted_content.is_some() {
                    track.encrypted_content = encrypted_content.clone();
                }

                let sig = encode_reasoning_signature(
                    track.id.as_deref(),
                    track.encrypted_content.as_deref(),
                );

                let mut missing_text = String::new();
                for (summary_idx, part) in summary.iter().enumerate() {
                    if part.text.is_empty() {
                        continue;
                    }
                    if track.emitted_summary_indices.insert(summary_idx) {
                        if track.any_summary_text_emitted
                            && track.last_emitted_summary_index != Some(summary_idx)
                        {
                            missing_text.push('\n');
                        }
                        missing_text.push_str(&part.text);
                        track.any_summary_text_emitted = true;
                        track.last_emitted_summary_index = Some(summary_idx);
                    }
                }

                if !missing_text.is_empty() {
                    let thought_signature = if !track.signature_emitted {
                        if sig.is_some() {
                            track.signature_emitted = true;
                        }
                        sig
                    } else {
                        None
                    };
                    events.push(ModelStreamEvent::ThoughtDelta {
                        text: missing_text,
                        thought_signature,
                    });
                } else if !track.signature_emitted
                    && let Some(signature) = sig
                {
                    track.signature_emitted = true;
                    events.push(ModelStreamEvent::ThoughtDelta {
                        text: String::new(),
                        thought_signature: Some(signature),
                    });
                }
            }
            WireOutputItem::Message { id, content, .. } => {
                let key = self.resolve_message_key(id.as_deref(), output_index);
                for part in content {
                    if let WireMessageContentPart::Refusal { refusal } = part {
                        self.latch_refusal_authoritative(refusal, secret_to_redact);
                    }
                }
                if self.is_refused() {
                    return Ok(());
                }
                let track = self.message_items.entry(key).or_default();
                for (content_index, part) in content.iter().enumerate() {
                    if let WireMessageContentPart::OutputText { text, .. } = part
                        && !text.is_empty()
                        && track.emitted_content_indices.insert(content_index)
                    {
                        events.push(ModelStreamEvent::TextDelta {
                            text: text.clone(),
                            thought_signature: None,
                        });
                    }
                }
            }
            WireOutputItem::FunctionCall {
                id,
                call_id,
                name,
                arguments,
                status,
            } => {
                let key = self.resolve_call_key(id.as_deref().or(call_id.as_deref()), output_index);
                let is_refused = self.is_refused();
                let ready_payload = {
                    let entry = self.entry_for_call_key(key.clone());
                    if call_id.is_some() {
                        entry.call_id = call_id.clone();
                    } else if entry.call_id.is_none() {
                        entry.call_id = id.clone();
                    }
                    if !name.is_empty() {
                        entry.name = name.clone();
                    }
                    if !arguments.is_empty() {
                        entry.arguments_buf = arguments.clone();
                    }
                    let effective_status = status.as_deref().or(entry.status.as_deref());
                    let is_incomplete =
                        is_incomplete_function_call_status(effective_status, response_status);
                    let explicitly_completed = effective_status
                        .map(str::trim)
                        .is_some_and(|s| s.eq_ignore_ascii_case("completed"));
                    if status.is_some() && (!entry.incomplete || is_incomplete) {
                        entry.status = status.clone();
                    }
                    if is_incomplete {
                        entry.incomplete = true;
                        None
                    } else if is_refused || entry.emitted || entry.incomplete {
                        None
                    } else {
                        let ready_to_emit = match response_status {
                            None => explicitly_completed,
                            Some(ResponseStatus::Completed) => true,
                            Some(ResponseStatus::Incomplete) => explicitly_completed,
                            Some(_) => false,
                        };
                        if ready_to_emit {
                            Some((
                                entry.call_id.clone().or_else(|| id.clone()),
                                entry.name.clone(),
                                entry.arguments_buf.clone(),
                            ))
                        } else {
                            None
                        }
                    }
                };
                if let Some((final_call_id, final_name, final_args)) = ready_payload {
                    let call = build_validated_tool_call(
                        final_call_id.as_deref(),
                        &final_name,
                        &final_args,
                        &mut self.allocator,
                        secret_to_redact,
                    )?;
                    if let Some(entry) = self.pending_calls.get_mut(&key) {
                        entry.emitted = true;
                    }
                    events.push(ModelStreamEvent::ToolCall(call));
                }
            }
            WireOutputItem::WebSearchCall { .. } | WireOutputItem::Unknown => {}
        }
        Ok(())
    }

    fn handle_terminal_response(
        &mut self,
        payload: &Value,
        secret_to_redact: &str,
        events: &mut Vec<ModelStreamEvent>,
    ) -> CoreResult<()> {
        let response_val = payload.get("response").ok_or_else(|| {
            CoreError::Model(
                "malformed OpenAI terminal SSE event: missing 'response' object".to_owned(),
            )
        })?;
        let response: OpenAiResponseObject =
            serde_json::from_value(response_val.clone()).map_err(|err| {
                let safe = redact_secret(&err.to_string(), secret_to_redact);
                CoreError::Model(format!("malformed OpenAI response object: {safe}"))
            })?;

        if let Err(err) = ensure_terminal_success_status(&response, secret_to_redact) {
            if let Some(usage) = response.usage.map(TokenUsage::from)
                && !matches!(err, CoreError::Cancelled)
            {
                events.push(ModelStreamEvent::Usage(usage));
                self.terminal_error = Some(err);
                self.done_emitted = true;
                return Ok(());
            }
            return Err(err);
        }

        // First pass: latch any refusals and evaluate completion status for all function calls
        // in `response.output` before emitting any remaining tool calls.
        for (idx, item) in response.output.iter().enumerate() {
            match item {
                WireOutputItem::Message { content, .. } => {
                    for part in content {
                        if let WireMessageContentPart::Refusal { refusal } = part {
                            self.latch_refusal_authoritative(refusal, secret_to_redact);
                        }
                    }
                }
                WireOutputItem::FunctionCall {
                    id,
                    call_id,
                    name,
                    arguments,
                    status,
                } => {
                    let key =
                        self.resolve_call_key(id.as_deref().or(call_id.as_deref()), Some(idx));
                    let entry = self.entry_for_call_key(key);
                    if call_id.is_some() {
                        entry.call_id = call_id.clone();
                    } else if entry.call_id.is_none() {
                        entry.call_id = id.clone();
                    }
                    if !name.is_empty() {
                        entry.name = name.clone();
                    }
                    if !arguments.is_empty() {
                        entry.arguments_buf = arguments.clone();
                    }
                    let effective_status = status.as_deref().or(entry.status.as_deref());
                    let is_incomplete =
                        is_incomplete_function_call_status(effective_status, Some(response.status));
                    if status.is_some() && (!entry.incomplete || is_incomplete) {
                        entry.status = status.clone();
                    }
                    if is_incomplete {
                        entry.incomplete = true;
                    }
                }
                _ => {}
            }
        }

        let mut incomplete_call_err: Option<CoreError> = None;
        for call in self.pending_calls.values_mut() {
            if !call.emitted
                && (call.incomplete
                    || is_incomplete_function_call_status(
                        call.status.as_deref(),
                        Some(response.status),
                    ))
            {
                call.incomplete = true;
                if incomplete_call_err.is_none() {
                    incomplete_call_err = Some(format_incomplete_function_call_error(
                        &call.name,
                        call.status.as_deref(),
                        Some(response.status),
                        response.incomplete_details.as_ref(),
                        secret_to_redact,
                    ));
                }
            }
        }

        if self.is_refused() {
            if let Some(u) = response.usage.map(TokenUsage::from) {
                events.push(ModelStreamEvent::Usage(u));
            }
            self.terminal_error = Some(self.take_refusal_error_or_default());
            self.done_emitted = true;
            return Ok(());
        }

        if let Some(err) = incomplete_call_err {
            if let Some(u) = response.usage.map(TokenUsage::from) {
                events.push(ModelStreamEvent::Usage(u));
            }
            self.terminal_error = Some(err);
            self.done_emitted = true;
            return Ok(());
        }

        for (idx, item) in response.output.iter().enumerate() {
            self.finalize_output_item(
                Some(idx),
                item,
                Some(response.status),
                secret_to_redact,
                events,
            )?;
        }

        if response.status == ResponseStatus::Completed {
            let mut remaining_keys: Vec<(usize, String)> = self
                .pending_calls
                .iter()
                .filter(|(_, call)| !call.emitted && call.arguments_done && !call.incomplete)
                .map(|(k, call)| (call.order, k.clone()))
                .collect();
            remaining_keys.sort_by_key(|(order, _)| *order);
            for (_, key) in remaining_keys {
                if let Some(call) = self.pending_calls.get_mut(&key) {
                    let built = build_validated_tool_call(
                        call.call_id.as_deref(),
                        &call.name,
                        &call.arguments_buf,
                        &mut self.allocator,
                        secret_to_redact,
                    )?;
                    call.emitted = true;
                    events.push(ModelStreamEvent::ToolCall(built));
                }
            }
        }

        if let Err(err) = self.check_no_incomplete_calls() {
            if let Some(u) = response.usage.map(TokenUsage::from) {
                events.push(ModelStreamEvent::Usage(u));
            }
            self.terminal_error = Some(err);
            self.done_emitted = true;
            return Ok(());
        }

        let usage = response.usage.map(TokenUsage::from);
        if let Some(u) = usage {
            events.push(ModelStreamEvent::Usage(u));
        }

        let finish_reason = Some(response.terminal_finish_reason());
        self.done_emitted = true;
        events.push(ModelStreamEvent::Done {
            usage,
            finish_reason,
        });
        Ok(())
    }
}

fn extract_output_index(payload: &Value) -> Option<usize> {
    payload
        .get("output_index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
}

fn extract_summary_index(payload: &Value) -> usize {
    payload
        .get("summary_index")
        .or_else(|| payload.get("content_index"))
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0)
}

fn extract_content_index(payload: &Value) -> usize {
    payload
        .get("content_index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0)
}

fn item_slot_key(id: Option<&str>, output_index: Option<usize>, prefix: &str) -> String {
    if let Some(clean_id) = id.map(str::trim).filter(|s| !s.is_empty()) {
        clean_id.to_owned()
    } else if let Some(idx) = output_index {
        format!("{prefix}:idx:{idx}")
    } else {
        format!("{prefix}:default")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_mode_strictly_omits_reasoning_effort_across_all_levels() {
        for level in [
            ThinkingLevel::Off,
            ThinkingLevel::Minimal,
            ThinkingLevel::Low,
            ThinkingLevel::Medium,
            ThinkingLevel::High,
            ThinkingLevel::XHigh,
            ThinkingLevel::Max,
        ] {
            let mut model = epsilon_proto::ModelConfig::new("gpt-6.3-astra");
            model.thinking_level = level;
            model.persistent_mode = true;
            let req = ModelRequest {
                model,
                system_instruction: Some("be concise".to_owned()),
                contents: vec![],
                tools: vec![],
            };
            let wire = ResponsesRequest::from_model_request(&req).expect("wire request");
            let json_val = serde_json::to_value(&wire).expect("serialize wire");
            assert_eq!(json_val["background"], json!(true));
            assert_eq!(json_val["store"], json!(true));
            assert!(json_val.get("stream").is_none());
            assert!(
                json_val
                    .get("reasoning")
                    .and_then(|r| r.get("effort"))
                    .is_none(),
                "reasoning.effort must be omitted in persistent mode for {level:?}"
            );
        }
    }

    #[test]
    fn reasoning_signature_roundtrip_preserves_id_and_encrypted_content() {
        let both =
            encode_reasoning_signature(Some("rs_123"), Some("enc_blob_xyz")).expect("encoded both");
        assert_eq!(
            decode_reasoning_signature(&both),
            Some((Some("rs_123".to_owned()), Some("enc_blob_xyz".to_owned())))
        );

        let only_id = encode_reasoning_signature(Some("rs_only"), None).expect("only id");
        assert_eq!(only_id, r#"{"id":"rs_only"}"#);
        assert_eq!(
            decode_reasoning_signature(&only_id),
            Some((Some("rs_only".to_owned()), None))
        );

        let only_enc = encode_reasoning_signature(None, Some("gAAAA_enc")).expect("only enc");
        assert_eq!(only_enc, r#"{"encrypted_content":"gAAAA_enc"}"#);
        assert_eq!(
            decode_reasoning_signature(&only_enc),
            Some((None, Some("gAAAA_enc".to_owned())))
        );

        // Legacy bare `rs_*` IDs continue to decode cleanly, while foreign provider signatures
        // (such as Gemini opaque base64 thoughtSignature blobs) are strictly rejected.
        assert_eq!(
            decode_reasoning_signature("rs_legacy_01"),
            Some((Some("rs_legacy_01".to_owned()), None))
        );
        assert_eq!(decode_reasoning_signature("sig-gemini-base64=="), None);
        assert_eq!(decode_reasoning_signature("rs_invalid with space"), None);
        assert_eq!(decode_reasoning_signature(r#"{"other":"value"}"#), None);
        assert_eq!(decode_reasoning_signature(r#"{}"#), None);
    }

    #[test]
    fn derive_prompt_cache_key_is_deterministic_bounded_ascii_and_sensitive_to_prefix() {
        let bash_tool = WireTool::Function {
            name: "bash".to_owned(),
            description: "run bash".to_owned(),
            parameters: Some(json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "cwd": { "type": "string" }
                }
            })),
            strict: Some(false),
        };
        let image_tool = WireTool::Function {
            name: "view_image".to_owned(),
            description: "view image".to_owned(),
            parameters: Some(json!({ "type": "object" })),
            strict: Some(false),
        };

        let key1 = derive_prompt_cache_key(
            "gpt-5.4",
            Some("You are epsilon."),
            &[bash_tool.clone(), image_tool.clone()],
            None,
        );
        let key1_repeat = derive_prompt_cache_key(
            "gpt-5.4",
            Some("You are epsilon."),
            &[bash_tool.clone(), image_tool.clone()],
            Some("   "),
        );
        assert_eq!(key1, key1_repeat);
        assert!(key1.starts_with(PROMPT_CACHE_KEY_PREFIX));
        assert!(key1.is_ascii());
        assert!(key1.len() <= MAX_PROMPT_CACHE_KEY_LEN);
        assert_eq!(key1.len(), 55);

        // Changing model changes key.
        let key_model = derive_prompt_cache_key(
            "gpt-5.4-mini",
            Some("You are epsilon."),
            &[bash_tool.clone(), image_tool.clone()],
            None,
        );
        assert_ne!(key1, key_model);

        // Changing instructions changes key (and None vs Some("") are distinct).
        let key_instr = derive_prompt_cache_key(
            "gpt-5.4",
            Some("You are epsilon v2."),
            &[bash_tool.clone(), image_tool.clone()],
            None,
        );
        let key_none_instr = derive_prompt_cache_key(
            "gpt-5.4",
            None,
            &[bash_tool.clone(), image_tool.clone()],
            None,
        );
        let key_empty_instr = derive_prompt_cache_key(
            "gpt-5.4",
            Some(""),
            &[bash_tool.clone(), image_tool.clone()],
            None,
        );
        assert_ne!(key1, key_instr);
        assert_ne!(key_none_instr, key_empty_instr);

        // Changing tool list or tool order changes key.
        let key_reordered = derive_prompt_cache_key(
            "gpt-5.4",
            Some("You are epsilon."),
            &[image_tool.clone(), bash_tool.clone()],
            None,
        );
        let key_fewer_tools = derive_prompt_cache_key(
            "gpt-5.4",
            Some("You are epsilon."),
            std::slice::from_ref(&bash_tool),
            None,
        );
        assert_ne!(key1, key_reordered);
        assert_ne!(key1, key_fewer_tools);

        // Changing scope salt changes key, and trimming is normalized.
        let key_salt = derive_prompt_cache_key(
            "gpt-5.4",
            Some("You are epsilon."),
            &[bash_tool.clone(), image_tool.clone()],
            Some("scope-alpha"),
        );
        let key_salt_trimmed = derive_prompt_cache_key(
            "gpt-5.4",
            Some("You are epsilon."),
            &[bash_tool, image_tool],
            Some("  scope-alpha \n"),
        );
        assert_ne!(key1, key_salt);
        assert_eq!(key_salt, key_salt_trimmed);
    }

    #[test]
    fn prompt_cache_retention_serializes_canonical_wire_strings_and_honors_disable_implicit_cache()
    {
        assert_eq!(
            serde_json::to_value(PromptCacheRetention::InMemory).unwrap(),
            json!("in_memory")
        );
        assert_eq!(
            serde_json::to_value(PromptCacheRetention::TwentyFourHours).unwrap(),
            json!("24h")
        );
        assert_eq!(
            serde_json::from_value::<PromptCacheRetention>(json!("in_memory")).unwrap(),
            PromptCacheRetention::InMemory
        );
        assert_eq!(
            serde_json::from_value::<PromptCacheRetention>(json!("24h")).unwrap(),
            PromptCacheRetention::TwentyFourHours
        );
        assert_eq!(PromptCacheRetention::InMemory.as_str(), "in_memory");
        assert_eq!(PromptCacheRetention::TwentyFourHours.as_str(), "24h");

        let req = ModelRequest {
            model: epsilon_proto::ModelConfig::new("gpt-5.4"),
            system_instruction: Some("stable prompt".to_owned()),
            contents: vec![],
            tools: ToolRegistry::tool_definitions(),
        };

        let wire_default = ResponsesRequest::from_model_request(&req).expect("default wire");
        let json_default = serde_json::to_value(&wire_default).unwrap();
        assert!(
            json_default
                .get("prompt_cache_key")
                .and_then(Value::as_str)
                .is_some()
        );
        assert!(json_default.get("prompt_cache_retention").is_none());

        let wire_24h = ResponsesRequest::from_model_request_with_cache(
            &req,
            RequestMode::Streaming,
            Some(PromptCacheRetention::TwentyFourHours),
            Some("sess-1"),
        )
        .expect("24h wire");
        let json_24h = serde_json::to_value(&wire_24h).unwrap();
        assert_eq!(json_24h["prompt_cache_retention"], json!("24h"));
        assert_ne!(
            json_24h["prompt_cache_key"],
            json_default["prompt_cache_key"]
        );

        let mut disabled_req = req;
        disabled_req.model.disable_implicit_cache = true;
        let wire_disabled = ResponsesRequest::from_model_request_with_cache(
            &disabled_req,
            RequestMode::Background,
            Some(PromptCacheRetention::TwentyFourHours),
            Some("sess-1"),
        )
        .expect("disabled wire");
        let json_disabled = serde_json::to_value(&wire_disabled).unwrap();
        assert!(json_disabled.get("prompt_cache_key").is_none());
        assert!(json_disabled.get("prompt_cache_retention").is_none());
    }

    #[test]
    fn incomplete_function_call_status_classifier_handles_all_cases() {
        for unfinished in [
            "incomplete",
            "in_progress",
            "failed",
            "cancelled",
            "canceled",
            "queued",
        ] {
            assert!(is_incomplete_function_call_status(Some(unfinished), None));
            assert!(is_incomplete_function_call_status(
                Some(unfinished),
                Some(ResponseStatus::Completed)
            ));
            assert!(is_incomplete_function_call_status(
                Some(unfinished),
                Some(ResponseStatus::Incomplete)
            ));
        }

        assert!(!is_incomplete_function_call_status(Some("completed"), None));
        assert!(!is_incomplete_function_call_status(
            Some("COMPLETED"),
            Some(ResponseStatus::Incomplete)
        ));
        assert!(is_incomplete_function_call_status(
            None,
            Some(ResponseStatus::Incomplete)
        ));
        assert!(is_incomplete_function_call_status(
            Some("   "),
            Some(ResponseStatus::Incomplete)
        ));
        assert!(!is_incomplete_function_call_status(
            None,
            Some(ResponseStatus::Completed)
        ));
        assert!(!is_incomplete_function_call_status(None, None));
    }
}
