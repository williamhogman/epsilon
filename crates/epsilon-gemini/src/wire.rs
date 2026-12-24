//! Native Gemini REST/SSE request and response wire types (ADR 0009, PR-07).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_core::{
    CoreError, CoreResult, ModelMessageRole, ModelPart, ModelRequest, ModelStreamEvent,
    ToolRegistry,
};
use epsilon_proto::{StreamWatchdogPhase, ThinkingLevel, TokenUsage, ToolCall, ToolResult};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::auth::redact_secret;

/// Recognizable prefix for internally synthesized tool call IDs when Gemini omits
/// `functionCall.id` on the wire (`PR-07`).
///
/// IDs carrying this prefix remain unique across turns internally and are omitted (`id: None`)
/// when serializing `functionCall` / `functionResponse` parts back to Gemini.
pub const SYNTHETIC_CALL_ID_PREFIX: &str = "__epsilon_synth_call_";

/// Internal reversible escape prefix for explicit Gemini `functionCall.id` values that
/// collide with [`SYNTHETIC_CALL_ID_PREFIX`], this prefix, or an already-used internal ID.
///
/// Format: `__epsilon_wire_call_<digits>_<raw_wire_id>`. Strictly `[a-z0-9_]` so escaped IDs
/// are filename-safe, JSON-safe, and cross-provider safe while round-tripping verbatim on replay.
const EXPLICIT_WIRE_CALL_ID_PREFIX: &str = "__epsilon_wire_call_";

/// Empty JSON object `{}` used for toggleable Gemini server-side tools (`googleSearch`, `urlContext`, `codeExecution`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyObject {}

/// Gemini 4 implicit cache control mode (`cacheControl.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheControlMode {
    /// Opt out of Gemini 4 implicit prefix cache writes while still allowing cache reads.
    Off,
}

/// Native Gemini 4 `cacheControl` directive (`{"mode": "off"}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheControl {
    pub mode: CacheControlMode,
}

impl CacheControl {
    /// Construct a `{"mode": "off"}` implicit cache opt-out directive.
    pub const fn off() -> Self {
        Self {
            mode: CacheControlMode::Off,
        }
    }
}

/// Returns `true` for Gemini 4 family model identifiers (`gemini-4-*`, with optional `models/`
/// prefix), which support implicit prefix caching only (never explicit `cachedContent`) and
/// accept `cacheControl: {"mode": "off"}`.
fn is_gemini_4_model(model: &str) -> bool {
    let trimmed = model.trim();
    let stripped = trimmed.strip_prefix("models/").unwrap_or(trimmed);
    stripped.starts_with("gemini-4-")
}

/// Native Gemini `generateContent` / `streamGenerateContent` request body (ADR 0009).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateContentRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_instruction: Option<WireContent>,
    pub contents: Vec<WireContent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<WireTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_config: Option<GenerationConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<CacheControl>,
}

/// Native Gemini `Content` object containing an optional role and ordered `Part` list.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireContent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default)]
    pub parts: Vec<WirePart>,
}

/// Native Gemini `Part` preserving ordered text, thoughts, opaque `thoughtSignature`,
/// function calls/responses, inline images, and File API references (`PR-07`, `[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WirePart {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_call: Option<WireFunctionCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_response: Option<WireFunctionResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_data: Option<WireBlob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_data: Option<WireFileData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_code: Option<WireExecutableCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_execution_result: Option<WireCodeExecutionResult>,
}

impl WirePart {
    /// Construct a plain text part without a thought signature.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            ..Self::default()
        }
    }

    /// Construct a text part with an optional opaque `thoughtSignature`.
    pub fn text_with_signature(text: impl Into<String>, thought_signature: Option<String>) -> Self {
        Self {
            text: Some(text.into()),
            thought_signature,
            ..Self::default()
        }
    }

    /// Construct a thought summary part (`thought: true`) with an optional opaque `thoughtSignature`.
    pub fn thought(text: impl Into<String>, thought_signature: Option<String>) -> Self {
        Self {
            text: Some(text.into()),
            thought: Some(true),
            thought_signature,
            ..Self::default()
        }
    }

    /// Construct a native `executableCode` part with an optional opaque `thoughtSignature`.
    pub fn executable_code_with_signature(
        language: impl Into<String>,
        code: impl Into<String>,
        thought_signature: Option<String>,
    ) -> Self {
        Self {
            executable_code: Some(WireExecutableCode {
                language: language.into(),
                code: code.into(),
            }),
            thought_signature,
            ..Self::default()
        }
    }

    /// Construct a native `codeExecutionResult` part with an optional opaque `thoughtSignature`.
    pub fn code_execution_result_with_signature(
        outcome: impl Into<String>,
        output: Option<String>,
        thought_signature: Option<String>,
    ) -> Self {
        Self {
            code_execution_result: Some(WireCodeExecutionResult {
                outcome: outcome.into(),
                output,
            }),
            thought_signature,
            ..Self::default()
        }
    }

    /// Construct a `functionCall` part preserving the verbatim `thoughtSignature`.
    ///
    /// Omits the wire `id` field when `call.id` is empty or carries [`SYNTHETIC_CALL_ID_PREFIX`]
    /// so Gemini never receives a fabricated ID it did not emit (`PR-07`).
    pub fn function_call(call: &ToolCall) -> Self {
        Self {
            function_call: Some(WireFunctionCall {
                id: wire_call_id(&call.id),
                name: call.tool.as_str().to_owned(),
                args: if call.arguments.is_null() {
                    json!({})
                } else {
                    call.arguments.clone()
                },
            }),
            thought_signature: sanitize_gemini_thought_signature(call.thought_signature.as_deref()),
            ..Self::default()
        }
    }

    /// Construct a `functionResponse` part from an internal `ToolResult`.
    ///
    /// Omits the wire `id` field when `result.call_id` is empty or carries
    /// [`SYNTHETIC_CALL_ID_PREFIX`] so Gemini never receives a fabricated ID (`PR-07`).
    pub fn function_response(result: &ToolResult) -> Self {
        let mut response = Map::new();
        response.insert("output".to_owned(), Value::String(result.output.clone()));
        if result.is_error {
            response.insert("is_error".to_owned(), Value::Bool(true));
        }
        if result.skipped {
            response.insert("skipped".to_owned(), Value::Bool(true));
        }
        if let Some(exit_code) = result.exit_code {
            response.insert("exit_code".to_owned(), Value::from(exit_code));
        }
        if let Some(ref spilled_log_path) = result.spilled_log_path {
            response.insert(
                "spilled_log_path".to_owned(),
                Value::String(spilled_log_path.clone()),
            );
        }
        if let Some(ref task_id) = result.task_id {
            response.insert(
                "task_id".to_owned(),
                Value::String(task_id.as_str().to_owned()),
            );
        }
        let parts = match result.image {
            Some(ref image) => vec![WireFunctionResponsePart::inline_data(
                image.mime_type.clone(),
                image.base64_data.clone(),
            )],
            None => Vec::new(),
        };
        Self {
            function_response: Some(WireFunctionResponse {
                id: wire_call_id(&result.call_id),
                name: result.tool.as_str().to_owned(),
                response: Value::Object(response),
                parts,
            }),
            ..Self::default()
        }
    }

    /// Construct an `inlineData` base64 blob part (used for `view_image`).
    pub fn inline_data(mime_type: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            inline_data: Some(WireBlob {
                mime_type: mime_type.into(),
                data: data.into(),
            }),
            ..Self::default()
        }
    }

    /// Construct a `fileData` URI part for Gemini File API headroom (`[D29]`).
    pub fn file_data(mime_type: Option<String>, file_uri: impl Into<String>) -> Self {
        Self {
            file_data: Some(WireFileData {
                mime_type,
                file_uri: file_uri.into(),
            }),
            ..Self::default()
        }
    }

    /// Construct an `executableCode` part for server-side Code Execution (`[D29]`).
    pub fn executable_code(language: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            executable_code: Some(WireExecutableCode {
                language: language.into(),
                code: code.into(),
            }),
            ..Self::default()
        }
    }

    /// Construct a `codeExecutionResult` part for server-side Code Execution (`[D29]`).
    pub fn code_execution_result(outcome: impl Into<String>, output: Option<String>) -> Self {
        Self {
            code_execution_result: Some(WireCodeExecutionResult {
                outcome: outcome.into(),
                output,
            }),
            ..Self::default()
        }
    }
}

/// Native Gemini `FunctionCall` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireFunctionCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default = "default_empty_object")]
    pub args: Value,
}

/// Native Gemini `FunctionResponse` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireFunctionResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub response: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<WireFunctionResponsePart>,
}

/// Native Gemini `FunctionResponsePart` payload for multimodal tool outputs (e.g., `view_image`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireFunctionResponsePart {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_data: Option<WireBlob>,
}

impl WireFunctionResponsePart {
    /// Construct a multimodal `functionResponse.parts` entry carrying an `inlineData` base64 blob.
    pub fn inline_data(mime_type: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            inline_data: Some(WireBlob {
                mime_type: mime_type.into(),
                data: data.into(),
            }),
        }
    }
}

/// Native Gemini `Blob` (`inlineData`) payload for base64 multimodal attachments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireBlob {
    pub mime_type: String,
    pub data: String,
}

/// Native Gemini `FileData` payload referencing a Gemini File API URI (`[D29]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireFileData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub file_uri: String,
}

/// Native Gemini `ExecutableCode` payload produced by server-side Code Execution (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireExecutableCode {
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub code: String,
}

/// Native Gemini `CodeExecutionResult` payload produced by server-side Code Execution (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireCodeExecutionResult {
    #[serde(default)]
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

/// Native Gemini `Tool` entry supporting core `functionDeclarations` and optional server-side tools.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireTool {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_declarations: Vec<WireFunctionDeclaration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_search: Option<EmptyObject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_context: Option<EmptyObject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_execution: Option<EmptyObject>,
}

/// Native Gemini `FunctionDeclaration` schema entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireFunctionDeclaration {
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Value>,
}

/// Native Gemini `GenerationConfig`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerationConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_config: Option<ThinkingConfig>,
}

/// Native Gemini `ThinkingConfig` supporting either `thinkingLevel` or explicit `thinkingBudget`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThinkingConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_thoughts: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_budget: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_level: Option<WireThinkingLevel>,
}

/// Native Gemini thinking level enum (`MINIMAL`, `LOW`, `MEDIUM`, `HIGH`, `XHIGH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WireThinkingLevel {
    Minimal,
    Low,
    Medium,
    High,
    #[serde(rename = "XHIGH")]
    XHigh,
}

impl ThinkingConfig {
    /// Map epsilon's `(ThinkingLevel, Option<u32>)` cleanly onto Gemini's native `ThinkingConfig`.
    ///
    /// Never emits both `thinkingBudget` and `thinkingLevel` simultaneously.
    pub fn from_level_and_budget(level: ThinkingLevel, budget: Option<u32>) -> Self {
        if let Some(budget) = budget {
            return Self {
                include_thoughts: Some(budget > 0),
                thinking_budget: Some(budget),
                thinking_level: None,
            };
        }
        match level {
            ThinkingLevel::Off => Self {
                include_thoughts: Some(false),
                thinking_budget: Some(0),
                thinking_level: None,
            },
            ThinkingLevel::Minimal => Self {
                include_thoughts: Some(true),
                thinking_budget: None,
                thinking_level: Some(WireThinkingLevel::Minimal),
            },
            ThinkingLevel::Low => Self {
                include_thoughts: Some(true),
                thinking_budget: None,
                thinking_level: Some(WireThinkingLevel::Low),
            },
            ThinkingLevel::Medium => Self {
                include_thoughts: Some(true),
                thinking_budget: None,
                thinking_level: Some(WireThinkingLevel::Medium),
            },
            ThinkingLevel::High => Self {
                include_thoughts: Some(true),
                thinking_budget: None,
                thinking_level: Some(WireThinkingLevel::High),
            },
            // Gemini's highest native wire thinking level is `XHIGH`; map `Max` cleanly to `XHIGH`.
            ThinkingLevel::XHigh | ThinkingLevel::Max => Self {
                include_thoughts: Some(true),
                thinking_budget: None,
                thinking_level: Some(WireThinkingLevel::XHigh),
            },
        }
    }
}

impl GenerateContentRequest {
    /// Convert an `epsilon_core::ModelRequest` into a native Gemini `GenerateContentRequest`.
    ///
    /// Enforces `PR-03` (strict two-tool `bash` + `view_image` contract) and `PR-08`
    /// (fail-closed validation on invalid model config, tools, or cached content names).
    pub fn from_model_request(req: &ModelRequest) -> CoreResult<Self> {
        if req.model.model.trim().is_empty() {
            return Err(CoreError::Model(
                "configuration error: model identifier must not be empty".to_owned(),
            ));
        }
        if let Some(temp) = req.model.temperature
            && !temp.is_finite()
        {
            return Err(CoreError::Model(
                "configuration error: temperature must be finite".to_owned(),
            ));
        }

        let system_instruction = req
            .system_instruction
            .as_deref()
            .filter(|text| !text.is_empty())
            .map(|text| WireContent {
                role: None,
                parts: vec![WirePart::text(text)],
            });

        let mut contents = Vec::with_capacity(req.contents.len());
        for message in &req.contents {
            match message.role {
                ModelMessageRole::User | ModelMessageRole::Model => {
                    let role = match message.role {
                        ModelMessageRole::User => "user",
                        ModelMessageRole::Model => "model",
                        ModelMessageRole::Tool => unreachable!(),
                    };
                    let mut parts = Vec::with_capacity(message.parts.len());
                    for part in &message.parts {
                        match part {
                            ModelPart::Text {
                                text,
                                thought_signature,
                            } => {
                                let sanitized =
                                    sanitize_gemini_thought_signature(thought_signature.as_deref());
                                if !(text.is_empty()
                                    && thought_signature.is_some()
                                    && sanitized.is_none())
                                {
                                    parts.push(WirePart::text_with_signature(
                                        text.clone(),
                                        sanitized,
                                    ));
                                }
                            }
                            ModelPart::Thought {
                                text,
                                thought_signature,
                            } => {
                                let sanitized =
                                    sanitize_gemini_thought_signature(thought_signature.as_deref());
                                if !text.is_empty() || sanitized.is_some() {
                                    parts.push(WirePart::thought(text.clone(), sanitized));
                                }
                            }
                            ModelPart::FunctionCall(call) => {
                                parts.push(WirePart::function_call(call));
                            }
                            ModelPart::FunctionResponse(result) => {
                                parts.push(WirePart::function_response(result));
                            }
                            ModelPart::InlineImage(image) => {
                                parts.push(WirePart::inline_data(
                                    image.mime_type.clone(),
                                    image.base64_data.clone(),
                                ));
                            }
                            ModelPart::ExecutableCode {
                                language,
                                code,
                                thought_signature,
                            } => {
                                let sanitized =
                                    sanitize_gemini_thought_signature(thought_signature.as_deref());
                                parts.push(WirePart::executable_code_with_signature(
                                    language.clone(),
                                    code.clone(),
                                    sanitized,
                                ));
                            }
                            ModelPart::CodeExecutionResult {
                                outcome,
                                output,
                                thought_signature,
                            } => {
                                let sanitized =
                                    sanitize_gemini_thought_signature(thought_signature.as_deref());
                                parts.push(WirePart::code_execution_result_with_signature(
                                    outcome.clone(),
                                    output.clone(),
                                    sanitized,
                                ));
                            }
                        }
                    }
                    if !parts.is_empty() || message.parts.is_empty() {
                        contents.push(WireContent {
                            role: Some(role.to_owned()),
                            parts,
                        });
                    }
                }
                ModelMessageRole::Tool => {
                    // Keep all `functionResponse` parts strictly contiguous in a single
                    // `role: "user"` Content. Multimodal `view_image` attachments are serialized
                    // inside `functionResponse.parts`, and any paired `ModelPart::InlineImage`
                    // emitted by `agent_loop` right after `FunctionResponse(result)` is
                    // deduplicated via an exact `(mime_type, base64_data)` multiset. Any
                    // unpaired standalone `InlineImage` (or other non-response part) is deferred
                    // into a separate trailing `role: "user"` Content so Gemini never sees loose
                    // `inlineData` interleaved with or trailing inside a `functionResponse` turn.
                    let mut function_response_parts = Vec::with_capacity(message.parts.len());
                    let mut trailing_user_parts = Vec::new();
                    let mut emitted_response_images: BTreeMap<(&str, &str), usize> =
                        BTreeMap::new();

                    for part in &message.parts {
                        match part {
                            ModelPart::FunctionResponse(result) => {
                                function_response_parts.push(WirePart::function_response(result));
                                if let Some(ref image) = result.image {
                                    *emitted_response_images
                                        .entry((
                                            image.mime_type.as_str(),
                                            image.base64_data.as_str(),
                                        ))
                                        .or_insert(0) += 1;
                                }
                            }
                            ModelPart::InlineImage(image) => {
                                let key = (image.mime_type.as_str(), image.base64_data.as_str());
                                if let Some(count) = emitted_response_images.get_mut(&key)
                                    && *count > 0
                                {
                                    *count -= 1;
                                } else {
                                    trailing_user_parts.push(WirePart::inline_data(
                                        image.mime_type.clone(),
                                        image.base64_data.clone(),
                                    ));
                                }
                            }
                            ModelPart::Text {
                                text,
                                thought_signature,
                            } => {
                                let sanitized =
                                    sanitize_gemini_thought_signature(thought_signature.as_deref());
                                if !(text.is_empty()
                                    && thought_signature.is_some()
                                    && sanitized.is_none())
                                {
                                    trailing_user_parts.push(WirePart::text_with_signature(
                                        text.clone(),
                                        sanitized,
                                    ));
                                }
                            }
                            ModelPart::Thought {
                                text,
                                thought_signature,
                            } => {
                                let sanitized =
                                    sanitize_gemini_thought_signature(thought_signature.as_deref());
                                if !text.is_empty() || sanitized.is_some() {
                                    trailing_user_parts
                                        .push(WirePart::thought(text.clone(), sanitized));
                                }
                            }
                            ModelPart::FunctionCall(call) => {
                                trailing_user_parts.push(WirePart::function_call(call));
                            }
                            ModelPart::ExecutableCode {
                                language,
                                code,
                                thought_signature,
                            } => {
                                let sanitized =
                                    sanitize_gemini_thought_signature(thought_signature.as_deref());
                                trailing_user_parts.push(WirePart::executable_code_with_signature(
                                    language.clone(),
                                    code.clone(),
                                    sanitized,
                                ));
                            }
                            ModelPart::CodeExecutionResult {
                                outcome,
                                output,
                                thought_signature,
                            } => {
                                let sanitized =
                                    sanitize_gemini_thought_signature(thought_signature.as_deref());
                                trailing_user_parts.push(
                                    WirePart::code_execution_result_with_signature(
                                        outcome.clone(),
                                        output.clone(),
                                        sanitized,
                                    ),
                                );
                            }
                        }
                    }

                    if !function_response_parts.is_empty() {
                        contents.push(WireContent {
                            role: Some("user".to_owned()),
                            parts: function_response_parts,
                        });
                    }
                    if !trailing_user_parts.is_empty() {
                        contents.push(WireContent {
                            role: Some("user".to_owned()),
                            parts: trailing_user_parts,
                        });
                    }
                }
            }
        }

        // Enforce PR-03: functionDeclarations strictly allow only built-in core tools.
        let mut seen_tools = BTreeSet::new();
        let mut function_declarations = Vec::with_capacity(req.tools.len());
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
            function_declarations.push(WireFunctionDeclaration {
                name: validated.as_str().to_owned(),
                description: def.description.clone(),
                parameters: Some(def.parameters_schema.clone()),
            });
        }

        let mut tools = Vec::new();
        if !function_declarations.is_empty() {
            tools.push(WireTool {
                function_declarations,
                ..WireTool::default()
            });
        }
        if req.model.google_search {
            tools.push(WireTool {
                google_search: Some(EmptyObject {}),
                ..WireTool::default()
            });
        }
        if req.model.url_context {
            tools.push(WireTool {
                url_context: Some(EmptyObject {}),
                ..WireTool::default()
            });
        }
        if req.model.code_execution {
            tools.push(WireTool {
                code_execution: Some(EmptyObject {}),
                ..WireTool::default()
            });
        }

        let generation_config = Some(GenerationConfig {
            temperature: req.model.temperature,
            max_output_tokens: req.model.max_output_tokens,
            thinking_config: Some(ThinkingConfig::from_level_and_budget(
                req.model.thinking_level,
                req.model.thinking_budget,
            )),
        });

        let is_gemini_4 = is_gemini_4_model(&req.model.model);
        let cached_content = if is_gemini_4 {
            // Gemini 4 models (`gemini-4-*`) support implicit prefix caching only and reject
            // explicit `cachedContent` resource names; skip serializing it cleanly.
            None
        } else {
            match &req.model.cached_content {
                Some(name) => {
                    let trimmed = name.trim();
                    if trimmed.is_empty() {
                        return Err(CoreError::Model(
                            "configuration error: cached_content resource name must not be empty"
                                .to_owned(),
                        ));
                    }
                    Some(trimmed.to_owned())
                }
                None => None,
            }
        };

        let cache_control = if is_gemini_4 && req.model.disable_implicit_cache {
            Some(CacheControl::off())
        } else {
            None
        };

        Ok(Self {
            system_instruction,
            contents,
            tools,
            generation_config,
            cached_content,
            cache_control,
        })
    }
}

/// Native Gemini `GenerateContentResponse` chunk received over SSE (ADR 0009, PR-07).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateContentResponse {
    #[serde(default)]
    pub candidates: Vec<WireCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_metadata: Option<WireUsageMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_feedback: Option<WirePromptFeedback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_id: Option<String>,
}

/// One candidate inside a `GenerateContentResponse` chunk.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireCandidate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<WireContent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grounding_metadata: Option<WireGroundingMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_context_metadata: Option<Value>,
}

/// Native Gemini `GroundingMetadata` emitted for Google Search grounding (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGroundingMetadata {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web_search_queries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grounding_chunks: Vec<WireGroundingChunk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_entry_point: Option<WireSearchEntryPoint>,
}

/// One grounding source entry inside `WireGroundingMetadata`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGroundingChunk {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<WireGroundingWebChunk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieved_context: Option<Value>,
}

/// Web source link inside `WireGroundingChunk`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGroundingWebChunk {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Search suggestion widget metadata inside `WireGroundingMetadata`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireSearchEntryPoint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_blob: Option<String>,
}

/// Native Gemini `UsageMetadata` mapped 1:1 to `epsilon_proto::TokenUsage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireUsageMetadata {
    #[serde(default)]
    pub prompt_token_count: u64,
    #[serde(default)]
    pub cached_content_token_count: u64,
    #[serde(default)]
    pub thoughts_token_count: u64,
    #[serde(default)]
    pub candidates_token_count: u64,
    #[serde(default)]
    pub total_token_count: u64,
}

impl From<WireUsageMetadata> for TokenUsage {
    fn from(usage: WireUsageMetadata) -> Self {
        Self {
            prompt_tokens: usage.prompt_token_count,
            cached_tokens: usage.cached_content_token_count,
            thought_tokens: usage.thoughts_token_count,
            output_tokens: usage.candidates_token_count,
            total_tokens: usage.total_token_count,
        }
    }
}

/// Native Gemini `PromptFeedback` block reason reporting.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WirePromptFeedback {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason_message: Option<String>,
}

/// Native Google API JSON error envelope `{ "error": { ... } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireApiErrorEnvelope {
    pub error: WireApiError,
}

/// Inner error details inside `WireApiErrorEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireApiError {
    #[serde(default)]
    pub code: Option<u16>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

impl WireApiError {
    /// Format a concise diagnostic message from Google API error fields.
    pub fn format_summary(&self) -> String {
        let code = self
            .code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let status = self.status.as_deref().unwrap_or("UNKNOWN");
        let message = self
            .message
            .as_deref()
            .filter(|m| !m.trim().is_empty())
            .unwrap_or("no error message");
        format!("code={code} status={status}: {message}")
    }
}

/// Parse one raw SSE `data:` JSON payload into `GenerateContentResponse`, failing closed on
/// malformed JSON, error envelopes, or unrecognized JSON objects (`PR-07`, `PR-08`).
pub fn parse_sse_json_chunk(
    raw_json: &str,
    secret_to_redact: &str,
) -> CoreResult<GenerateContentResponse> {
    let value: Value = serde_json::from_str(raw_json).map_err(|err| {
        CoreError::Model(redact_secret(
            &format!("corrupt JSON in Gemini SSE chunk: {err}"),
            secret_to_redact,
        ))
    })?;

    let Some(obj) = value.as_object() else {
        return Err(CoreError::Model(
            "corrupt Gemini SSE chunk: expected JSON object".to_owned(),
        ));
    };

    if obj.contains_key("error") {
        let detail = serde_json::from_value::<WireApiErrorEnvelope>(value)
            .map(|env| env.error.format_summary())
            .unwrap_or_else(|_| "malformed error envelope".to_owned());
        return Err(CoreError::Model(redact_secret(
            &format!("Gemini SSE stream error ({detail})"),
            secret_to_redact,
        )));
    }

    let has_known_field = obj.contains_key("candidates")
        || obj.contains_key("usageMetadata")
        || obj.contains_key("promptFeedback")
        || obj.contains_key("modelVersion")
        || obj.contains_key("responseId");
    if !has_known_field {
        return Err(CoreError::Model(
            "corrupt Gemini SSE chunk: missing recognized response fields".to_owned(),
        ));
    }

    serde_json::from_value::<GenerateContentResponse>(value).map_err(|err| {
        CoreError::Model(redact_secret(
            &format!("invalid Gemini GenerateContentResponse chunk: {err}"),
            secret_to_redact,
        ))
    })
}

/// Collect all non-empty `functionCall` and `functionResponse` IDs already present in
/// `req.contents` so [`StreamChunkConverter::with_used_call_ids`] never collides with prior
/// turns when synthesizing missing `functionCall.id` values (`PR-07`).
pub fn collect_request_call_ids(req: &ModelRequest) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for message in &req.contents {
        for part in &message.parts {
            match part {
                ModelPart::FunctionCall(call) => {
                    let trimmed = call.id.trim();
                    if !trimmed.is_empty() {
                        ids.insert(trimmed.to_owned());
                    }
                }
                ModelPart::FunctionResponse(result) => {
                    let trimmed = result.call_id.trim();
                    if !trimmed.is_empty() {
                        ids.insert(trimmed.to_owned());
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

/// Canonical allowlist of explicit documented blocked/malformed Gemini `FinishReason` tokens
/// (`https://aistudio.google.com/api-reference/generate-content`, `PR-08`).
///
/// Unknown or non-policy finish reasons (such as `STOP`, `MAX_TOKENS`, `OTHER`, or
/// `FINISH_REASON_UNSPECIFIED`) return `None` so unrelated policy stays out of scope.
fn canonical_blocked_finish_reason(reason: &str) -> Option<&'static str> {
    match reason.trim() {
        "RECITATION" => Some("RECITATION"),
        "SAFETY" => Some("SAFETY"),
        "MALFORMED_FUNCTION_CALL" => Some("MALFORMED_FUNCTION_CALL"),
        "MALFORMED_RESPONSE" => Some("MALFORMED_RESPONSE"),
        "LANGUAGE" => Some("LANGUAGE"),
        "BLOCKLIST" => Some("BLOCKLIST"),
        "PROHIBITED_CONTENT" => Some("PROHIBITED_CONTENT"),
        "SPII" => Some("SPII"),
        "IMAGE_SAFETY" => Some("IMAGE_SAFETY"),
        "IMAGE_PROHIBITED_CONTENT" => Some("IMAGE_PROHIBITED_CONTENT"),
        "IMAGE_RECITATION" => Some("IMAGE_RECITATION"),
        "UNEXPECTED_TOOL_CALL" => Some("UNEXPECTED_TOOL_CALL"),
        "TOO_MANY_TOOL_CALLS" => Some("TOO_MANY_TOOL_CALLS"),
        "MISSING_THOUGHT_SIGNATURE" => Some("MISSING_THOUGHT_SIGNATURE"),
        "ESCALATION" => Some("ESCALATION"),
        "PUP_LIMITED_DISABLED" => Some("PUP_LIMITED_DISABLED"),
        _ => None,
    }
}

/// Canonical sanitization of `promptFeedback.blockReason` tokens (`PR-08`).
///
/// Empty/whitespace strings and `BLOCK_REASON_UNSPECIFIED` are NOT blocks (`None`).
/// Documented `BlockReason` values return their exact static canonical token; any unknown
/// explicit non-empty `blockReason` fails closed as static `"UNKNOWN"` without ever
/// interpolating arbitrary provider text.
fn canonical_prompt_block_reason(reason: &str) -> Option<&'static str> {
    let trimmed = reason.trim();
    if trimmed.is_empty() || trimmed == "BLOCK_REASON_UNSPECIFIED" {
        return None;
    }
    Some(match trimmed {
        "SAFETY" => "SAFETY",
        "BLOCKLIST" => "BLOCKLIST",
        "PROHIBITED_CONTENT" => "PROHIBITED_CONTENT",
        "IMAGE_SAFETY" => "IMAGE_SAFETY",
        "OTHER" => "OTHER",
        _ => "UNKNOWN",
    })
}

fn chunk_prompt_block_reason(chunk: &GenerateContentResponse) -> Option<&'static str> {
    chunk
        .prompt_feedback
        .as_ref()
        .and_then(|feedback| feedback.block_reason.as_deref())
        .and_then(canonical_prompt_block_reason)
}

fn chunk_candidate_blocked_finish_reason(chunk: &GenerateContentResponse) -> Option<&'static str> {
    chunk
        .candidates
        .first()
        .and_then(|candidate| candidate.finish_reason.as_deref())
        .and_then(canonical_blocked_finish_reason)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockedTerminalOutcome {
    PromptBlocked(&'static str),
    CandidateBlocked(&'static str),
}

impl BlockedTerminalOutcome {
    fn to_error(self) -> CoreError {
        match self {
            Self::PromptBlocked(reason) => {
                CoreError::Model(format!("Gemini blocked prompt: {reason}"))
            }
            Self::CandidateBlocked(reason) => {
                CoreError::Model(format!("Gemini response blocked/malformed: {reason}"))
            }
        }
    }
}

/// Stateful converter mapping ordered `GenerateContentResponse` SSE chunks to `ModelStreamEvent`s (`PR-07`).
#[derive(Debug)]
pub struct StreamChunkConverter {
    used_call_ids: BTreeSet<String>,
    next_call_index: u64,
    next_explicit_escape_index: u64,
    latest_usage: Option<TokenUsage>,
    latest_finish_reason: Option<String>,
    blocked_outcome: Option<BlockedTerminalOutcome>,
    seen_any_chunk: bool,
    current_phase: StreamWatchdogPhase,
}

impl Default for StreamChunkConverter {
    fn default() -> Self {
        Self {
            used_call_ids: BTreeSet::new(),
            next_call_index: 0,
            next_explicit_escape_index: 0,
            latest_usage: None,
            latest_finish_reason: None,
            blocked_outcome: None,
            seen_any_chunk: false,
            current_phase: StreamWatchdogPhase::AwaitingFirstByte,
        }
    }
}

impl StreamChunkConverter {
    /// Create a fresh chunk converter for a single streaming turn with no prior call IDs.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a chunk converter seeded with all `functionCall` / `functionResponse` IDs
    /// already present in prior turns so newly synthesized IDs never collide (`PR-07`).
    pub fn with_used_call_ids(used_call_ids: BTreeSet<String>) -> Self {
        Self {
            used_call_ids,
            ..Self::default()
        }
    }

    /// Most recent stream watchdog phase observed by this converter.
    pub const fn current_phase(&self) -> StreamWatchdogPhase {
        self.current_phase
    }

    /// Return the latched sanitized non-transient terminal error if a blocked/malformed
    /// outcome has already been observed on this stream.
    pub(crate) fn blocked_error(&self) -> Option<CoreError> {
        self.blocked_outcome.map(BlockedTerminalOutcome::to_error)
    }

    fn next_synthetic_call_id(&mut self) -> String {
        loop {
            let candidate = format!("{SYNTHETIC_CALL_ID_PREFIX}{}", self.next_call_index);
            self.next_call_index += 1;
            if self.used_call_ids.insert(candidate.clone()) {
                return candidate;
            }
        }
    }

    fn register_explicit_call_id(&mut self, raw: &str) -> String {
        if !raw.starts_with(SYNTHETIC_CALL_ID_PREFIX)
            && !raw.starts_with(EXPLICIT_WIRE_CALL_ID_PREFIX)
            && self.used_call_ids.insert(raw.to_owned())
        {
            return raw.to_owned();
        }
        loop {
            let candidate = format!(
                "{EXPLICIT_WIRE_CALL_ID_PREFIX}{}_{raw}",
                self.next_explicit_escape_index
            );
            self.next_explicit_escape_index += 1;
            if self.used_call_ids.insert(candidate.clone()) {
                return candidate;
            }
        }
    }

    /// Convert one `GenerateContentResponse` chunk into zero or more `ModelStreamEvent`s.
    ///
    /// Preserves the direct no-usage no-candidate `promptFeedback.blockReason` -> `Err` contract
    /// while latching the sanitized reason-only outcome and preserving `usageMetadata` when present.
    pub fn push_chunk(
        &mut self,
        chunk: GenerateContentResponse,
    ) -> CoreResult<Vec<ModelStreamEvent>> {
        let legacy_no_usage_prompt_block = self.blocked_outcome.is_none()
            && chunk.candidates.is_empty()
            && chunk.usage_metadata.is_none()
            && chunk_prompt_block_reason(&chunk).is_some();
        let events = self.push_stream_chunk(chunk)?;
        if legacy_no_usage_prompt_block && let Some(err) = self.blocked_error() {
            return Err(err);
        }
        Ok(events)
    }

    /// Streaming chunk ingestion used by `GeminiClient`'s SSE loop (`PR-07`, `PR-08`).
    ///
    /// Monotonically latches blocked/malformed prompt or candidate outcomes without aborting
    /// before trailing `usageMetadata` frames arrive, suppresses all content from known-blocked
    /// and subsequent chunks, and defers the sanitized terminal `Err` to [`Self::finish`].
    pub(crate) fn push_stream_chunk(
        &mut self,
        chunk: GenerateContentResponse,
    ) -> CoreResult<Vec<ModelStreamEvent>> {
        self.seen_any_chunk = true;
        let mut events = Vec::new();

        if self.blocked_outcome.is_none() {
            if let Some(reason) = chunk_prompt_block_reason(&chunk) {
                self.blocked_outcome = Some(BlockedTerminalOutcome::PromptBlocked(reason));
            } else if let Some(reason) = chunk_candidate_blocked_finish_reason(&chunk) {
                self.blocked_outcome = Some(BlockedTerminalOutcome::CandidateBlocked(reason));
            }
        }

        if self.blocked_outcome.is_some() {
            // Suppress all candidate content (thoughts, text, tool calls) and ignore any
            // contradictory/later STOP once blocked, while still recording `usageMetadata`.
            self.current_phase = StreamWatchdogPhase::AwaitingDone;
            if let Some(usage_meta) = chunk.usage_metadata {
                let usage = TokenUsage::from(usage_meta);
                self.latest_usage = Some(usage);
                events.push(ModelStreamEvent::Usage(usage));
            }
            return Ok(events);
        }

        if let Some(candidate) = chunk.candidates.first() {
            if let Some(ref content) = candidate.content {
                for part in &content.parts {
                    if let Some(ref fc) = part.function_call {
                        let tool = ToolRegistry::validate_tool_name(&fc.name)?;
                        let id = match fc.id.as_deref().map(str::trim) {
                            Some(existing) if !existing.is_empty() => {
                                self.register_explicit_call_id(existing)
                            }
                            _ => self.next_synthetic_call_id(),
                        };
                        let arguments = if fc.args.is_null() {
                            json!({})
                        } else {
                            fc.args.clone()
                        };
                        self.current_phase = StreamWatchdogPhase::StreamingToolCallArgs;
                        events.push(ModelStreamEvent::ToolCall(ToolCall {
                            id,
                            tool,
                            arguments,
                            thought_signature: part.thought_signature.clone(),
                        }));
                    } else if part.thought == Some(true) {
                        self.current_phase = StreamWatchdogPhase::StreamingThinking;
                        let text = part.text.clone().unwrap_or_default();
                        if !text.is_empty() || part.thought_signature.is_some() {
                            events.push(ModelStreamEvent::ThoughtDelta {
                                text,
                                thought_signature: part.thought_signature.clone(),
                            });
                        }
                    } else if let Some(ref exec) = part.executable_code {
                        self.current_phase = StreamWatchdogPhase::ServerToolInProgress;
                        events.push(ModelStreamEvent::ExecutableCode {
                            language: exec.language.clone(),
                            code: exec.code.clone(),
                            thought_signature: part.thought_signature.clone(),
                        });
                    } else if let Some(ref result) = part.code_execution_result {
                        self.current_phase = StreamWatchdogPhase::ServerToolInProgress;
                        events.push(ModelStreamEvent::CodeExecutionResult {
                            outcome: result.outcome.clone(),
                            output: result.output.clone(),
                            thought_signature: part.thought_signature.clone(),
                        });
                    } else if part.text.is_some() || part.thought_signature.is_some() {
                        self.current_phase = StreamWatchdogPhase::StreamingContent;
                        let text = part.text.clone().unwrap_or_default();
                        if !text.is_empty() || part.thought_signature.is_some() {
                            events.push(ModelStreamEvent::TextDelta {
                                text,
                                thought_signature: part.thought_signature.clone(),
                            });
                        }
                    }
                }
            }

            if events.is_empty()
                && (candidate.grounding_metadata.is_some()
                    || candidate.url_context_metadata.is_some())
            {
                self.current_phase = StreamWatchdogPhase::ServerToolInProgress;
            }

            if let Some(ref finish_reason) = candidate.finish_reason
                && !finish_reason.trim().is_empty()
            {
                self.latest_finish_reason = Some(finish_reason.clone());
                self.current_phase = StreamWatchdogPhase::AwaitingDone;
            }
        }

        if let Some(usage_meta) = chunk.usage_metadata {
            let usage = TokenUsage::from(usage_meta);
            self.latest_usage = Some(usage);
            if self.latest_finish_reason.is_some() {
                self.current_phase = StreamWatchdogPhase::AwaitingDone;
            }
            events.push(ModelStreamEvent::Usage(usage));
        }

        Ok(events)
    }

    /// Finalize the stream, emitting the terminal `ModelStreamEvent::Done` or failing closed if
    /// empty, blocked/malformed, or truncated before a terminal `finishReason` (`PR-07`, `PR-08`).
    pub fn finish(&self) -> CoreResult<ModelStreamEvent> {
        if !self.seen_any_chunk {
            return Err(CoreError::Model(
                "Gemini SSE stream ended without any response chunks".to_owned(),
            ));
        }
        if let Some(err) = self.blocked_error() {
            return Err(err);
        }
        let Some(ref finish_reason) = self.latest_finish_reason else {
            return Err(CoreError::Model(
                "Gemini SSE stream ended prematurely without a finishReason (truncated stream)"
                    .to_owned(),
            ));
        };
        Ok(ModelStreamEvent::Done {
            usage: self.latest_usage,
            finish_reason: Some(finish_reason.clone()),
        })
    }
}

fn wire_call_id(id: &str) -> Option<String> {
    let trimmed = id.trim();
    if let Some(rest) = trimmed.strip_prefix(EXPLICIT_WIRE_CALL_ID_PREFIX) {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && rest.as_bytes().get(digits) == Some(&b'_') {
            let raw = &rest[digits + 1..];
            if !raw.is_empty() {
                return Some(raw.to_owned());
            }
        }
    }
    if trimmed.is_empty() || trimmed.starts_with(SYNTHETIC_CALL_ID_PREFIX) {
        None
    } else {
        Some(id.to_owned())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForeignOpenAiReasoningSignature {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    encrypted_content: Option<String>,
}

fn is_foreign_openai_reasoning_signature(sig: &str) -> bool {
    let trimmed = sig.trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(parsed) = serde_json::from_str::<ForeignOpenAiReasoningSignature>(trimmed) else {
        return false;
    };
    let has_id = parsed.id.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_enc = parsed
        .encrypted_content
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    has_id || has_enc
}

fn sanitize_gemini_thought_signature(sig: Option<&str>) -> Option<String> {
    let sig = sig?;
    if is_foreign_openai_reasoning_signature(sig) {
        None
    } else {
        Some(sig.to_owned())
    }
}

fn default_empty_object() -> Value {
    json!({})
}

#[cfg(test)]
mod tests {
    use epsilon_core::ModelMessage;
    use epsilon_proto::ModelConfig;

    use super::*;

    fn minimal_model_request(model: ModelConfig) -> ModelRequest {
        ModelRequest {
            model,
            system_instruction: Some("You are epsilon.".to_owned()),
            contents: vec![ModelMessage {
                role: ModelMessageRole::User,
                parts: vec![ModelPart::Text {
                    text: "hello".to_owned(),
                    thought_signature: None,
                }],
            }],
            tools: Vec::new(),
        }
    }

    #[test]
    fn thinking_level_max_maps_cleanly_to_gemini_xhigh() {
        let cfg = ThinkingConfig::from_level_and_budget(ThinkingLevel::Max, None);
        assert_eq!(cfg.include_thoughts, Some(true));
        assert_eq!(cfg.thinking_budget, None);
        assert_eq!(cfg.thinking_level, Some(WireThinkingLevel::XHigh));
    }

    #[test]
    fn gemini_4_omits_explicit_cached_content_and_honors_disable_implicit_cache() {
        for model_id in ["gemini-4-neon", "models/gemini-4-neon"] {
            let mut model = ModelConfig::new(model_id);
            model.cached_content = Some("cachedContents/legacy-prefix".to_owned());

            let wire = GenerateContentRequest::from_model_request(&minimal_model_request(model))
                .expect("build gemini-4 request");
            assert_eq!(wire.cached_content, None);
            assert_eq!(wire.cache_control, None);
            let json_val = serde_json::to_value(&wire).expect("serialize gemini-4 request");
            assert!(json_val.get("cachedContent").is_none());
            assert!(json_val.get("cacheControl").is_none());

            let mut opt_out = ModelConfig::new(model_id);
            opt_out.cached_content = Some("cachedContents/legacy-prefix".to_owned());
            opt_out.disable_implicit_cache = true;

            let wire_off =
                GenerateContentRequest::from_model_request(&minimal_model_request(opt_out))
                    .expect("build gemini-4 opt-out request");
            assert_eq!(wire_off.cached_content, None);
            assert_eq!(wire_off.cache_control, Some(CacheControl::off()));
            let json_off = serde_json::to_value(&wire_off).expect("serialize opt-out request");
            assert!(json_off.get("cachedContent").is_none());
            assert_eq!(json_off["cacheControl"], json!({"mode": "off"}));
        }
    }

    #[test]
    fn gemini_3_still_emits_explicit_cached_content_and_omits_gemini_4_cache_control() {
        let mut model = ModelConfig::new("gemini-3.1-pro-preview");
        model.cached_content = Some("cachedContents/epsilon-prefix-001".to_owned());
        model.disable_implicit_cache = true;

        let wire = GenerateContentRequest::from_model_request(&minimal_model_request(model))
            .expect("build gemini-3 request");
        assert_eq!(
            wire.cached_content.as_deref(),
            Some("cachedContents/epsilon-prefix-001")
        );
        assert_eq!(wire.cache_control, None);
        let json_val = serde_json::to_value(&wire).expect("serialize gemini-3 request");
        assert_eq!(
            json_val["cachedContent"],
            json!("cachedContents/epsilon-prefix-001")
        );
        assert!(json_val.get("cacheControl").is_none());
    }

    #[test]
    fn wire_function_response_parts_serde_roundtrip_and_omission() {
        let with_image = WirePart::function_response(&ToolResult {
            call_id: "call_img_1".to_owned(),
            tool: epsilon_proto::CoreTool::ViewImage,
            output: "Loaded shot.png".to_owned(),
            is_error: false,
            skipped: false,
            exit_code: None,
            spilled_log_path: None,
            task_id: None,
            image: Some(epsilon_proto::ImageAttachment {
                mime_type: "image/png".to_owned(),
                base64_data: "iVBORw0KGgo=".to_owned(),
                path: Some("shot.png".to_owned()),
                artifact_sha256: None,
            }),
        });
        let with_image_json = serde_json::to_value(&with_image).expect("serialize with image");
        assert_eq!(
            with_image_json,
            json!({
                "functionResponse": {
                    "id": "call_img_1",
                    "name": "view_image",
                    "response": { "output": "Loaded shot.png" },
                    "parts": [
                        {
                            "inlineData": {
                                "mimeType": "image/png",
                                "data": "iVBORw0KGgo="
                            }
                        }
                    ]
                }
            })
        );
        let roundtrip: WirePart =
            serde_json::from_value(with_image_json).expect("deserialize with image");
        assert_eq!(roundtrip, with_image);

        let without_image = WirePart::function_response(&ToolResult {
            call_id: "call_bash_1".to_owned(),
            tool: epsilon_proto::CoreTool::Bash,
            output: "ok".to_owned(),
            is_error: false,
            skipped: false,
            exit_code: Some(0),
            spilled_log_path: None,
            task_id: None,
            image: None,
        });
        let without_image_json =
            serde_json::to_value(&without_image).expect("serialize without image");
        assert!(
            without_image_json["functionResponse"]
                .get("parts")
                .is_none(),
            "functionResponse without image must omit parts on wire: {without_image_json}"
        );
        let roundtrip_no_img: WirePart =
            serde_json::from_value(without_image_json).expect("deserialize without image");
        assert_eq!(roundtrip_no_img, without_image);
    }

    #[test]
    fn tool_turn_deduplicates_projected_view_image_and_preserves_unpaired_inline_images() {
        let img_a = epsilon_proto::ImageAttachment {
            mime_type: "image/png".to_owned(),
            base64_data: "QUFBQQ==".to_owned(),
            path: Some("a.png".to_owned()),
            artifact_sha256: None,
        };
        let img_b = epsilon_proto::ImageAttachment {
            mime_type: "image/webp".to_owned(),
            base64_data: "QkJCQg==".to_owned(),
            path: Some("b.webp".to_owned()),
            artifact_sha256: None,
        };
        let req = ModelRequest {
            model: ModelConfig::new("gemini-4-neon"),
            system_instruction: None,
            contents: vec![ModelMessage {
                role: ModelMessageRole::Tool,
                parts: vec![
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: "call_1".to_owned(),
                        tool: epsilon_proto::CoreTool::ViewImage,
                        output: "Loaded a.png".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: Some(img_a.clone()),
                    }),
                    // Paired projection from agent_loop: must be deduplicated.
                    ModelPart::InlineImage(img_a.clone()),
                    // Unpaired extra image: must be deferred to a separate trailing user Content.
                    ModelPart::InlineImage(img_b.clone()),
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: "call_2".to_owned(),
                        tool: epsilon_proto::CoreTool::Bash,
                        output: "done".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: Some(0),
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    }),
                ],
            }],
            tools: Vec::new(),
        };

        let wire = GenerateContentRequest::from_model_request(&req).expect("convert request");
        let v = serde_json::to_value(&wire).expect("serialize");
        let contents = v["contents"].as_array().expect("contents");
        assert_eq!(
            contents.len(),
            2,
            "expected tool content + trailing user content: {v}"
        );
        assert_eq!(contents[0]["role"], "user");
        assert_eq!(contents[0]["parts"].as_array().expect("parts").len(), 2);
        assert_eq!(contents[0]["parts"][0]["functionResponse"]["id"], "call_1");
        assert_eq!(
            contents[0]["parts"][0]["functionResponse"]["parts"],
            json!([{ "inlineData": { "mimeType": "image/png", "data": "QUFBQQ==" } }])
        );
        assert!(contents[0]["parts"][0].get("inlineData").is_none());
        assert_eq!(contents[0]["parts"][1]["functionResponse"]["id"], "call_2");
        assert!(
            contents[0]["parts"][1]["functionResponse"]
                .get("parts")
                .is_none()
        );

        assert_eq!(contents[1]["role"], "user");
        assert_eq!(
            contents[1]["parts"],
            json!([{ "inlineData": { "mimeType": "image/webp", "data": "QkJCQg==" } }])
        );
    }
}
