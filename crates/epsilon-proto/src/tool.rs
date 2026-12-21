use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifact::Sha256Digest;
use crate::task::TaskId;

/// Strictly the two built-in LLM tools exposed by epsilon in all modes (ADR 0003, PR-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreTool {
    Bash,
    ViewImage,
}

impl CoreTool {
    /// Canonical list of all built-in tools.
    pub const ALL: [Self; 2] = [Self::Bash, Self::ViewImage];

    /// Canonical wire name of the tool.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::ViewImage => "view_image",
        }
    }

    /// Parse a wire tool name strictly; returns `None` for any unknown tool.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "bash" => Some(Self::Bash),
            "view_image" => Some(Self::ViewImage),
            _ => None,
        }
    }
}

impl fmt::Display for CoreTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// JSON schema definition for a built-in core tool exposed to Gemini.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub tool: CoreTool,
    pub name: String,
    pub description: String,
    pub parameters_schema: Value,
}

/// Structured arguments for the `bash` core tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BashArgs {
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_open: Option<bool>,
}

/// Structured arguments for the `view_image` core tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewImageArgs {
    pub path: String,
}

/// Inline multimodal image payload returned by `view_image`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageAttachment {
    pub mime_type: String,
    pub base64_data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional L1 CAS blob digest for pointer-based image attachments (`PR-02` additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<Sha256Digest>,
}

/// A validated tool invocation emitted by the model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub tool: CoreTool,
    pub arguments: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
}

/// Structured result of executing (or skipping under steering) a core tool call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolResult {
    pub call_id: String,
    pub tool: CoreTool,
    pub output: String,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default)]
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spilled_log_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageAttachment>,
}
