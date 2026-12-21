use epsilon_proto::{BashArgs, CoreTool, ToolDefinition, ViewImageArgs};
use serde_json::{Value, json};

use crate::error::{CoreError, CoreResult};

/// Enforces the strict two-tool built-in contract across solo and swarm modes (ADR 0003, PR-03).
#[derive(Debug, Clone, Copy, Default)]
pub struct ToolRegistry;

impl ToolRegistry {
    /// Return strictly `[CoreTool::Bash, CoreTool::ViewImage]`.
    pub const fn core_tools() -> [CoreTool; 2] {
        CoreTool::ALL
    }

    /// Return the canonical JSON schema tool definitions exposed to Gemini.
    pub fn tool_definitions() -> Vec<ToolDefinition> {
        vec![
            ToolDefinition {
                tool: CoreTool::Bash,
                name: CoreTool::Bash.as_str().to_owned(),
                description:
                    "Execute a fresh non-interactive bash command in the session workspace."
                        .to_owned(),
                parameters_schema: json!({
                    "type": "object",
                    "properties": {
                        "command": {
                            "type": "string",
                            "description": "Shell command to run in bash."
                        },
                        "cwd": {
                            "type": "string",
                            "description": "Optional working directory relative to session workspace."
                        },
                        "wait_ms": {
                            "type": "integer",
                            "description": "Optional wait threshold in milliseconds before backgrounding."
                        },
                        "background": {
                            "type": "boolean",
                            "description": "If true, start immediately as a daemon-supervised background task."
                        },
                        "stdin_open": {
                            "type": "boolean",
                            "description": "Optional override to keep fd 0 (stdin) open as a pipe (true) or redirect to /dev/null (false)."
                        }
                    },
                    "required": ["command"]
                }),
            },
            ToolDefinition {
                tool: CoreTool::ViewImage,
                name: CoreTool::ViewImage.as_str().to_owned(),
                description: "Load a local image path as multimodal input for the model."
                    .to_owned(),
                parameters_schema: json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Local path to the image file."
                        }
                    },
                    "required": ["path"]
                }),
            },
        ]
    }

    /// Validate a raw wire tool name fail-closed (`PR-03`, `PR-08`).
    pub fn validate_tool_name(name: &str) -> CoreResult<CoreTool> {
        CoreTool::parse(name).ok_or_else(|| CoreError::UnknownTool(name.to_owned()))
    }

    /// Validate both tool name and required structured arguments fail-closed (`PR-03`, `PR-08`).
    pub fn validate_tool_call(name: &str, arguments: &Value) -> CoreResult<CoreTool> {
        let tool = Self::validate_tool_name(name)?;
        match tool {
            CoreTool::Bash => {
                let parsed: BashArgs =
                    serde_json::from_value(arguments.clone()).map_err(|err| {
                        CoreError::InvalidToolArguments {
                            tool,
                            message: err.to_string(),
                        }
                    })?;
                if parsed.command.trim().is_empty() {
                    return Err(CoreError::InvalidToolArguments {
                        tool,
                        message: "command must not be empty".to_owned(),
                    });
                }
            }
            CoreTool::ViewImage => {
                let parsed: ViewImageArgs =
                    serde_json::from_value(arguments.clone()).map_err(|err| {
                        CoreError::InvalidToolArguments {
                            tool,
                            message: err.to_string(),
                        }
                    })?;
                if parsed.path.trim().is_empty() {
                    return Err(CoreError::InvalidToolArguments {
                        tool,
                        message: "path must not be empty".to_owned(),
                    });
                }
            }
        }
        Ok(tool)
    }
}
