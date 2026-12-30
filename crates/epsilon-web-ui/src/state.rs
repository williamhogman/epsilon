//! Thin WASM/HTML re-export seam over [`epsilon_ui_model::state`].
//!
//! All logical UI state lives canonically in `crates/epsilon-ui-model/` (`ADR 0025`).

use epsilon_proto::{AgentId, PrivacyBoundary, ProjectSlug, WorkspaceMode};
use epsilon_ui_model::{ActiveModal, AgentTab, SpawnAgentModalState, UiEvent, WebTransport};
use serde_json::Value;

pub use epsilon_ui_model::state::*;

/// Extension trait providing HTML rendering on top of the pure [`WebUiState`].
pub trait WebUiRenderExt {
    fn render_app_html(&self) -> String;
}

impl WebUiRenderExt for WebUiState {
    fn render_app_html(&self) -> String {
        crate::html::render_app_html(self)
    }
}

fn json_str_field<'a>(payload: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = payload.get(*key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn json_bool_field(payload: &Value, keys: &[&str], default: bool) -> bool {
    for key in keys {
        if let Some(val) = payload.get(*key) {
            match val {
                Value::Bool(b) => return *b,
                Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => return true,
                    "false" | "0" | "no" | "off" | "" => return false,
                    _ => {}
                },
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        return i != 0;
                    }
                }
                _ => {}
            }
        }
    }
    default
}

fn parse_skills_field(payload: &Value) -> Vec<String> {
    match payload.get("skills") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::String(raw)) => raw
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_workspace_mode_opt(raw: Option<&str>) -> WorkspaceMode {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("none") => WorkspaceMode::None,
        Some("isolated") => WorkspaceMode::Isolated,
        Some("worktree") => WorkspaceMode::Worktree,
        Some("fork") => WorkspaceMode::Fork,
        _ => WorkspaceMode::Inherit,
    }
}

fn parse_agent_tab_opt(raw: Option<&str>) -> Option<AgentTab> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("chat") => Some(AgentTab::Chat),
        Some("board") => Some(AgentTab::Board),
        _ => None,
    }
}

/// Parse a declarative `data-action` DOM interaction payload into a canonical [`UiEvent`]
/// (ADR 0028) without requiring changes to held host JS bundles.
pub fn parse_dom_action(action: &str, payload: &Value) -> Result<UiEvent, String> {
    match action.trim() {
        "select-agent-node" => {
            let raw_id = json_str_field(payload, &["node_id", "nodeId", "id"])
                .ok_or_else(|| "select-agent-node requires node_id".to_owned())?;
            let node_id = AgentId::new(raw_id)?;
            let tab = parse_agent_tab_opt(json_str_field(payload, &["tab"]));
            Ok(UiEvent::SelectAgentNode { node_id, tab })
        }
        "toggle-agent-node" => {
            let raw_id = json_str_field(payload, &["node_id", "nodeId", "id"])
                .ok_or_else(|| "toggle-agent-node requires node_id".to_owned())?;
            let node_id = AgentId::new(raw_id)?;
            Ok(UiEvent::ToggleAgentNodeCollapsed { node_id })
        }
        "spawn-agent-node" | "spawn-agent" => {
            let name = json_str_field(payload, &["name", "title"])
                .unwrap_or_default()
                .to_owned();
            let parent =
                json_str_field(payload, &["parent", "parent_id", "parentId"]).map(str::to_owned);
            let project = match json_str_field(payload, &["project", "project_slug", "projectSlug"])
            {
                Some(raw) => Some(ProjectSlug::parse(raw)?),
                None => None,
            };
            let workspace_mode = parse_workspace_mode_opt(json_str_field(
                payload,
                &["workspace_mode", "workspaceMode"],
            ));
            let skills = parse_skills_field(payload);
            let has_memory =
                json_bool_field(payload, &["has_memory", "hasMemory", "memory"], false);
            let privacy = match json_str_field(payload, &["privacy"]) {
                Some(raw) => PrivacyBoundary::parse(raw)?,
                None => PrivacyBoundary::Standard,
            };
            let model = json_str_field(payload, &["model"]).map(str::to_owned);
            let brief = json_str_field(payload, &["brief"]).map(str::to_owned);
            let persistent = json_bool_field(payload, &["persistent", "persistent_mode"], false);
            let new_board = json_bool_field(payload, &["new_board", "newBoard"], false);
            Ok(UiEvent::SpawnAgentNode {
                parent,
                name,
                project,
                workspace_mode,
                skills,
                has_memory,
                privacy,
                model,
                brief,
                persistent,
                new_board,
            })
        }
        "send-to-agent" => {
            let target = json_str_field(payload, &["target"])
                .ok_or_else(|| "send-to-agent requires target".to_owned())?
                .to_owned();
            let prompt = json_str_field(payload, &["prompt", "text", "message"])
                .ok_or_else(|| "send-to-agent requires prompt".to_owned())?
                .to_owned();
            let mode = json_str_field(payload, &["mode"]).map(str::to_owned);
            let wait = json_bool_field(payload, &["wait"], true);
            Ok(UiEvent::SendToAgent {
                target,
                prompt,
                mode,
                wait,
            })
        }
        "request-agent-digest" => {
            let target = json_str_field(payload, &["target"]).map(str::to_owned);
            let project = match json_str_field(payload, &["project", "project_slug", "projectSlug"])
            {
                Some(raw) => Some(ProjectSlug::parse(raw)?),
                None => None,
            };
            Ok(UiEvent::RequestAgentDigest { target, project })
        }
        other => Err(format!("unsupported DOM action '{other}'")),
    }
}

/// Extension trait for dispatching declarative HTML `data-action` attributes directly onto
/// [`WebUiState`] (ADR 0028).
pub trait WebUiDomActionExt {
    fn dispatch_dom_action<T: WebTransport>(
        &mut self,
        action: &str,
        payload: &Value,
        transport: &mut T,
    ) -> Result<(), String>;
}

impl WebUiDomActionExt for WebUiState {
    fn dispatch_dom_action<T: WebTransport>(
        &mut self,
        action: &str,
        payload: &Value,
        transport: &mut T,
    ) -> Result<(), String> {
        if action.trim() == "open-spawn-child" {
            let parent_id =
                json_str_field(payload, &["parent", "parent_id", "parentId"]).map(str::to_owned);
            let project_str = json_str_field(payload, &["project", "project_slug", "projectSlug"]);
            let project = match project_str {
                Some(raw) => Some(ProjectSlug::parse(raw)?),
                None => None,
            };
            let new_board = json_bool_field(payload, &["new_board", "newBoard"], false);
            self.handle_ui_event(
                UiEvent::OpenModal {
                    modal: ActiveModal::SpawnAgent,
                    project: project_str.map(str::to_owned),
                },
                transport,
            );
            let mut form: SpawnAgentModalState = self.spawn_agent_modal.clone();
            if parent_id.is_some() {
                form.parent_id = parent_id;
            }
            if project.is_some() {
                form.project = project;
            }
            if new_board {
                form.new_board = true;
            }
            self.handle_ui_event(UiEvent::UpdateSpawnAgentModal { form }, transport);
            return Ok(());
        }
        let event = parse_dom_action(action, payload)?;
        self.handle_ui_event(event, transport);
        Ok(())
    }
}
