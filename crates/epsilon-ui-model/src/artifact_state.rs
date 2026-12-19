//! Shared pure-Rust UI state structs for the File & Artifact Presentation drawer,
//! Turn Artifact Strip, and Swarm Board `CardKind::Artifact` summaries (ADR 0011, ADR 0025).

use epsilon_proto::ProjectSlug;
use serde::{Deserialize, Serialize};

/// Maximum open LRU tabs retained in the File/Artifact Drawer (`PR-08`).
pub const MAX_DRAWER_TABS: usize = 12;

/// Maximum UTF-8 text preview payload retained in memory (256 KiB, `PR-08`).
pub const MAX_TEXT_PREVIEW_BYTES: usize = 256 * 1024;

/// Maximum raster image preview payload retained in memory (4 MiB, `PR-08`).
pub const MAX_IMAGE_PREVIEW_BYTES: usize = 4 * 1024 * 1024;

/// Fail-closed validation for workspace-relative artifact paths (`PR-08`):
/// rejects empty paths, NUL bytes, absolute roots, backslashes, or any `..` traversal segment.
pub fn validate_artifact_rel_path(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty artifact path");
    }
    if trimmed.bytes().any(|b| b == 0 || b < 0x20) {
        return Err("control or NUL byte in artifact path");
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err("absolute or backslash path rejected");
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err("path traversal segment '..' rejected");
        }
    }
    Ok(trimmed.to_owned())
}

/// Classified preview format driving the viewer toolbar and renderer dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFormatKind {
    Markdown,
    Org,
    Diff,
    Csv,
    Image,
    Html,
    Code,
    PlainText,
    Binary,
}

/// Classify a file into an [`ArtifactFormatKind`] from its MIME type and filename.
pub fn detect_preview_kind(media_type: &str, filename: &str) -> ArtifactFormatKind {
    let mime = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    if mime == "text/html"
        || mime == "application/xhtml+xml"
        || matches!(ext.as_str(), "html" | "htm")
    {
        return ArtifactFormatKind::Html;
    }
    if matches!(
        mime.as_str(),
        "image/png" | "image/jpeg" | "image/jpg" | "image/webp" | "image/gif"
    ) || matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif")
    {
        return ArtifactFormatKind::Image;
    }
    if mime == "text/markdown"
        || mime == "text/x-markdown"
        || matches!(ext.as_str(), "md" | "markdown")
    {
        return ArtifactFormatKind::Markdown;
    }
    if mime == "text/org" || mime == "text/x-org" || ext == "org" {
        return ArtifactFormatKind::Org;
    }
    if mime == "text/x-diff" || mime == "text/x-patch" || matches!(ext.as_str(), "diff" | "patch") {
        return ArtifactFormatKind::Diff;
    }
    if mime == "text/csv"
        || mime == "text/tab-separated-values"
        || matches!(ext.as_str(), "csv" | "tsv")
    {
        return ArtifactFormatKind::Csv;
    }
    if matches!(
        ext.as_str(),
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "py"
            | "go"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "java"
            | "swift"
            | "kt"
            | "rb"
            | "sh"
            | "bash"
            | "zsh"
            | "nix"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "sql"
            | "css"
            | "xml"
            | "dockerfile"
            | "makefile"
    ) || mime == "application/json"
        || mime == "application/toml"
        || mime == "application/xml"
    {
        return ArtifactFormatKind::Code;
    }
    if mime.starts_with("text/") || ext == "txt" || ext == "log" {
        return ArtifactFormatKind::PlainText;
    }
    ArtifactFormatKind::Binary
}

/// Logical source descriptor for opening an artifact or workspace file in the unified File Drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactSource {
    WorkspaceFile {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<ProjectSlug>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        line_anchor: Option<u32>,
    },
    BoardArtifactCard {
        card_id: String,
        title: String,
        media_type: String,
        uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inline_preview: Option<String>,
    },
    SpilledLog {
        call_id: String,
        path: String,
    },
    GitDiff {
        workspace_path: String,
        commit_or_ref: String,
    },
}

/// Typed preview content delivered by platform file-fetch executors into `UiModel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FilePreviewContent {
    Loading,
    Text {
        language_hint: String,
        text: String,
        total_bytes: u64,
        truncated: bool,
        line_offset: u32,
    },
    Image {
        mime_type: String,
        base64_data: String,
    },
    BinaryMeta {
        mime_type: String,
        byte_len: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256_prefix: Option<String>,
    },
    Error {
        message: String,
    },
}

/// Preview mode active inside the Slide-Over Split-Pane Artifact Viewer Drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactPreviewMode {
    /// Pure-Rust Tier-A rendered preview (Markdown, Org, Code/Diff, CSV/Table, Image).
    #[default]
    Rendered,
    /// Raw syntax-highlighted or escaped source text.
    Source,
    /// Tier-B static sandboxed iframe (`sandbox=""`, JS disabled).
    SandboxedStatic,
    /// Tier-B opt-in interactive sandboxed iframe (`sandbox="allow-scripts"`, NO `allow-same-origin`).
    SandboxedInteractive,
}

impl ArtifactPreviewMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rendered => "rendered",
            Self::Source => "source",
            Self::SandboxedStatic => "sandboxed_static",
            Self::SandboxedInteractive => "sandboxed_interactive",
        }
    }

    pub fn parse_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "source" => Self::Source,
            "sandboxed_static" | "static" => Self::SandboxedStatic,
            "sandboxed_interactive" | "interactive" => Self::SandboxedInteractive,
            _ => Self::Rendered,
        }
    }
}

/// Filter bar state on the Swarm Board chronological stream (`[All | Open Cards | Artifacts (N)]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactBoardFilter {
    #[default]
    All,
    OpenCards,
    Artifacts,
}

impl ArtifactBoardFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::OpenCards => "open_cards",
            Self::Artifacts => "artifacts",
        }
    }

    pub fn parse_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" | "open_cards" | "cards" => Self::OpenCards,
            "artifacts" | "artifact" => Self::Artifacts,
            _ => Self::All,
        }
    }
}

/// Compact summary of one file attached to a `WebCardKind::Artifact`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WebArtifactFileSummary {
    pub title: String,
    pub filename: String,
    pub media_type: String,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub rel_path: Option<String>,
    pub is_snapshot: bool,
    pub node_label: Option<String>,
    pub line_start: Option<u32>,
    pub line_end: Option<u32>,
}

/// One tab inside the Slide-Over Split-Pane Artifact Viewer Drawer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArtifactTabItem {
    pub title: String,
    pub filename: String,
    pub media_type: String,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub rel_path: Option<String>,
    pub node_label: Option<String>,
    pub is_snapshot: bool,
    pub line_start: Option<u32>,
    pub line_end: Option<u32>,
    pub preview_url: Option<String>,
    pub download_url: Option<String>,
    pub raw_url: Option<String>,
}

impl ArtifactTabItem {
    /// Human-readable provenance badge text (`local · live`, `orcrist · live`, `snap · 8a3f1c`).
    pub fn provenance_badge(&self) -> String {
        let short_sha = self.sha256.as_deref().and_then(|s| s.get(0..6));
        match (self.is_snapshot, self.node_label.as_deref(), short_sha) {
            (true, Some(node), Some(sha)) => format!("snap · {node} · {sha}"),
            (true, None, Some(sha)) => format!("snap · {sha}"),
            (true, Some(node), None) => format!("snap · {node}"),
            (true, None, None) => "snap".to_owned(),
            (false, Some(node), _) => format!("{node} · live"),
            (false, None, _) => "local · live".to_owned(),
        }
    }

    /// Canonical copyable path string respecting remote `[orcrist]` honesty rules.
    pub fn copyable_path(&self) -> String {
        if let Some(rel) = &self.rel_path {
            let suffix = match (self.line_start, self.line_end) {
                (Some(s), Some(e)) if s == e => format!(":L{s}"),
                (Some(s), Some(e)) => format!(":L{s}-L{e}"),
                (Some(s), None) => format!(":L{s}"),
                _ => String::new(),
            };
            if let Some(node) = &self.node_label {
                format!("{node}:{rel}{suffix}")
            } else {
                format!("{rel}{suffix}")
            }
        } else if let Some(sha) = self.sha256.as_deref().and_then(|s| s.get(0..8)) {
            format!("snapshot:{sha} ({})", self.filename)
        } else {
            self.filename.clone()
        }
    }
}

/// Pure UI state for the slide-over Split-Pane File/Artifact Viewer Drawer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArtifactDrawerState {
    pub open: bool,
    pub uri: Option<String>,
    pub card_id: Option<String>,
    pub scope_id: Option<String>,
    pub title: String,
    pub tabs: Vec<ArtifactTabItem>,
    pub active_tab: usize,
    pub mode: ArtifactPreviewMode,
    pub loading: bool,
    pub error: Option<String>,
    pub content_text: Option<String>,
    pub content_data_uri: Option<String>,
    pub truncated: bool,
    pub total_lines: Option<u32>,
    pub drift_status: Option<String>,
}

impl ArtifactDrawerState {
    pub fn active_item(&self) -> Option<&ArtifactTabItem> {
        self.tabs.get(self.active_tab).or_else(|| self.tabs.first())
    }

    pub fn close(&mut self) {
        self.open = false;
        self.loading = false;
    }

    /// Enforce bounded LRU tab cap (`MAX_DRAWER_TABS = 12`).
    pub fn enforce_tab_bound(&mut self) {
        if self.tabs.len() > MAX_DRAWER_TABS {
            let overflow = self.tabs.len() - MAX_DRAWER_TABS;
            self.tabs.drain(..overflow);
            self.active_tab = self.active_tab.saturating_sub(overflow);
        }
        if !self.tabs.is_empty() && self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
    }
}

/// One deduplicated item in the compact Turn Artifact Strip beneath an assistant turn.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnArtifactItem {
    pub card_id: String,
    pub scope_id: String,
    pub title: String,
    pub media_type: String,
    pub filename: String,
    pub file_count: u32,
    pub is_snapshot: bool,
    pub node_label: Option<String>,
    pub short_sha: Option<String>,
    pub uri: String,
    pub tool_call_id: Option<String>,
    pub entry_id: Option<String>,
}
