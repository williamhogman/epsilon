//! Cross-surface capability contract (ADR 0025): all four clients run identical `UiModel`
//! state transitions while layout adaptation derives deterministically from injected
//! [`SurfaceCapabilities`].

use serde::{Deserialize, Serialize};

/// Rendering surface consuming `epsilon-ui-model`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceKind {
    #[default]
    Web,
    MacOs,
    Ios,
    Tui,
}

/// Deterministic layout mode derived from [`SurfaceCapabilities`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LayoutMode {
    #[default]
    DesktopThreePane,
    SplitTwoPane,
    CompactTabs,
    TerminalKeyboard,
}

/// Root navigation tab for compact mobile surfaces (`LayoutMode::CompactTabs`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CompactTab {
    #[default]
    Inbox,
    Swarms,
    Chat,
    Voice,
}

/// Surface capabilities injected on startup, resize, or rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceCapabilities {
    pub surface: SurfaceKind,
    pub viewport_width: u16,
    pub viewport_height: u16,
    pub compact_width: bool,
    pub supports_hover: bool,
    pub supports_multi_pane: bool,
    pub supports_inline_drawer: bool,
    pub supports_native_voice: bool,
    pub supports_file_preview: bool,
    pub supports_rich_markdown: bool,
    pub supports_keyboard_shortcuts: bool,
    pub supports_haptics: bool,
    pub max_visible_panes: u8,
}

impl Default for SurfaceCapabilities {
    fn default() -> Self {
        Self::web()
    }
}

impl SurfaceCapabilities {
    /// Canonical desktop Web browser profile.
    pub fn web() -> Self {
        Self {
            surface: SurfaceKind::Web,
            viewport_width: 1440,
            viewport_height: 900,
            compact_width: false,
            supports_hover: true,
            supports_multi_pane: true,
            supports_inline_drawer: true,
            supports_native_voice: true,
            supports_file_preview: true,
            supports_rich_markdown: true,
            supports_keyboard_shortcuts: true,
            supports_haptics: false,
            max_visible_panes: 3,
        }
    }

    /// Canonical macOS SwiftUI desktop profile.
    pub fn macos() -> Self {
        Self {
            surface: SurfaceKind::MacOs,
            viewport_width: 1440,
            viewport_height: 900,
            compact_width: false,
            supports_hover: true,
            supports_multi_pane: true,
            supports_inline_drawer: true,
            supports_native_voice: true,
            supports_file_preview: true,
            supports_rich_markdown: true,
            supports_keyboard_shortcuts: true,
            supports_haptics: false,
            max_visible_panes: 3,
        }
    }

    /// Canonical iOS compact SwiftUI profile.
    pub fn ios() -> Self {
        Self {
            surface: SurfaceKind::Ios,
            viewport_width: 393,
            viewport_height: 852,
            compact_width: true,
            supports_hover: false,
            supports_multi_pane: false,
            supports_inline_drawer: false,
            supports_native_voice: true,
            supports_file_preview: true,
            supports_rich_markdown: true,
            supports_keyboard_shortcuts: false,
            supports_haptics: true,
            max_visible_panes: 1,
        }
    }

    /// Canonical terminal ratatui profile (ADR 0010).
    pub fn tui() -> Self {
        Self {
            surface: SurfaceKind::Tui,
            viewport_width: 120,
            viewport_height: 40,
            compact_width: false,
            supports_hover: false,
            supports_multi_pane: false,
            supports_inline_drawer: false,
            supports_native_voice: false,
            supports_file_preview: true,
            supports_rich_markdown: false,
            supports_keyboard_shortcuts: true,
            supports_haptics: false,
            max_visible_panes: 2,
        }
    }

    /// Deterministically derive the active [`LayoutMode`] from surface capabilities.
    pub fn layout_mode(&self) -> LayoutMode {
        match self.surface {
            SurfaceKind::Tui => LayoutMode::TerminalKeyboard,
            SurfaceKind::Ios if self.compact_width || !self.supports_multi_pane => {
                LayoutMode::CompactTabs
            }
            _ if self.compact_width || self.viewport_width < 720 => LayoutMode::CompactTabs,
            _ if self.supports_multi_pane
                && self.max_visible_panes >= 3
                && self.viewport_width >= 1180 =>
            {
                LayoutMode::DesktopThreePane
            }
            _ => LayoutMode::SplitTwoPane,
        }
    }
}
