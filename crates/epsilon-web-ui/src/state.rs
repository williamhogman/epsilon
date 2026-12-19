//! Thin WASM/HTML re-export seam over [`epsilon_ui_model::state`].
//!
//! All logical UI state lives canonically in `crates/epsilon-ui-model/` (`ADR 0025`).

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
