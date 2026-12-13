//! Minimal zero-framework WASM linear-memory ABI (`[D55]`).
//!
//! Avoids `wasm-bindgen-cli`, npm, and Node completely: the host JS loader
//! allocates UTF-8 input buffers with `wasm_alloc` / `wasm_free`, invokes
//! `init_state`, `handle_server_frame`, `handle_ui_event`, `render_html`, and
//! `take_outgoing_json`, and reads rendered HTML / outgoing JSON directly from
//! WASM linear memory via `last_html_ptr` and `last_outgoing_ptr`.

use crate::state::WebUiState;
use crate::transport::{PlaintextJsonCodec, QueueTransport, UiEvent, WebTransport};

/// Error codes returned by ABI entry points.
pub const ABI_OK: i32 = 0;
pub const ABI_ERR_UTF8: i32 = -1;
pub const ABI_ERR_JSON: i32 = -2;
pub const ABI_ERR_UNINITIALIZED: i32 = -3;

/// Pure-Rust host bridge behind the WASM `extern "C"` ABI (directly testable on native!).
#[derive(Debug, Default)]
pub struct WasmHostBridge {
    pub state: WebUiState,
    pub transport: QueueTransport<PlaintextJsonCodec>,
    last_html: String,
    last_outgoing: String,
}

impl WasmHostBridge {
    /// Reset state and queue initial bootstrap RPC requests.
    pub fn init(&mut self) {
        self.state = WebUiState::new();
        self.transport = QueueTransport::default();
        self.state.bootstrap(&mut self.transport);
        self.last_html.clear();
        self.last_outgoing.clear();
    }

    /// Feed a raw UTF-8 JSON `ServerFrame` into the state machine.
    pub fn handle_server_frame_str(&mut self, json_str: &str) -> Result<(), i32> {
        self.transport
            .push_incoming_wire(json_str)
            .map_err(|_| ABI_ERR_JSON)?;
        while let Some(frame) = self.transport.pop_incoming_frame() {
            self.state.apply_server_frame(frame);
            self.state.flush_followups(&mut self.transport);
        }
        Ok(())
    }

    /// Feed a raw UTF-8 JSON `UiEvent` into the state machine.
    pub fn handle_ui_event_str(&mut self, json_str: &str) -> Result<(), i32> {
        let event: UiEvent = serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        self.state.handle_ui_event(event, &mut self.transport);
        Ok(())
    }

    /// Render the current HTML into the internal output buffer and return a slice.
    pub fn render_html_buf(&mut self) -> &str {
        self.last_html = self.state.render_app_html();
        &self.last_html
    }

    /// Drain all queued outgoing JSON-RPC requests as a JSON array of objects
    /// into the internal output buffer and return a slice.
    pub fn take_outgoing_json_buf(&mut self) -> &str {
        let requests = self.transport.drain_outgoing_requests();
        self.last_outgoing = serde_json::to_string(&requests).unwrap_or_else(|_| "[]".to_owned());
        &self.last_outgoing
    }

    /// Pointer/length accessors for linear-memory readers.
    pub fn last_html_bytes(&self) -> &[u8] {
        self.last_html.as_bytes()
    }

    pub fn last_outgoing_bytes(&self) -> &[u8] {
        self.last_outgoing.as_bytes()
    }
}

#[cfg(target_arch = "wasm32")]
mod exports {
    use std::alloc::{Layout, alloc, dealloc};
    use std::sync::{Mutex, OnceLock};

    use super::{ABI_ERR_UNINITIALIZED, ABI_ERR_UTF8, ABI_OK, WasmHostBridge};

    static BRIDGE: OnceLock<Mutex<WasmHostBridge>> = OnceLock::new();

    fn with_bridge<R>(f: impl FnOnce(&mut WasmHostBridge) -> R) -> R {
        let lock = BRIDGE.get_or_init(|| Mutex::new(WasmHostBridge::default()));
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard)
    }

    /// Allocate `len` bytes in WASM linear memory (1-byte aligned).
    #[unsafe(no_mangle)]
    pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return std::ptr::dangling_mut();
        }
        let Ok(layout) = Layout::from_size_align(len, 1) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `len > 0` and alignment is 1 (power of two).
        unsafe { alloc(layout) }
    }

    /// Free a buffer previously returned by `wasm_alloc`.
    #[unsafe(no_mangle)]
    pub extern "C" fn wasm_free(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 {
            return;
        }
        if let Ok(layout) = Layout::from_size_align(len, 1) {
            // SAFETY: caller passes `(ptr, len)` obtained from `wasm_alloc`.
            unsafe { dealloc(ptr, layout) };
        }
    }

    /// Initialize (or reset) global WebUI state and queue bootstrap RPC requests.
    #[unsafe(no_mangle)]
    pub extern "C" fn init_state() -> i32 {
        with_bridge(|b| b.init());
        ABI_OK
    }

    /// Feed a UTF-8 JSON `ServerFrame` from WASM linear memory into `WebUiState`.
    #[unsafe(no_mangle)]
    pub extern "C" fn handle_server_frame(ptr: *const u8, len: usize) -> i32 {
        if ptr.is_null() && len > 0 {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees `(ptr, len)` points to valid initialized WASM memory.
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        let Ok(text) = std::str::from_utf8(slice) else {
            return ABI_ERR_UTF8;
        };
        with_bridge(|b| match b.handle_server_frame_str(text) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Feed a UTF-8 JSON `UiEvent` from WASM linear memory into `WebUiState`.
    #[unsafe(no_mangle)]
    pub extern "C" fn handle_ui_event(ptr: *const u8, len: usize) -> i32 {
        if ptr.is_null() && len > 0 {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees `(ptr, len)` points to valid initialized WASM memory.
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        let Ok(text) = std::str::from_utf8(slice) else {
            return ABI_ERR_UTF8;
        };
        with_bridge(|b| match b.handle_ui_event_str(text) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Render the current UI HTML into the internal output buffer and return byte length.
    #[unsafe(no_mangle)]
    pub extern "C" fn render_html() -> usize {
        with_bridge(|b| b.render_html_buf().len())
    }

    /// Pointer to the UTF-8 HTML bytes produced by the most recent `render_html` call.
    #[unsafe(no_mangle)]
    pub extern "C" fn last_html_ptr() -> *const u8 {
        with_bridge(|b| b.last_html_bytes().as_ptr())
    }

    /// Drain outgoing JSON-RPC requests into the internal buffer as a JSON array and return byte length.
    #[unsafe(no_mangle)]
    pub extern "C" fn take_outgoing_json() -> usize {
        with_bridge(|b| b.take_outgoing_json_buf().len())
    }

    /// Pointer to the UTF-8 JSON bytes produced by the most recent `take_outgoing_json` call.
    #[unsafe(no_mangle)]
    pub extern "C" fn last_outgoing_ptr() -> *const u8 {
        with_bridge(|b| b.last_outgoing_bytes().as_ptr())
    }
}
