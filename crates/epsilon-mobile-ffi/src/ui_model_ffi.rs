//! Panic-safe, mutex-guarded C-ABI bridge for [`epsilon_ui_model::UiModel`] (`ADR 0025`, `PR-08`).
//!
//! Exposes the 9 canonical `epsilon_ui_*` functions + zero-JSON flat binary hot-patch arena
//! (`EpsilonHotPatchSlice`) and the shared [`UiModelAttachment`] / [`CoalescingUiNotifier`]
//! primitive used by both `local_daemon_client` (Unix `daemon.sock`) and `mesh_client` (`iroh` QUIC).
//!
//! Safety & Concurrency Invariants (`PR-08`):
//! - Every `extern "C"` entrypoint catches panics via `std::panic::catch_unwind`.
//! - `EpsilonUiModel` wraps `Arc<Mutex<UiModelHolder>>`, allowing background transport tasks to
//!   share the model with zero use-after-free regardless of free order.
//! - Background transport `apply_wire` calls ONLY append to `pending_hot_patches` and NEVER touch
//!   `drained_headers` / `drained_utf8_arena`, so an in-flight `EpsilonHotPatchSlice` read by the
//!   UI thread remains valid until the next `epsilon_ui_drain_hot_patches` or `epsilon_ui_free`.
//! - `CoalescingUiNotifier` NEVER holds the `UiModelHolder` mutex while invoking C callbacks,
//!   preventing lock-inversion deadlocks when callbacks read sections or dispatch intents.

use std::ffi::{CString, c_char, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use epsilon_ui_model::{
    DirtySections, SurfaceCapabilities, UiEffect, UiHotPatch, UiHotPatchKind, UiIntent, UiModel,
    UiUpdate, UiWireInput,
};
use tracing::warn;

use crate::ffi_util::{
    FfiError, MAX_JSON_INPUT_BYTES, alloc_c_string, catch_ffi, catch_ffi_raw, encode_error_json,
    read_c_str_bounded,
};

/// Maximum UTF-8 byte length accepted for batched wire input arrays (`PR-08`).
pub const MAX_WIRE_BATCH_JSON_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of wire inputs accepted in a single `epsilon_ui_apply_wire_batch` call (`PR-08`).
pub const MAX_WIRE_BATCH_ITEMS: usize = 512;

/// Hard bound on buffered UTF-8 bytes inside `pending_hot_patches` before coalescing drops excess
/// chunks (safely below `u32::MAX` so arena offsets never overflow).
const MAX_HOT_PATCH_ARENA_BYTES: usize = 4 * 1024 * 1024;

/// Hard bound on pending `UiEffect` entries queued inside [`CoalescingUiNotifier`] (`PR-08`).
const MAX_QUEUED_CALLBACK_EFFECTS: usize = 4096;

/// Flat C-ABI header for one coalesced 60fps streaming delta chunk inside [`EpsilonHotPatchSlice`].
///
/// Field offsets reference contiguous UTF-8 bytes in `EpsilonHotPatchSlice::utf8_arena`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpsilonHotPatchHeader {
    /// `1=AssistantText`, `2=AssistantThought`, `3=BashStdout`, `4=BashStderr`, `5=ResetDraft`, `6=IuiPatch`.
    pub kind: u32,
    /// Byte offset of `target_id` in `utf8_arena`.
    pub target_off: u32,
    /// Byte length of `target_id` in `utf8_arena`.
    pub target_len: u32,
    /// Byte offset of UTF-8 delta chunk in `utf8_arena`.
    pub chunk_off: u32,
    /// Byte length of UTF-8 delta chunk in `utf8_arena`.
    pub chunk_len: u32,
    /// Monotonic sequence number associated with the patch.
    pub seq: u64,
}

/// Zero-JSON flat binary slice returned by [`epsilon_ui_drain_hot_patches`].
///
/// Ownership & lifetime:
/// - Both pointers borrow buffers owned by `EpsilonUiModel` and remain valid until the next
///   `epsilon_ui_drain_hot_patches` call on the same handle or `epsilon_ui_free(handle)`.
/// - Background transport `apply_wire` calls never mutate the drained buffers.
/// - When `header_count == 0`, `headers` is NULL; when `utf8_arena_len == 0`, `utf8_arena` is NULL.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpsilonHotPatchSlice {
    pub headers: *const EpsilonHotPatchHeader,
    pub header_count: usize,
    pub utf8_arena: *const u8,
    pub utf8_arena_len: usize,
}

impl EpsilonHotPatchSlice {
    pub const fn empty() -> Self {
        Self {
            headers: ptr::null(),
            header_count: 0,
            utf8_arena: ptr::null(),
            utf8_arena_len: 0,
        }
    }
}

/// Serial UI update callback invoked by attached transports (`local_daemon_client` and
/// `mesh_client`) whenever inbound wire frames or connection changes mutate an attached
/// [`EpsilonUiModel`].
///
/// - `dirty_mask`: Bitwise OR of coalesced [`DirtySections`] bits modified since the last callback.
/// - `effects_json`: Temporary NUL-terminated UTF-8 JSON array of [`UiEffect`] objects (valid only
///   for the duration of the callback; `"[]"` when empty).
/// - `user_ctx`: Opaque caller context pointer registered at attach time.
pub type EpsilonUiUpdateCallback = Option<unsafe extern "C" fn(u32, *const c_char, *mut c_void)>;

/// Internal synchronized state for an [`EpsilonUiModel`] handle.
pub(crate) struct UiModelHolder {
    model: UiModel,
    /// Pending coalesced hot patches awaiting `epsilon_ui_drain_hot_patches`.
    pending_hot_patches: Vec<UiHotPatch>,
    pending_arena_bytes: usize,
    /// Stable buffers backing the last returned `EpsilonHotPatchSlice`.
    /// Mutated ONLY by `drain_hot_patches` (never by `apply_wire` / `dispatch`).
    drained_headers: Vec<EpsilonHotPatchHeader>,
    drained_utf8_arena: Vec<u8>,
}

impl UiModelHolder {
    fn new(caps: SurfaceCapabilities, now_ms: u64) -> Self {
        Self {
            model: UiModel::new(caps, now_ms),
            pending_hot_patches: Vec::new(),
            pending_arena_bytes: 0,
            drained_headers: Vec::new(),
            drained_utf8_arena: Vec::new(),
        }
    }

    fn enqueue_hot_patches(&mut self, patches: Vec<UiHotPatch>) -> bool {
        if patches.is_empty() {
            return false;
        }
        for patch in patches {
            let patch_bytes = patch.target_id.len().saturating_add(patch.chunk.len());
            if patch.kind == UiHotPatchKind::ResetDraft {
                // Coalesce/reset any earlier draft patches for the same target.
                self.pending_hot_patches.retain(|existing| {
                    let drop_it = existing.target_id == patch.target_id
                        && matches!(
                            existing.kind,
                            UiHotPatchKind::AssistantText | UiHotPatchKind::AssistantThought
                        );
                    if drop_it {
                        let removed = existing
                            .target_id
                            .len()
                            .saturating_add(existing.chunk.len());
                        self.pending_arena_bytes = self.pending_arena_bytes.saturating_sub(removed);
                    }
                    !drop_it
                });
            }
            if patch.kind == UiHotPatchKind::IuiPatch
                && let Some(last) = self.pending_hot_patches.last_mut()
                && last.kind == UiHotPatchKind::IuiPatch
                && last.target_id == patch.target_id
            {
                last.seq = last.seq.max(patch.seq);
                continue;
            }
            if let Some(last) = self.pending_hot_patches.last_mut()
                && last.kind == patch.kind
                && last.kind != UiHotPatchKind::ResetDraft
                && last.kind != UiHotPatchKind::IuiPatch
                && last.target_id == patch.target_id
            {
                let add_bytes = patch.chunk.len();
                if self.pending_arena_bytes.saturating_add(add_bytes) <= MAX_HOT_PATCH_ARENA_BYTES {
                    last.chunk.push_str(&patch.chunk);
                    last.seq = last.seq.max(patch.seq);
                    self.pending_arena_bytes = self.pending_arena_bytes.saturating_add(add_bytes);
                }
                continue;
            }
            if self.pending_arena_bytes.saturating_add(patch_bytes) <= MAX_HOT_PATCH_ARENA_BYTES {
                self.pending_arena_bytes = self.pending_arena_bytes.saturating_add(patch_bytes);
                self.pending_hot_patches.push(patch);
            }
        }
        true
    }

    fn absorb_update(&mut self, mut update: UiUpdate) -> UiUpdate {
        let mut patches = std::mem::take(&mut update.patches);
        let extra = self.model.drain_hot_patches();
        if !extra.is_empty() {
            patches.extend(extra);
        }
        if self.enqueue_hot_patches(patches) {
            update.dirty = update.dirty.union(DirtySections::STREAMING_TAIL);
        }
        update
    }

    pub(crate) fn bootstrap(&mut self) -> UiUpdate {
        let update = self.model.bootstrap();
        self.absorb_update(update)
    }

    pub(crate) fn dispatch(&mut self, intent: UiIntent) -> UiUpdate {
        let update = self.model.dispatch(intent);
        self.absorb_update(update)
    }

    pub(crate) fn apply_wire(&mut self, input: UiWireInput) -> UiUpdate {
        let update = self.model.apply_wire(input);
        self.absorb_update(update)
    }

    pub(crate) fn apply_wire_batch(&mut self, inputs: Vec<UiWireInput>) -> UiUpdate {
        let mut dirty = DirtySections::NONE;
        let mut effects = Vec::new();
        for input in inputs {
            let step = self.apply_wire(input);
            dirty = dirty.union(step.dirty);
            effects.extend(step.effects);
        }
        UiUpdate {
            dirty,
            patches: Vec::new(),
            effects,
        }
    }

    pub(crate) fn set_capabilities(&mut self, caps: SurfaceCapabilities) -> UiUpdate {
        let update = self.model.set_capabilities(caps);
        self.absorb_update(update)
    }

    pub(crate) fn read_section_json(&self, section_bit: u32) -> Result<String, FfiError> {
        self.model
            .read_section_json(section_bit)
            .map_err(FfiError::InvalidInput)
    }

    pub(crate) fn drain_hot_patches(&mut self) -> EpsilonHotPatchSlice {
        self.drained_headers.clear();
        self.drained_utf8_arena.clear();
        self.pending_arena_bytes = 0;

        let patches = std::mem::take(&mut self.pending_hot_patches);
        if patches.is_empty() {
            return EpsilonHotPatchSlice::empty();
        }

        self.drained_headers.reserve(patches.len());
        for patch in patches {
            let target_bytes = patch.target_id.as_bytes();
            let chunk_bytes = patch.chunk.as_bytes();

            let Some(target_off) = u32::try_from(self.drained_utf8_arena.len()).ok() else {
                break;
            };
            let Some(target_len) = u32::try_from(target_bytes.len()).ok() else {
                continue;
            };
            let Some(chunk_off_usize) = self
                .drained_utf8_arena
                .len()
                .checked_add(target_bytes.len())
            else {
                break;
            };
            let Some(chunk_off) = u32::try_from(chunk_off_usize).ok() else {
                break;
            };
            let Some(chunk_len) = u32::try_from(chunk_bytes.len()).ok() else {
                continue;
            };
            let Some(total_after) = chunk_off_usize.checked_add(chunk_bytes.len()) else {
                break;
            };
            if total_after > MAX_HOT_PATCH_ARENA_BYTES || u32::try_from(total_after).is_err() {
                break;
            }

            self.drained_utf8_arena.extend_from_slice(target_bytes);
            self.drained_utf8_arena.extend_from_slice(chunk_bytes);
            self.drained_headers.push(EpsilonHotPatchHeader {
                kind: patch.kind as u32,
                target_off,
                target_len,
                chunk_off,
                chunk_len,
                seq: patch.seq,
            });
        }

        if self.drained_headers.is_empty() {
            return EpsilonHotPatchSlice::empty();
        }

        let utf8_arena = if self.drained_utf8_arena.is_empty() {
            ptr::null()
        } else {
            self.drained_utf8_arena.as_ptr()
        };

        EpsilonHotPatchSlice {
            headers: self.drained_headers.as_ptr(),
            header_count: self.drained_headers.len(),
            utf8_arena,
            utf8_arena_len: self.drained_utf8_arena.len(),
        }
    }
}

/// Opaque C-ABI handle wrapping [`UiModel`] in an `Arc<Mutex<UiModelHolder>>`.
///
/// Safe to share concurrently between the UI thread and attached background transports
/// (`EpsilonLocalDaemonClient`, `EpsilonMeshClient`).
pub struct EpsilonUiModel {
    inner: Arc<Mutex<UiModelHolder>>,
}

impl EpsilonUiModel {
    pub fn new(caps: SurfaceCapabilities, now_ms: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(UiModelHolder::new(caps, now_ms))),
        }
    }

    pub(crate) fn shared_holder(&self) -> Arc<Mutex<UiModelHolder>> {
        Arc::clone(&self.inner)
    }

    fn lock_holder(&self) -> Result<std::sync::MutexGuard<'_, UiModelHolder>, FfiError> {
        self.inner
            .lock()
            .map_err(|_| FfiError::InternalState("ui model mutex poisoned".to_owned()))
    }
}

// ---------------------------------------------------------------------------
// Shared Coalescing Serial Callback Notifier for Attached Transports
// ---------------------------------------------------------------------------

struct RawUiCallback {
    func: EpsilonUiUpdateCallback,
    ctx: usize,
}

// SAFETY: The C/Swift caller guarantees `user_ctx` remains valid and safe for serial
// background callback invocations until the owning transport detaches or finishes freeing.
unsafe impl Send for RawUiCallback {}

impl RawUiCallback {
    fn invoke(&self, dirty_mask: u32, effects: &[UiEffect]) {
        let Some(func) = self.func else {
            return;
        };
        let effects_json = if effects.is_empty() {
            "[]".to_owned()
        } else {
            match serde_json::to_string(effects) {
                Ok(s) => s,
                Err(err) => {
                    warn!("failed to serialize UiEffect batch for callback: {err}");
                    "[]".to_owned()
                }
            }
        };
        let Ok(cstr) = CString::new(effects_json) else {
            warn!("dropping UI update callback effects containing interior NUL byte");
            return;
        };
        let ctx_ptr = self.ctx as *mut c_void;
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller guarantees `func` and `ctx_ptr` are valid until detach/free returns.
            unsafe { func(dirty_mask, cstr.as_ptr(), ctx_ptr) };
        }));
    }
}

#[derive(Default)]
struct PendingNotice {
    dirty_mask: u32,
    effects: Vec<UiEffect>,
    closed: bool,
}

/// Serial, coalescing background callback dispatcher shared by `local_daemon_client` and
/// `mesh_client`.
///
/// Guarantees:
/// - Coalesces rapid bursts of `dirty_mask` updates (OR'd) and `UiEffect` lists without dropping
///   dirty bits when the UI thread is busy.
/// - Never holds `UiModelHolder`'s mutex while invoking the C callback.
/// - `shutdown()` joins the dispatcher thread BEFORE returning so zero callbacks can fire after
///   detach or handle free completes.
pub(crate) struct CoalescingUiNotifier {
    state: Arc<(Mutex<PendingNotice>, Condvar)>,
    tearing_down: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl CoalescingUiNotifier {
    pub(crate) fn new(
        thread_name: &'static str,
        callback: EpsilonUiUpdateCallback,
        user_ctx: *mut c_void,
    ) -> Result<Self, FfiError> {
        let state = Arc::new((Mutex::new(PendingNotice::default()), Condvar::new()));
        let tearing_down = Arc::new(AtomicBool::new(false));

        let handle = if callback.is_some() {
            let raw_cb = RawUiCallback {
                func: callback,
                ctx: user_ctx as usize,
            };
            let state_bg = Arc::clone(&state);
            let teardown_bg = Arc::clone(&tearing_down);
            let jh = thread::Builder::new()
                .name(thread_name.to_owned())
                .spawn(move || {
                    let (lock, cvar) = &*state_bg;
                    loop {
                        let (dirty_mask, effects) = {
                            let mut guard = match lock.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            while !guard.closed && guard.dirty_mask == 0 && guard.effects.is_empty()
                            {
                                guard = match cvar.wait(guard) {
                                    Ok(g) => g,
                                    Err(_) => return,
                                };
                            }
                            if guard.closed || teardown_bg.load(Ordering::SeqCst) {
                                break;
                            }
                            let mask = std::mem::take(&mut guard.dirty_mask);
                            let effs = std::mem::take(&mut guard.effects);
                            (mask, effs)
                        };

                        if teardown_bg.load(Ordering::SeqCst) {
                            break;
                        }
                        raw_cb.invoke(dirty_mask, &effects);
                    }
                })
                .map_err(|err| {
                    FfiError::InternalState(format!("failed to spawn UI callback thread: {err}"))
                })?;
            Some(jh)
        } else {
            None
        };

        Ok(Self {
            state,
            tearing_down,
            thread: Mutex::new(handle),
        })
    }

    pub(crate) fn notify(&self, dirty: DirtySections, effects: Vec<UiEffect>) {
        if (dirty.is_empty() && effects.is_empty()) || self.tearing_down.load(Ordering::Acquire) {
            return;
        }
        let (lock, cvar) = &*self.state;
        let Ok(mut guard) = lock.lock() else {
            return;
        };
        if guard.closed {
            return;
        }
        guard.dirty_mask |= dirty.bits();
        if !effects.is_empty() {
            let remaining = MAX_QUEUED_CALLBACK_EFFECTS.saturating_sub(guard.effects.len());
            if remaining > 0 {
                guard.effects.extend(effects.into_iter().take(remaining));
            } else {
                warn!(
                    "dropping queued UI callback effects: queue reached {MAX_QUEUED_CALLBACK_EFFECTS}"
                );
            }
        }
        cvar.notify_one();
    }

    pub(crate) fn shutdown(&self) {
        self.tearing_down.store(true, Ordering::SeqCst);
        let (lock, cvar) = &*self.state;
        if let Ok(mut guard) = lock.lock() {
            guard.closed = true;
            guard.dirty_mask = 0;
            guard.effects.clear();
            cvar.notify_all();
        }
        let join_handle = self.thread.lock().ok().and_then(|mut slot| slot.take());
        if let Some(jh) = join_handle
            && thread::current().id() != jh.thread().id()
        {
            let _ = jh.join();
        }
    }
}

impl Drop for CoalescingUiNotifier {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Shared transport-to-[`EpsilonUiModel`] attachment used by both `EpsilonLocalDaemonClient` and
/// `EpsilonMeshClient`.
pub(crate) struct UiModelAttachment {
    holder: Arc<Mutex<UiModelHolder>>,
    notifier: CoalescingUiNotifier,
}

impl UiModelAttachment {
    pub(crate) fn new(
        ui_model: &EpsilonUiModel,
        thread_name: &'static str,
        callback: EpsilonUiUpdateCallback,
        user_ctx: *mut c_void,
    ) -> Result<Self, FfiError> {
        let notifier = CoalescingUiNotifier::new(thread_name, callback, user_ctx)?;
        Ok(Self {
            holder: ui_model.shared_holder(),
            notifier,
        })
    }

    /// Apply a wire input into the attached `UiModel` and enqueue coalesced notification.
    ///
    /// Strictly releases the `UiModelHolder` mutex BEFORE notifying the callback dispatcher.
    pub(crate) fn apply_wire(&self, input: UiWireInput) {
        let update = {
            let Ok(mut guard) = self.holder.lock() else {
                warn!("attached UiModel mutex poisoned; dropping wire input");
                return;
            };
            guard.apply_wire(input)
        };
        self.notifier.notify(update.dirty, update.effects);
    }

    pub(crate) fn shutdown(&self) {
        self.notifier.shutdown();
    }
}

impl Drop for UiModelAttachment {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 9 Panic-Safe, Mutex-Guarded C-ABI Functions (`[Q-UI-MODEL-ADR-0025]`)
// ---------------------------------------------------------------------------

unsafe fn ui_model_ref<'a>(handle: *const EpsilonUiModel) -> Result<&'a EpsilonUiModel, FfiError> {
    if handle.is_null() {
        return Err(FfiError::NullPointer(
            "ui_model handle pointer must not be null".to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `handle` is a valid, aligned, live `EpsilonUiModel` pointer.
    Ok(unsafe { &*handle })
}

/// Create a new [`EpsilonUiModel`] configured with `surface_caps_json` and initial logical clock
/// `now_ms`.
///
/// Returns NULL on NULL pointer, invalid UTF-8, oversized input, invalid JSON, or internal panic.
/// Destroy the returned handle exactly once with [`epsilon_ui_free`].
///
/// # Safety
/// If `surface_caps_json` is non-NULL, it must point to readable NUL-terminated UTF-8 bytes
/// (scanned at most `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_create(
    surface_caps_json: *const c_char,
    now_ms: u64,
) -> *mut EpsilonUiModel {
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and bounds scanning.
        let caps_str = unsafe {
            read_c_str_bounded(surface_caps_json, MAX_JSON_INPUT_BYTES, "surface_caps_json")
        }
        .ok()?;
        let caps: SurfaceCapabilities = serde_json::from_str(caps_str).ok()?;
        Some(Box::into_raw(Box::new(EpsilonUiModel::new(caps, now_ms))))
    }));
    match result {
        Ok(Some(ptr)) => ptr,
        _ => ptr::null_mut(),
    }
}

/// Destroy an [`EpsilonUiModel`] handle. NULL-safe no-op.
///
/// Because `EpsilonUiModel` holds an internal `Arc<Mutex<UiModelHolder>>`, any background
/// transport still referencing the model remains memory-safe until it detaches or frees.
///
/// # Safety
/// If `handle` is non-NULL, it must have been returned by [`epsilon_ui_create`], must not have
/// been freed previously, and must not be concurrently accessed through the same raw C pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_free(handle: *mut EpsilonUiModel) {
    if handle.is_null() {
        return;
    }
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller transfers exclusive ownership of the Box created in `epsilon_ui_create`.
        drop(unsafe { Box::from_raw(handle) });
    }));
}

/// Emit the initial bootstrap RPC effects and dirty section mask for the [`EpsilonUiModel`].
///
/// Free return value with `epsilon_mobile_string_free`.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonUiModel`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_bootstrap(handle: *mut EpsilonUiModel) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `ui_model_ref` checks NULL; caller guarantees liveness during call.
        let model = unsafe { ui_model_ref(handle) }?;
        let mut guard = model.lock_holder()?;
        Ok(guard.bootstrap())
    })
}

/// Dispatch a serialized [`UiIntent`] JSON payload into the [`EpsilonUiModel`].
///
/// Supports all canonical ADR 0028 `AgentTree` intents (`SelectAgentNode`,
/// `ToggleAgentNodeCollapsed`, `SendToAgent`, `SpawnAgentNode`, `RequestAgentDigest`,
/// `UpdateSpawnAgentModal`). Hot patches generated by the transition are buffered internally for
/// zero-JSON draining via [`epsilon_ui_drain_hot_patches`]. Free return value with
/// `epsilon_mobile_string_free`.
///
/// # Safety
/// - If `handle` is non-NULL, it must point to a live [`EpsilonUiModel`].
/// - If `intent_json` is non-NULL, it must point to readable NUL-terminated UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_dispatch_intent(
    handle: *mut EpsilonUiModel,
    intent_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `ui_model_ref` checks NULL; caller guarantees liveness during call.
        let model = unsafe { ui_model_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and bounds scanning.
        let raw = unsafe { read_c_str_bounded(intent_json, MAX_JSON_INPUT_BYTES, "intent_json") }?;
        let intent: UiIntent = serde_json::from_str(raw)
            .map_err(|err| FfiError::InvalidJson(format!("invalid UiIntent JSON: {err}")))?;
        let mut guard = model.lock_holder()?;
        Ok(guard.dispatch(intent))
    })
}

/// Apply one serialized [`UiWireInput`] JSON payload into the [`EpsilonUiModel`].
///
/// Hot patches generated by the transition are buffered internally for zero-JSON draining via
/// [`epsilon_ui_drain_hot_patches`]. Free return value with `epsilon_mobile_string_free`.
///
/// # Safety
/// - If `handle` is non-NULL, it must point to a live [`EpsilonUiModel`].
/// - If `wire_input_json` is non-NULL, it must point to readable NUL-terminated UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_apply_wire(
    handle: *mut EpsilonUiModel,
    wire_input_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `ui_model_ref` checks NULL; caller guarantees liveness during call.
        let model = unsafe { ui_model_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and bounds scanning.
        let raw = unsafe {
            read_c_str_bounded(wire_input_json, MAX_JSON_INPUT_BYTES, "wire_input_json")
        }?;
        let input: UiWireInput = serde_json::from_str(raw)
            .map_err(|err| FfiError::InvalidJson(format!("invalid UiWireInput JSON: {err}")))?;
        let mut guard = model.lock_holder()?;
        Ok(guard.apply_wire(input))
    })
}

/// Apply a JSON array of [`UiWireInput`] frames inside a single mutex acquisition, returning the
/// coalesced [`UiUpdate`] (`dirty` union + concatenated `effects`).
///
/// Hot patches generated by the batch are coalesced and buffered internally for zero-JSON draining
/// via [`epsilon_ui_drain_hot_patches`]. Free return value with `epsilon_mobile_string_free`.
///
/// # Safety
/// - If `handle` is non-NULL, it must point to a live [`EpsilonUiModel`].
/// - If `wire_inputs_json_array` is non-NULL, it must point to readable NUL-terminated UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_apply_wire_batch(
    handle: *mut EpsilonUiModel,
    wire_inputs_json_array: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `ui_model_ref` checks NULL; caller guarantees liveness during call.
        let model = unsafe { ui_model_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and bounds scanning.
        let raw = unsafe {
            read_c_str_bounded(
                wire_inputs_json_array,
                MAX_WIRE_BATCH_JSON_BYTES,
                "wire_inputs_json_array",
            )
        }?;
        let inputs: Vec<UiWireInput> = serde_json::from_str(raw).map_err(|err| {
            FfiError::InvalidJson(format!("invalid UiWireInput array JSON: {err}"))
        })?;
        if inputs.len() > MAX_WIRE_BATCH_ITEMS {
            return Err(FfiError::InputTooLarge(format!(
                "wire batch contains {} items (max {MAX_WIRE_BATCH_ITEMS})",
                inputs.len()
            )));
        }
        let mut guard = model.lock_holder()?;
        Ok(guard.apply_wire_batch(inputs))
    })
}

/// Update [`SurfaceCapabilities`] (e.g. on window resize or device rotation) and return the
/// resulting [`UiUpdate`].
///
/// Free return value with `epsilon_mobile_string_free`.
///
/// # Safety
/// - If `handle` is non-NULL, it must point to a live [`EpsilonUiModel`].
/// - If `surface_caps_json` is non-NULL, it must point to readable NUL-terminated UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_set_capabilities(
    handle: *mut EpsilonUiModel,
    surface_caps_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `ui_model_ref` checks NULL; caller guarantees liveness during call.
        let model = unsafe { ui_model_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and bounds scanning.
        let raw = unsafe {
            read_c_str_bounded(surface_caps_json, MAX_JSON_INPUT_BYTES, "surface_caps_json")
        }?;
        let caps: SurfaceCapabilities = serde_json::from_str(raw).map_err(|err| {
            FfiError::InvalidJson(format!("invalid SurfaceCapabilities JSON: {err}"))
        })?;
        let mut guard = model.lock_holder()?;
        Ok(guard.set_capabilities(caps))
    })
}

/// Read one sectional view identified by a single [`DirtySections`] bit into a JSON envelope
/// `{"ok":true,"data":<SectionView>}`.
///
/// In particular, `DirtySections::SIDEBAR_TREE` (`1 << 6`) includes ADR 0028's recursive
/// `agent_tree` (`AgentTreeSidebarView`), `DirtySections::MODAL` (`1 << 7`) includes
/// `spawn_agent`, and `DirtySections::SHELL_CHROME` (`1 << 9`) includes `UiRoute::Agent`.
///
/// Free return value with `epsilon_mobile_string_free`.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonUiModel`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_read_section(
    handle: *const EpsilonUiModel,
    section_bit: u32,
) -> *mut c_char {
    catch_ffi_raw(|| {
        // SAFETY: `ui_model_ref` checks NULL; caller guarantees liveness during call.
        let model = match unsafe { ui_model_ref(handle) } {
            Ok(m) => m,
            Err(err) => return encode_error_json(&err),
        };
        let guard = match model.lock_holder() {
            Ok(g) => g,
            Err(err) => return encode_error_json(&err),
        };
        match guard.read_section_json(section_bit) {
            Ok(section_json) => {
                // `read_section_json` guarantees valid compact JSON from `serde_json::to_string`.
                let mut envelope = String::with_capacity(section_json.len() + 20);
                envelope.push_str(r#"{"ok":true,"data":"#);
                envelope.push_str(&section_json);
                envelope.push('}');
                alloc_c_string(&envelope)
            }
            Err(err) => encode_error_json(&err),
        }
    })
}

/// Drain all coalesced 60fps streaming hot patches into a zero-JSON flat binary slice backed by
/// `handle` until the next `epsilon_ui_drain_hot_patches` or `epsilon_ui_free` call.
///
/// Returns an empty slice (`NULL` pointers, `0` counts) on NULL handle, empty queue, poisoned
/// mutex, or caught panic.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonUiModel`]. Callers must finish
/// reading the returned slice before calling `epsilon_ui_drain_hot_patches` again on the same
/// handle or calling `epsilon_ui_free(handle)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_ui_drain_hot_patches(
    handle: *mut EpsilonUiModel,
) -> EpsilonHotPatchSlice {
    if handle.is_null() {
        return EpsilonHotPatchSlice::empty();
    }
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `handle` checked non-NULL; caller guarantees liveness during call.
        let model = unsafe { &*handle };
        let Ok(mut guard) = model.lock_holder() else {
            return EpsilonHotPatchSlice::empty();
        };
        guard.drain_hot_patches()
    }));
    result.unwrap_or_else(|_| EpsilonHotPatchSlice::empty())
}
