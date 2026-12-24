//! Configuration and builder methods for the per-user `epsilon` daemon (`DaemonConfig`, ADR 0005).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_bus::RelayConfig;
use epsilon_core::{
    Clock, CoreError, CoreResult, McpClient, ModelClient, ProcessRunner, RngSource,
    StreamWatchdogConfig, WorkspaceBackend, WorkspaceFs,
};
use epsilon_gemini::GeminiClient;
use epsilon_openai::OpenAiClient;
use epsilon_proto::{DirenvMode, ModelConfig};

use crate::events::DEFAULT_EVENT_RING_CAPACITY;
use crate::os_seams::OsProcessRunner;
use crate::transfer::{
    DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_IDLE_TIMEOUT_MS, MAX_CONCURRENT_TRANSFERS,
};

use super::{
    DEFAULT_AUTO_COMPACT_KEEP_RECENT, DEFAULT_AUTO_COMPACT_PROMPT_TOKENS, DEFAULT_MODEL_NAME,
    DEFAULT_SCHEDULER_TICK_MS, DEFAULT_TRANSIENT_RETRY_BASE_BACKOFF_MS,
    MAX_GEMINI_FILE_UPLOAD_BYTES,
};

/// Default candidate loopback WebSocket listener ports tried in order on `127.0.0.1`
/// (non-fatal fallback if busy so `daemon.sock` and relay never break).
pub const DEFAULT_LOOPBACK_WS_PORTS: [u16; 3] = [29471, 29472, 29473];

/// Default hard deadline for HTTP upgrade + Noise_IK Flight 1 arrival on the loopback WS listener.
pub const DEFAULT_LOOPBACK_WS_HANDSHAKE_TIMEOUT_MS: u64 = 2_000;

/// Configuration for the per-user Unix-socket daemon (`~/.epsilon/daemon.sock`, ADR 0005).
///
/// Supports both real OS defaults and full seam injection for deterministic end-to-end tests.
#[derive(Clone)]
pub struct DaemonConfig {
    pub home_dir: PathBuf,
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
    pub sessions_dir: PathBuf,
    pub swarms_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub scheduler_path: PathBuf,
    pub global_config_dir: PathBuf,
    pub default_model: ModelConfig,
    /// `true` when the caller explicitly pinned `default_model` (e.g. via `--model` or
    /// [`Self::with_default_model`]), suppressing automatic OpenAI fallback or `EPSILON_MODEL`
    /// overrides from `daemon.env`.
    pub default_model_explicit: bool,
    pub event_ring_capacity: usize,
    pub scheduler_tick_ms: u64,
    pub transient_retry_base_backoff_ms: u64,
    pub stream_watchdog_config: StreamWatchdogConfig,
    pub stream_watchdog_config_explicit: bool,
    pub max_file_upload_bytes: usize,
    pub max_transfer_bytes: u64,
    pub max_concurrent_transfers: usize,
    pub transfer_idle_timeout_ms: u64,
    pub auto_compact_prompt_tokens: Option<u64>,
    pub auto_compact_keep_recent: usize,
    pub enable_iroh_listener: bool,
    pub enable_iroh_inbound_supervisor: bool,
    pub enable_auto_reflection: bool,
    pub iroh_relay_config: RelayConfig,
    pub iroh_bind_port: Option<u16>,
    pub iroh_bind_port_strict: bool,
    /// Enable the loopback-only (`127.0.0.1`) WebSocket `Noise_IK` / SPAKE2 listener.
    /// Defaults to `false` in `DaemonConfig::for_home_dir` so parallel unit tests never collide
    /// on port `29471`; enabled by default in CLI `epsilon daemon` startup unless
    /// `--loopback-ws-port 0` disables it.
    pub enable_loopback_ws: bool,
    /// Explicit loopback WS bind port:
    /// - `None`: try [`DEFAULT_LOOPBACK_WS_PORTS`] (`[29471, 29472, 29473]`) in order (non-fatal
    ///   warning if all three are `EADDRINUSE` unless `loopback_ws_strict == true`).
    /// - `Some(0)`: bind an OS-assigned ephemeral port on `127.0.0.1:0` (useful in tests).
    /// - `Some(port)`: bind `127.0.0.1:<port>`.
    pub loopback_ws_port: Option<u16>,
    /// When `true`, fail daemon startup if binding the loopback WS port(s) fails.
    pub loopback_ws_strict: bool,
    /// Hard upgrade + Flight-1 read deadline in milliseconds (default `2000ms`).
    pub loopback_ws_handshake_timeout_ms: u64,
    /// Explicitly allow loopback `http://127.0.0.1:<port>` / `http://[::1]:<port>` coordinator
    /// origins in `mesh.relay.set` / `<home>/mesh/infra.json` (strictly `false` in production!).
    pub allow_loopback_relay_http: bool,
    pub direnv_mode: DirenvMode,
    pub model: Option<Arc<dyn ModelClient>>,
    pub gemini_client: Option<Arc<GeminiClient>>,
    pub openai_client: Option<Arc<OpenAiClient>>,
    pub workspace: Option<Arc<dyn WorkspaceBackend>>,
    pub mcp: Option<Arc<dyn McpClient>>,
    pub process: Option<Arc<dyn ProcessRunner>>,
    pub os_process: Option<Arc<OsProcessRunner>>,
    pub clock: Option<Arc<dyn Clock>>,
    pub rng: Option<Arc<dyn RngSource>>,
    pub fs: Option<Arc<dyn WorkspaceFs>>,
}

impl fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("home_dir", &self.home_dir)
            .field("socket_path", &self.socket_path)
            .field("lock_path", &self.lock_path)
            .field("sessions_dir", &self.sessions_dir)
            .field("swarms_dir", &self.swarms_dir)
            .field("logs_dir", &self.logs_dir)
            .field("scheduler_path", &self.scheduler_path)
            .field("global_config_dir", &self.global_config_dir)
            .field("default_model", &self.default_model)
            .field("default_model_explicit", &self.default_model_explicit)
            .field("event_ring_capacity", &self.event_ring_capacity)
            .field("scheduler_tick_ms", &self.scheduler_tick_ms)
            .field(
                "transient_retry_base_backoff_ms",
                &self.transient_retry_base_backoff_ms,
            )
            .field("stream_watchdog_config", &self.stream_watchdog_config)
            .field("max_file_upload_bytes", &self.max_file_upload_bytes)
            .field("max_transfer_bytes", &self.max_transfer_bytes)
            .field("max_concurrent_transfers", &self.max_concurrent_transfers)
            .field("transfer_idle_timeout_ms", &self.transfer_idle_timeout_ms)
            .field(
                "auto_compact_prompt_tokens",
                &self.auto_compact_prompt_tokens,
            )
            .field("auto_compact_keep_recent", &self.auto_compact_keep_recent)
            .field("enable_iroh_listener", &self.enable_iroh_listener)
            .field(
                "enable_iroh_inbound_supervisor",
                &self.enable_iroh_inbound_supervisor,
            )
            .field("enable_auto_reflection", &self.enable_auto_reflection)
            .field("iroh_relay_config", &self.iroh_relay_config)
            .field("iroh_bind_port", &self.iroh_bind_port)
            .field("iroh_bind_port_strict", &self.iroh_bind_port_strict)
            .field("enable_loopback_ws", &self.enable_loopback_ws)
            .field("loopback_ws_port", &self.loopback_ws_port)
            .field("loopback_ws_strict", &self.loopback_ws_strict)
            .field(
                "loopback_ws_handshake_timeout_ms",
                &self.loopback_ws_handshake_timeout_ms,
            )
            .field("allow_loopback_relay_http", &self.allow_loopback_relay_http)
            .field("direnv_mode", &self.direnv_mode)
            .finish_non_exhaustive()
    }
}

impl DaemonConfig {
    /// Resolve default per-user paths under `~/.epsilon` and `~/.config/epsilon` (`[D36]`).
    pub fn default_paths() -> Self {
        let user_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let mut cfg = Self::for_home_dir(user_home.join(".epsilon"));
        cfg.global_config_dir = user_home.join(".config").join("epsilon");
        cfg
    }

    /// Build a self-contained daemon configuration rooted inside `home_dir` (ideal for tests
    /// or isolated VM instances).
    pub fn for_home_dir(home_dir: impl Into<PathBuf>) -> Self {
        let home_dir = home_dir.into();
        let socket_path = home_dir.join("daemon.sock");
        let lock_path = home_dir.join("daemon.pid");
        let sessions_dir = home_dir.join("sessions");
        let swarms_dir = home_dir.join("swarms");
        let logs_dir = home_dir.join("logs");
        let scheduler_path = home_dir.join("scheduler.json");
        let global_config_dir = home_dir.join("config");
        Self {
            home_dir,
            socket_path,
            lock_path,
            sessions_dir,
            swarms_dir,
            logs_dir,
            scheduler_path,
            global_config_dir,
            default_model: ModelConfig::new(DEFAULT_MODEL_NAME),
            default_model_explicit: false,
            event_ring_capacity: DEFAULT_EVENT_RING_CAPACITY,
            scheduler_tick_ms: DEFAULT_SCHEDULER_TICK_MS,
            transient_retry_base_backoff_ms: DEFAULT_TRANSIENT_RETRY_BASE_BACKOFF_MS,
            stream_watchdog_config: StreamWatchdogConfig::from_env_lookup(|k| {
                std::env::var(k).ok()
            }),
            stream_watchdog_config_explicit: false,
            max_file_upload_bytes: MAX_GEMINI_FILE_UPLOAD_BYTES,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            max_concurrent_transfers: MAX_CONCURRENT_TRANSFERS,
            transfer_idle_timeout_ms: DEFAULT_TRANSFER_IDLE_TIMEOUT_MS,
            auto_compact_prompt_tokens: Some(DEFAULT_AUTO_COMPACT_PROMPT_TOKENS),
            auto_compact_keep_recent: DEFAULT_AUTO_COMPACT_KEEP_RECENT,
            enable_iroh_listener: false,
            enable_iroh_inbound_supervisor: true,
            enable_auto_reflection: false,
            iroh_relay_config: RelayConfig::DisabledLocalOnly,
            iroh_bind_port: None,
            iroh_bind_port_strict: false,
            enable_loopback_ws: false,
            loopback_ws_port: None,
            loopback_ws_strict: false,
            loopback_ws_handshake_timeout_ms: DEFAULT_LOOPBACK_WS_HANDSHAKE_TIMEOUT_MS,
            allow_loopback_relay_http: false,
            direnv_mode: DirenvMode::Auto,
            model: None,
            gemini_client: None,
            openai_client: None,
            workspace: None,
            mcp: None,
            process: None,
            os_process: None,
            clock: None,
            rng: None,
            fs: None,
        }
    }

    /// Return the daemon's primary state directory (`home_dir`).
    pub fn state_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn with_socket_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.socket_path = path.into();
        self
    }

    pub fn with_global_config_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.global_config_dir = path.into();
        self
    }

    pub fn with_default_model(mut self, model: ModelConfig) -> Self {
        self.default_model = model;
        self.default_model_explicit = true;
        self
    }

    pub fn with_event_ring_capacity(mut self, capacity: usize) -> Self {
        self.event_ring_capacity = capacity;
        self
    }

    pub fn with_scheduler_tick_ms(mut self, tick_ms: u64) -> Self {
        self.scheduler_tick_ms = tick_ms;
        self
    }

    pub fn with_transient_retry_base_backoff_ms(mut self, backoff_ms: u64) -> Self {
        self.transient_retry_base_backoff_ms = backoff_ms;
        self
    }

    pub fn with_stream_watchdog_config(mut self, config: StreamWatchdogConfig) -> Self {
        self.stream_watchdog_config = config;
        self.stream_watchdog_config_explicit = true;
        self
    }

    pub fn with_auto_compact_prompt_tokens(mut self, threshold: Option<u64>) -> Self {
        self.auto_compact_prompt_tokens = threshold;
        self
    }

    pub fn with_auto_compact_keep_recent(mut self, keep_recent: usize) -> Self {
        self.auto_compact_keep_recent = keep_recent;
        self
    }

    pub fn with_enable_iroh_listener(mut self, enabled: bool) -> Self {
        self.enable_iroh_listener = enabled;
        self
    }

    pub fn with_enable_iroh_inbound_supervisor(mut self, enabled: bool) -> Self {
        self.enable_iroh_inbound_supervisor = enabled;
        self
    }

    pub fn with_enable_auto_reflection(mut self, enabled: bool) -> Self {
        self.enable_auto_reflection = enabled;
        self
    }

    pub fn with_iroh_relay_config(mut self, relay: RelayConfig) -> Self {
        self.iroh_relay_config = relay;
        self
    }

    pub fn with_iroh_bind_port(mut self, port: Option<u16>, strict: bool) -> Self {
        self.iroh_bind_port = port;
        self.iroh_bind_port_strict = strict;
        self
    }

    pub fn with_enable_loopback_ws(mut self, enabled: bool) -> Self {
        self.enable_loopback_ws = enabled;
        self
    }

    pub fn with_loopback_ws_port(mut self, port: Option<u16>, strict: bool) -> Self {
        self.loopback_ws_port = port;
        self.loopback_ws_strict = strict;
        self
    }

    pub fn with_loopback_ws_handshake_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.loopback_ws_handshake_timeout_ms = timeout_ms;
        self
    }

    pub fn with_allow_loopback_relay_http(mut self, allow: bool) -> Self {
        self.allow_loopback_relay_http = allow;
        self
    }

    pub fn with_direnv_mode(mut self, mode: DirenvMode) -> Self {
        self.direnv_mode = mode;
        self
    }

    pub fn with_model(mut self, model: Arc<dyn ModelClient>) -> Self {
        self.model = Some(model);
        self
    }

    pub fn with_gemini_client(mut self, client: Arc<GeminiClient>) -> Self {
        self.gemini_client = Some(client);
        self
    }

    pub fn with_openai_client(mut self, client: Arc<OpenAiClient>) -> Self {
        self.openai_client = Some(client);
        self
    }

    pub fn with_max_file_upload_bytes(mut self, max_bytes: usize) -> Self {
        self.max_file_upload_bytes = max_bytes;
        self
    }

    pub fn with_max_transfer_bytes(mut self, max_bytes: u64) -> Self {
        self.max_transfer_bytes = max_bytes;
        self
    }

    pub fn with_max_concurrent_transfers(mut self, max_concurrent: usize) -> Self {
        self.max_concurrent_transfers = max_concurrent;
        self
    }

    pub fn with_transfer_idle_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.transfer_idle_timeout_ms = timeout_ms;
        self
    }

    pub fn with_workspace(mut self, workspace: Arc<dyn WorkspaceBackend>) -> Self {
        self.workspace = Some(workspace);
        self
    }

    pub fn with_mcp(mut self, mcp: Arc<dyn McpClient>) -> Self {
        self.mcp = Some(mcp);
        self
    }

    pub fn with_process(mut self, process: Arc<dyn ProcessRunner>) -> Self {
        self.process = Some(process);
        self
    }

    pub fn with_os_process(mut self, runner: Arc<OsProcessRunner>) -> Self {
        self.os_process = Some(runner);
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn with_rng(mut self, rng: Arc<dyn RngSource>) -> Self {
        self.rng = Some(rng);
        self
    }

    pub fn with_fs(mut self, fs: Arc<dyn WorkspaceFs>) -> Self {
        self.fs = Some(fs);
        self
    }

    /// Validate daemon configuration fail-closed (`PR-08`).
    pub fn validate(&self) -> CoreResult<()> {
        if self.home_dir.as_os_str().is_empty() {
            return Err(CoreError::InvalidState(
                "daemon home_dir must not be empty".to_owned(),
            ));
        }
        if self.socket_path.as_os_str().is_empty() {
            return Err(CoreError::InvalidState(
                "daemon socket_path must not be empty".to_owned(),
            ));
        }
        if self.default_model.model.trim().is_empty() {
            return Err(CoreError::InvalidState(
                "daemon default_model must not be empty".to_owned(),
            ));
        }
        if self.event_ring_capacity == 0 {
            return Err(CoreError::InvalidState(
                "daemon event_ring_capacity must be >= 1".to_owned(),
            ));
        }
        if self.scheduler_tick_ms == 0 {
            return Err(CoreError::InvalidState(
                "daemon scheduler_tick_ms must be >= 1".to_owned(),
            ));
        }
        if self.max_file_upload_bytes == 0 {
            return Err(CoreError::InvalidState(
                "daemon max_file_upload_bytes must be >= 1".to_owned(),
            ));
        }
        if self.max_transfer_bytes == 0 {
            return Err(CoreError::InvalidState(
                "daemon max_transfer_bytes must be >= 1".to_owned(),
            ));
        }
        if self.max_concurrent_transfers == 0 {
            return Err(CoreError::InvalidState(
                "daemon max_concurrent_transfers must be >= 1".to_owned(),
            ));
        }
        if self.transfer_idle_timeout_ms == 0 {
            return Err(CoreError::InvalidState(
                "daemon transfer_idle_timeout_ms must be >= 1".to_owned(),
            ));
        }
        if self.iroh_bind_port == Some(0) {
            return Err(CoreError::InvalidState(
                "daemon iroh_bind_port must be in 1..=65535 (0 is not allowed)".to_owned(),
            ));
        }
        if self.loopback_ws_handshake_timeout_ms == 0 {
            return Err(CoreError::InvalidState(
                "daemon loopback_ws_handshake_timeout_ms must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}
