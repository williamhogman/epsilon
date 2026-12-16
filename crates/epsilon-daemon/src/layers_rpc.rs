//! Strict five-layer orthogonal RPC namespace consolidation (`[D74]`, `PR-02`, ADR 0020).
//!
//! Enforces downward-only namespace ownership across the five architectural layers:
//! - **Layer 1 (Mesh and Transport)**: canonical `mesh.bus.*`, `mesh.cert.*`, and
//!   `mesh.rendezvous.*` RPCs superseding overlapping legacy `bus.*` methods.
//! - **Layer 2 (Execution)**: provider-agnostic `models.cache.*` and `models.files.*` RPCs
//!   internalizing legacy `gemini.cache.*` and `gemini.file.*` methods behind the execution layer.
//! - **Layer 3 (Coordination)**: structured threaded Board v2 and reactive schedules.
//! - **Layer 4 (Governance)**: receiver-side inbound policy, approvals, and worktree guards.
//! - **Layer 5 (Stateless Views)**: CLI, TUI, WebUI, Mobile, unified `Inbox`, and Diagnostics.
//!
//! All legacy `bus.*` and `gemini.*` RPC shims remain wired with identical request/response
//! schemas for lossless backwards compatibility (`PR-02`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_proto::RpcError;
use serde_json::{Value, json};

use crate::state::{DaemonState, parse_optional_params};

/// Strict downward-only architectural layer in the five-layer model (`[D74]`, ADR 0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArchitectureLayer {
    /// Layer 1: Node identity, CA certificate chains, transport framing, and transfer.
    MeshTransport = 1,
    /// Layer 2: Unified Agents, Projects/Workspaces, model providers/assets, MCP, and budgets.
    Execution = 2,
    /// Layer 3: Structured threaded Board v2 and reactive schedules.
    Coordination = 3,
    /// Layer 4: Receiver-side admission policy, approvals, and `PR-09` dirty-worktree guards.
    Governance = 4,
    /// Layer 5: Stateless views (CLI, TUI, WebUI, Mobile, unified Inbox, Diagnostics).
    StatelessViews = 5,
}

/// Canonical mapping from a legacy backwards-compatible RPC shim to its `[D74]` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerNamespaceAlias {
    /// Legacy backwards-compatible shim method name (`PR-02`).
    pub legacy: &'static str,
    /// Canonical five-layer RPC method name (`[D74]`, ADR 0020).
    pub canonical: &'static str,
    /// Owning layer in the downward-only five-layer architecture.
    pub layer: ArchitectureLayer,
}

/// Complete, authoritative mapping of legacy `bus.*` and `gemini.*` shims to their canonical
/// Layer-1 (`mesh.*`) and Layer-2 (`models.*`) RPC namespaces (`[D74]`, `PR-02`, ADR 0020).
pub const LAYER_NAMESPACE_MAP: &[LayerNamespaceAlias] = &[
    // Layer 1: Mesh and Transport (`bus.*` -> `mesh.*`)
    LayerNamespaceAlias {
        legacy: "bus.id",
        canonical: "mesh.bus.id",
        layer: ArchitectureLayer::MeshTransport,
    },
    LayerNamespaceAlias {
        legacy: "bus.cert.issue",
        canonical: "mesh.cert.issue",
        layer: ArchitectureLayer::MeshTransport,
    },
    LayerNamespaceAlias {
        legacy: "bus.cert.verify",
        canonical: "mesh.cert.verify",
        layer: ArchitectureLayer::MeshTransport,
    },
    LayerNamespaceAlias {
        legacy: "bus.rendezvous.announce",
        canonical: "mesh.rendezvous.announce",
        layer: ArchitectureLayer::MeshTransport,
    },
    LayerNamespaceAlias {
        legacy: "bus.rendezvous.discover",
        canonical: "mesh.rendezvous.discover",
        layer: ArchitectureLayer::MeshTransport,
    },
    LayerNamespaceAlias {
        legacy: "bus.rendezvous.post",
        canonical: "mesh.rendezvous.post",
        layer: ArchitectureLayer::MeshTransport,
    },
    // Layer 2: Execution / Provider-Agnostic Model Assets (`gemini.*` -> `models.*`) & `session.set_tools`
    LayerNamespaceAlias {
        legacy: "gemini.cache.create",
        canonical: "models.cache.create",
        layer: ArchitectureLayer::Execution,
    },
    LayerNamespaceAlias {
        legacy: "gemini.cache.get",
        canonical: "models.cache.get",
        layer: ArchitectureLayer::Execution,
    },
    LayerNamespaceAlias {
        legacy: "gemini.cache.list",
        canonical: "models.cache.list",
        layer: ArchitectureLayer::Execution,
    },
    LayerNamespaceAlias {
        legacy: "gemini.cache.update_ttl",
        canonical: "models.cache.update_ttl",
        layer: ArchitectureLayer::Execution,
    },
    LayerNamespaceAlias {
        legacy: "gemini.cache.delete",
        canonical: "models.cache.delete",
        layer: ArchitectureLayer::Execution,
    },
    LayerNamespaceAlias {
        legacy: "gemini.file.upload",
        canonical: "models.files.upload",
        layer: ArchitectureLayer::Execution,
    },
    LayerNamespaceAlias {
        legacy: "gemini.file.get",
        canonical: "models.files.get",
        layer: ArchitectureLayer::Execution,
    },
    LayerNamespaceAlias {
        legacy: "gemini.file.list",
        canonical: "models.files.list",
        layer: ArchitectureLayer::Execution,
    },
    LayerNamespaceAlias {
        legacy: "gemini.file.delete",
        canonical: "models.files.delete",
        layer: ArchitectureLayer::Execution,
    },
    // Layer 2: Deprecated `session.set_tools` alias folded into `session.set_model` (ADR 0021 OPP-13)
    LayerNamespaceAlias {
        legacy: "session.set_tools",
        canonical: "session.set_model",
        layer: ArchitectureLayer::Execution,
    },
];

/// Unmeasured legacy shim removal cutoff (`AGENTS.md`, ADR 0021 OPP-13).
pub const LEGACY_SHIM_REMOVAL_THRESHOLD: &str = "TBD, measure first";

/// Additional deprecated non-alias RPC shims tracked by [`LegacyShimCounters`] pending CLI
/// retirement (ADR 0021 OPP-08):
/// - `mesh.rendezvous.poll`: retained strictly until Wave 2C removes `epsilon bus rendezvous poll`
///   (`crates/epsilon-cli/src/bus.rs:947`, `crates/epsilon-cli/tests/bus_cli_e2e.rs:1022`).
pub const TRACKED_DEPRECATED_SHIMS: &[&str] = &["mesh.rendezvous.poll"];

const TRACKED_LEGACY_SHIM_COUNT: usize = LAYER_NAMESPACE_MAP.len() + TRACKED_DEPRECATED_SHIMS.len();

/// Lock-free, zero-token `AtomicU64` invocation counters for every legacy RPC shim
/// (`bus.*`, `gemini.*`, `session.set_tools`, and tracked deprecated shims, ADR 0021 OPP-13).
#[derive(Debug)]
pub struct LegacyShimCounters {
    counts: [AtomicU64; TRACKED_LEGACY_SHIM_COUNT],
}

impl Default for LegacyShimCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl LegacyShimCounters {
    pub fn new() -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    fn slot_index(method: &str) -> Option<usize> {
        if let Some(idx) = LAYER_NAMESPACE_MAP
            .iter()
            .position(|entry| entry.legacy == method)
        {
            return Some(idx);
        }
        TRACKED_DEPRECATED_SHIMS
            .iter()
            .position(|&name| name == method)
            .map(|idx| LAYER_NAMESPACE_MAP.len() + idx)
    }

    fn slot_name(idx: usize) -> &'static str {
        if idx < LAYER_NAMESPACE_MAP.len() {
            LAYER_NAMESPACE_MAP[idx].legacy
        } else {
            TRACKED_DEPRECATED_SHIMS[idx - LAYER_NAMESPACE_MAP.len()]
        }
    }

    /// Atomically increment the invocation counter if `method` is a tracked legacy shim.
    ///
    /// Returns `true` iff `method` matched a tracked legacy shim.
    pub fn record(&self, method: &str) -> bool {
        let Some(idx) = Self::slot_index(method) else {
            return false;
        };
        self.counts[idx].fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Return the current invocation count for `method` (`0` if untracked or never called).
    pub fn count(&self, method: &str) -> u64 {
        Self::slot_index(method)
            .map(|idx| self.counts[idx].load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Return a deterministic snapshot of all tracked legacy shim invocation counts (`PR-01`).
    pub fn snapshot(&self) -> BTreeMap<&'static str, u64> {
        let mut out = BTreeMap::new();
        for (idx, counter) in self.counts.iter().enumerate() {
            out.insert(Self::slot_name(idx), counter.load(Ordering::Relaxed));
        }
        out
    }

    /// Render the usage snapshot with the explicit `"TBD, measure first"` removal threshold.
    pub fn to_json(&self) -> Value {
        let snap = self.snapshot();
        let total: u64 = snap
            .values()
            .copied()
            .fold(0u64, |acc, n| acc.saturating_add(n));
        json!({
            "counts": snap,
            "total": total,
            "removal_threshold": LEGACY_SHIM_REMOVAL_THRESHOLD,
        })
    }
}

/// Resolve a legacy backwards-compatible RPC shim (`bus.*`, `gemini.cache.*`, `gemini.file.*`,
/// `session.set_tools`) to its canonical five-layer RPC method name (`[D74]`, ADR 0020, ADR 0021).
///
/// Returns `None` if `method` is already canonical or is not a mapped legacy shim.
pub fn canonical_rpc_alias(method: &str) -> Option<&'static str> {
    LAYER_NAMESPACE_MAP
        .iter()
        .find(|entry| entry.legacy == method)
        .map(|entry| entry.canonical)
}

/// Return the owning [`ArchitectureLayer`] for any method present in [`LAYER_NAMESPACE_MAP`]
/// (accepting either the canonical method name or its legacy backwards-compatible shim).
pub fn rpc_architecture_layer(method: &str) -> Option<ArchitectureLayer> {
    LAYER_NAMESPACE_MAP
        .iter()
        .find(|entry| entry.canonical == method || entry.legacy == method)
        .map(|entry| entry.layer)
}

impl DaemonState {
    // -------------------------------------------------------------------------
    // Layer 1 (Mesh & Transport): Canonical `mesh.bus.*`, `mesh.cert.*`, `mesh.rendezvous.*`
    // -------------------------------------------------------------------------

    /// **Layer 1 (Mesh & Transport)** — Load or atomically generate (`0600`) this daemon's
    /// persistent Ed25519 mesh peer identity.
    ///
    /// Deterministic and fail-closed on symlinked or malformed key files (`PR-08`).
    /// Backwards-compatible shim: `bus.id` (`PR-02`).
    pub(crate) async fn rpc_mesh_bus_id(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_bus_id(params).await
    }

    /// **Layer 1 (Mesh & Transport)** — Issue a time-bounded Ed25519 swarm CA join certificate
    /// scoped to `(swarm_id, project?, peer_id, role)`.
    ///
    /// Fail-closed on invalid slugs, peer IDs, or TTLs outside `1..=MAX_JOIN_CERT_TTL_MS`
    /// (`PR-08`). Backwards-compatible shim: `bus.cert.issue` (`PR-02`).
    pub(crate) async fn rpc_mesh_cert_issue(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_bus_cert_issue(params).await
    }

    /// **Layer 1 (Mesh & Transport)** — Verify a signed swarm join certificate fail-closed
    /// against the swarm CA public key, `transport_peer_id`, `swarm_id`, `project`, and clock.
    ///
    /// Deterministic given daemon clock and CA key (`PR-01`, `PR-08`).
    /// Backwards-compatible shim: `bus.cert.verify` (`PR-02`).
    pub(crate) async fn rpc_mesh_cert_verify(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_bus_cert_verify(params).await
    }

    /// **Layer 1 (Mesh & Transport)** — Sign and publish a peer discovery announcement to a
    /// zero-knowledge hosted rendezvous server.
    ///
    /// Validates `swarm_id` and `ttl_ms` fail-closed before network I/O (`PR-08`).
    /// Backwards-compatible shim: `bus.rendezvous.announce` (`PR-02`).
    pub(crate) async fn rpc_mesh_rendezvous_announce(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_announce(params).await
    }

    /// **Layer 1 (Mesh & Transport)** — Query active, signature-verified peer announcements for
    /// a swarm from a zero-knowledge rendezvous server.
    ///
    /// Evaluates announcement expiry deterministically against the daemon clock (`PR-01`, `PR-08`).
    /// Backwards-compatible shim: `bus.rendezvous.discover` (`PR-02`).
    pub(crate) async fn rpc_mesh_rendezvous_discover(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_discover(params).await
    }

    /// **Layer 1 (Mesh & Transport)** — Encrypt a bounded plaintext payload with a fresh CSPRNG
    /// ChaCha20-Poly1305 nonce and post the envelope to a zero-knowledge rendezvous server.
    ///
    /// Zeroizes key and plaintext buffers on drop and enforces strict payload bounds (`PR-08`).
    /// Backwards-compatible shim: `bus.rendezvous.post` (`PR-02`).
    pub(crate) async fn rpc_mesh_rendezvous_post(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_post(params).await
    }

    /// **Layer 1 (Mesh & Transport)** — Deprecated rendezvous envelope poll shim retained strictly
    /// until Wave 2C retires `epsilon bus rendezvous poll` (`crates/epsilon-cli/src/bus.rs:947`).
    ///
    /// Every invocation is counted by [`LegacyShimCounters`] (ADR 0021 OPP-08, OPP-13).
    pub(crate) async fn rpc_mesh_rendezvous_poll(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_poll(params).await
    }

    /// **Layer 5 (Diagnostics)** — Return the canonical five-layer alias map and live zero-token
    /// [`LegacyShimCounters`] usage snapshot (`ADR 0021`, `OPP-13`).
    pub(crate) async fn rpc_layers_info(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(serde::Deserialize, Default)]
        #[serde(deny_unknown_fields)]
        struct LayersInfoParams {}
        let _: LayersInfoParams = parse_optional_params(params)?;
        let aliases: Vec<Value> = LAYER_NAMESPACE_MAP
            .iter()
            .map(|entry| {
                json!({
                    "legacy": entry.legacy,
                    "canonical": entry.canonical,
                    "layer": entry.layer as u8,
                    "count": self.legacy_shim_counters().count(entry.legacy),
                })
            })
            .collect();
        Ok(json!({
            "aliases": aliases,
            "legacy_shim_usage": self.legacy_shim_counters().to_json(),
            "removal_threshold": LEGACY_SHIM_REMOVAL_THRESHOLD,
        }))
    }

    /// Deterministic internal stepping helper for remote mobile approval envelopes while
    /// `inbox.poll_remote` is retired from public daemon RPC dispatch (ADR 0021 OPP-08).
    #[doc(hidden)]
    pub async fn step_remote_mobile_approvals(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_inbox_poll_remote(params).await
    }

    /// Deterministic internal stepping helper for inbound dispatch frames while
    /// `dispatch.poll` is retired from public daemon RPC dispatch (ADR 0021 OPP-08).
    #[doc(hidden)]
    pub async fn step_inbound_dispatch_rpc(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_dispatch_poll(params).await
    }

    // -------------------------------------------------------------------------
    // Layer 2 (Execution): Canonical `models.cache.*` and `models.files.*`
    // -------------------------------------------------------------------------

    /// **Layer 2 (Execution)** — Create a provider-managed context cache entry for reusable prompt
    /// prefixes.
    ///
    /// Fails closed when no compatible caching provider is configured or parameters are invalid
    /// (`PR-08`). Backwards-compatible shim: `gemini.cache.create` (`PR-02`).
    pub(crate) async fn rpc_models_cache_create(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_create(params).await
    }

    /// **Layer 2 (Execution)** — Fetch metadata for a provider-managed context cache entry.
    ///
    /// Fails closed on unknown/malformed cache identifiers or unconfigured provider (`PR-08`).
    /// Backwards-compatible shim: `gemini.cache.get` (`PR-02`).
    pub(crate) async fn rpc_models_cache_get(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_get(params).await
    }

    /// **Layer 2 (Execution)** — List provider-managed context cache entries.
    ///
    /// Fails closed when no compatible caching provider is configured (`PR-08`).
    /// Backwards-compatible shim: `gemini.cache.list` (`PR-02`).
    pub(crate) async fn rpc_models_cache_list(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_list(params).await
    }

    /// **Layer 2 (Execution)** — Update the expiration TTL of an existing provider-managed context
    /// cache entry.
    ///
    /// Fails closed on invalid cache names/TTL parameters or unconfigured provider (`PR-08`).
    /// Backwards-compatible shim: `gemini.cache.update_ttl` (`PR-02`).
    pub(crate) async fn rpc_models_cache_update_ttl(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_update_ttl(params).await
    }

    /// **Layer 2 (Execution)** — Delete a provider-managed context cache entry.
    ///
    /// Fails closed on invalid cache identifiers or unconfigured provider (`PR-08`).
    /// Backwards-compatible shim: `gemini.cache.delete` (`PR-02`).
    pub(crate) async fn rpc_models_cache_delete(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_cache_delete(params).await
    }

    /// **Layer 2 (Execution)** — Upload a bounded local file into the provider-managed file store.
    ///
    /// Enforces `MAX_GEMINI_FILE_UPLOAD_BYTES` and fails closed on invalid paths or unconfigured
    /// provider (`[D29]`, `PR-08`). Backwards-compatible shim: `gemini.file.upload` (`PR-02`).
    pub(crate) async fn rpc_models_files_upload(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_file_upload(params).await
    }

    /// **Layer 2 (Execution)** — Retrieve metadata for a provider-managed uploaded file.
    ///
    /// Fails closed on invalid file identifiers or unconfigured provider (`PR-08`).
    /// Backwards-compatible shim: `gemini.file.get` (`PR-02`).
    pub(crate) async fn rpc_models_files_get(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_file_get(params).await
    }

    /// **Layer 2 (Execution)** — List files in the provider-managed file store.
    ///
    /// Fails closed when no compatible file-store provider is configured (`PR-08`).
    /// Backwards-compatible shim: `gemini.file.list` (`PR-02`).
    pub(crate) async fn rpc_models_files_list(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_file_list(params).await
    }

    /// **Layer 2 (Execution)** — Delete a file from the provider-managed file store.
    ///
    /// Fails closed on invalid file identifiers or unconfigured provider (`PR-08`).
    /// Backwards-compatible shim: `gemini.file.delete` (`PR-02`).
    pub(crate) async fn rpc_models_files_delete(&self, params: Value) -> Result<Value, RpcError> {
        self.rpc_gemini_file_delete(params).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn layer_namespace_map_is_bijective_and_strictly_layered() {
        let mut legacy_seen = BTreeSet::new();
        let mut canonical_seen = BTreeSet::new();

        for entry in LAYER_NAMESPACE_MAP {
            assert_ne!(
                entry.legacy, entry.canonical,
                "alias must not map a method to itself"
            );
            assert!(
                legacy_seen.insert(entry.legacy),
                "duplicate legacy shim '{}'",
                entry.legacy
            );
            assert!(
                canonical_seen.insert(entry.canonical),
                "duplicate canonical method '{}'",
                entry.canonical
            );
            assert_eq!(canonical_rpc_alias(entry.legacy), Some(entry.canonical));
            assert_eq!(canonical_rpc_alias(entry.canonical), None);
            assert_eq!(rpc_architecture_layer(entry.legacy), Some(entry.layer));
            assert_eq!(rpc_architecture_layer(entry.canonical), Some(entry.layer));

            match entry.layer {
                ArchitectureLayer::MeshTransport => {
                    assert!(entry.legacy.starts_with("bus."));
                    assert!(entry.canonical.starts_with("mesh."));
                }
                ArchitectureLayer::Execution => {
                    assert!(
                        entry.legacy.starts_with("gemini.cache.")
                            || entry.legacy.starts_with("gemini.file.")
                            || entry.legacy == "session.set_tools"
                    );
                    assert!(
                        entry.canonical.starts_with("models.cache.")
                            || entry.canonical.starts_with("models.files.")
                            || entry.canonical == "session.set_model"
                    );
                }
                other => panic!("unexpected layer in alias table: {other:?}"),
            }
        }

        assert_eq!(LAYER_NAMESPACE_MAP.len(), 16);
        assert_eq!(
            canonical_rpc_alias("session.set_tools"),
            Some("session.set_model")
        );
        assert_eq!(canonical_rpc_alias("bus.rendezvous.poll"), None);
        assert_eq!(canonical_rpc_alias("inbox.list"), None);
        assert_eq!(rpc_architecture_layer("unknown.method"), None);
    }

    #[test]
    fn legacy_shim_counters_record_atomically_with_unmeasured_threshold() {
        let counters = LegacyShimCounters::new();
        assert_eq!(counters.count("bus.id"), 0);
        assert_eq!(counters.count("session.set_tools"), 0);
        assert_eq!(counters.count("mesh.rendezvous.poll"), 0);

        assert!(counters.record("bus.id"));
        assert!(counters.record("bus.id"));
        assert!(counters.record("gemini.cache.list"));
        assert!(counters.record("session.set_tools"));
        assert!(counters.record("mesh.rendezvous.poll"));

        // Canonical methods and retired poll RPCs are NOT tracked as legacy shims.
        assert!(!counters.record("mesh.bus.id"));
        assert!(!counters.record("session.set_model"));
        assert!(!counters.record("bus.rendezvous.poll"));
        assert!(!counters.record("mesh.gateway.poll"));
        assert!(!counters.record("dispatch.poll"));
        assert!(!counters.record("inbox.poll_remote"));

        assert_eq!(counters.count("bus.id"), 2);
        assert_eq!(counters.count("gemini.cache.list"), 1);
        assert_eq!(counters.count("session.set_tools"), 1);
        assert_eq!(counters.count("mesh.rendezvous.poll"), 1);
        assert_eq!(counters.count("session.set_model"), 0);

        let val = counters.to_json();
        assert_eq!(val["total"], json!(5));
        assert_eq!(val["removal_threshold"], json!("TBD, measure first"));
        assert_eq!(val["counts"]["bus.id"], json!(2));
        assert_eq!(val["counts"]["session.set_tools"], json!(1));
        assert_eq!(val["counts"]["gemini.cache.list"], json!(1));
        assert_eq!(val["counts"]["mesh.rendezvous.poll"], json!(1));
    }
}
