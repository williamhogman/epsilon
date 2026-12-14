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

use std::sync::Arc;

use epsilon_proto::RpcError;
use serde_json::Value;

use crate::state::DaemonState;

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
    LayerNamespaceAlias {
        legacy: "bus.rendezvous.poll",
        canonical: "mesh.rendezvous.poll",
        layer: ArchitectureLayer::MeshTransport,
    },
    // Layer 2: Execution / Provider-Agnostic Model Assets (`gemini.*` -> `models.*`)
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
];

/// Resolve a legacy backwards-compatible RPC shim (`bus.*`, `gemini.cache.*`, `gemini.file.*`)
/// to its canonical five-layer RPC method name (`[D74]`, ADR 0020).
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

    /// **Layer 1 (Mesh & Transport)** — Poll and decrypt ordered zero-knowledge rendezvous
    /// envelopes after an optional sequence cursor.
    ///
    /// Retained for low-level transport interop while background inbound framing automates
    /// higher-layer sync (`[D74]`, ADR 0020). Backwards-compatible shim: `bus.rendezvous.poll`
    /// (`PR-02`).
    pub(crate) async fn rpc_mesh_rendezvous_poll(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_bus_rendezvous_poll(params).await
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
                    );
                    assert!(
                        entry.canonical.starts_with("models.cache.")
                            || entry.canonical.starts_with("models.files.")
                    );
                }
                other => panic!("unexpected layer in alias table: {other:?}"),
            }
        }

        assert_eq!(LAYER_NAMESPACE_MAP.len(), 16);
        assert_eq!(canonical_rpc_alias("inbox.list"), None);
        assert_eq!(rpc_architecture_layer("unknown.method"), None);
    }
}
