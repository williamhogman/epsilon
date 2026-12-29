//! Pluggable fail-closed stream authorization seam ([`StreamAuthorizer`]) and built-in
//! Personal Mesh node-certificate authorizer ([`MeshControlAuthorizer`]).
//!
//! Decouples `iroh` QUIC transport, connection pooling, RPC stream multiplexing, and live
//! cascading revocation from domain-specific scope policies.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, RwLock as StdRwLock};

use mesh_crypto::{
    AuthorizedNode, CryptoError as BusError, CryptoResult as BusResult, Ed25519Verifier,
    MeshNodeAuthorizer, default_validate_scope,
};
use mesh_wire::{PeerId, SignedNodeCert};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::alpn::ActiveAlpnKind;

/// Snapshot of an active QUIC connection's authentication & revocation metadata tracked by
/// [`crate::IrohBusTransport`] for live revocation sweeps (`SEC-07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveConnAuthSnapshot {
    pub peer_id: PeerId,
    pub alpn_kind: ActiveAlpnKind,
    pub primary_cert_id: Option<String>,
    pub enrolled_by_cert_id: Option<String>,
    pub enrolled_by_peer_id: Option<PeerId>,
    pub expires_at_ms: Option<u64>,
    pub scoped_certs: BTreeSet<(String, String)>,
}

impl ActiveConnAuthSnapshot {
    /// Return `true` iff this connection has not yet completed any stream authentication.
    pub fn is_unauthenticated(&self) -> bool {
        self.primary_cert_id.is_none() && self.scoped_certs.is_empty()
    }

    /// Return `true` iff this connection matches a revoked primary/mesh certificate ID
    /// (including depth-1 delegated children or in-flight unauthenticated connections).
    pub fn matches_primary_cert(&self, revoked_cert_id: &str) -> bool {
        self.primary_cert_id.as_deref() == Some(revoked_cert_id)
            || self.enrolled_by_cert_id.as_deref() == Some(revoked_cert_id)
            || self.is_unauthenticated()
    }

    /// Return `true` iff this connection matches a revoked peer ID (including depth-1
    /// delegated children enrolled by that peer, or in-flight unauthenticated connections).
    pub fn matches_primary_peer(&self, revoked_peer: &PeerId) -> bool {
        &self.peer_id == revoked_peer
            || self.enrolled_by_peer_id.as_ref() == Some(revoked_peer)
            || self.is_unauthenticated()
    }

    /// Return `true` iff this connection matches any entry in `(revoked_certs, revoked_peers)`
    /// (or is still unauthenticated).
    pub fn matches_primary_revocations(
        &self,
        revoked_certs: &BTreeSet<String>,
        revoked_peers: &BTreeSet<PeerId>,
    ) -> bool {
        if self.is_unauthenticated() {
            return true;
        }
        if revoked_peers.contains(&self.peer_id) {
            return true;
        }
        if self
            .enrolled_by_peer_id
            .as_ref()
            .is_some_and(|p| revoked_peers.contains(p))
        {
            return true;
        }
        if self
            .primary_cert_id
            .as_deref()
            .is_some_and(|c| revoked_certs.contains(c))
        {
            return true;
        }
        if self
            .enrolled_by_cert_id
            .as_deref()
            .is_some_and(|c| revoked_certs.contains(c))
        {
            return true;
        }
        false
    }

    /// Return `true` iff this connection serves the primary/mesh scope (RPC, primary-cert bus,
    /// or unauthenticated/non-scoped bus).
    pub fn matches_primary_scope(&self) -> bool {
        self.alpn_kind == ActiveAlpnKind::Rpc
            || self.primary_cert_id.is_some()
            || self.scoped_certs.is_empty()
    }

    /// Return `true` iff this connection holds a scoped certificate matching `revoked_cert_id`
    /// (or is still unauthenticated).
    pub fn matches_scoped_cert(&self, revoked_cert_id: &str) -> bool {
        self.is_unauthenticated()
            || self
                .scoped_certs
                .iter()
                .any(|(_, cid)| cid == revoked_cert_id)
    }

    /// Return `true` iff this connection holds any scoped certificate under `scope_id`
    /// whose cert ID appears in `revoked_certs` (or is still unauthenticated).
    pub fn matches_scope_revocations(
        &self,
        scope_id: &str,
        revoked_certs: &BTreeSet<String>,
    ) -> bool {
        if self.is_unauthenticated() {
            return true;
        }
        self.scoped_certs
            .iter()
            .any(|(sid, cid)| sid == scope_id && revoked_certs.contains(cid))
    }

    /// Return `true` iff this connection holds any certificate under `scope_id` (or is
    /// unauthenticated).
    pub fn matches_scope_id(&self, scope_id: &str) -> bool {
        self.is_unauthenticated() || self.scoped_certs.iter().any(|(sid, _)| sid == scope_id)
    }
}

/// Authentication & revocation metadata extracted from a verified peer handshake and stored
/// in the transport's active connection registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnAuthMeta {
    pub primary_cert_id: Option<String>,
    pub enrolled_by_cert_id: Option<String>,
    pub enrolled_by_peer_id: Option<PeerId>,
    pub scoped_cert: Option<(String, String)>,
    pub expires_at_ms: u64,
}

impl ConnAuthMeta {
    /// Construct primary/node-level connection auth metadata from a verified [`AuthorizedNode`].
    pub fn from_authorized_node<Scope>(node: &AuthorizedNode<Scope>) -> Self {
        Self {
            primary_cert_id: Some(node.cert_id.clone()),
            enrolled_by_cert_id: node.enrolled_by_cert_id.clone(),
            enrolled_by_peer_id: node.enrolled_by_peer_id.clone(),
            scoped_cert: None,
            expires_at_ms: node.expires_at_ms,
        }
    }

    /// Construct scoped connection auth metadata (e.g., per-swarm join certificate).
    pub fn from_scoped_cert(
        scope_id: impl Into<String>,
        cert_id: impl Into<String>,
        expires_at_ms: u64,
    ) -> Self {
        Self {
            primary_cert_id: None,
            enrolled_by_cert_id: None,
            enrolled_by_peer_id: None,
            scoped_cert: Some((scope_id.into(), cert_id.into())),
            expires_at_ms,
        }
    }
}

/// Result of authorizing an inbound bus stream handshake.
pub struct InboundBusAuth<Scope, CertScope = String> {
    /// Logical scope authorized on this stream (passed to [`StreamAuthorizer::validate_scope_alpn`]).
    pub scope: Scope,
    /// Live mTLS-verified node principal when authenticated with a [`SignedNodeCert`].
    pub auth_node: Option<AuthorizedNode<CertScope>>,
    /// Connection revocation tracking metadata recorded in the active connection registry.
    pub conn_auth: ConnAuthMeta,
    /// Flattened JSON fields embedded inside `ServerHello::Accepted` for mutual authentication.
    pub server_auth_fields: Map<String, Value>,
}

/// Pluggable fail-closed stream authorization seam for [`crate::IrohBusTransport`].
///
/// Implementations bind all certificate verification strictly to the QUIC TLS-authenticated
/// `remote_peer_id` (`conn.remote_id()`) and enforce live revocation checks.
pub trait StreamAuthorizer: Send + Sync + 'static {
    /// Logical stream scope identifier (e.g. `()` for [`MeshControlAuthorizer`]).
    type Scope: Clone + fmt::Debug + Send + Sync + 'static;

    /// Certificate project/resource scope type inside [`SignedNodeCert<Self::CertScope>`]
    /// and [`AuthorizedNode<Self::CertScope>`].
    type CertScope: Clone
        + fmt::Debug
        + PartialEq
        + Eq
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + 'static;

    /// Return `true` iff at least one fail-closed authorizer is configured (enforced when
    /// relay networking is enabled).
    fn has_authorizer(&self) -> bool;

    /// Return `true` iff `peer_id` is currently revoked.
    fn is_peer_revoked(&self, peer_id: &PeerId) -> bool;

    /// Authorize an inbound bus stream handshake's flattened `ClientHello` auth fields
    /// bound to TLS-authenticated `remote_peer_id`.
    fn authorize_inbound_bus(
        &self,
        client_auth_fields: &Map<String, Value>,
        remote_peer_id: &PeerId,
        now_ms: u64,
    ) -> Result<InboundBusAuth<Self::Scope, Self::CertScope>, String>;

    /// Validate that `app_alpn` is allowed on a stream authorized under `scope`.
    fn validate_scope_alpn(&self, scope: &Self::Scope, app_alpn: &str) -> BusResult<()>;

    /// Infer the default outbound stream scope for `app_alpn` when using unscoped
    /// `BusTransport::send_frame`.
    fn default_scope_for_alpn(&self, app_alpn: &str) -> BusResult<Option<Self::Scope>>;

    /// Prepare flattened `ClientHello` auth fields for an outbound bus stream under `scope`.
    fn prepare_outbound_bus_hello(
        &self,
        scope: Option<&Self::Scope>,
    ) -> BusResult<Map<String, Value>>;

    /// Verify the remote server's flattened `ServerHello::Accepted` auth fields bound to
    /// TLS-authenticated `remote_peer_id` and `scope`.
    fn verify_outbound_bus_server(
        &self,
        remote_peer_id: &PeerId,
        scope: Option<&Self::Scope>,
        server_auth_fields: &Map<String, Value>,
        now_ms: u64,
    ) -> BusResult<ConnAuthMeta>;

    /// Return the local peer's [`SignedNodeCert`] presented during `/rpc` mutual handshakes.
    fn local_rpc_node_cert(&self) -> BusResult<Option<SignedNodeCert<Self::CertScope>>>;

    /// Authorize a remote peer's [`SignedNodeCert`] during an inbound or outbound `/rpc`
    /// mutual handshake, bound strictly to TLS-authenticated `remote_peer_id`.
    ///
    /// Returns `Err((rejection_code, reason))` where `rejection_code` is `"revoked"` or
    /// `"unauthorized"`.
    fn authorize_rpc_peer(
        &self,
        cert: &SignedNodeCert<Self::CertScope>,
        remote_peer_id: &PeerId,
        now_ms: u64,
    ) -> Result<AuthorizedNode<Self::CertScope>, (&'static str, String)>;

    /// Post-registration TOCTOU check verifying that `conn_auth` for `remote_peer_id` has not
    /// been revoked or expired concurrently with handshake completion.
    fn is_conn_auth_still_valid(
        &self,
        remote_peer_id: &PeerId,
        conn_auth: &ConnAuthMeta,
        now_ms: u64,
    ) -> bool;
}

type ScopeValidatorFn<Scope> = Arc<dyn Fn(&Scope) -> Result<(), String> + Send + Sync>;

#[derive(Debug, Clone)]
struct MeshControlState<Scope> {
    authorizer: Option<MeshNodeAuthorizer<Scope>>,
    local_node_cert: Option<SignedNodeCert<Scope>>,
}

impl<Scope> Default for MeshControlState<Scope> {
    fn default() -> Self {
        Self {
            authorizer: None,
            local_node_cert: None,
        }
    }
}

/// Built-in Personal Mesh depth-0 / depth-1 CA mutual-TLS [`StreamAuthorizer`] wrapping
/// [`mesh_crypto::MeshNodeAuthorizer<Scope>`].
///
/// Gives external `iroh-mesh-bus` consumers out-of-the-box delegated Ed25519 CA mutual TLS
/// over `iroh` with live cascading revocation and zero Epsilon domain types.
pub struct MeshControlAuthorizer<Scope = String> {
    state: StdRwLock<MeshControlState<Scope>>,
    scope_validator: ScopeValidatorFn<Scope>,
}

impl<Scope: fmt::Debug> fmt::Debug for MeshControlAuthorizer<Scope> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.read().ok();
        f.debug_struct("MeshControlAuthorizer")
            .field(
                "has_authorizer",
                &guard.as_ref().is_some_and(|g| g.authorizer.is_some()),
            )
            .field(
                "has_local_node_cert",
                &guard.as_ref().is_some_and(|g| g.local_node_cert.is_some()),
            )
            .finish()
    }
}

impl<Scope: AsRef<str> + Send + Sync + 'static> Default for MeshControlAuthorizer<Scope> {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl<Scope: AsRef<str> + Send + Sync + 'static> MeshControlAuthorizer<Scope> {
    /// Construct an empty fail-closed [`MeshControlAuthorizer`] with no CA or local cert yet.
    pub fn new_empty() -> Self {
        Self {
            state: StdRwLock::new(MeshControlState::default()),
            scope_validator: Arc::new(|scope: &Scope| default_validate_scope(scope.as_ref())),
        }
    }

    /// Construct a [`MeshControlAuthorizer`] configured with `authorizer` and optional
    /// `local_node_cert`.
    pub fn new(
        authorizer: MeshNodeAuthorizer<Scope>,
        local_node_cert: Option<SignedNodeCert<Scope>>,
    ) -> Self {
        Self {
            state: StdRwLock::new(MeshControlState {
                authorizer: Some(authorizer),
                local_node_cert,
            }),
            scope_validator: Arc::new(|scope: &Scope| default_validate_scope(scope.as_ref())),
        }
    }
}

impl<Scope: Clone + fmt::Debug + PartialEq + Eq + Send + Sync + 'static>
    MeshControlAuthorizer<Scope>
{
    /// Attach a custom scope syntax validator enforced on every verified certificate.
    pub fn with_scope_validator(
        mut self,
        validator: impl Fn(&Scope) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        self.scope_validator = Arc::new(validator);
        self
    }

    /// Set or replace the live [`MeshNodeAuthorizer`]. Returns `true` iff the authorizer changed.
    pub fn set_mesh_authorizer(&self, authz: Option<MeshNodeAuthorizer<Scope>>) -> BusResult<bool> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let changed = guard.authorizer.as_ref() != authz.as_ref();
        guard.authorizer = authz;
        Ok(changed)
    }

    /// Replace the local peer's presented [`SignedNodeCert`].
    pub fn update_local_node_cert(&self, cert: Option<SignedNodeCert<Scope>>) -> BusResult<()> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.local_node_cert = cert;
        Ok(())
    }

    /// Revoke a certificate ID on the live [`MeshNodeAuthorizer`].
    pub fn revoke_cert(&self, cert_id: impl Into<String>) -> BusResult<()> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let Some(ref mut authz) = guard.authorizer else {
            return Err(BusError::InvalidState(
                "cannot revoke mesh cert: no MeshNodeAuthorizer configured".to_owned(),
            ));
        };
        authz.revoke_cert(cert_id);
        Ok(())
    }

    /// Revoke a peer ID on the live [`MeshNodeAuthorizer`].
    pub fn revoke_peer(&self, peer_id: PeerId) -> BusResult<()> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let Some(ref mut authz) = guard.authorizer else {
            return Err(BusError::InvalidState(
                "cannot revoke mesh peer: no MeshNodeAuthorizer configured".to_owned(),
            ));
        };
        authz.revoke_peer(peer_id);
        Ok(())
    }

    /// Sync sets of revoked certificate IDs and revoked peer IDs into the live
    /// [`MeshNodeAuthorizer`]. Returns `true` iff any new revocation was added.
    pub fn sync_revocations(
        &self,
        revoked_cert_ids: &BTreeSet<String>,
        revoked_peers: &BTreeSet<PeerId>,
    ) -> BusResult<bool> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let Some(ref mut authz) = guard.authorizer else {
            return Err(BusError::InvalidState(
                "cannot sync mesh revocations: no MeshNodeAuthorizer configured".to_owned(),
            ));
        };
        let before_certs = authz.revoked_cert_ids().len();
        let before_peers = authz.revoked_peers().len();
        authz.revoke_certs(revoked_cert_ids.iter().cloned());
        authz.revoke_peers(revoked_peers.iter().cloned());
        Ok(authz.revoked_cert_ids().len() != before_certs
            || authz.revoked_peers().len() != before_peers)
    }
}

/// Extract an optional typed field from flattened handshake JSON fields, treating JSON `null`
/// identically to an omitted field.
pub fn extract_optional_auth_field<T: DeserializeOwned>(
    fields: &Map<String, Value>,
    key: &str,
) -> Result<Option<T>, String> {
    match fields.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|err| format!("invalid handshake field '{key}': {err}")),
    }
}

impl<Scope> StreamAuthorizer for MeshControlAuthorizer<Scope>
where
    Scope: Clone
        + fmt::Debug
        + PartialEq
        + Eq
        + AsRef<str>
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + 'static,
{
    type Scope = ();
    type CertScope = Scope;

    fn has_authorizer(&self) -> bool {
        self.state
            .read()
            .map(|g| g.authorizer.is_some())
            .unwrap_or(false)
    }

    fn is_peer_revoked(&self, peer_id: &PeerId) -> bool {
        self.state
            .read()
            .ok()
            .and_then(|g| g.authorizer.as_ref().map(|a| a.is_peer_revoked(peer_id)))
            .unwrap_or(false)
    }

    fn authorize_inbound_bus(
        &self,
        client_auth_fields: &Map<String, Value>,
        remote_peer_id: &PeerId,
        now_ms: u64,
    ) -> Result<InboundBusAuth<Self::Scope, Self::CertScope>, String> {
        // Validate optional scope tag if present.
        if let Some(scope_val) = client_auth_fields.get("scope")
            && !scope_val.is_null()
        {
            let kind = scope_val
                .as_object()
                .and_then(|obj| obj.get("kind"))
                .and_then(Value::as_str);
            if kind != Some("mesh_control") {
                return Err(format!(
                    "unsupported stream scope '{scope_val}' for MeshControlAuthorizer"
                ));
            }
        }
        if client_auth_fields
            .get("join_cert")
            .is_some_and(|v| !v.is_null())
        {
            return Err("mesh_control stream handshake must not include a join_cert".to_owned());
        }
        let Some(node_cert) =
            extract_optional_auth_field::<SignedNodeCert<Scope>>(client_auth_fields, "node_cert")?
        else {
            return Err("missing node certificate in mesh_control stream handshake".to_owned());
        };

        let guard = self
            .state
            .read()
            .map_err(|_| "authorizer lock poisoned".to_owned())?;
        let Some(ref authz) = guard.authorizer else {
            return Err("peer authorizer is not configured (fail-closed)".to_owned());
        };
        let auth_node = authz
            .authorize_with_scope_validator(
                &node_cert,
                remote_peer_id,
                now_ms,
                &Ed25519Verifier,
                |scope| (self.scope_validator)(scope),
            )
            .map_err(|err| err.to_string())?;

        let mut server_auth_fields = Map::new();
        if let Some(ref local_cert) = guard.local_node_cert {
            let val = serde_json::to_value(local_cert)
                .map_err(|err| format!("failed to serialize local node_cert: {err}"))?;
            server_auth_fields.insert("node_cert".to_owned(), val);
        }

        let conn_auth = ConnAuthMeta::from_authorized_node(&auth_node);
        Ok(InboundBusAuth {
            scope: (),
            auth_node: Some(auth_node),
            conn_auth,
            server_auth_fields,
        })
    }

    fn validate_scope_alpn(&self, _scope: &Self::Scope, _app_alpn: &str) -> BusResult<()> {
        Ok(())
    }

    fn default_scope_for_alpn(&self, _app_alpn: &str) -> BusResult<Option<Self::Scope>> {
        let guard = self
            .state
            .read()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        if guard.local_node_cert.is_some() || guard.authorizer.is_some() {
            Ok(Some(()))
        } else {
            Ok(None)
        }
    }

    fn prepare_outbound_bus_hello(
        &self,
        scope: Option<&Self::Scope>,
    ) -> BusResult<Map<String, Value>> {
        let guard = self
            .state
            .read()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let mut fields = Map::new();
        if scope.is_some() {
            fields.insert("scope".to_owned(), json!({ "kind": "mesh_control" }));
            if let Some(ref cert) = guard.local_node_cert {
                let val = serde_json::to_value(cert).map_err(|err| {
                    BusError::InvalidEntry(format!("failed to serialize local node_cert: {err}"))
                })?;
                fields.insert("node_cert".to_owned(), val);
            }
        }
        Ok(fields)
    }

    fn verify_outbound_bus_server(
        &self,
        remote_peer_id: &PeerId,
        scope: Option<&Self::Scope>,
        server_auth_fields: &Map<String, Value>,
        now_ms: u64,
    ) -> BusResult<ConnAuthMeta> {
        let guard = self
            .state
            .read()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let Some(ref authz) = guard.authorizer else {
            return Err(BusError::InvalidState(
                "peer authorizer is not configured (fail-closed)".to_owned(),
            ));
        };
        if scope.is_none() {
            return Err(BusError::InvalidState(format!(
                "cannot mutually authenticate peer '{remote_peer_id}' without an explicit stream scope"
            )));
        }
        if server_auth_fields
            .get("join_cert")
            .is_some_and(|v| !v.is_null())
        {
            return Err(BusError::InvalidState(format!(
                "peer '{remote_peer_id}' sent unexpected join_cert during mesh_control mutual handshake"
            )));
        }
        let server_cert =
            extract_optional_auth_field::<SignedNodeCert<Scope>>(server_auth_fields, "node_cert")
                .map_err(BusError::InvalidEntry)?;
        let Some(cert) = server_cert else {
            return Err(BusError::InvalidState(format!(
                "peer '{remote_peer_id}' omitted node certificate during mesh_control mutual handshake"
            )));
        };
        let auth_node = authz.authorize_with_scope_validator(
            &cert,
            remote_peer_id,
            now_ms,
            &Ed25519Verifier,
            |s| (self.scope_validator)(s),
        )?;
        Ok(ConnAuthMeta::from_authorized_node(&auth_node))
    }

    fn local_rpc_node_cert(&self) -> BusResult<Option<SignedNodeCert<Self::CertScope>>> {
        let guard = self
            .state
            .read()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        Ok(guard.local_node_cert.clone())
    }

    fn authorize_rpc_peer(
        &self,
        cert: &SignedNodeCert<Self::CertScope>,
        remote_peer_id: &PeerId,
        now_ms: u64,
    ) -> Result<AuthorizedNode<Self::CertScope>, (&'static str, String)> {
        let guard = self
            .state
            .read()
            .map_err(|_| ("unauthorized", "authorizer lock poisoned".to_owned()))?;
        let Some(ref authz) = guard.authorizer else {
            return Err((
                "unauthorized",
                "mesh authorizer is not configured (fail-closed)".to_owned(),
            ));
        };
        authz
            .authorize_with_scope_validator(cert, remote_peer_id, now_ms, &Ed25519Verifier, |s| {
                (self.scope_validator)(s)
            })
            .map_err(|err| {
                let code = if authz.is_peer_revoked(remote_peer_id)
                    || matches!(&err, BusError::Unauthorized(msg) if msg.contains("revoked"))
                {
                    "revoked"
                } else {
                    "unauthorized"
                };
                (code, err.to_string())
            })
    }

    fn is_conn_auth_still_valid(
        &self,
        remote_peer_id: &PeerId,
        conn_auth: &ConnAuthMeta,
        now_ms: u64,
    ) -> bool {
        let Ok(guard) = self.state.read() else {
            return false;
        };
        let Some(ref authz) = guard.authorizer else {
            return false;
        };
        if authz.revoked_peers().contains(remote_peer_id) {
            return false;
        }
        if conn_auth
            .primary_cert_id
            .as_deref()
            .is_some_and(|c| authz.revoked_cert_ids().contains(c))
        {
            return false;
        }
        if conn_auth
            .enrolled_by_peer_id
            .as_ref()
            .is_some_and(|p| authz.revoked_peers().contains(p))
        {
            return false;
        }
        if conn_auth
            .enrolled_by_cert_id
            .as_deref()
            .is_some_and(|c| authz.revoked_cert_ids().contains(c))
        {
            return false;
        }
        now_ms < conn_auth.expires_at_ms
    }
}
