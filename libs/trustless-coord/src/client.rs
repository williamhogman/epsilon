//! Fail-closed single- and multi-coordinator clients (`CoordClient`, `MultiCoordClient`)
//! supporting `[coordA, coordB]` automatic failover, cross-coordinator anti-equivocation
//! head-hash checks, WebSocket mailbox wakeups, and end-to-end SPAKE2/PIN pairing (ADR 0027).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use http::Method;
use mesh_crypto::{Clock, Ed25519KeyPair, Zeroizing, decode_base64, encode_base64};
use mesh_wire::PeerId;
use rand::RngCore;
use reqwest::StatusCode;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderName, HeaderValue};

use crate::auth::{CoordAuth, build_auth_headers_with_brand};
use crate::brand::CoordBrandConfig;
use crate::config::CoordServerInfo;
use crate::directory::{DirectoryEpochTracker, NodeAnnouncement, blinded_directory_key};
use crate::error::{CoordError, CoordResult};
use crate::http_hardening::{
    COORD_DEFAULT_TIMEOUT, COORD_JSON_MAX_BODY_BYTES, DISCOVERY_MAX_BODY_BYTES, DnsLookupFn,
    SafeDnsResolver, build_hardened_http_client, connect_hardened_ws_tcp,
    is_explicit_loopback_literal_url, read_bounded_response_body, validate_http_target_url,
};
use crate::mailbox::{
    HeadChainVerifier, MailboxHeadsResponse, MailboxPollResponse, MailboxPushResponse,
    SealedMailboxEnvelope, StoredMailboxEnvelope,
};
use crate::pairing::{
    CreatePairSlotRequest, CreatePairSlotResponse, PairConfirmAction, PairIdentityProof, PairRole,
    PairSlotPollResponse, Spake2Host, Spake2Joiner, SubmitPairAttemptRequest,
    SubmitPairAttemptResponse, SubmitPairConfirmRequest, open_pair_confirm_frame_with_domain,
    seal_pair_confirm_frame_with_domain,
};

/// Result of a completed SPAKE2/PIN pairing handshake.
#[derive(Debug, Clone)]
pub struct CompletedPairing {
    pub slot_id: String,
    pub session_key: Zeroizing<[u8; 32]>,
    pub peer_proof: PairIdentityProof,
}

/// Fail-closed HTTP + WebSocket client for a single `trustless-coord` instance.
#[derive(Clone)]
pub struct CoordClient {
    base_url: String,
    allow_loopback: bool,
    default_timeout: Duration,
    dns_override: Option<DnsLookupFn>,
    http: reqwest::Client,
    auth: CoordAuth<String>,
    brand: CoordBrandConfig,
    clock: Arc<dyn Clock>,
}

impl CoordClient {
    pub fn new<Scope: AsRef<str>>(
        base_url: impl Into<String>,
        auth: CoordAuth<Scope>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let allow_loopback = is_explicit_loopback_literal_url(&base_url);
        let http = build_hardened_http_client(COORD_DEFAULT_TIMEOUT, allow_loopback, None)
            .expect("building hardened reqwest client with static defaults must succeed");
        Self {
            base_url,
            allow_loopback,
            default_timeout: COORD_DEFAULT_TIMEOUT,
            dns_override: None,
            http,
            auth: auth.into_string_scope(),
            brand: CoordBrandConfig::EPSILON_DEFAULT,
            clock,
        }
    }

    /// Construct a `CoordClient` with an explicit [`SafeDnsResolver`] and timeout (used by
    /// offline adversarial DNS-rebinding & timeout tests).
    pub fn with_transport<Scope: AsRef<str>>(
        base_url: impl Into<String>,
        auth: CoordAuth<Scope>,
        clock: Arc<dyn Clock>,
        timeout: Duration,
        dns_resolver: Arc<SafeDnsResolver>,
    ) -> CoordResult<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let allow_loopback = dns_resolver.allow_loopback();
        let dns_override = dns_resolver.override_lookup();
        let default_timeout = timeout
            .min(COORD_DEFAULT_TIMEOUT)
            .max(Duration::from_millis(50));
        let http = build_hardened_http_client(default_timeout, allow_loopback, Some(dns_resolver))?;
        Ok(Self {
            base_url,
            allow_loopback,
            default_timeout,
            dns_override,
            http,
            auth: auth.into_string_scope(),
            brand: CoordBrandConfig::EPSILON_DEFAULT,
            clock,
        })
    }

    /// Attach a custom [`CoordBrandConfig`] for auth headers, PoW domain, and pairing crypto domain.
    pub fn with_brand(mut self, brand: CoordBrandConfig) -> Self {
        self.brand = brand;
        self
    }

    pub fn brand(&self) -> &CoordBrandConfig {
        &self.brand
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn send_json_request(
        &self,
        method: Method,
        path: &str,
        query: Option<&str>,
        body_bytes: Vec<u8>,
    ) -> CoordResult<(StatusCode, Vec<u8>)> {
        self.send_json_request_with_timeout(method, path, query, body_bytes, COORD_DEFAULT_TIMEOUT)
            .await
    }

    async fn send_json_request_with_timeout(
        &self,
        method: Method,
        path: &str,
        query: Option<&str>,
        body_bytes: Vec<u8>,
        timeout: Duration,
    ) -> CoordResult<(StatusCode, Vec<u8>)> {
        let url = match query {
            Some(q) if !q.is_empty() => format!("{}{path}?{q}", self.base_url),
            _ => format!("{}{path}", self.base_url),
        };
        validate_http_target_url(&url, true, self.allow_loopback)?;

        let now_ms = self.clock.now_ms();
        let auth_headers = build_auth_headers_with_brand(
            &self.auth,
            &self.brand,
            method.as_str(),
            path,
            &body_bytes,
            now_ms,
        )?;
        let reqwest_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
            .map_err(|e| CoordError::Transport(e.to_string()))?;
        let mut builder = self.http.request(reqwest_method, &url).timeout(timeout);
        if !body_bytes.is_empty() {
            builder = builder
                .header("content-type", "application/json")
                .body(body_bytes);
        }
        for (k, v) in auth_headers {
            builder = builder.header(k, v);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| CoordError::Transport(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(CoordError::Transport(format!(
                "HTTP redirect ({status}) from '{}' rejected without following (fail-closed)",
                self.base_url
            )));
        }
        let bytes = read_bounded_response_body(resp, COORD_JSON_MAX_BODY_BYTES).await?;
        Ok((status, bytes))
    }

    fn map_http_error(status: StatusCode, bytes: &[u8]) -> CoordError {
        let message = serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
            .unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned());
        match status {
            StatusCode::UNAUTHORIZED => CoordError::Unauthorized(message),
            StatusCode::FORBIDDEN => CoordError::InvalidPow(message),
            StatusCode::NOT_FOUND => CoordError::NotFound,
            StatusCode::GONE => {
                if message.contains("burned") {
                    CoordError::SlotBurned
                } else if message.contains("completed") {
                    CoordError::SlotCompleted
                } else {
                    CoordError::SlotExpired
                }
            }
            StatusCode::TOO_MANY_REQUESTS => CoordError::RateLimited,
            StatusCode::PAYLOAD_TOO_LARGE => CoordError::PayloadTooLarge,
            StatusCode::INSUFFICIENT_STORAGE => CoordError::QuotaExceeded(message),
            _ => CoordError::HttpStatus {
                status: status.as_u16(),
                message,
            },
        }
    }

    /// Fetch `/v1/info` capability advertisement (relay URLs, hosting mode, PoW settings).
    pub async fn info(&self) -> CoordResult<CoordServerInfo> {
        let url = format!("{}/v1/info", self.base_url);
        validate_http_target_url(&url, true, self.allow_loopback)?;
        let resp = self
            .http
            .get(&url)
            .timeout(COORD_DEFAULT_TIMEOUT)
            .send()
            .await
            .map_err(|e| CoordError::Transport(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(CoordError::Transport(format!(
                "HTTP redirect ({status}) from '{url}' rejected without following (fail-closed)"
            )));
        }
        let bytes = read_bounded_response_body(resp, DISCOVERY_MAX_BODY_BYTES).await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    /// Publish a self-certifying [`NodeAnnouncement`] under its blinded directory key.
    pub async fn publish_announcement(
        &self,
        epoch_salt: &str,
        announcement: &NodeAnnouncement,
    ) -> CoordResult<()> {
        let blinded_key = blinded_directory_key(&announcement.node_id, epoch_salt);
        let path = format!("/v1/dir/{blinded_key}");
        let body = serde_json::to_vec(announcement)
            .map_err(|e| CoordError::Serialization(e.to_string()))?;
        let (status, resp_bytes) = self
            .send_json_request(Method::PUT, &path, None, body)
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &resp_bytes));
        }
        Ok(())
    }

    /// Publish an announcement after enriching it with the coordinator's advertised `iroh-relay` URL
    /// if the caller did not specify one.
    pub async fn publish_announcement_with_relay_hint(
        &self,
        node_id: PeerId,
        keypair: &Ed25519KeyPair,
        epoch_salt: &str,
        direct_addrs: Vec<String>,
        epoch: u64,
        expires_at_ms: u64,
    ) -> CoordResult<NodeAnnouncement> {
        let info = self.info().await?;
        let ann = NodeAnnouncement::sign(
            node_id,
            keypair,
            info.relay.iroh_relay_url,
            direct_addrs,
            epoch,
            expires_at_ms,
        )?;
        self.publish_announcement(epoch_salt, &ann).await?;
        Ok(ann)
    }

    /// Fetch and strictly verify a peer's [`NodeAnnouncement`] using `tracker`.
    pub async fn discover_announcement(
        &self,
        target_id: &PeerId,
        expected_pubkey_hex: Option<&str>,
        epoch_salt: &str,
        tracker: &mut DirectoryEpochTracker,
    ) -> CoordResult<NodeAnnouncement> {
        let blinded_key = blinded_directory_key(target_id, epoch_salt);
        let path = format!("/v1/dir/{blinded_key}");
        let (status, bytes) = self
            .send_json_request(Method::GET, &path, None, Vec::new())
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        let ann: NodeAnnouncement =
            serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))?;
        tracker.verify_and_record(&ann, target_id, expected_pubkey_hex, self.clock.now_ms())?;
        Ok(ann)
    }

    // ---- PAKE Pairing Broker HTTP methods ----

    pub async fn create_pair_slot(
        &self,
        req: &CreatePairSlotRequest,
    ) -> CoordResult<CreatePairSlotResponse> {
        let body = serde_json::to_vec(req).map_err(|e| CoordError::Serialization(e.to_string()))?;
        let (status, bytes) = self
            .send_json_request(Method::POST, "/v1/pair/slots", None, body)
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    pub async fn submit_pair_attempt(
        &self,
        slot_id: &str,
        req: &SubmitPairAttemptRequest,
    ) -> CoordResult<SubmitPairAttemptResponse> {
        let path = format!("/v1/pair/slots/{slot_id}/attempt");
        let body = serde_json::to_vec(req).map_err(|e| CoordError::Serialization(e.to_string()))?;
        let (status, bytes) = self
            .send_json_request(Method::POST, &path, None, body)
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    pub async fn submit_pair_confirm(
        &self,
        slot_id: &str,
        req: &SubmitPairConfirmRequest,
    ) -> CoordResult<PairSlotPollResponse> {
        let path = format!("/v1/pair/slots/{slot_id}/confirm");
        let body = serde_json::to_vec(req).map_err(|e| CoordError::Serialization(e.to_string()))?;
        let (status, bytes) = self
            .send_json_request(Method::POST, &path, None, body)
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    pub async fn poll_pair_slot(
        &self,
        slot_id: &str,
        wait_ms: u64,
    ) -> CoordResult<PairSlotPollResponse> {
        self.poll_pair_slot_expect(slot_id, wait_ms, None).await
    }

    /// Poll a pairing slot with an optional `expect` condition (`host_confirm`,
    /// `joiner_confirm`, or `joiner_attempt`) so long-polls wait for the target peer's frame.
    pub async fn poll_pair_slot_expect(
        &self,
        slot_id: &str,
        wait_ms: u64,
        expect: Option<&str>,
    ) -> CoordResult<PairSlotPollResponse> {
        let path = format!("/v1/pair/slots/{slot_id}/poll");
        let mut params = Vec::new();
        if wait_ms > 0 {
            params.push(format!("wait_ms={wait_ms}"));
        }
        if let Some(exp) = expect {
            params.push(format!("expect={exp}"));
        }
        let query = (!params.is_empty()).then(|| params.join("&"));
        let timeout =
            Duration::from_millis(wait_ms.min(120_000)).saturating_add(COORD_DEFAULT_TIMEOUT);
        let (status, bytes) = self
            .send_json_request_with_timeout(
                Method::GET,
                &path,
                query.as_deref(),
                Vec::new(),
                timeout,
            )
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    /// Execute one host-side pairing confirmation step once `joiner_p_b_b64` and `joiner_confirm`
    /// have arrived on `slot_id`. Reports failure to the broker on wrong PIN / MITM so the
    /// 3-attempt burn counter advances strictly.
    #[allow(clippy::too_many_arguments)]
    pub async fn host_process_attempt(
        &self,
        slot_id: &str,
        attempt_id: &str,
        host_pake: &Spake2Host,
        joiner_p_b_b64: &str,
        joiner_confirm: &crate::pairing::PairConfirmFrame,
        host_node_id: PeerId,
        host_keypair: &Ed25519KeyPair,
        host_x25519_pubkey_hex: &str,
        rng: &mut impl RngCore,
    ) -> CoordResult<CompletedPairing> {
        let pb_raw = decode_base64(joiner_p_b_b64).map_err(|_| CoordError::InvalidPakePoint)?;
        if pb_raw.len() != 32 {
            let _ = self
                .submit_pair_confirm(
                    slot_id,
                    &SubmitPairConfirmRequest {
                        attempt_id: attempt_id.to_owned(),
                        role: PairRole::Host,
                        action: PairConfirmAction::ReportFailure,
                    },
                )
                .await;
            return Err(CoordError::InvalidPakePoint);
        }
        let mut pb = [0u8; 32];
        pb.copy_from_slice(&pb_raw);
        let keys = match host_pake.derive_keys(&pb) {
            Ok(k) => k,
            Err(e) => {
                let _ = self
                    .submit_pair_confirm(
                        slot_id,
                        &SubmitPairConfirmRequest {
                            attempt_id: attempt_id.to_owned(),
                            role: PairRole::Host,
                            action: PairConfirmAction::ReportFailure,
                        },
                    )
                    .await;
                return Err(e);
            }
        };

        let domain = self.brand.crypto_domain;
        let peer_proof = match open_pair_confirm_frame_with_domain(
            domain,
            slot_id,
            PairRole::Joiner,
            &keys,
            joiner_confirm,
        ) {
            Ok(p) => p,
            Err(err) => {
                let report = self
                    .submit_pair_confirm(
                        slot_id,
                        &SubmitPairConfirmRequest {
                            attempt_id: attempt_id.to_owned(),
                            role: PairRole::Host,
                            action: PairConfirmAction::ReportFailure,
                        },
                    )
                    .await;
                if let Err(CoordError::SlotBurned) = report {
                    return Err(CoordError::SlotBurned);
                }
                return Err(err);
            }
        };

        let host_proof = PairIdentityProof::sign_with_domain(
            domain,
            PairRole::Host,
            host_node_id,
            host_keypair,
            host_x25519_pubkey_hex,
            &keys.transcript_hash,
        );
        let host_frame = seal_pair_confirm_frame_with_domain(
            domain,
            slot_id,
            PairRole::Host,
            &keys,
            &host_proof,
            rng,
        )?;
        self.submit_pair_confirm(
            slot_id,
            &SubmitPairConfirmRequest {
                attempt_id: attempt_id.to_owned(),
                role: PairRole::Host,
                action: PairConfirmAction::SubmitFrame { frame: host_frame },
            },
        )
        .await?;

        Ok(CompletedPairing {
            slot_id: slot_id.to_owned(),
            session_key: keys.session_key,
            peer_proof,
        })
    }

    /// Execute a joiner-side pairing attempt with `pin` and return the derived session key and
    /// verified host [`PairIdentityProof`].
    #[allow(clippy::too_many_arguments)]
    pub async fn join_pair_attempt(
        &self,
        slot_id: &str,
        pin: &str,
        joiner_node_id: PeerId,
        joiner_keypair: &Ed25519KeyPair,
        joiner_x25519_pubkey_hex: &str,
        wait_ms: u64,
        rng: &mut impl RngCore,
    ) -> CoordResult<(String, crate::pairing::Spake2DerivedKeys, CompletedPairing)> {
        let domain = self.brand.crypto_domain;
        let (joiner_pake, pb_bytes) = Spake2Joiner::start_with_domain(domain, slot_id, pin, rng)?;
        let att = self
            .submit_pair_attempt(
                slot_id,
                &SubmitPairAttemptRequest {
                    joiner_p_b_b64: encode_base64(&pb_bytes),
                },
            )
            .await?;
        let pa_raw = decode_base64(&att.host_p_a_b64).map_err(|_| CoordError::InvalidPakePoint)?;
        if pa_raw.len() != 32 {
            return Err(CoordError::InvalidPakePoint);
        }
        let mut pa = [0u8; 32];
        pa.copy_from_slice(&pa_raw);
        let keys = joiner_pake.finish(&pa)?;

        let joiner_proof = PairIdentityProof::sign_with_domain(
            domain,
            PairRole::Joiner,
            joiner_node_id,
            joiner_keypair,
            joiner_x25519_pubkey_hex,
            &keys.transcript_hash,
        );
        let joiner_frame = seal_pair_confirm_frame_with_domain(
            domain,
            slot_id,
            PairRole::Joiner,
            &keys,
            &joiner_proof,
            rng,
        )?;
        self.submit_pair_confirm(
            slot_id,
            &SubmitPairConfirmRequest {
                attempt_id: att.attempt_id.clone(),
                role: PairRole::Joiner,
                action: PairConfirmAction::SubmitFrame {
                    frame: joiner_frame,
                },
            },
        )
        .await?;

        // Poll until host posts its confirmation frame or slot burns/fails.
        let poll = self
            .poll_pair_slot_expect(slot_id, wait_ms, Some("host_confirm"))
            .await?;
        let Some(host_frame) = poll.host_confirm else {
            return Err(CoordError::KeyConfirmationFailed);
        };
        let peer_proof = open_pair_confirm_frame_with_domain(
            domain,
            slot_id,
            PairRole::Host,
            &keys,
            &host_frame,
        )?;
        let _ = self
            .submit_pair_confirm(
                slot_id,
                &SubmitPairConfirmRequest {
                    attempt_id: att.attempt_id.clone(),
                    role: PairRole::Joiner,
                    action: PairConfirmAction::MarkCompleted,
                },
            )
            .await;

        let completed = CompletedPairing {
            slot_id: slot_id.to_owned(),
            session_key: keys.session_key.clone(),
            peer_proof,
        };
        Ok((att.attempt_id, keys, completed))
    }

    // ---- Blinded Encrypted Mailbox HTTP + WebSocket methods ----

    pub async fn push_mailbox(
        &self,
        mailbox_id: &str,
        envelope: &SealedMailboxEnvelope,
    ) -> CoordResult<MailboxPushResponse> {
        let path = format!("/v1/mailbox/{mailbox_id}");
        let body =
            serde_json::to_vec(envelope).map_err(|e| CoordError::Serialization(e.to_string()))?;
        let (status, bytes) = self
            .send_json_request(Method::POST, &path, None, body)
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    pub async fn poll_mailbox(
        &self,
        mailbox_id: &str,
        after_seq: u64,
        wait_ms: u64,
    ) -> CoordResult<MailboxPollResponse> {
        let path = format!("/v1/mailbox/{mailbox_id}/poll");
        let query = format!("after_seq={after_seq}&wait_ms={wait_ms}");
        let timeout =
            Duration::from_millis(wait_ms.min(120_000)).saturating_add(COORD_DEFAULT_TIMEOUT);
        let (status, bytes) = self
            .send_json_request_with_timeout(Method::GET, &path, Some(&query), Vec::new(), timeout)
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    pub async fn mailbox_heads(&self, mailbox_id: &str) -> CoordResult<MailboxHeadsResponse> {
        let path = format!("/v1/mailbox/{mailbox_id}/head");
        let (status, bytes) = self
            .send_json_request(Method::GET, &path, None, Vec::new())
            .await?;
        if !status.is_success() {
            return Err(Self::map_http_error(status, &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    /// Connect to `GET /v1/mailbox/{mailbox_id}/ws?after_seq=<N>` for instant mobile/WebUI
    /// encrypted envelope wakeups.
    pub async fn subscribe_mailbox_ws(
        &self,
        mailbox_id: &str,
        after_seq: u64,
    ) -> CoordResult<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    > {
        validate_http_target_url(&self.base_url, true, self.allow_loopback)?;
        let ws_base = if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(CoordError::InvalidInput(
                "coordinator base_url must start with http:// or https://".to_owned(),
            ));
        };
        let path = format!("/v1/mailbox/{mailbox_id}/ws");
        let full_url = format!("{ws_base}{path}?after_seq={after_seq}");
        let mut req = full_url
            .as_str()
            .into_client_request()
            .map_err(|e| CoordError::Transport(e.to_string()))?;
        let auth_headers = build_auth_headers_with_brand(
            &self.auth,
            &self.brand,
            "GET",
            &path,
            &[],
            self.clock.now_ms(),
        )?;
        for (k, v) in auth_headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| CoordError::Transport(e.to_string()))?;
            let val =
                HeaderValue::from_str(&v).map_err(|e| CoordError::Transport(e.to_string()))?;
            req.headers_mut().insert(name, val);
        }
        let tcp = connect_hardened_ws_tcp(
            &full_url,
            self.allow_loopback,
            self.allow_loopback,
            self.default_timeout,
            self.dns_override.as_ref(),
        )
        .await?;
        let _ = tcp.set_nodelay(true);
        let tls_cfg = crate::http_hardening::build_ws_rustls_config()?;
        let (ws, _) = tokio::time::timeout(
            self.default_timeout,
            tokio_tungstenite::client_async_tls_with_config(
                req,
                tcp,
                None,
                Some(tokio_tungstenite::Connector::Rustls(tls_cfg)),
            ),
        )
        .await
        .map_err(|_| {
            CoordError::Transport(format!(
                "WebSocket TLS/HTTP upgrade for '{full_url}' timed out after {}ms",
                self.default_timeout.as_millis()
            ))
        })?
        .map_err(|e| CoordError::Transport(e.to_string()))?;
        Ok(ws)
    }

    /// Read the next [`StoredMailboxEnvelope`] text frame from an open mailbox WebSocket stream.
    pub async fn next_ws_envelope(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> CoordResult<Option<StoredMailboxEnvelope>> {
        while let Some(msg) = ws.next().await {
            let msg = msg.map_err(|e| CoordError::Transport(e.to_string()))?;
            match msg {
                Message::Text(text) => {
                    let stored: StoredMailboxEnvelope = serde_json::from_str(text.as_str())
                        .map_err(|e| CoordError::Serialization(e.to_string()))?;
                    return Ok(Some(stored));
                }
                Message::Close(_) => return Ok(None),
                _ => continue,
            }
        }
        Ok(None)
    }
}

// ============================================================================
// Multi-Coordinator Failover + Anti-Equivocation Client
// ============================================================================

/// Multi-coordinator client over `[coordA, coordB, ...]` providing automatic availability
/// failover when a coordinator is down AND fail-closed cross-coordinator head-hash
/// equivocation detection (ADR 0027).
#[derive(Clone)]
pub struct MultiCoordClient {
    clients: Vec<CoordClient>,
}

impl MultiCoordClient {
    pub fn new(clients: Vec<CoordClient>) -> CoordResult<Self> {
        if clients.is_empty() {
            return Err(CoordError::InvalidInput(
                "MultiCoordClient requires at least one coordinator".to_owned(),
            ));
        }
        Ok(Self { clients })
    }

    pub fn clients(&self) -> &[CoordClient] {
        &self.clients
    }

    /// Publish an announcement to all reachable coordinators; succeeds if at least one accepts it.
    pub async fn publish_announcement(
        &self,
        epoch_salt: &str,
        announcement: &NodeAnnouncement,
    ) -> CoordResult<usize> {
        let mut successes = 0usize;
        let mut errors = Vec::new();
        for client in &self.clients {
            match client.publish_announcement(epoch_salt, announcement).await {
                Ok(()) => successes += 1,
                Err(e) => errors.push(format!("{}: {e}", client.base_url())),
            }
        }
        if successes == 0 {
            return Err(CoordError::AllCoordinatorsFailed(errors));
        }
        Ok(successes)
    }

    /// Discover a peer's announcement across `[coordA, coordB, ...]` with automatic failover,
    /// returning the highest verified epoch and rejecting any rollback/tampering fail-closed.
    pub async fn discover_announcement(
        &self,
        target_id: &PeerId,
        expected_pubkey_hex: Option<&str>,
        epoch_salt: &str,
        tracker: &mut DirectoryEpochTracker,
    ) -> CoordResult<NodeAnnouncement> {
        let mut best: Option<NodeAnnouncement> = None;
        let mut errors = Vec::new();

        for client in &self.clients {
            let blinded_key = blinded_directory_key(target_id, epoch_salt);
            let path = format!("/v1/dir/{blinded_key}");
            match client
                .send_json_request(Method::GET, &path, None, Vec::new())
                .await
            {
                Ok((status, bytes)) if status.is_success() => {
                    let ann: NodeAnnouncement = match serde_json::from_slice(&bytes) {
                        Ok(ann) => ann,
                        Err(e) => {
                            errors.push(format!("{}: serialization error: {e}", client.base_url()));
                            continue;
                        }
                    };
                    if let Err(e) =
                        ann.verify(target_id, expected_pubkey_hex, client.clock.now_ms())
                    {
                        errors.push(format!("{}: {e}", client.base_url()));
                        continue;
                    }
                    let replace = best
                        .as_ref()
                        .map(|cur| ann.epoch > cur.epoch)
                        .unwrap_or(true);
                    if replace {
                        best = Some(ann);
                    }
                }
                Ok((status, bytes)) => {
                    errors.push(format!(
                        "{}: {}",
                        client.base_url(),
                        CoordClient::map_http_error(status, &bytes)
                    ));
                }
                Err(e) => errors.push(format!("{}: {e}", client.base_url())),
            }
        }

        let Some(chosen) = best else {
            return Err(CoordError::AllCoordinatorsFailed(errors));
        };
        let now_ms = self.clients[0].clock.now_ms();
        tracker.verify_monotonic_or_equal(&chosen, target_id, expected_pubkey_hex, now_ms)?;
        Ok(chosen)
    }

    /// Push a sealed mailbox envelope to all reachable coordinators; succeeds if >= 1 succeeds.
    pub async fn push_mailbox(
        &self,
        mailbox_id: &str,
        envelope: &SealedMailboxEnvelope,
    ) -> CoordResult<Vec<(String, MailboxPushResponse)>> {
        let mut pushed = Vec::new();
        let mut errors = Vec::new();
        for client in &self.clients {
            match client.push_mailbox(mailbox_id, envelope).await {
                Ok(resp) => pushed.push((client.base_url().to_owned(), resp)),
                Err(e) => errors.push(format!("{}: {e}", client.base_url())),
            }
        }
        if pushed.is_empty() {
            return Err(CoordError::AllCoordinatorsFailed(errors));
        }
        Ok(pushed)
    }

    /// Poll all reachable coordinators for `mailbox_id`, deduplicating envelopes by
    /// `(sender_node_id, causal_seq, head_hash_hex)` and running [`HeadChainVerifier`] across
    /// EVERY responding coordinator to detect equivocation fail-closed!
    pub async fn poll_mailbox_verified(
        &self,
        mailbox_id: &str,
        after_seq: u64,
        expected_sender_pubkey_hex: Option<&str>,
        verifier: &mut HeadChainVerifier,
    ) -> CoordResult<Vec<SealedMailboxEnvelope>> {
        let mut reachable = 0usize;
        let mut errors = Vec::new();
        // Deduplicate verified envelopes keyed by (sender_node_id, causal_seq).
        let mut dedup: BTreeMap<(String, u64), SealedMailboxEnvelope> = BTreeMap::new();

        for client in &self.clients {
            match client.poll_mailbox(mailbox_id, after_seq, 0).await {
                Ok(resp) => {
                    reachable += 1;
                    for stored in resp.envelopes {
                        let head = &stored.envelope.signed_head;
                        // Fails closed immediately with EquivocationDetected if coordA & coordB disagree!
                        verifier.verify_and_record(head, expected_sender_pubkey_hex)?;
                        let key = (head.sender_node_id.as_str().to_owned(), head.causal_seq);
                        dedup.entry(key).or_insert(stored.envelope);
                    }
                    // Also cross-check /head summary from this coordinator.
                    if let Ok(heads_resp) = client.mailbox_heads(mailbox_id).await {
                        for head in &heads_resp.heads {
                            verifier.verify_and_record(head, expected_sender_pubkey_hex)?;
                        }
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", client.base_url())),
            }
        }

        if reachable == 0 {
            return Err(CoordError::AllCoordinatorsFailed(errors));
        }
        Ok(dedup.into_values().collect())
    }
}
