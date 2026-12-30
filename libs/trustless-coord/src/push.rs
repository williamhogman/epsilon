//! Generic Tier A Blind E2EE Push Registry, SSRF-Hardened Push Dispatcher, and Stateless
//! 1st-Party Blind APNs Forwarder (ADR 0029 `[D89]`).
//!
//! 100% domain-free, brand-neutral, `#![forbid(unsafe_code)]`, availability-only trust:
//! the coordinator and blind APNs forwarder NEVER inspect plaintext, NEVER hold user signing
//! keys, and strictly enforce SSRF host allowlists and per-tenant fail-closed quotas.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
#[cfg(feature = "client")]
use std::sync::Arc;
#[cfg(feature = "client")]
use std::time::Duration;

use http::HeaderMap;
use mesh_crypto::encoding::{constant_time_eq, decode_base64, is_strict_64_lower_hex, sha256};
#[cfg(feature = "client")]
use mesh_crypto::push::VAPID_DEFAULT_EXP_SECS;
#[cfg(feature = "client")]
use mesh_crypto::push::build_vapid_authorization_header;
use mesh_crypto::push::{VapidKeyPair, is_strict_32_lower_hex};
use mesh_crypto::webauthn::decode_base64url_nopad;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::auth::TokenBucket;
use crate::brand::CoordBrandConfig;
use crate::config::{PushCapabilities, PushConfig, PushLimits};
use crate::error::{CoordError, CoordResult};
#[cfg(feature = "client")]
use crate::http_hardening::{build_hardened_http_client, read_bounded_response_body};
use crate::http_hardening::{is_explicit_loopback_literal_url, validate_http_target_url};

/// Default HTTP header for pinning push topic registration/deletion ownership.
pub const HEADER_PUSH_CLAIM: &str = CoordBrandConfig::EPSILON_DEFAULT.header_push_claim;

/// Default HTTP header for authenticating paired-mesh push trigger requests.
pub const HEADER_PUSH_TRIGGER: &str = CoordBrandConfig::EPSILON_DEFAULT.header_push_trigger;

/// Hard maximum opaque push ciphertext byte size (3 KiB, ADR 0029).
pub const MAX_PUSH_CIPHERTEXT_BYTES: usize = 3 * 1024;

/// Apple APNs hard maximum JSON payload size (4096 bytes).
pub const MAX_APNS_PAYLOAD_BYTES: usize = 4096;

/// Maximum number of recent collapse tags retained per topic for coalescing.
const MAX_COLLAPSE_TAGS_PER_TOPIC: usize = 256;

/// Minimum/maximum claim or trigger secret header length.
const MIN_PUSH_SECRET_LEN: usize = 16;
const MAX_PUSH_SECRET_LEN: usize = 256;

/// Minimum/maximum APNs device token lowercase hex length (`32..=100` bytes).
const MIN_APNS_TOKEN_HEX_LEN: usize = 64;
const MAX_APNS_TOKEN_HEX_LEN: usize = 200;

/// Maximum length of an opaque `WebhookRelay` routing token.
const MAX_ROUTING_TOKEN_LEN: usize = 512;

/// Validate a 64-char lowercase hex blinded push topic ID.
pub fn validate_push_topic_id(topic_id: &str) -> CoordResult<()> {
    if !is_strict_64_lower_hex(topic_id) {
        return Err(CoordError::InvalidInput(
            "push_topic_id must be 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate a non-empty bounded push claim or trigger secret header token.
pub fn validate_push_secret_token(label: &str, token: &str) -> CoordResult<()> {
    if !(MIN_PUSH_SECRET_LEN..=MAX_PUSH_SECRET_LEN).contains(&token.len())
        || token
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CoordError::InvalidInput(format!(
            "{label} must be {MIN_PUSH_SECRET_LEN}..={MAX_PUSH_SECRET_LEN} non-whitespace ASCII bytes"
        )));
    }
    Ok(())
}

/// Validate a strict APNs device token hex string (`64..=200` even lowercase hex chars).
pub fn validate_apns_device_token_hex(token_hex: &str) -> CoordResult<()> {
    if !(MIN_APNS_TOKEN_HEX_LEN..=MAX_APNS_TOKEN_HEX_LEN).contains(&token_hex.len())
        || !token_hex.len().is_multiple_of(2)
        || !token_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CoordError::InvalidInput(
            "APNs device_token_hex must be 64..=200 even lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Compute a canonical HTTP(S) origin string (`scheme://host[:non_default_port]`) for allowlist matching.
pub fn canonical_origin(url: &Url) -> CoordResult<String> {
    let scheme = url.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(CoordError::InvalidInput(format!(
            "unsupported origin scheme '{scheme}'"
        )));
    }
    let host = match url.host() {
        Some(Host::Domain(d)) => d.trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => format!("[{v6}]"),
        None => {
            return Err(CoordError::InvalidInput("URL is missing a host".to_owned()));
        }
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    match url.port() {
        Some(p) if p != default_port => Ok(format!("{scheme}://{host}:{p}")),
        _ => Ok(format!("{scheme}://{host}")),
    }
}

/// Check whether `host` matches the strict built-in Tier A Web Push service allowlist:
/// `*.push.apple.com`, `fcm.googleapis.com`, `updates.push.services.mozilla.com`,
/// `*.notify.windows.com`.
pub fn is_allowed_web_push_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized == "fcm.googleapis.com" || normalized == "updates.push.services.mozilla.com" {
        return true;
    }
    for suffix in [".push.apple.com", ".notify.windows.com"] {
        if let Some(prefix) = normalized.strip_suffix(suffix)
            && !prefix.is_empty()
            && !prefix.starts_with('.')
            && !prefix.ends_with('.')
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return true;
        }
    }
    false
}

/// Delivery target registered under a blinded push topic (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PushTarget {
    WebPush {
        endpoint_url: String,
        p256dh_b64url: String,
        auth_b64url: String,
    },
    Apns {
        device_token_hex: String,
        #[serde(default)]
        sandbox: bool,
    },
    WebhookRelay {
        gateway_url: String,
        opaque_routing_token: String,
    },
}

/// Validate a [`PushTarget`] fail-closed with mandatory SSRF protection and strict host allowlists!
pub fn validate_push_target(
    target: &PushTarget,
    allowed_webhook_relay_origins: &[String],
    allow_loopback: bool,
) -> CoordResult<()> {
    match target {
        PushTarget::WebPush {
            endpoint_url,
            p256dh_b64url,
            auth_b64url,
        } => {
            let parsed = validate_http_target_url(endpoint_url, allow_loopback, allow_loopback)?;
            let is_loopback_test_url =
                allow_loopback && is_explicit_loopback_literal_url(endpoint_url);
            if !is_loopback_test_url {
                let host = match parsed.host() {
                    Some(Host::Domain(d)) => d,
                    _ => {
                        return Err(CoordError::InvalidInput(
                            "WebPush endpoint_url must use an allowlisted push service hostname"
                                .to_owned(),
                        ));
                    }
                };
                if !is_allowed_web_push_host(host) {
                    return Err(CoordError::InvalidInput(format!(
                        "WebPush endpoint host '{host}' is not in the built-in push service allowlist"
                    )));
                }
            }
            let p256dh = decode_base64url_nopad(p256dh_b64url).map_err(CoordError::Crypto)?;
            if p256dh.len() != 65 || p256dh[0] != 0x04 {
                return Err(CoordError::InvalidInput(
                    "WebPush p256dh_b64url must decode to a 65-byte uncompressed P-256 point"
                        .to_owned(),
                ));
            }
            let auth = decode_base64url_nopad(auth_b64url).map_err(CoordError::Crypto)?;
            if auth.len() != 16 {
                return Err(CoordError::InvalidInput(
                    "WebPush auth_b64url must decode to 16 bytes".to_owned(),
                ));
            }
            Ok(())
        }
        PushTarget::Apns {
            device_token_hex,
            sandbox: _,
        } => validate_apns_device_token_hex(device_token_hex),
        PushTarget::WebhookRelay {
            gateway_url,
            opaque_routing_token,
        } => {
            if opaque_routing_token.is_empty()
                || opaque_routing_token.len() > MAX_ROUTING_TOKEN_LEN
                || opaque_routing_token
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(CoordError::InvalidInput(
                    "WebhookRelay opaque_routing_token must be 1..=512 non-whitespace ASCII bytes"
                        .to_owned(),
                ));
            }
            let parsed = validate_http_target_url(gateway_url, allow_loopback, allow_loopback)?;
            if allowed_webhook_relay_origins.is_empty() {
                return Err(CoordError::InvalidInput(
                    "WebhookRelay target rejected: no allowed_webhook_relay_origins configured"
                        .to_owned(),
                ));
            }
            let target_origin = canonical_origin(&parsed)?;
            let mut matched = false;
            for raw_allowed in allowed_webhook_relay_origins {
                if let Ok(allowed_url) =
                    validate_http_target_url(raw_allowed, allow_loopback, allow_loopback)
                    && let Ok(allowed_origin) = canonical_origin(&allowed_url)
                    && allowed_origin == target_origin
                {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err(CoordError::InvalidInput(format!(
                    "WebhookRelay origin '{target_origin}' is not in operator allowed_webhook_relay_origins"
                )));
            }
            Ok(())
        }
    }
}

/// Request body for `PUT /v1/push/topics/{push_topic_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterPushTopicRequest {
    pub target: PushTarget,
    /// SHA-256 hex (64 lowercase hex) of the paired-mesh `push_trigger_secret`.
    pub trigger_auth_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
}

/// Response body for `PUT /v1/push/topics/{push_topic_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterPushTopicResponse {
    pub push_topic_id: String,
    pub expires_at_ms: u64,
    pub target_count: usize,
}

/// Push delivery urgency mapped to Web Push `Urgency` / APNs `apns-priority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushUrgency {
    High,
    Normal,
}

/// Push delivery type mapped to APNs `apns-push-type` (`alert` vs `background`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushType {
    Alert,
    Background,
}

/// Request body for `POST /v1/push/topics/{push_topic_id}/trigger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerPushRequest {
    /// Optional bounded opaque E2EE ciphertext (`<= 3 KiB` decoded) or `None` for a zero-content wake poke.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_b64: Option<String>,
    /// Optional 32-hex (16-byte) opaque collapse tag for coalescing / APNs `apns-collapse-id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapse_tag_hex: Option<String>,
    pub urgency: PushUrgency,
    pub push_type: PushType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u32>,
}

/// Response body for `POST /v1/push/topics/{push_topic_id}/trigger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerPushResponse {
    pub push_topic_id: String,
    pub dispatched: usize,
    pub coalesced: usize,
    pub purged_gone: usize,
    pub failed: usize,
}

/// Outcome returned by a [`PushDispatcher`] or [`ApnsUpstream`] for one target dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchOutcome {
    Delivered,
    /// Upstream push service returned `404 Not Found` or `410 Gone` — registry MUST auto-purge!
    Gone,
    TransientError(String),
}

/// Pluggable async push delivery backend for [`CoordServerHandle`](crate::server::CoordServerHandle).
pub trait PushDispatcher: Send + Sync {
    fn dispatch<'a>(
        &'a self,
        topic_id: &'a str,
        target: &'a PushTarget,
        req: &'a TriggerPushRequest,
    ) -> Pin<Box<dyn Future<Output = DispatchOutcome> + Send + 'a>>;
}

/// No-op push dispatcher returning [`DispatchOutcome::Delivered`] (useful for tests or dry runs).
#[derive(Debug, Default, Clone)]
pub struct NoopPushDispatcher;

impl PushDispatcher for NoopPushDispatcher {
    fn dispatch<'a>(
        &'a self,
        _topic_id: &'a str,
        _target: &'a PushTarget,
        _req: &'a TriggerPushRequest,
    ) -> Pin<Box<dyn Future<Output = DispatchOutcome> + Send + 'a>> {
        Box::pin(async { DispatchOutcome::Delivered })
    }
}

/// Hardened HTTP [`PushDispatcher`] using `ssrf-http` (zero redirects, `SafeDnsResolver`,
/// `.no_proxy()`, bounded streaming response reads, RFC 8292 VAPID ES256 for `WebPush`, and
/// stateless [`BlindApnsForwardRequest`] POST for `WebhookRelay`).
#[cfg(feature = "client")]
pub struct HttpPushDispatcher {
    client: reqwest::Client,
    vapid_keypair: Option<VapidKeyPair>,
    vapid_subject: Option<String>,
    allowed_webhook_relay_origins: Vec<String>,
    allow_loopback: bool,
    webhook_relay_bearer_token: Option<String>,
    clock: Arc<dyn mesh_crypto::Clock>,
}

#[cfg(feature = "client")]
impl HttpPushDispatcher {
    /// Build a hardened [`HttpPushDispatcher`] from [`PushConfig`].
    pub fn from_config(cfg: &PushConfig, clock: Arc<dyn mesh_crypto::Clock>) -> CoordResult<Self> {
        let client = build_hardened_http_client(
            Duration::from_secs(5),
            cfg.allow_loopback_push_targets,
            None,
        )?;
        let vapid_keypair = cfg.load_vapid_keypair()?;
        Ok(Self {
            client,
            vapid_keypair,
            vapid_subject: cfg.vapid_subject.clone(),
            allowed_webhook_relay_origins: cfg.allowed_webhook_relay_origins.clone(),
            allow_loopback: cfg.allow_loopback_push_targets,
            webhook_relay_bearer_token: cfg.webhook_relay_bearer_token.clone(),
            clock,
        })
    }
}

#[cfg(feature = "client")]
impl PushDispatcher for HttpPushDispatcher {
    fn dispatch<'a>(
        &'a self,
        _topic_id: &'a str,
        target: &'a PushTarget,
        req: &'a TriggerPushRequest,
    ) -> Pin<Box<dyn Future<Output = DispatchOutcome> + Send + 'a>> {
        Box::pin(async move {
            if let Err(err) = validate_push_target(
                target,
                &self.allowed_webhook_relay_origins,
                self.allow_loopback,
            ) {
                return DispatchOutcome::TransientError(format!("target validation failed: {err}"));
            }
            match target {
                PushTarget::WebPush { endpoint_url, .. } => {
                    let Ok(parsed) = validate_http_target_url(
                        endpoint_url,
                        self.allow_loopback,
                        self.allow_loopback,
                    ) else {
                        return DispatchOutcome::TransientError(
                            "WebPush endpoint URL failed SSRF validation".to_owned(),
                        );
                    };
                    let Ok(aud) = canonical_origin(&parsed) else {
                        return DispatchOutcome::TransientError(
                            "failed to derive VAPID audience origin".to_owned(),
                        );
                    };
                    let mut builder = self
                        .client
                        .post(endpoint_url)
                        .header("TTL", req.ttl_secs.unwrap_or(300).to_string());
                    builder = builder.header(
                        "Urgency",
                        match req.urgency {
                            PushUrgency::High => "high",
                            PushUrgency::Normal => "normal",
                        },
                    );
                    if let Some(ref topic_tag) = req.collapse_tag_hex {
                        builder = builder.header("Topic", topic_tag);
                    }
                    if let (Some(kp), Some(sub)) = (&self.vapid_keypair, &self.vapid_subject) {
                        let now_secs = self.clock.now_ms() / 1000;
                        match build_vapid_authorization_header(
                            kp,
                            &aud,
                            sub,
                            now_secs,
                            VAPID_DEFAULT_EXP_SECS,
                        ) {
                            Ok(auth) => builder = builder.header("Authorization", auth),
                            Err(err) => {
                                return DispatchOutcome::TransientError(format!(
                                    "VAPID JWT generation failed: {err}"
                                ));
                            }
                        }
                    }
                    if let Some(ref ct_b64) = req.ciphertext_b64 {
                        match decode_base64(ct_b64) {
                            Ok(bytes) => {
                                builder = builder
                                    .header("Content-Type", "application/octet-stream")
                                    .body(bytes);
                            }
                            Err(err) => {
                                return DispatchOutcome::TransientError(format!(
                                    "invalid ciphertext_b64: {err}"
                                ));
                            }
                        }
                    }
                    match builder.send().await {
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            let _ = read_bounded_response_body(resp, 8 * 1024).await;
                            match status {
                                200..=299 => DispatchOutcome::Delivered,
                                404 | 410 => DispatchOutcome::Gone,
                                code => DispatchOutcome::TransientError(format!(
                                    "WebPush upstream HTTP {code}"
                                )),
                            }
                        }
                        Err(err) => {
                            DispatchOutcome::TransientError(format!("WebPush send failed: {err}"))
                        }
                    }
                }
                PushTarget::WebhookRelay {
                    gateway_url,
                    opaque_routing_token,
                } => {
                    let forward_req = BlindApnsForwardRequest {
                        opaque_routing_token: opaque_routing_token.clone(),
                        ciphertext_b64: req.ciphertext_b64.clone(),
                        collapse_tag_hex: req.collapse_tag_hex.clone(),
                        urgency: req.urgency,
                        push_type: req.push_type,
                        sandbox: false,
                        ttl_secs: req.ttl_secs,
                    };
                    let mut builder = self.client.post(gateway_url).json(&forward_req);
                    if let Some(ref tok) = self.webhook_relay_bearer_token {
                        builder = builder.header("Authorization", format!("Bearer {tok}"));
                    }
                    match builder.send().await {
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            let _ = read_bounded_response_body(resp, 8 * 1024).await;
                            match status {
                                200..=299 => DispatchOutcome::Delivered,
                                404 | 410 => DispatchOutcome::Gone,
                                code => DispatchOutcome::TransientError(format!(
                                    "WebhookRelay upstream HTTP {code}"
                                )),
                            }
                        }
                        Err(err) => DispatchOutcome::TransientError(format!(
                            "WebhookRelay send failed: {err}"
                        )),
                    }
                }
                PushTarget::Apns { .. } => DispatchOutcome::TransientError(
                    "direct APNs dispatch requires a configured APNs gateway or WebhookRelay"
                        .to_owned(),
                ),
            }
        })
    }
}

// ============================================================================
// Multi-Tenant Fail-Closed Blind Push Registry (`PushStore`)
// ============================================================================

#[derive(Debug, Clone)]
struct RegisteredPushTarget {
    target: PushTarget,
    expires_at_ms: u64,
}

#[derive(Debug)]
struct PushTopicEntry {
    claim_hash: [u8; 32],
    trigger_auth_hash: [u8; 32],
    owner_client_key: String,
    targets: Vec<RegisteredPushTarget>,
    expires_at_ms: u64,
    trigger_bucket: TokenBucket,
    recent_collapse_tags: BTreeMap<String, u64>,
}

/// Plan computed under `PushStore` lock so network dispatch runs lock-free.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerPlan {
    Coalesced { target_count: usize },
    Dispatch { targets: Vec<PushTarget> },
}

/// Bounded, multi-tenant fail-closed blind push topic registry (ADR 0029).
pub struct PushStore {
    limits: PushLimits,
    allowed_webhook_relay_origins: Vec<String>,
    allow_loopback: bool,
    topics: BTreeMap<String, PushTopicEntry>,
}

impl PushStore {
    pub fn new(limits: PushLimits, cfg: &PushConfig) -> Self {
        Self {
            limits,
            allowed_webhook_relay_origins: cfg.allowed_webhook_relay_origins.clone(),
            allow_loopback: cfg.allow_loopback_push_targets,
            topics: BTreeMap::new(),
        }
    }

    pub fn capabilities(cfg: &PushConfig) -> CoordResult<PushCapabilities> {
        let vapid_pub = cfg.load_vapid_keypair()?.map(|kp| kp.public_key_b64url());
        Ok(PushCapabilities {
            web_push_vapid_pubkey_b64url: vapid_pub,
            apns_gateway_available: cfg.apns_gateway_available,
            webhook_relay_available: !cfg.allowed_webhook_relay_origins.is_empty(),
        })
    }

    pub fn topic_count(&self) -> usize {
        self.topics.len()
    }

    pub fn target_count(&self, topic_id: &str) -> usize {
        self.topics
            .get(topic_id)
            .map(|e| e.targets.len())
            .unwrap_or(0)
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        self.topics.retain(|_, entry| {
            if entry.expires_at_ms <= now_ms {
                return false;
            }
            entry.targets.retain(|t| t.expires_at_ms > now_ms);
            !entry.targets.is_empty()
        });
    }

    /// Register or refresh a [`PushTarget`] under `push_topic_id`.
    ///
    /// Enforces:
    /// - strict SSRF + host allowlist validation,
    /// - constant-time `push_claim_token` ownership pinning (blocking topic hijack),
    /// - bounded TTL (`<= limits.max_ttl_ms`),
    /// - fail-closed global, per-client, and per-topic quotas with ZERO cross-tenant eviction.
    pub fn register(
        &mut self,
        topic_id: &str,
        claim_token: &str,
        req: RegisterPushTopicRequest,
        client_key: &str,
        now_ms: u64,
    ) -> CoordResult<RegisterPushTopicResponse> {
        validate_push_topic_id(topic_id)?;
        validate_push_secret_token("push_claim_token", claim_token)?;
        if !is_strict_64_lower_hex(&req.trigger_auth_hash) {
            return Err(CoordError::InvalidInput(
                "trigger_auth_hash must be 64 lowercase hex characters".to_owned(),
            ));
        }
        validate_push_target(
            &req.target,
            &self.allowed_webhook_relay_origins,
            self.allow_loopback,
        )?;

        let ttl_ms = match req.ttl_ms {
            Some(0) => {
                return Err(CoordError::InvalidInput(
                    "push topic ttl_ms must be >= 1".to_owned(),
                ));
            }
            Some(t) => t.min(self.limits.max_ttl_ms),
            None => self.limits.default_ttl_ms.min(self.limits.max_ttl_ms),
        };
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        let claim_hash = sha256(claim_token.as_bytes());
        let mut trigger_auth_hash = [0u8; 32];
        hex::decode_to_slice(&req.trigger_auth_hash, &mut trigger_auth_hash)
            .map_err(|_| CoordError::InvalidInput("invalid trigger_auth_hash hex".to_owned()))?;

        self.prune_expired(now_ms);

        if let Some(entry) = self.topics.get_mut(topic_id) {
            if !constant_time_eq(&entry.claim_hash, &claim_hash) {
                return Err(CoordError::Unauthorized(
                    "push topic claim token mismatch".to_owned(),
                ));
            }
            entry.trigger_auth_hash = trigger_auth_hash;
            entry.expires_at_ms = entry.expires_at_ms.max(expires_at_ms);

            if let Some(existing) = entry.targets.iter_mut().find(|t| t.target == req.target) {
                existing.expires_at_ms = expires_at_ms;
            } else {
                if entry.targets.len() >= self.limits.max_targets_per_topic {
                    return Err(CoordError::QuotaExceeded(format!(
                        "push topic reached max_targets_per_topic ({})",
                        self.limits.max_targets_per_topic
                    )));
                }
                entry.targets.push(RegisteredPushTarget {
                    target: req.target,
                    expires_at_ms,
                });
            }
            return Ok(RegisterPushTopicResponse {
                push_topic_id: topic_id.to_owned(),
                expires_at_ms: entry.expires_at_ms,
                target_count: entry.targets.len(),
            });
        }

        // New topic: enforce global and per-client quotas fail-closed (NEVER evict another tenant!).
        if self.topics.len() >= self.limits.max_topics {
            return Err(CoordError::QuotaExceeded(format!(
                "push registry reached global max_topics ({})",
                self.limits.max_topics
            )));
        }
        let owned_by_client = self
            .topics
            .values()
            .filter(|e| e.owner_client_key == client_key)
            .count();
        if owned_by_client >= self.limits.max_topics_per_client {
            return Err(CoordError::QuotaExceeded(format!(
                "client reached max_topics_per_client ({})",
                self.limits.max_topics_per_client
            )));
        }

        let entry = PushTopicEntry {
            claim_hash,
            trigger_auth_hash,
            owner_client_key: client_key.to_owned(),
            targets: vec![RegisteredPushTarget {
                target: req.target,
                expires_at_ms,
            }],
            expires_at_ms,
            trigger_bucket: TokenBucket::new(
                self.limits.trigger_burst_capacity,
                self.limits.trigger_refill_per_sec,
                now_ms,
            ),
            recent_collapse_tags: BTreeMap::new(),
        };
        self.topics.insert(topic_id.to_owned(), entry);

        Ok(RegisterPushTopicResponse {
            push_topic_id: topic_id.to_owned(),
            expires_at_ms,
            target_count: 1,
        })
    }

    /// Unregister `push_topic_id` after verifying constant-time `push_claim_token`.
    pub fn unregister(
        &mut self,
        topic_id: &str,
        claim_token: &str,
        now_ms: u64,
    ) -> CoordResult<()> {
        validate_push_topic_id(topic_id)?;
        validate_push_secret_token("push_claim_token", claim_token)?;
        self.prune_expired(now_ms);

        let claim_hash = sha256(claim_token.as_bytes());
        let Some(entry) = self.topics.get(topic_id) else {
            return Err(CoordError::NotFound);
        };
        if !constant_time_eq(&entry.claim_hash, &claim_hash) {
            return Err(CoordError::Unauthorized(
                "push topic claim token mismatch".to_owned(),
            ));
        }
        self.topics.remove(topic_id);
        Ok(())
    }

    /// Authenticate a trigger request, validate bounded opaque ciphertext, enforce per-topic
    /// coalescing + token-bucket rate limiting, and return the lock-free [`TriggerPlan`].
    pub fn prepare_trigger(
        &mut self,
        topic_id: &str,
        trigger_secret: &str,
        req: &TriggerPushRequest,
        now_ms: u64,
    ) -> CoordResult<TriggerPlan> {
        validate_push_topic_id(topic_id)?;
        validate_push_secret_token("push_trigger_secret", trigger_secret)?;
        validate_trigger_request(req, self.limits.max_ciphertext_bytes)?;
        self.prune_expired(now_ms);

        let provided_hash = sha256(trigger_secret.as_bytes());
        let Some(entry) = self.topics.get_mut(topic_id) else {
            return Err(CoordError::NotFound);
        };
        if !constant_time_eq(&entry.trigger_auth_hash, &provided_hash) {
            return Err(CoordError::Unauthorized(
                "push trigger secret mismatch".to_owned(),
            ));
        }

        // Prune expired collapse tags for this topic.
        let window_ms = self.limits.coalesce_window_ms;
        if window_ms > 0 {
            entry
                .recent_collapse_tags
                .retain(|_, ts| now_ms.saturating_sub(*ts) < window_ms);
        }

        // Coalesce identical collapse_tag_hex within coalesce_window_ms without burning upstream quota.
        if window_ms > 0
            && let Some(ref tag) = req.collapse_tag_hex
            && let Some(&last_ts) = entry.recent_collapse_tags.get(tag)
            && now_ms.saturating_sub(last_ts) < window_ms
        {
            return Ok(TriggerPlan::Coalesced {
                target_count: entry.targets.len(),
            });
        }

        // Enforce per-topic token-bucket rate limit.
        if !entry.trigger_bucket.try_consume(now_ms) {
            return Err(CoordError::RateLimited);
        }

        if window_ms > 0
            && let Some(ref tag) = req.collapse_tag_hex
        {
            if entry.recent_collapse_tags.len() >= MAX_COLLAPSE_TAGS_PER_TOPIC
                && let Some(oldest_key) = entry
                    .recent_collapse_tags
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
            {
                entry.recent_collapse_tags.remove(&oldest_key);
            }
            entry.recent_collapse_tags.insert(tag.clone(), now_ms);
        }

        let targets = entry.targets.iter().map(|t| t.target.clone()).collect();
        Ok(TriggerPlan::Dispatch { targets })
    }

    /// Automatically purge targets that upstream push gateways reported as `404`/`410 Gone`.
    pub fn purge_gone_targets(&mut self, topic_id: &str, gone_targets: &[PushTarget]) -> usize {
        if gone_targets.is_empty() {
            return 0;
        }
        let Some(entry) = self.topics.get_mut(topic_id) else {
            return 0;
        };
        let before = entry.targets.len();
        entry.targets.retain(|t| !gone_targets.contains(&t.target));
        let purged = before.saturating_sub(entry.targets.len());
        if entry.targets.is_empty() {
            self.topics.remove(topic_id);
        }
        purged
    }
}

/// Validate a [`TriggerPushRequest`] fail-closed.
pub fn validate_trigger_request(
    req: &TriggerPushRequest,
    max_ciphertext_bytes: usize,
) -> CoordResult<()> {
    let cap = max_ciphertext_bytes.min(MAX_PUSH_CIPHERTEXT_BYTES);
    if let Some(ref ct_b64) = req.ciphertext_b64 {
        let decoded = decode_base64(ct_b64).map_err(CoordError::Crypto)?;
        if decoded.is_empty() {
            return Err(CoordError::InvalidInput(
                "ciphertext_b64 must be non-empty or omitted for zero-content wake poke".to_owned(),
            ));
        }
        if decoded.len() > cap {
            return Err(CoordError::PayloadTooLarge);
        }
    }
    if let Some(ref tag) = req.collapse_tag_hex
        && !is_strict_32_lower_hex(tag)
    {
        return Err(CoordError::InvalidInput(
            "collapse_tag_hex must be 32 lowercase hexadecimal characters".to_owned(),
        ));
    }
    Ok(())
}

// ============================================================================
// Stateless 1st-Party Blind APNs Forwarder (ADR 0029 `[D89]`)
// ============================================================================

/// Wire request accepted by the stateless 1st-party blind APNs forwarder (`WebhookRelay` target).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlindApnsForwardRequest {
    pub opaque_routing_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapse_tag_hex: Option<String>,
    pub urgency: PushUrgency,
    pub push_type: PushType,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u32>,
}

/// Wire response returned by [`serve_blind_apns_forwarder_request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlindApnsForwardResponse {
    pub status: String,
    pub payload_bytes: usize,
}

/// Pluggable APNs HTTP/2 upstream sender used by [`BlindApnsForwarder`].
pub trait ApnsUpstream: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn send_apns<'a>(
        &'a self,
        device_token_hex: &'a str,
        sandbox: bool,
        apns_push_type: &'a str,
        apns_priority: u8,
        collapse_id: Option<&'a str>,
        expiration_epoch_secs: Option<u64>,
        payload_json: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = DispatchOutcome> + Send + 'a>>;
}

/// Build the strictly bounded (`<= 4096 B`) blind APNs JSON payload without inspecting any
/// plaintext. Sets `mutable-content: 1` for `Alert` (invoking iOS NSE decryption) and
/// `content-available: 1` for `Background` wake pokes.
pub fn build_blind_apns_payload_json(req: &BlindApnsForwardRequest) -> CoordResult<Vec<u8>> {
    if let Some(ref ct_b64) = req.ciphertext_b64 {
        let decoded = decode_base64(ct_b64).map_err(CoordError::Crypto)?;
        if decoded.is_empty() {
            return Err(CoordError::InvalidInput(
                "ciphertext_b64 must not be empty when present".to_owned(),
            ));
        }
        if decoded.len() > MAX_PUSH_CIPHERTEXT_BYTES {
            return Err(CoordError::PayloadTooLarge);
        }
    }
    if let Some(ref tag) = req.collapse_tag_hex
        && !is_strict_32_lower_hex(tag)
    {
        return Err(CoordError::InvalidInput(
            "collapse_tag_hex must be 32 lowercase hex characters".to_owned(),
        ));
    }

    let payload = match req.push_type {
        PushType::Alert => {
            let mut obj = serde_json::json!({
                "aps": {
                    "mutable-content": 1,
                    "alert": {
                        "title": "New notification",
                        "body": "Encrypted update"
                    }
                }
            });
            if let Some(ref ct_b64) = req.ciphertext_b64 {
                obj["ct"] = serde_json::Value::String(ct_b64.clone());
            }
            obj
        }
        PushType::Background => {
            let mut obj = serde_json::json!({
                "aps": {
                    "content-available": 1
                }
            });
            if let Some(ref ct_b64) = req.ciphertext_b64 {
                obj["ct"] = serde_json::Value::String(ct_b64.clone());
            }
            obj
        }
    };

    let encoded =
        serde_json::to_vec(&payload).map_err(|e| CoordError::Serialization(e.to_string()))?;
    if encoded.len() > MAX_APNS_PAYLOAD_BYTES {
        return Err(CoordError::PayloadTooLarge);
    }
    Ok(encoded)
}

/// Stateless 1st-party blind APNs forwarder (`[D89]`).
///
/// Holds ZERO per-user state, NEVER inspects plaintext, validates strict bounded opaque APNs
/// payload caps (`<= 4096 B`), optionally enforces constant-time bearer authentication, and
/// forwards directly to [`ApnsUpstream`].
pub struct BlindApnsForwarder<U: ApnsUpstream> {
    upstream: U,
    bearer_token_hash: Option<[u8; 32]>,
}

impl<U: ApnsUpstream> BlindApnsForwarder<U> {
    pub fn new(upstream: U, bearer_token: Option<&str>) -> CoordResult<Self> {
        let bearer_token_hash = match bearer_token {
            Some(tok) => {
                validate_push_secret_token("blind_apns_bearer_token", tok)?;
                Some(sha256(tok.as_bytes()))
            }
            None => None,
        };
        Ok(Self {
            upstream,
            bearer_token_hash,
        })
    }

    pub fn verify_authorization(&self, auth_header: Option<&str>) -> CoordResult<()> {
        let Some(expected_hash) = self.bearer_token_hash else {
            return Ok(());
        };
        let Some(raw) = auth_header else {
            return Err(CoordError::Unauthorized(
                "missing Authorization bearer token for blind APNs forwarder".to_owned(),
            ));
        };
        let Some(token) = raw.strip_prefix("Bearer ") else {
            return Err(CoordError::Unauthorized(
                "invalid Authorization scheme (expected Bearer)".to_owned(),
            ));
        };
        let got_hash = sha256(token.as_bytes());
        if !constant_time_eq(&expected_hash, &got_hash) {
            return Err(CoordError::Unauthorized(
                "invalid blind APNs forwarder bearer token".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validate and statelessly forward one [`BlindApnsForwardRequest`] to [`ApnsUpstream`].
    pub async fn forward(
        &self,
        auth_header: Option<&str>,
        req: &BlindApnsForwardRequest,
        now_secs: u64,
    ) -> CoordResult<(DispatchOutcome, usize)> {
        self.verify_authorization(auth_header)?;
        validate_apns_device_token_hex(&req.opaque_routing_token)?;
        let payload_json = build_blind_apns_payload_json(req)?;
        let apns_push_type = match req.push_type {
            PushType::Alert => "alert",
            PushType::Background => "background",
        };
        let apns_priority = match (req.push_type, req.urgency) {
            (PushType::Alert, PushUrgency::High) => 10,
            _ => 5,
        };
        let expiration_epoch_secs = req
            .ttl_secs
            .map(|ttl| now_secs.saturating_add(u64::from(ttl)));
        let outcome = self
            .upstream
            .send_apns(
                &req.opaque_routing_token,
                req.sandbox,
                apns_push_type,
                apns_priority,
                req.collapse_tag_hex.as_deref(),
                expiration_epoch_secs,
                &payload_json,
            )
            .await;
        Ok((outcome, payload_json.len()))
    }
}

/// Stateless HTTP handler helper for mounting a 1st-party blind APNs forwarder (`[D89]`).
pub async fn serve_blind_apns_forwarder_request<U: ApnsUpstream>(
    forwarder: &BlindApnsForwarder<U>,
    headers: &HeaderMap,
    body: &[u8],
    now_secs: u64,
) -> CoordResult<BlindApnsForwardResponse> {
    if body.len() > 8 * 1024 {
        return Err(CoordError::PayloadTooLarge);
    }
    let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());
    let req: BlindApnsForwardRequest =
        serde_json::from_slice(body).map_err(|e| CoordError::Serialization(e.to_string()))?;
    let (outcome, payload_bytes) = forwarder.forward(auth_header, &req, now_secs).await?;
    match outcome {
        DispatchOutcome::Delivered => Ok(BlindApnsForwardResponse {
            status: "delivered".to_owned(),
            payload_bytes,
        }),
        DispatchOutcome::Gone => Err(CoordError::HttpStatus {
            status: 410,
            message: "APNs device token unregistered (410 Gone)".to_owned(),
        }),
        DispatchOutcome::TransientError(msg) => Err(CoordError::Transport(msg)),
    }
}
