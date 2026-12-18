//! Authentication and endpoint resolution for AI Studio and Vertex AI (ADR 0009, `[D38]`, PR-08).

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult};
use futures::StreamExt;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde::Deserialize;
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

/// Default base URL for the Gemini Developer API (AI Studio).
pub const DEFAULT_AI_STUDIO_BASE_URL: &str = "https://generativelanguage.googleapis.com";

/// Default Vertex AI location when `GOOGLE_CLOUD_LOCATION` is unset (`[D38]`).
pub const DEFAULT_VERTEX_LOCATION: &str = "global";

/// Default Google OAuth2 token exchange endpoint for ADC `authorized_user` credentials (`[D38]`).
pub const DEFAULT_OAUTH2_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// HTTP header carrying the AI Studio API key (never placed in URL query strings).
pub const API_KEY_HEADER: &str = "x-goog-api-key";

/// HTTP header carrying the Google Cloud quota/billing project for Vertex AI ADC requests (`[D38]`).
pub const QUOTA_PROJECT_HEADER: &str = "x-goog-user-project";

/// Environment variable for AI Studio API key authentication.
pub const ENV_GEMINI_API_KEY: &str = "GEMINI_API_KEY";

/// Fallback environment variable for AI Studio API key authentication when `GEMINI_API_KEY` is unset.
pub const ENV_GOOGLE_API_KEY: &str = "GOOGLE_API_KEY";

/// Optional override for AI Studio base URL.
pub const ENV_GEMINI_API_BASE_URL: &str = "GEMINI_API_BASE_URL";

/// Environment variable for Vertex AI Google Cloud project ID.
pub const ENV_GOOGLE_CLOUD_PROJECT: &str = "GOOGLE_CLOUD_PROJECT";

/// Environment variable for Vertex AI location/region (for example `us-central1` or `global`).
pub const ENV_GOOGLE_CLOUD_LOCATION: &str = "GOOGLE_CLOUD_LOCATION";

/// Optional pre-supplied OAuth bearer access token for Vertex AI.
pub const ENV_GOOGLE_OAUTH_ACCESS_TOKEN: &str = "GOOGLE_OAUTH_ACCESS_TOKEN";

/// Optional explicit path to a Google Application Default Credentials JSON file.
pub const ENV_GOOGLE_APPLICATION_CREDENTIALS: &str = "GOOGLE_APPLICATION_CREDENTIALS";

/// Optional override for the local gcloud configuration directory (defaults to `$HOME/.config/gcloud`).
pub const ENV_CLOUDSDK_CONFIG: &str = "CLOUDSDK_CONFIG";

/// Refresh cached OAuth2 access tokens when within 60 seconds of expiry.
const DEFAULT_OAUTH2_REFRESH_SKEW: Duration = Duration::from_secs(60);

/// Upper bound on bytes read from an OAuth2 token endpoint response.
const MAX_OAUTH2_RESPONSE_BYTES: usize = 16 * 1024;

/// Connect timeout for OAuth2 token exchange HTTP requests (proposed operational default).
const OAUTH2_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Total request timeout for OAuth2 token exchange HTTP requests (proposed operational default).
const OAUTH2_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default execution timeout for `gcloud auth application-default print-access-token`
/// (proposed operational default matching `OAUTH2_REQUEST_TIMEOUT`).
const DEFAULT_GCLOUD_ADC_TIMEOUT: Duration = Duration::from_secs(30);

/// Async provider of OAuth2 bearer access tokens for Vertex AI authentication (ADR 0009).
#[async_trait]
pub trait TokenProvider: Send + Sync + fmt::Debug {
    /// Return a fresh or cached OAuth2 bearer token (without the `Bearer ` prefix).
    async fn access_token(&self) -> CoreResult<String>;

    /// Evict a cached bearer token that was rejected with HTTP `401 Unauthorized`.
    ///
    /// Returns `true` when the provider can supply a refreshed token on the next
    /// `access_token()` call, or `false` for static/unrefreshable providers.
    async fn invalidate_token(&self, _failed_token: &str) -> bool {
        false
    }
}

/// Static bearer token provider suitable for injected tokens and deterministic tests.
#[derive(Clone)]
pub struct StaticTokenProvider {
    token: String,
}

impl StaticTokenProvider {
    /// Construct a static bearer token provider.
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

impl fmt::Debug for StaticTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTokenProvider")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
impl TokenProvider for StaticTokenProvider {
    async fn access_token(&self) -> CoreResult<String> {
        let trimmed = self.token.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Model(
                "Vertex AI bearer access token must not be empty".to_owned(),
            ));
        }
        Ok(trimmed.to_owned())
    }
}

/// Token provider backed by `gcloud auth application-default print-access-token`.
#[derive(Debug, Clone)]
pub struct GcloudAdcTokenProvider {
    program: String,
    args: Vec<String>,
    timeout: Duration,
}

impl Default for GcloudAdcTokenProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl GcloudAdcTokenProvider {
    /// Create a provider invoking `gcloud auth application-default print-access-token`.
    pub fn new() -> Self {
        Self {
            program: "gcloud".to_owned(),
            args: vec![
                "auth".to_owned(),
                "application-default".to_owned(),
                "print-access-token".to_owned(),
            ],
            timeout: DEFAULT_GCLOUD_ADC_TIMEOUT,
        }
    }

    /// Create a provider with a custom command and argument list (useful for testing).
    pub fn with_command(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            timeout: DEFAULT_GCLOUD_ADC_TIMEOUT,
        }
    }

    /// Override the bounded execution timeout for the token helper command.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl TokenProvider for GcloudAdcTokenProvider {
    async fn access_token(&self) -> CoreResult<String> {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let child = cmd.spawn().map_err(|err| {
            CoreError::Model(format!(
                "failed to invoke '{}' for Vertex AI ADC token: {err}",
                self.program
            ))
        })?;

        let output = tokio::time::timeout(self.timeout, child.wait_with_output())
            .await
            .map_err(|_| {
                CoreError::Model(format!(
                    "Vertex AI ADC token command '{}' timed out after {}ms",
                    self.program,
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|err| {
                CoreError::Model(format!(
                    "failed waiting on '{}' for Vertex AI ADC token: {err}",
                    self.program
                ))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            return Err(CoreError::Model(format!(
                "Vertex AI ADC token command '{}' exited with {}: {}",
                self.program,
                output.status,
                if detail.is_empty() {
                    "no stderr output"
                } else {
                    detail
                }
            )));
        }

        let stdout = String::from_utf8(output.stdout).map_err(|err| {
            CoreError::Model(format!(
                "Vertex AI ADC token command returned invalid UTF-8: {err}"
            ))
        })?;
        let token = stdout.trim();
        if token.is_empty() {
            return Err(CoreError::Model(
                "Vertex AI ADC token command returned an empty access token".to_owned(),
            ));
        }
        Ok(token.to_owned())
    }
}

/// Parsed Google Application Default Credentials (`type == "authorized_user"`, `[D38]`).
#[derive(Clone, PartialEq, Eq)]
pub struct AdcAuthorizedUserCredentials {
    pub client_id: String,
    pub client_secret: String,
    pub refresh_token: String,
    pub quota_project_id: Option<String>,
    pub universe_domain: Option<String>,
}

impl fmt::Debug for AdcAuthorizedUserCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdcAuthorizedUserCredentials")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("quota_project_id", &self.quota_project_id)
            .field("universe_domain", &self.universe_domain)
            .finish()
    }
}

#[derive(Deserialize)]
struct RawAdcFile {
    #[serde(rename = "type")]
    credential_type: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    refresh_token: Option<String>,
    quota_project_id: Option<String>,
    universe_domain: Option<String>,
}

enum ParsedAdcFile {
    AuthorizedUser(AdcAuthorizedUserCredentials),
    UnsupportedType(String),
}

fn parse_adc_json_inner(raw: &str, source_label: &str) -> CoreResult<ParsedAdcFile> {
    let parsed: RawAdcFile = serde_json::from_str(raw).map_err(|err| {
        CoreError::Model(format!(
            "configuration error: malformed ADC JSON in {source_label}: {err}"
        ))
    })?;

    let cred_type = non_empty_trimmed(parsed.credential_type).ok_or_else(|| {
        CoreError::Model(format!(
            "configuration error: ADC JSON in {source_label} is missing required field 'type'"
        ))
    })?;

    if cred_type != "authorized_user" {
        return Ok(ParsedAdcFile::UnsupportedType(cred_type));
    }

    let client_id = non_empty_trimmed(parsed.client_id).ok_or_else(|| {
        CoreError::Model(format!(
            "configuration error: ADC authorized_user JSON in {source_label} is missing non-empty 'client_id'"
        ))
    })?;
    let client_secret = non_empty_trimmed(parsed.client_secret).ok_or_else(|| {
        CoreError::Model(format!(
            "configuration error: ADC authorized_user JSON in {source_label} is missing non-empty 'client_secret'"
        ))
    })?;
    let refresh_token = non_empty_trimmed(parsed.refresh_token).ok_or_else(|| {
        CoreError::Model(format!(
            "configuration error: ADC authorized_user JSON in {source_label} is missing non-empty 'refresh_token'"
        ))
    })?;
    let quota_project_id = non_empty_trimmed(parsed.quota_project_id);
    if let Some(ref qp) = quota_project_id {
        validate_path_segment("ADC quota_project_id", qp)?;
    }
    let universe_domain = non_empty_trimmed(parsed.universe_domain);

    Ok(ParsedAdcFile::AuthorizedUser(
        AdcAuthorizedUserCredentials {
            client_id,
            client_secret,
            refresh_token,
            quota_project_id,
            universe_domain,
        },
    ))
}

impl AdcAuthorizedUserCredentials {
    /// Parse standard Google ADC JSON (`type == "authorized_user"`).
    pub fn from_json_str(raw: &str) -> CoreResult<Self> {
        match parse_adc_json_inner(raw, "ADC credentials")? {
            ParsedAdcFile::AuthorizedUser(creds) => Ok(creds),
            ParsedAdcFile::UnsupportedType(other) => Err(CoreError::Model(format!(
                "configuration error: unsupported ADC credential type '{other}' (expected 'authorized_user')"
            ))),
        }
    }

    /// Load and parse standard Google ADC JSON (`type == "authorized_user"`) from disk.
    pub fn from_file(path: &Path) -> CoreResult<Self> {
        let label = format!("'{}'", path.display());
        let raw = std::fs::read_to_string(path).map_err(|err| {
            CoreError::Model(format!(
                "configuration error: failed to read ADC credentials file {label}: {err}"
            ))
        })?;
        match parse_adc_json_inner(&raw, &label)? {
            ParsedAdcFile::AuthorizedUser(creds) => Ok(creds),
            ParsedAdcFile::UnsupportedType(other) => Err(CoreError::Model(format!(
                "configuration error: unsupported ADC credential type '{other}' in {label} (expected 'authorized_user')"
            ))),
        }
    }
}

struct CachedAccessToken {
    access_token: String,
    expires_at_mono: Instant,
    expires_at_wall: SystemTime,
}

impl CachedAccessToken {
    /// Returns `true` only if BOTH monotonic and wall-clock expiry remain beyond `refresh_skew`.
    ///
    /// Checking both clocks prevents serving expired tokens after OS sleep/suspend (where
    /// monotonic clocks may pause) and after backward wall-clock jumps.
    fn is_fresh(&self, now_mono: Instant, now_wall: SystemTime, refresh_skew: Duration) -> bool {
        let mono_remaining = self.expires_at_mono.saturating_duration_since(now_mono);
        let wall_remaining = self
            .expires_at_wall
            .duration_since(now_wall)
            .unwrap_or(Duration::ZERO);
        mono_remaining > refresh_skew && wall_remaining > refresh_skew
    }
}

#[derive(Deserialize)]
struct OAuth2TokenResponse {
    access_token: Option<String>,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct OAuth2ErrorResponse {
    error: Option<String>,
    error_description: Option<String>,
    access_token: Option<String>,
}

/// Pure-Rust OAuth2 refresh-token provider for Google ADC `authorized_user` credentials (`[D38]`).
///
/// Exchanges `refresh_token` directly against Google's OAuth2 token endpoint with redirects
/// disabled, caches the resulting bearer token in memory, and refreshes automatically when within
/// 60 seconds of expiry.
#[derive(Clone)]
pub struct AdcAuthorizedUserTokenProvider {
    credentials: AdcAuthorizedUserCredentials,
    token_url: String,
    http: reqwest::Client,
    cache: Arc<AsyncMutex<Option<CachedAccessToken>>>,
    refresh_skew: Duration,
}

impl fmt::Debug for AdcAuthorizedUserTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdcAuthorizedUserTokenProvider")
            .field("credentials", &self.credentials)
            .field("token_url", &self.token_url)
            .field("refresh_skew", &self.refresh_skew)
            .finish()
    }
}

impl AdcAuthorizedUserTokenProvider {
    /// Construct a provider targeting the default Google OAuth2 token endpoint.
    pub fn new(credentials: AdcAuthorizedUserCredentials) -> CoreResult<Self> {
        Self::with_token_url(credentials, DEFAULT_OAUTH2_TOKEN_URL)
    }

    /// Construct a provider with a custom OAuth2 token endpoint URL (useful for loopback tests).
    pub fn with_token_url(
        credentials: AdcAuthorizedUserCredentials,
        token_url: impl Into<String>,
    ) -> CoreResult<Self> {
        if credentials.client_id.trim().is_empty()
            || credentials.client_secret.trim().is_empty()
            || credentials.refresh_token.trim().is_empty()
        {
            return Err(CoreError::Model(
                "configuration error: ADC authorized_user credentials require non-empty client_id, client_secret, and refresh_token".to_owned(),
            ));
        }

        let token_url = token_url.into();
        validate_base_url(&token_url, None).map_err(|err| {
            CoreError::Model(redact_adc_secrets(
                &err.to_string(),
                &credentials.client_secret,
                &credentials.refresh_token,
                &[],
            ))
        })?;

        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(OAUTH2_CONNECT_TIMEOUT)
            .timeout(OAUTH2_REQUEST_TIMEOUT)
            .build()
            .map_err(|err| {
                CoreError::Model(format!("failed to initialize OAuth2 HTTP client: {err}"))
            })?;

        Ok(Self {
            credentials,
            token_url: token_url.trim().to_owned(),
            http,
            cache: Arc::new(AsyncMutex::new(None)),
            refresh_skew: DEFAULT_OAUTH2_REFRESH_SKEW,
        })
    }

    /// Override the expiry refresh margin (defaults to 60 seconds).
    pub fn with_refresh_skew(mut self, refresh_skew: Duration) -> Self {
        self.refresh_skew = refresh_skew;
        self
    }

    /// Configured OAuth2 token endpoint URL.
    pub fn token_url(&self) -> &str {
        &self.token_url
    }

    /// Underlying ADC credentials (secrets redacted in `Debug`).
    pub fn credentials(&self) -> &AdcAuthorizedUserCredentials {
        &self.credentials
    }

    fn redact(&self, text: &str, extra_secrets: &[&str]) -> String {
        redact_adc_secrets(
            text,
            &self.credentials.client_secret,
            &self.credentials.refresh_token,
            extra_secrets,
        )
    }

    async fn exchange_refresh_token(
        &self,
        prev_access_token: Option<&str>,
    ) -> CoreResult<CachedAccessToken> {
        let fetch_started_mono = Instant::now();
        let fetch_started_wall = SystemTime::now();
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", self.credentials.client_id.trim())
            .append_pair("client_secret", self.credentials.client_secret.trim())
            .append_pair("refresh_token", self.credentials.refresh_token.trim())
            .append_pair("grant_type", "refresh_token")
            .finish();

        let prev_secrets: Vec<&str> = prev_access_token.into_iter().collect();

        let response = self
            .http
            .post(&self.token_url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(form_body)
            .send()
            .await
            .map_err(|err| {
                CoreError::Model(self.redact(
                    &format!("Vertex AI ADC OAuth2 token refresh transport error: {err}"),
                    &prev_secrets,
                ))
            })?;

        let status = response.status();
        let mut collected = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| {
                CoreError::Model(self.redact(
                    &format!("Vertex AI ADC OAuth2 token response stream error: {err}"),
                    &prev_secrets,
                ))
            })?;
            let remaining = MAX_OAUTH2_RESPONSE_BYTES.saturating_sub(collected.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            collected.extend_from_slice(&chunk[..take]);
        }

        if !status.is_success() {
            let raw = String::from_utf8_lossy(&collected);
            let parsed_err = serde_json::from_str::<OAuth2ErrorResponse>(&raw).ok();
            let mut extra_secrets = prev_secrets;
            if let Some(tok) = parsed_err
                .as_ref()
                .and_then(|e| e.access_token.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                extra_secrets.push(tok);
            }
            let detail = match parsed_err.as_ref() {
                Some(e) if e.error.is_some() || e.error_description.is_some() => {
                    match (e.error.as_deref(), e.error_description.as_deref()) {
                        (Some(code), Some(desc)) => format!("{code}: {desc}"),
                        (Some(code), None) => code.to_owned(),
                        (None, Some(desc)) => desc.to_owned(),
                        (None, None) => "unknown OAuth2 error".to_owned(),
                    }
                }
                _ => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        "empty response body".to_owned()
                    } else {
                        trimmed.to_owned()
                    }
                }
            };
            let safe_detail = self.redact(&detail, &extra_secrets);
            return Err(CoreError::Model(format!(
                "Vertex AI ADC OAuth2 token refresh failed (HTTP {}): {safe_detail}",
                status.as_u16()
            )));
        }

        let raw = std::str::from_utf8(&collected).map_err(|err| {
            CoreError::Model(format!(
                "Vertex AI ADC OAuth2 token endpoint returned invalid UTF-8: {err}"
            ))
        })?;
        let token_resp: OAuth2TokenResponse = serde_json::from_str(raw).map_err(|err| {
            CoreError::Model(self.redact(
                &format!("Vertex AI ADC OAuth2 token endpoint returned malformed JSON: {err}"),
                &prev_secrets,
            ))
        })?;

        let raw_token = token_resp.access_token.unwrap_or_default();
        let trimmed_token = raw_token.trim();
        if trimmed_token.is_empty() {
            return Err(CoreError::Model(
                "Vertex AI ADC OAuth2 token endpoint returned an empty access_token".to_owned(),
            ));
        }
        if !trimmed_token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(CoreError::Model(
                "Vertex AI ADC OAuth2 token endpoint returned an access_token containing invalid characters".to_owned(),
            ));
        }

        let expires_in = token_resp.expires_in.unwrap_or(0);
        let ttl = Duration::from_secs(expires_in);
        let expires_at_mono = fetch_started_mono.checked_add(ttl).ok_or_else(|| {
            CoreError::Model("OAuth2 token response contained out-of-range expires_in".to_owned())
        })?;
        let expires_at_wall = fetch_started_wall.checked_add(ttl).ok_or_else(|| {
            CoreError::Model("OAuth2 token response contained out-of-range expires_in".to_owned())
        })?;
        Ok(CachedAccessToken {
            access_token: trimmed_token.to_owned(),
            expires_at_mono,
            expires_at_wall,
        })
    }
}

#[async_trait]
impl TokenProvider for AdcAuthorizedUserTokenProvider {
    async fn access_token(&self) -> CoreResult<String> {
        let mut cache = self.cache.lock().await;
        let now_mono = Instant::now();
        let now_wall = SystemTime::now();
        if let Some(cached) = cache.as_ref()
            && cached.is_fresh(now_mono, now_wall, self.refresh_skew)
        {
            return Ok(cached.access_token.clone());
        }

        let prev_token = cache.as_ref().map(|c| c.access_token.as_str());
        let fresh = self.exchange_refresh_token(prev_token).await?;
        let token = fresh.access_token.clone();
        *cache = Some(fresh);
        Ok(token)
    }

    async fn invalidate_token(&self, failed_token: &str) -> bool {
        let trimmed_failed = failed_token.trim();
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.as_ref()
            && cached.access_token == trimmed_failed
        {
            *cache = None;
        }
        true
    }
}

/// Authentication mode for the native Gemini REST/SSE client (ADR 0009, `[D38]`).
#[derive(Clone)]
pub enum GeminiAuth {
    /// Gemini Developer API (AI Studio), passing the API key strictly in `x-goog-api-key`.
    ApiKey { api_key: String, base_url: String },
    /// Google Cloud Vertex AI, passing an OAuth2 bearer token in `Authorization` and optional
    /// billing/quota project in `x-goog-user-project`.
    VertexAi {
        project: String,
        location: String,
        quota_project: Option<String>,
        token_provider: Arc<dyn TokenProvider>,
    },
}

impl fmt::Debug for GeminiAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKey { base_url, .. } => f
                .debug_struct("GeminiAuth::ApiKey")
                .field("api_key", &"[REDACTED]")
                .field("base_url", base_url)
                .finish(),
            Self::VertexAi {
                project,
                location,
                quota_project,
                token_provider,
            } => f
                .debug_struct("GeminiAuth::VertexAi")
                .field("project", project)
                .field("location", location)
                .field("quota_project", quota_project)
                .field("token_provider", token_provider)
                .finish(),
        }
    }
}

/// Resolved request auth header plus optional quota project and secret value to redact from errors.
pub(crate) struct ResolvedAuthHeader {
    pub(crate) header_name: &'static str,
    pub(crate) header_value: String,
    pub(crate) quota_project: Option<String>,
    pub(crate) secret_to_redact: String,
}

impl fmt::Debug for ResolvedAuthHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAuthHeader")
            .field("header_name", &self.header_name)
            .field("header_value", &"[REDACTED]")
            .field("quota_project", &self.quota_project)
            .finish()
    }
}

impl GeminiAuth {
    /// Construct AI Studio API-key authentication using the default Gemini Developer API endpoint.
    pub fn api_key(api_key: impl Into<String>) -> Self {
        Self::ApiKey {
            api_key: api_key.into(),
            base_url: DEFAULT_AI_STUDIO_BASE_URL.to_owned(),
        }
    }

    /// Construct AI Studio API-key authentication with an explicit base URL.
    pub fn api_key_with_base_url(api_key: impl Into<String>, base_url: impl Into<String>) -> Self {
        Self::ApiKey {
            api_key: api_key.into(),
            base_url: base_url.into(),
        }
    }

    /// Construct Vertex AI authentication using an explicit `TokenProvider`.
    pub fn vertex_ai(
        project: impl Into<String>,
        location: impl Into<String>,
        token_provider: Arc<dyn TokenProvider>,
    ) -> Self {
        Self::VertexAi {
            project: project.into(),
            location: location.into(),
            quota_project: None,
            token_provider,
        }
    }

    /// Construct Vertex AI authentication using `gcloud auth application-default print-access-token`.
    pub fn vertex_adc(project: impl Into<String>, location: impl Into<String>) -> Self {
        Self::VertexAi {
            project: project.into(),
            location: location.into(),
            quota_project: None,
            token_provider: Arc::new(GcloudAdcTokenProvider::new()),
        }
    }

    /// Attach an explicit `x-goog-user-project` quota project header to Vertex AI requests.
    pub fn with_quota_project(mut self, quota_project: impl Into<String>) -> Self {
        if let Self::VertexAi {
            quota_project: slot,
            ..
        } = &mut self
        {
            *slot = Some(quota_project.into());
        }
        self
    }

    /// Resolve authentication from process environment variables and local gcloud workspace (`[D38]`, `PR-08`).
    ///
    /// Precedence:
    /// 1. `GEMINI_API_KEY`, then `GOOGLE_API_KEY` (with optional `GEMINI_API_BASE_URL`) -> AI Studio.
    /// 2. Local ADC file (`GOOGLE_APPLICATION_CREDENTIALS` if set, else `<gcloud_config_dir>/application_default_credentials.json`,
    ///    where `<gcloud_config_dir>` is `$CLOUDSDK_CONFIG` or `$HOME/.config/gcloud`).
    /// 3. Vertex AI project: `GOOGLE_CLOUD_PROJECT` -> ADC `quota_project_id` -> `[core] project` in
    ///    active gcloud configuration (`<gcloud_config_dir>/configurations/config_<active>`).
    /// 4. Vertex AI location: `GOOGLE_CLOUD_LOCATION` -> `"global"`.
    /// 5. Vertex AI token provider: `GOOGLE_OAUTH_ACCESS_TOKEN` -> ADC `authorized_user` native OAuth2
    ///    refresh -> `gcloud` CLI fallback (only when `GOOGLE_CLOUD_PROJECT` was explicitly set).
    pub fn from_env() -> CoreResult<Self> {
        let default_gcloud_dir = non_empty_trimmed(std::env::var("HOME").ok())
            .map(|home| PathBuf::from(home).join(".config").join("gcloud"));
        Self::from_env_with_paths(|key| std::env::var(key).ok(), default_gcloud_dir.as_deref())
    }

    /// Pure, deterministic env-only lookup helper for `from_env()` unit tests (ignores host `$HOME/.config/gcloud`).
    pub fn from_env_lookup<F>(lookup: F) -> CoreResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_env_with_paths(lookup, None)
    }

    /// Deterministic lookup helper supporting explicit default gcloud config directory paths for ADC/gcloud tests.
    pub fn from_env_with_paths<F>(
        lookup: F,
        default_gcloud_config_dir: Option<&Path>,
    ) -> CoreResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        // 1. AI Studio API key takes highest precedence.
        if let Some(api_key) = non_empty_trimmed(lookup(ENV_GEMINI_API_KEY))
            .or_else(|| non_empty_trimmed(lookup(ENV_GOOGLE_API_KEY)))
        {
            let base_url = non_empty_trimmed(lookup(ENV_GEMINI_API_BASE_URL))
                .unwrap_or_else(|| DEFAULT_AI_STUDIO_BASE_URL.to_owned());
            validate_base_url(&base_url, Some(&api_key))?;
            return Ok(Self::ApiKey { api_key, base_url });
        }

        let env_project = non_empty_trimmed(lookup(ENV_GOOGLE_CLOUD_PROJECT));
        let env_location = non_empty_trimmed(lookup(ENV_GOOGLE_CLOUD_LOCATION));
        let env_oauth_token = non_empty_trimmed(lookup(ENV_GOOGLE_OAUTH_ACCESS_TOKEN));

        let gcloud_config_dir = non_empty_trimmed(lookup(ENV_CLOUDSDK_CONFIG))
            .map(PathBuf::from)
            .or_else(|| default_gcloud_config_dir.map(Path::to_path_buf));

        // 2. Discover local ADC file.
        let adc_creds: Option<AdcAuthorizedUserCredentials> = if let Some(explicit_path) =
            non_empty_trimmed(lookup(ENV_GOOGLE_APPLICATION_CREDENTIALS))
        {
            // Explicit GOOGLE_APPLICATION_CREDENTIALS must exist and parse cleanly (PR-08).
            Some(AdcAuthorizedUserCredentials::from_file(Path::new(
                &explicit_path,
            ))?)
        } else if let Some(ref dir) = gcloud_config_dir {
            let default_adc_path = dir.join("application_default_credentials.json");
            match std::fs::read_to_string(&default_adc_path) {
                Ok(raw) => {
                    let label = format!("'{}'", default_adc_path.display());
                    match parse_adc_json_inner(&raw, &label)? {
                        ParsedAdcFile::AuthorizedUser(creds) => Some(creds),
                        ParsedAdcFile::UnsupportedType(other) => {
                            if env_project.is_some() || env_oauth_token.is_some() {
                                None
                            } else {
                                return Err(CoreError::Model(format!(
                                    "configuration error: unsupported ADC credential type '{other}' in {label} (expected 'authorized_user')"
                                )));
                            }
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(CoreError::Model(format!(
                        "configuration error: failed to read gcloud ADC file '{}': {err}",
                        default_adc_path.display()
                    )));
                }
            }
        } else {
            None
        };

        // 3. Select Vertex AI token provider.
        let token_provider: Arc<dyn TokenProvider> = if let Some(token) = env_oauth_token {
            Arc::new(StaticTokenProvider::new(token))
        } else if let Some(ref creds) = adc_creds {
            Arc::new(AdcAuthorizedUserTokenProvider::new(creds.clone())?)
        } else if env_project.is_some() {
            Arc::new(GcloudAdcTokenProvider::new())
        } else {
            if env_location.is_some() {
                return Err(CoreError::Model(format!(
                    "configuration error: {ENV_GOOGLE_CLOUD_LOCATION} is set, but {ENV_GOOGLE_CLOUD_PROJECT} is missing and no gcloud ADC credentials were found"
                )));
            }
            return Err(CoreError::Model(format!(
                "configuration error: Gemini authentication is not configured; set {ENV_GEMINI_API_KEY} (or {ENV_GOOGLE_API_KEY}) for AI Studio, configure local gcloud ADC (`gcloud auth application-default login`), or set {ENV_GOOGLE_CLOUD_PROJECT} for Vertex AI"
            )));
        };

        // 4. Discover Vertex AI project: env -> ADC quota_project_id -> active gcloud config.
        let adc_quota_project = adc_creds.as_ref().and_then(|c| c.quota_project_id.clone());
        let project = match env_project.or_else(|| adc_quota_project.clone()) {
            Some(proj) => proj,
            None => match gcloud_config_dir.as_deref() {
                Some(dir) => match read_gcloud_active_project(dir)? {
                    Some(proj) => proj,
                    None => {
                        return Err(CoreError::Model(format!(
                            "configuration error: Vertex AI credentials found, but no {ENV_GOOGLE_CLOUD_PROJECT}, ADC quota_project_id, or active gcloud core project is configured"
                        )));
                    }
                },
                None => {
                    return Err(CoreError::Model(format!(
                        "configuration error: Vertex AI credentials found, but no {ENV_GOOGLE_CLOUD_PROJECT}, ADC quota_project_id, or active gcloud core project is configured"
                    )));
                }
            },
        };

        // 5. Discover Vertex AI location (defaults to "global").
        let location = env_location.unwrap_or_else(|| DEFAULT_VERTEX_LOCATION.to_owned());

        validate_path_segment("Vertex AI project", &project)?;
        validate_path_segment("Vertex AI location", &location)?;

        // 6. Populate x-goog-user-project quota header from ADC quota_project_id or resolved project.
        let quota_project = adc_quota_project.or_else(|| Some(project.clone()));
        if let Some(ref qp) = quota_project {
            validate_path_segment("Vertex AI quota project", qp)?;
        }

        Ok(Self::VertexAi {
            project,
            location,
            quota_project,
            token_provider,
        })
    }

    /// Resolve and validate the effective base URL (without trailing slash) for the active auth mode.
    fn effective_base_url(
        &self,
        base_url_override: Option<&str>,
    ) -> CoreResult<(String, Option<&str>)> {
        match self {
            Self::ApiKey { api_key, base_url } => {
                let trimmed_key = api_key.trim();
                if trimmed_key.is_empty() {
                    return Err(CoreError::Model(
                        "configuration error: Gemini API key must not be empty".to_owned(),
                    ));
                }
                let raw_base = base_url_override.unwrap_or(base_url.as_str());
                validate_base_url(raw_base, Some(trimmed_key))?;
                Ok((
                    raw_base.trim().trim_end_matches('/').to_owned(),
                    Some(trimmed_key),
                ))
            }
            Self::VertexAi {
                project, location, ..
            } => {
                validate_path_segment("Vertex AI project", project)?;
                validate_path_segment("Vertex AI location", location)?;
                let effective_base = match base_url_override {
                    Some(override_url) => {
                        validate_base_url(override_url, None)?;
                        override_url.trim().trim_end_matches('/').to_owned()
                    }
                    None if location == "global" => "https://aiplatform.googleapis.com".to_owned(),
                    None => format!("https://{location}-aiplatform.googleapis.com"),
                };
                Ok((effective_base, None))
            }
        }
    }

    fn parse_endpoint_url(url_str: &str, label: &str, secret: Option<&str>) -> CoreResult<Url> {
        Url::parse(url_str).map_err(|err| {
            let msg = format!("invalid {label} URL: {err}");
            CoreError::Model(match secret {
                Some(secret) => redact_secret(&msg, secret),
                None => msg,
            })
        })
    }

    /// Build the exact `streamGenerateContent?alt=sse` endpoint URL for `model`.
    ///
    /// Never embeds credentials in the URL.
    pub fn stream_endpoint_url(
        &self,
        model: &str,
        base_url_override: Option<&str>,
    ) -> CoreResult<Url> {
        let normalized_model = normalize_model_id(model)?;
        let (base, secret) = self.effective_base_url(base_url_override)?;
        match self {
            Self::ApiKey { .. } => {
                let url_str = format!(
                    "{base}/v1beta/models/{normalized_model}:streamGenerateContent?alt=sse"
                );
                Self::parse_endpoint_url(&url_str, "Gemini AI Studio endpoint", secret)
            }
            Self::VertexAi {
                project, location, ..
            } => {
                let url_str = format!(
                    "{base}/v1/projects/{project}/locations/{location}/publishers/google/models/{normalized_model}:streamGenerateContent?alt=sse"
                );
                Self::parse_endpoint_url(&url_str, "Vertex AI endpoint", None)
            }
        }
    }

    /// Build the `CachedContent` collection URL (`POST`/`GET`) for AI Studio or Vertex AI (`[D29]`).
    pub fn cached_contents_collection_url(
        &self,
        base_url_override: Option<&str>,
    ) -> CoreResult<Url> {
        let (base, secret) = self.effective_base_url(base_url_override)?;
        match self {
            Self::ApiKey { .. } => {
                let url_str = format!("{base}/v1beta/cachedContents");
                Self::parse_endpoint_url(&url_str, "Gemini CachedContent collection", secret)
            }
            Self::VertexAi {
                project, location, ..
            } => {
                let url_str = format!(
                    "{base}/v1beta1/projects/{project}/locations/{location}/cachedContents"
                );
                Self::parse_endpoint_url(&url_str, "Vertex AI CachedContent collection", None)
            }
        }
    }

    /// Build a validated `CachedContent` resource URL (`GET`/`PATCH`/`DELETE`) for AI Studio or Vertex AI (`[D29]`).
    ///
    /// Fails closed on empty names, path traversal, or mismatched resource-name structure.
    pub fn cached_content_resource_url(
        &self,
        name: &str,
        base_url_override: Option<&str>,
    ) -> CoreResult<Url> {
        let (base, secret) = self.effective_base_url(base_url_override)?;
        match self {
            Self::ApiKey { .. } => {
                validate_two_segment_resource_name("cachedContents", "CachedContent name", name)?;
                let url_str = format!("{base}/v1beta/{name}");
                Self::parse_endpoint_url(&url_str, "Gemini CachedContent resource", secret)
            }
            Self::VertexAi {
                project, location, ..
            } => {
                validate_vertex_cached_content_name(name, project, location)?;
                let url_str = format!("{base}/v1beta1/{name}");
                Self::parse_endpoint_url(&url_str, "Vertex AI CachedContent resource", None)
            }
        }
    }

    /// Build the AI Studio File API resumable upload URL (`POST /upload/v1beta/files`, `[D29]`).
    ///
    /// Fails closed when configured with Vertex AI auth.
    pub fn files_upload_url(&self, base_url_override: Option<&str>) -> CoreResult<Url> {
        match self {
            Self::ApiKey { .. } => {
                let (base, secret) = self.effective_base_url(base_url_override)?;
                let url_str = format!("{base}/upload/v1beta/files");
                Self::parse_endpoint_url(&url_str, "Gemini File API upload", secret)
            }
            Self::VertexAi { .. } => Err(CoreError::Model(
                "Gemini File API (/upload/v1beta/files) is not supported with Vertex AI authentication; use AI Studio API key authentication or Cloud Storage URIs".to_owned(),
            )),
        }
    }

    /// Build the AI Studio File API collection URL (`GET /v1beta/files`, `[D29]`).
    ///
    /// Fails closed when configured with Vertex AI auth.
    pub fn files_collection_url(&self, base_url_override: Option<&str>) -> CoreResult<Url> {
        match self {
            Self::ApiKey { .. } => {
                let (base, secret) = self.effective_base_url(base_url_override)?;
                let url_str = format!("{base}/v1beta/files");
                Self::parse_endpoint_url(&url_str, "Gemini File API collection", secret)
            }
            Self::VertexAi { .. } => Err(CoreError::Model(
                "Gemini File API (/v1beta/files) is not supported with Vertex AI authentication; use AI Studio API key authentication or Cloud Storage URIs".to_owned(),
            )),
        }
    }

    /// Build a validated AI Studio File API resource URL (`GET`/`DELETE /v1beta/files/{id}`, `[D29]`).
    ///
    /// Fails closed on Vertex AI auth, empty names, path traversal, or mismatched resource names.
    pub fn file_resource_url(
        &self,
        name: &str,
        base_url_override: Option<&str>,
    ) -> CoreResult<Url> {
        match self {
            Self::ApiKey { .. } => {
                let (base, secret) = self.effective_base_url(base_url_override)?;
                validate_two_segment_resource_name("files", "File API resource name", name)?;
                let url_str = format!("{base}/v1beta/{name}");
                Self::parse_endpoint_url(&url_str, "Gemini File API resource", secret)
            }
            Self::VertexAi { .. } => Err(CoreError::Model(
                "Gemini File API (/v1beta/files) is not supported with Vertex AI authentication; use AI Studio API key authentication or Cloud Storage URIs".to_owned(),
            )),
        }
    }

    /// Build the model discovery collection URL (`GET`) for AI Studio or Vertex AI (`[D29]`).
    pub fn models_collection_url(&self, base_url_override: Option<&str>) -> CoreResult<Url> {
        let (base, secret) = self.effective_base_url(base_url_override)?;
        match self {
            Self::ApiKey { .. } => {
                let url_str = format!("{base}/v1beta/models");
                Self::parse_endpoint_url(&url_str, "Gemini Models collection", secret)
            }
            Self::VertexAi {
                project, location, ..
            } => {
                let url_str = format!(
                    "{base}/v1beta1/projects/{project}/locations/{location}/publishers/google/models"
                );
                Self::parse_endpoint_url(&url_str, "Vertex AI Models collection", None)
            }
        }
    }

    /// Resolve the HTTP authentication header for an outgoing request.
    pub(crate) async fn resolve_header(&self) -> CoreResult<ResolvedAuthHeader> {
        match self {
            Self::ApiKey { api_key, .. } => {
                let trimmed = api_key.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::Model(
                        "configuration error: Gemini API key must not be empty".to_owned(),
                    ));
                }
                Ok(ResolvedAuthHeader {
                    header_name: API_KEY_HEADER,
                    header_value: trimmed.to_owned(),
                    quota_project: None,
                    secret_to_redact: trimmed.to_owned(),
                })
            }
            Self::VertexAi {
                quota_project,
                token_provider,
                ..
            } => {
                let validated_quota_project = match quota_project {
                    Some(qp) => {
                        let trimmed_qp = qp.trim();
                        validate_path_segment("Vertex AI quota project", trimmed_qp)?;
                        Some(trimmed_qp.to_owned())
                    }
                    None => None,
                };
                let token = token_provider.access_token().await?;
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::Model(
                        "Vertex AI token provider returned an empty access token".to_owned(),
                    ));
                }
                if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(CoreError::Model(
                        "Vertex AI token provider returned an access token containing invalid characters".to_owned(),
                    ));
                }
                Ok(ResolvedAuthHeader {
                    header_name: "authorization",
                    header_value: format!("Bearer {trimmed}"),
                    quota_project: validated_quota_project,
                    secret_to_redact: trimmed.to_owned(),
                })
            }
        }
    }

    /// Invalidate a rejected authentication credential after HTTP `401 Unauthorized`.
    ///
    /// Returns `true` when the underlying token provider supports refreshing a new bearer token
    /// so the caller may retry the request once.
    pub(crate) async fn invalidate_on_unauthorized(&self, failed_secret: &str) -> bool {
        match self {
            Self::ApiKey { .. } => false,
            Self::VertexAi { token_provider, .. } => {
                token_provider.invalidate_token(failed_secret).await
            }
        }
    }
}

/// Redact any occurrence of `secret` from `text` so credentials never leak into errors or logs.
pub(crate) fn redact_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() || !text.contains(secret) {
        text.to_owned()
    } else {
        text.replace(secret, "[REDACTED]")
    }
}

/// Redact `primary_secret` and all `extra_secrets` from `text` in a single longest-match-first pass.
///
/// Single-pass scanning avoids corrupting previously inserted `[REDACTED]` markers when an extra
/// secret is a short substring of `[REDACTED]`.
pub(crate) fn redact_secrets(text: &str, primary_secret: &str, extra_secrets: &[String]) -> String {
    let mut secrets: Vec<&str> = Vec::with_capacity(extra_secrets.len() + 1);
    if !primary_secret.is_empty() {
        secrets.push(primary_secret);
    }
    for secret in extra_secrets {
        if !secret.is_empty() {
            secrets.push(secret.as_str());
        }
    }
    if secrets.is_empty() {
        return text.to_owned();
    }
    secrets.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
    if !secrets.iter().any(|s| text.contains(s)) {
        return text.to_owned();
    }

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(matched) = secrets.iter().find(|s| rest.starts_with(**s)) {
            out.push_str("[REDACTED]");
            rest = &rest[matched.len()..];
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

fn redact_adc_secrets(
    text: &str,
    client_secret: &str,
    refresh_token: &str,
    extra_secrets: &[&str],
) -> String {
    let mut out = text.to_owned();
    for secret in [client_secret.trim(), refresh_token.trim()] {
        if !secret.is_empty() {
            out = redact_secret(&out, secret);
            let encoded: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
            if encoded != secret {
                out = redact_secret(&out, &encoded);
            }
        }
    }
    for extra in extra_secrets {
        let trimmed = extra.trim();
        if !trimmed.is_empty() {
            out = redact_secret(&out, trimmed);
        }
    }
    out
}

/// Read `[core] project = ...` from `<gcloud_config_dir>/configurations/config_<active>`.
fn read_gcloud_active_project(gcloud_config_dir: &Path) -> CoreResult<Option<String>> {
    let active_config_path = gcloud_config_dir.join("active_config");
    let active_name = match std::fs::read_to_string(&active_config_path) {
        Ok(raw) => non_empty_trimmed(Some(raw)).unwrap_or_else(|| "default".to_owned()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => "default".to_owned(),
        Err(err) => {
            return Err(CoreError::Model(format!(
                "configuration error: failed to read gcloud active_config '{}': {err}",
                active_config_path.display()
            )));
        }
    };
    validate_path_segment("gcloud active_config", &active_name)?;

    let config_path = gcloud_config_dir
        .join("configurations")
        .join(format!("config_{active_name}"));
    let raw_ini = match std::fs::read_to_string(&config_path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CoreError::Model(format!(
                "configuration error: failed to read gcloud configuration '{}': {err}",
                config_path.display()
            )));
        }
    };
    Ok(parse_gcloud_core_project(&raw_ini))
}

fn parse_gcloud_core_project(contents: &str) -> Option<String> {
    let mut in_core = false;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed[1..trimmed.len() - 1].trim();
            in_core = section.eq_ignore_ascii_case("core");
            continue;
        }
        if in_core
            && let Some((key, val)) = trimmed.split_once('=')
            && key.trim() == "project"
        {
            let proj = val.trim();
            if !proj.is_empty() {
                return Some(proj.to_owned());
            }
        }
    }
    None
}

fn non_empty_trimmed(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn normalize_model_id(model: &str) -> CoreResult<&str> {
    let trimmed = model.trim();
    let stripped = trimmed.strip_prefix("models/").unwrap_or(trimmed);
    validate_path_segment("Gemini model identifier", stripped)?;
    Ok(stripped)
}

fn validate_two_segment_resource_name(
    expected_collection: &str,
    label: &str,
    name: &str,
) -> CoreResult<()> {
    let segments: Vec<&str> = name.split('/').collect();
    if segments.len() != 2 || segments[0] != expected_collection {
        return Err(CoreError::Model(format!(
            "invalid {label} '{name}': expected '{expected_collection}/<id>'"
        )));
    }
    validate_path_segment(label, segments[1])
}

fn is_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn validate_vertex_cached_content_name(
    name: &str,
    configured_project: &str,
    configured_location: &str,
) -> CoreResult<()> {
    let segments: Vec<&str> = name.split('/').collect();
    if segments.len() != 6
        || segments[0] != "projects"
        || segments[2] != "locations"
        || segments[4] != "cachedContents"
    {
        return Err(CoreError::Model(format!(
            "invalid Vertex AI CachedContent name '{name}': expected 'projects/<project>/locations/<location>/cachedContents/<id>'"
        )));
    }
    validate_path_segment("Vertex AI CachedContent project", segments[1])?;
    validate_path_segment("Vertex AI CachedContent location", segments[3])?;
    validate_path_segment("Vertex AI CachedContent id", segments[5])?;

    let resource_project = segments[1];
    let resource_location = segments[3];
    if resource_location != configured_location {
        return Err(CoreError::Model(format!(
            "invalid Vertex AI CachedContent name '{name}': location '{resource_location}' does not match configured location '{configured_location}'"
        )));
    }

    // Real GCP Vertex AI `create_cached_content` frequently returns canonical resource names with
    // the numeric GCP project number (e.g. `projects/123456789012/...`) even when the client was
    // configured with a string project ID (e.g. `my-gcp-project`). Allow a strictly numeric
    // resource project number ONLY when the configured project is a non-numeric string project ID;
    // fail closed on mismatched string project IDs and mismatched numeric project numbers.
    let project_matches = resource_project == configured_project
        || (!is_ascii_digits(configured_project) && is_ascii_digits(resource_project));
    if !project_matches {
        return Err(CoreError::Model(format!(
            "invalid Vertex AI CachedContent name '{name}': project '{resource_project}' does not match configured project '{configured_project}'"
        )));
    }

    Ok(())
}

fn validate_path_segment(label: &str, value: &str) -> CoreResult<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CoreError::Model(format!(
            "configuration error: invalid {label} '{value}'"
        )));
    }
    Ok(())
}

fn validate_base_url(base_url: &str, secret_to_redact: Option<&str>) -> CoreResult<()> {
    let trimmed = base_url.trim();
    let trimmed_secret = secret_to_redact.map(str::trim).filter(|s| !s.is_empty());
    let parsed = Url::parse(trimmed).map_err(|err| {
        let msg = format!("configuration error: invalid Gemini base_url: {err}");
        CoreError::Model(match trimmed_secret {
            Some(secret) => redact_secret(&msg, secret),
            None => msg,
        })
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        let msg = format!(
            "configuration error: Gemini base_url scheme '{}' must be http or https",
            parsed.scheme()
        );
        return Err(CoreError::Model(match trimmed_secret {
            Some(secret) => redact_secret(&msg, secret),
            None => msg,
        }));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CoreError::Model(
            "configuration error: Gemini base_url must not contain query parameters or fragments"
                .to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn google_api_key_fallback_and_gemini_api_key_precedence() {
        // 1. GOOGLE_API_KEY works when GEMINI_API_KEY is unset.
        let mut google_only = BTreeMap::new();
        google_only.insert(ENV_GOOGLE_API_KEY, "google-fallback-key");
        let auth = GeminiAuth::from_env_lookup(|k| google_only.get(k).map(|v| (*v).to_owned()))
            .expect("GOOGLE_API_KEY should authenticate AI Studio");
        match auth {
            GeminiAuth::ApiKey { api_key, base_url } => {
                assert_eq!(api_key, "google-fallback-key");
                assert_eq!(base_url, DEFAULT_AI_STUDIO_BASE_URL);
            }
            other => panic!("expected ApiKey from GOOGLE_API_KEY, got {other:?}"),
        }

        // 2. GEMINI_API_KEY takes precedence over GOOGLE_API_KEY when both are set.
        let mut both = BTreeMap::new();
        both.insert(ENV_GEMINI_API_KEY, "primary-gemini-key");
        both.insert(ENV_GOOGLE_API_KEY, "secondary-google-key");
        let auth = GeminiAuth::from_env_lookup(|k| both.get(k).map(|v| (*v).to_owned()))
            .expect("GEMINI_API_KEY should take precedence");
        match auth {
            GeminiAuth::ApiKey { api_key, .. } => {
                assert_eq!(api_key, "primary-gemini-key");
            }
            other => panic!("expected ApiKey from GEMINI_API_KEY, got {other:?}"),
        }

        // 3. Blank/whitespace GEMINI_API_KEY falls back to GOOGLE_API_KEY.
        let mut blank_primary = BTreeMap::new();
        blank_primary.insert(ENV_GEMINI_API_KEY, "   ");
        blank_primary.insert(ENV_GOOGLE_API_KEY, "  fallback-key  ");
        let auth = GeminiAuth::from_env_lookup(|k| blank_primary.get(k).map(|v| (*v).to_owned()))
            .expect("whitespace GEMINI_API_KEY should fall back to GOOGLE_API_KEY");
        match auth {
            GeminiAuth::ApiKey { api_key, .. } => {
                assert_eq!(api_key, "fallback-key");
            }
            other => panic!("expected ApiKey fallback, got {other:?}"),
        }
    }

    #[test]
    fn cached_access_token_checks_both_monotonic_and_wall_clock_expiry() {
        let now_mono = Instant::now();
        let now_wall = SystemTime::now();
        let skew = DEFAULT_OAUTH2_REFRESH_SKEW;

        // Fresh on both clocks -> valid.
        let both_fresh = CachedAccessToken {
            access_token: "ya29.fresh".to_owned(),
            expires_at_mono: now_mono + Duration::from_secs(3600),
            expires_at_wall: now_wall + Duration::from_secs(3600),
        };
        assert!(both_fresh.is_fresh(now_mono, now_wall, skew));

        // Monotonic still has 1h left (e.g., paused during OS sleep), but wall clock expired -> must refresh.
        let wall_expired = CachedAccessToken {
            access_token: "ya29.slept".to_owned(),
            expires_at_mono: now_mono + Duration::from_secs(3600),
            expires_at_wall: now_wall + Duration::from_secs(30),
        };
        assert!(!wall_expired.is_fresh(now_mono, now_wall, skew));

        let wall_in_past = CachedAccessToken {
            access_token: "ya29.long-sleep".to_owned(),
            expires_at_mono: now_mono + Duration::from_secs(3600),
            expires_at_wall: now_wall
                .checked_sub(Duration::from_secs(120))
                .unwrap_or(now_wall),
        };
        assert!(!wall_in_past.is_fresh(now_mono, now_wall, skew));

        // Wall clock jumped backwards so it looks fresh, but monotonic clock is within skew -> must refresh.
        let mono_expired = CachedAccessToken {
            access_token: "ya29.ntp-back".to_owned(),
            expires_at_mono: now_mono + Duration::from_secs(30),
            expires_at_wall: now_wall + Duration::from_secs(3600),
        };
        assert!(!mono_expired.is_fresh(now_mono, now_wall, skew));
    }

    #[test]
    fn vertex_cached_content_resource_url_enforces_location_and_project_scope() {
        let string_proj_auth = GeminiAuth::vertex_ai(
            "my-gcp-project",
            "us-central1",
            Arc::new(StaticTokenProvider::new("tok")),
        );
        // Matching string project + matching location succeeds.
        let ok_exact = string_proj_auth
            .cached_content_resource_url(
                "projects/my-gcp-project/locations/us-central1/cachedContents/c1",
                None,
            )
            .expect("matching project and location should succeed");
        assert_eq!(
            ok_exact.as_str(),
            "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/my-gcp-project/locations/us-central1/cachedContents/c1"
        );

        // Numeric GCP project number returned by Vertex AI succeeds when configured with a string project ID.
        let ok_numeric = string_proj_auth
            .cached_content_resource_url(
                "projects/123456789012/locations/us-central1/cachedContents/c1",
                None,
            )
            .expect("numeric GCP project number with string configured project ID should succeed");
        assert_eq!(
            ok_numeric.as_str(),
            "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/123456789012/locations/us-central1/cachedContents/c1"
        );

        // Cross-location fails closed even for matching project or numeric project number.
        for bad_loc in [
            "projects/my-gcp-project/locations/europe-west4/cachedContents/c1",
            "projects/my-gcp-project/locations/global/cachedContents/c1",
            "projects/123456789012/locations/europe-west4/cachedContents/c1",
        ] {
            let err = string_proj_auth
                .cached_content_resource_url(bad_loc, None)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("location"),
                "expected location mismatch error for '{bad_loc}', got: {err}"
            );
        }

        // Mismatched string project ID fails closed.
        for bad_proj in [
            "projects/other-gcp-project/locations/us-central1/cachedContents/c1",
            "projects/12345abc/locations/us-central1/cachedContents/c1",
        ] {
            let err = string_proj_auth
                .cached_content_resource_url(bad_proj, None)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("project"),
                "expected project mismatch error for '{bad_proj}', got: {err}"
            );
        }

        // Configured numeric project requires exact numeric match (rejects other numbers and strings).
        let numeric_proj_auth = GeminiAuth::vertex_ai(
            "123456789012",
            "us-central1",
            Arc::new(StaticTokenProvider::new("tok")),
        );
        assert!(
            numeric_proj_auth
                .cached_content_resource_url(
                    "projects/123456789012/locations/us-central1/cachedContents/c1",
                    None,
                )
                .is_ok()
        );
        for bad_numeric in [
            "projects/999999999999/locations/us-central1/cachedContents/c1",
            "projects/my-gcp-project/locations/us-central1/cachedContents/c1",
        ] {
            let err = numeric_proj_auth
                .cached_content_resource_url(bad_numeric, None)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("project"),
                "expected numeric project mismatch error for '{bad_numeric}', got: {err}"
            );
        }
    }

    #[test]
    fn redact_secrets_single_pass_longest_first_preserves_redacted_marker() {
        let extras = vec![
            "upload_id=SECRET_UPLOAD_TOKEN&mode=D".to_owned(),
            "SECRET_UPLOAD_TOKEN".to_owned(),
            "D".to_owned(),
        ];
        let out = redact_secrets(
            "failed at ?upload_id=SECRET_UPLOAD_TOKEN&mode=D with key=API_KEY",
            "API_KEY",
            &extras,
        );
        assert_eq!(out, "failed at ?[REDACTED] with key=[REDACTED]");
    }
}
