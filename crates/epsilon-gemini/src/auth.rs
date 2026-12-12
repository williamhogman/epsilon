//! Authentication and endpoint resolution for AI Studio and Vertex AI (ADR 0009, PR-08).

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult};
use tokio::process::Command;
use url::Url;

/// Default base URL for the Gemini Developer API (AI Studio).
pub const DEFAULT_AI_STUDIO_BASE_URL: &str = "https://generativelanguage.googleapis.com";

/// HTTP header carrying the AI Studio API key (never placed in URL query strings).
pub const API_KEY_HEADER: &str = "x-goog-api-key";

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

/// Async provider of OAuth2 bearer access tokens for Vertex AI authentication (ADR 0009).
#[async_trait]
pub trait TokenProvider: Send + Sync + fmt::Debug {
    /// Return a fresh or cached OAuth2 bearer token (without the `Bearer ` prefix).
    async fn access_token(&self) -> CoreResult<String>;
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
        }
    }
}

#[async_trait]
impl TokenProvider for GcloudAdcTokenProvider {
    async fn access_token(&self) -> CoreResult<String> {
        let output = Command::new(&self.program)
            .args(&self.args)
            .output()
            .await
            .map_err(|err| {
                CoreError::Model(format!(
                    "failed to invoke '{}' for Vertex AI ADC token: {err}",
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

/// Authentication mode for the native Gemini REST/SSE client (ADR 0009).
#[derive(Clone)]
pub enum GeminiAuth {
    /// Gemini Developer API (AI Studio), passing the API key strictly in `x-goog-api-key`.
    ApiKey { api_key: String, base_url: String },
    /// Google Cloud Vertex AI, passing an OAuth2 bearer token in `Authorization`.
    VertexAi {
        project: String,
        location: String,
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
                token_provider,
            } => f
                .debug_struct("GeminiAuth::VertexAi")
                .field("project", project)
                .field("location", location)
                .field("token_provider", token_provider)
                .finish(),
        }
    }
}

/// Resolved request auth header plus secret value to redact from any error messages.
pub(crate) struct ResolvedAuthHeader {
    pub(crate) header_name: &'static str,
    pub(crate) header_value: String,
    pub(crate) secret_to_redact: String,
}

impl fmt::Debug for ResolvedAuthHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAuthHeader")
            .field("header_name", &self.header_name)
            .field("header_value", &"[REDACTED]")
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
            token_provider,
        }
    }

    /// Construct Vertex AI authentication using `gcloud auth application-default print-access-token`.
    pub fn vertex_adc(project: impl Into<String>, location: impl Into<String>) -> Self {
        Self::VertexAi {
            project: project.into(),
            location: location.into(),
            token_provider: Arc::new(GcloudAdcTokenProvider::new()),
        }
    }

    /// Resolve authentication from process environment variables (`PR-08`).
    ///
    /// Checks `GEMINI_API_KEY` first, then `GOOGLE_API_KEY` (with optional `GEMINI_API_BASE_URL`),
    /// then Vertex AI (`GOOGLE_CLOUD_PROJECT` + `GOOGLE_CLOUD_LOCATION`, using
    /// `GOOGLE_OAUTH_ACCESS_TOKEN` when present or `gcloud auth application-default print-access-token`
    /// otherwise). Fails closed if neither mode is completely configured.
    pub fn from_env() -> CoreResult<Self> {
        Self::from_env_lookup(|key| std::env::var(key).ok())
    }

    /// Pure, deterministic environment lookup helper for `from_env()` testing.
    pub fn from_env_lookup<F>(lookup: F) -> CoreResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(api_key) = non_empty_trimmed(lookup(ENV_GEMINI_API_KEY))
            .or_else(|| non_empty_trimmed(lookup(ENV_GOOGLE_API_KEY)))
        {
            let base_url = non_empty_trimmed(lookup(ENV_GEMINI_API_BASE_URL))
                .unwrap_or_else(|| DEFAULT_AI_STUDIO_BASE_URL.to_owned());
            validate_base_url(&base_url, Some(&api_key))?;
            return Ok(Self::ApiKey { api_key, base_url });
        }

        let project = non_empty_trimmed(lookup(ENV_GOOGLE_CLOUD_PROJECT));
        let location = non_empty_trimmed(lookup(ENV_GOOGLE_CLOUD_LOCATION));
        match (project, location) {
            (Some(project), Some(location)) => {
                validate_path_segment("Vertex AI project", &project)?;
                validate_path_segment("Vertex AI location", &location)?;
                let token_provider: Arc<dyn TokenProvider> =
                    if let Some(token) = non_empty_trimmed(lookup(ENV_GOOGLE_OAUTH_ACCESS_TOKEN)) {
                        Arc::new(StaticTokenProvider::new(token))
                    } else {
                        Arc::new(GcloudAdcTokenProvider::new())
                    };
                Ok(Self::VertexAi {
                    project,
                    location,
                    token_provider,
                })
            }
            (Some(_), None) => Err(CoreError::Model(format!(
                "configuration error: {ENV_GOOGLE_CLOUD_PROJECT} is set, but {ENV_GOOGLE_CLOUD_LOCATION} is missing"
            ))),
            (None, Some(_)) => Err(CoreError::Model(format!(
                "configuration error: {ENV_GOOGLE_CLOUD_LOCATION} is set, but {ENV_GOOGLE_CLOUD_PROJECT} is missing"
            ))),
            (None, None) => Err(CoreError::Model(format!(
                "configuration error: Gemini authentication is not configured; set {ENV_GEMINI_API_KEY} (or {ENV_GOOGLE_API_KEY}) for AI Studio or both {ENV_GOOGLE_CLOUD_PROJECT} and {ENV_GOOGLE_CLOUD_LOCATION} for Vertex AI"
            ))),
        }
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
                let trimmed_base = raw_base.trim().trim_end_matches('/');
                let url_str = format!(
                    "{trimmed_base}/v1beta/models/{normalized_model}:streamGenerateContent?alt=sse"
                );
                let parsed = Url::parse(&url_str).map_err(|err| {
                    CoreError::Model(redact_secret(
                        &format!("invalid Gemini AI Studio endpoint URL: {err}"),
                        trimmed_key,
                    ))
                })?;
                Ok(parsed)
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
                let url_str = format!(
                    "{effective_base}/v1/projects/{project}/locations/{location}/publishers/google/models/{normalized_model}:streamGenerateContent?alt=sse"
                );
                let parsed = Url::parse(&url_str).map_err(|err| {
                    CoreError::Model(format!("invalid Vertex AI endpoint URL: {err}"))
                })?;
                Ok(parsed)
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
                    secret_to_redact: trimmed.to_owned(),
                })
            }
            Self::VertexAi { token_provider, .. } => {
                let token = token_provider.access_token().await?;
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::Model(
                        "Vertex AI token provider returned an empty access token".to_owned(),
                    ));
                }
                Ok(ResolvedAuthHeader {
                    header_name: "authorization",
                    header_value: format!("Bearer {trimmed}"),
                    secret_to_redact: trimmed.to_owned(),
                })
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

fn validate_path_segment(label: &str, value: &str) -> CoreResult<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value.chars().any(char::is_whitespace)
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
}
