//! Authentication, endpoint URL construction, fail-closed `response_id` validation,
//! and secret redaction for OpenAI Responses API (`[D46]`, `[D48]`, `PR-08`).

use std::fmt;

use epsilon_core::{CoreError, CoreResult};
use url::Url;

/// Default OpenAI API base URL (`[D46]`).
pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com";

/// Environment variable providing the OpenAI Bearer API key (`[D46]`).
pub const ENV_OPENAI_API_KEY: &str = "OPENAI_API_KEY";

/// Optional environment variable overriding the OpenAI API base URL (`[D46]`).
pub const ENV_OPENAI_BASE_URL: &str = "OPENAI_BASE_URL";

/// Authentication and endpoint configuration for `OpenAiClient`.
///
/// Secrets are strictly redacted in `Debug` output and never placed in URLs.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenAiAuth {
    api_key: String,
    base_url: String,
}

impl fmt::Debug for OpenAiAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiAuth")
            .field("api_key", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl OpenAiAuth {
    /// Construct OpenAI auth with the default `https://api.openai.com` base URL.
    pub fn new(api_key: impl Into<String>) -> CoreResult<Self> {
        Self::with_base_url(api_key, DEFAULT_OPENAI_BASE_URL)
    }

    /// Construct OpenAI auth with an explicit API key and custom base URL.
    pub fn with_base_url(
        api_key: impl Into<String>,
        base_url: impl Into<String>,
    ) -> CoreResult<Self> {
        let key = validate_api_key(&api_key.into())?;
        let base = normalize_base_url(&base_url.into(), Some(&key))?;
        Ok(Self {
            api_key: key,
            base_url: base,
        })
    }

    /// Resolve OpenAI auth from process environment variables (`OPENAI_API_KEY` + optional `OPENAI_BASE_URL`).
    pub fn from_env() -> CoreResult<Self> {
        Self::from_env_lookup(|name| std::env::var(name).ok())
    }

    /// Resolve OpenAI auth using an injectable environment lookup (for deterministic hermetic tests).
    pub fn from_env_lookup<F>(lookup: F) -> CoreResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_key = lookup(ENV_OPENAI_API_KEY)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                CoreError::Model(format!(
                    "configuration error: {ENV_OPENAI_API_KEY} environment variable is not set or empty"
                ))
            })?;
        let base_url = lookup(ENV_OPENAI_BASE_URL)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_OPENAI_BASE_URL.to_owned());
        Self::with_base_url(raw_key, base_url)
    }

    /// Configured normalized base URL (without trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Format the `Authorization: Bearer <key>` header value.
    pub(crate) fn authorization_header_value(&self) -> String {
        format!("Bearer {}", self.api_key)
    }

    /// Return the raw secret for redaction on error paths.
    pub(crate) fn secret(&self) -> &str {
        &self.api_key
    }

    /// Resolve effective normalized base URL taking any client override into account.
    pub(crate) fn effective_base_url(&self, base_url_override: Option<&str>) -> CoreResult<String> {
        match base_url_override {
            Some(override_url) => normalize_base_url(override_url, Some(&self.api_key)),
            None => Ok(self.base_url.clone()),
        }
    }

    /// Build `GET {base}/v1/models` URL.
    pub fn models_url(&self, base_url_override: Option<&str>) -> CoreResult<Url> {
        let base = self.effective_base_url(base_url_override)?;
        let url_str = format!("{}/models", responses_api_root(&base));
        parse_endpoint_url(&url_str, "OpenAI models endpoint", &self.api_key)
    }

    /// Build `POST {base}/v1/responses` URL.
    pub fn responses_url(&self, base_url_override: Option<&str>) -> CoreResult<Url> {
        let base = self.effective_base_url(base_url_override)?;
        let url_str = format!("{}/responses", responses_api_root(&base));
        parse_endpoint_url(&url_str, "OpenAI responses endpoint", &self.api_key)
    }

    /// Build `GET {base}/v1/responses/{response_id}` URL with fail-closed `response_id` validation.
    pub fn response_url(
        &self,
        response_id: &str,
        base_url_override: Option<&str>,
    ) -> CoreResult<Url> {
        let validated = validate_response_id(response_id)?;
        let base = self.effective_base_url(base_url_override)?;
        let url_str = format!("{}/responses/{validated}", responses_api_root(&base));
        parse_endpoint_url(&url_str, "OpenAI response resource endpoint", &self.api_key)
    }

    /// Build `POST {base}/v1/responses/{response_id}/cancel` URL with fail-closed `response_id` validation.
    pub fn cancel_response_url(
        &self,
        response_id: &str,
        base_url_override: Option<&str>,
    ) -> CoreResult<Url> {
        let validated = validate_response_id(response_id)?;
        let base = self.effective_base_url(base_url_override)?;
        let url_str = format!("{}/responses/{validated}/cancel", responses_api_root(&base));
        parse_endpoint_url(&url_str, "OpenAI cancel response endpoint", &self.api_key)
    }
}

/// Fail-closed validation of an OpenAI `response_id` path segment (`PR-08`, `[D48]`).
///
/// Enforces a strict ASCII allowlist: non-empty, not `.` or `..`, and every byte must be
/// ASCII alphanumeric or one of `_`, `-`, `.` (rejecting `/`, `\`, `?`, `#`, `%`, `:`, `;`,
/// `@`, whitespace, control characters, and non-ASCII bytes).
pub fn validate_response_id(response_id: &str) -> CoreResult<&str> {
    if response_id.is_empty()
        || response_id == "."
        || response_id == ".."
        || !response_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(CoreError::Model(format!(
            "invalid OpenAI response_id '{response_id}': must be a single safe path segment"
        )));
    }
    Ok(response_id)
}

/// Redact any raw or URL-encoded occurrence of `secret` from `text`.
pub(crate) fn redact_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_owned();
    }
    let mut out = if text.contains(secret) {
        text.replace(secret, "[REDACTED]")
    } else {
        text.to_owned()
    };
    let encoded: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
    if !encoded.is_empty() && encoded != secret && out.contains(&encoded) {
        out = out.replace(&encoded, "[REDACTED]");
    }
    out
}

/// Strip query parameters, fragments, and embedded userinfo from a URL before logging.
pub(crate) fn sanitize_url_for_log(url: &Url) -> String {
    let mut safe = url.clone();
    let _ = safe.set_username("");
    let _ = safe.set_password(None);
    safe.set_query(None);
    safe.set_fragment(None);
    safe.to_string()
}

fn validate_api_key(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Model(
            "configuration error: OpenAI API key must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::Model(
            "configuration error: OpenAI API key must not contain whitespace or control characters"
                .to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn normalize_base_url(base_url: &str, secret_to_redact: Option<&str>) -> CoreResult<String> {
    let trimmed = base_url.trim();
    let redact = |msg: String| match secret_to_redact {
        Some(secret) => redact_secret(&msg, secret),
        None => msg,
    };

    let parsed = Url::parse(trimmed).map_err(|err| {
        CoreError::Model(redact(format!(
            "configuration error: invalid OpenAI base_url: {err}"
        )))
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(CoreError::Model(redact(format!(
            "configuration error: OpenAI base_url scheme '{}' must be http or https",
            parsed.scheme()
        ))));
    }
    if parsed.host_str().is_none() {
        return Err(CoreError::Model(redact(
            "configuration error: OpenAI base_url must include a host".to_owned(),
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::Model(redact(
            "configuration error: OpenAI base_url must not embed credentials".to_owned(),
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CoreError::Model(redact(
            "configuration error: OpenAI base_url must not contain query parameters or fragments"
                .to_owned(),
        )));
    }

    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn responses_api_root(normalized_base: &str) -> String {
    if normalized_base.ends_with("/v1") {
        normalized_base.to_owned()
    } else {
        format!("{normalized_base}/v1")
    }
}

fn parse_endpoint_url(url_str: &str, label: &str, secret: &str) -> CoreResult<Url> {
    Url::parse(url_str).map_err(|err| {
        CoreError::Model(redact_secret(
            &format!("invalid {label} URL: {err}"),
            secret,
        ))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn from_env_lookup_reads_key_and_optional_base_url() {
        let mut env = BTreeMap::new();
        env.insert(ENV_OPENAI_API_KEY, "sk-test-secret-123");
        let auth = OpenAiAuth::from_env_lookup(|k| env.get(k).map(|v| (*v).to_owned()))
            .expect("auth from key");
        assert_eq!(auth.base_url(), DEFAULT_OPENAI_BASE_URL);
        assert_eq!(
            auth.responses_url(None).expect("responses url").as_str(),
            "https://api.openai.com/v1/responses"
        );
        assert_eq!(
            auth.models_url(None).expect("models url").as_str(),
            "https://api.openai.com/v1/models"
        );
        let debug_str = format!("{auth:?}");
        assert!(!debug_str.contains("sk-test-secret-123"));
        assert!(debug_str.contains("[REDACTED]"));

        env.insert(ENV_OPENAI_BASE_URL, "https://proxy.example.com/v1/");
        let custom = OpenAiAuth::from_env_lookup(|k| env.get(k).map(|v| (*v).to_owned()))
            .expect("auth with v1 base_url");
        assert_eq!(
            custom.responses_url(None).expect("responses url").as_str(),
            "https://proxy.example.com/v1/responses"
        );
        assert_eq!(
            custom.models_url(None).expect("models url").as_str(),
            "https://proxy.example.com/v1/models"
        );
    }

    #[test]
    fn validate_response_id_rejects_traversal_and_unsafe_chars() {
        assert_eq!(
            validate_response_id("resp_01abc-XYZ.1").expect("valid id"),
            "resp_01abc-XYZ.1"
        );
        for bad in [
            "",
            ".",
            "..",
            "../other",
            "resp/cancel",
            "resp\\cancel",
            "resp?foo=bar",
            "resp#frag",
            "resp%2f123",
            "resp 123",
            " resp_123",
            "resp_123\n",
            "resp_123\r",
            "resp:123",
            "resp;123",
            "resp@evil.com",
            "resp_é",
            "resp_🔥",
        ] {
            assert!(
                validate_response_id(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn sanitize_url_for_log_strips_query_fragment_and_userinfo() {
        let url = Url::parse("https://user:pass@api.openai.com/v1/responses?token=SECRET#frag")
            .expect("parse url");
        let safe = sanitize_url_for_log(&url);
        assert_eq!(safe, "https://api.openai.com/v1/responses");
        assert!(!safe.contains("SECRET"));
        assert!(!safe.contains("pass"));
        assert!(!safe.contains("frag"));
    }
}
