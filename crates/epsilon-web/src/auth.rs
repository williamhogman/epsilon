//! Fail-closed capability token authentication and CSWSH `Origin` validation (`[D55]`).

use std::fmt;

use http::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN};
use http::{HeaderMap, Uri};
use rand::RngCore;
use subtle::ConstantTimeEq;

/// Name of the `HttpOnly` session cookie carrying the per-launch capability token (`[D55]`).
pub const SESSION_COOKIE_NAME: &str = "epsilon_session";

/// Format the `Set-Cookie` header value for an authenticated WebUI session (`[D55]`).
///
/// Uses `HttpOnly; SameSite=Strict; Path=/`. Omits `Secure` on plain HTTP loopback
/// (`http://127.0.0.1:<port>`, `http://localhost:<port>`, or LAN/Tailscale HTTP)
/// because browsers reject `Secure` cookies over non-HTTPS non-localhost origins;
/// appends `; Secure` only when `is_https` is true (HTTPS scheme or
/// `X-Forwarded-Proto: https`).
pub fn session_set_cookie_value(token: &CapabilityToken, is_https: bool) -> String {
    if is_https {
        format!(
            "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/; Secure",
            token.expose_secret()
        )
    } else {
        format!(
            "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/",
            token.expose_secret()
        )
    }
}

/// Cryptographically random per-launch 256-bit capability token (`[D55]`).
///
/// Redacts itself in `Debug` output so secret tokens never leak into logs.
#[derive(Clone)]
pub struct CapabilityToken {
    hex: String,
}

impl CapabilityToken {
    /// Generate a fresh 256-bit random capability token encoded as 64 lowercase hex chars.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let mut hex = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        Self { hex }
    }

    /// Construct a token from a pre-existing string (primarily for deterministic tests).
    /// Fails closed if the token is empty or contains whitespace/control chars.
    pub fn from_secret(secret: impl Into<String>) -> Result<Self, AuthError> {
        let hex = secret.into();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(AuthError::MalformedToken);
        }
        Ok(Self { hex })
    }

    /// Explicitly access the secret token string (e.g. to print the initial local launch URL).
    pub fn expose_secret(&self) -> &str {
        &self.hex
    }

    /// Constant-time equality comparison against a candidate token string.
    pub fn verify(&self, candidate: &str) -> bool {
        let a = self.hex.as_bytes();
        let b = candidate.as_bytes();
        bool::from(a.ct_eq(b))
    }
}

impl fmt::Debug for CapabilityToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CapabilityToken([REDACTED])")
    }
}

impl PartialEq for CapabilityToken {
    fn eq(&self, other: &Self) -> bool {
        self.verify(&other.hex)
    }
}

impl Eq for CapabilityToken {}

/// Authentication failure reasons (all map to HTTP `401 Unauthorized`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("missing capability token")]
    MissingToken,
    #[error("malformed capability token or authorization header")]
    MalformedToken,
    #[error("invalid capability token")]
    InvalidToken,
}

/// CSWSH `Origin` validation failures (all map to HTTP `403 Forbidden`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OriginError {
    #[error("missing Origin header on WebSocket upgrade")]
    MissingOrigin,
    #[error("malformed Origin header")]
    MalformedOrigin,
    #[error("cross-origin WebSocket upgrade rejected: {0}")]
    OriginNotAllowed(String),
}

/// HTTP `Host` header allowlist validation failures (`GAP-4` DNS rebinding defense).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostError {
    #[error("missing Host header")]
    MissingHost,
    #[error("malformed Host header")]
    MalformedHost,
    #[error("disallowed Host header: {0}")]
    HostNotAllowed(String),
}

fn extract_session_cookie(headers: &HeaderMap) -> Result<Option<String>, AuthError> {
    let mut found: Option<String> = None;
    for raw in headers.get_all(COOKIE) {
        let header_str = raw.to_str().map_err(|_| AuthError::MalformedToken)?;
        for segment in header_str.split(';') {
            let pair = segment.trim();
            if pair.is_empty() {
                continue;
            }
            let Some((raw_name, raw_value)) = pair.split_once('=') else {
                if pair == SESSION_COOKIE_NAME {
                    return Err(AuthError::MalformedToken);
                }
                continue;
            };
            let trimmed_name = raw_name.trim();
            if trimmed_name != SESSION_COOKIE_NAME {
                continue;
            }
            // Reject control characters anywhere in the session cookie segment or whitespace
            // between cookie name and '='.
            if segment.bytes().any(|b| b.is_ascii_control()) || raw_name != SESSION_COOKIE_NAME {
                return Err(AuthError::MalformedToken);
            }
            // Reject duplicate `epsilon_session` cookies fail-closed.
            if found.is_some() {
                return Err(AuthError::MalformedToken);
            }
            // Reject empty values, whitespace, control characters, or non-ASCII bytes.
            if raw_value.is_empty() || !raw_value.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(AuthError::MalformedToken);
            }
            found = Some(raw_value.to_owned());
        }
    }
    Ok(found)
}

/// Validate a request's capability token from `Authorization: Bearer <token>`,
/// `?token=<token>`, or the `epsilon_session` cookie (`[D55]`).
///
/// Strict fail-closed precedence:
/// - If `Authorization` is present (and/or `?token=` is present), validate ONLY those
///   explicit credentials and NEVER fall back to `Cookie`. If both `Authorization` and
///   `?token=` are supplied, both must be well-formed and match `expected`.
/// - Otherwise, if `Cookie` contains `epsilon_session=<token>`, parse the cookie list
///   fail-closed (exact name match, no duplicates, no whitespace/control chars) and
///   verify with constant-time equality.
/// - Otherwise, return [`AuthError::MissingToken`].
pub fn verify_request_token(
    headers: &HeaderMap,
    uri: &Uri,
    expected: &CapabilityToken,
) -> Result<(), AuthError> {
    let mut auth_headers = headers.get_all(AUTHORIZATION).iter();
    let header_token = match auth_headers.next() {
        Some(raw) => {
            if auth_headers.next().is_some() {
                return Err(AuthError::MalformedToken);
            }
            let value = raw.to_str().map_err(|_| AuthError::MalformedToken)?;
            let bearer = value
                .strip_prefix("Bearer ")
                .ok_or(AuthError::MalformedToken)?;
            if bearer.is_empty() || !bearer.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(AuthError::MalformedToken);
            }
            Some(bearer.to_owned())
        }
        None => None,
    };

    let mut query_token: Option<String> = None;
    if let Some(query) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if k == "token" {
                if query_token.is_some() {
                    return Err(AuthError::MalformedToken);
                }
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(AuthError::MalformedToken);
                }
                query_token = Some(v.into_owned());
            }
        }
    }

    match (header_token, query_token) {
        (Some(h), None) => {
            if expected.verify(&h) {
                Ok(())
            } else {
                Err(AuthError::InvalidToken)
            }
        }
        (None, Some(q)) => {
            if expected.verify(&q) {
                Ok(())
            } else {
                Err(AuthError::InvalidToken)
            }
        }
        (Some(h), Some(q)) => {
            if expected.verify(&h) && expected.verify(&q) {
                Ok(())
            } else {
                Err(AuthError::InvalidToken)
            }
        }
        (None, None) => match extract_session_cookie(headers)? {
            Some(c) => {
                if expected.verify(&c) {
                    Ok(())
                } else {
                    Err(AuthError::InvalidToken)
                }
            }
            None => Err(AuthError::MissingToken),
        },
    }
}

/// Strictly validate the WebSocket `Origin` header against the server's bound loopback port (`[D55]`).
///
/// Only exact `http://127.0.0.1:<port>` or `http://localhost:<port>` are allowed
/// (plus `http://127.0.0.1` / `http://localhost` ONLY when `bound_port == 80`).
/// Any missing, malformed, cross-origin, subdomain, wrong-scheme, or wrong-port
/// `Origin` fails closed with [`OriginError`].
pub fn validate_ws_origin(headers: &HeaderMap, bound_port: u16) -> Result<(), OriginError> {
    let mut origins = headers.get_all(ORIGIN).iter();
    let Some(raw) = origins.next() else {
        return Err(OriginError::MissingOrigin);
    };
    // Reject duplicate Origin headers fail-closed.
    if origins.next().is_some() {
        return Err(OriginError::MalformedOrigin);
    }
    let origin = raw.to_str().map_err(|_| OriginError::MalformedOrigin)?;

    let allowed_ip = format!("http://127.0.0.1:{bound_port}");
    let allowed_localhost = format!("http://localhost:{bound_port}");
    if origin == allowed_ip || origin == allowed_localhost {
        return Ok(());
    }
    if bound_port == 80 && (origin == "http://127.0.0.1" || origin == "http://localhost") {
        return Ok(());
    }
    Err(OriginError::OriginNotAllowed(origin.to_owned()))
}

fn extract_single_host(headers: &HeaderMap) -> Result<&str, HostError> {
    let mut hosts = headers.get_all(HOST).iter();
    let Some(raw) = hosts.next() else {
        return Err(HostError::MissingHost);
    };
    // Reject duplicate Host headers fail-closed.
    if hosts.next().is_some() {
        return Err(HostError::MalformedHost);
    }
    let host = raw.to_str().map_err(|_| HostError::MalformedHost)?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return Err(HostError::MalformedHost);
    }
    Ok(host)
}

/// Strictly validate the HTTP `Host` header against the main loopback listener (`GAP-4`).
///
/// Allows ONLY exact `127.0.0.1:<port>` or `localhost:<port>` (ASCII case-insensitive
/// hostname; bare `127.0.0.1` / `localhost` ONLY when `bound_port == 80`).
/// Rejects missing, duplicate, malformed, DNS-rebinding, subdomain (including
/// `preview.localhost:<port>`), and wrong-port `Host` headers fail-closed.
pub fn validate_host_header(headers: &HeaderMap, bound_port: u16) -> Result<(), HostError> {
    let host = extract_single_host(headers)?;
    let lower = host.to_ascii_lowercase();

    let allowed_ip = format!("127.0.0.1:{bound_port}");
    let allowed_localhost = format!("localhost:{bound_port}");
    if lower == allowed_ip || lower == allowed_localhost {
        return Ok(());
    }
    if bound_port == 80 && (lower == "127.0.0.1" || lower == "localhost") {
        return Ok(());
    }
    Err(HostError::HostNotAllowed(host.to_owned()))
}

/// Strictly validate the HTTP `Host` header for the isolated `preview.localhost` listener (`GAP-4`).
///
/// Allows ONLY `preview.localhost:<preview_port>` (ASCII case-insensitive; bare
/// `preview.localhost` ONLY when `preview_port == 80`).
pub fn validate_preview_host_header(
    headers: &HeaderMap,
    preview_port: u16,
) -> Result<(), HostError> {
    let host = extract_single_host(headers)?;
    let lower = host.to_ascii_lowercase();

    let allowed = format!("preview.localhost:{preview_port}");
    if lower == allowed {
        return Ok(());
    }
    if preview_port == 80 && lower == "preview.localhost" {
        return Ok(());
    }
    Err(HostError::HostNotAllowed(host.to_owned()))
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn capability_token_is_256_bit_hex_and_redacted_in_debug() {
        let token = CapabilityToken::generate();
        assert_eq!(token.expose_secret().len(), 64);
        assert!(
            token
                .expose_secret()
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        let debug = format!("{token:?}");
        assert_eq!(debug, "CapabilityToken([REDACTED])");
        assert!(!debug.contains(token.expose_secret()));
    }

    #[test]
    fn origin_validation_allows_exact_loopback_and_rejects_cswsh_vectors() {
        let make_headers = |val: &str| {
            let mut h = HeaderMap::new();
            h.insert(ORIGIN, HeaderValue::from_str(val).unwrap());
            h
        };

        assert!(validate_ws_origin(&make_headers("http://127.0.0.1:7878"), 7878).is_ok());
        assert!(validate_ws_origin(&make_headers("http://localhost:7878"), 7878).is_ok());
        assert!(validate_ws_origin(&HeaderMap::new(), 7878).is_err());
        assert!(validate_ws_origin(&make_headers("https://127.0.0.1:7878"), 7878).is_err());
        assert!(validate_ws_origin(&make_headers("http://127.0.0.1:9999"), 7878).is_err());
        assert!(validate_ws_origin(&make_headers("http://localhost:7878/"), 7878).is_err());
        assert!(
            validate_ws_origin(&make_headers("http://localhost.evil.test:7878"), 7878).is_err()
        );
        assert!(validate_ws_origin(&make_headers("https://evil.example"), 7878).is_err());
        assert!(validate_ws_origin(&make_headers("null"), 7878).is_err());
        assert!(validate_ws_origin(&make_headers("http://preview.localhost:7878"), 7878).is_err());
        assert!(validate_ws_origin(&make_headers("http://preview.localhost:9999"), 7878).is_err());
    }

    #[test]
    fn host_header_validation_enforces_strict_loopback_and_preview_allowlists() {
        let make_host = |val: &str| {
            let mut h = HeaderMap::new();
            h.insert(HOST, HeaderValue::from_str(val).unwrap());
            h
        };

        // Main listener allowlist
        assert!(validate_host_header(&make_host("127.0.0.1:7878"), 7878).is_ok());
        assert!(validate_host_header(&make_host("localhost:7878"), 7878).is_ok());
        assert!(validate_host_header(&make_host("LOCALHOST:7878"), 7878).is_ok());
        assert!(validate_host_header(&make_host("127.0.0.1"), 80).is_ok());
        assert!(validate_host_header(&make_host("LocalHost"), 80).is_ok());

        // Main listener rejections
        assert_eq!(
            validate_host_header(&HeaderMap::new(), 7878),
            Err(HostError::MissingHost)
        );
        assert_eq!(
            validate_host_header(&make_host(""), 7878),
            Err(HostError::MalformedHost)
        );
        assert_eq!(
            validate_host_header(&make_host("localhost:7878/evil"), 7878),
            Err(HostError::MalformedHost)
        );
        assert_eq!(
            validate_host_header(&make_host("127.0.0.1"), 7878),
            Err(HostError::HostNotAllowed("127.0.0.1".to_owned()))
        );
        assert_eq!(
            validate_host_header(&make_host("localhost"), 7878),
            Err(HostError::HostNotAllowed("localhost".to_owned()))
        );
        for bad in [
            "evil.com",
            "evil.com:7878",
            "127.0.0.1.evil.com:7878",
            "localhost.evil.com:7878",
            "preview.localhost:7878",
            "127.0.0.1:9999",
            "localhost:9999",
            "[::1]:7878",
        ] {
            assert_eq!(
                validate_host_header(&make_host(bad), 7878),
                Err(HostError::HostNotAllowed(bad.to_owned())),
                "expected HostNotAllowed for {bad:?}"
            );
        }

        // Duplicate Host header -> MalformedHost
        let mut dup = HeaderMap::new();
        dup.append(HOST, HeaderValue::from_static("127.0.0.1:7878"));
        dup.append(HOST, HeaderValue::from_static("127.0.0.1:7878"));
        assert_eq!(
            validate_host_header(&dup, 7878),
            Err(HostError::MalformedHost)
        );

        // Preview listener allowlist
        assert!(validate_preview_host_header(&make_host("preview.localhost:51234"), 51234).is_ok());
        assert!(validate_preview_host_header(&make_host("PREVIEW.LOCALHOST:51234"), 51234).is_ok());
        assert!(validate_preview_host_header(&make_host("preview.localhost"), 80).is_ok());
        assert_eq!(
            validate_preview_host_header(&HeaderMap::new(), 51234),
            Err(HostError::MissingHost)
        );
        for bad in [
            "127.0.0.1:51234",
            "localhost:51234",
            "preview.localhost",
            "preview.localhost:9999",
            "evil.preview.localhost:51234",
            "evil.com:51234",
        ] {
            assert_eq!(
                validate_preview_host_header(&make_host(bad), 51234),
                Err(HostError::HostNotAllowed(bad.to_owned())),
                "expected preview HostNotAllowed for {bad:?}"
            );
        }
    }

    #[test]
    fn verify_request_token_accepts_bearer_and_query_and_rejects_mismatches() {
        let tok = CapabilityToken::from_secret("deadbeef01234567").unwrap();
        let empty = HeaderMap::new();

        // Missing -> error
        assert_eq!(
            verify_request_token(&empty, &"/ws".parse().unwrap(), &tok),
            Err(AuthError::MissingToken)
        );
        // Query valid -> ok
        assert!(
            verify_request_token(&empty, &"/ws?token=deadbeef01234567".parse().unwrap(), &tok)
                .is_ok()
        );
        // Duplicate query token -> fail closed
        assert_eq!(
            verify_request_token(
                &empty,
                &"/ws?token=deadbeef01234567&token=deadbeef01234567"
                    .parse()
                    .unwrap(),
                &tok
            ),
            Err(AuthError::MalformedToken)
        );
        // Bearer valid -> ok
        let mut bearer = HeaderMap::new();
        bearer.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer deadbeef01234567"),
        );
        assert!(verify_request_token(&bearer, &"/ws".parse().unwrap(), &tok).is_ok());
        // Conflicting bearer + wrong query -> fail closed
        assert_eq!(
            verify_request_token(&bearer, &"/ws?token=wrong".parse().unwrap(), &tok),
            Err(AuthError::InvalidToken)
        );
    }

    #[test]
    fn verify_request_token_accepts_session_cookie_and_enforces_strict_precedence() {
        let tok = CapabilityToken::from_secret("deadbeef01234567").unwrap();
        let make_cookie = |val: &str| {
            let mut h = HeaderMap::new();
            h.insert(COOKIE, HeaderValue::from_str(val).unwrap());
            h
        };

        // Valid single cookie -> ok
        let valid_cookie = make_cookie("epsilon_session=deadbeef01234567");
        assert!(verify_request_token(&valid_cookie, &"/".parse().unwrap(), &tok).is_ok());

        // Valid cookie among unrelated cookies -> ok
        let multi_unrelated = make_cookie("theme=dark; epsilon_session=deadbeef01234567; pref=1;");
        assert!(verify_request_token(&multi_unrelated, &"/ws".parse().unwrap(), &tok).is_ok());

        // Unrelated cookies only (including substring name collisions) -> MissingToken
        let unrelated =
            make_cookie("my_epsilon_session=deadbeef01234567; epsilon_session_v2=deadbeef01234567");
        assert_eq!(
            verify_request_token(&unrelated, &"/".parse().unwrap(), &tok),
            Err(AuthError::MissingToken)
        );

        // Wrong cookie value -> InvalidToken
        assert_eq!(
            verify_request_token(
                &make_cookie("epsilon_session=wrong"),
                &"/".parse().unwrap(),
                &tok
            ),
            Err(AuthError::InvalidToken)
        );

        // Duplicate epsilon_session in single Cookie header -> MalformedToken
        assert_eq!(
            verify_request_token(
                &make_cookie("epsilon_session=deadbeef01234567; epsilon_session=deadbeef01234567"),
                &"/".parse().unwrap(),
                &tok
            ),
            Err(AuthError::MalformedToken)
        );

        // Duplicate epsilon_session across multiple Cookie headers -> MalformedToken
        let mut dup_headers = HeaderMap::new();
        dup_headers.append(
            COOKIE,
            HeaderValue::from_static("epsilon_session=deadbeef01234567"),
        );
        dup_headers.append(
            COOKIE,
            HeaderValue::from_static("epsilon_session=deadbeef01234567"),
        );
        assert_eq!(
            verify_request_token(&dup_headers, &"/".parse().unwrap(), &tok),
            Err(AuthError::MalformedToken)
        );

        // Empty / missing '=' / whitespace / control char cookie values -> MalformedToken
        for bad in [
            "epsilon_session=",
            "epsilon_session",
            "epsilon_session =deadbeef01234567",
            "epsilon_session= deadbeef01234567",
            "epsilon_session=dead beef",
            "epsilon_session=deadbeef01234567\t",
            "epsilon_session=dead\tbeef",
        ] {
            assert_eq!(
                verify_request_token(&make_cookie(bad), &"/".parse().unwrap(), &tok),
                Err(AuthError::MalformedToken),
                "expected MalformedToken for Cookie: {bad:?}"
            );
        }

        // Strict precedence: wrong or empty ?token= with valid Cookie MUST fail closed (no fallback)
        assert_eq!(
            verify_request_token(&valid_cookie, &"/?token=wrong".parse().unwrap(), &tok),
            Err(AuthError::InvalidToken)
        );
        assert_eq!(
            verify_request_token(&valid_cookie, &"/?token=".parse().unwrap(), &tok),
            Err(AuthError::MalformedToken)
        );

        // Strict precedence: wrong or malformed Authorization with valid Cookie MUST fail closed
        let mut bad_auth_good_cookie = valid_cookie.clone();
        bad_auth_good_cookie.insert(AUTHORIZATION, HeaderValue::from_static("Bearer wrong"));
        assert_eq!(
            verify_request_token(&bad_auth_good_cookie, &"/".parse().unwrap(), &tok),
            Err(AuthError::InvalidToken)
        );

        let mut malformed_auth_good_cookie = valid_cookie.clone();
        malformed_auth_good_cookie.insert(AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(
            verify_request_token(&malformed_auth_good_cookie, &"/".parse().unwrap(), &tok),
            Err(AuthError::MalformedToken)
        );

        // Valid ?token= or Authorization overrides stale cookie (e.g. after server restart on same port)
        let stale_cookie = make_cookie("epsilon_session=old_previous_launch_token");
        assert!(
            verify_request_token(
                &stale_cookie,
                &"/?token=deadbeef01234567".parse().unwrap(),
                &tok
            )
            .is_ok()
        );
        let mut good_auth_stale_cookie = stale_cookie;
        good_auth_stale_cookie.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer deadbeef01234567"),
        );
        assert!(verify_request_token(&good_auth_stale_cookie, &"/".parse().unwrap(), &tok).is_ok());
    }

    #[test]
    fn session_set_cookie_value_sets_security_attributes_and_conditional_secure_flag() {
        let tok = CapabilityToken::from_secret("deadbeef01234567").unwrap();
        let http_cookie = session_set_cookie_value(&tok, false);
        assert_eq!(
            http_cookie,
            "epsilon_session=deadbeef01234567; HttpOnly; SameSite=Strict; Path=/"
        );
        let https_cookie = session_set_cookie_value(&tok, true);
        assert_eq!(
            https_cookie,
            "epsilon_session=deadbeef01234567; HttpOnly; SameSite=Strict; Path=/; Secure"
        );
    }
}
