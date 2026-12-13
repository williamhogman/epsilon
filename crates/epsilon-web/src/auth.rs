//! Fail-closed capability token authentication and CSWSH `Origin` validation (`[D55]`).

use std::fmt;

use http::header::{AUTHORIZATION, ORIGIN};
use http::{HeaderMap, Uri};
use rand::RngCore;
use subtle::ConstantTimeEq;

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

/// Validate a request's capability token from `Authorization: Bearer <token>` or `?token=<token>`.
///
/// Fails closed if:
/// - neither credential is supplied,
/// - `Authorization` header is present but not valid UTF-8 or not `Bearer <token>`,
/// - multiple `?token=` query parameters appear,
/// - both header and query token are present and either fails verification, or
/// - constant-time token comparison fails.
pub fn verify_request_token(
    headers: &HeaderMap,
    uri: &Uri,
    expected: &CapabilityToken,
) -> Result<(), AuthError> {
    let header_token = match headers.get(AUTHORIZATION) {
        Some(raw) => {
            let value = raw.to_str().map_err(|_| AuthError::MalformedToken)?;
            let bearer = value
                .strip_prefix("Bearer ")
                .ok_or(AuthError::MalformedToken)?;
            if bearer.is_empty() || bearer.bytes().any(|b| b.is_ascii_whitespace()) {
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
                if v.is_empty() {
                    return Err(AuthError::MalformedToken);
                }
                query_token = Some(v.into_owned());
            }
        }
    }

    match (header_token, query_token) {
        (None, None) => Err(AuthError::MissingToken),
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
}
