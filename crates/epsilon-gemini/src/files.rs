//! Gemini File API multimodal upload and file management client (ADR 0009, `[D29]`).

use bytes::Bytes;
use epsilon_core::{CoreError, CoreResult};
use reqwest::Method;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use url::Url;

use crate::auth::redact_secret;
use crate::client::{GeminiClient, append_pagination_query, read_json_response};
use crate::wire::WireApiError;

/// Processing lifecycle state of a Gemini File API resource (`[D29]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GeminiFileState {
    #[default]
    StateUnspecified,
    Processing,
    Active,
    Failed,
}

/// Native Gemini File API `File` resource (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeminiFile {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_u64",
        serialize_with = "serialize_optional_u64_as_string"
    )]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<GeminiFileState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireApiError>,
}

/// Response body for `GET /v1beta/files` (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListFilesResponse {
    #[serde(default)]
    pub files: Vec<GeminiFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
}

/// Inner file metadata object inside [`UploadFileRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadFileMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Metadata JSON body sent in Step 1 (`X-Goog-Upload-Command: start`) of a Gemini File API resumable upload (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadFileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<UploadFileMetadata>,
}

impl UploadFileRequest {
    /// Construct a metadata start request with an optional display name.
    pub fn new(display_name: Option<&str>) -> Self {
        let metadata = display_name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| UploadFileMetadata {
                display_name: Some(name.to_owned()),
            });
        Self { file: metadata }
    }
}

#[derive(Deserialize)]
struct UploadFileResponseEnvelope {
    file: GeminiFile,
}

impl GeminiClient {
    /// Upload a multimodal file via Gemini's two-step resumable File API protocol (`[D29]`).
    ///
    /// Fails closed when called with Vertex AI auth, invalid MIME types, or missing/untrusted
    /// `x-goog-upload-url` headers.
    pub async fn upload_file(
        &self,
        mime_type: &str,
        display_name: Option<&str>,
        bytes: Vec<u8>,
    ) -> CoreResult<GeminiFile> {
        let start_url = self.auth().files_upload_url(self.base_url_override())?;
        let trimmed_mime = validate_mime_type(mime_type)?;
        let content_length = bytes.len();

        let metadata_req = UploadFileRequest::new(display_name);
        let metadata_payload = serde_json::to_vec(&metadata_req).map_err(|err| {
            CoreError::Model(format!("failed to serialize UploadFileRequest: {err}"))
        })?;

        let start_headers = [
            ("content-type", "application/json".to_owned()),
            ("x-goog-upload-protocol", "resumable".to_owned()),
            ("x-goog-upload-command", "start".to_owned()),
            (
                "x-goog-upload-header-content-length",
                content_length.to_string(),
            ),
            ("x-goog-upload-header-content-type", trimmed_mime.to_owned()),
        ];

        let (start_response, secret) = self
            .execute_rest_request(
                Method::POST,
                start_url.clone(),
                &start_headers,
                Some(Bytes::from(metadata_payload)),
                false,
            )
            .await?;

        let raw_upload_url = start_response
            .headers()
            .get("x-goog-upload-url")
            .ok_or_else(|| {
                CoreError::Model(
                    "Gemini File API resumable upload start response missing required 'x-goog-upload-url' header".to_owned(),
                )
            })?
            .to_str()
            .map_err(|err| {
                CoreError::Model(format!(
                    "Gemini File API resumable upload returned non-ASCII 'x-goog-upload-url' header: {err}"
                ))
            })?;

        let upload_url = validate_resumable_upload_url(raw_upload_url, &start_url, &secret)?;

        let finalize_headers = [
            ("content-type", trimmed_mime.to_owned()),
            ("x-goog-upload-command", "upload, finalize".to_owned()),
            ("x-goog-upload-offset", "0".to_owned()),
        ];

        let (finalize_response, finalize_secret) = self
            .execute_rest_request(
                Method::POST,
                upload_url,
                &finalize_headers,
                Some(Bytes::from(bytes)),
                false,
            )
            .await?;

        let raw_value: Value = read_json_response(
            finalize_response,
            &finalize_secret,
            "Gemini File API upload finalize",
        )
        .await?;

        parse_upload_finalize_response(raw_value, &finalize_secret)
    }

    /// Retrieve metadata for an uploaded Gemini File API resource (`GET /v1beta/{name}`, `[D29]`).
    ///
    /// Fails closed on Vertex AI auth or invalid resource names.
    pub async fn get_file(&self, name: &str) -> CoreResult<GeminiFile> {
        let url = self
            .auth()
            .file_resource_url(name, self.base_url_override())?;
        let (response, secret) = self
            .execute_rest_request(Method::GET, url, &[], None, true)
            .await?;
        read_json_response(response, &secret, "Gemini get_file").await
    }

    /// List uploaded Gemini File API resources (`GET /v1beta/files`, `[D29]`).
    ///
    /// Fails closed on Vertex AI auth.
    pub async fn list_files(
        &self,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> CoreResult<ListFilesResponse> {
        let mut url = self.auth().files_collection_url(self.base_url_override())?;
        append_pagination_query(&mut url, page_size, page_token)?;
        let (response, secret) = self
            .execute_rest_request(Method::GET, url, &[], None, true)
            .await?;
        read_json_response(response, &secret, "Gemini list_files").await
    }

    /// Delete an uploaded Gemini File API resource (`DELETE /v1beta/{name}`, `[D29]`).
    ///
    /// Fails closed on Vertex AI auth or invalid resource names.
    pub async fn delete_file(&self, name: &str) -> CoreResult<()> {
        let url = self
            .auth()
            .file_resource_url(name, self.base_url_override())?;
        let (_response, _secret) = self
            .execute_rest_request(Method::DELETE, url, &[], None, false)
            .await?;
        Ok(())
    }
}

fn validate_mime_type(mime_type: &str) -> CoreResult<&str> {
    let trimmed = mime_type.trim();
    if trimmed.is_empty() || !trimmed.contains('/') || trimmed.chars().any(|c| c.is_control()) {
        return Err(CoreError::Model(format!(
            "invalid MIME type '{mime_type}' for Gemini File API upload"
        )));
    }
    Ok(trimmed)
}

fn validate_resumable_upload_url(raw: &str, start_url: &Url, secret: &str) -> CoreResult<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Model(
            "Gemini File API resumable upload returned an empty 'x-goog-upload-url' header"
                .to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|err| {
        CoreError::Model(redact_secret(
            &format!("Gemini File API returned invalid 'x-goog-upload-url': {err}"),
            secret,
        ))
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(CoreError::Model(format!(
            "Gemini File API 'x-goog-upload-url' scheme '{}' must be http or https",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::Model(
            "Gemini File API 'x-goog-upload-url' must not contain userinfo credentials".to_owned(),
        ));
    }
    if parsed.scheme() != start_url.scheme()
        || parsed.host_str() != start_url.host_str()
        || parsed.port_or_known_default() != start_url.port_or_known_default()
    {
        return Err(CoreError::Model(
            "Gemini File API 'x-goog-upload-url' origin does not match upload endpoint origin"
                .to_owned(),
        ));
    }
    Ok(parsed)
}

fn parse_upload_finalize_response(value: Value, secret: &str) -> CoreResult<GeminiFile> {
    let Some(obj) = value.as_object() else {
        return Err(CoreError::Model(
            "Gemini File API upload finalize response must be a JSON object".to_owned(),
        ));
    };

    let file = if obj.contains_key("file") {
        let envelope: UploadFileResponseEnvelope =
            serde_json::from_value(value).map_err(|err| {
                CoreError::Model(redact_secret(
                    &format!("failed to parse Gemini File API upload envelope: {err}"),
                    secret,
                ))
            })?;
        envelope.file
    } else if obj.contains_key("name") {
        serde_json::from_value(value).map_err(|err| {
            CoreError::Model(redact_secret(
                &format!("failed to parse Gemini File API file object: {err}"),
                secret,
            ))
        })?
    } else {
        return Err(CoreError::Model(
            "Gemini File API upload finalize response missing 'file' object".to_owned(),
        ));
    };

    if file.name.trim().is_empty() {
        return Err(CoreError::Model(
            "Gemini File API upload finalize response contained an empty file name".to_owned(),
        ));
    }
    Ok(file)
}

fn deserialize_optional_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrU64 {
        Num(u64),
        Str(String),
    }

    match Option::<StringOrU64>::deserialize(deserializer)? {
        None => Ok(None),
        Some(StringOrU64::Num(n)) => Ok(Some(n)),
        Some(StringOrU64::Str(s)) => s
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn serialize_optional_u64_as_string<S>(val: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match val {
        Some(n) => serializer.serialize_str(&n.to_string()),
        None => serializer.serialize_none(),
    }
}
