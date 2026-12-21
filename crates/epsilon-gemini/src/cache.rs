//! Explicit Gemini `CachedContent` REST API types and client methods (ADR 0009, `[D29]`).

use bytes::Bytes;
use epsilon_core::{CoreError, CoreResult};
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::client::{GeminiClient, append_pagination_query};
use crate::wire::{WireContent, WireTool};

/// Request body for `POST /v1beta/cachedContents` (AI Studio) or
/// `POST /v1beta1/projects/{p}/locations/{l}/cachedContents` (Vertex AI) (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCachedContentRequest {
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_instruction: Option<WireContent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contents: Vec<WireContent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<WireTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_time: Option<String>,
}

impl CreateCachedContentRequest {
    /// Validate request fields fail-closed before sending an HTTP request.
    pub fn validate(&self) -> CoreResult<()> {
        if self.model.trim().is_empty() {
            return Err(CoreError::Model(
                "invalid CreateCachedContentRequest: model must not be empty".to_owned(),
            ));
        }
        if self.ttl.is_some() && self.expire_time.is_some() {
            return Err(CoreError::Model(
                "invalid CreateCachedContentRequest: ttl and expire_time are mutually exclusive"
                    .to_owned(),
            ));
        }
        if let Some(ref ttl) = self.ttl
            && ttl.trim().is_empty()
        {
            return Err(CoreError::Model(
                "invalid CreateCachedContentRequest: ttl must not be empty".to_owned(),
            ));
        }
        if let Some(ref expire_time) = self.expire_time
            && expire_time.trim().is_empty()
        {
            return Err(CoreError::Model(
                "invalid CreateCachedContentRequest: expire_time must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Token usage metadata reported on a Gemini `CachedContent` resource (`[D29]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedContentUsageMetadata {
    #[serde(default)]
    pub total_token_count: u64,
}

/// Native Gemini `CachedContent` resource (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedContent {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_instruction: Option<WireContent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contents: Vec<WireContent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<WireTool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_metadata: Option<CachedContentUsageMetadata>,
}

/// Request body for `PATCH /v1beta/{name}` or `PATCH /v1beta1/{name}` (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCachedContentRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_time: Option<String>,
}

/// Response body for `GET /v1beta/cachedContents` or Vertex AI `cachedContents` listing (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListCachedContentsResponse {
    #[serde(default)]
    pub cached_contents: Vec<CachedContent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
}

impl GeminiClient {
    /// Create a new explicit `CachedContent` resource on AI Studio or Vertex AI (`[D29]`).
    pub async fn create_cached_content(
        &self,
        req: &CreateCachedContentRequest,
    ) -> CoreResult<CachedContent> {
        req.validate()?;
        let url = self
            .auth()
            .cached_contents_collection_url(self.base_url_override())?;
        let payload = serde_json::to_vec(req).map_err(|err| {
            CoreError::Model(format!(
                "failed to serialize CreateCachedContentRequest: {err}"
            ))
        })?;
        let headers = [("content-type", "application/json".to_owned())];
        let (response, secret) = self
            .execute_rest_request(
                Method::POST,
                url,
                &headers,
                Some(Bytes::from(payload)),
                false,
            )
            .await?;
        self.read_json_response(response, &secret, "Gemini create_cached_content")
            .await
    }

    /// Retrieve an existing `CachedContent` resource by resource `name` (`[D29]`).
    pub async fn get_cached_content(&self, name: &str) -> CoreResult<CachedContent> {
        let url = self
            .auth()
            .cached_content_resource_url(name, self.base_url_override())?;
        let (response, secret) = self
            .execute_rest_request(Method::GET, url, &[], None, true)
            .await?;
        self.read_json_response(response, &secret, "Gemini get_cached_content")
            .await
    }

    /// List `CachedContent` resources with optional pagination parameters (`[D29]`).
    pub async fn list_cached_contents(
        &self,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> CoreResult<ListCachedContentsResponse> {
        let mut url = self
            .auth()
            .cached_contents_collection_url(self.base_url_override())?;
        append_pagination_query(&mut url, page_size, page_token)?;
        let (response, secret) = self
            .execute_rest_request(Method::GET, url, &[], None, true)
            .await?;
        self.read_json_response(response, &secret, "Gemini list_cached_contents")
            .await
    }

    /// Update the TTL of an existing `CachedContent` resource via `PATCH` with `updateMask=ttl` (`[D29]`).
    pub async fn update_cached_content_ttl(
        &self,
        name: &str,
        ttl: &str,
    ) -> CoreResult<CachedContent> {
        let trimmed_ttl = ttl.trim();
        if trimmed_ttl.is_empty() {
            return Err(CoreError::Model(
                "invalid CachedContent TTL: ttl must not be empty".to_owned(),
            ));
        }
        let mut url = self
            .auth()
            .cached_content_resource_url(name, self.base_url_override())?;
        url.query_pairs_mut().append_pair("updateMask", "ttl");
        let body = UpdateCachedContentRequest {
            ttl: Some(trimmed_ttl.to_owned()),
            expire_time: None,
        };
        let payload = serde_json::to_vec(&body).map_err(|err| {
            CoreError::Model(format!(
                "failed to serialize UpdateCachedContentRequest: {err}"
            ))
        })?;
        let headers = [("content-type", "application/json".to_owned())];
        let (response, secret) = self
            .execute_rest_request(
                Method::PATCH,
                url,
                &headers,
                Some(Bytes::from(payload)),
                false,
            )
            .await?;
        self.read_json_response(response, &secret, "Gemini update_cached_content_ttl")
            .await
    }

    /// Delete an existing `CachedContent` resource by resource `name` (`[D29]`).
    pub async fn delete_cached_content(&self, name: &str) -> CoreResult<()> {
        let url = self
            .auth()
            .cached_content_resource_url(name, self.base_url_override())?;
        let (_response, _secret) = self
            .execute_rest_request(Method::DELETE, url, &[], None, false)
            .await?;
        Ok(())
    }
}
