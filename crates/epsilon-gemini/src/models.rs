//! Native Gemini model discovery REST API types and client methods (ADR 0009, `[D29]`).

use std::collections::BTreeSet;

use epsilon_core::{CoreError, CoreResult};
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::client::{GeminiClient, append_pagination_query, read_json_response};

/// Maximum number of paginated responses `GeminiClient::list_all_models` will follow before
/// failing closed so a misbehaving server cannot cause an infinite loop.
pub const MAX_MODEL_LIST_PAGES: usize = 64;

/// Native Gemini model metadata returned by `GET /v1beta/models` (AI Studio) or
/// `GET /v1beta1/projects/{p}/locations/{l}/publishers/google/models` (Vertex AI) (`[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeminiModelInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_token_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_token_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_generation_methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_temperature: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_k: Option<u32>,
}

/// Paginated response body for `list_models` (supports both AI Studio `models` and Vertex AI `publisherModels`, `[D29]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListModelsResponse {
    #[serde(default, alias = "publisherModels")]
    pub models: Vec<GeminiModelInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
}

impl GeminiClient {
    /// Fetch one page of available Gemini models from AI Studio or Vertex AI (`[D29]`).
    pub async fn list_models(
        &self,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> CoreResult<ListModelsResponse> {
        let mut url = self
            .auth()
            .models_collection_url(self.base_url_override())?;
        append_pagination_query(&mut url, page_size, page_token)?;
        let (response, secret) = self
            .execute_rest_request(Method::GET, url, &[], None, true)
            .await?;
        read_json_response(response, &secret, "Gemini list_models").await
    }

    /// Fetch all available Gemini models across paginated responses (`[D29]`).
    ///
    /// Fails closed if the server repeats a `nextPageToken` or exceeds [`MAX_MODEL_LIST_PAGES`] pages.
    pub async fn list_all_models(&self) -> CoreResult<Vec<GeminiModelInfo>> {
        let mut all_models = Vec::new();
        let mut seen_tokens = BTreeSet::new();
        let mut page_token: Option<String> = None;

        for _page in 0..MAX_MODEL_LIST_PAGES {
            let resp = self.list_models(None, page_token.as_deref()).await?;
            all_models.extend(resp.models);

            let next = resp.next_page_token.filter(|t| !t.trim().is_empty());

            match next {
                None => return Ok(all_models),
                Some(tok) => {
                    if !seen_tokens.insert(tok.clone()) {
                        return Err(CoreError::Model(format!(
                            "Gemini list_all_models pagination loop detected: repeated nextPageToken '{tok}'"
                        )));
                    }
                    page_token = Some(tok);
                }
            }
        }

        Err(CoreError::Model(format!(
            "Gemini list_all_models exceeded maximum page guard ({MAX_MODEL_LIST_PAGES} pages)"
        )))
    }
}
