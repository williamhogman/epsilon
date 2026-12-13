//! Native Gemini REST API JSON-RPC handlers (`models.list`, `gemini.cache.*`, `gemini.file.*`)
//! and bounded file-upload / model-name normalization helpers (`[D29]`).

use std::path::Path;
use std::sync::Arc;

use epsilon_gemini::{CreateCachedContentRequest, GeminiAuth, GeminiClient};
use epsilon_proto::RpcError;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

use super::DaemonState;
use super::params::{
    EmptyParams, GeminiCacheCreateParams, GeminiCacheUpdateTtlParams, GeminiFileUploadParams,
    GeminiListParams, GeminiResourceNameParams, error_codes, map_core_err, map_serde_err,
    parse_optional_params, parse_params, validate_non_empty_param,
};

impl DaemonState {
    // -------------------------------------------------------------------------
    // Native Gemini REST API RPCs (`models.list`, `gemini.cache.*`, `gemini.file.*`, `[D29]`)
    // -------------------------------------------------------------------------

    pub(super) fn require_gemini_client(&self) -> Result<&Arc<GeminiClient>, RpcError> {
        self.gemini_client.as_ref().ok_or_else(|| {
            let detail = self
                .gemini_auth_error
                .as_deref()
                .or(self.model_auth_error.as_deref())
                .unwrap_or("no native Gemini client is configured on this daemon");
            RpcError::new(
                error_codes::MODEL_ERROR,
                format!("Gemini REST API unavailable: {detail}"),
            )
        })
    }

    pub(super) async fn rpc_models_list(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let client = self.require_gemini_client()?;
        let models = client.list_all_models().await.map_err(map_core_err)?;
        Ok(json!({ "models": models }))
    }

    pub(super) async fn rpc_gemini_cache_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiCacheCreateParams = parse_params(params)?;
        let client = self.require_gemini_client()?;

        let raw_model = params
            .model
            .unwrap_or_else(|| self.config.default_model.model.clone());
        let normalized_model = normalize_cached_content_model(&raw_model, client.auth())?;

        let system_instruction = params
            .system_instruction
            .map(|item| item.into_wire_content(None));
        let contents = params
            .contents
            .into_iter()
            .map(|item| item.into_wire_content(Some("user")))
            .collect();

        let req = CreateCachedContentRequest {
            model: normalized_model,
            display_name: params
                .display_name
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            system_instruction,
            contents,
            tools: params.tools,
            ttl: params.ttl,
            expire_time: params.expire_time,
        };
        let created = client
            .create_cached_content(&req)
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(created).map_err(map_serde_err)
    }

    pub(super) async fn rpc_gemini_cache_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiResourceNameParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let client = self.require_gemini_client()?;
        let cached = client
            .get_cached_content(name)
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(cached).map_err(map_serde_err)
    }

    pub(super) async fn rpc_gemini_cache_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiListParams = parse_optional_params(params)?;
        let client = self.require_gemini_client()?;
        let listed = client
            .list_cached_contents(params.page_size, params.page_token.as_deref())
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(listed).map_err(map_serde_err)
    }

    pub(super) async fn rpc_gemini_cache_update_ttl(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: GeminiCacheUpdateTtlParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let ttl = validate_non_empty_param("ttl", &params.ttl)?;
        let client = self.require_gemini_client()?;
        let updated = client
            .update_cached_content_ttl(name, ttl)
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(updated).map_err(map_serde_err)
    }

    pub(super) async fn rpc_gemini_cache_delete(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiResourceNameParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let client = self.require_gemini_client()?;
        client
            .delete_cached_content(name)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "name": name,
            "deleted": true,
        }))
    }

    pub(super) async fn rpc_gemini_file_upload(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiFileUploadParams = parse_params(params)?;
        let client = self.require_gemini_client()?;
        let path_str = validate_non_empty_param("path", &params.path)?;
        let path = Path::new(path_str);

        let bytes = read_bounded_upload_file(path, self.config.max_file_upload_bytes).await?;

        let mime_type = match params.mime_type {
            Some(explicit) => validate_non_empty_param("mime_type", &explicit)?.to_owned(),
            None => detect_upload_mime_type(path, &bytes)
                .ok_or_else(|| {
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "could not auto-detect MIME type for '{}'; specify explicit 'mime_type'",
                            path.display()
                        ),
                    )
                })?
                .to_owned(),
        };

        let display_name = params
            .display_name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .map(ToOwned::to_owned)
            });

        let uploaded = client
            .upload_file(&mime_type, display_name.as_deref(), bytes)
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(uploaded).map_err(map_serde_err)
    }

    pub(super) async fn rpc_gemini_file_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiResourceNameParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let client = self.require_gemini_client()?;
        let file = client.get_file(name).await.map_err(map_core_err)?;
        serde_json::to_value(file).map_err(map_serde_err)
    }

    pub(super) async fn rpc_gemini_file_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiListParams = parse_optional_params(params)?;
        let client = self.require_gemini_client()?;
        let listed = client
            .list_files(params.page_size, params.page_token.as_deref())
            .await
            .map_err(map_core_err)?;
        serde_json::to_value(listed).map_err(map_serde_err)
    }

    pub(super) async fn rpc_gemini_file_delete(&self, params: Value) -> Result<Value, RpcError> {
        let params: GeminiResourceNameParams = parse_params(params)?;
        let name = validate_non_empty_param("name", &params.name)?;
        let client = self.require_gemini_client()?;
        client.delete_file(name).await.map_err(map_core_err)?;
        Ok(json!({
            "name": name,
            "deleted": true,
        }))
    }
}

pub(super) fn is_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

pub(super) fn validate_model_path_segment(label: &str, value: &str) -> Result<(), RpcError> {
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
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid {label} '{value}'"),
        ));
    }
    Ok(())
}

pub(super) fn normalize_cached_content_model(
    raw: &str,
    auth: &GeminiAuth,
) -> Result<String, RpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "model name must not be empty",
        ));
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    match auth {
        GeminiAuth::ApiKey { .. } => match segments.as_slice() {
            [id] | ["models", id] => {
                validate_model_path_segment("Gemini model identifier", id)?;
                Ok(format!("models/{id}"))
            }
            _ => Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "invalid AI Studio CachedContent model '{trimmed}': expected '<id>' or 'models/<id>'"
                ),
            )),
        },
        GeminiAuth::VertexAi {
            project, location, ..
        } => match segments.as_slice() {
            [id] | ["models", id] | ["publishers", "google", "models", id] => {
                validate_model_path_segment("Vertex AI model identifier", id)?;
                Ok(format!(
                    "projects/{project}/locations/{location}/publishers/google/models/{id}"
                ))
            }
            [
                "projects",
                resource_project,
                "locations",
                resource_location,
                "publishers",
                "google",
                "models",
                id,
            ] => {
                validate_model_path_segment("Vertex AI project", resource_project)?;
                validate_model_path_segment("Vertex AI location", resource_location)?;
                validate_model_path_segment("Vertex AI model identifier", id)?;

                if *resource_location != location.as_str() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "invalid Vertex AI CachedContent model '{trimmed}': location '{resource_location}' does not match configured location '{location}'"
                        ),
                    ));
                }

                // Match epsilon-gemini's real-GCP numeric project number rule: allow a strictly
                // numeric project number ONLY when the configured project is a non-numeric string
                // project ID; fail closed on mismatched string project IDs or mismatched numeric
                // project numbers.
                let project_matches = *resource_project == project.as_str()
                    || (!is_ascii_digits(project) && is_ascii_digits(resource_project));
                if !project_matches {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "invalid Vertex AI CachedContent model '{trimmed}': project '{resource_project}' does not match configured project '{project}'"
                        ),
                    ));
                }

                Ok(format!(
                    "projects/{resource_project}/locations/{resource_location}/publishers/google/models/{id}"
                ))
            }
            _ => Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "invalid Vertex AI CachedContent model '{trimmed}': expected '<id>', 'models/<id>', 'publishers/google/models/<id>', or 'projects/{project}/locations/{location}/publishers/google/models/<id>'"
                ),
            )),
        },
    }
}

pub(super) async fn read_bounded_upload_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, RpcError> {
    // 1. Stat before opening (follows symlinks cleanly) so FIFOs, sockets, devices, directories,
    //    and oversized files fail closed without ever invoking `open(2)`.
    let pre_meta = tokio::fs::metadata(path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("upload file '{}' not found", path.display()),
            )
        } else {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to stat upload file '{}': {err}", path.display()),
            )
        }
    })?;
    if !pre_meta.is_file() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("upload path '{}' must be a regular file", path.display()),
        ));
    }
    if pre_meta.len() > max_bytes as u64 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "upload file '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                path.display(),
                pre_meta.len()
            ),
        ));
    }

    // 2. Open with O_NONBLOCK on Unix so even a TOCTOU swap to a FIFO/device cannot block `open(2)`.
    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK);
    let file = opts.open(path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("upload file '{}' not found", path.display()),
            )
        } else {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to open upload file '{}': {err}", path.display()),
            )
        }
    })?;

    // 3. Re-verify via fstat on the opened file descriptor before reading.
    let fmeta = file.metadata().await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!("failed to stat upload file '{}': {err}", path.display()),
        )
    })?;
    if !fmeta.is_file() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("upload path '{}' must be a regular file", path.display()),
        ));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "upload file '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                path.display(),
                fmeta.len()
            ),
        ));
    }

    // 4. Read strictly bounded bytes so a concurrently growing file cannot exceed `max_bytes`.
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(
        usize::try_from(fmeta.len())
            .unwrap_or(max_bytes)
            .min(max_bytes),
    );
    file.take(limit)
        .read_to_end(&mut buf)
        .await
        .map_err(|err| {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to read upload file '{}': {err}", path.display()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "upload file '{}' exceeded maximum allowed size ({max_bytes} bytes) while reading",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

pub(super) fn detect_upload_mime_type(path: &Path, bytes: &[u8]) -> Option<&'static str> {
    // 1. Magic-byte detection for binary multimodal formats.
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Some("audio/wav");
    }
    if bytes.starts_with(b"%PDF-") {
        return Some("application/pdf");
    }
    if bytes.starts_with(b"OggS") {
        return Some("audio/ogg");
    }
    if bytes.starts_with(b"fLaC") {
        return Some("audio/flac");
    }
    if bytes.starts_with(b"ID3")
        || (bytes.len() >= 2 && bytes[0] == 0xFF && matches!(bytes[1], 0xFB | 0xF3 | 0xF2))
    {
        return Some("audio/mpeg");
    }
    if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        return Some("video/mp4");
    }

    // 2. File extension fallback.
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "png" => return Some("image/png"),
            "jpg" | "jpeg" => return Some("image/jpeg"),
            "gif" => return Some("image/gif"),
            "webp" => return Some("image/webp"),
            "heic" => return Some("image/heic"),
            "heif" => return Some("image/heif"),
            "pdf" => return Some("application/pdf"),
            "json" => return Some("application/json"),
            "xml" => return Some("application/xml"),
            "csv" => return Some("text/csv"),
            "html" | "htm" => return Some("text/html"),
            "css" => return Some("text/css"),
            "md" | "markdown" => return Some("text/markdown"),
            "txt" | "log" | "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "toml" | "yaml" | "yml"
            | "sh" | "c" | "h" | "cpp" | "go" | "java" => return Some("text/plain"),
            "mp3" => return Some("audio/mpeg"),
            "wav" => return Some("audio/wav"),
            "ogg" => return Some("audio/ogg"),
            "flac" => return Some("audio/flac"),
            "aac" => return Some("audio/aac"),
            "m4a" => return Some("audio/mp4"),
            "mp4" => return Some("video/mp4"),
            "webm" => return Some("video/webm"),
            "mov" => return Some("video/quicktime"),
            "avi" => return Some("video/x-msvideo"),
            _ => {}
        }
    }

    // 3. UTF-8 text fallback (no NUL bytes).
    if !bytes.is_empty() && !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() {
        return Some("text/plain");
    }

    None
}
