//! Internal MCP transport abstraction and shared `initialize` handshake.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;

use crate::protocol::{
    InitializeResult, TransportError, initialize_params, parse_initialize_result,
};

#[async_trait]
pub(crate) trait McpTransport: Send + Sync {
    async fn request(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, TransportError>;

    async fn notify(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<(), TransportError>;

    /// Return the fatal transport fault reason if the underlying connection has already failed.
    fn fault(&self) -> Option<String>;

    async fn close(&self);
}

/// Perform the mandatory MCP `initialize` -> `notifications/initialized` handshake.
pub(crate) async fn perform_handshake(
    transport: &dyn McpTransport,
    timeout: Duration,
) -> Result<InitializeResult, TransportError> {
    let raw_result = transport
        .request("initialize", Some(initialize_params()), timeout)
        .await?;
    let init = parse_initialize_result(raw_result)?;
    transport
        .notify("notifications/initialized", None, timeout)
        .await?;
    Ok(init)
}
