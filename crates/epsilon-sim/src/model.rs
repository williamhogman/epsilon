use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use futures::stream;

#[derive(Debug, Default)]
struct FakeModelState {
    turns: VecDeque<Vec<CoreResult<ModelStreamEvent>>>,
    requests: Vec<ModelRequest>,
}

/// Scripted `ModelClient` for deterministic turn replay without network calls (`PR-01`, `PR-07`).
#[derive(Debug, Default)]
pub struct FakeModelClient {
    state: Mutex<FakeModelState>,
}

impl FakeModelClient {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a scripted turn of events to be streamed on the next `stream_turn` call.
    pub fn push_turn(&self, events: Vec<CoreResult<ModelStreamEvent>>) {
        self.lock().turns.push_back(events);
    }

    /// Inspect all recorded `ModelRequest`s in call order.
    pub fn requests(&self) -> Vec<ModelRequest> {
        self.lock().requests.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeModelState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[async_trait]
impl ModelClient for FakeModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let events = {
            let mut guard = self.lock();
            guard.requests.push(req);
            guard.turns.pop_front().ok_or_else(|| {
                CoreError::Model("no scripted turn queued in FakeModelClient".to_owned())
            })?
        };
        Ok(Box::pin(stream::iter(events)))
    }
}
