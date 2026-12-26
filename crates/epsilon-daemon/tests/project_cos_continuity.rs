//! Exercise the recovery path offline. The script chooses to reread the file.
//! The daemon supplies the isolated workspace, real Bash results and subsequent prompt.

use std::{fs, sync::Arc};

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelPart, ModelRequest,
    ModelStreamEvent, SessionTree,
};
use epsilon_daemon::{DEFAULT_AUTO_COMPACT_PROMPT_TOKENS, DaemonConfig, DaemonState};
use epsilon_proto::{
    CoreTool, DirenvMode, EntryKind, RpcOutcome, RpcRequest, TokenUsage, ToolCall,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;

const STATUS: &str = "Replay pending. See ## Follow-ups.";
const ITEM: &str = "- search/op-replay | search/coordinator | hold merge until replay passes";
const REPO_NOTE: &str = "Unrelated repository memory";

struct HandoffScript;

fn text(value: &str) -> ModelStreamEvent {
    ModelStreamEvent::TextDelta {
        text: value.into(),
        thought_signature: None,
    }
}

fn bash(id: &str, command: &str) -> ModelStreamEvent {
    ModelStreamEvent::ToolCall(ToolCall {
        id: id.into(),
        tool: CoreTool::Bash,
        arguments: json!({ "command": command }),
        thought_signature: None,
    })
}

#[async_trait]
impl ModelClient for HandoffScript {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let prompt = req.system_instruction.as_deref().unwrap_or_default();
        let skill = epsilon_core::get_builtin_skill("project-cos").unwrap();
        if !prompt.contains(skill.prompt_text) || prompt.contains(REPO_NOTE) {
            return Err(CoreError::Model("unexpected Project CoS scope".into()));
        }
        let mut usage = None;
        let last = req.contents.last().and_then(|message| message.parts.last());
        let mut events = match last {
            Some(ModelPart::Text { text: input, .. }) if input == "Save handoff" => vec![
                text("Recording the handoff."),
                bash(
                    "write",
                    &format!("printf '%s\\n' '{ITEM}' >> memory/MEMORY.md"),
                ),
            ],
            Some(ModelPart::FunctionResponse(r)) if !r.is_error && r.exit_code == Some(0) => {
                match r.call_id.as_str() {
                    "write" if r.output.is_empty() => {
                        // Only the size check and its result stay in the recent window.
                        usage = Some(TokenUsage {
                            prompt_tokens: DEFAULT_AUTO_COMPACT_PROMPT_TOKENS,
                            total_tokens: DEFAULT_AUTO_COMPACT_PROMPT_TOKENS,
                            ..TokenUsage::default()
                        });
                        vec![bash("size", "wc -c < memory/MEMORY.md")]
                    }
                    "size" => vec![bash("read", "cat memory/MEMORY.md")],
                    "read" if r.output.lines().any(|line| line == ITEM) => vec![text("Recovered")],
                    _ => return Err(CoreError::Model(format!("unexpected tool result {r:?}"))),
                }
            }
            Some(ModelPart::Text { text: input, .. })
                if input == "Continue" && prompt.lines().any(|line| line == ITEM) =>
            {
                vec![text("Reloaded")]
            }
            _ => {
                return Err(CoreError::Model(format!(
                    "unexpected request ending {last:?}"
                )));
            }
        };
        events.push(ModelStreamEvent::Done {
            usage,
            finish_reason: Some("STOP".into()),
        });
        Ok(Box::pin(stream::iter(events.into_iter().map(Ok))))
    }
}

async fn call(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
    match state
        .handle_request(RpcRequest::new(1u64, method, params))
        .await
        .outcome
    {
        RpcOutcome::Ok(value) => value,
        RpcOutcome::Err(err) => panic!("{method} failed with {err:?}"),
    }
}

#[tokio::test]
async fn project_cos_rereads_a_handoff_after_in_turn_compaction_and_reloads_it_next_turn() {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let config = DaemonConfig::for_home_dir(home.path())
        .with_direnv_mode(DirenvMode::Off)
        .with_model(Arc::new(HandoffScript))
        .with_auto_compact_keep_recent(2);
    let (state, _exits) = DaemonState::initialize(config).await.unwrap();
    let ask = async |prompt: &str| {
        let params = json!({ "project": "search", "prompt": prompt, "wait": true });
        call(&state, "cos.prompt", params).await
    };
    call(
        &state,
        "project.create",
        json!({ "slug": "search", "repo_path": repo.path() }),
    )
    .await;
    call(
        &state,
        "cos.enable",
        json!({ "project": "search", "server": "local" }),
    )
    .await;

    let cos = home.path().join("projects/search/cos");
    let memory = cos.join("memory/MEMORY.md");
    let other = repo.path().join("memory/MEMORY.md");
    let initial = format!("## Status\n{STATUS}\n\n## Follow-ups\n");
    fs::create_dir_all(cos.join("memory")).unwrap();
    fs::create_dir_all(repo.path().join("memory")).unwrap();
    fs::write(&memory, &initial).unwrap();
    fs::write(&other, REPO_NOTE).unwrap();

    assert_eq!(ask("Save handoff").await["reply"], "Recovered");
    assert_eq!(
        fs::read_to_string(memory).unwrap(),
        format!("{initial}{ITEM}\n")
    );
    assert_eq!(fs::read_to_string(other).unwrap(), REPO_NOTE);

    let raw = fs::read_to_string(cos.join("session.jsonl")).unwrap();
    let tree = SessionTree::from_jsonl(&raw).unwrap();
    let mut entries = tree.active_branch().unwrap().into_iter();
    let cut = entries
        .find_map(|entry| match &entry.kind {
            EntryKind::Compaction {
                replaces_through_id,
                ..
            } => Some(replaces_through_id),
            _ => None,
        })
        .expect("automatic compaction before rereading memory");
    assert!(
        matches!(&tree.get(cut).unwrap().kind, EntryKind::ToolResult(r) if r.call_id == "write")
    );
    assert!(
        entries.any(|entry| matches!(&entry.kind, EntryKind::ToolResult(r) if r.call_id == "read"))
    );

    let digest = call(&state, "cos.digest", json!({ "project": "search" })).await;
    assert_eq!(digest["projects"][0]["memory_summary"], STATUS);
    assert_eq!(digest["projects"][0]["memory_stale"], json!(false));
    assert_eq!(ask("Continue").await["reply"], "Reloaded");
    state.shutdown().await;
}
