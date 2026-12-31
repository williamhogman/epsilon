use clap::Parser;
use epsilon_proto::{BlockReason, PeerId, WaitReason};
use serde_json::from_value;

use super::*;
use crate::agent::AgentCommands;
use crate::commands::{Cli, Commands};

fn roster() -> SwarmRoster {
    from_value(json!({
        "swarm_id":"sw", "title":"Test", "base_repo_path":"/repo", "created_at_ms":1,
        "members":{"worker":{
            "name":"worker", "session_id":"sess", "state":"working",
            "model":{"model":"test"}, "workspace_mode":"inherit", "workspace_path":"/repo"
        }}
    }))
    .unwrap()
}

fn session() -> SessionSummary {
    from_value(json!({
        "session_id":"sess", "swarm_id":"sw", "agent_name":"worker", "state":"idle",
        "entries_count":4, "head_id":"head", "created_at_ms":1, "project_key":"p",
        "workspace_path":"/private", "session_path":"/private", "model":{"model":"test"}
    }))
    .unwrap()
}

fn task(id: &str) -> TaskInfo {
    from_value(json!({
        "id":id, "session_id":"sess", "state":{"state":"running"}, "started_at_ms":3,
        "command":"private command", "cwd":"/private", "log_path":"/private/log"
    }))
    .unwrap()
}

fn health() -> HealthRow {
    from_value(json!({
        "session_id":"sess",
        "health":{
            "session_id":"sess", "tier":"slow_active", "confidence":"high",
            "completeness":"partial", "updated_at_ms":8, "elapsed_ms":5, "quiescent_ms":2,
            "task_id":"a", "active_proc":"private", "wait_or_block_reason":"private"
        },
        "badge":{"tone":"slow_active", "dot":"*", "label":"private", "css_class":"private"}
    }))
    .unwrap()
}

#[test]
fn activity_is_opt_in() {
    for enabled in [false, true] {
        let mut args = vec!["epsilon", "agent", "status", "--swarm", "sw", "--json"];
        if enabled {
            args.push("--activity");
        }
        let Some(Commands::Agent(agent)) = Cli::try_parse_from(args).unwrap().command else {
            panic!("expected agent");
        };
        assert!(
            matches!(agent.command, AgentCommands::Status { activity, .. } if activity == enabled)
        );
    }
}

#[test]
fn idle_session_preserves_running_tasks_and_independent_sample() {
    let mut exited = task("finished");
    exited.state = TaskState::Exited { exit_code: 0 };
    exited.finished_at_ms = Some(7);
    let mut other = task("private");
    other.session_id = "other".into();
    let data = project(
        &roster(),
        vec![session()],
        vec![task("b"), other, exited, task("a")],
        vec![health()],
    )
    .unwrap();
    assert!(!data.to_string().contains("private"));
    let row = &data["worker"];
    assert_eq!(row["session_state"], "idle");
    assert_eq!(row["running_tasks"], 2);
    assert_eq!(row["running_task_ids"], json!(["a", "b"]));
    assert_eq!(row["last_task_event_ms"], 7);
    assert_eq!(row["head_id"], "head");
    assert_eq!(row["entries_count"], 4);
    assert_eq!(row["last_health_sample"]["tone"], "slow_active");
    let text = render(row, MemberState::Working);
    assert!(text.contains("session_state=idle entries=4 running_tasks=2"));
    assert!(text.contains("last_health_sample=slow_active at=1970-01-01T00:00:00.008Z"));
    assert!(render(row, MemberState::Killed).contains("historical_health=slow_active"));
}

#[test]
fn empty_task_list_differs_from_unknown_and_preserves_wait_or_block() {
    let mut r = roster();
    r.members.get_mut("worker").unwrap().disposition = Some(AgentDisposition::Waiting {
        reason: WaitReason::BackgroundTask,
    });
    let data = project(&r, vec![session()], vec![], vec![]).unwrap();
    let row = &data["worker"];
    assert_eq!(row["running_tasks"], 0);
    assert!(row["last_health_sample"].is_null());
    assert!(row["last_task_event_ms"].is_null());
    assert!(render(row, MemberState::Waiting).contains("waiting_for=background_task"));

    r.members.get_mut("worker").unwrap().disposition = Some(AgentDisposition::Blocked {
        reason: BlockReason::HumanApproval,
    });
    let data = project(&r, vec![], vec![task("x")], vec![health()]).unwrap();
    let row = &data["worker"];
    assert_eq!(row["unavailable"], "session_not_listed");
    assert!(row.get("running_tasks").is_none());
    assert!(
        render(row, MemberState::Waiting).contains("blocked_on=human_approval activity=unknown")
    );
}

#[test]
fn no_join_across_swarms_members_or_peers() {
    let mut r = roster();
    let mut wrong_swarm = session();
    wrong_swarm.swarm_id = Some("other".into());
    let mut wrong_name = session();
    wrong_name.agent_name = Some("other".into());
    for s in [wrong_swarm, wrong_name] {
        let data = project(&r, vec![s], vec![task("x")], vec![health()]).unwrap();
        assert_eq!(data["worker"], json!({"unavailable":"session_mismatch"}));
    }
    r.members.get_mut("worker").unwrap().host_peer = Some(PeerId::from("peer"));
    let data = project(&r, vec![session()], vec![task("x")], vec![health()]).unwrap();
    assert_eq!(data["worker"], json!({"unavailable":"host_peer"}));
}

#[test]
fn direct_swarm_wait_is_visible_without_revealing_arguments_or_overriding_health() {
    let mut wait = task("a");
    wait.command = "epsilon wait --swarm sw --members private-name --timeout-ms 1234\n".into();
    let mut finished = wait.clone();
    finished.id = "done".into();
    finished.state = TaskState::Exited { exit_code: 0 };
    let mut sample = health();
    sample.badge.tone = epsilon_proto::BadgeTone::Stuck;
    let data = project(
        &roster(),
        vec![session()],
        vec![wait, finished, task("b")],
        vec![sample],
    )
    .unwrap();
    let row = &data["worker"];
    assert_eq!(row["swarm_wait_task_ids"], json!(["a"]));
    assert_eq!(row["running_tasks"], 2);
    assert!(!data.to_string().contains("private"));
    let text = render(row, MemberState::Working);
    assert!(text.contains("swarm_wait_tasks=1"));
    assert!(text.contains("last_health_sample=stuck"));
    assert!(is_swarm_wait("epsilon wait --members=a,b --any --json"));
    assert!(is_swarm_wait(
        "epsilon agent wait --members=a,b --any --json"
    ));
    for other in [
        "echo epsilon wait",
        "epsilon wait; echo more",
        "epsilon wait --members $NAME",
        "epsilon wait\necho more",
        "epsilon wait --help",
        "epsilon wait --invalid",
        "epsilon waiting",
        "epsilon swarm wait --members=a",
    ] {
        assert!(!is_swarm_wait(other), "{other}");
    }
}

#[test]
fn rejects_malformed_or_ambiguous_evidence() {
    for invalid in [json!({}), json!({"tasks":null}), json!({"tasks":[{}]})] {
        assert!(rows::<TaskInfo>(invalid, "tasks").is_err());
    }
    let r = roster();
    let mut bad = health();
    bad.session_id = "other".into();
    assert!(project(&r, vec![session()], vec![], vec![bad]).is_err());
    assert!(project(&r, vec![session(), session()], vec![], vec![]).is_err());
    assert!(project(&r, vec![session()], vec![task("x"), task("x")], vec![]).is_err());
    let mut ended = task("x");
    ended.finished_at_ms = Some(8);
    assert!(project(&r, vec![session()], vec![ended], vec![]).is_err());
}
