//! Unit tests for `epsilon` CLI argument parsing, normalization, and subcommand ergonomics.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use clap::{CommandFactory, Parser};

use super::daemon::{
    build_upgrade_worker_args, format_revive_prompt, format_utc_timestamp,
    is_synchronous_self_daemon_target_from, resolve_revive_session_from,
};
use super::session::format_task_command_preview;
use super::*;

#[test]
fn daemon_cli_parses_foreground_and_stop_subcommand() {
    let fg = Cli::try_parse_from(["epsilon", "daemon", "--model", "gemini-4-neon"])
        .expect("parse bare daemon");
    match fg.command {
        Some(Commands::Daemon(args)) => {
            assert_eq!(args.model.as_deref(), Some("gemini-4-neon"));
            assert!(args.action.is_none());
        }
        other => panic!("expected Daemon command, got {other:?}"),
    }

    let stop = Cli::try_parse_from(["epsilon", "--home", "/tmp/eps-home", "daemon", "stop"])
        .expect("parse daemon stop");
    assert_eq!(stop.home.as_deref(), Some(Path::new("/tmp/eps-home")));
    match stop.command {
        Some(Commands::Daemon(args)) => match args.action {
            Some(DaemonAction::Stop(stop_args)) => {
                assert!(!stop_args.drain);
                assert_eq!(stop_args.drain_timeout, "30s");
                assert!(!stop_args.force);
            }
            other => panic!("expected DaemonAction::Stop, got {other:?}"),
        },
        other => panic!("expected Daemon Stop command, got {other:?}"),
    }

    let stop_drain = Cli::try_parse_from([
        "epsilon",
        "daemon",
        "stop",
        "--drain",
        "--drain-timeout",
        "15s",
        "--force",
    ])
    .expect("parse daemon stop --drain");
    match stop_drain.command {
        Some(Commands::Daemon(args)) => match args.action {
            Some(DaemonAction::Stop(stop_args)) => {
                assert!(stop_args.drain);
                assert_eq!(stop_args.drain_timeout, "15s");
                assert!(stop_args.force);
            }
            other => panic!("expected DaemonAction::Stop, got {other:?}"),
        },
        other => panic!("expected Daemon Stop command, got {other:?}"),
    }

    let upgrade = Cli::try_parse_from([
        "epsilon",
        "daemon",
        "upgrade",
        "--binary",
        "/tmp/new-epsilon",
        "--drain-timeout",
        "45s",
        "--force",
        "--model",
        "gpt-5.4",
        "--json",
    ])
    .expect("parse daemon upgrade");
    match upgrade.command {
        Some(Commands::Daemon(args)) => match args.action {
            Some(DaemonAction::Upgrade(u)) => {
                assert_eq!(u.binary.as_deref(), Some(Path::new("/tmp/new-epsilon")));
                assert_eq!(u.drain_timeout, "45s");
                assert!(u.force);
                assert_eq!(u.model.as_deref(), Some("gpt-5.4"));
                assert!(upgrade.json);
                assert!(!u.detached);
                assert!(!u.no_revive);
                assert!(u.revive_session.is_none());
                assert!(u.revive_message.is_none());
            }
            other => panic!("expected DaemonAction::Upgrade, got {other:?}"),
        },
        other => panic!("expected Daemon Upgrade command, got {other:?}"),
    }
}
#[test]
fn daemon_upgrade_detached_flags_worker_roundtrip_and_self_guard() {
    // 1. Detached flags parse cleanly and `--no-revive` conflicts fail closed.
    let detached = Cli::try_parse_from([
        "epsilon",
        "daemon",
        "upgrade",
        "--detached",
        "--binary",
        "/tmp/new-epsilon",
        "--revive-session",
        "sess-123",
        "--revive-message",
        "verify-ok",
        "--json",
    ])
    .expect("parse detached upgrade");
    match detached.command {
        Some(Commands::Daemon(args)) => match args.action {
            Some(DaemonAction::Upgrade(u)) => {
                assert!(u.detached);
                assert!(!u.no_revive);
                assert_eq!(u.revive_session.as_deref(), Some("sess-123"));
                assert_eq!(u.revive_message.as_deref(), Some("verify-ok"));
            }
            other => panic!("expected DaemonAction::Upgrade, got {other:?}"),
        },
        other => panic!("expected Daemon command, got {other:?}"),
    }

    let no_revive =
        Cli::try_parse_from(["epsilon", "daemon", "upgrade", "--detached", "--no-revive"])
            .expect("parse --no-revive");
    match no_revive.command {
        Some(Commands::Daemon(args)) => match args.action {
            Some(DaemonAction::Upgrade(u)) => {
                assert!(u.detached);
                assert!(u.no_revive);
            }
            other => panic!("expected DaemonAction::Upgrade, got {other:?}"),
        },
        other => panic!("expected Daemon command, got {other:?}"),
    }

    assert!(
        Cli::try_parse_from([
            "epsilon",
            "daemon",
            "upgrade",
            "--detached",
            "--no-revive",
            "--revive-session",
            "sess-123",
        ])
        .is_err(),
        "--no-revive must conflict with --revive-session"
    );
    assert!(
        Cli::try_parse_from([
            "epsilon",
            "daemon",
            "upgrade",
            "--detached",
            "--no-revive",
            "--revive-message",
            "hi",
        ])
        .is_err(),
        "--no-revive must conflict with --revive-message"
    );

    // Hidden `upgrade-worker` must stay omitted from `epsilon daemon --help`.
    let mut daemon_cmd = Cli::command()
        .find_subcommand_mut("daemon")
        .expect("daemon subcommand")
        .clone();
    let help_text = daemon_cmd.render_help().to_string();
    assert!(
        !help_text.contains("upgrade-worker"),
        "hidden upgrade-worker must not appear in daemon --help: {help_text}"
    );

    // 2. `build_upgrade_worker_args` preserves explicit_home=false (omits --home) AND
    //    round-trips cleanly through `parse_cli_from` even with hyphen-prefixed revive message.
    let default_ep = DaemonEndpoints::resolve_from(None, None, None, None);
    assert!(!default_ep.explicit_home);
    let worker_args_default = build_upgrade_worker_args(
        &default_ep,
        Path::new("/usr/local/bin/epsilon"),
        "30s",
        false,
        None,
        None,
        None,
        None,
        Some("sess-abc"),
        Some("- check ~/.epsilon/logs/upgrade.log"),
        Path::new("/tmp/upgrade.log"),
    );
    assert!(
        !worker_args_default.contains(&OsString::from("--home")),
        "default home worker args must omit --home to preserve ~/.config/epsilon"
    );
    let mut argv_default = vec![OsString::from("epsilon")];
    argv_default.extend(worker_args_default);
    let parsed_default = parse_cli_from(argv_default).expect("round-trip default worker args");
    assert!(parsed_default.home.is_none());
    assert_eq!(
        parsed_default.sock.as_deref(),
        Some(default_ep.socket_path.as_path())
    );
    match parsed_default.command {
        Some(Commands::Daemon(args)) => match args.action {
            Some(DaemonAction::UpgradeWorker(w)) => {
                assert_eq!(w.binary, PathBuf::from("/usr/local/bin/epsilon"));
                assert_eq!(w.drain_timeout, "30s");
                assert!(!w.force);
                assert_eq!(w.revive_session.as_deref(), Some("sess-abc"));
                assert_eq!(
                    w.revive_message.as_deref(),
                    Some("- check ~/.epsilon/logs/upgrade.log")
                );
                assert_eq!(w.log_path.as_deref(), Some(Path::new("/tmp/upgrade.log")));
            }
            other => panic!("expected DaemonAction::UpgradeWorker, got {other:?}"),
        },
        other => panic!("expected Daemon command, got {other:?}"),
    }

    let explicit_ep = DaemonEndpoints::resolve_from(
        Some(Path::new("/tmp/isolated-home")),
        None,
        Some(Path::new("/tmp/isolated-home/custom.sock")),
        None,
    );
    let worker_args_explicit = build_upgrade_worker_args(
        &explicit_ep,
        Path::new("/tmp/new-epsilon"),
        "15s",
        true,
        Some("gpt-5.4"),
        Some("https://relay.example.com/"),
        Some(11204),
        Some(epsilon_proto::DirenvMode::On),
        None,
        None,
        Path::new("/tmp/isolated-home/logs/upgrade.log"),
    );
    let mut argv_explicit = vec![OsString::from("epsilon")];
    argv_explicit.extend(worker_args_explicit);
    let parsed_explicit = parse_cli_from(argv_explicit).expect("round-trip explicit worker args");
    assert_eq!(
        parsed_explicit.home.as_deref(),
        Some(Path::new("/tmp/isolated-home"))
    );
    assert_eq!(
        parsed_explicit.sock.as_deref(),
        Some(Path::new("/tmp/isolated-home/custom.sock"))
    );
    match parsed_explicit.command {
        Some(Commands::Daemon(args)) => match args.action {
            Some(DaemonAction::UpgradeWorker(w)) => {
                assert!(w.force);
                assert_eq!(w.model.as_deref(), Some("gpt-5.4"));
                assert_eq!(w.iroh_relay.as_deref(), Some("https://relay.example.com/"));
                assert_eq!(w.iroh_port, Some(11204));
                assert_eq!(w.direnv, Some(epsilon_proto::DirenvMode::On));
                assert!(w.revive_session.is_none());
            }
            other => panic!("expected DaemonAction::UpgradeWorker, got {other:?}"),
        },
        other => panic!("expected Daemon command, got {other:?}"),
    }

    // 3. Synchronous self-call guard checks across env & socket combinations.
    let default_sock = Path::new("/home/user/.epsilon/daemon.sock");
    // No EPSILON_SESSION -> never blocked.
    assert!(!is_synchronous_self_daemon_target_from(
        default_sock,
        None,
        Some(default_sock),
        None,
        default_sock,
    ));
    assert!(!is_synchronous_self_daemon_target_from(
        default_sock,
        Some("   "),
        Some(default_sock),
        None,
        default_sock,
    ));
    // EPSILON_SESSION set + EPSILON_SOCK matches target -> blocked.
    assert!(is_synchronous_self_daemon_target_from(
        Path::new("/tmp/own/daemon.sock"),
        Some("sess-self"),
        Some(Path::new("/tmp/own/daemon.sock")),
        None,
        default_sock,
    ));
    // EPSILON_SESSION set + EPSILON_SOCK points elsewhere -> allowed!
    assert!(!is_synchronous_self_daemon_target_from(
        Path::new("/tmp/other/daemon.sock"),
        Some("sess-self"),
        Some(Path::new("/tmp/own/daemon.sock")),
        None,
        default_sock,
    ));
    // EPSILON_SESSION set + EPSILON_SOCK unset + target is default ~/.epsilon/daemon.sock -> blocked!
    assert!(is_synchronous_self_daemon_target_from(
        default_sock,
        Some("sess-self"),
        None,
        None,
        default_sock,
    ));
    // EPSILON_SESSION set + EPSILON_SOCK unset + target is a different daemon -> allowed!
    assert!(!is_synchronous_self_daemon_target_from(
        Path::new("/tmp/other/daemon.sock"),
        Some("sess-self"),
        None,
        None,
        default_sock,
    ));
    // EPSILON_SESSION set + EPSILON_SOCK unset + EPSILON_HOME set -> matches EPSILON_HOME/daemon.sock.
    assert!(is_synchronous_self_daemon_target_from(
        Path::new("/tmp/custom-home/daemon.sock"),
        Some("sess-self"),
        None,
        Some(Path::new("/tmp/custom-home")),
        default_sock,
    ));

    // 4. Revive session resolution (env default for --detached, --no-revive opt-out, empty reject).
    assert_eq!(
        resolve_revive_session_from(None, false, None, true, Some("sess-env".to_owned()))
            .expect("default from env"),
        Some("sess-env".to_owned())
    );
    assert_eq!(
        resolve_revive_session_from(None, true, None, true, Some("sess-env".to_owned()))
            .expect("no-revive suppresses env default"),
        None
    );
    assert_eq!(
        resolve_revive_session_from(
            Some("sess-cli".to_owned()),
            false,
            None,
            true,
            Some("sess-env".to_owned())
        )
        .expect("cli overrides env"),
        Some("sess-cli".to_owned())
    );
    assert!(
        resolve_revive_session_from(Some("   ".to_owned()), false, None, true, None).is_err(),
        "empty --revive-session must fail closed"
    );
    assert_eq!(
        resolve_revive_session_from(None, false, None, false, Some("sess-env".to_owned()))
            .expect("synchronous does not implicitly default to env"),
        None
    );

    // 5. Timestamp and revive prompt formatting.
    assert_eq!(format_utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    let wake = format_revive_prompt(
        Some(101),
        202,
        Path::new("/opt/epsilon"),
        Path::new("/home/user/.epsilon/logs/upgrade.log"),
        Some("verify-ok"),
    );
    assert_eq!(
        wake,
        "[daemon self-upgrade complete] old_pid=101 -> new_pid=202 binary=/opt/epsilon (log: /home/user/.epsilon/logs/upgrade.log)\nverify-ok"
    );
}
#[test]
fn server_tool_cli_flags_and_subcommands_parse_cleanly() {
    let prompt = Cli::try_parse_from([
        "epsilon",
        "prompt",
        "--tool",
        "web-search",
        "--tool",
        "url-context",
        "--tool",
        "code-execution",
        "hello",
    ])
    .expect("parse prompt alias with server tool flags");
    match prompt.command {
        Some(Commands::Run(args)) => {
            assert_eq!(args.prompt, "hello");
            assert!(args.tools.has(ServerTool::WebSearch));
            assert!(args.tools.has(ServerTool::UrlContext));
            assert!(args.tools.has(ServerTool::CodeExecution));
        }
        other => panic!("expected Run command, got {other:?}"),
    }

    let tui = Cli::try_parse_from(["epsilon", "tui", "--tool", "web-search"])
        .expect("parse tui with server tool flags");
    match tui.command {
        Some(Commands::Tui(args)) => {
            assert!(args.tools.has(ServerTool::WebSearch));
            assert!(!args.tools.has(ServerTool::CodeExecution));
        }
        other => panic!("expected Tui command, got {other:?}"),
    }

    assert!(Cli::try_parse_from(["epsilon", "models", "--json"]).is_ok());
    assert!(Cli::try_parse_from(["epsilon", "file", "list"]).is_err());
    assert!(
        Cli::try_parse_from([
            "epsilon",
            "session",
            "tools",
            "--session",
            "sess-1",
            "--tool",
            "web-search",
            "--no-tool",
            "code-execution",
        ])
        .is_ok()
    );
    // Retired provider-branded flags and `cache` subcommand fail closed.
    assert!(Cli::try_parse_from(["epsilon", "run", "--google-search", "hi"]).is_err());
    assert!(Cli::try_parse_from(["epsilon", "run", "--cached-content", "c1", "hi"]).is_err());
    assert!(Cli::try_parse_from(["epsilon", "cache", "list"]).is_err());
}
#[test]
fn board_cli_ergonomics_tail_limit_aliases_and_hyphen_post() {
    // `board tail -n 5` and `--limit 3`
    let tail_short = Cli::try_parse_from(["epsilon", "board", "tail", "-n", "5", "--since", "2"])
        .expect("parse board tail -n");
    match tail_short.command {
        Some(Commands::Board(args)) => match args.command {
            BoardCommands::Tail { since, limit, .. } => {
                assert_eq!(since, Some(2));
                assert_eq!(limit, Some(5));
            }
            other => panic!("expected BoardCommands::Tail, got {other:?}"),
        },
        other => panic!("expected Board command, got {other:?}"),
    }

    // Subcommand aliases `read` and `list`
    for alias in ["read", "list"] {
        let parsed = Cli::try_parse_from(["epsilon", "board", alias, "--limit", "3"])
            .unwrap_or_else(|e| panic!("parse board {alias}: {e}"));
        match parsed.command {
            Some(Commands::Board(args)) => match args.command {
                BoardCommands::Tail { limit, .. } => assert_eq!(limit, Some(3)),
                other => panic!("expected Tail for alias {alias}, got {other:?}"),
            },
            other => panic!("expected Board command for alias {alias}, got {other:?}"),
        }
    }

    // (a) `board post --to @coordinator "- bullet 1\n- bullet 2"`
    let bullet_post = parse_cli_from([
        "epsilon",
        "board",
        "post",
        "--to",
        "@coordinator",
        "- bullet 1\n- bullet 2",
    ])
    .expect("parse board post starting with '- '");
    match bullet_post.command {
        Some(Commands::Board(args)) => match args.command {
            BoardCommands::Post { to, message, .. } => {
                assert_eq!(to, vec!["@coordinator"]);
                assert_eq!(message, vec!["- bullet 1\n- bullet 2"]);
            }
            other => panic!("expected BoardCommands::Post, got {other:?}"),
        },
        other => panic!("expected Board command, got {other:?}"),
    }

    // (b) `board post "- bullet" --to @coordinator --urgent`
    let bullet_then_flags = parse_cli_from([
        "epsilon",
        "board",
        "post",
        "- bullet",
        "--to",
        "@coordinator",
        "--urgent",
    ])
    .expect("parse board post with bullet before flags");
    match bullet_then_flags.command {
        Some(Commands::Board(args)) => match args.command {
            BoardCommands::Post {
                to,
                urgent,
                message,
                ..
            } => {
                assert_eq!(to, vec!["@coordinator"]);
                assert!(urgent);
                assert_eq!(message, vec!["- bullet"]);
            }
            other => panic!("expected BoardCommands::Post, got {other:?}"),
        },
        other => panic!("expected Board command, got {other:?}"),
    }

    // (c) `board post "Done" --to @coordinator --urgent --from w1 --swarm other --json`
    let post_message_flags = parse_cli_from([
        "epsilon",
        "board",
        "post",
        "Done",
        "--to",
        "@coordinator",
        "--urgent",
        "--from",
        "w1",
        "--swarm",
        "other",
        "--json",
    ])
    .expect("parse all flags placed after message");
    assert!(
        post_message_flags.json,
        "--json after message must be parsed"
    );
    match post_message_flags.command {
        Some(Commands::Board(args)) => match args.command {
            BoardCommands::Post {
                swarm,
                from,
                to,
                urgent,
                file,
                message,
                ..
            } => {
                assert_eq!(swarm.as_deref(), Some("other"));
                assert_eq!(from.as_deref(), Some("w1"));
                assert_eq!(to, vec!["@coordinator"]);
                assert!(urgent);
                assert!(file.is_none());
                assert_eq!(message, vec!["Done"]);
            }
            other => panic!("expected BoardCommands::Post, got {other:?}"),
        },
        other => panic!("expected Board command, got {other:?}"),
    }

    // (d) `board post --urget --to @coordinator "Done"` fails closed on unknown flag
    let unknown_before = parse_cli_from([
        "epsilon",
        "board",
        "post",
        "--urget",
        "--to",
        "@coordinator",
        "Done",
    ])
    .expect_err("unknown flag --urget must fail closed");
    assert_eq!(
        unknown_before.kind(),
        clap::error::ErrorKind::UnknownArgument
    );

    let unknown_after = parse_cli_from(["epsilon", "board", "post", "Done", "--urget"])
        .expect_err("unknown flag after message must fail closed");
    assert_eq!(
        unknown_after.kind(),
        clap::error::ErrorKind::UnknownArgument
    );

    let unknown_short = parse_cli_from(["epsilon", "board", "post", "-z", "Done"])
        .expect_err("unknown short flag -z must fail closed");
    assert_eq!(
        unknown_short.kind(),
        clap::error::ErrorKind::UnknownArgument
    );

    // (e) `board post "Done" --file body.txt` fails closed (`conflicts_with = "message"`)
    let conflict = parse_cli_from(["epsilon", "board", "post", "Done", "--file", "body.txt"])
        .expect_err("message + --file must trigger conflicts_with");
    assert_eq!(conflict.kind(), clap::error::ErrorKind::ArgumentConflict);

    // (f) `board post --to @coordinator -- --literal-flag` preserves literal `--literal-flag`
    let literal_flag = parse_cli_from([
        "epsilon",
        "board",
        "post",
        "--to",
        "@coordinator",
        "--",
        "--literal-flag",
    ])
    .expect("parse literal flag after --");
    match literal_flag.command {
        Some(Commands::Board(args)) => match args.command {
            BoardCommands::Post { to, message, .. } => {
                assert_eq!(to, vec!["@coordinator"]);
                assert_eq!(message, vec!["--literal-flag"]);
            }
            other => panic!("expected BoardCommands::Post, got {other:?}"),
        },
        other => panic!("expected Board command, got {other:?}"),
    }

    // `board post "Done" -- "--foo"` preserves both message tokens verbatim
    let mixed_dashdash = parse_cli_from(["epsilon", "board", "post", "Done", "--", "--foo"])
        .expect("parse message before and after --");
    match mixed_dashdash.command {
        Some(Commands::Board(args)) => match args.command {
            BoardCommands::Post { message, .. } => {
                assert_eq!(message, vec!["Done", "--foo"]);
            }
            other => panic!("expected BoardCommands::Post, got {other:?}"),
        },
        other => panic!("expected Board command, got {other:?}"),
    }

    // `board post "Done" --help` still prints help, and `---` Markdown rule parses cleanly
    let help_err = parse_cli_from(["epsilon", "board", "post", "Done", "--help"])
        .expect_err("board post --help must display help");
    assert_eq!(help_err.kind(), clap::error::ErrorKind::DisplayHelp);

    let hr_post = parse_cli_from([
        "epsilon",
        "--sock",
        "/tmp/eps.sock",
        "board",
        "--json",
        "post",
        "---\nsection\n---",
        "--to",
        "@coordinator",
    ])
    .expect("parse board post starting with ---");
    assert_eq!(hr_post.sock.as_deref(), Some(Path::new("/tmp/eps.sock")));
    assert!(hr_post.json);
    match hr_post.command {
        Some(Commands::Board(args)) => match args.command {
            BoardCommands::Post { to, message, .. } => {
                assert_eq!(to, vec!["@coordinator"]);
                assert_eq!(message, vec!["---\nsection\n---"]);
            }
            other => panic!("expected BoardCommands::Post, got {other:?}"),
        },
        other => panic!("expected Board command, got {other:?}"),
    }

    // `--file -` (stdin) still parses cleanly without being treated as inline message
    let stdin_file = parse_cli_from(["epsilon", "board", "post", "--to", "@w", "--file", "-"])
        .expect("parse --file -");
    match stdin_file.command {
        Some(Commands::Board(args)) => match args.command {
            BoardCommands::Post {
                to, file, message, ..
            } => {
                assert_eq!(to, vec!["@w"]);
                assert_eq!(file.as_deref(), Some("-"));
                assert!(message.is_empty());
            }
            other => panic!("expected BoardCommands::Post, got {other:?}"),
        },
        other => panic!("expected Board command, got {other:?}"),
    }
}
#[test]
fn task_list_preview_truncation_and_cli_flags() {
    // Multi-line script flattens CR/LF to single line and truncates cleanly to 80 chars.
    assert_eq!(
        format_task_command_preview("echo a\necho b\r\necho c", 80),
        "echo a echo b  echo c"
    );
    let exact_80 = "x".repeat(80);
    assert_eq!(format_task_command_preview(&exact_80, 80), exact_80);

    let over_80 = format!("line1\n{}", "y".repeat(200));
    let preview = format_task_command_preview(&over_80, 80);
    assert_eq!(preview.chars().count(), 80);
    assert!(preview.ends_with("..."), "preview={preview:?}");
    assert!(!preview.contains('\n') && !preview.contains('\r'));

    // Multi-byte UTF-8 truncation is char-safe and never panics.
    let unicode_cmd = "😀".repeat(100);
    let unicode_preview = format_task_command_preview(&unicode_cmd, 80);
    assert_eq!(unicode_preview.chars().count(), 80);
    assert!(unicode_preview.ends_with("..."));

    // `task list --running` and `task status <id> --tail <n>` parse cleanly.
    let list_running = Cli::try_parse_from(["epsilon", "task", "list", "--running"])
        .expect("parse task list --running");
    match list_running.command {
        Some(Commands::Task(args)) => match args.command {
            TaskCommands::List { running, .. } => assert!(running),
            other => panic!("expected TaskCommands::List, got {other:?}"),
        },
        other => panic!("expected Task command, got {other:?}"),
    }

    let status_tail = Cli::try_parse_from(["epsilon", "task", "status", "task-1", "--tail", "15"])
        .expect("parse task status --tail");
    match status_tail.command {
        Some(Commands::Task(args)) => match args.command {
            TaskCommands::Status { id, tail } => {
                assert_eq!(id, "task-1");
                assert_eq!(tail, Some(15));
            }
            other => panic!("expected TaskCommands::Status, got {other:?}"),
        },
        other => panic!("expected Task command, got {other:?}"),
    }
}

#[test]
fn task_cancel_and_kill_preserve_task_id_and_json() {
    for verb in ["kill", "cancel"] {
        let cli = parse_cli_from(["epsilon", "task", verb, "task-0193c210", "--json"])
            .unwrap_or_else(|err| panic!("task {verb} failed: {err}"));
        assert!(cli.json);
        assert!(matches!(
            cli.command,
            Some(Commands::Task(TaskArgs {
                command: TaskCommands::Kill { id },
            })) if id == "task-0193c210"
        ));
    }
}

#[test]
fn task_cancel_requires_an_id_and_rejects_unknown_subcommands() {
    for verb in ["kill", "cancel"] {
        let err = parse_cli_from(["epsilon", "task", verb]).expect_err("missing task ID");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }
    assert!(parse_cli_from(["epsilon", "task", "stop", "task-0193c210"]).is_err());
}

#[test]
fn task_help_shows_cancel_as_a_termination_alias() {
    let err = parse_cli_from(["epsilon", "task", "--help"]).expect_err("task help");
    assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
    let help = err.to_string();
    assert!(help.contains("kill"), "{help}");
    assert!(
        help.contains("Terminate a running background bash task"),
        "{help}"
    );
    assert!(help.contains("cancel"), "{help}");
}

#[test]
fn schedule_cancel_remains_distinct_from_task_kill() {
    let cli = parse_cli_from(["epsilon", "schedule", "cancel", "sched-0193d001"])
        .expect("schedule cancel");
    assert!(matches!(
        cli.command,
        Some(Commands::Schedule(ScheduleArgs {
            command: ScheduleCommands::Cancel { id },
            ..
        })) if id == "sched-0193d001"
    ));
}

#[test]
fn swarm_add_rejects_conflicting_persistence_flags() {
    for (command, first, second) in [
        ("add", "--persistent", "--no-persistent"),
        ("spawn", "--no-persistent", "--persistent"),
    ] {
        let err = parse_cli_from(["epsilon", "swarm", command, "worker", first, second])
            .expect_err("conflicting persistence flags");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }
}

#[tokio::test]
async fn swarm_add_forwards_only_explicit_persistent_mode() {
    use epsilon_daemon::RpcClient;
    use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let cases: [(&str, &[&str], Value); _] = [
        ("add", &[], json!({})),
        ("add", &["--persistent"], json!({"persistent_mode": true})),
        (
            "add",
            &["--no-persistent"],
            json!({"persistent_mode": false}),
        ),
        ("add", &["--ephemeral"], json!({"ephemeral": true})),
        (
            "spawn",
            &["--ephemeral", "--no-persistent"],
            json!({"ephemeral": true, "persistent_mode": false}),
        ),
        (
            "add",
            &[
                "--no-persistent",
                "--model=gemini-4-neon",
                "--tool",
                "web-search",
            ],
            json!({
                "persistent_mode": false, "model": "gemini-4-neon",
                "google_search": true,
            }),
        ),
    ];
    for (command, flags, mut expected) in cases {
        let prefix = [
            "epsilon",
            "swarm",
            command,
            "worker",
            "--swarm=sw-1",
            "--requester=coordinator",
            "--workspace=worktree",
        ];
        let cli = parse_cli_from(prefix.into_iter().chain(flags.iter().copied())).unwrap();
        let Some(Commands::Swarm(args)) = cli.command else {
            panic!("expected swarm command");
        };
        expected["swarm_id"] = json!("sw-1");
        expected["requester"] = json!("coordinator");
        expected["name"] = json!("worker");
        expected["workspace_mode"] = json!("worktree");
        expected["start"] = json!(true);

        let (client, server) = tokio::io::duplex(1024);
        let (reader, writer) = tokio::io::split(client);
        let rpc = RpcClient::connect_io(reader, writer);
        let (result, ()) = tokio::join!(
            async move { run_swarm_command(&rpc, false, args, false).await },
            async move {
                let (reader, mut writer) = tokio::io::split(server);
                let mut lines = BufReader::new(reader).lines();
                let line = lines.next_line().await.unwrap().expect("missing request");
                let request: RpcRequest = serde_json::from_str(&line).unwrap();
                assert_eq!(request.method, "swarm.add");
                assert_eq!(request.params, expected, "{command} {flags:?}");
                let reply = RpcResponse::ok(request.id, json!({"members": []}));
                let mut wire = serde_json::to_vec(&ServerFrame::response(reply)).unwrap();
                wire.push(b'\n');
                writer.write_all(&wire).await.unwrap();
                assert!(lines.next_line().await.unwrap().is_none());
            }
        );
        result.unwrap();
    }
}

#[test]
fn persistent_flag_parses_across_all_session_and_swarm_commands() {
    let run = Cli::try_parse_from(["epsilon", "run", "--persistent", "hello"])
        .expect("parse run --persistent");
    match run.command {
        Some(Commands::Run(args)) => assert!(args.persistent),
        other => panic!("expected Run, got {other:?}"),
    }

    let tui =
        Cli::try_parse_from(["epsilon", "tui", "--persistent"]).expect("parse tui --persistent");
    match tui.command {
        Some(Commands::Tui(args)) => assert!(args.persistent),
        other => panic!("expected Tui, got {other:?}"),
    }

    let ssh = Cli::try_parse_from(["epsilon", "ssh", "devbox", "--persistent"])
        .expect("parse ssh --persistent");
    match ssh.command {
        Some(Commands::Ssh(args)) => assert!(args.persistent),
        other => panic!("expected Ssh, got {other:?}"),
    }

    let sw_create = Cli::try_parse_from(["epsilon", "swarm", "create", "My Swarm", "--persistent"])
        .expect("parse swarm create --persistent");
    match sw_create.command {
        Some(Commands::Swarm(args)) => match args.command {
            SwarmCommands::Create { persistent, .. } => assert!(persistent),
            other => panic!("expected SwarmCommands::Create, got {other:?}"),
        },
        other => panic!("expected Swarm, got {other:?}"),
    }

    let sw_add = Cli::try_parse_from(["epsilon", "swarm", "add", "worker-1", "--persistent"])
        .expect("parse swarm add --persistent");
    match sw_add.command {
        Some(Commands::Swarm(args)) => match args.command {
            SwarmCommands::Add { persistent, .. } => assert!(persistent),
            other => panic!("expected SwarmCommands::Add, got {other:?}"),
        },
        other => panic!("expected Swarm, got {other:?}"),
    }

    let sw_model_on =
        Cli::try_parse_from(["epsilon", "swarm", "model", "worker-1", "--persistent"])
            .expect("parse swarm model --persistent");
    match sw_model_on.command {
        Some(Commands::Swarm(args)) => match args.command {
            SwarmCommands::Model {
                persistent,
                no_persistent,
                ..
            } => {
                assert!(persistent);
                assert!(!no_persistent);
            }
            other => panic!("expected SwarmCommands::Model, got {other:?}"),
        },
        other => panic!("expected Swarm, got {other:?}"),
    }

    let sw_model_off =
        Cli::try_parse_from(["epsilon", "swarm", "model", "worker-1", "--no-persistent"])
            .expect("parse swarm model --no-persistent");
    match sw_model_off.command {
        Some(Commands::Swarm(args)) => match args.command {
            SwarmCommands::Model {
                persistent,
                no_persistent,
                ..
            } => {
                assert!(!persistent);
                assert!(no_persistent);
            }
            other => panic!("expected SwarmCommands::Model, got {other:?}"),
        },
        other => panic!("expected Swarm, got {other:?}"),
    }

    // Conflicting `--persistent` and `--no-persistent` fail closed.
    assert!(
        Cli::try_parse_from([
            "epsilon",
            "swarm",
            "model",
            "worker-1",
            "--persistent",
            "--no-persistent",
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "epsilon",
            "session",
            "tools",
            "--session",
            "sess-1",
            "--persistent",
            "--no-persistent",
        ])
        .is_err()
    );

    let sess_tools = Cli::try_parse_from([
        "epsilon",
        "session",
        "tools",
        "--session",
        "sess-1",
        "--no-persistent",
    ])
    .expect("parse session tools --no-persistent");
    match sess_tools.command {
        Some(Commands::Session(args)) => match args.command {
            SessionCommands::Tools {
                persistent,
                no_persistent,
                ..
            } => {
                assert!(!persistent);
                assert!(no_persistent);
            }
            other => panic!("expected SessionCommands::Tools, got {other:?}"),
        },
        other => panic!("expected Session, got {other:?}"),
    }
}
#[test]
fn parse_wave2_project_swarm_and_user_agent_cli_commands() {
    let cli = parse_cli_from([
        "epsilon",
        "project",
        "create",
        "my-proj",
        "--repo",
        "/tmp/repo",
        "--title",
        "My Project",
        "--model",
        "gemini-4-neon",
        "--max-tokens",
        "25000",
    ])
    .expect("project create parses");
    assert!(matches!(
        cli.command,
        Some(Commands::Project(ProjectArgs {
            command: ProjectCommands::Create {
                slug,
                max_tokens: Some(25000),
                ..
            },
            ..
        })) if slug == "my-proj"
    ));

    let cli_tree = parse_cli_from(["epsilon", "swarm", "tree", "--swarm", "sw-1", "--json"])
        .expect("swarm tree parses");
    assert!(cli_tree.json);
    assert!(matches!(
        cli_tree.command,
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Tree { swarm: Some(ref s) },
        })) if s == "sw-1"
    ));

    let cli_kill = parse_cli_from([
        "epsilon",
        "swarm",
        "kill",
        "worker-a",
        "--swarm",
        "sw-1",
        "--recursive",
        "--force",
    ])
    .expect("swarm kill --recursive parses");
    assert!(matches!(
        cli_kill.command,
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Kill {
                recursive: true,
                force: true,
                salvage: false,
                ..
            },
            ..
        }))
    ));

    let cli_kill_salvage = parse_cli_from([
        "epsilon",
        "swarm",
        "kill",
        "worker-a",
        "--swarm",
        "sw-1",
        "--salvage",
    ])
    .expect("swarm kill --salvage parses");
    assert!(matches!(
        cli_kill_salvage.command,
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Kill {
                salvage: true,
                force: false,
                recursive: false,
                ..
            },
            ..
        }))
    ));

    let cli_ua = parse_cli_from([
        "epsilon",
        "user-agent",
        "migrate",
        "--server",
        "box-2",
        "--expected-epoch",
        "3",
    ])
    .expect("user-agent migrate parses");
    assert!(matches!(
        cli_ua.command,
        Some(Commands::UserAgent(UserAgentArgs {
            command: UserAgentCommands::Migrate {
                project: None,
                ref server,
                expected_epoch: 3,
            },
            ..
        })) if server == "box-2"
    ));

    let cli_ask = parse_cli_from([
        "epsilon",
        "user-agent",
        "ask",
        "How",
        "are",
        "all",
        "projects?",
    ])
    .expect("user-agent ask parses");
    assert!(matches!(
        cli_ask.command,
        Some(Commands::UserAgent(UserAgentArgs {
            command: UserAgentCommands::Ask { ref prompt, .. },
            ..
        })) if prompt == &["How", "are", "all", "projects?"]
    ));
}
#[test]
fn web_cli_parses_defaults_and_flags() {
    let cli_default = parse_cli_from(["epsilon", "web"]).expect("web defaults parse");
    assert!(!cli_default.json);
    assert!(matches!(
        cli_default.command,
        Some(Commands::Web(WebArgs {
            port: DEFAULT_WEB_PORT,
            wasm: None,
            open: false,
            no_open: false,
            allow_missing_wasm: false,
            allow_relays: ref relays,
            allow_any_wss: false,
        })) if relays.is_empty()
    ));

    let cli_flags = parse_cli_from([
        "epsilon",
        "web",
        "--port",
        "0",
        "--wasm",
        "/tmp/custom.wasm",
        "--open",
        "--allow-missing-wasm",
        "--json",
        "--allow-relay",
        "wss://relay.example.com",
        "--allow-any-wss",
    ])
    .expect("web flags parse");
    assert!(cli_flags.json);
    assert!(matches!(
        cli_flags.command,
        Some(Commands::Web(WebArgs {
            port: 0,
            wasm: Some(ref p),
            open: true,
            no_open: false,
            allow_missing_wasm: true,
            allow_relays: ref relays,
            allow_any_wss: true,
        })) if p == Path::new("/tmp/custom.wasm") && relays == &["wss://relay.example.com"]
    ));

    let cli_no_open =
        parse_cli_from(["epsilon", "web", "--no-open"]).expect("web --no-open parses");
    assert!(matches!(
        cli_no_open.command,
        Some(Commands::Web(WebArgs {
            open: false,
            no_open: true,
            ..
        }))
    ));

    assert!(
        parse_cli_from(["epsilon", "web", "--open", "--no-open"]).is_err(),
        "--open and --no-open must conflict fail-closed"
    );
}

#[test]
fn should_open_browser_covers_all_flag_and_tty_combinations() {
    use super::tui_web::should_open_browser;

    for open in [false, true] {
        for no_open in [false, true] {
            for json in [false, true] {
                for stdout_is_tty in [false, true] {
                    let expected = if no_open {
                        false
                    } else if open {
                        true
                    } else if json {
                        false
                    } else {
                        stdout_is_tty
                    };
                    assert_eq!(
                        should_open_browser(open, no_open, json, stdout_is_tty),
                        expected,
                        "mismatch for open={open} no_open={no_open} json={json} tty={stdout_is_tty}"
                    );
                }
            }
        }
    }
}

#[test]
fn swarm_create_prompt_flags_and_top_level_swarm_tui_attach_parse_cleanly() {
    use clap::CommandFactory as _;
    Cli::command().debug_assert();

    let with_prompt = parse_cli_from([
        "epsilon",
        "swarm",
        "create",
        "Demo Swarm",
        "--prompt",
        "Audit the test suite",
    ])
    .expect("swarm create --prompt parses");
    assert!(matches!(
        with_prompt.command,
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Create {
                ref title,
                prompt: Some(ref p),
                prompt_file: None,
                ..
            },
            ..
        })) if title == "Demo Swarm" && p == "Audit the test suite"
    ));

    let with_file = parse_cli_from([
        "epsilon",
        "swarm",
        "create",
        "Demo Swarm",
        "--prompt-file",
        "/tmp/task.md",
    ])
    .expect("swarm create --prompt-file parses");
    assert!(matches!(
        with_file.command,
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Create {
                prompt: None,
                prompt_file: Some(ref f),
                ..
            },
            ..
        })) if f == "/tmp/task.md"
    ));

    assert!(
        parse_cli_from([
            "epsilon",
            "swarm",
            "create",
            "Demo Swarm",
            "--prompt",
            "inline",
            "--prompt-file",
            "/tmp/task.md",
        ])
        .is_err(),
        "--prompt and --prompt-file must conflict fail-closed"
    );

    let root_swarm =
        parse_cli_from(["epsilon", "--swarm", "sw-demo"]).expect("top-level --swarm parses");
    assert_eq!(root_swarm.swarm.as_deref(), Some("sw-demo"));
    assert!(root_swarm.command.is_none());

    let tui_swarm =
        parse_cli_from(["epsilon", "tui", "--swarm", "sw-demo"]).expect("tui --swarm parses");
    assert!(matches!(
        tui_swarm.command,
        Some(Commands::Tui(TuiArgs {
            swarm: Some(ref sw),
            session: None,
            ..
        })) if sw == "sw-demo"
    ));

    assert!(
        parse_cli_from([
            "epsilon",
            "tui",
            "--swarm",
            "sw-demo",
            "--session",
            "sess-1"
        ])
        .is_err(),
        "tui --swarm and --session must conflict"
    );

    // Subcommand --swarm flags must remain unaffected by non-global root --swarm.
    let sub_status = parse_cli_from(["epsilon", "swarm", "status", "--swarm", "sw-demo"])
        .expect("swarm status --swarm parses");
    assert!(sub_status.swarm.is_none());
    let sub_post = parse_cli_from(["epsilon", "board", "post", "--swarm", "sw-demo", "hi"])
        .expect("board post --swarm parses");
    assert!(sub_post.swarm.is_none());
}

#[test]
fn resolve_initial_swarm_prompt_validates_inline_file_and_empty_inputs() {
    use super::swarm::resolve_initial_swarm_prompt;

    assert_eq!(resolve_initial_swarm_prompt(None, None).unwrap(), None);
    assert_eq!(
        resolve_initial_swarm_prompt(Some("hello world".to_owned()), None).unwrap(),
        Some("hello world".to_owned())
    );
    assert!(resolve_initial_swarm_prompt(Some("   \n\t  ".to_owned()), None).is_err());

    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("does-not-exist.md");
    assert!(resolve_initial_swarm_prompt(None, Some(missing.to_str().unwrap())).is_err());

    let empty_file = dir.path().join("empty.md");
    std::fs::write(&empty_file, "   \n").expect("write empty file");
    assert!(resolve_initial_swarm_prompt(None, Some(empty_file.to_str().unwrap())).is_err());

    let valid_file = dir.path().join("task.md");
    std::fs::write(&valid_file, "Implement feature X\n").expect("write task file");
    assert_eq!(
        resolve_initial_swarm_prompt(None, Some(valid_file.to_str().unwrap())).unwrap(),
        Some("Implement feature X\n".to_owned())
    );
}
#[test]
fn cli_parses_cp_and_git_sync_and_ssh_key_subcommands() {
    let cp = parse_cli_from([
        "epsilon",
        "--ssh",
        "dev.example.com",
        "--ssh-key",
        "/tmp/test.key",
        "cp",
        "local.dat",
        "remote:sub/out.dat",
        "--workspace",
        "/srv/ws",
        "--chunk-size",
        "4096",
        "--json",
    ])
    .expect("parse cp");
    assert_eq!(cp.ssh.as_deref(), Some("dev.example.com"));
    assert_eq!(cp.ssh_key.as_deref(), Some(Path::new("/tmp/test.key")));
    assert!(matches!(cp.command, Some(Commands::Cp(_))));

    let push = parse_cli_from([
        "epsilon",
        "git-sync",
        "push",
        "HEAD",
        "--workspace",
        "/tmp/remote-repo",
        "--branch",
        "incoming",
        "--json",
    ])
    .expect("parse git-sync push");
    assert!(matches!(
        push.command,
        Some(Commands::GitSync(GitSyncArgs {
            command: GitSyncCommands::Push { .. }
        }))
    ));

    let pull = parse_cli_from([
        "epsilon",
        "git-sync",
        "pull",
        "main",
        "--workspace",
        "/tmp/remote-repo",
        "--branch",
        "remote-main",
    ])
    .expect("parse git-sync pull");
    assert!(matches!(
        pull.command,
        Some(Commands::GitSync(GitSyncArgs {
            command: GitSyncCommands::Pull { .. }
        }))
    ));
}

#[test]
fn clap_parses_iroh_relay_and_mesh_pair_ssh_and_cert_modes_without_conflict() {
    // 1. `epsilon daemon --iroh-relay ...` and `epsilon daemon upgrade --iroh-relay ...`.
    let daemon_local = parse_cli_from(["epsilon", "daemon", "--iroh-relay", "local"])
        .expect("parse daemon --iroh-relay local");
    match daemon_local.command {
        Some(Commands::Daemon(args)) => {
            assert_eq!(args.iroh_relay.as_deref(), Some("local"));
            assert!(args.action.is_none());
        }
        other => panic!("expected Daemon, got {other:?}"),
    }

    let upgrade_custom = parse_cli_from([
        "epsilon",
        "daemon",
        "upgrade",
        "--iroh-relay",
        "https://relay.example.com",
    ])
    .expect("parse daemon upgrade --iroh-relay");
    match upgrade_custom.command {
        Some(Commands::Daemon(DaemonArgs {
            action: Some(DaemonAction::Upgrade(u)),
            ..
        })) => {
            assert_eq!(u.iroh_relay.as_deref(), Some("https://relay.example.com"));
        }
        other => panic!("expected Daemon Upgrade, got {other:?}"),
    }

    // 2. 1-command SSH-bootstrapped mutual pairing (`--ssh` global flag after `mesh pair`).
    let pair_ssh = parse_cli_from([
        "epsilon",
        "mesh",
        "pair",
        "--ssh",
        "my-server",
        "--label",
        "dev-server",
        "--can-enroll-ephemeral",
        "--ssh-port",
        "2222",
        "--ssh-user",
        "ops",
        "--json",
    ])
    .expect("parse mesh pair --ssh");
    assert_eq!(pair_ssh.ssh.as_deref(), Some("my-server"));
    match pair_ssh.command {
        Some(Commands::Mesh(crate::mesh::MeshArgs {
            command: crate::mesh::MeshCommands::Pair(p),
        })) => {
            assert!(p.cert.is_none());
            assert!(p.cert_file.is_none());
            assert_eq!(p.label.as_deref(), Some("dev-server"));
            assert!(p.can_enroll_ephemeral);
            assert_eq!(p.ssh_port, Some(2222));
            assert_eq!(p.ssh_user.as_deref(), Some("ops"));
            assert!(!p.no_verify);
            assert!(pair_ssh.json);
        }
        other => panic!("expected Mesh Pair, got {other:?}"),
    }

    // 3. `--alias`, `--tier`, `--project`, `--ttl`, `--no-verify`.
    let pair_alias = parse_cli_from([
        "epsilon",
        "mesh",
        "pair",
        "--ssh",
        "vm.internal",
        "--alias",
        "ephem-1",
        "--tier",
        "ephemeral-vm",
        "--project",
        "epsilon",
        "--ttl",
        "12h",
        "--no-verify",
    ])
    .expect("parse mesh pair --ssh ephemeral");
    assert_eq!(pair_alias.ssh.as_deref(), Some("vm.internal"));
    match pair_alias.command {
        Some(Commands::Mesh(crate::mesh::MeshArgs {
            command: crate::mesh::MeshCommands::Pair(p),
        })) => {
            assert_eq!(p.label.as_deref(), Some("ephem-1"));
            assert!(matches!(
                p.tier,
                Some(crate::mesh::MeshTrustTierArg::EphemeralVm)
            ));
            assert_eq!(p.projects, vec!["epsilon".to_owned()]);
            assert_eq!(p.ttl.as_deref(), Some("12h"));
            assert!(p.no_verify);
        }
        other => panic!("expected Mesh Pair, got {other:?}"),
    }

    // 4. Existing single-sided certificate pairing over global `--ssh` still parses cleanly!
    let pair_cert_remote = parse_cli_from([
        "epsilon",
        "--ssh",
        "my-server",
        "mesh",
        "pair",
        "--cert-file",
        "foo.json",
    ])
    .expect("parse --ssh my-server mesh pair --cert-file foo.json");
    assert_eq!(pair_cert_remote.ssh.as_deref(), Some("my-server"));
    match pair_cert_remote.command {
        Some(Commands::Mesh(crate::mesh::MeshArgs {
            command: crate::mesh::MeshCommands::Pair(p),
        })) => {
            assert_eq!(p.cert_file.as_deref(), Some("foo.json"));
            assert!(p.cert.is_none());
        }
        other => panic!("expected Mesh Pair, got {other:?}"),
    }

    // 5. Mutually exclusive `--cert` and `--cert-file` still fail closed.
    assert!(
        parse_cli_from([
            "epsilon",
            "mesh",
            "pair",
            "--cert",
            "{}",
            "--cert-file",
            "foo.json",
        ])
        .is_err()
    );
}

#[test]
fn telemetry_and_project_reflect_cli_subcommands_parse() {
    let sessions_cli = parse_cli_from([
        "epsilon",
        "telemetry",
        "sessions",
        "--project",
        "epsilon",
        "--limit",
        "25",
        "--json",
    ])
    .expect("parse telemetry sessions");
    assert!(sessions_cli.json);
    match sessions_cli.command {
        Some(Commands::Telemetry(crate::telemetry::TelemetryArgs {
            command:
                crate::telemetry::TelemetryCommands::Sessions {
                    project,
                    session,
                    swarm,
                    anomalous,
                    limit,
                },
        })) => {
            assert_eq!(project.as_deref(), Some("epsilon"));
            assert!(session.is_none());
            assert!(swarm.is_none());
            assert!(!anomalous);
            assert_eq!(limit, Some(25));
        }
        other => panic!("unexpected parse: {other:?}"),
    }

    let status_cli = parse_cli_from([
        "epsilon",
        "telemetry",
        "status",
        "--project",
        "epsilon",
        "--json",
    ])
    .expect("parse telemetry status");
    assert!(status_cli.json);
    match status_cli.command {
        Some(Commands::Telemetry(crate::telemetry::TelemetryArgs {
            command: crate::telemetry::TelemetryCommands::Status { project },
        })) => {
            assert_eq!(project.as_deref(), Some("epsilon"));
        }
        other => panic!("unexpected parse: {other:?}"),
    }

    let proj_create = parse_cli_from([
        "epsilon",
        "project",
        "create",
        "epsilon",
        "--repo",
        "/work/epsilon",
        "--reflect",
        "on-anomaly",
    ])
    .expect("parse project create --reflect");
    match proj_create.command {
        Some(Commands::Project(ProjectArgs {
            command: ProjectCommands::Create { slug, reflect, .. },
            ..
        })) => {
            assert_eq!(slug, "epsilon");
            assert_eq!(reflect.as_deref(), Some("on-anomaly"));
        }
        other => panic!("unexpected parse: {other:?}"),
    }

    let proj_update = parse_cli_from([
        "epsilon",
        "project",
        "update",
        "epsilon",
        "--reflect",
        "always",
        "--json",
    ])
    .expect("parse project update --reflect");
    assert!(proj_update.json);
    match proj_update.command {
        Some(Commands::Project(ProjectArgs {
            command: ProjectCommands::Update { slug, reflect, .. },
        })) => {
            assert_eq!(slug, "epsilon");
            assert_eq!(reflect.as_deref(), Some("always"));
        }
        other => panic!("unexpected parse: {other:?}"),
    }
}

#[test]
fn parses_daemon_status_and_hidden_swarm_aliases() {
    use clap::CommandFactory;
    Cli::command().debug_assert();

    let status_plain = parse_cli_from(["epsilon", "daemon", "status"]).expect("daemon status");
    assert!(!status_plain.json);
    match status_plain.command {
        Some(Commands::Daemon(DaemonArgs {
            action: Some(DaemonAction::Status(DaemonStatusArgs {})),
            ..
        })) => {}
        other => panic!("unexpected parse for daemon status: {other:?}"),
    }

    let status_json =
        parse_cli_from(["epsilon", "daemon", "status", "--json"]).expect("daemon status --json");
    assert!(status_json.json);
    match status_json.command {
        Some(Commands::Daemon(DaemonArgs {
            action: Some(DaemonAction::Status(DaemonStatusArgs {})),
            ..
        })) => {}
        other => panic!("unexpected parse for daemon status --json: {other:?}"),
    }

    for alias in ["rm", "remove", "retire"] {
        let kill_cli = parse_cli_from(["epsilon", "swarm", alias, "worker-1"])
            .unwrap_or_else(|e| panic!("swarm {alias} failed: {e}"));
        match kill_cli.command {
            Some(Commands::Swarm(SwarmArgs {
                command: SwarmCommands::Kill { name, .. },
                ..
            })) => assert_eq!(name, "worker-1"),
            other => panic!("unexpected parse for swarm {alias}: {other:?}"),
        }
    }

    let spawn_cli = parse_cli_from([
        "epsilon",
        "swarm",
        "spawn",
        "maker-1",
        "--workspace",
        "worktree",
    ])
    .expect("swarm spawn");
    match spawn_cli.command {
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Add {
                name, workspace, ..
            },
            ..
        })) => {
            assert_eq!(name, "maker-1");
            assert_eq!(workspace, CliWorkspaceMode::Worktree);
        }
        other => panic!("unexpected parse for swarm spawn: {other:?}"),
    }

    let rendered = super::daemon::format_daemon_status_human(&serde_json::json!({
        "pid": 4242,
        "socket_path": "/tmp/eps/daemon.sock",
        "home_dir": "/tmp/eps",
        "default_model": "gemini-4-neon",
        "iroh_relay_mode": "public",
        "draining": false,
        "sessions_count": 3,
        "swarms_count": 1,
        "active_turns": 2,
        "running_tasks": 1
    }));
    for expected in [
        "pid:             4242",
        "socket:          /tmp/eps/daemon.sock",
        "home:            /tmp/eps",
        "default_model:   gemini-4-neon",
        "iroh_relay_mode: public",
        "draining:        false",
        "sessions:        3",
        "swarms:          1",
        "active_turns:    2",
        "running_tasks:   1",
    ] {
        assert!(
            rendered.contains(expected),
            "daemon status output missing '{expected}':
{rendered}"
        );
    }
}

#[test]
fn patch_help_renders_flag_syntax_and_stdin_json_schema() {
    let mut root = Cli::command();
    let patch_cmd = root
        .find_subcommand_mut("patch")
        .expect("patch subcommand must exist");
    let short_help = patch_cmd.render_help().to_string();
    let long_help = patch_cmd.render_long_help().to_string();

    for help in [&short_help, &long_help] {
        for expected in [
            "epsilon patch --file src/lib.rs --old 'old text' --new 'new text'",
            "epsilon patch --stdin",
            "FILE: src/lib.rs",
            "<<<<<<< SEARCH",
            "=======",
            ">>>>>>> REPLACE",
            "replace_all: true",
            "{\"file\":\"src/lib.rs\",\"old\":\"a\",\"new\":\"b\",\"replace_all\":false}",
            "{\"file\":\"src/lib.rs\",\"edits\":[{\"old\":\"a\",\"new\":\"b\"},{\"old\":\"c\",\"new\":\"d\"}]}",
            "[{\"file\":\"src/a.rs\",\"old\":\"x\",\"new\":\"y\"},{\"file\":\"src/b.rs\",\"old\":\"m\",\"new\":\"n\"}]",
        ] {
            assert!(
                help.contains(expected),
                "epsilon patch help missing '{expected}':\n{help}"
            );
        }
    }
}

#[test]
fn parses_status_global_node_mesh_first_routing_and_delegated_by_flags() {
    use crate::agent::AgentCommands;
    use crate::card::CardCommands;
    use crate::connect::DaemonEndpoints;
    use crate::transport::{DaemonTransport, TargetSource};

    let ep = DaemonEndpoints::resolve_from(
        Some(std::path::Path::new("/tmp/test-home")),
        None,
        Some(std::path::Path::new("/tmp/test-home/daemon.sock")),
        None,
    );

    // 1. `epsilon status [--all-nodes] [--json]` + global `--node`.
    let st = parse_cli_from(["epsilon", "status", "--all-nodes", "--json"]).expect("status");
    assert!(st.node.is_none());
    assert!(matches!(
        DaemonTransport::resolve_from(&st, None, ep.clone(), true).unwrap(),
        DaemonTransport::LocalSocket { .. }
    ));
    assert!(st.json);
    match st.command {
        Some(Commands::Status(args)) => {
            assert!(args.all_nodes);
        }
        other => panic!("unexpected status parse: {other:?}"),
    }

    let st_node = parse_cli_from(["epsilon", "--node", "gpu-box", "status", "--json"])
        .expect("status with --node");
    assert_eq!(st_node.node.as_deref(), Some("gpu-box"));
    assert!(matches!(
        DaemonTransport::resolve_from(&st_node, None, ep.clone(), true).unwrap(),
        DaemonTransport::IrohMesh {
            ref node_selector,
            source: TargetSource::CliFlag,
            ..
        } if node_selector == "gpu-box"
    ));

    // 2. Global `--node` resolves cleanly to `IrohMesh` across BOTH read AND mutating commands (ADR 0024).
    for argv in [
        &["epsilon", "--node", "gpu", "swarm", "list"][..],
        &[
            "epsilon", "--node", "gpu", "swarm", "status", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon", "--node", "gpu", "swarm", "tree", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon", "--node", "gpu", "board", "tail", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon", "--node", "gpu", "board", "threads", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon", "--node", "gpu", "board", "open", "--swarm", "sw-1",
        ][..],
        &["epsilon", "--node", "gpu", "card", "list", "--open-only"][..],
        &[
            "epsilon", "--node", "gpu", "card", "show", "op-1", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon", "--node", "gpu", "agent", "list", "--swarm", "sw-1",
        ][..],
        &["epsilon", "--node", "gpu", "agent", "get", "user-agent"][..],
        &[
            "epsilon", "--node", "gpu", "agent", "tree", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon", "board", "tail", "--swarm", "sw-1", "--node", "gpu",
        ][..],
        &[
            "epsilon", "--node", "gpu", "board", "post", "--swarm", "sw-1", "hi",
        ][..],
        &[
            "epsilon", "--node", "gpu", "board", "resolve", "op-1", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon", "--node", "gpu", "card", "ask", "--swarm", "sw-1", "Pick?",
        ][..],
        &[
            "epsilon", "--node", "gpu", "card", "post", "--swarm", "sw-1", "Summary",
        ][..],
        &[
            "epsilon", "--node", "gpu", "card", "respond", "op-1", "--swarm", "sw-1", "ok",
        ][..],
        &[
            "epsilon", "--node", "gpu", "card", "resolve", "op-1", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon", "--node", "gpu", "card", "cancel", "op-1", "--swarm", "sw-1",
        ][..],
        &["epsilon", "--node", "gpu", "swarm", "create", "Demo"][..],
        &[
            "epsilon", "--node", "gpu", "swarm", "kill", "worker-1", "--swarm", "sw-1",
        ][..],
        &[
            "epsilon",
            "--node",
            "gpu",
            "swarm",
            "model",
            "worker-1",
            "gemini-3.1-pro-preview",
            "--swarm",
            "sw-1",
        ][..],
        &[
            "epsilon", "--node", "gpu", "swarm", "add", "worker-1", "--swarm", "sw-1",
        ][..],
        &["epsilon", "--node", "gpu", "tui"][..],
        &["epsilon", "--node", "gpu", "web"][..],
        &["epsilon", "--node", "gpu", "user-agent", "status"][..],
    ] {
        let cli = parse_cli_from(argv.iter().copied()).expect("command with --node");
        assert_eq!(cli.node.as_deref(), Some("gpu"), "argv={argv:?}");
        assert!(
            matches!(
                DaemonTransport::resolve_from(&cli, None, ep.clone(), true).unwrap(),
                DaemonTransport::IrohMesh {
                    ref node_selector,
                    source: TargetSource::CliFlag,
                    ..
                } if node_selector == "gpu"
            ),
            "expected IrohMesh transport for {argv:?}"
        );
    }

    // Verify `agent list` parsed cleanly with global `--node`.
    let ag = parse_cli_from([
        "epsilon", "--node", "gpu", "agent", "list", "--swarm", "sw-1",
    ])
    .expect("agent list");
    assert!(matches!(
        ag.command,
        Some(Commands::Agent(crate::agent::AgentArgs {
            command: AgentCommands::List { .. },
            ..
        }))
    ));

    // 3. Global `--node` rejected fail-closed with `--ssh` or `--local`.
    let ssh_conflict = parse_cli_from(["epsilon", "--ssh", "vm1", "--node", "gpu", "status"])
        .expect("parses before validation");
    let err = DaemonTransport::resolve_from(&ssh_conflict, None, ep.clone(), true)
        .expect_err("--node + --ssh must fail closed")
        .to_string();
    assert!(err.contains("--ssh"));

    let local_conflict = parse_cli_from(["epsilon", "--local", "--node", "gpu", "status"])
        .expect("parses before validation");
    assert!(DaemonTransport::resolve_from(&local_conflict, None, ep.clone(), true).is_err());

    // 4. `swarm add` worker placement works via `--on`, `--placement`, AND legacy `--node`
    //    WITHOUT clobbering global `--node`!
    let add_legacy = parse_cli_from([
        "epsilon",
        "swarm",
        "add",
        "--node",
        "gpu-box",
        "worker-1",
        "--swarm",
        "sw-1",
        "--workspace",
        "worktree",
    ])
    .expect("swarm add --node");
    assert!(
        add_legacy.node.is_none(),
        "swarm add --node must bind to SwarmCommands::Add.node, not global Cli.node"
    );
    match add_legacy.command {
        Some(Commands::Swarm(SwarmArgs {
            command:
                SwarmCommands::Add {
                    name,
                    node,
                    node_selector,
                    ..
                },
            ..
        })) => {
            assert_eq!(name, "worker-1");
            assert_eq!(node.as_deref(), Some("gpu-box"));
            assert!(node_selector.is_none());
        }
        other => panic!("unexpected swarm add parse: {other:?}"),
    }

    for both_argv in [
        &[
            "epsilon", "--node", "orcrist", "swarm", "add", "w1", "--swarm", "s1", "--on",
            "gpu-box",
        ][..],
        &[
            "epsilon",
            "--node",
            "orcrist",
            "swarm",
            "add",
            "w1",
            "--swarm",
            "s1",
            "--placement",
            "gpu-box",
        ][..],
    ] {
        let parsed = parse_cli_from(both_argv.iter().copied()).expect("global + worker node");
        assert_eq!(
            parsed.node.as_deref(),
            Some("orcrist"),
            "global --node must be preserved for {both_argv:?}"
        );
        match parsed.command {
            Some(Commands::Swarm(SwarmArgs {
                command: SwarmCommands::Add { name, node, .. },
                ..
            })) => {
                assert_eq!(name, "w1");
                assert_eq!(
                    node.as_deref(),
                    Some("gpu-box"),
                    "worker placement must be preserved for {both_argv:?}"
                );
            }
            other => panic!("unexpected parse for {both_argv:?}: {other:?}"),
        }
    }

    // Passing `--node` twice (both target daemon and placement) now fails closed via Clap;
    // callers use `--node <daemon>` + `--on <placement>`.
    assert!(
        parse_cli_from([
            "epsilon", "--node", "orcrist", "swarm", "add", "w1", "--swarm", "s1", "--node",
            "gpu-box",
        ])
        .is_err(),
        "ambiguous duplicate --node must fail closed in favor of --node <daemon> ... --on <host>"
    );

    // 5. `--delegated-by` parses on `board post` (including hyphenated prose!) and `card {ask,post,respond}`.
    let bp = parse_cli_from([
        "epsilon",
        "board",
        "post",
        "--swarm",
        "sw-1",
        "--from",
        "chief-of-staff",
        "--delegated-by",
        "user",
        "--to",
        "@coordinator",
        "- item one",
    ])
    .expect("board post --delegated-by");
    match bp.command {
        Some(Commands::Board(BoardArgs {
            command:
                BoardCommands::Post {
                    from,
                    delegated_by,
                    message,
                    ..
                },
            ..
        })) => {
            assert_eq!(from.as_deref(), Some("chief-of-staff"));
            assert_eq!(delegated_by.as_deref(), Some("user"));
            assert_eq!(message, vec!["- item one"]);
        }
        other => panic!("unexpected board post parse: {other:?}"),
    }

    let ca = parse_cli_from([
        "epsilon",
        "card",
        "ask",
        "--swarm",
        "sw-1",
        "--from",
        "chief-of-staff",
        "--delegated-by",
        "user",
        "--to",
        "coordinator",
        "Proceed with slice B?",
    ])
    .expect("card ask --delegated-by");
    assert!(matches!(
        ca.command,
        Some(Commands::Card(crate::card::CardArgs {
            command: CardCommands::Ask {
                ref from,
                ref delegated_by,
                ..
            },
            ..
        })) if from.as_deref() == Some("chief-of-staff") && delegated_by.as_deref() == Some("user")
    ));

    let cp = parse_cli_from([
        "epsilon",
        "card",
        "post",
        "--swarm",
        "sw-1",
        "--from",
        "chief-of-staff",
        "--delegated-by=user",
        "--kind",
        "handoff",
        "Ready",
    ])
    .expect("card post --delegated-by");
    assert!(matches!(
        cp.command,
        Some(Commands::Card(crate::card::CardArgs {
            command: CardCommands::Post {
                ref delegated_by,
                ..
            },
            ..
        })) if delegated_by.as_deref() == Some("user")
    ));

    let cr = parse_cli_from([
        "epsilon",
        "card",
        "respond",
        "op-1",
        "--swarm",
        "sw-1",
        "--from",
        "chief-of-staff",
        "--delegated-by",
        "user",
        "Approved Option A",
    ])
    .expect("card respond --delegated-by");
    assert!(matches!(
        cr.command,
        Some(Commands::Card(crate::card::CardArgs {
            command: CardCommands::Respond {
                ref delegated_by,
                ..
            },
            ..
        })) if delegated_by.as_deref() == Some("user")
    ));
}

#[test]
fn board_tail_accepts_tail_alias_for_limit() {
    let via_tail = parse_cli_from(["epsilon", "board", "tail", "--swarm", "sw-1", "--tail", "5"])
        .expect("board tail --tail 5");
    assert!(matches!(
        via_tail.command,
        Some(Commands::Board(BoardArgs {
            command: BoardCommands::Tail { limit: Some(5), .. },
            ..
        }))
    ));

    let via_limit =
        parse_cli_from(["epsilon", "board", "tail", "--limit", "7"]).expect("board tail --limit 7");
    assert!(matches!(
        via_limit.command,
        Some(Commands::Board(BoardArgs {
            command: BoardCommands::Tail { limit: Some(7), .. },
            ..
        }))
    ));
}

#[test]
fn parses_agent_spawn_with_skills_five_workspace_modes_and_pin() {
    use crate::agent::{AgentCommands, build_agent_spawn_params};

    for (raw_mode, expected) in [
        ("none", CliWorkspaceMode::None),
        ("isolated", CliWorkspaceMode::Isolated),
        ("inherit", CliWorkspaceMode::Inherit),
        ("worktree", CliWorkspaceMode::Worktree),
        ("fork", CliWorkspaceMode::Fork),
    ] {
        let cli = parse_cli_from([
            "epsilon",
            "agent",
            "spawn",
            "--name",
            "chief-of-staff",
            "--skill",
            "builtin:chief-of-staff",
            "--skill",
            "global:review",
            "--workspace",
            raw_mode,
            "--pin",
            "dev-box",
            "--parent",
            "mesh",
            "--project",
            "epsilon",
            "--model",
            "gemini-4-neon",
            "--brief",
            "Coordinate Wave 2",
            "--persistent",
            "--no-start",
            "--json",
        ])
        .unwrap_or_else(|e| panic!("agent spawn --workspace {raw_mode} failed: {e}"));
        assert!(cli.json);
        match cli.command {
            Some(Commands::Agent(args)) => match args.command {
                AgentCommands::Spawn(spawn) => {
                    assert_eq!(spawn.workspace, Some(expected));
                    assert_eq!(spawn.name.as_deref(), Some("chief-of-staff"));
                    assert_eq!(
                        spawn.skills,
                        vec!["builtin:chief-of-staff", "global:review"]
                    );
                    assert_eq!(spawn.pin.as_deref(), Some("dev-box"));
                    assert_eq!(spawn.parent.as_deref(), Some("mesh"));
                    assert_eq!(spawn.project.as_deref(), Some("epsilon"));
                    assert!(spawn.persistent);
                    assert!(spawn.no_start);

                    let payload = build_agent_spawn_params(&spawn).expect("build payload");
                    assert_eq!(payload["kind"], "solo");
                    assert_eq!(payload["parent"], "mesh");
                    assert_eq!(payload["workspace_mode"], raw_mode);
                    assert_eq!(
                        payload["skills"],
                        serde_json::json!(["builtin:chief-of-staff", "global:review"])
                    );
                    assert_eq!(payload["pinned_node"], "dev-box");
                    assert_eq!(payload["persistent"], true);
                }
                other => panic!("expected AgentCommands::Spawn, got {other:?}"),
            },
            other => panic!("expected Agent, got {other:?}"),
        }
    }

    // Invalid un-namespaced skill fails closed.
    let bad_cli = parse_cli_from(["epsilon", "agent", "spawn", "--skill", "chief-of-staff"])
        .expect("parses before validation");
    if let Some(Commands::Agent(args)) = bad_cli.command
        && let AgentCommands::Spawn(spawn) = args.command
    {
        assert!(build_agent_spawn_params(&spawn).is_err());
    }

    // PR-02 compatibility: `swarm spawn --workspace isolated|none` also parses cleanly.
    let sw = parse_cli_from([
        "epsilon",
        "swarm",
        "spawn",
        "reflector",
        "--swarm",
        "sw-1",
        "--workspace",
        "isolated",
    ])
    .expect("swarm spawn --workspace isolated");
    assert!(matches!(
        sw.command,
        Some(Commands::Swarm(SwarmArgs {
            command: SwarmCommands::Add {
                workspace: CliWorkspaceMode::Isolated,
                ..
            },
            ..
        }))
    ));
}

#[test]
fn parses_card_snooze_and_remote_card_respond_and_formats_node_label() {
    use crate::card::{
        CardCommands, build_card_snooze_params, format_card_detail_with_node,
        format_card_list_with_node, parse_snooze_until_ms,
    };
    use epsilon_proto::{Card, CardKind, CardLifecycleState, PeerId, SwarmId};

    // Relative duration & absolute epoch ms parsing.
    let now = 1_700_000_000_000u64;
    assert_eq!(parse_snooze_until_ms("30m", now).unwrap(), now + 1_800_000);
    assert_eq!(parse_snooze_until_ms("1h", now).unwrap(), now + 3_600_000);
    assert_eq!(parse_snooze_until_ms("4h", now).unwrap(), now + 14_400_000);
    assert_eq!(parse_snooze_until_ms("1d", now).unwrap(), now + 86_400_000);
    assert_eq!(parse_snooze_until_ms("2d", now).unwrap(), now + 172_800_000);
    assert_eq!(
        parse_snooze_until_ms("1700000099999", now).unwrap(),
        1_700_000_099_999
    );

    // `epsilon card snooze <id> --until 2h --no-wake-on-activity --node gpu-box`
    let snooze = parse_cli_from([
        "epsilon",
        "card",
        "snooze",
        "card-42",
        "--until",
        "2h",
        "--no-wake-on-activity",
        "--node",
        "gpu-box",
        "--json",
    ])
    .expect("card snooze");
    assert!(snooze.node.is_none());
    assert!(snooze.json);
    match snooze.command {
        Some(Commands::Card(args)) => match args.command {
            CardCommands::Snooze {
                card_id,
                until,
                unsnooze,
                no_wake_on_activity,
                node,
            } => {
                assert_eq!(card_id, "card-42");
                assert_eq!(until.as_deref(), Some("2h"));
                assert!(!unsnooze);
                assert!(no_wake_on_activity);
                assert_eq!(node.as_deref(), Some("gpu-box"));
                let peer = PeerId::from("peer-gpu");
                let payload = build_card_snooze_params(
                    &card_id,
                    until.as_deref(),
                    unsnooze,
                    no_wake_on_activity,
                    Some(&peer),
                    now,
                )
                .expect("build snooze payload");
                assert_eq!(payload["card_id"], "card-42");
                assert_eq!(payload["snoozed_until_ms"], now + 7_200_000);
                assert_eq!(payload["wake_on_activity"], false);
                assert_eq!(payload["actor"], "user");
                assert_eq!(payload["peer_id"], "peer-gpu");
            }
            other => panic!("expected Snooze, got {other:?}"),
        },
        other => panic!("expected Card, got {other:?}"),
    }

    // `--unsnooze` clears `snoozed_until_ms` to null with `wake_on_activity = true`.
    let unsnooze = parse_cli_from(["epsilon", "card", "snooze", "card-42", "--unsnooze"])
        .expect("card unsnooze");
    if let Some(Commands::Card(args)) = unsnooze.command
        && let CardCommands::Snooze {
            card_id,
            until,
            unsnooze,
            no_wake_on_activity,
            ..
        } = args.command
    {
        let payload = build_card_snooze_params(
            &card_id,
            until.as_deref(),
            unsnooze,
            no_wake_on_activity,
            None,
            now,
        )
        .expect("build unsnooze payload");
        assert_eq!(payload["snoozed_until_ms"], serde_json::Value::Null);
        assert_eq!(payload["wake_on_activity"], true);
    }

    // `epsilon card respond <id> --node gpu-box` binds to CardCommands::Respond.node.
    let remote_resp = parse_cli_from([
        "epsilon", "card", "respond", "card-9", "--node", "gpu-box", "Approved",
    ])
    .expect("card respond --node");
    assert!(remote_resp.node.is_none());
    assert!(matches!(
        remote_resp.command,
        Some(Commands::Card(crate::card::CardArgs {
            command: CardCommands::Respond { ref node, .. },
            ..
        })) if node.as_deref() == Some("gpu-box")
    ));

    // Card list/detail render both delegated_by and node_label cleanly.
    let card = Card {
        card_id: "card-7".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 2,
        from: "chief-of-staff".to_owned(),
        delegated_by: Some("user".to_owned()),
        to: vec!["user".to_owned()],
        parent_card_id: None,
        thread_id: None,
        title: Some("Approve deploy".to_owned()),
        kind: CardKind::Question {
            prompt: "Ship?".to_owned(),
            choices: vec![],
            multi_select: false,
            allow_freeform: true,
        },
        state: CardLifecycleState::Open,
        created_at_ms: 100,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };
    let list_out = format_card_list_with_node(std::slice::from_ref(&card), Some("dev-box"));
    assert!(list_out.contains("[dev-box] card-7"));
    assert!(list_out.contains("chief-of-staff [delegated by user]"));
    let detail_out = format_card_detail_with_node(&card, &[], Some("dev-box"));
    assert!(detail_out.contains("node=dev-box"));
    assert!(detail_out.contains("chief-of-staff [delegated by user]"));
}

#[test]
fn mesh_first_transport_allows_mutating_commands_enforces_policy_d68_and_env_precedence() {
    use crate::connect::{DETACHED_CHILD_STRIP_ENV_VARS, DaemonEndpoints, ENV_EPSILON_NODE};
    use crate::transport::{DaemonTransport, TargetSource};

    let ep = DaemonEndpoints::resolve_from(
        Some(std::path::Path::new("/tmp/test-home")),
        None,
        Some(std::path::Path::new("/tmp/test-home/daemon.sock")),
        None,
    );

    // 1. Mutating & streaming commands all resolve cleanly to `IrohMesh` over `--node`.
    for allowed in [
        &["epsilon", "--node", "gpu", "agent", "spawn", "--name", "w1"][..],
        &["epsilon", "--node", "gpu", "card", "snooze", "card-1"][..],
        &["epsilon", "--node", "gpu", "project", "delete", "epsilon"][..],
        &[
            "epsilon",
            "--node",
            "gpu",
            "session",
            "compact",
            "--session",
            "s1",
        ][..],
        &[
            "epsilon",
            "--node",
            "gpu",
            "session",
            "tools",
            "--session",
            "s1",
            "--tool",
            "web-search",
        ][..],
        &["epsilon", "--node", "gpu", "task", "kill", "task-1"][..],
        &["epsilon", "--node", "gpu", "inbox", "approve", "appr-1"][..],
        &["epsilon", "--node", "gpu", "telemetry", "status"][..],
        &["epsilon", "--node", "gpu", "policy", "show"][..],
        &["epsilon", "--node", "gpu", "daemon", "status"][..],
        &["epsilon", "--node", "gpu", "mesh", "status"][..],
    ] {
        let cli = parse_cli_from(allowed.iter().copied())
            .unwrap_or_else(|e| panic!("parse allowed {allowed:?}: {e}"));
        let tr = DaemonTransport::resolve_from(&cli, None, ep.clone(), true)
            .unwrap_or_else(|e| panic!("resolve {allowed:?}: {e}"));
        assert!(
            matches!(
                tr,
                DaemonTransport::IrohMesh {
                    ref node_selector,
                    source: TargetSource::CliFlag,
                    ..
                } if node_selector == "gpu"
            ),
            "expected IrohMesh for {allowed:?}, got {tr:?}"
        );
    }

    // 2. `policy set` remains mesh-immutable ([D68]) over `--node` and `$EPSILON_NODE`.
    let policy_set_cli = parse_cli_from([
        "epsilon",
        "--node",
        "orcrist",
        "policy",
        "set",
        "--dev-server",
        "auto",
    ])
    .expect("parse policy set");
    let tr_policy = DaemonTransport::resolve_from(&policy_set_cli, None, ep.clone(), true).unwrap();
    let d68_err = tr_policy
        .reject_mesh_for_policy_set()
        .expect_err("policy set over --node must fail closed")
        .to_string();
    assert!(d68_err.contains("[D68]"));
    assert!(d68_err.contains("orcrist"));

    // 3. `--local` and `--ssh` both cleanly override `$EPSILON_NODE`.
    let local_override =
        parse_cli_from(["epsilon", "--local", "swarm", "list"]).expect("parse --local");
    assert!(matches!(
        DaemonTransport::resolve_from(&local_override, Some("orcrist"), ep.clone(), true).unwrap(),
        DaemonTransport::LocalSocket { .. }
    ));

    let ssh_override =
        parse_cli_from(["epsilon", "--ssh", "backup-vm", "swarm", "list"]).expect("parse --ssh");
    assert!(matches!(
        DaemonTransport::resolve_from(&ssh_override, Some("orcrist"), ep.clone(), true).unwrap(),
        DaemonTransport::SshFallback { ref host, .. } if host == "backup-vm"
    ));

    // 4. `--iroh-port` parses on `epsilon daemon`.
    let daemon_port = parse_cli_from(["epsilon", "daemon", "--iroh-port", "41234"])
        .expect("parse daemon --iroh-port");
    match daemon_port.command {
        Some(Commands::Daemon(d)) => assert_eq!(d.iroh_port, Some(41234)),
        other => panic!("unexpected daemon parse: {other:?}"),
    }

    // 5. `EPSILON_NODE` is stripped from detached child env.
    assert!(
        DETACHED_CHILD_STRIP_ENV_VARS.contains(&ENV_EPSILON_NODE),
        "EPSILON_NODE must be stripped from detached child daemon env"
    );
}

#[test]
fn status_report_formats_canonical_inbox_projection_and_local_remote_flywheel() {
    use crate::status::{
        RemoteFlywheelSummary, build_status_report_with_flywheel, format_status_report,
        reflection_summary_from_flywheel,
    };
    use epsilon_proto::reflection::FlywheelHealthStatus;
    use epsilon_proto::{
        GatewayNodeSnapshot, InboxProjectionItem, InboxProjectionSnapshot, InboxTier,
        MeshGatewaySnapshot, NodeCapabilities, NodeTrustTier, PeerId, ProjectRecord, ProjectSlug,
        ReflectionPolicy,
    };

    let local_peer = PeerId::from("a".repeat(64));
    let remote_peer = PeerId::from("b".repeat(64));
    let snapshot = MeshGatewaySnapshot {
        local_peer_id: local_peer.clone(),
        nodes: vec![
            GatewayNodeSnapshot {
                peer_id: local_peer,
                label: "home".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                is_local: true,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: vec![ProjectRecord {
                    slug: ProjectSlug::from("epsilon"),
                    title: "epsilon".to_owned(),
                    repo_path: "/repo".to_owned(),
                    kind: epsilon_proto::ProjectKind::Repo,
                    area_uuid: None,
                    canonical_git_remote: None,
                    default_model: None,
                    token_budget: None,
                    mcp_config_path: None,
                    inherit_global_mcp: None,
                    skills_paths: vec![],
                    reflection_policy: ReflectionPolicy::OnAnomaly,
                    direnv_mode: None,
                    cos: None,
                    created_at_ms: 1,
                    updated_at_ms: 1,
                }],
                swarms: vec![],
                sessions: vec![],
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(100),
                health_state: None,
                transport_path: Default::default(),
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
            GatewayNodeSnapshot {
                peer_id: remote_peer.clone(),
                label: "dev-box".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                is_local: false,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: vec![],
                swarms: vec![],
                sessions: vec![],
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(100),
                health_state: None,
                transport_path: Default::default(),
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
        ],
        budgets: vec![],
        pending_approvals_count: 1,
        relay: None,
    };
    let proj = InboxProjectionSnapshot::from_items(
        vec![
            InboxProjectionItem {
                id: "a1".to_owned(),
                tier: InboxTier::NeedsApproval,
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "q1".to_owned(),
                tier: InboxTier::Questions,
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "q2".to_owned(),
                tier: InboxTier::Questions,
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "al1".to_owned(),
                tier: InboxTier::AlertsAndUpdates,
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "sn1".to_owned(),
                tier: InboxTier::Snoozed,
                snoozed_until_ms: Some(9_999),
                ..InboxProjectionItem::default()
            },
        ],
        1_000,
        1,
        None,
    );
    let inbox_val = serde_json::json!({ "projection": proj });
    let daemon_info = serde_json::json!({
        "pid": 100,
        "default_model": "gemini-4-neon",
        "iroh_relay_mode": "public",
    });
    let local_fw = FlywheelHealthStatus {
        total_unique_sessions_audited: 12,
        anomalous_sessions: 2,
        total_tool_errors: 5,
        total_repeated_failed_cmds: 1,
        total_sleep_calls: 0,
        avg_cache_hit_ratio: Some(0.8),
        project_policies: Default::default(),
        auto_reflection_enabled: true,
        in_flight_reflectors: 0,
    };
    let remote_fw = FlywheelHealthStatus {
        total_unique_sessions_audited: 7,
        anomalous_sessions: 1,
        total_tool_errors: 3,
        ..local_fw.clone()
    };

    let report = build_status_report_with_flywheel(
        true,
        &daemon_info,
        &snapshot,
        &inbox_val,
        Some(&local_fw),
        vec![RemoteFlywheelSummary {
            peer_id: remote_peer,
            label: "dev-box".to_owned(),
            reflection: reflection_summary_from_flywheel(&remote_fw, 1, 1),
        }],
    );
    assert!(report.attention.has_projection);
    assert_eq!(report.attention.total_pending, 4);
    assert_eq!(report.attention.needs_approval, 1);
    assert_eq!(report.attention.questions, 2);
    assert_eq!(report.attention.alerts_and_updates, 1);
    assert_eq!(report.attention.snoozed, 1);

    let rendered = format_status_report(&report);
    assert!(
        rendered.contains(
            "Attention: 4 open (1 needs_approval, 2 questions, 1 alerts_and_updates, 1 snoozed)"
        ),
        "rendered:\n{rendered}"
    );
    assert!(
        rendered.contains("audited=12 anomalous=2 (tool_errors=5, in_flight=0)"),
        "rendered:\n{rendered}"
    );
    assert!(
        rendered.contains("Remote Flywheel:")
            && rendered.contains("dev-box: audited=7 anomalous=1 (tool_errors=3, in_flight=0)"),
        "rendered:\n{rendered}"
    );
}

#[test]
fn remote_ssh_command_shapes_parse_cleanly_with_post_subcommand_json_and_inline_values() {
    use crate::card::CardCommands;
    use crate::policy_inbox::InboxCommands;

    // 1. Remote `epsilon card respond --json` with inline `--opt=VALUE` hyphen-prefixed values.
    let cli = parse_cli_from([
        "epsilon",
        "card",
        "respond",
        "--json",
        "--swarm=sw-1",
        "--from=chief-of-staff",
        "--delegated-by=user",
        "--choice=-opt-a",
        "--action=-approve",
        "--data-json={\"ok\":true}",
        "--",
        "-card-id",
        "-reply-text",
    ])
    .expect("remote card respond ssh argv must parse");
    assert!(cli.json);
    match cli.command {
        Some(Commands::Card(card_args)) => match card_args.command {
            CardCommands::Respond {
                card_id,
                swarm,
                from,
                delegated_by,
                choices,
                action,
                text,
                ..
            } => {
                assert_eq!(card_id, "-card-id");
                assert_eq!(swarm.as_deref(), Some("sw-1"));
                assert_eq!(from.as_deref(), Some("chief-of-staff"));
                assert_eq!(delegated_by.as_deref(), Some("user"));
                assert_eq!(choices, vec!["-opt-a"]);
                assert_eq!(action.as_deref(), Some("-approve"));
                assert_eq!(text, vec!["-reply-text"]);
            }
            other => panic!("expected CardCommands::Respond, got {other:?}"),
        },
        other => panic!("expected Commands::Card, got {other:?}"),
    }

    // 2. Remote `epsilon card snooze --json` (snooze + unsnooze).
    let cli = parse_cli_from([
        "epsilon",
        "card",
        "snooze",
        "--json",
        "--until=1700000060000",
        "--no-wake-on-activity",
        "--",
        "card-9",
    ])
    .expect("remote card snooze ssh argv must parse");
    assert!(cli.json);
    match cli.command {
        Some(Commands::Card(card_args)) => match card_args.command {
            CardCommands::Snooze {
                card_id,
                until,
                unsnooze,
                no_wake_on_activity,
                ..
            } => {
                assert_eq!(card_id, "card-9");
                assert_eq!(until.as_deref(), Some("1700000060000"));
                assert!(!unsnooze);
                assert!(no_wake_on_activity);
            }
            other => panic!("expected CardCommands::Snooze, got {other:?}"),
        },
        other => panic!("expected Commands::Card, got {other:?}"),
    }

    // 3. Remote `epsilon inbox approve --json`.
    let cli = parse_cli_from([
        "epsilon",
        "inbox",
        "approve",
        "--json",
        "--for-swarm",
        "--",
        "appr-1",
    ])
    .expect("remote inbox approve ssh argv must parse");
    assert!(cli.json);
    match cli.command {
        Some(Commands::Inbox(inbox_args)) => match inbox_args.command {
            InboxCommands::Approve {
                approval_id,
                for_swarm,
            } => {
                assert_eq!(approval_id, "appr-1");
                assert!(for_swarm);
            }
            other => panic!("expected InboxCommands::Approve, got {other:?}"),
        },
        other => panic!("expected Commands::Inbox, got {other:?}"),
    }

    // 4. Remote `epsilon inbox deny --json` with hyphen-prefixed inline `--reason=...`.
    let cli = parse_cli_from([
        "epsilon",
        "inbox",
        "deny",
        "--json",
        "--reason=--injected-flag",
        "--",
        "appr-1",
    ])
    .expect("remote inbox deny ssh argv must parse");
    assert!(cli.json);
    match cli.command {
        Some(Commands::Inbox(inbox_args)) => match inbox_args.command {
            InboxCommands::Deny {
                approval_id,
                reason,
            } => {
                assert_eq!(approval_id, "appr-1");
                assert_eq!(reason.as_deref(), Some("--injected-flag"));
            }
            other => panic!("expected InboxCommands::Deny, got {other:?}"),
        },
        other => panic!("expected Commands::Inbox, got {other:?}"),
    }
}

#[test]
fn cli_parses_inbox_pair_mobile_and_rejects_retired_mobile_bridge() {
    use crate::policy_inbox::InboxCommands;

    // 1. Retired `epsilon inbox mobile-bridge` is rejected cleanly.
    assert!(parse_cli_from(["epsilon", "inbox", "mobile-bridge", "status"]).is_err());

    // 2. `epsilon inbox pair-mobile ... --json` parses cleanly without retired `--start-bridge`.
    let cli = parse_cli_from([
        "epsilon",
        "inbox",
        "pair-mobile",
        "--url",
        "https://rendezvous.example.invalid",
        "--swarm",
        "sw-mobile",
        "--generate-key",
        "--json",
    ])
    .expect("parse pair-mobile");
    assert!(cli.json);
    match cli.command {
        Some(Commands::Inbox(inbox_args)) => match inbox_args.command {
            InboxCommands::PairMobile(args) => {
                assert!(args.generate_key);
                assert_eq!(args.swarm, "sw-mobile");
            }
            other => panic!("expected PairMobile, got {other:?}"),
        },
        other => panic!("expected Commands::Inbox, got {other:?}"),
    }
}

#[test]
fn cli_parses_swarm_archive_list_include_archived_and_session_list_include_system() {
    let cli = parse_cli_from(["epsilon", "swarm", "archive", "sw-old", "--json"])
        .expect("parse swarm archive");
    assert!(cli.json);
    match cli.command {
        Some(Commands::Swarm(sw)) => match sw.command {
            SwarmCommands::Archive {
                swarm_id,
                unarchive,
                force,
            } => {
                assert_eq!(swarm_id, "sw-old");
                assert!(!unarchive);
                assert!(!force);
            }
            other => panic!("expected SwarmCommands::Archive, got {other:?}"),
        },
        other => panic!("expected Commands::Swarm, got {other:?}"),
    }

    let cli = parse_cli_from([
        "epsilon",
        "swarm",
        "archive",
        "sw-old",
        "--unarchive",
        "--force",
    ])
    .expect("parse swarm archive --unarchive --force");
    match cli.command {
        Some(Commands::Swarm(sw)) => match sw.command {
            SwarmCommands::Archive {
                swarm_id,
                unarchive,
                force,
            } => {
                assert_eq!(swarm_id, "sw-old");
                assert!(unarchive);
                assert!(force);
            }
            other => panic!("expected SwarmCommands::Archive, got {other:?}"),
        },
        other => panic!("expected Commands::Swarm, got {other:?}"),
    }

    let cli = parse_cli_from(["epsilon", "swarm", "list", "--include-archived"])
        .expect("parse swarm list --include-archived");
    match cli.command {
        Some(Commands::Swarm(sw)) => match sw.command {
            SwarmCommands::List {
                project,
                include_archived,
            } => {
                assert!(project.is_none());
                assert!(include_archived);
            }
            other => panic!("expected SwarmCommands::List, got {other:?}"),
        },
        other => panic!("expected Commands::Swarm, got {other:?}"),
    }

    let cli = parse_cli_from(["epsilon", "session", "list", "--include-system"])
        .expect("parse session list --include-system");
    match cli.command {
        Some(Commands::Session(s)) => match s.command {
            SessionCommands::List { include_system } => {
                assert!(include_system);
            }
            other => panic!("expected SessionCommands::List, got {other:?}"),
        },
        other => panic!("expected Commands::Session, got {other:?}"),
    }

    let cli = parse_cli_from(["epsilon", "session", "list"]).expect("parse session list default");
    match cli.command {
        Some(Commands::Session(s)) => match s.command {
            SessionCommands::List { include_system } => {
                assert!(!include_system);
            }
            other => panic!("expected SessionCommands::List, got {other:?}"),
        },
        other => panic!("expected Commands::Session, got {other:?}"),
    }
}

#[test]
fn cli_parses_daemon_install_and_uninstall_flags() {
    let cli = parse_cli_from([
        "epsilon",
        "daemon",
        "install",
        "--service",
        "system",
        "--binary",
        "/usr/local/bin/epsilon",
        "--home",
        "/var/lib/epsilon",
        "--sock",
        "/var/lib/epsilon/daemon.sock",
        "--model",
        "gemini-4-neon",
        "--iroh-relay",
        "local",
        "--env-stdin",
        "--force-env",
        "--user",
        "epsilon",
        "--group",
        "epsilon",
        "--dry-run",
        "--json",
    ])
    .expect("parse daemon install");
    assert_eq!(cli.home.as_deref(), Some(Path::new("/var/lib/epsilon")));
    assert_eq!(
        cli.sock.as_deref(),
        Some(Path::new("/var/lib/epsilon/daemon.sock"))
    );
    match cli.command {
        Some(Commands::Daemon(d)) => match d.action {
            Some(DaemonAction::Install(inst)) => {
                assert_eq!(inst.service, DaemonServiceScope::System);
                assert_eq!(
                    inst.binary.as_deref(),
                    Some(Path::new("/usr/local/bin/epsilon"))
                );
                assert_eq!(inst.model.as_deref(), Some("gemini-4-neon"));
                assert_eq!(inst.iroh_relay.as_deref(), Some("local"));
                assert!(inst.env_stdin);
                assert!(inst.env_file.is_none());
                assert!(inst.force_env);
                assert_eq!(inst.user.as_deref(), Some("epsilon"));
                assert_eq!(inst.group.as_deref(), Some("epsilon"));
                assert!(inst.dry_run);
                assert!(cli.json);
            }
            other => panic!("expected DaemonAction::Install, got {other:?}"),
        },
        other => panic!("expected Commands::Daemon, got {other:?}"),
    }

    // `--env-file` and `--env-stdin` are mutually exclusive.
    assert!(
        parse_cli_from([
            "epsilon",
            "daemon",
            "install",
            "--env-file",
            "/tmp/a.env",
            "--env-stdin",
        ])
        .is_err()
    );

    let cli = parse_cli_from([
        "epsilon",
        "daemon",
        "uninstall",
        "--service",
        "user",
        "--purge-env",
        "--dry-run",
        "--json",
    ])
    .expect("parse daemon uninstall");
    match cli.command {
        Some(Commands::Daemon(d)) => match d.action {
            Some(DaemonAction::Uninstall(un)) => {
                assert_eq!(un.service, DaemonServiceScope::User);
                assert!(un.purge_env);
                assert!(un.dry_run);
                assert!(cli.json);
            }
            other => panic!("expected DaemonAction::Uninstall, got {other:?}"),
        },
        other => panic!("expected Commands::Daemon, got {other:?}"),
    }
}

#[test]
fn cli_parses_mesh_bootstrap_local_and_remote_ssh_and_rejects_global_node() {
    let local = parse_cli_from([
        "epsilon",
        "mesh",
        "bootstrap",
        "--local",
        "--service",
        "user",
        "--iroh-relay",
        "local",
        "--strict-linger",
        "--dry-run",
        "--json",
    ])
    .expect("parse mesh bootstrap --local");
    match local.command {
        Some(Commands::Mesh(m)) => match m.command {
            crate::mesh::MeshCommands::Bootstrap(b) => {
                assert!(b.local);
                assert_eq!(b.service, DaemonServiceScope::User);
                assert_eq!(b.iroh_relay.as_deref(), Some("local"));
                assert!(b.strict_linger);
                assert!(b.dry_run);
                assert!(local.json);
            }
            other => panic!("expected MeshCommands::Bootstrap, got {other:?}"),
        },
        other => panic!("expected Commands::Mesh, got {other:?}"),
    }

    let remote = parse_cli_from([
        "epsilon",
        "--ssh",
        "ops@vm.example.com",
        "mesh",
        "bootstrap",
        "--flake",
        "github:example/epsilon",
        "--label",
        "vm-01",
        "--tier",
        "dev-server",
        "--can-enroll-ephemeral",
        "--env-file",
        "/tmp/secrets.env",
        "--force-env",
        "--ssh-port",
        "2222",
        "--json",
    ])
    .expect("parse mesh bootstrap --ssh");
    assert_eq!(remote.ssh.as_deref(), Some("ops@vm.example.com"));
    match remote.command {
        Some(Commands::Mesh(m)) => match m.command {
            crate::mesh::MeshCommands::Bootstrap(b) => {
                assert!(!b.local);
                assert_eq!(b.flake.as_deref(), Some("github:example/epsilon"));
                assert_eq!(b.label.as_deref(), Some("vm-01"));
                assert_eq!(b.tier, Some(crate::mesh::BootstrapTrustTierArg::DevServer));
                assert!(b.can_enroll_ephemeral);
                assert_eq!(b.env_file.as_deref(), Some(Path::new("/tmp/secrets.env")));
                assert!(b.force_env);
                assert_eq!(b.ssh_port, Some(2222));
                assert!(remote.json);
            }
            other => panic!("expected MeshCommands::Bootstrap, got {other:?}"),
        },
        other => panic!("expected Commands::Mesh, got {other:?}"),
    }

    // Fail-closed global `--node` rejection on strictly-local lifecycle commands.
    let ep =
        DaemonEndpoints::resolve_from(Some(Path::new("/tmp/epsilon-test-home")), None, None, None);
    for (argv, subcmd) in [
        (
            vec!["epsilon", "--node", "dev", "daemon", "install"],
            "daemon",
        ),
        (
            vec!["epsilon", "--node", "dev", "daemon", "uninstall"],
            "daemon",
        ),
        (
            vec!["epsilon", "--node", "dev", "mesh", "bootstrap"],
            "mesh bootstrap",
        ),
        (
            vec!["epsilon", "--node", "dev", "mesh", "bootstrap", "--local"],
            "mesh bootstrap",
        ),
    ] {
        let cli = parse_cli_from(argv.clone()).expect("parse with --node");
        let failed_closed = DaemonTransport::resolve_from(&cli, None, ep.clone(), true)
            .and_then(|transport| transport.require_local(subcmd))
            .is_err();
        assert!(
            failed_closed,
            "expected global `--node` to fail closed for {argv:?}"
        );
    }

    // Fail-closed `--ssh` rejection on `daemon install|uninstall`.
    let ssh_cli = parse_cli_from(["epsilon", "--ssh", "vm.example.com", "daemon", "install"])
        .expect("parse with --ssh");
    let ssh_transport =
        DaemonTransport::resolve_from(&ssh_cli, None, ep, true).expect("resolve --ssh");
    assert!(ssh_transport.require_local("daemon").is_err());
}

#[test]
fn cli_parses_direnv_and_iroh_port_flags_and_fails_closed_on_invalid_values() {
    use epsilon_proto::DirenvMode;

    // 1. `epsilon daemon` accepts `--direnv auto|on|off` and `--iroh-port 1..=65535`.
    for (raw, expected) in [
        ("auto", DirenvMode::Auto),
        ("on", DirenvMode::On),
        ("off", DirenvMode::Off),
    ] {
        let cli = parse_cli_from(["epsilon", "daemon", "--direnv", raw, "--iroh-port", "11204"])
            .expect("parse daemon direnv + iroh-port");
        match cli.command {
            Some(Commands::Daemon(d)) => {
                assert_eq!(d.direnv, Some(expected));
                assert_eq!(d.iroh_port, Some(11204));
            }
            other => panic!("expected Daemon, got {other:?}"),
        }
    }
    assert!(parse_cli_from(["epsilon", "daemon", "--direnv", "strict"]).is_err());
    assert!(parse_cli_from(["epsilon", "daemon", "--iroh-port", "0"]).is_err());
    assert!(parse_cli_from(["epsilon", "daemon", "--iroh-port", "65536"]).is_err());

    // 2. `epsilon daemon install` & `epsilon daemon upgrade`.
    let install = parse_cli_from([
        "epsilon",
        "daemon",
        "install",
        "--direnv",
        "on",
        "--iroh-port",
        "11204",
    ])
    .expect("parse daemon install");
    match install.command {
        Some(Commands::Daemon(d)) => match d.action {
            Some(DaemonAction::Install(inst)) => {
                assert_eq!(inst.direnv, Some(DirenvMode::On));
                assert_eq!(inst.iroh_port, Some(11204));
            }
            other => panic!("expected DaemonAction::Install, got {other:?}"),
        },
        other => panic!("expected Daemon, got {other:?}"),
    }
    assert!(parse_cli_from(["epsilon", "daemon", "install", "--direnv", "bad"]).is_err());
    assert!(parse_cli_from(["epsilon", "daemon", "install", "--iroh-port", "0"]).is_err());

    let upgrade = parse_cli_from([
        "epsilon",
        "daemon",
        "upgrade",
        "--direnv",
        "off",
        "--iroh-port",
        "11205",
    ])
    .expect("parse daemon upgrade");
    match upgrade.command {
        Some(Commands::Daemon(d)) => match d.action {
            Some(DaemonAction::Upgrade(up)) => {
                assert_eq!(up.direnv, Some(DirenvMode::Off));
                assert_eq!(up.iroh_port, Some(11205));
            }
            other => panic!("expected DaemonAction::Upgrade, got {other:?}"),
        },
        other => panic!("expected Daemon, got {other:?}"),
    }
    assert!(parse_cli_from(["epsilon", "daemon", "upgrade", "--iroh-port", "0"]).is_err());

    // 3. `epsilon mesh bootstrap`.
    let boot = parse_cli_from([
        "epsilon",
        "mesh",
        "bootstrap",
        "--local",
        "--direnv",
        "on",
        "--iroh-port",
        "11204",
    ])
    .expect("parse mesh bootstrap");
    match boot.command {
        Some(Commands::Mesh(m)) => match m.command {
            crate::mesh::MeshCommands::Bootstrap(b) => {
                assert_eq!(b.direnv, Some(DirenvMode::On));
                assert_eq!(b.iroh_port, Some(11204));
            }
            other => panic!("expected MeshCommands::Bootstrap, got {other:?}"),
        },
        other => panic!("expected Mesh, got {other:?}"),
    }
    assert!(
        parse_cli_from([
            "epsilon",
            "mesh",
            "bootstrap",
            "--local",
            "--direnv",
            "nope"
        ])
        .is_err()
    );
    assert!(
        parse_cli_from([
            "epsilon",
            "mesh",
            "bootstrap",
            "--local",
            "--iroh-port",
            "0"
        ])
        .is_err()
    );

    // 4. `epsilon run`, `epsilon tui`, `epsilon ssh`.
    let run = parse_cli_from(["epsilon", "run", "--direnv", "on", "hello"]).expect("parse run");
    match run.command {
        Some(Commands::Run(r)) => assert_eq!(r.direnv, Some(DirenvMode::On)),
        other => panic!("expected Run, got {other:?}"),
    }
    assert!(parse_cli_from(["epsilon", "run", "--direnv", "bogus", "hello"]).is_err());

    let tui = parse_cli_from(["epsilon", "tui", "--direnv", "off"]).expect("parse tui");
    match tui.command {
        Some(Commands::Tui(t)) => assert_eq!(t.direnv, Some(DirenvMode::Off)),
        other => panic!("expected Tui, got {other:?}"),
    }
    assert!(parse_cli_from(["epsilon", "tui", "--direnv", "bogus"]).is_err());

    let ssh = parse_cli_from(["epsilon", "ssh", "devbox", "--direnv", "auto"]).expect("parse ssh");
    match ssh.command {
        Some(Commands::Ssh(s)) => assert_eq!(s.direnv, Some(DirenvMode::Auto)),
        other => panic!("expected Ssh, got {other:?}"),
    }
    assert!(parse_cli_from(["epsilon", "ssh", "devbox", "--direnv", "bogus"]).is_err());

    // 5. `epsilon project create` and `epsilon project update` (`--direnv` & `--clear-direnv`).
    let proj_create = parse_cli_from([
        "epsilon",
        "project",
        "create",
        "demo",
        "--repo",
        "/tmp/demo",
        "--direnv",
        "on",
    ])
    .expect("parse project create");
    match proj_create.command {
        Some(Commands::Project(p)) => match p.command {
            ProjectCommands::Create { direnv, .. } => assert_eq!(direnv, Some(DirenvMode::On)),
            other => panic!("expected ProjectCommands::Create, got {other:?}"),
        },
        other => panic!("expected Project, got {other:?}"),
    }
    assert!(
        parse_cli_from([
            "epsilon",
            "project",
            "create",
            "demo",
            "--repo",
            "/tmp/demo",
            "--direnv",
            "bad",
        ])
        .is_err()
    );

    let proj_update = parse_cli_from(["epsilon", "project", "update", "demo", "--direnv", "off"])
        .expect("parse project update --direnv");
    match proj_update.command {
        Some(Commands::Project(p)) => match p.command {
            ProjectCommands::Update {
                direnv,
                clear_direnv,
                ..
            } => {
                assert_eq!(direnv, Some(DirenvMode::Off));
                assert!(!clear_direnv);
            }
            other => panic!("expected ProjectCommands::Update, got {other:?}"),
        },
        other => panic!("expected Project, got {other:?}"),
    }

    let proj_clear = parse_cli_from(["epsilon", "project", "update", "demo", "--clear-direnv"])
        .expect("parse project update --clear-direnv");
    match proj_clear.command {
        Some(Commands::Project(p)) => match p.command {
            ProjectCommands::Update {
                direnv,
                clear_direnv,
                ..
            } => {
                assert_eq!(direnv, None);
                assert!(clear_direnv);
            }
            other => panic!("expected ProjectCommands::Update, got {other:?}"),
        },
        other => panic!("expected Project, got {other:?}"),
    }
    assert!(
        parse_cli_from([
            "epsilon",
            "project",
            "update",
            "demo",
            "--direnv",
            "on",
            "--clear-direnv",
        ])
        .is_err(),
        "--direnv and --clear-direnv must conflict"
    );

    // 6. `epsilon swarm create`.
    let swarm_create = parse_cli_from(["epsilon", "swarm", "create", "My Swarm", "--direnv", "on"])
        .expect("parse swarm create");
    match swarm_create.command {
        Some(Commands::Swarm(s)) => match s.command {
            SwarmCommands::Create { direnv, .. } => assert_eq!(direnv, Some(DirenvMode::On)),
            other => panic!("expected SwarmCommands::Create, got {other:?}"),
        },
        other => panic!("expected Swarm, got {other:?}"),
    }
    assert!(
        parse_cli_from([
            "epsilon", "swarm", "create", "My Swarm", "--direnv", "invalid"
        ])
        .is_err()
    );
}

#[test]
fn daemon_direnv_and_iroh_port_resolution_and_status_formatting() {
    use epsilon_proto::DirenvMode;

    // Live daemon direnv precedence: CLI > env > auto; invalid env fails closed.
    assert_eq!(
        resolve_daemon_direnv_mode_from(None, None).unwrap(),
        DirenvMode::Auto
    );
    assert_eq!(
        resolve_daemon_direnv_mode_from(None, Some("on")).unwrap(),
        DirenvMode::On
    );
    assert_eq!(
        resolve_daemon_direnv_mode_from(Some(DirenvMode::Off), Some("invalid")).unwrap(),
        DirenvMode::Off
    );
    assert!(resolve_daemon_direnv_mode_from(None, Some("invalid")).is_err());

    // Upgrade direnv precedence: CLI > env > running daemon > auto.
    assert_eq!(
        resolve_upgrade_direnv_mode_from(None, None, Some("off")).unwrap(),
        DirenvMode::Off
    );
    assert_eq!(
        resolve_upgrade_direnv_mode_from(None, Some("on"), Some("off")).unwrap(),
        DirenvMode::On
    );
    assert_eq!(
        resolve_upgrade_direnv_mode_from(Some(DirenvMode::Auto), Some("on"), Some("off")).unwrap(),
        DirenvMode::Auto
    );
    assert!(resolve_upgrade_direnv_mode_from(None, Some("bogus"), Some("off")).is_err());

    // Live daemon iroh_port precedence: CLI > env > None; 0 / invalid fails closed.
    assert_eq!(resolve_daemon_iroh_port_from(None, None).unwrap(), None);
    assert_eq!(
        resolve_daemon_iroh_port_from(None, Some("11204")).unwrap(),
        Some(11204)
    );
    assert_eq!(
        resolve_daemon_iroh_port_from(Some(11205), Some("11204")).unwrap(),
        Some(11205)
    );
    assert!(resolve_daemon_iroh_port_from(Some(0), None).is_err());
    assert!(resolve_daemon_iroh_port_from(None, Some("0")).is_err());
    assert!(resolve_daemon_iroh_port_from(None, Some("not-a-port")).is_err());

    // Upgrade iroh_port precedence: CLI > env > running daemon > None.
    assert_eq!(
        resolve_upgrade_iroh_port_from(None, None, Some(11204)).unwrap(),
        Some(11204)
    );
    assert_eq!(
        resolve_upgrade_iroh_port_from(None, Some("11206"), Some(11204)).unwrap(),
        Some(11206)
    );
    assert_eq!(
        resolve_upgrade_iroh_port_from(Some(11207), Some("11206"), Some(11204)).unwrap(),
        Some(11207)
    );
    assert!(resolve_upgrade_iroh_port_from(None, None, Some(0)).is_err());

    // `format_daemon_status_human` displays `direnv_mode`, `direnv_available`, and optional `iroh_bind_port`.
    let with_port = super::daemon::format_daemon_status_human(&serde_json::json!({
        "pid": 1001,
        "socket_path": "/tmp/eps/daemon.sock",
        "home_dir": "/tmp/eps",
        "default_model": "gemini-4-neon",
        "iroh_relay_mode": "public",
        "iroh_bind_port": 11204,
        "direnv_mode": "on",
        "direnv_available": true,
        "draining": false,
        "sessions_count": 0,
        "swarms_count": 0,
        "active_turns": 0,
        "running_tasks": 0
    }));
    assert!(with_port.contains("iroh_bind_port:  11204"), "{with_port}");
    assert!(with_port.contains("direnv_mode:     on"), "{with_port}");
    assert!(with_port.contains("direnv_available: true"), "{with_port}");

    let without_port = super::daemon::format_daemon_status_human(&serde_json::json!({
        "pid": 1002,
        "socket_path": "/tmp/eps/daemon.sock",
        "home_dir": "/tmp/eps",
        "default_model": "gemini-4-neon",
        "iroh_relay_mode": "public",
        "iroh_bind_port": null,
        "direnv_mode": "auto",
        "direnv_available": false,
        "draining": false,
        "sessions_count": 0,
        "swarms_count": 0,
        "active_turns": 0,
        "running_tasks": 0
    }));
    assert!(!without_port.contains("iroh_bind_port"), "{without_port}");
    assert!(
        without_port.contains("direnv_mode:     auto"),
        "{without_port}"
    );
    assert!(
        without_port.contains("direnv_available: false"),
        "{without_port}"
    );
}

#[test]
fn read_cli_parses_all_flags_short_forms_and_tail_range() {
    // 1. Multi-path + inline ranges + short flags `-r`, `-H`, `--json`
    let cli = parse_cli_from([
        "epsilon",
        "read",
        "-r",
        "1:10",
        "-r",
        "-20:",
        "-H",
        "--max-lines",
        "150",
        "--max-bytes",
        "8192",
        "--json",
        "src/lib.rs:1-40,210-260",
        "src/main.rs",
    ])
    .expect("parse epsilon read with short flags and tail range");
    match cli.command {
        Some(Commands::Read(args)) => {
            assert_eq!(args.lines, vec!["1:10", "-20:"]);
            assert!(args.hashline);
            assert_eq!(args.max_lines, Some(150));
            assert_eq!(args.max_bytes, Some(8192));
            assert!(!args.raw);
            assert!(cli.json);
            assert_eq!(args.paths, vec!["src/lib.rs:1-40,210-260", "src/main.rs"]);
        }
        other => panic!("expected Commands::Read, got {other:?}"),
    }

    // 2. `--raw`
    let cli = parse_cli_from(["epsilon", "read", "--raw", "data.json"]).expect("parse --raw");
    match cli.command {
        Some(Commands::Read(args)) => {
            assert!(args.raw);
            assert_eq!(args.paths, vec!["data.json"]);
        }
        other => panic!("expected Commands::Read, got {other:?}"),
    }

    // 3. Missing paths fails clap validation.
    assert!(parse_cli_from(["epsilon", "read"]).is_err());

    // 4. Help text advertises key modes.
    let mut root = Cli::command();
    let read_cmd = root
        .find_subcommand_mut("read")
        .expect("read subcommand must exist");
    let help = read_cmd.render_long_help().to_string();
    for expected in ["--lines", "--hashline", "--raw", "--json"] {
        assert!(
            help.contains(expected),
            "epsilon read help missing '{expected}':\n{help}"
        );
    }
}

#[test]
fn cli_parses_swarm_spawn_alias_ephemeral_and_wait_flags() {
    // 1. `epsilon swarm spawn ...` aliases `SwarmCommands::Add`
    let spawned = Cli::try_parse_from([
        "epsilon",
        "swarm",
        "spawn",
        "worker-1",
        "--swarm",
        "sw-1",
        "--ephemeral",
        "--brief",
        "run checks",
    ])
    .expect("parse swarm spawn --ephemeral");
    match spawned.command {
        Some(Commands::Swarm(args)) => match args.command {
            SwarmCommands::Add {
                name,
                swarm,
                ephemeral,
                persistent,
                brief,
                ..
            } => {
                assert_eq!(name, "worker-1");
                assert_eq!(swarm.as_deref(), Some("sw-1"));
                assert!(ephemeral);
                assert!(!persistent);
                assert_eq!(brief.as_deref(), Some("run checks"));
            }
            other => panic!("expected SwarmCommands::Add, got {other:?}"),
        },
        other => panic!("expected Commands::Swarm, got {other:?}"),
    }

    // 2. `epsilon swarm add --ephemeral` parses cleanly
    let add_eph = Cli::try_parse_from(["epsilon", "swarm", "add", "researcher", "--ephemeral"])
        .expect("parse swarm add --ephemeral");
    match add_eph.command {
        Some(Commands::Swarm(args)) => match args.command {
            SwarmCommands::Add {
                name,
                ephemeral,
                persistent,
                ..
            } => {
                assert_eq!(name, "researcher");
                assert!(ephemeral);
                assert!(!persistent);
            }
            other => panic!("expected SwarmCommands::Add, got {other:?}"),
        },
        other => panic!("expected Commands::Swarm, got {other:?}"),
    }

    // 3. `--ephemeral` and `--persistent` are mutually exclusive in clap
    let conflict = Cli::try_parse_from([
        "epsilon",
        "swarm",
        "add",
        "worker-conflict",
        "--ephemeral",
        "--persistent",
    ]);
    assert!(
        conflict.is_err(),
        "`--ephemeral` and `--persistent` must conflict in CLI parsing"
    );

    // 4. `epsilon swarm wait --swarm sw-1 --members a,b --timeout-ms 5000 --any --json`
    let wait_cli = Cli::try_parse_from([
        "epsilon",
        "swarm",
        "wait",
        "--swarm",
        "sw-1",
        "--members",
        "a,b",
        "--timeout-ms",
        "5000",
        "--any",
        "--json",
    ])
    .expect("parse swarm wait");
    assert!(wait_cli.json);
    match wait_cli.command {
        Some(Commands::Swarm(args)) => match args.command {
            SwarmCommands::Wait {
                swarm,
                members,
                timeout_ms,
                any,
            } => {
                assert_eq!(swarm.as_deref(), Some("sw-1"));
                assert_eq!(members, vec!["a".to_owned(), "b".to_owned()]);
                assert_eq!(timeout_ms, Some(5000));
                assert!(any);
            }
            other => panic!("expected SwarmCommands::Wait, got {other:?}"),
        },
        other => panic!("expected Commands::Swarm, got {other:?}"),
    }

    // 5. Repeated `--members` flags also accumulate cleanly
    let wait_rep = Cli::try_parse_from([
        "epsilon",
        "swarm",
        "wait",
        "--members",
        "w1",
        "--members",
        "w2,w3",
    ])
    .expect("parse swarm wait repeated --members");
    match wait_rep.command {
        Some(Commands::Swarm(args)) => match args.command {
            SwarmCommands::Wait {
                members,
                timeout_ms,
                any,
                ..
            } => {
                assert_eq!(
                    members,
                    vec!["w1".to_owned(), "w2".to_owned(), "w3".to_owned()]
                );
                assert_eq!(timeout_ms, None);
                assert!(!any);
            }
            other => panic!("expected SwarmCommands::Wait, got {other:?}"),
        },
        other => panic!("expected Commands::Swarm, got {other:?}"),
    }
}

#[test]
fn top_level_help_exposes_exact_12_verbs_helper_footer_and_zero_internal_citations() {
    use clap::CommandFactory;

    let mut cmd = Cli::command();
    let visible: Vec<&str> = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(clap::Command::get_name)
        .collect();
    assert_eq!(
        visible,
        vec![
            "send", "spawn", "tree", "agent", "inbox", "status", "web", "setup", "pair", "project",
            "node", "daemon",
        ],
        "O1 top-level CLI must expose exactly 12 visible commands"
    );

    let help = cmd.render_long_help().to_string();
    assert!(
        help.contains("Everyday:"),
        "missing Everyday group:\n{help}"
    );
    assert!(
        help.contains("Launch & Onboarding:"),
        "missing Launch & Onboarding group:\n{help}"
    );
    assert!(
        help.contains("Projects, Mesh & Daemon:"),
        "missing Projects, Mesh & Daemon group:\n{help}"
    );
    assert!(
        help.contains("Agent helpers (1-word CLI): read, patch, show, task, schedule, mcp"),
        "missing crisp 1-line [D10] agent helper footer:\n{help}"
    );

    // Zero internal [D#], ADR NNNN, PR-##, or OPP-## citations leaked in top-level --help.
    for forbidden in ["[D", "ADR ", "PR-", "OPP-"] {
        assert!(
            !help.contains(forbidden),
            "top-level --help leaked internal citation '{forbidden}':\n{help}"
        );
    }
}

#[test]
fn cos_primary_and_user_agent_alias_both_parse_identically() {
    let via_cos =
        Cli::try_parse_from(["epsilon", "cos", "ask", "check", "inbox"]).expect("cos ask");
    let via_alias = Cli::try_parse_from(["epsilon", "user-agent", "ask", "check", "inbox"])
        .expect("user-agent ask");

    match (via_cos.command, via_alias.command) {
        (
            Some(Commands::UserAgent(UserAgentArgs {
                command: UserAgentCommands::Ask { prompt: p1, .. },
                ..
            })),
            Some(Commands::UserAgent(UserAgentArgs {
                command: UserAgentCommands::Ask { prompt: p2, .. },
                ..
            })),
        ) => {
            assert_eq!(p1, vec!["check", "inbox"]);
            assert_eq!(p1, p2);
        }
        other => panic!("unexpected parse result: {other:?}"),
    }
}

#[test]
fn onboarding_and_project_update_cli_args_parse_cleanly() {
    let setup = Cli::try_parse_from([
        "epsilon",
        "setup",
        "--non-interactive",
        "--provider",
        "openai",
        "--model",
        "gpt-5",
        "--no-register-project",
        "--init",
        "--skip-verify",
        "--json",
    ])
    .expect("parse setup");
    match setup.command {
        Some(Commands::Setup(args)) => {
            assert!(args.non_interactive);
            assert_eq!(args.provider, Some(SetupProvider::Openai));
            assert_eq!(args.model.as_deref(), Some("gpt-5"));
            assert!(args.no_register_project);
            assert!(args.init);
            assert!(args.skip_verify);
            assert!(setup.json);
        }
        other => panic!("expected Setup, got {other:?}"),
    }

    let doctor = Cli::try_parse_from(["epsilon", "doctor", "--json"]).expect("parse doctor");
    assert!(doctor.json);
    assert!(matches!(
        doctor.command,
        Some(Commands::Doctor(DoctorArgs {}))
    ));

    let init = Cli::try_parse_from([
        "epsilon",
        "init",
        "/tmp/demo",
        "--force",
        "--no-register",
        "--json",
    ])
    .expect("init");
    assert!(init.json);
    assert!(matches!(
        init.command,
        Some(Commands::Init(InitArgs {
            force: true,
            no_register: true,
            ..
        }))
    ));

    let proj_add =
        Cli::try_parse_from(["epsilon", "project", "add", "/tmp/demo", "--slug", "demo"])
            .expect("project add");
    assert!(matches!(
        proj_add.command,
        Some(Commands::Project(ProjectArgs {
            command: ProjectCommands::Add { slug: Some(ref s), .. },
            ..
        })) if s == "demo"
    ));

    let proj_update = Cli::try_parse_from([
        "epsilon",
        "project",
        "update",
        "demo",
        "--max-tokens",
        "500000",
        "--mcp-config",
        ".epsilon/custom-mcp.json",
        "--skills-path",
        "skills",
        "--skills-path",
        "extra-skills",
    ])
    .expect("project update");
    match proj_update.command {
        Some(Commands::Project(ProjectArgs {
            command:
                ProjectCommands::Update {
                    slug,
                    max_tokens,
                    mcp_config,
                    skills_paths,
                    ..
                },
            ..
        })) => {
            assert_eq!(slug, "demo");
            assert_eq!(max_tokens, Some(500_000));
            assert_eq!(mcp_config.as_deref(), Some(".epsilon/custom-mcp.json"));
            assert_eq!(skills_paths, vec!["skills", "extra-skills"]);
        }
        other => panic!("expected Project Update, got {other:?}"),
    }
}

#[test]
fn non_tty_tui_guard_and_daemon_not_running_error_are_actionable_without_phantom_flags() {
    let err =
        super::tui_web::check_tui_tty_available(false, false).expect_err("non-TTY must fail fast");
    let msg = err.to_string();
    assert!(msg.contains("epsilon status"), "msg={msg}");
    assert!(msg.contains("epsilon doctor"), "msg={msg}");
    assert!(msg.contains("epsilon cos"), "msg={msg}");
    super::tui_web::check_tui_tty_available(true, true).expect("TTY allowed");

    let connect_err = crate::connect::ConnectError::DaemonNotRunning {
        socket_path: std::path::PathBuf::from("/tmp/daemon.sock"),
    }
    .to_string();
    assert!(
        !connect_err.contains("--autostart"),
        "must not suggest phantom --autostart flag: {connect_err}"
    );
    assert!(connect_err.contains("epsilon daemon"), "err={connect_err}");

    let stopped_msg =
        super::daemon::format_daemon_stopped_message(std::path::Path::new("/tmp/daemon.sock"));
    assert!(
        !stopped_msg.contains("no-autostart"),
        "daemon status stopped message must not mention --no-autostart: {stopped_msg}"
    );
    assert!(stopped_msg.contains("epsilon setup"), "msg={stopped_msg}");
    assert!(stopped_msg.contains("epsilon daemon"), "msg={stopped_msg}");

    assert!(super::tui_web::should_run_inline_setup(""));
    assert!(super::tui_web::should_run_inline_setup("y"));
    assert!(super::tui_web::should_run_inline_setup("YES"));
    assert!(!super::tui_web::should_run_inline_setup("n"));
    assert!(!super::tui_web::should_run_inline_setup("no"));
    assert!(super::tui_web::should_run_inline_setup_from_read(1, "\n"));
    assert!(super::tui_web::should_run_inline_setup_from_read(2, "y\n"));
    assert!(
        !super::tui_web::should_run_inline_setup_from_read(0, ""),
        "EOF (0 bytes / Ctrl-D) must decline inline setup"
    );
}

#[test]
fn daemon_status_human_parses_string_and_object_default_model_plus_provider_auth() {
    let track1_info = serde_json::json!({
        "pid": 4242,
        "socket_path": "/tmp/daemon.sock",
        "home_dir": "/tmp/home",
        "default_model": "gemini-2.5-pro",
        "default_provider": "gemini",
        "model_configured": true,
        "iroh_relay_mode": "public",
        "direnv_mode": "auto",
        "direnv_available": true,
        "draining": false,
        "sessions_count": 2,
        "swarms_count": 1,
        "active_turns": 0,
        "running_tasks": 0
    });
    let out1 = super::daemon::format_daemon_status_human(&track1_info);
    assert!(
        out1.contains("default_model:   gemini-2.5-pro"),
        "out={out1}"
    );
    assert!(out1.contains("default_provider: gemini"), "out={out1}");
    assert!(out1.contains("model_configured: true"), "out={out1}");

    let legacy_info = serde_json::json!({
        "pid": 4242,
        "socket_path": "/tmp/daemon.sock",
        "home_dir": "/tmp/home",
        "default_model": { "model": "gpt-5" },
        "model_configured": false,
        "model_auth_error": "OPENAI_API_KEY not set"
    });
    let out2 = super::daemon::format_daemon_status_human(&legacy_info);
    assert!(out2.contains("default_model:   gpt-5"), "out={out2}");
    assert!(
        out2.contains("model_auth_error: OPENAI_API_KEY not set"),
        "out={out2}"
    );

    // Track 1 `default_model_name` takes precedence over nested `default_model` object.
    let track1_named = serde_json::json!({
        "pid": 4242,
        "socket_path": "/tmp/daemon.sock",
        "home_dir": "/tmp/home",
        "default_model_name": "gemini-2.5-flash",
        "default_model": { "model": "older-model" }
    });
    assert_eq!(
        super::daemon::extract_daemon_default_model(&track1_named).as_deref(),
        Some("gemini-2.5-flash")
    );
    let out3 = super::daemon::format_daemon_status_human(&track1_named);
    assert!(
        out3.contains("default_model:   gemini-2.5-flash"),
        "out={out3}"
    );
}

#[test]
fn attention_inbox_human_renders_unified_5_tier_cards_and_approvals_sorted_by_tier() {
    use epsilon_proto::{InboxProjectionItem, InboxProjectionSnapshot, InboxTier};

    let card_alert = InboxProjectionItem {
        id: "card-alert-1".to_owned(),
        card_id: Some("card-alert-1".to_owned()),
        tier: InboxTier::AlertsAndUpdates,
        title: "Build finished".to_owned(),
        from: Some("worker-a".to_owned()),
        created_at_ms: 300,
        updated_at_ms: 300,
        ..InboxProjectionItem::default()
    };
    let card_question = InboxProjectionItem {
        id: "card-q-1".to_owned(),
        card_id: Some("card-q-1".to_owned()),
        tier: InboxTier::Questions,
        title: "Approve schema migration?".to_owned(),
        from: Some("coordinator".to_owned()),
        created_at_ms: 200,
        updated_at_ms: 200,
        ..InboxProjectionItem::default()
    };
    let approval_item = InboxProjectionItem {
        id: "appr-1".to_owned(),
        approval_id: Some("appr-1".to_owned()),
        tier: InboxTier::NeedsApproval,
        title: "Remote worker dispatch".to_owned(),
        from: Some("dev-server".to_owned()),
        status: "pending".to_owned(),
        created_at_ms: 100,
        updated_at_ms: 100,
        ..InboxProjectionItem::default()
    };

    let snap = InboxProjectionSnapshot::from_items(
        vec![card_alert, card_question, approval_item],
        400,
        1,
        None,
    );
    let payload = serde_json::json!({
        "projection": snap,
        "approvals": []
    });
    let rendered = crate::policy_inbox::format_attention_inbox_human(&payload, &[], None);
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(lines.len(), 3, "rendered:\n{rendered}");
    assert!(lines[0].contains("appr-1") && lines[0].contains("needs_approval"));
    assert!(lines[1].contains("card-q-1") && lines[1].contains("questions"));
    assert!(lines[2].contains("card-alert-1") && lines[2].contains("alerts_and_updates"));
}

#[test]
fn dirty_git_tree_detector_flags_uncommitted_changes_for_swarm_add_inherit() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    assert!(
        std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["init", "-q"])
            .status()
            .expect("git init")
            .success()
    );
    assert!(
        !super::swarm::is_git_working_tree_dirty(dir),
        "empty git repo should be clean"
    );
    std::fs::write(dir.join("dirty.txt"), "uncommitted\n").expect("write dirty file");
    assert!(
        super::swarm::is_git_working_tree_dirty(dir),
        "untracked/modified file must be reported dirty"
    );
}

#[test]
fn parses_epsilon_coord_subcommands() {
    let cli = Cli::try_parse_from([
        "epsilon",
        "coord",
        "serve",
        "--bind",
        "[::1]:7788",
        "--mode",
        "private",
        "--access-token-file",
        "/run/credentials/epsilon-coord.service/access-token",
        "--trust-forwarded-for",
        "--state-dir",
        "/var/lib/epsilon-coord",
        "--max-mailbox-bytes",
        "16777216",
        "--max-pin-attempts",
        "5",
        "--pin-ttl-seconds",
        "180",
        "--max-connections",
        "128",
        "--relay-url",
        "https://relay.example.test",
    ])
    .expect("coord serve parses");
    match cli.command {
        Some(Commands::Coord(args)) => match args.command {
            super::coord::CoordCommands::Serve(serve) => {
                assert_eq!(serve.bind.to_string(), "[::1]:7788");
                assert_eq!(serve.mode, super::coord::CoordModeArg::Private);
                assert_eq!(serve.access_token, None);
                assert_eq!(
                    serve.access_token_file.as_deref(),
                    Some(std::path::Path::new(
                        "/run/credentials/epsilon-coord.service/access-token"
                    ))
                );
                assert!(serve.trust_forwarded_for);
                assert_eq!(
                    serve.state_dir.as_deref(),
                    Some(std::path::Path::new("/var/lib/epsilon-coord"))
                );
                assert_eq!(serve.max_mailbox_bytes, 16_777_216);
                assert_eq!(serve.max_pin_attempts, 5);
                assert_eq!(serve.pin_ttl_seconds, 180);
                assert_eq!(serve.max_connections, 128);
                assert_eq!(
                    serve.relay_url.as_deref(),
                    Some("https://relay.example.test")
                );
            }
            other => panic!("unexpected coord subcommand: {other:?}"),
        },
        other => panic!("unexpected top-level command: {other:?}"),
    }

    // Legacy `--max-total-bytes` alias continues to parse cleanly.
    let alias_cli = Cli::try_parse_from(["epsilon", "coord", "serve", "--max-total-bytes", "4096"])
        .expect("max-total-bytes alias parses");
    assert!(matches!(
        alias_cli.command,
        Some(Commands::Coord(super::coord::CoordArgs {
            command: super::coord::CoordCommands::Serve(ref serve)
        })) if serve.max_mailbox_bytes == 4096
    ));

    let info_cli =
        Cli::try_parse_from(["epsilon", "coord", "info", "--url", "http://127.0.0.1:7777"])
            .expect("coord info parses");
    assert!(matches!(
        info_cli.command,
        Some(Commands::Coord(super::coord::CoordArgs {
            command: super::coord::CoordCommands::Info { .. }
        }))
    ));

    // Canonical `epsilon node coord` parses `serve` (including humantime `--pin-ttl`) and `info`.
    let node_coord = Cli::try_parse_from(["epsilon", "node", "coord", "serve", "--pin-ttl", "5m"])
        .expect("node coord serve parses");
    assert!(matches!(
        node_coord.command,
        Some(Commands::Node(NodeArgs {
            command: NodeCommands::Coord(super::coord::CoordArgs {
                command: super::coord::CoordCommands::Serve(ref serve)
            })
        })) if serve.pin_ttl_seconds == 300
    ));

    // Retired raw wire-protocol debug subcommands fail closed.
    for retired in [
        "announce",
        "discover",
        "pair-host",
        "pair-join",
        "mailbox-push",
        "mailbox-poll",
    ] {
        assert!(
            Cli::try_parse_from(["epsilon", "node", "coord", retired]).is_err(),
            "retired coord debug subcommand `{retired}` must fail closed"
        );
    }
}

#[test]
fn parses_unified_node_status_daemon_and_humantime_flags() {
    // 1. All canonical `epsilon node` subcommands parse cleanly.
    for argv in [
        &["epsilon", "node", "list"][..],
        &["epsilon", "node", "status"][..],
        &["epsilon", "node", "init"][..],
        &[
            "epsilon", "node", "invite", "--peer", "peer-1", "--label", "dev-1",
        ][..],
        &["epsilon", "node", "join", "--token", "{}"][..],
        &["epsilon", "node", "revoke", "--peer", "peer-1"][..],
        &["epsilon", "node", "relay", "show"][..],
        &["epsilon", "node", "bootstrap", "--local", "--dry-run"][..],
        &["epsilon", "node", "policy", "show"][..],
        &["epsilon", "node", "cp", "./a", "remote:b"][..],
        &["epsilon", "node", "sync", "push", "HEAD"][..],
        &["epsilon", "node", "compute", "list"][..],
        &[
            "epsilon",
            "node",
            "coord",
            "info",
            "--url",
            "http://127.0.0.1:7777",
        ][..],
    ] {
        let parsed = Cli::try_parse_from(argv.iter().copied())
            .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        assert!(
            matches!(parsed.command, Some(Commands::Node(_))),
            "expected Commands::Node for {argv:?}"
        );
    }

    // 2. `status --digest` and `status --doctor` parse cleanly and reject mutual conflict.
    let s_digest = Cli::try_parse_from(["epsilon", "status", "--digest"]).expect("status --digest");
    assert!(matches!(
        s_digest.command,
        Some(Commands::Status(crate::status::StatusArgs {
            digest: true,
            doctor: false,
            ..
        }))
    ));
    let s_doctor = Cli::try_parse_from(["epsilon", "status", "--doctor"]).expect("status --doctor");
    assert!(matches!(
        s_doctor.command,
        Some(Commands::Status(crate::status::StatusArgs {
            digest: false,
            doctor: true,
            ..
        }))
    ));
    assert!(Cli::try_parse_from(["epsilon", "status", "--digest", "--doctor"]).is_err());

    // 3. `daemon models`, `daemon gc`, and hidden `daemon _attach` parse cleanly.
    assert!(matches!(
        Cli::try_parse_from(["epsilon", "daemon", "models"])
            .unwrap()
            .command,
        Some(Commands::Daemon(DaemonArgs {
            action: Some(DaemonAction::Models(_)),
            ..
        }))
    ));
    assert!(matches!(
        Cli::try_parse_from(["epsilon", "daemon", "gc", "--dry-run"])
            .unwrap()
            .command,
        Some(Commands::Daemon(DaemonArgs {
            action: Some(DaemonAction::Gc(DaemonGcArgs { dry_run: true })),
            ..
        }))
    ));
    assert!(matches!(
        Cli::try_parse_from(["epsilon", "daemon", "_attach", "--stdio"])
            .unwrap()
            .command,
        Some(Commands::Daemon(DaemonArgs {
            action: Some(DaemonAction::Attach(AttachArgs { stdio: true, .. })),
            ..
        }))
    ));

    // 4. Humantime duration flags and `--on` placement alias work uniformly.
    let send = Cli::try_parse_from(["epsilon", "send", "/", "--timeout", "45s", "hello"])
        .expect("send --timeout 45s");
    assert!(matches!(
        send.command,
        Some(Commands::Send(crate::agent::SendArgs {
            timeout_ms: 45_000,
            ..
        }))
    ));
    let spawn = Cli::try_parse_from([
        "epsilon", "--node", "orcrist", "spawn", "--name", "w1", "--on", "gpu-box",
    ])
    .expect("spawn --on");
    assert_eq!(spawn.node.as_deref(), Some("orcrist"));
    assert!(matches!(
        spawn.command,
        Some(Commands::Spawn(crate::agent::AgentSpawnArgs { ref pin, .. })) if pin.as_deref() == Some("gpu-box")
    ));
    let comp = Cli::try_parse_from([
        "epsilon",
        "node",
        "compute",
        "provision",
        "sbx-1",
        "--provider",
        "local",
        "--ttl",
        "2h",
        "--idle-timeout",
        "15m",
    ])
    .expect("node compute provision humantime");
    assert!(matches!(
        comp.command,
        Some(Commands::Node(NodeArgs {
            command: NodeCommands::Compute(ComputeArgs {
                command: ComputeCommands::Provision {
                    ttl_secs: Some(7200),
                    idle_timeout_secs: Some(900),
                    ..
                }
            })
        }))
    ));
    let pin = Cli::try_parse_from(["epsilon", "artifact", "pin", "abc123", "--expires", "30m"])
        .expect("artifact pin --expires 30m");
    assert!(matches!(
        pin.command,
        Some(Commands::Artifact(super::show::ArtifactArgs {
            command: super::show::ArtifactCommands::Pin {
                expires_ms: Some(1_800_000),
                ..
            }
        }))
    ));
}

#[test]
fn resolve_requester_for_swarm_handles_same_cross_no_env_and_explicit() {
    let target = SwarmId::from("sw-target");

    // 1. Explicit `--requester` always wins.
    assert_eq!(
        resolve_requester_for_swarm(
            Some("worker-explicit".to_owned()),
            &target,
            Some("sw-other"),
            Some("cos/epsilon"),
        ),
        "worker-explicit"
    );

    // 2. Same swarm (`EPSILON_SWARM == target`) uses `$EPSILON_AGENT`.
    assert_eq!(
        resolve_requester_for_swarm(None, &target, Some("sw-target"), Some("worker-1")),
        "worker-1"
    );

    // 3. Cross-swarm with different `$EPSILON_SWARM` falls back to `coordinator`.
    assert_eq!(
        resolve_requester_for_swarm(None, &target, Some("sw-other"), Some("cos/epsilon")),
        "coordinator"
    );

    // 4. Cross-swarm with unset `$EPSILON_SWARM` (e.g. CoS or solo shell) falls back to `coordinator`.
    assert_eq!(
        resolve_requester_for_swarm(None, &target, None, Some("cos/epsilon")),
        "coordinator"
    );

    // 5. No env at all defaults to `coordinator`.
    assert_eq!(
        resolve_requester_for_swarm(None, &target, None, None),
        "coordinator"
    );
}

#[test]
fn cli_parses_top_level_bootstrap_unified_flags_and_enforces_mutual_exclusions() {
    // 1. Top-level `epsilon bootstrap <HOST>` with unified SSH flags, `--binary`, `--no-env`, `--accept-host-key`.
    let remote = parse_cli_from([
        "epsilon",
        "bootstrap",
        "vm.example.com",
        "--user",
        "ops",
        "--port",
        "2222",
        "--key",
        "/tmp/id_ed25519",
        "--accept-host-key",
        "--binary",
        "/tmp/epsilon",
        "--no-env",
        "--label",
        "dev-vm",
        "--tier",
        "dev-server",
        "--json",
    ])
    .expect("parse top-level bootstrap <host>");
    match remote.command {
        Some(Commands::Bootstrap(ref b)) => {
            assert_eq!(b.host.as_deref(), Some("vm.example.com"));
            assert!(!b.local);
            assert_eq!(b.ssh_user.as_deref(), Some("ops"));
            assert_eq!(b.ssh_port, Some(2222));
            assert_eq!(b.key.as_deref(), Some(Path::new("/tmp/id_ed25519")));
            assert!(b.accept_host_key);
            assert_eq!(b.binary.as_deref(), Some(Path::new("/tmp/epsilon")));
            assert!(b.no_env);
            assert_eq!(b.label.as_deref(), Some("dev-vm"));
            assert_eq!(b.tier, Some(crate::mesh::BootstrapTrustTierArg::DevServer));
            assert!(remote.json);
        }
        other => panic!("expected Commands::Bootstrap, got {other:?}"),
    }

    // 2. Top-level `epsilon bootstrap --local`.
    let local = parse_cli_from(["epsilon", "bootstrap", "--local", "--dry-run", "--json"])
        .expect("parse top-level bootstrap --local");
    match local.command {
        Some(Commands::Bootstrap(ref b)) => {
            assert!(b.local);
            assert!(b.host.is_none());
            assert!(b.dry_run);
            assert!(local.json);
        }
        other => panic!("expected Commands::Bootstrap, got {other:?}"),
    }

    // 3. Backwards-compatible aliases `--ssh-user` / `--ssh-port` still work on top-level `bootstrap`.
    let legacy_aliases = parse_cli_from([
        "epsilon",
        "bootstrap",
        "vm.example.com",
        "--ssh-user",
        "ops",
        "--ssh-port",
        "2200",
    ])
    .expect("parse bootstrap legacy aliases");
    match legacy_aliases.command {
        Some(Commands::Bootstrap(ref b)) => {
            assert_eq!(b.ssh_user.as_deref(), Some("ops"));
            assert_eq!(b.ssh_port, Some(2200));
        }
        other => panic!("expected Commands::Bootstrap, got {other:?}"),
    }

    // 4. Clap mutual exclusions fail closed.
    for bad_argv in [
        vec!["epsilon", "bootstrap", "vm.example.com", "--local"],
        vec![
            "epsilon",
            "bootstrap",
            "vm.example.com",
            "--flake",
            "github:example/epsilon",
            "--binary",
            "/tmp/epsilon",
        ],
        vec![
            "epsilon",
            "bootstrap",
            "vm.example.com",
            "--env-file",
            "/tmp/daemon.env",
            "--no-env",
        ],
        vec!["epsilon", "mesh", "bootstrap", "vm.example.com", "--local"],
    ] {
        assert!(
            parse_cli_from(bad_argv.clone()).is_err(),
            "expected conflicting flags to fail closed: {bad_argv:?}"
        );
    }

    // 5. Transport resolution: ambient `$EPSILON_NODE` is ignored, explicit `--node` fails closed,
    //    global `--ssh-key` is allowed on `epsilon bootstrap <host>`, and global `--ssh` fails closed.
    let ep =
        DaemonEndpoints::resolve_from(Some(Path::new("/tmp/epsilon-test-home")), None, None, None);

    let ambient_ok = DaemonTransport::resolve_from(&remote, Some("dev-server"), ep.clone(), true)
        .expect("bootstrap ignores ambient EPSILON_NODE");
    assert!(ambient_ok.require_local("bootstrap").is_ok());

    let keyed = parse_cli_from([
        "epsilon",
        "--ssh-key",
        "/tmp/global_key",
        "bootstrap",
        "vm.example.com",
    ])
    .expect("parse global --ssh-key with bootstrap");
    assert!(
        DaemonTransport::resolve_from(&keyed, None, ep.clone(), true)
            .and_then(|t| t.require_local("bootstrap"))
            .is_ok()
    );

    let with_node = parse_cli_from(["epsilon", "--node", "dev", "bootstrap", "vm.example.com"])
        .expect("parse --node bootstrap");
    assert!(
        DaemonTransport::resolve_from(&with_node, None, ep.clone(), true)
            .and_then(|t| t.require_local("bootstrap"))
            .is_err(),
        "explicit --node must fail closed on top-level bootstrap"
    );

    let with_global_ssh =
        parse_cli_from(["epsilon", "--ssh", "a.example", "bootstrap", "b.example"])
            .expect("parse global --ssh with bootstrap host");
    assert!(
        DaemonTransport::resolve_from(&with_global_ssh, None, ep, true)
            .and_then(|t| t.require_local("bootstrap"))
            .is_err(),
        "global --ssh must fail closed on top-level bootstrap"
    );
}

#[test]
fn cli_global_json_works_before_and_after_subcommands_and_cache_is_retired() {
    // Global `--json` works both before and after subcommand arguments without clap conflicts.
    for argv in [
        vec!["epsilon", "--json", "status"],
        vec!["epsilon", "status", "--json"],
        vec!["epsilon", "--json", "mcp", "servers"],
        vec!["epsilon", "mcp", "servers", "--json"],
        vec!["epsilon", "--json", "models"],
        vec!["epsilon", "models", "--json"],
        vec!["epsilon", "--json", "board", "list"],
        vec!["epsilon", "board", "list", "--json"],
        vec!["epsilon", "--json", "daemon", "status"],
        vec!["epsilon", "daemon", "status", "--json"],
    ] {
        let parsed =
            parse_cli_from(&argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        assert!(parsed.json, "expected global json=true for {argv:?}");
    }

    // `epsilon cache` is retired from the public CLI surface.
    let err = parse_cli_from(["epsilon", "cache", "list"])
        .expect_err("retired `epsilon cache` subcommand must be rejected");
    assert!(
        err.to_string().contains("cache"),
        "expected clap error mentioning `cache`, got: {err}"
    );
}

#[test]
fn parse_flagship_send_all_target_forms_flags_and_hyphenated_prose() {
    for target in [
        "/",
        "root",
        "cos",
        "/epsilon",
        "/epsilon/lib/maker-1",
        "..",
        ".",
        "./child",
        "@sibling",
        "id:sess-1",
        "sess-1",
        "maker-1",
    ] {
        let cli = parse_cli_from(["epsilon", "send", target, "hello", "world"])
            .unwrap_or_else(|e| panic!("failed to parse target '{target}': {e}"));
        match cli.command {
            Some(Commands::Send(args)) => {
                assert_eq!(args.target, target);
                assert_eq!(args.message, vec!["hello", "world"]);
                assert!(!args.no_wait);
                assert_eq!(args.timeout_ms, crate::agent::DEFAULT_SEND_TIMEOUT_MS);
            }
            other => panic!("expected Commands::Send, got {other:?}"),
        }
    }

    // Hyphenated prose after `--`
    let dashed = parse_cli_from(["epsilon", "send", "/", "--", "check", "--all", "-v"])
        .expect("send with -- hyphenated prose");
    match dashed.command {
        Some(Commands::Send(args)) => {
            assert_eq!(args.target, "/");
            assert_eq!(args.message, vec!["check", "--all", "-v"]);
        }
        other => panic!("expected Commands::Send, got {other:?}"),
    }

    // All optional flags
    let flagged = parse_cli_from([
        "epsilon",
        "send",
        "/proj/worker",
        "--no-wait",
        "--steer",
        "--urgent",
        "--board",
        "--timeout-ms",
        "30000",
        "--expected-epoch",
        "7",
        "--delegated-by",
        "coordinator",
        "--file",
        "-",
    ])
    .expect("send with full flag set");
    match flagged.command {
        Some(Commands::Send(args)) => {
            assert_eq!(args.target, "/proj/worker");
            assert!(args.no_wait);
            assert!(args.steer);
            assert!(!args.follow_up);
            assert!(args.urgent);
            assert!(args.board);
            assert_eq!(args.timeout_ms, 30_000);
            assert_eq!(args.expected_epoch, Some(7));
            assert_eq!(args.delegated_by.as_deref(), Some("coordinator"));
            assert_eq!(args.file.as_deref(), Some("-"));
            assert!(args.message.is_empty());
        }
        other => panic!("expected Commands::Send, got {other:?}"),
    }

    // Follow-up mode
    let follow_up = parse_cli_from(["epsilon", "send", "@peer", "--follow-up", "after", "turn"])
        .expect("send --follow-up");
    match follow_up.command {
        Some(Commands::Send(args)) => {
            assert!(args.follow_up);
            assert!(!args.steer);
            assert_eq!(args.message, vec!["after", "turn"]);
        }
        other => panic!("expected Commands::Send, got {other:?}"),
    }

    // Invalid mutually exclusive or out-of-range flag combinations fail closed at parse time
    for invalid in [
        vec!["epsilon", "send", "/", "--wait", "--no-wait", "hi"],
        vec!["epsilon", "send", "/", "--steer", "--follow-up", "hi"],
        vec!["epsilon", "send", "/", "--timeout-ms", "500", "hi"],
        vec!["epsilon", "send", "/", "--timeout-ms", "700000", "hi"],
    ] {
        assert!(
            parse_cli_from(&invalid).is_err(),
            "expected clap error for {invalid:?}"
        );
    }
}

#[test]
fn parse_top_level_tree_spawn_digest_and_complete_agent_subcommands() {
    // Top-level `epsilon tree`
    let tree = parse_cli_from([
        "epsilon",
        "tree",
        "/epsilon",
        "--project",
        "epsilon",
        "--swarm",
        "sw-1",
    ])
    .expect("parse top-level tree");
    match tree.command {
        Some(Commands::Tree(args)) => {
            assert_eq!(args.target.as_deref(), Some("/epsilon"));
            assert_eq!(args.project.as_deref(), Some("epsilon"));
            assert_eq!(args.swarm.as_deref(), Some("sw-1"));
        }
        other => panic!("expected Commands::Tree, got {other:?}"),
    }

    // Top-level `epsilon spawn --parent` with new tree flags
    let spawn = parse_cli_from([
        "epsilon",
        "spawn",
        "--parent",
        "/epsilon",
        "--name",
        "maker-3",
        "--memory",
        "--privacy",
        "owner_private",
        "--ephemeral",
        "--new-board",
        "--workspace",
        "worktree",
        "--brief",
        "implement PR 3",
    ])
    .expect("parse top-level spawn --parent");
    match spawn.command {
        Some(Commands::Spawn(args)) => {
            assert_eq!(args.parent.as_deref(), Some("/epsilon"));
            assert_eq!(args.name.as_deref(), Some("maker-3"));
            assert!(args.memory);
            assert_eq!(
                args.privacy,
                Some(crate::agent::CliPrivacyBoundary::OwnerPrivate)
            );
            assert!(args.ephemeral);
            assert!(args.new_board);
            assert_eq!(args.workspace, Some(CliWorkspaceMode::Worktree));
            assert_eq!(args.brief.as_deref(), Some("implement PR 3"));
        }
        other => panic!("expected Commands::Spawn, got {other:?}"),
    }

    // Top-level `epsilon digest`
    let digest = parse_cli_from([
        "epsilon",
        "digest",
        "/epsilon",
        "--project",
        "epsilon",
        "--no-memory",
    ])
    .expect("parse top-level digest");
    match digest.command {
        Some(Commands::Digest(args)) => {
            assert_eq!(args.target.as_deref(), Some("/epsilon"));
            assert_eq!(args.project.as_deref(), Some("epsilon"));
            assert!(args.no_memory);
        }
        other => panic!("expected Commands::Digest, got {other:?}"),
    }

    // Full `epsilon agent` subcommands
    for argv in [
        vec!["epsilon", "agent", "send", "/", "hello"],
        vec!["epsilon", "agent", "digest", "/", "--no-memory"],
        vec![
            "epsilon",
            "agent",
            "kill",
            "/epsilon/maker-3",
            "--recursive",
            "--force",
            "--reason",
            "done",
        ],
        vec!["epsilon", "agent", "archive", "/epsilon/maker-3"],
        vec![
            "epsilon",
            "agent",
            "archive",
            "/epsilon/maker-3",
            "--unarchive",
        ],
        vec![
            "epsilon",
            "agent",
            "migrate",
            "/epsilon",
            "--pin",
            "node-2",
            "--expected-epoch",
            "3",
        ],
        vec!["epsilon", "agent", "model", "/", "gemini-4-pro"],
        vec!["epsilon", "agent", "branches", "/"],
        vec![
            "epsilon",
            "agent",
            "switch-branch",
            "/",
            "entry-001",
            "--summary",
            "rewind",
        ],
        vec![
            "epsilon",
            "agent",
            "compact",
            "/",
            "--keep-recent",
            "12",
            "--summary",
            "checkpoint",
            "--focus",
            "cli",
        ],
    ] {
        let parsed =
            parse_cli_from(&argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        assert!(
            matches!(parsed.command, Some(Commands::Agent(_))),
            "expected Commands::Agent for {argv:?}"
        );
    }
}

#[test]
fn top_level_and_flagship_subcommand_help_have_zero_internal_citations() {
    use clap::CommandFactory;

    let cmd = Cli::command();
    let mut help_texts = vec![(
        "top-level".to_owned(),
        cmd.clone().render_long_help().to_string(),
    )];
    for name in ["send", "tree", "spawn", "digest", "agent"] {
        let sub = cmd
            .find_subcommand(name)
            .unwrap_or_else(|| panic!("missing top-level subcommand '{name}'"));
        help_texts.push((name.to_owned(), sub.clone().render_long_help().to_string()));
    }

    for (label, text) in help_texts {
        for forbidden in ["[D", "ADR ", "PR-", "OPP-"] {
            assert!(
                !text.contains(forbidden),
                "{label} --help leaked internal citation '{forbidden}':\n{text}"
            );
        }
    }
}
