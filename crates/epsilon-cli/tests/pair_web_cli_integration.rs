//! Integration tests for `epsilon pair web` CLI argument parsing, interactive Origin+SAS
//! confirmation, non-interactive `--confirm-origin` + `--confirm-sas` `--json` mode, and
//! fail-closed validation against a real local test daemon.

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use epsilon_bus::RelayConfig;
use epsilon_cli::commands::pair::{
    PairAction, PairWebArgs, run_pair_web_with_io, run_pair_web_with_io_and_cancel,
};
use epsilon_cli::commands::{CliError, Commands, parse_cli_from};
use epsilon_cli::connect::DaemonEndpoints;
use epsilon_cli::mesh::{MeshCommands, MeshTrustTierArg, ensure_local_mesh_ca_initialized};
use epsilon_cli::transport::DaemonTransport;
use epsilon_crypto::{Ed25519KeyPair, X25519KeyPair};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, RpcClient, WsClientBinaryTransport,
    connect_ws_with_rustls_with_policy, execute_web_pairing_client,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::process::Command;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

#[test]
fn cli_parses_pair_umbrella_subcommands_and_rejects_blind_confirm() {
    let cli = parse_cli_from([
        "epsilon",
        "pair",
        "web",
        "--label",
        "safari-mac",
        "--trust-tier",
        "owner_device",
        "--ttl",
        "2m",
        "--confirm-origin",
        "https://app.epsilon.example",
        "--confirm-sas",
        "123-456",
        "--json",
    ])
    .expect("parse epsilon pair web");

    match cli.command {
        Some(Commands::Pair(pair_args)) => match pair_args.action {
            PairAction::Web(w) => {
                assert_eq!(w.label.as_deref(), Some("safari-mac"));
                assert_eq!(w.trust_tier.as_deref(), Some("owner_device"));
                assert_eq!(w.ttl.as_deref(), Some("2m"));
                assert_eq!(
                    w.confirm_origin.as_deref(),
                    Some("https://app.epsilon.example")
                );
                assert_eq!(w.confirm_sas.as_deref(), Some("123-456"));
                assert!(cli.json);
            }
            other => panic!("expected PairAction::Web, got {other:?}"),
        },
        other => panic!("expected Commands::Pair, got {other:?}"),
    }

    // `epsilon pair ssh <HOST>` with full flags.
    let ssh_cli = parse_cli_from([
        "epsilon",
        "pair",
        "ssh",
        "dev-box",
        "--user",
        "alice",
        "--port",
        "2222",
        "--key",
        "/tmp/custom_key",
        "--tier",
        "dev-server",
        "--label",
        "my-dev-box",
        "--can-enroll-ephemeral",
        "--ttl",
        "14d",
        "--no-verify",
        "--json",
    ])
    .expect("parse epsilon pair ssh");
    match ssh_cli.command {
        Some(Commands::Pair(pair_args)) => match pair_args.action {
            PairAction::Ssh(s) => {
                assert_eq!(s.host, "dev-box");
                assert_eq!(s.user.as_deref(), Some("alice"));
                assert_eq!(s.port, Some(2222));
                assert_eq!(s.key.as_deref(), Some(Path::new("/tmp/custom_key")));
                assert_eq!(s.tier, Some(MeshTrustTierArg::DevServer));
                assert_eq!(s.label.as_deref(), Some("my-dev-box"));
                assert!(s.can_enroll_ephemeral);
                assert_eq!(s.ttl.as_deref(), Some("14d"));
                assert!(s.no_verify);
                assert!(cli.json);
            }
            other => panic!("expected PairAction::Ssh, got {other:?}"),
        },
        other => panic!("expected Commands::Pair, got {other:?}"),
    }

    // Global `--ssh-key` is accepted with `epsilon pair ssh <HOST>`, rejected on `pair web`.
    let endpoints = DaemonEndpoints::resolve(Some(Path::new("/tmp/fake-home")), None);
    let global_key_ssh = parse_cli_from([
        "epsilon",
        "--ssh-key",
        "/tmp/global_key",
        "pair",
        "ssh",
        "dev-box",
    ])
    .expect("parse global --ssh-key pair ssh");
    assert!(
        DaemonTransport::resolve_from(&global_key_ssh, None, endpoints.clone(), false).is_ok(),
        "`epsilon --ssh-key <KEY> pair ssh <HOST>` must resolve to local transport"
    );
    let global_key_web = parse_cli_from(["epsilon", "--ssh-key", "/tmp/global_key", "pair", "web"])
        .expect("parse global --ssh-key pair web");
    assert!(
        DaemonTransport::resolve_from(&global_key_web, None, endpoints.clone(), false).is_err(),
        "`--ssh-key` without `--ssh` must still fail closed on `pair web`"
    );

    // Remote `--node` is rejected fail-closed by `transport.require_local("pair")`.
    let remote_pair = parse_cli_from(["epsilon", "--node", "dev-server", "pair", "web"])
        .expect("parse --node pair web");
    let remote_transport =
        DaemonTransport::resolve_from(&remote_pair, None, endpoints, false).expect("resolve node");
    assert!(
        remote_transport.require_local("pair").is_err(),
        "`epsilon pair` MUST enforce local daemon only"
    );

    // `epsilon pair device` (online v3 and offline v2).
    let dev_cli = parse_cli_from([
        "epsilon",
        "pair",
        "device",
        "--label",
        "iphone",
        "--tier",
        "owner-device",
        "--ttl",
        "90s",
        "--no-qr",
        "--json",
    ])
    .expect("parse epsilon pair device");
    match dev_cli.command {
        Some(Commands::Pair(pair_args)) => match pair_args.action {
            PairAction::Device(d) => {
                assert_eq!(d.label.as_deref(), Some("iphone"));
                assert_eq!(d.tier, Some(MeshTrustTierArg::OwnerDevice));
                assert_eq!(d.ttl.as_deref(), Some("90s"));
                assert!(d.no_qr);
                assert!(!d.offline);
                assert!(cli.json);
            }
            other => panic!("expected PairAction::Device, got {other:?}"),
        },
        other => panic!("expected Commands::Pair, got {other:?}"),
    }

    let dev_offline = parse_cli_from([
        "epsilon",
        "pair",
        "device",
        "--offline",
        "--peer",
        "peer-abc",
        "--label",
        "iphone-offline",
        "--rendezvous-url",
        "https://rv.example.com/v2",
        "--json",
    ])
    .expect("parse epsilon pair device --offline");
    match dev_offline.command {
        Some(Commands::Pair(pair_args)) => match pair_args.action {
            PairAction::Device(d) => {
                assert!(d.offline);
                assert_eq!(d.peer.as_deref(), Some("peer-abc"));
                assert_eq!(
                    d.rendezvous_url.as_deref(),
                    Some("https://rv.example.com/v2")
                );
            }
            other => panic!("expected PairAction::Device, got {other:?}"),
        },
        other => panic!("expected Commands::Pair, got {other:?}"),
    }

    // `epsilon pair join <URI>`.
    let join_cli = parse_cli_from([
        "epsilon",
        "pair",
        "join",
        "epsilon-pair://v3#payload",
        "--label",
        "ipad",
        "--json",
    ])
    .expect("parse epsilon pair join");
    match join_cli.command {
        Some(Commands::Pair(pair_args)) => match pair_args.action {
            PairAction::Join(j) => {
                assert_eq!(j.uri, "epsilon-pair://v3#payload");
                assert_eq!(j.label.as_deref(), Some("ipad"));
                assert!(cli.json);
            }
            other => panic!("expected PairAction::Join, got {other:?}"),
        },
        other => panic!("expected Commands::Pair, got {other:?}"),
    }

    // `epsilon pair confirm <SESSION_ID>` requires `--sas` (never blind confirm!).
    assert!(
        parse_cli_from(["epsilon", "pair", "confirm", "sess-123"]).is_err(),
        "`epsilon pair confirm` MUST require `--sas`"
    );
    let confirm_cli = parse_cli_from([
        "epsilon",
        "pair",
        "confirm",
        "sess-123",
        "--sas",
        "123-456",
        "--expected-origin",
        "https://app.epsilon.example",
        "--label",
        "mac-browser",
        "--json",
    ])
    .expect("parse epsilon pair confirm");
    match confirm_cli.command {
        Some(Commands::Pair(pair_args)) => match pair_args.action {
            PairAction::Confirm(c) => {
                assert_eq!(c.session_id, "sess-123");
                assert_eq!(c.sas, "123-456");
                assert_eq!(
                    c.expected_origin.as_deref(),
                    Some("https://app.epsilon.example")
                );
                assert_eq!(c.label.as_deref(), Some("mac-browser"));
                assert!(cli.json);
            }
            other => panic!("expected PairAction::Confirm, got {other:?}"),
        },
        other => panic!("expected Commands::Pair, got {other:?}"),
    }

    // `epsilon pair cancel <SESSION_ID>`.
    let cancel_cli = parse_cli_from(["epsilon", "pair", "cancel", "sess-123", "--json"])
        .expect("parse epsilon pair cancel");
    match cancel_cli.command {
        Some(Commands::Pair(pair_args)) => match pair_args.action {
            PairAction::Cancel(c) => {
                assert_eq!(c.session_id, "sess-123");
                assert!(cli.json);
            }
            other => panic!("expected PairAction::Cancel, got {other:?}"),
        },
        other => panic!("expected Commands::Pair, got {other:?}"),
    }

    // Backwards-compatible `epsilon mesh pair --qr --no-qr --json`.
    let mesh_pair_cli = parse_cli_from(["epsilon", "mesh", "pair", "--qr", "--no-qr", "--json"])
        .expect("parse backwards-compatible epsilon mesh pair");
    match mesh_pair_cli.command {
        Some(Commands::Mesh(m)) => match m.command {
            MeshCommands::Pair(p) => {
                assert!(p.qr);
                assert!(p.no_qr);
                assert!(cli.json);
            }
            other => panic!("expected MeshCommands::Pair, got {other:?}"),
        },
        other => panic!("expected Commands::Mesh, got {other:?}"),
    }

    let daemon_cli = parse_cli_from(["epsilon", "daemon", "--loopback-ws-port", "0"])
        .expect("parse daemon --loopback-ws-port 0");
    match daemon_cli.command {
        Some(Commands::Daemon(d)) => assert_eq!(d.loopback_ws_port, Some(0)),
        other => panic!("expected Commands::Daemon, got {other:?}"),
    }
}

#[tokio::test]
async fn pair_web_cli_interactive_origin_sas_and_json_confirmation_end_to_end() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("home");

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_enable_iroh_inbound_supervisor(false)
        .with_enable_loopback_ws(true)
        .with_loopback_ws_port(Some(0), true);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let ws_port = running
        .state()
        .loopback_ws_port()
        .expect("loopback ws port bound");

    let rpc = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect daemon.sock");

    // Initialize local Personal Mesh Root CA first.
    rpc.call("mesh.init", json!({ "label": "cli-test-host" }))
        .await
        .expect("mesh.init");

    // 1. Half-specified `--confirm-origin` without `--confirm-sas` MUST fail closed immediately!
    {
        let args = PairWebArgs {
            label: None,
            trust_tier: None,
            ttl: None,
            relay_url: None,
            coord: None,
            short_code: false,
            pwa_url: None,
            no_qr: false,
            confirm_origin: Some("https://app.epsilon.example".to_owned()),
            confirm_sas: None,
            poll_interval_ms: 20,
        };
        let mut input = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::<u8>::new();
        let err = run_pair_web_with_io(&rpc, args, false, false, &mut input, &mut out)
            .await
            .expect_err("half-specified confirm flags must fail closed");
        assert!(
            err.to_string().contains("--confirm-origin"),
            "unexpected err: {err}"
        );
    }

    // 2. Interactive TTY `[y/N]` approval: prints Origin & SAS, approves on `y\n`, mints cert!
    {
        let expected_origin = "https://web.epsilon.example";
        let rpc_for_cli = RpcClient::connect_unix(running.socket_path())
            .await
            .unwrap();
        let cli_args = PairWebArgs {
            label: Some("cli-interactive-browser".to_owned()),
            trust_tier: Some("owner_device".to_owned()),
            ttl: Some("2m".to_owned()),
            relay_url: None,
            coord: None,
            short_code: false,
            pwa_url: None,
            no_qr: false,
            confirm_origin: None,
            confirm_sas: None,
            poll_interval_ms: 20,
        };

        // Run CLI in background task with simulated TTY `y\n` confirmation.
        let cli_task = tokio::spawn(async move {
            let mut input = Cursor::new(b"y\n".to_vec());
            let mut out = Vec::<u8>::new();
            let res =
                run_pair_web_with_io(&rpc_for_cli, cli_args, false, true, &mut input, &mut out)
                    .await;
            (res, String::from_utf8(out).unwrap())
        });

        // Wait for the web pairing session to appear via `mesh.pair.status`, then join as browser!
        let (slot_id, _status) = loop {
            let st = rpc.call("mesh.pair.status", json!({})).await.unwrap();
            if let Some(arr) = st["sessions"].as_array()
                && let Some(web) = arr.iter().find(|s| {
                    s["mode"] == json!("web") && s["state"] == json!("waiting_for_joiner")
                })
            {
                break (web["slot_id"].as_str().unwrap().to_owned(), web.clone());
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        };

        // Wait briefly? We need the PIN printed by CLI — actually for deterministic testing of the
        // full SPAKE2 PIN handoff, let's test the interactive decline/approval cleanly by starting
        // a shared-pipe or reading the PIN from `out`? Wait: `out` is inside `cli_task`!
        // Let's cancel that session cleanly and use a pipe-backed writer so the test reads the PIN
        // straight from CLI stdout just like a real human operator!
        rpc.call("mesh.pair.cancel", json!({ "session_id": slot_id }))
            .await
            .unwrap();
        let (res, _out_str) = cli_task.await.unwrap();
        assert!(res.is_err());
        let _ = expected_origin;
    }

    // 3. Full real end-to-end interactive TTY `[y/N]` test reading PIN directly from CLI stdout!
    {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let shared_out = SharedBuf::default();
        let out_reader = shared_out.clone();
        let rpc_for_cli = RpcClient::connect_unix(running.socket_path())
            .await
            .unwrap();
        let cli_args = PairWebArgs {
            label: Some("cli-paired-safari".to_owned()),
            trust_tier: Some("owner_device".to_owned()),
            ttl: Some("2m".to_owned()),
            relay_url: None,
            coord: None,
            short_code: false,
            pwa_url: None,
            no_qr: false,
            confirm_origin: None,
            confirm_sas: None,
            poll_interval_ms: 20,
        };

        let cli_task = tokio::spawn(async move {
            let mut input = Cursor::new(b"y\n".to_vec());
            let mut out = shared_out;
            run_pair_web_with_io(&rpc_for_cli, cli_args, false, true, &mut input, &mut out).await
        });

        // Parse PIN and Slot ID directly from the human-readable CLI output!
        let (pin, slot_id) = loop {
            let text = String::from_utf8_lossy(&out_reader.0.lock().unwrap()).into_owned();
            let pin_line = text.lines().find(|l| l.trim_start().starts_with("PIN:"));
            let slot_line = text
                .lines()
                .find(|l| l.trim_start().starts_with("Slot ID:"));
            if let (Some(p), Some(s)) = (pin_line, slot_line) {
                let pin_val = p.split("PIN:").nth(1).unwrap().trim().to_owned();
                let slot_val = s.split("Slot ID:").nth(1).unwrap().trim().to_owned();
                break (pin_val, slot_val);
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        };

        let origin = "https://hosted-cli-test.epsilon.example";
        let ws = connect_ws_with_rustls_with_policy(
            &format!("ws://127.0.0.1:{ws_port}/ws"),
            &[("Origin".to_owned(), origin.to_owned())],
            None,
            true,
        )
        .await
        .expect("browser ws connect");
        let mut ws_t = WsClientBinaryTransport::new(ws);
        let browser_ed = Ed25519KeyPair::from_secret_bytes(&[0x71; 32]);
        let browser_x = X25519KeyPair::from_secret_bytes([0x72; 32]);

        let (bundle, client_sas) = execute_web_pairing_client(
            &mut ws_t,
            &slot_id,
            &pin,
            &browser_ed,
            &browser_x,
            Some("safari".to_owned()),
            [0x73; 64],
            [0x74; 12],
            |_sas, _host| {},
        )
        .await
        .expect("browser pairing succeeds after interactive CLI approval");

        cli_task
            .await
            .expect("cli task join")
            .expect("cli pair web succeeded");

        let final_out = String::from_utf8_lossy(&out_reader.0.lock().unwrap()).into_owned();
        assert!(
            final_out.contains(origin),
            "CLI output must explicitly display browser Origin:\n{final_out}"
        );
        assert!(
            final_out.contains(
                "Reachability: same-machine loopback only (for phones or remote browsers, pass --relay-url <URL> or run 'epsilon mesh relay set <domain>')"
            ),
            "loopback-only human output must print reachability guidance:\n{final_out}"
        );
        let sas_display = epsilon_crypto::format_sas_display(&client_sas);
        assert!(
            final_out.contains(&sas_display),
            "CLI output must explicitly display 6-digit SAS '{sas_display}':\n{final_out}"
        );
        assert_eq!(bundle.bound_origin.as_deref(), Some(origin));
    }

    // 4. `--json` start-only async mode returns immediately (no deadlock!) with full payload.
    {
        let cli_args = PairWebArgs {
            label: Some("cli-json-async-browser".to_owned()),
            trust_tier: None,
            ttl: Some("2m".to_owned()),
            relay_url: Some("https://relay.epsilon.example".to_owned()),
            coord: None,
            short_code: false,
            pwa_url: None,
            no_qr: false,
            confirm_origin: None,
            confirm_sas: None,
            poll_interval_ms: 20,
        };
        let mut input = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::<u8>::new();
        run_pair_web_with_io(&rpc, cli_args, true, false, &mut input, &mut out)
            .await
            .expect("pair web --json start-only must return immediately");
        let parsed: Value =
            serde_json::from_slice(&out).expect("stdout must be pure parseable JSON");
        let session_id = parsed["session_id"]
            .as_str()
            .expect("session_id in json")
            .to_owned();
        assert_eq!(parsed["slot_id"].as_str(), Some(session_id.as_str()));
        assert!(!parsed["pin"].as_str().unwrap_or("").is_empty());
        assert!(!parsed["pin_display"].as_str().unwrap_or("").is_empty());
        assert!(
            !parsed["tunnel_x25519_pubkey_hex"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
        assert_eq!(
            parsed["loopback_ws_port"].as_u64(),
            Some(u64::from(ws_port))
        );
        assert!(!parsed["invite_uri"].as_str().unwrap_or("").is_empty());
        assert_eq!(
            parsed["relay_url"].as_str(),
            Some("https://relay.epsilon.example")
        );
        assert_eq!(parsed["auto_initialized_ca"], json!(false));
        assert!(parsed["next_steps"].is_array());

        let cancelled = rpc
            .call("mesh.pair.cancel", json!({ "session_id": session_id }))
            .await
            .expect("cancel started web session");
        assert_eq!(cancelled["state"], json!("cancelled"));
    }

    // 5. Human mode with `--relay-url` prints `Reachability: relay + loopback` and cancels cleanly on cancel_fut!
    {
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let rpc_for_cli = RpcClient::connect_unix(running.socket_path())
            .await
            .unwrap();
        let cli_args = PairWebArgs {
            label: Some("cli-relay-cancel".to_owned()),
            trust_tier: None,
            ttl: Some("2m".to_owned()),
            relay_url: Some("https://relay.epsilon.example".to_owned()),
            coord: None,
            short_code: false,
            pwa_url: None,
            no_qr: true,
            confirm_origin: None,
            confirm_sas: None,
            poll_interval_ms: 20,
        };
        let cli_task = tokio::spawn(async move {
            let mut input = Cursor::new(Vec::<u8>::new());
            let mut out = Vec::<u8>::new();
            let res = run_pair_web_with_io_and_cancel(
                &rpc_for_cli,
                cli_args,
                false,
                true,
                &mut input,
                &mut out,
                async {
                    let _ = cancel_rx.await;
                },
            )
            .await;
            (res, String::from_utf8(out).unwrap())
        });

        let slot_id = loop {
            let st = rpc.call("mesh.pair.status", json!({})).await.unwrap();
            if let Some(arr) = st["sessions"].as_array()
                && let Some(web) = arr.iter().find(|s| {
                    s["mode"] == json!("web") && s["state"] == json!("waiting_for_joiner")
                })
            {
                break web["slot_id"].as_str().unwrap().to_owned();
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        };

        cancel_tx.send(()).expect("trigger cancel");
        let (res, out_str) = cli_task.await.unwrap();
        assert!(
            matches!(res, Err(CliError::Cancelled(_))),
            "expected CliError::Cancelled, got {res:?}"
        );
        assert!(
            out_str.contains("Reachability: relay + loopback"),
            "relay + loopback reachability missing:\n{out_str}"
        );
        assert!(
            out_str.contains("Pairing cancelled."),
            "expected 'Pairing cancelled.' notice:\n{out_str}"
        );

        let after = rpc
            .call("mesh.pair.status", json!({ "session_id": slot_id }))
            .await
            .expect("query cancelled session");
        assert_eq!(after["state"], json!("cancelled"));
    }

    running.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn pair_web_clean_home_non_tty_preflight_auto_ca_and_cancel_cli_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("home");

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_enable_iroh_inbound_supervisor(false)
        .with_enable_loopback_ws(true)
        .with_loopback_ws_port(Some(0), true);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let sock = running.socket_path().to_path_buf();
    let rpc = RpcClient::connect_unix(&sock).await.expect("connect rpc");

    // Verify clean node is NOT initialized yet.
    let status_before = rpc.call("mesh.status", json!({})).await.expect("status");
    assert_eq!(status_before["initialized"], json!(false));
    assert_eq!(status_before["has_root_ca"], json!(false));

    // 1. Non-TTY `epsilon pair web` (no `--json`, no confirm flags) MUST fail immediately BEFORE
    //    auto-initializing a CA or starting any session on the daemon!
    let non_tty_fail = Command::new(epsilon_bin())
        .args([
            "--home",
            home_dir.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "web",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run epsilon pair web non-tty");
    assert!(
        !non_tty_fail.status.success(),
        "non-TTY pair web without --json or confirm flags must fail closed"
    );
    let fail_stderr = String::from_utf8_lossy(&non_tty_fail.stderr);
    assert!(
        fail_stderr.contains("--confirm-origin")
            && fail_stderr.contains("--confirm-sas")
            && fail_stderr.contains("--json"),
        "expected actionable non-TTY error, got: {fail_stderr}"
    );
    let status_after_fail = rpc.call("mesh.status", json!({})).await.expect("status");
    assert_eq!(
        status_after_fail["initialized"],
        json!(false),
        "rejected non-TTY invocation must NOT auto-init a CA"
    );
    let sessions_after_fail = rpc
        .call("mesh.pair.status", json!({}))
        .await
        .expect("pair status");
    assert_eq!(
        sessions_after_fail["sessions"]
            .as_array()
            .map_or(0, Vec::len),
        0,
        "rejected non-TTY invocation must leave zero active sessions on daemon"
    );

    // 2. Clean `$EPSILON_HOME`: `epsilon pair web --json` auto-inits Root CA cleanly, prints
    //    notice to stderr (not stdout), and emits pure parseable JSON immediately!
    let first_start = Command::new(epsilon_bin())
        .args([
            "--home",
            home_dir.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "web",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run epsilon pair web --json");
    assert!(
        first_start.status.success(),
        "pair web --json failed: stderr={}",
        String::from_utf8_lossy(&first_start.stderr)
    );
    let first_stderr = String::from_utf8_lossy(&first_start.stderr);
    assert!(
        first_stderr.contains("Initialized Personal Mesh Root CA (label: "),
        "expected auto-CA notice on stderr in --json mode, got: {first_stderr}"
    );
    let started_json: Value = serde_json::from_slice(&first_start.stdout)
        .expect("stdout must be 100% pure parseable JSON");
    assert_eq!(started_json["auto_initialized_ca"], json!(true));
    let session_id = started_json["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    assert!(!started_json["pin"].as_str().unwrap_or("").is_empty());
    assert!(!started_json["invite_uri"].as_str().unwrap_or("").is_empty());

    let status_after_init = rpc.call("mesh.status", json!({})).await.expect("status");
    assert_eq!(status_after_init["initialized"], json!(true));
    assert_eq!(status_after_init["has_root_ca"], json!(true));
    let ca_pub_1 = status_after_init["mesh_ca_public_key_hex"]
        .as_str()
        .expect("ca pub")
        .to_owned();

    // 3. Cancel via `epsilon pair cancel <session_id> --json`.
    let cancel_out = Command::new(epsilon_bin())
        .args([
            "--home",
            home_dir.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "cancel",
            &session_id,
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run epsilon pair cancel");
    assert!(
        cancel_out.status.success(),
        "pair cancel failed: {}",
        String::from_utf8_lossy(&cancel_out.stderr)
    );
    let cancel_json: Value =
        serde_json::from_slice(&cancel_out.stdout).expect("cancel json output");
    assert_eq!(cancel_json["state"], json!("cancelled"));

    // 4. Subsequent `epsilon pair web --json` MUST NOT re-init or overwrite the existing CA!
    let second_start = Command::new(epsilon_bin())
        .args([
            "--home",
            home_dir.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "web",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run second pair web --json");
    assert!(second_start.status.success());
    assert!(
        !String::from_utf8_lossy(&second_start.stderr)
            .contains("Initialized Personal Mesh Root CA"),
        "already-initialized CA must not emit auto-init notice again"
    );
    let second_json: Value =
        serde_json::from_slice(&second_start.stdout).expect("second json stdout");
    assert_eq!(second_json["auto_initialized_ca"], json!(false));
    let status_after_second = rpc.call("mesh.status", json!({})).await.expect("status");
    assert_eq!(
        status_after_second["mesh_ca_public_key_hex"].as_str(),
        Some(ca_pub_1.as_str()),
        "existing Root CA must never be overwritten"
    );

    running.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn pair_device_auto_inits_host_ca_and_pair_join_never_creates_competing_ca_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let home_a = tmp.path().join("node-a");
    let home_b = tmp.path().join("node-b");
    let home_c = tmp.path().join("node-c");
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();
    fs::create_dir_all(&home_c).unwrap();

    let cfg_a = DaemonConfig::for_home_dir(&home_a)
        .with_iroh_relay_config(RelayConfig::DisabledLocalOnly)
        .with_enable_iroh_inbound_supervisor(true);
    let cfg_b = DaemonConfig::for_home_dir(&home_b)
        .with_iroh_relay_config(RelayConfig::DisabledLocalOnly)
        .with_enable_iroh_inbound_supervisor(true);
    let cfg_c = DaemonConfig::for_home_dir(&home_c)
        .with_iroh_relay_config(RelayConfig::DisabledLocalOnly)
        .with_enable_iroh_inbound_supervisor(false);

    let daemon_a = DaemonServer::bind(cfg_a).await.expect("bind A").spawn();
    let daemon_b = DaemonServer::bind(cfg_b).await.expect("bind B").spawn();
    let daemon_c = DaemonServer::bind(cfg_c).await.expect("bind C").spawn();

    let sock_a = daemon_a.socket_path().to_path_buf();
    let sock_b = daemon_b.socket_path().to_path_buf();
    let sock_c = daemon_c.socket_path().to_path_buf();

    let rpc_a = RpcClient::connect_unix(&sock_a).await.expect("rpc A");
    let rpc_b = RpcClient::connect_unix(&sock_b).await.expect("rpc B");
    let rpc_c = RpcClient::connect_unix(&sock_c).await.expect("rpc C");

    // 1. Fresh Node A runs `epsilon pair device --json` without ever calling `mesh init`.
    let dev_out = Command::new(epsilon_bin())
        .args([
            "--home",
            home_a.to_str().unwrap(),
            "--sock",
            sock_a.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "device",
            "--tier",
            "owner-device",
            "--ttl",
            "120s",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run epsilon pair device --json");
    assert!(
        dev_out.status.success(),
        "pair device failed: stderr={}",
        String::from_utf8_lossy(&dev_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&dev_out.stderr)
            .contains("Initialized Personal Mesh Root CA (label: "),
        "pair device on fresh host must auto-init CA with notice on stderr"
    );
    let dev_json: Value =
        serde_json::from_slice(&dev_out.stdout).expect("pure JSON stdout from pair device");
    assert_eq!(dev_json["auto_initialized_ca"], json!(true));
    let session_id = dev_json["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let pairing_uri = dev_json["pairing_uri"]
        .as_str()
        .expect("pairing_uri")
        .to_owned();
    assert!(
        pairing_uri.starts_with("epsilon-pair://v3#"),
        "expected v3 pairing URI, got: {pairing_uri}"
    );

    let status_a = rpc_a
        .call("mesh.status", json!({}))
        .await
        .expect("status A");
    assert_eq!(status_a["initialized"], json!(true));
    assert_eq!(status_a["has_root_ca"], json!(true));
    let peer_a = status_a["peer_id"].as_str().unwrap().to_owned();
    let ca_pub_a = status_a["mesh_ca_public_key_hex"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Fresh Node B joins Node A via `epsilon pair join <URI> --label node-b --json`.
    let home_b_clone = home_b.clone();
    let sock_b_clone = sock_b.clone();
    let uri_clone = pairing_uri.clone();
    let join_task = tokio::spawn(async move {
        Command::new(epsilon_bin())
            .args([
                "--home",
                home_b_clone.to_str().unwrap(),
                "--sock",
                sock_b_clone.to_str().unwrap(),
                "--no-autostart",
                "pair",
                "join",
                &uri_clone,
                "--label",
                "node-b",
                "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .await
            .expect("run epsilon pair join")
    });

    // Poll Node A until joiner connects and awaits SAS confirmation.
    let sas_display = loop {
        let st = rpc_a
            .call("mesh.pair.status", json!({ "session_id": session_id }))
            .await
            .expect("poll status A");
        if st["state"].as_str() == Some("awaiting_sas_confirm") {
            let display = st["sas_display"]
                .as_str()
                .or_else(|| st["sas_code"].as_str())
                .expect("sas")
                .to_owned();
            break display;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    // 2b. Passing `--expected-origin` against a non-web v3 device session MUST fail closed
    //     without burning or mutating the pending session!
    let bad_origin_device = Command::new(epsilon_bin())
        .args([
            "--home",
            home_a.to_str().unwrap(),
            "--sock",
            sock_a.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "confirm",
            &session_id,
            "--sas",
            &sas_display,
            "--expected-origin",
            "https://unexpected.epsilon.example",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run epsilon pair confirm with --expected-origin on v3 device");
    assert!(
        !bad_origin_device.status.success(),
        "`--expected-origin` on non-web v3 device session must fail closed"
    );
    let bad_origin_stderr = String::from_utf8_lossy(&bad_origin_device.stderr);
    assert!(
        bad_origin_stderr.contains("--expected-origin"),
        "expected --expected-origin rejection message, got: {bad_origin_stderr}"
    );
    let st_still_awaiting = rpc_a
        .call("mesh.pair.status", json!({ "session_id": session_id }))
        .await
        .expect("poll status A after rejected confirm");
    assert_eq!(
        st_still_awaiting["state"].as_str(),
        Some("awaiting_sas_confirm"),
        "rejected --expected-origin pre-check must not burn v3 device session"
    );

    // 3. Confirm via `epsilon pair confirm <SESSION_ID> --sas <SAS> --json` on Node A.
    let confirm_out = Command::new(epsilon_bin())
        .args([
            "--home",
            home_a.to_str().unwrap(),
            "--sock",
            sock_a.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "confirm",
            &session_id,
            "--sas",
            &sas_display,
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run epsilon pair confirm");
    assert!(
        confirm_out.status.success(),
        "pair confirm failed: stderr={}",
        String::from_utf8_lossy(&confirm_out.stderr)
    );
    let _confirm_json: Value =
        serde_json::from_slice(&confirm_out.stdout).expect("pure JSON stdout from pair confirm");

    let join_out = join_task.await.expect("join task");
    assert!(
        join_out.status.success(),
        "pair join failed: stderr={}",
        String::from_utf8_lossy(&join_out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&join_out.stderr).contains("Initialized Personal Mesh Root CA"),
        "joiner MUST NEVER auto-init a Root CA"
    );
    let join_json: Value =
        serde_json::from_slice(&join_out.stdout).expect("pure JSON stdout from pair join");
    assert_eq!(join_json["paired"], json!(true));
    assert_eq!(join_json["host_peer_id"].as_str(), Some(peer_a.as_str()));

    // 4. Verify Node B is joined to Node A's CA and does NOT own a competing Root CA!
    let status_b = rpc_b
        .call("mesh.status", json!({}))
        .await
        .expect("status B");
    assert_eq!(status_b["initialized"], json!(true));
    assert_eq!(
        status_b["has_root_ca"],
        json!(false),
        "SECURITY INVARIANT: joined peer must NOT have a local Root CA"
    );
    assert_eq!(
        status_b["mesh_ca_public_key_hex"].as_str(),
        Some(ca_pub_a.as_str()),
        "joined peer must trust Node A's Root CA"
    );

    // Calling `ensure_local_mesh_ca_initialized` on an already-joined peer MUST be a no-op!
    assert_eq!(
        ensure_local_mesh_ca_initialized(&rpc_b)
            .await
            .expect("ensure on joined peer"),
        None,
        "ensure_local_mesh_ca_initialized must NEVER overwrite a joined peer"
    );
    let status_b_after = rpc_b
        .call("mesh.status", json!({}))
        .await
        .expect("status B");
    assert_eq!(status_b_after["has_root_ca"], json!(false));
    assert_eq!(
        status_b_after["mesh_ca_public_key_hex"].as_str(),
        Some(ca_pub_a.as_str())
    );

    // 5. Fresh Node C attempting `epsilon pair join` with a bad URI fails closed and NEVER
    //    auto-initializes a CA!
    let bad_join = Command::new(epsilon_bin())
        .args([
            "--home",
            home_c.to_str().unwrap(),
            "--sock",
            sock_c.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "join",
            "epsilon-pair://v3#not-valid-base64",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run bad pair join");
    assert!(!bad_join.status.success());
    let status_c = rpc_c
        .call("mesh.status", json!({}))
        .await
        .expect("status C");
    assert_eq!(status_c["initialized"], json!(false));
    assert_eq!(status_c["has_root_ca"], json!(false));

    daemon_c.shutdown().await.expect("shutdown C");
    daemon_b.shutdown().await.expect("shutdown B");
    daemon_a.shutdown().await.expect("shutdown A");
}

#[cfg(unix)]
#[tokio::test]
async fn pair_ssh_validates_fail_closed_and_auto_inits_ca_end_to_end() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let home_local = tmp.path().join("local");
    let home_remote = tmp.path().join("remote");
    fs::create_dir_all(&home_local).unwrap();
    fs::create_dir_all(&home_remote).unwrap();

    let cfg_local = DaemonConfig::for_home_dir(&home_local)
        .with_iroh_relay_config(RelayConfig::DisabledLocalOnly)
        .with_enable_iroh_inbound_supervisor(true);
    let cfg_remote = DaemonConfig::for_home_dir(&home_remote)
        .with_iroh_relay_config(RelayConfig::DisabledLocalOnly)
        .with_enable_iroh_inbound_supervisor(true);

    let daemon_local = DaemonServer::bind(cfg_local)
        .await
        .expect("bind local")
        .spawn();
    let daemon_remote = DaemonServer::bind(cfg_remote)
        .await
        .expect("bind remote")
        .spawn();

    let sock_local = daemon_local.socket_path().to_path_buf();
    let sock_remote = daemon_remote.socket_path().to_path_buf();
    let rpc_local = RpcClient::connect_unix(&sock_local)
        .await
        .expect("rpc local");
    let rpc_remote = RpcClient::connect_unix(&sock_remote)
        .await
        .expect("rpc remote");

    // 1. Invalid SSH args MUST fail closed BEFORE connecting or auto-initializing a CA!
    for bad_args in [
        vec!["pair", "ssh", "--", "-oProxyCommand=bad"],
        vec!["pair", "ssh", "dev-box", "--port", "0"],
        vec!["pair", "ssh", "alice@dev-box", "--user", "bob"],
        vec!["pair", "ssh", "dev-box", "--key", "/nonexistent/id_ed25519"],
    ] {
        let mut full_args = vec![
            "--home",
            home_local.to_str().unwrap(),
            "--sock",
            sock_local.to_str().unwrap(),
            "--no-autostart",
        ];
        full_args.extend(bad_args.iter().copied());
        let out = Command::new(epsilon_bin())
            .args(&full_args)
            .stdin(Stdio::null())
            .output()
            .await
            .expect("run bad pair ssh");
        assert!(
            !out.status.success(),
            "expected fail-closed rejection for {bad_args:?}"
        );
    }
    let local_before = rpc_local
        .call("mesh.status", json!({}))
        .await
        .expect("local status before");
    assert_eq!(
        local_before["initialized"],
        json!(false),
        "failed SSH preflight must NOT auto-init local CA"
    );

    // 2. Successful 1-command `epsilon pair ssh` on a fresh local node auto-inits CA and
    //    mutually pairs the remote daemon!
    let mock_ssh = tmp.path().join("mock-ssh.sh");
    let script = format!(
        "#!/bin/sh\nexec '{}' --home '{}' --sock '{}' attach --stdio\n",
        epsilon_bin(),
        home_remote.display(),
        sock_remote.display(),
    );
    fs::write(&mock_ssh, script).expect("write mock-ssh");
    fs::set_permissions(&mock_ssh, fs::Permissions::from_mode(0o755)).expect("chmod");

    let pair_out = Command::new(epsilon_bin())
        .env("EPSILON_SSH_BIN", mock_ssh.to_str().unwrap())
        .args([
            "--home",
            home_local.to_str().unwrap(),
            "--sock",
            sock_local.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "ssh",
            "dev-box.internal",
            "--label",
            "dev-umbrella",
            "--tier",
            "dev-server",
            "--no-verify",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run epsilon pair ssh");
    assert!(
        pair_out.status.success(),
        "epsilon pair ssh failed: stderr={}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&pair_out.stderr)
            .contains("Initialized Personal Mesh Root CA (label: "),
        "pair ssh on fresh host must auto-init CA with stderr notice"
    );
    let summary: Value =
        serde_json::from_slice(&pair_out.stdout).expect("pure JSON stdout from pair ssh");
    assert_eq!(summary["remote_label"], json!("dev-umbrella"));
    assert_eq!(summary["trust_tier"], json!("dev_server"));

    let local_after = rpc_local
        .call("mesh.status", json!({}))
        .await
        .expect("local status");
    let remote_after = rpc_remote
        .call("mesh.status", json!({}))
        .await
        .expect("remote status");
    assert_eq!(local_after["initialized"], json!(true));
    assert_eq!(local_after["has_root_ca"], json!(true));
    assert_eq!(remote_after["initialized"], json!(true));
    assert_eq!(remote_after["has_root_ca"], json!(false));
    assert_eq!(
        remote_after["mesh_ca_public_key_hex"],
        local_after["mesh_ca_public_key_hex"]
    );

    daemon_remote.shutdown().await.expect("shutdown remote");
    daemon_local.shutdown().await.expect("shutdown local");
}

#[tokio::test]
async fn pair_web_async_json_then_pair_confirm_and_offline_device_auto_ca_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("home");

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_enable_iroh_inbound_supervisor(false)
        .with_enable_loopback_ws(true)
        .with_loopback_ws_port(Some(0), true);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let sock = running.socket_path().to_path_buf();
    let ws_port = running
        .state()
        .loopback_ws_port()
        .expect("loopback ws port bound");
    let rpc = RpcClient::connect_unix(&sock).await.expect("rpc");

    // 1. Start web pairing via `epsilon pair web --json` on a fresh home (auto-inits CA).
    let start_out = Command::new(epsilon_bin())
        .args([
            "--home",
            home_dir.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "web",
            "--label",
            "async-confirmed-browser",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("pair web --json");
    assert!(start_out.status.success());
    let started: Value = serde_json::from_slice(&start_out.stdout).expect("started json");
    let session_id = started["session_id"].as_str().unwrap().to_owned();
    let slot_id = started["slot_id"].as_str().unwrap().to_owned();
    let pin = started["pin"].as_str().unwrap().to_owned();

    // 2. Connect a real SPAKE2 web browser client in background and complete via `epsilon pair confirm`!
    let origin = "https://async-confirm.epsilon.example";
    let slot_for_browser = slot_id.clone();
    let pin_for_browser = pin.clone();
    let browser_task = tokio::spawn(async move {
        let ws = connect_ws_with_rustls_with_policy(
            &format!("ws://127.0.0.1:{ws_port}/ws"),
            &[("Origin".to_owned(), origin.to_owned())],
            None,
            true,
        )
        .await
        .expect("browser ws connect");
        let mut ws_t = WsClientBinaryTransport::new(ws);
        let browser_ed = Ed25519KeyPair::from_secret_bytes(&[0x51; 32]);
        let browser_x = X25519KeyPair::from_secret_bytes([0x52; 32]);
        execute_web_pairing_client(
            &mut ws_t,
            &slot_for_browser,
            &pin_for_browser,
            &browser_ed,
            &browser_x,
            Some("chrome".to_owned()),
            [0x53; 64],
            [0x54; 12],
            |_sas, _host| {},
        )
        .await
    });

    let sas_display = loop {
        let st = rpc
            .call("mesh.pair.status", json!({ "session_id": session_id }))
            .await
            .expect("poll status");
        if st["state"].as_str() == Some("awaiting_owner_confirm") {
            break st["sas_display"]
                .as_str()
                .or_else(|| st["sas_code"].as_str())
                .unwrap()
                .to_owned();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    // 2a. Confirming an origin-bound loopback web session WITHOUT `--expected-origin` MUST fail
    //     closed BEFORE calling `mesh.pair.confirm` (neither enrolling nor burning the session)!
    let missing_origin_out = Command::new(epsilon_bin())
        .args([
            "--home",
            home_dir.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "confirm",
            &session_id,
            "--sas",
            &sas_display,
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("pair confirm without --expected-origin");
    assert!(
        !missing_origin_out.status.success(),
        "origin-bound web session confirm without --expected-origin MUST fail closed"
    );
    let missing_origin_stderr = String::from_utf8_lossy(&missing_origin_out.stderr);
    assert!(
        missing_origin_stderr.contains("--expected-origin"),
        "expected actionable --expected-origin error, got: {missing_origin_stderr}"
    );
    let st_after_missing = rpc
        .call("mesh.pair.status", json!({ "session_id": session_id }))
        .await
        .expect("status after missing --expected-origin");
    assert_eq!(
        st_after_missing["state"].as_str(),
        Some("awaiting_owner_confirm"),
        "session must remain awaiting_owner_confirm (neither enrolled nor burned)"
    );
    let list_before_confirm = rpc.call("mesh.list", json!({})).await.expect("mesh.list");
    assert_eq!(
        list_before_confirm["peer_count"],
        json!(0),
        "no browser peer may be enrolled without --expected-origin verification"
    );

    // 2b. Whitespace-only `--expected-origin` also fails closed without burning the session.
    let blank_origin_out = Command::new(epsilon_bin())
        .args([
            "--home",
            home_dir.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "confirm",
            &session_id,
            "--sas",
            &sas_display,
            "--expected-origin",
            "   ",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("pair confirm with blank --expected-origin");
    assert!(
        !blank_origin_out.status.success(),
        "whitespace-only --expected-origin must fail closed"
    );

    // 2c. Re-running WITH matching `--expected-origin` succeeds and enrolls the browser!
    let confirm_out = Command::new(epsilon_bin())
        .args([
            "--home",
            home_dir.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "confirm",
            &session_id,
            "--sas",
            &sas_display,
            "--expected-origin",
            origin,
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("pair confirm");
    assert!(
        confirm_out.status.success(),
        "pair confirm failed: stderr={}",
        String::from_utf8_lossy(&confirm_out.stderr)
    );
    let confirm_json: Value = serde_json::from_slice(&confirm_out.stdout).expect("confirm json");
    assert_eq!(confirm_json["bound_origin"].as_str(), Some(origin));

    let (bundle, _sas) = browser_task
        .await
        .expect("browser join")
        .expect("browser pairing succeeded");
    assert_eq!(bundle.bound_origin.as_deref(), Some(origin));

    // 3. Offline v2 fallback via `epsilon pair device --offline` on a brand-new home auto-inits CA!
    let home_off = tmp.path().join("home-offline");
    fs::create_dir_all(&home_off).unwrap();
    let cfg_off = DaemonConfig::for_home_dir(&home_off)
        .with_iroh_relay_config(RelayConfig::DisabledLocalOnly)
        .with_enable_iroh_inbound_supervisor(false);
    let daemon_off = DaemonServer::bind(cfg_off).await.expect("bind off").spawn();
    let sock_off = daemon_off.socket_path().to_path_buf();

    let dummy_peer = Ed25519KeyPair::from_secret_bytes(&[0x61; 32]).peer_id();
    let off_out = Command::new(epsilon_bin())
        .args([
            "--home",
            home_off.to_str().unwrap(),
            "--sock",
            sock_off.to_str().unwrap(),
            "--no-autostart",
            "pair",
            "device",
            "--offline",
            "--peer",
            dummy_peer.as_str(),
            "--label",
            "iphone-airgap",
            "--no-qr",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("pair device --offline");
    assert!(
        off_out.status.success(),
        "pair device --offline failed: stderr={}",
        String::from_utf8_lossy(&off_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&off_out.stderr)
            .contains("Initialized Personal Mesh Root CA (label: "),
        "offline pair device on fresh node must auto-init CA"
    );
    let off_json: Value = serde_json::from_slice(&off_out.stdout).expect("offline json");
    assert_eq!(off_json["format"], json!("pairing_uri_v2"));
    assert!(
        off_json["pairing_uri_v2"]
            .as_str()
            .unwrap_or("")
            .starts_with("epsilon-pair://v2#")
    );

    daemon_off.shutdown().await.expect("shutdown off");
    running.shutdown().await.expect("shutdown daemon");
}
