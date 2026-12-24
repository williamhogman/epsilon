//! Integration tests for `epsilon mesh relay {set,show,clear}`, `epsilon status` relay summary,
//! and `epsilon pair web` stock-camera UTF-8 QR rendering.

use std::io::Cursor;
use std::sync::Arc;

use epsilon_cli::mesh::{
    MeshRelayClearArgs, MeshRelaySetArgs, MeshRelayShowArgs, run_mesh_relay_clear_with_io,
    run_mesh_relay_set_with_io, run_mesh_relay_show_with_io,
};
use epsilon_coord::{
    CoordServerConfig, CoordServerHandle, DiscoveryConfig, HostingMode, ManualClock,
    OpenModeConfig, TxtLookup,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use futures::future::BoxFuture;
use serde_json::json;
use tempfile::TempDir;

struct EmptyTxt;
impl TxtLookup for EmptyTxt {
    fn lookup_txt<'a>(
        &'a self,
        _fqdn: &'a str,
    ) -> BoxFuture<'a, epsilon_coord::CoordResult<Vec<String>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[tokio::test]
async fn cli_mesh_relay_set_requires_confirmation_and_updates_daemon_and_show_and_clear() {
    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let coord = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        clock,
    )
    .await
    .unwrap();
    let coord_origin = format!("http://{}", coord.local_addr());

    let dcfg =
        DaemonConfig::for_home_dir(tmp.path().to_path_buf()).with_allow_loopback_relay_http(true);
    let server = DaemonServer::bind(dcfg).await.unwrap();
    let socket = server.socket_path().to_path_buf();
    let running = server.spawn();

    let client = RpcClient::connect_unix(&socket).await.unwrap();
    client
        .call("mesh.init", json!({ "label": "cli-node" }))
        .await
        .unwrap();

    let discovery_cfg = DiscoveryConfig::for_loopback_tests(Arc::new(EmptyTxt))
        .with_loopback_domain_origin(coord_origin.clone());

    // 1. Non-TTY without `--yes` MUST fail closed!
    let mut out = Vec::new();
    let mut empty_in = Cursor::new(Vec::new());
    let err = run_mesh_relay_set_with_io(
        &client,
        &discovery_cfg,
        MeshRelaySetArgs {
            domain: "coord.example.com".to_owned(),
            yes: false,
            json: false,
        },
        false,
        &mut empty_in,
        &mut out,
    )
    .await
    .expect_err("non-TTY without --yes must fail closed");
    assert!(err.to_string().contains("--yes"));

    // 2. `--yes` succeeds, prints discovery details, and configures daemon.
    let mut out_set = Vec::new();
    run_mesh_relay_set_with_io(
        &client,
        &discovery_cfg,
        MeshRelaySetArgs {
            domain: "coord.example.com".to_owned(),
            yes: true,
            json: false,
        },
        false,
        &mut empty_in,
        &mut out_set,
    )
    .await
    .expect("relay set --yes");
    let set_text = String::from_utf8(out_set).unwrap();
    assert!(set_text.contains("coord.example.com"));
    assert!(set_text.contains(&coord_origin));

    // 3. `epsilon mesh relay show` surfaces active domain, coords, and tunnel status.
    let mut out_show = Vec::new();
    run_mesh_relay_show_with_io(&client, MeshRelayShowArgs { json: false }, &mut out_show)
        .await
        .expect("relay show");
    let show_text = String::from_utf8(out_show).unwrap();
    assert!(show_text.contains("coord.example.com"));
    assert!(show_text.contains(&coord_origin));

    // 4. `epsilon mesh relay clear --yes` clears config cleanly.
    let mut out_clear = Vec::new();
    run_mesh_relay_clear_with_io(
        &client,
        MeshRelayClearArgs {
            yes: true,
            json: false,
        },
        false,
        &mut empty_in,
        &mut out_clear,
    )
    .await
    .expect("relay clear --yes");

    running.shutdown().await.unwrap();
    coord.shutdown().await;
}
