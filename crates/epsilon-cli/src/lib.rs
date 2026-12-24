//! Complete `epsilon` CLI binary library modules: local daemon connection & detached auto-start,
//! stdio/SSH RPC bridging with auto-reconnect, deterministic atomic patching, and full CLI
//! subcommand dispatch (ADRs 0003..0010, PR-03..PR-10).

pub mod agent;
pub mod bus;
pub mod card;
pub mod commands;
pub mod connect;
pub mod eval;
pub mod mesh;
pub mod patch;
pub mod policy_inbox;
pub mod read;
pub mod ssh;
pub mod status;
pub mod telemetry;
pub mod transport;
