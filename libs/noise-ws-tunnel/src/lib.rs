//! Brand-neutral, `#![forbid(unsafe_code)]`, zero-`iroh` Layer-4 `Noise_IK_25519_ChaChaPoly_SHA256`
//! browser/relay/loopback WebSocket tunnel and un-hijackable SPAKE2 web pairing library.
//!
//! Feature separation:
//! - `client` (default): pure-Rust, deterministic, `wasm32-unknown-unknown`-clean multi-peer
//!   `Noise_IK` + SPAKE2 client state machine with lossless `RelayWss -> LoopbackWs` promotion.
//! - `server`: native async `BinaryFrameTransport`, `serve_noise_ik_tunnel`, `NoiseIkClient`,
//!   `ChannelFrameTransport`, outbound blind-relay WSS supervisor & `RelayClient`, hardened
//!   `127.0.0.1` loopback WebSocket listener, and `WebPairingManager` + `serve_web_pairing_stream`.

#![forbid(unsafe_code)]

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "server")]
pub mod loopback;
#[cfg(feature = "server")]
pub mod relay;
#[cfg(feature = "server")]
pub mod tunnel;
#[cfg(feature = "server")]
pub mod web_pairing;
