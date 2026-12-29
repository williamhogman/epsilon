//! Optional L1 transport seam traits (`Clock`, `BusTransport`) behind the off-by-default
//! `transport` feature.

use async_trait::async_trait;
use mesh_wire::{PeerId, TransportLayer};

pub use crate::Clock;
use crate::error::CryptoResult;

/// Layered peer bus transport seam unifying local Unix sockets, SSH tunnels, QUIC,
/// and deterministic `FakeBusTransport`.
#[async_trait]
pub trait BusTransport: Send + Sync {
    fn layer(&self) -> TransportLayer;
    fn local_peer_id(&self) -> &PeerId;
    async fn send_frame(&self, peer: &PeerId, alpn: &str, payload: Vec<u8>) -> CryptoResult<()>;
    async fn recv_frame(&self) -> CryptoResult<Option<(PeerId, String, Vec<u8>)>>;
}
