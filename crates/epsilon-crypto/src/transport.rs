//! Optional L1 transport seam traits (`Clock`, `BusTransport`) behind the off-by-default
//! `transport` feature (`OPP-01`, `OPP-02`, ADR 0021).

use async_trait::async_trait;
use epsilon_proto::{PeerId, TransportLayer};

pub use crate::Clock;
use crate::error::CryptoResult;

/// Layered peer bus transport seam unifying local Unix sockets, `epsilon ssh`, `iroh` QUIC,
/// and deterministic `FakeBusTransport` (ADR 0016, ADR 0021, `[D42]` `[D43]`, `PR-01`).
#[async_trait]
pub trait BusTransport: Send + Sync {
    fn layer(&self) -> TransportLayer;
    fn local_peer_id(&self) -> &PeerId;
    async fn send_frame(&self, peer: &PeerId, alpn: &str, payload: Vec<u8>) -> CryptoResult<()>;
    async fn recv_frame(&self) -> CryptoResult<Option<(PeerId, String, Vec<u8>)>>;
}
