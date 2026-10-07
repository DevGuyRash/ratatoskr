//! The only outbound connection constructor (§5, §7.11, §17.3, §17.6, §25 A4/C1).
//! All protocols normalize destinations, validate every A/AAAA answer, and connect
//! only to a pinned address. Internal destinations require operator origin/IP grants.
//! Retry/effect journals and per-registrant quotas belong to the calling service.
#![forbid(unsafe_code)]

#[cfg(feature = "acme")]
pub mod acme;
mod destination;
mod dns;
mod error;
mod http_client;
#[cfg(feature = "ohttp")]
pub mod oblivious;
pub mod tls;
mod transport;
mod websocket;

/// Optional capabilities are absent from minimal builds; no fallback is selected.
pub fn require_ohttp() -> Result<(), Error> {
    if cfg!(feature = "ohttp") {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::CapabilityAbsent))
    }
}
pub fn require_acme() -> Result<(), Error> {
    if cfg!(feature = "acme") {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::CapabilityAbsent))
    }
}
pub use destination::{
    Destination, InternalDestination, NetworkPolicy, Origin, Protocol, ValidatedDestination,
    is_public_address,
};
pub use dns::{Dns, SystemDns};
pub use error::{Error, ErrorKind, HttpDisposition, http_disposition};
pub use http_client::{HttpRequest, HttpResponse, USER_AGENT};
pub use tokio_tungstenite::tungstenite::Message as WebSocketMessage;
pub use transport::{Connection, Limits, Network, SendProgress};
pub use websocket::WebSocket;
