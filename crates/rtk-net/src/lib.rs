//! The only outbound connection constructor (§5, §7.11, §17.3, §17.6, §25 A4/C1).
//! All protocols normalize destinations, validate every A/AAAA answer, and connect
//! only to a pinned address. Internal destinations require operator origin/IP grants.
//! Retry/effect journals and per-registrant quotas belong to the calling service.
//!
//! Downstream entry points:
//! - [`Destination::parse`], [`NetworkPolicy`] and [`InternalDestination`] for operator
//!   policy. [`Network::validate`] is a preflight check; each send revalidates DNS.
//! - [`Network::send`] and [`SendProgress`] for byte-oriented effect-bearing HTTP;
//!   [`Network::fetch`] for reqwest GETs with a pinned resolver. Use [`Limits::webhook`]
//!   for C1's absolute 20 s / connect+TLS 5 s clocks. Neither path follows redirects.
//! - [`Network::connect_websocket`], [`Network::connect_smtp`] and
//!   [`Network::connect_imap`] use the same validated TLS path. Mail protocol handling
//!   and authentication live in the custodian. All operation budgets are finite.
//! - [`tls::ClientTls`], [`tls::TlsIdentity`], [`tls::SpkiPins`], [`tls::server_config`]
//!   and [`tls::insert_hsts`] for the recorded aws-lc-rs TLS 1.3 profile.
//! - Optional `acme` and `oblivious` modules provide ACME account/order/renewal APIs
//!   and RFC 9458 client/relay/gateway APIs. [`require_acme`] and [`require_ohttp`]
//!   return the exact `capability-absent` refusal when their features are disabled.
//!
//! [`Error`] implements [`rtk_types::HasOutcome`] and never includes URLs, headers,
//! bodies or credentials in diagnostics. Read its send progress and received HTTP
//! status before deciding whether to retry; a 2xx says only that the sink acknowledged.
//! See the crate README for assembly, persistence, and evidence obligations.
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
