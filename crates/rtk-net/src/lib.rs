//! The only outbound connection constructor (§5, §7.11, §17.3, §17.6, §25 A4/C1).
//! All protocols normalize destinations, validate every A/AAAA answer, and connect
//! only to a pinned address. Internal destinations require operator origin/IP grants.
//! Retry/effect journals and per-registrant quotas belong to the calling service.
//!
//! Downstream entry points:
//! - [`Destination::parse`], [`NetworkPolicy`] and [`InternalDestination`] for operator
//!   policy. [`Network::validate`] is a preflight check; each send revalidates DNS.
//! - [`Network::send`] and [`SendProgress`] for byte-oriented effect-bearing HTTP;
//!   use a GET [`HttpRequest`] for read-only HTTPS. Use [`Limits::webhook`]
//!   for C1's absolute 20 s / connect+TLS 5 s clocks. Requests never follow redirects.
//!   [`Network::send_http2`] requires ALPN `h2` for peers such as APNs.
//!   [`Network::with_source_address`] selects an operator-identified egress address.
//! - [`Network::connect_websocket`], [`Network::connect_smtp`] and
//!   [`Network::connect_imap`] use the same validated TLS path. Mail protocol handling
//!   and authentication live in the custodian. All operation budgets are finite.
//!   Mail supports implicit TLS and mandatory STARTTLS; upgrade failure never falls
//!   back to plaintext. Callers refresh mail capabilities inside the verified TLS stream.
//! - [`Network::connect_ssh`] applies the same DNS/IP/port policy; the custodian performs
//!   host-key authentication before sending user authentication. [`Network::connect_postgres`]
//!   requires SSLRequest followed by TLS 1.3; a server refusing TLS is never used in cleartext.
//!   Both retain the common absolute deadline, byte bounds and send-progress tracking.
//! - [`tls::ClientTls`], [`tls::TlsIdentity`], [`tls::SpkiPins`], [`tls::server_config`]
//!   and [`tls::insert_hsts`] for the recorded aws-lc-rs TLS 1.3 profile.
//! - Optional `acme` and `oblivious` modules provide ACME account/order/renewal APIs
//!   and RFC 9458 client/relay/gateway APIs. The assembler returns `capability-absent`
//!   and omits the capability from negotiation when a feature is disabled.
//! - Optional [`sigv4`](self) signs S3-compatible requests for the custodian's AWS adapter and
//!   the broker's object-store journal.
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
pub mod fetch;
mod http2;
mod http_client;
#[cfg(feature = "oauth")]
pub mod introspection;
#[cfg(feature = "ohttp")]
pub mod oblivious;
#[cfg(feature = "acme")]
pub mod renewal;
#[cfg(feature = "sigv4")]
pub mod sigv4;
mod starttls;
pub mod tls;
mod transport;
mod websocket;

pub use destination::{
    Destination, InternalDestination, NetworkPolicy, Origin, Protocol, ValidatedDestination,
    is_public_address,
};
pub use dns::{Dns, SystemDns, connect_directly};
pub use error::{Error, ErrorKind};
pub use http_client::{HttpRequest, HttpResponse, USER_AGENT};
pub use tokio_tungstenite::tungstenite::Message as WebSocketMessage;
#[cfg(windows)]
pub use transport::install_loopback_connector;
pub use transport::{Connection, Limits, Network, SendProgress};
pub use websocket::{WEBSOCKET_READ_BUFFER_BYTES, WebSocket};

/// Transient listener errors do not end an otherwise healthy service (§15.2).
pub fn retryable_accept(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    #[cfg(unix)]
    if let Some(code) = error.raw_os_error() {
        use nix::errno::Errno;
        if [Errno::EBADF, Errno::EINVAL, Errno::ENOTSOCK]
            .iter()
            .any(|errno| code == *errno as i32)
        {
            return false;
        }
    }
    !matches!(
        error.kind(),
        ErrorKind::InvalidInput | ErrorKind::NotConnected | ErrorKind::Unsupported
    )
}
