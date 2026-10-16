use rtk_types::{HasOutcome, Outcome, Param};

/// Safe diagnostic categories: never contain a URL, header, body, or credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    InvalidDestination,
    NonCanonicalHost,
    CredentialsInUrl,
    PortDenied,
    OriginDenied,
    AddressDenied,
    Dns,
    Connect,
    Tls,
    InvalidTlsConfiguration,
    Deadline,
    RequestTooLarge,
    ResponseTooLarge,
    InvalidRequest,
    Redirect,
    Transport,
    CapabilityAbsent,
    Overloaded,
    InvalidOhttp,
    RelayNotAllowed,
    RelayUnavailable,
    GatewayConfigStale,
    GatewaySuspended,
    DirectFetchDisclosureRequired,
    Acme,
    AcmeConfiguration,
    AcmeStateLocked,
    AcmeStateKey,
    AcmeState,
    EntropyUnavailable,
}

/// An error together with the send boundary, for the caller's effect machine.
///
/// `first_byte_written` counts application bytes accepted by an established TLS
/// connection, never DNS, TCP, or TLS handshake bytes.
#[derive(Clone, Debug, thiserror::Error)]
#[error("network {kind:?}")]
pub struct Error {
    pub kind: ErrorKind,
    pub first_byte_written: bool,
    /// A response status, if received, remains evidence even when reading its body fails.
    pub response_status: Option<u16>,
    pub(crate) bound: Option<Param>,
}

impl Error {
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            first_byte_written: false,
            response_status: None,
            bound: (kind == ErrorKind::ResponseTooLarge).then_some(Param::ResponseBodyReadMax),
        }
    }

    pub(crate) fn with_progress(mut self, sent: bool) -> Self {
        self.first_byte_written |= sent;
        self
    }

    pub(crate) fn bound(kind: ErrorKind, parameter: Param) -> Self {
        Self {
            bound: Some(parameter),
            ..Self::new(kind)
        }
    }

    /// A failed effect may be retried without reconciliation only before any send.
    /// Authorization, horizons, and backoff still belong to the effect machine.
    pub fn is_pre_send(&self) -> bool {
        !self.first_byte_written
    }
}

impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        if self.kind == ErrorKind::RelayUnavailable {
            return Outcome::TargetUnavailable;
        }
        if self.first_byte_written {
            return Outcome::OutcomeUnknown { reason: None };
        }
        if let Some(parameter) = self.bound {
            return Outcome::BoundViolated { parameter };
        }
        match self.kind {
            ErrorKind::Dns
            | ErrorKind::Connect
            | ErrorKind::Tls
            | ErrorKind::Deadline
            | ErrorKind::Transport => Outcome::TargetUnavailable,
            ErrorKind::CapabilityAbsent => Outcome::CapabilityAbsent,
            ErrorKind::Overloaded => Outcome::Overloaded,
            ErrorKind::GatewayConfigStale => Outcome::PolicyInputStale,
            ErrorKind::InvalidRequest
            | ErrorKind::InvalidTlsConfiguration
            | ErrorKind::InvalidOhttp => Outcome::Malformed,
            ErrorKind::Acme
            | ErrorKind::AcmeConfiguration
            | ErrorKind::AcmeStateLocked
            | ErrorKind::AcmeStateKey
            | ErrorKind::AcmeState
            | ErrorKind::EntropyUnavailable => Outcome::Failed,
            _ => Outcome::PolicyDenied,
        }
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
