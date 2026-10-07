//! Pure session proof-of-possession and replay/channel-binding decisions.

use std::collections::BTreeSet;

use rtk_types::{DurationMs, Outcome, Timestamp};

use crate::error::IdentityError;

/// Session path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionPath {
    /// Direct native TLS, bound to a TLS exporter.
    NativeDirectTls,
    /// Browser WebSocket, bound to Origin and host-trusting classification.
    Browser,
    /// TLS-terminating proxy, still requiring session-key PoP.
    TlsTerminatingProxy,
}

/// Inputs to session establishment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionProofInput {
    /// Device certificate was valid at a fresh KT head.
    pub device_certificate_valid: bool,
    /// Ephemeral session key was signed by the device.
    pub device_signed_session_key: bool,
    /// Challenge signature verified.
    pub challenge_signature_valid: bool,
    /// TLS exporter matched, when the path has one.
    pub exporter_matches: bool,
    /// Browser Origin is allowlisted.
    pub origin_allowed: bool,
    /// Forwarded binding came through configured mTLS proxy.
    pub forwarded_proxy_authenticated: bool,
}

/// Accepted session classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionClass {
    /// Native device session.
    Native,
    /// Host-served browser session.
    HostTrusting,
}

/// Verifies a session proof before accepting frames.
pub fn establish_session(
    path: SessionPath,
    input: &SessionProofInput,
) -> Result<SessionClass, IdentityError> {
    if !input.device_certificate_valid
        || !input.device_signed_session_key
        || !input.challenge_signature_valid
    {
        return Err(IdentityError::SignatureInvalid);
    }
    match path {
        SessionPath::NativeDirectTls if !input.exporter_matches => {
            Err(IdentityError::SignatureInvalid)
        }
        SessionPath::Browser if !input.origin_allowed => Err(IdentityError::PolicyDenied),
        SessionPath::TlsTerminatingProxy if !input.forwarded_proxy_authenticated => {
            Err(IdentityError::PolicyDenied)
        }
        SessionPath::Browser => Ok(SessionClass::HostTrusting),
        SessionPath::NativeDirectTls | SessionPath::TlsTerminatingProxy => Ok(SessionClass::Native),
    }
}

/// The replay register for HTTP fallback requests and RFC 9421 delegate requests.
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    window: DurationMs,
    nonces: BTreeSet<[u8; 16]>,
}

impl ReplayWindow {
    /// Creates a bounded replay window.
    pub fn new(window: DurationMs) -> Self {
        Self {
            window,
            nonces: BTreeSet::new(),
        }
    }

    /// Accepts a timestamped nonce once, refusing stale or repeated requests.
    pub fn accept(
        &mut self,
        now: Timestamp,
        signed_at: Timestamp,
        nonce: [u8; 16],
    ) -> Result<(), IdentityError> {
        if now.saturating_since(signed_at) > self.window || signed_at > now {
            return Err(IdentityError::PolicyInputStale);
        }
        if !self.nonces.insert(nonce) {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }
}

/// Loopback request checks required by the opt-in HTTP surface.
pub fn check_loopback_request(
    host_ok: bool,
    origin_ok: bool,
    token_ok: bool,
) -> Result<(), IdentityError> {
    if host_ok && origin_ok && token_ok {
        Ok(())
    } else {
        Err(IdentityError::PolicyDenied)
    }
}

/// A helper preserving the exact outcome for a captured bearer without its session key.
pub fn stolen_bearer_outcome() -> Outcome {
    Outcome::SignatureInvalid
}
