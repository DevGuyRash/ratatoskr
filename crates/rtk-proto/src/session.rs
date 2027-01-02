//! Session authentication (§4.9) and its capability negotiation (§23.4).
//!
//! 1. The device sends [`ClientHello`]: its device ID, a fresh ephemeral session key, a nonce,
//!    and its capability offer.
//! 2. The broker answers with a [`BrokerChallenge`] signed by its broker key: the hello's digest,
//!    a nonce, the session ID, its own offer, and the selection.
//! 3. The device sends [`SessionProve`]: a [`SessionProof`] signed by its device key over the
//!    transcript (hello and signed challenge, so both offers and the selection), certifying the
//!    session key and, on native direct TLS, carrying the TLS exporter value; plus its device
//!    certificate and principal credential.
//! 4. The broker answers [`SessionReady`]. From then on every WSS frame batch
//!    ([`FrameBatch`]) and every HTTPS request ([`HttpRequestProof`]) is signed with the session
//!    key, so a stolen bearer value is useless without it.
//!
//! The device signs the broker-signed offer and selection, and the broker signed both offers:
//! offers and selection are signed by both sides and bound to the proof of possession.

use rtk_crypto::{StatementClass, VerifyingKey};
use rtk_types::{DeviceId, Outcome, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::frame::{Frame, FrameBody, caps, ops};
use crate::identity::{DeviceCertificate, PrincipalCredential};
use crate::ids::{BrokerId, SessionId};
use crate::negotiation::{CapabilityOffer, CapabilitySelection, negotiate};
use crate::sign::{Signed, Statement, classes, tagged_digest};

/// Step 1: the device opens a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    /// The device.
    pub device: DeviceId,
    /// The fresh ephemeral session key the device will certify.
    pub session_key: VerifyingKey,
    /// The device's nonce.
    pub nonce: [u8; 32],
    /// The device's capability offer.
    pub offer: CapabilityOffer,
}

impl ClientHello {
    /// The digest the broker's challenge names.
    pub fn digest(&self) -> Result<[u8; 32], ProtoError> {
        tagged_digest("ratatoskr.session.hello", self)
    }
}

/// Step 2: the broker's challenge, offer, and selection, signed by the broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerChallenge {
    /// The broker.
    pub broker: BrokerId,
    /// The session ID the broker assigns.
    pub session: SessionId,
    /// Digest of the hello this answers.
    pub hello: [u8; 32],
    /// The broker's nonce: the challenge the device signs.
    pub nonce: [u8; 32],
    /// The broker's capability offer.
    pub offer: CapabilityOffer,
    /// The selection: what both offered.
    pub selection: CapabilitySelection,
    /// When the challenge was issued.
    pub issued_at: Timestamp,
    /// The signed changes of the broker's keys, for a device that still pins an older one (§7.6).
    /// They prove themselves, so a device reads them before it can check this challenge.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub key_changes: Vec<u8>,
}

impl Statement for BrokerChallenge {
    fn statement_class(&self) -> StatementClass {
        classes::SESSION_CHALLENGE
    }
}

impl BrokerChallenge {
    /// The device's check of the (already signature-verified) challenge: it answers `hello`, and
    /// its selection is exactly what negotiating `hello`'s offer against the broker's gives.
    pub fn check(&self, hello: &ClientHello) -> Result<(), ProtoError> {
        if self.hello != hello.digest()? {
            return Err(ProtoError::Invalid("challenge answers another hello"));
        }
        if negotiate(&hello.offer, &self.offer)? != self.selection {
            return Err(ProtoError::Invalid("selection does not match the offers"));
        }
        Ok(())
    }
}

/// The session transcript the device signs: the hello and the signed challenge.
pub fn transcript(
    hello: &ClientHello,
    challenge: &Signed<BrokerChallenge>,
) -> Result<[u8; 32], ProtoError> {
    tagged_digest("ratatoskr.session.transcript", &(hello, challenge))
}

/// Step 3: the device's proof of possession, certifying the session key over the transcript.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionProof {
    /// The device.
    pub device: DeviceId,
    /// The session.
    pub session: SessionId,
    /// The certified session key.
    pub session_key: VerifyingKey,
    /// The transcript ([`transcript`]).
    pub transcript: [u8; 32],
    /// The TLS exporter value on native direct TLS; none behind a terminating proxy or in a
    /// browser, where the session-key signatures carry the authentication.
    pub tls_exporter: Option<[u8; 32]>,
    /// When the session key's certification lapses.
    pub expires: Timestamp,
}

impl Statement for SessionProof {
    fn statement_class(&self) -> StatementClass {
        classes::SESSION_PROOF
    }
}

impl SessionProof {
    /// The broker's check of the (already signature-verified) proof against the hello it got,
    /// the challenge it sent, and the exporter value of the connection it arrived on.
    pub fn check(
        &self,
        hello: &ClientHello,
        challenge: &Signed<BrokerChallenge>,
        tls_exporter: Option<[u8; 32]>,
    ) -> Result<(), ProtoError> {
        let bound = self.device == hello.device
            && self.session_key == hello.session_key
            && self.session == challenge.statement.session
            && self.transcript == transcript(hello, challenge)?
            && self.tls_exporter == tls_exporter;
        if bound {
            Ok(())
        } else {
            Err(ProtoError::Invalid(
                "session proof does not match the transcript",
            ))
        }
    }
}

/// Step 3 frame: the proof with the device certificate and principal credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionProve {
    /// The signed proof.
    pub proof: Signed<SessionProof>,
    /// The device certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The principal credential.
    pub credential: Signed<PrincipalCredential>,
    /// The identity-authority certificate the credential was signed under, in its canonical
    /// encoding: the org root renews it (§4.1) after the broker pinned an earlier one. Omitted where
    /// there is none, as by clients from before it existed.
    #[serde(skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub authority: Option<Vec<u8>>,
    /// For a server appointed to a conversation (§18.4): the last [`crate::endpoint_feeds::HomeCheck`]
    /// that the device's home signed for it, in its canonical encoding.
    #[serde(skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub home: Option<Vec<u8>>,
}

impl<'de> Deserialize<'de> for SessionProve {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            proof: Signed<SessionProof>,
            certificate: Signed<DeviceCertificate>,
            credential: Signed<PrincipalCredential>,
            #[serde(default)]
            authority: crate::compat::Newer<Option<serde_bytes::ByteBuf>>,
            #[serde(default)]
            home: crate::compat::Newer<Option<serde_bytes::ByteBuf>>,
        }
        let fields: Fields = crate::compat::fields(deserializer)?;
        Ok(Self {
            proof: fields.proof,
            certificate: fields.certificate,
            credential: fields.credential,
            authority: fields.authority.0.map(serde_bytes::ByteBuf::into_vec),
            home: fields.home.0.map(serde_bytes::ByteBuf::into_vec),
        })
    }
}

/// Step 4: the session is established.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReady {
    /// The session.
    pub session: SessionId,
    /// When it must be re-established.
    pub expires: Timestamp,
    /// The principal is on probation (§13.3): it may do less until its organization ends that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub probationary: bool,
}

/// A position to resume a space from: everything after `after`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Cursor {
    /// The space.
    pub space: SpaceId,
    /// The last sequence number already held.
    pub after: Seq,
}

/// Resume delivery from cursors (§5): the broker sends every frame after each cursor, burn feed
/// first. An empty list starts fresh.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResume {
    /// One cursor per space.
    pub cursors: Vec<Cursor>,
}

impl SessionResume {
    /// Maximum number of distinct spaces in one resume request.
    pub const MAX_CURSORS: usize = 1_024;
}

/// Close the session, with the typed reason when there is one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClose {
    /// Why.
    pub reason: Option<Outcome>,
}

/// A WSS frame batch, signed with the session key (§4.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameBatch {
    /// The session.
    pub session: SessionId,
    /// The batch's number in the session; a replayed number is refused.
    pub batch: u64,
    /// The frames.
    pub frames: Vec<Frame>,
}

impl Statement for FrameBatch {
    fn statement_class(&self) -> StatementClass {
        classes::FRAME_BATCH
    }
}

/// The proof of possession an HTTPS fallback request carries (§4.9): signed with the session key
/// over method, path, body hash, timestamp, and nonce; the broker keeps a bounded replay window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestProof {
    /// The session.
    pub session: SessionId,
    /// The HTTP method.
    pub method: String,
    /// The request path.
    pub path: String,
    /// SHA-256 of the request body.
    pub body_hash: [u8; 32],
    /// When it was signed.
    pub timestamp: Timestamp,
    /// A nonce never reused within the replay window.
    pub nonce: [u8; 16],
}

impl Statement for HttpRequestProof {
    fn statement_class(&self) -> StatementClass {
        classes::HTTP_REQUEST
    }
}

macro_rules! session_body {
    ($ty:ty, $op:expr) => {
        impl FrameBody for $ty {
            const CAP: &'static str = caps::SIGNATURE_BINDING;
            const OP: &'static str = $op;
        }
    };
}

session_body!(ClientHello, ops::SESSION_HELLO);
session_body!(Signed<BrokerChallenge>, ops::SESSION_CHALLENGE);
session_body!(SessionProve, ops::SESSION_PROVE);
session_body!(SessionReady, ops::SESSION_READY);
session_body!(SessionResume, ops::SESSION_RESUME);
session_body!(SessionClose, ops::SESSION_CLOSE);
