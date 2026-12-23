//! Drop-box deposits between the receiving endpoint and the broker (PRD §13.5, §13.8).
//!
//! A poster (R2, or a native client) sends age ciphertext with the box's bearer credential. The
//! broker admits it and queues it ([`crate::queue`]); the poster's request waits beside the
//! queue and holds nothing in it. The receiving endpoint lists what waits for it, fetches one
//! deposit at a time, opens it with the receiver key it kept (or has its custodian import it)
//! and screens it. What it takes it accepts with a signed [`crate::dropbox::DepositAcceptance`],
//! on which the broker commits the redemption and its `link-redeemed` receipt, whether or not
//! the poster is still there. Only then does the endpoint send the message, as an ordinary send
//! of its own, and report where it landed with [`DepositLanded`].
//!
//! Every frame is a device-signed RCE statement carried by the session's `domain_request`
//! under the capability of the link's level. None carries a fragment, a passphrase, the
//! receiver's private key or a secret value.
use crate::{Error, Result, machine::Declaration, machine::LinkRecord};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Signed, Statement};
use rtk_types::{LinkId, Outcome, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// The receiving endpoint asks which deposits wait for it: `Signed<DepositPoll>`; the reply is
/// a `Vec<DepositHead>`.
pub const POLL: &str = "link.deposit-poll";
/// The receiving endpoint takes one waiting deposit to screen it: `Signed<DepositFetch>`; the
/// reply is a [`DepositTask`].
pub const FETCH: &str = "link.deposit-fetch";
/// The receiving endpoint accepts one deposit: `Signed<DepositAccept>`; the reply is a
/// [`DepositResult`]. Accepting the same deposit again gives the same result.
pub const ACCEPT: &str = "link.deposit-accept";
/// The endpoint reports the sequenced message: `Signed<DepositLanded>`; the reply is empty.
pub const LANDED: &str = "link.deposit-landed";
/// The receiving endpoint refuses one task for good: `Signed<DepositReject>`; the reply is
/// empty.
pub const REJECT: &str = "link.deposit-reject";
/// Every op of a receiving endpoint.
pub const OPS: [&str; 5] = [POLL, FETCH, ACCEPT, LANDED, REJECT];
/// The content type of the answer to a `POST` whose deposit the receiver has yet to take, or
/// took and has yet to send into the space.
pub const PENDING_CONTENT: &str = "application/vnd.ratatoskr.deposit-pending";

/// The most waiting deposits one poll names.
pub const MAX_TASKS: usize = 256;

/// The most a depositor's introduction takes.
pub const MAX_INTRODUCTION: usize = 64 * 1024;

macro_rules! statement {
    ($name:ty, $domain:literal) => {
        impl Statement for $name {
            fn statement_class(&self) -> StatementClass {
                StatementClass::new($domain, KeyClass::Device)
            }
        }
    };
}

/// Ask for the deposits waiting in one space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositPoll {
    pub space: SpaceId,
}
statement!(DepositPoll, "ratatoskr.link.deposit-poll/1");

/// A deposit that waits for its receiver, as the poll names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositHead {
    pub id: [u8; 32],
    pub link: LinkId,
    pub secret: bool,
    /// When the broker stops holding it for the receiver.
    pub expires: Timestamp,
}

/// Take one waiting deposit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositFetch {
    pub space: SpaceId,
    pub link: LinkId,
    pub task: [u8; 32],
}
statement!(DepositFetch, "ratatoskr.link.deposit-fetch/1");

/// One deposit awaiting the receiving endpoint's screening. For a secret drop box,
/// `authorization` is the depositor's signature over the exact sealed ciphertext, and
/// `introduction` who the depositor is, for a receiver that never met it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositTask {
    pub id: [u8; 32],
    pub declaration: Declaration,
    pub deposit: crate::dropbox::Deposit,
    pub authorization: Option<Signed<crate::dropbox::DepositorAuthorization>>,
    pub introduction: Option<serde_bytes::ByteBuf>,
}
impl DepositTask {
    /// The request ID of the message this deposit becomes.
    pub fn request(&self) -> RequestId {
        request_of(self.id)
    }
}

/// The request ID of the message the deposit `id` becomes.
pub fn request_of(id: [u8; 32]) -> RequestId {
    let mut request = [0; 16];
    request.copy_from_slice(&id[..16]);
    RequestId::from_bytes(request)
}

/// The receiving endpoint's acceptance of one task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositAccept {
    pub space: SpaceId,
    pub link: LinkId,
    pub task: [u8; 32],
    pub acceptance: Signed<crate::dropbox::DepositAcceptance>,
}
statement!(DepositAccept, "ratatoskr.link.deposit-accept/1");

/// The receiving endpoint's refusal of one task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositReject {
    pub space: SpaceId,
    pub link: LinkId,
    pub task: [u8; 32],
    pub outcome: Outcome,
}
statement!(DepositReject, "ratatoskr.link.deposit-reject/1");

pub type SignedReceipt = Signed<rtk_proto::Receipt>;

/// What became of an acceptance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DepositResult {
    /// The broker committed the redemption and signed its receipt: the endpoint may now send
    /// the message.
    Redeemed {
        redemption: u32,
        receipt: SignedReceipt,
    },
    /// Nothing was redeemed, and nothing will be: the link ended or is used up, or the deposit
    /// no longer waits.
    Refused(Outcome),
}

/// Where the message of one redeemed deposit was sequenced. The broker checks the header: a
/// deposit lands with the lowest trust, no typed operation and no wake (§13.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositLanded {
    pub space: SpaceId,
    pub link: LinkId,
    pub task: [u8; 32],
    pub header: rtk_proto::SignedHeader,
    pub annotation: rtk_proto::SignedAnnotation,
}
statement!(DepositLanded, "ratatoskr.link.deposit-landed/1");

/// What the poster is told once its deposit is in the space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositCommitted {
    pub annotation: rtk_proto::SignedAnnotation,
    pub receipt: SignedReceipt,
}

/// The body of a secret drop box `POST`: the sealed deposit and the depositor's signed
/// authorization of exactly that ciphertext. `introduction` is the depositor's identity card, for
/// a receiver that never met it: opaque here, trusted only as far as it proves itself against the
/// receiver's own trust anchors, and empty when the depositor has nothing to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDepositSubmission {
    pub deposit: crate::dropbox::Deposit,
    pub authorization: Signed<crate::dropbox::DepositorAuthorization>,
    pub introduction: serde_bytes::ByteBuf,
}

/// Check the private factor before an idempotent deposit receipt is revealed. Knowing a
/// public receiver key, link ID or request ID alone never authorizes quota or access.
pub fn require_credential(
    row: &LinkRecord,
    factor: &crate::dropbox::DepositCredential,
) -> Result<()> {
    if row.declaration.verb != crate::LinkVerb::Post
        || !matches!(
            row.declaration.level,
            rtk_types::LinkLevel::L1 | rtk_types::LinkLevel::L2
        )
        || row
            .credential_hash
            .is_none_or(|hash| !factor.matches(&hash))
    {
        return Err(Error::hidden());
    }
    Ok(())
}

/// The opaque receiver identity of a non-secret drop box. Its public age recipient is
/// metadata; its private identity is exported only to the endpoint's wrapped local store.
/// Never `Debug` or `Serialize`.
pub struct ReceiverIdentity(age::x25519::Identity);
impl ReceiverIdentity {
    pub fn generate() -> Self {
        Self(age::x25519::Identity::generate())
    }
    /// The identity a custodian derives for one box from its own key material, so that it keeps
    /// no key per box.
    pub fn from_secret(secret: &[u8; 32]) -> Result<Self> {
        Ok(Self(crate::linkbox::identity_from_secret(secret)?))
    }
    /// Open a sealed deposit of a secret box. Only the custodian holding the box's identity
    /// calls this.
    pub fn open_sealed(&self, ciphertext: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let binary = crate::linkbox::bounded_age(ciphertext)?;
        Ok(zeroize::Zeroizing::new(
            age::decrypt(&self.0, &binary).map_err(|_| Error::denied())?,
        ))
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 256 {
            return Err(Error::malformed());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::malformed())?;
        Ok(Self(text.parse().map_err(|_| Error::malformed())?))
    }
    pub fn recipient(&self) -> String {
        self.0.to_public().to_string()
    }
    pub fn export(&self) -> zeroize::Zeroizing<Vec<u8>> {
        use age::secrecy::ExposeSecret;
        zeroize::Zeroizing::new(self.0.to_string().expose_secret().as_bytes().to_vec())
    }
    pub fn open(
        &self,
        declaration: &Declaration,
        deposit: &crate::dropbox::Deposit,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        deposit.open_external(declaration, &self.0)
    }
}
