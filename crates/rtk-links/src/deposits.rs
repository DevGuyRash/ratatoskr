//! Drop-box deposits between the receiving endpoint and the broker (PRD §13.5, §13.8).
//!
//! A poster (R2, or a native client) sends age ciphertext with the box's bearer credential. The
//! broker admits it under the link's quota, holds the poster's request open, and queues a
//! [`DepositTask`] for the receiving endpoint. The endpoint opens the deposit with the receiver
//! key it kept (or, for a secret drop box, hands the sealed deposit to its custodian), screens
//! it, and sends back a [`ScreenedDeposit`] (an `external` or `secret` message already sealed
//! to the space's group). Only then does the broker commit the redemption and its
//! `link-redeemed` receipt, release the poster, and let the endpoint's held message be
//! sequenced; the endpoint reports where it landed with [`DepositLanded`].
//!
//! Every frame is a device-signed RCE statement carried by the session's `domain_request`
//! under the capability of the link's level. None carries a fragment, a passphrase, the
//! receiver's private key or a secret value.
use crate::{Error, Result, machine::Declaration, machine::LinkRecord};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Signed, Statement};
use rtk_types::{LinkId, Outcome, RequestId, SpaceId};
use serde::{Deserialize, Serialize};

/// The receiving endpoint asks which deposits wait for it: `Signed<DepositPoll>`; the reply is
/// a `Vec<DepositTask>`.
pub const POLL: &str = "link.deposit-poll";
/// The receiving endpoint answers one task with its screened message:
/// `Signed<DepositScreen>`; the reply is empty.
pub const SCREEN: &str = "link.deposit-screen";
/// Where one task stands: `Signed<DepositStatus>`; the reply is a [`DepositResult`].
pub const STATUS: &str = "link.deposit-status";
/// The endpoint reports the sequenced message: `Signed<DepositLanded>`; the reply is empty.
pub const LANDED: &str = "link.deposit-landed";

/// The receiving endpoint refuses one task for good: `Signed<DepositReject>`; the reply is
/// empty. Nothing is redeemed, and a poster still waiting is told.
pub const REJECT: &str = "link.deposit-reject";
/// The content type of the answer to a `POST` whose deposit was redeemed but has not yet
/// landed in the space.
pub const PENDING_CONTENT: &str = "application/vnd.ratatoskr.deposit-pending";

/// The most deposit tasks one poll returns.
pub const MAX_TASKS: usize = 16;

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

/// One deposit awaiting the receiving endpoint's screening. For a secret drop box,
/// `authorization` is the depositor's signature over the exact sealed ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositTask {
    pub authorization: Option<Signed<crate::dropbox::DepositorAuthorization>>,
    pub id: [u8; 32],
    pub declaration: Declaration,
    pub deposit: crate::dropbox::Deposit,
    pub request: RequestId,
}

/// The screened message for one task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositScreen {
    pub space: SpaceId,
    pub link: LinkId,
    pub task: [u8; 32],
    pub screened: crate::dropbox::ScreenedDeposit,
}
statement!(DepositScreen, "ratatoskr.link.deposit-screen/1");

/// The receiving endpoint's refusal of one task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositReject {
    pub space: SpaceId,
    pub link: LinkId,
    pub task: [u8; 32],
    pub outcome: Outcome,
}
statement!(DepositReject, "ratatoskr.link.deposit-reject/1");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositStatus {
    pub space: SpaceId,
    pub link: LinkId,
    pub task: [u8; 32],
}
statement!(DepositStatus, "ratatoskr.link.deposit-status/1");

pub type SignedReceipt = Signed<rtk_proto::Receipt>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DepositResult {
    Pending,
    /// The broker committed the redemption and signed its receipt: the endpoint may now send
    /// the held message.
    Committed {
        ordinal: u32,
        receipt: SignedReceipt,
    },
    Failed(Outcome),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositLanded {
    pub space: SpaceId,
    pub link: LinkId,
    pub task: [u8; 32],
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
/// authorization of exactly that ciphertext. The receiving endpoint resolves the depositor's
/// current certificate itself; no certificate the poster supplies is trusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDepositSubmission {
    pub deposit: crate::dropbox::Deposit,
    pub authorization: Signed<crate::dropbox::DepositorAuthorization>,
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
