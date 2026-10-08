//! Link-attributed, untrusted deposits. Secret values go directly from the posting tool to
//! the receiving custodian as HPKE ciphertext; this API only accepts envelopes and handles.
use crate::{Error, LinkVerb, Result, machine::Declaration};
use rtk_crypto::{HpkeEnvelope, X25519Secret};
use rtk_proto::IngestOrigin;
use rtk_types::{Kind, LinkId, PrincipalId, SecretHandle, WakeLevel};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
const INFO: &[u8] = b"ratatoskr.dropbox.deposit/1";
pub const MAX_DEPOSIT: usize = 1024 * 1024;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deposit {
    pub link: LinkId,
    pub receiver: PrincipalId,
    pub depositor: PrincipalId,
    pub secret: bool,
    pub envelope: HpkeEnvelope,
}
impl Deposit {
    pub fn associated_data(d: &Declaration, depositor: PrincipalId) -> Result<Vec<u8>> {
        let receiver = d
            .receiver
            .as_ref()
            .filter(|_| d.verb == LinkVerb::Post)
            .ok_or_else(Error::denied)?;
        Ok(rtk_codec::to_vec(&(
            d.link,
            receiver.principal,
            depositor,
            receiver.secret,
        ))?)
    }
    pub fn seal_external(d: &Declaration, depositor: PrincipalId, content: &[u8]) -> Result<Self> {
        let receiver = d
            .receiver
            .as_ref()
            .filter(|r| !r.secret)
            .ok_or_else(Error::denied)?;
        if content.len() > MAX_DEPOSIT - 1024 {
            return Err(Error::malformed());
        }
        let aad = Self::associated_data(d, depositor)?;
        Ok(Self {
            link: d.link,
            receiver: receiver.principal,
            depositor,
            secret: false,
            envelope: rtk_crypto::hpke_seal(&receiver.encryption_key, INFO, &aad, content)?,
        })
    }
    /// Custodian-bound posting tools seal with this public key, info and associated data.
    /// A secret API value never crosses this interface.
    pub fn from_custodian(
        d: &Declaration,
        depositor: PrincipalId,
        envelope: HpkeEnvelope,
    ) -> Result<Self> {
        let receiver = d
            .receiver
            .as_ref()
            .filter(|r| r.secret)
            .ok_or_else(Error::denied)?;
        let value = Self {
            link: d.link,
            receiver: receiver.principal,
            depositor,
            secret: true,
            envelope,
        };
        value.check(d)?;
        Ok(value)
    }
    pub fn hpke_info() -> &'static [u8] {
        INFO
    }
    pub fn check(&self, d: &Declaration) -> Result<()> {
        let receiver = d
            .receiver
            .as_ref()
            .filter(|_| d.verb == LinkVerb::Post)
            .ok_or_else(Error::denied)?;
        if self.link != d.link
            || self.receiver != receiver.principal
            || self.secret != receiver.secret
            || !(16..=MAX_DEPOSIT).contains(&self.envelope.ciphertext.len())
        {
            return Err(Error::denied());
        }
        Ok(())
    }
    pub fn open_external(&self, d: &Declaration, key: &X25519Secret) -> Result<Zeroizing<Vec<u8>>> {
        self.check(d)?;
        if self.secret
            || d.receiver
                .as_ref()
                .is_none_or(|r| r.encryption_key != key.public_key())
        {
            return Err(Error::denied());
        }
        Ok(rtk_crypto::hpke_open(
            key,
            INFO,
            &Self::associated_data(d, self.depositor)?,
            &self.envelope,
        )?)
    }
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest("ratatoskr.link.deposit/1", self)?)
    }
}
/// A receiver's current policy screen and resealing result. Store with the link's use counter
/// under the same fence; a quota failure releases no outbox item.
pub struct ScreenedDeposit {
    pub(crate) link: LinkId,
    pub(crate) digest: [u8; 32],
    pub(crate) sealed_message: Vec<u8>,
    pub kind: Kind,
    pub poster: String,
    pub importer: Option<PrincipalId>,
    pub origin: Option<IngestOrigin>,
    pub handle: Option<SecretHandle>,
}
impl ScreenedDeposit {
    pub fn accept(
        d: &Declaration,
        deposit: &Deposit,
        accepted: bool,
        authenticated_depositor: Option<PrincipalId>,
        sealed_message: Vec<u8>,
        custodian_handle: Option<SecretHandle>,
    ) -> Result<Self> {
        deposit.check(d)?;
        if !accepted
            || (deposit.secret && authenticated_depositor != Some(deposit.depositor))
            || sealed_message.is_empty()
            || sealed_message.len() > MAX_DEPOSIT
            || deposit.secret != custodian_handle.is_some()
        {
            return Err(Error::denied());
        }
        Ok(Self {
            link: d.link,
            digest: deposit.digest()?,
            sealed_message,
            kind: if deposit.secret {
                Kind::Secret
            } else {
                Kind::External
            },
            poster: format!(
                "link:{}",
                data_encoding::BASE32_NOPAD.encode(d.link.as_bytes())
            ),
            importer: deposit.secret.then_some(deposit.depositor),
            origin: deposit.secret.then_some(IngestOrigin::Import),
            handle: custodian_handle,
        })
    }
    pub fn wake(&self) -> WakeLevel {
        WakeLevel::None
    }
    pub fn typed_operation(&self) -> Option<&str> {
        None
    }
    pub fn lowest_trust_floor(&self) -> bool {
        true
    }
    pub fn trust_floor(&self) -> rtk_delivery::TrustFloor {
        rtk_delivery::TrustFloor::External
    }
}
