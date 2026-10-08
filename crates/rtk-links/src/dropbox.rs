//! Link-attributed, untrusted deposits. Secret values go directly from the posting tool to
//! the receiving custodian as HPKE ciphertext; this API only accepts envelopes and handles.
use crate::{
    Error, LinkVerb, Result,
    machine::{Declaration, DropReceiver},
};
use rtk_crypto::{HpkeEnvelope, X25519Secret};
use rtk_proto::IngestOrigin;
use rtk_types::{Kind, LinkId, LinkLevel, PrincipalId, SecretHandle, WakeLevel};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
const INFO: &[u8] = b"ratatoskr.dropbox.deposit/1";
pub const MAX_DEPOSIT: usize = 1024 * 1024;
// Both ticket and deposit holders prove possession of a random credential released only
// after complete local decryption. Reuse the same zeroizing, non-serializable value type.
pub use crate::ticket::TicketCredential as DepositCredential;
const BOX_PREFIX: &[u8] = b"rtk-dropbox/1\n";
pub struct SealedDropBox {
    pub(crate) link: LinkId,
    pub(crate) level: LinkLevel,
    pub(crate) receiver: DropReceiver,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) credential_hash: [u8; 32],
}
pub struct OpenedDropBox {
    pub credential: DepositCredential,
    pub receiver: DropReceiver,
    pub provenance: rtk_proto::Signed<crate::linkbox::Provenance>,
}
/// Build the receiver descriptor with a bearer factor inside both age layers. Run on the
/// compute pool. Knowing the public receiver key or link ID alone never authorizes a deposit.
pub fn seal_box(
    d: &Declaration,
    fragment: &crate::urls::Fragment,
    passphrase: Option<(&rtk_crypto::Passphrase, rtk_crypto::Argon2Params)>,
    signer: &rtk_crypto::SigningKey,
    rng: &mut dyn rtk_crypto::Rng,
) -> Result<SealedDropBox> {
    let receiver = d
        .receiver
        .as_ref()
        .filter(|_| d.verb == LinkVerb::Post)
        .ok_or_else(Error::denied)?;
    let credential = DepositCredential::generate(rng);
    let mut content = Zeroizing::new(BOX_PREFIX.to_vec());
    // The fixed-width base64url representation is 22 bytes; no credential is public metadata.
    content.extend_from_slice(credential.expose_for_redemption().as_bytes());
    content.extend_from_slice(&rtk_codec::to_vec(receiver)?);
    let provenance = crate::linkbox::Provenance {
        link: d.link,
        creator: d.creator,
        device: d.device,
        created_at: d.created_at,
        source_label: d.source_label,
        level: d.level,
        content_digest: [0; 32],
    };
    let ciphertext = crate::linkbox::seal(fragment, passphrase, provenance, &content, signer, rng)?;
    Ok(SealedDropBox {
        link: d.link,
        level: d.level,
        receiver: receiver.clone(),
        ciphertext,
        credential_hash: credential.hash(),
    })
}
/// Authenticate the complete descriptor locally before releasing its posting credential.
pub fn open_box(
    ciphertext: &[u8],
    fragment: &crate::urls::Fragment,
    passphrase: Option<&rtk_crypto::Passphrase>,
    certificate: &rtk_proto::DeviceCertificate,
    expected_link: LinkId,
) -> Result<OpenedDropBox> {
    let opened =
        crate::linkbox::open(ciphertext, fragment, passphrase, certificate, expected_link)?;
    OpenedDropBox::from_verified(opened)
}
impl OpenedDropBox {
    pub fn from_verified(opened: crate::linkbox::OpenedBox) -> Result<Self> {
        let body = opened
            .content
            .strip_prefix(BOX_PREFIX)
            .ok_or_else(Error::malformed)?;
        let factor = std::str::from_utf8(body.get(..22).ok_or_else(Error::malformed)?)
            .map_err(|_| Error::malformed())?;
        let credential = DepositCredential::parse(factor)?;
        let receiver = rtk_codec::from_slice(body.get(22..).ok_or_else(Error::malformed)?)?;
        Ok(OpenedDropBox {
            credential,
            receiver,
            provenance: opened.provenance,
        })
    }
}
impl OpenedDropBox {
    pub fn associated_data(&self, depositor: PrincipalId) -> Result<Vec<u8>> {
        associated_data(self.provenance.statement.link, &self.receiver, depositor)
    }
    /// The receiver public key and HPKE metadata can be passed directly to a custodian.
    pub fn from_custodian(
        &self,
        depositor: PrincipalId,
        envelope: HpkeEnvelope,
    ) -> Result<Deposit> {
        if !self.receiver.secret || !(16..=MAX_DEPOSIT).contains(&envelope.ciphertext.len()) {
            return Err(Error::denied());
        }
        Ok(Deposit {
            link: self.provenance.statement.link,
            receiver: self.receiver.principal,
            depositor,
            secret: true,
            envelope,
        })
    }
    pub fn seal_external(&self, depositor: PrincipalId, content: &[u8]) -> Result<Deposit> {
        seal_external(
            self.provenance.statement.link,
            &self.receiver,
            depositor,
            content,
        )
    }
}
fn associated_data(
    link: LinkId,
    receiver: &DropReceiver,
    depositor: PrincipalId,
) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(
        link,
        receiver.principal,
        depositor,
        receiver.secret,
    ))?)
}
fn seal_external(
    link: LinkId,
    receiver: &DropReceiver,
    depositor: PrincipalId,
    content: &[u8],
) -> Result<Deposit> {
    if receiver.secret {
        return Err(Error::denied());
    }
    if content.len() > MAX_DEPOSIT - 1024 {
        return Err(Error::malformed());
    }
    let aad = associated_data(link, receiver, depositor)?;
    Ok(Deposit {
        link,
        receiver: receiver.principal,
        depositor,
        secret: false,
        envelope: rtk_crypto::hpke_seal(&receiver.encryption_key, INFO, &aad, content)?,
    })
}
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
        associated_data(d.link, receiver, depositor)
    }
    pub fn seal_external(d: &Declaration, depositor: PrincipalId, content: &[u8]) -> Result<Self> {
        let receiver = d
            .receiver
            .as_ref()
            .filter(|r| !r.secret)
            .ok_or_else(Error::denied)?;
        if d.verb != LinkVerb::Post {
            return Err(Error::denied());
        }
        seal_external(d.link, receiver, depositor, content)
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
