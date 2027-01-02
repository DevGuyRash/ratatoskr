//! Link-attributed, untrusted deposits. Secret values go directly from the posting tool to
//! the receiving custodian as age ciphertext; this API only accepts envelopes and handles.
use crate::{
    Error, LinkVerb, Result,
    machine::{Declaration, DropReceiver},
};
use rtk_crypto::{KeyClass, SigningKey, StatementClass};
use rtk_proto::{DeviceCertificate, IngestOrigin, Signed, Statement};
use rtk_types::{DeviceId, Kind, LinkId, LinkLevel, PrincipalId, WakeLevel};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
pub const MAX_DEPOSIT: usize = 1024 * 1024;
use crate::admission::not_admitted;
use rtk_crypto::{Rng, sha256};
use subtle::ConstantTimeEq;
pub struct DepositCredential(Zeroizing<[u8; 16]>);
impl DepositCredential {
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut b = Zeroizing::new([0; 16]);
        rng.fill_bytes(b.as_mut());
        Self(b)
    }
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() != 22 {
            return Err(not_admitted());
        }
        let bytes = Zeroizing::new(
            data_encoding::BASE64URL_NOPAD
                .decode(text.as_bytes())
                .map_err(|_| not_admitted())?,
        );
        let array = bytes.as_slice().try_into().map_err(|_| not_admitted())?;
        Ok(Self(Zeroizing::new(array)))
    }
    /// Explicit export into a TLS POST body, never a URL, log or shortener request.
    pub fn expose_for_redemption(&self) -> Zeroizing<String> {
        Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(self.0.as_ref()))
    }
    /// What a broker keeps of the credential.
    pub fn hash(&self) -> [u8; 32] {
        sha256(self.0.as_ref())
    }
    pub(crate) fn matches(&self, hash: &[u8; 32]) -> bool {
        bool::from(self.hash().ct_eq(hash))
    }
}
const BOX_PREFIX: &[u8] = b"rtk-dropbox/2\n";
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
    content.push(b'\n');
    content.extend_from_slice(&serde_json::to_vec(receiver).map_err(|_| Error::malformed())?);
    let provenance = crate::linkbox::Provenance {
        link: d.link,
        creator: d.creator,
        device: d.device,
        created_at: d.created_at,
        source_label: d.source_label,
        level: d.level,
        view_kind: None,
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
        if body.get(22) != Some(&b'\n') {
            return Err(Error::malformed());
        }
        let receiver = serde_json::from_slice(body.get(23..).ok_or_else(Error::malformed)?)
            .map_err(|_| Error::malformed())?;
        Ok(OpenedDropBox {
            credential,
            receiver,
            provenance: opened.provenance,
        })
    }
}
impl OpenedDropBox {
    /// Seal `content` to the box's receiver. This runs in the poster's own tool: what goes into a
    /// secret box is for the receiver's custodian alone, and no endpoint on the way sees it (§7.11).
    pub fn seal(&self, content: &[u8]) -> Result<Vec<u8>> {
        if content.is_empty() || content.len() > MAX_DEPOSIT - 4096 {
            return Err(Error::malformed());
        }
        let key: rtk_crypto::ClassicAgeRecipient = self
            .receiver
            .age_recipient
            .parse()
            .map_err(|_| Error::malformed())?;
        age::encrypt(&key, content).map_err(|_| Error::malformed())
    }
    pub fn seal_external(&self, content: &[u8]) -> Result<Deposit> {
        if content.len() > MAX_DEPOSIT - 4096 {
            return Err(Error::malformed());
        }
        if self.receiver.secret {
            return Err(Error::denied());
        }
        let key: rtk_crypto::ClassicAgeRecipient = self
            .receiver
            .age_recipient
            .parse()
            .map_err(|_| Error::malformed())?;
        let ciphertext = age::encrypt(&key, content).map_err(|_| Error::malformed())?;
        Ok(Deposit {
            link: self.provenance.statement.link,
            receiver: self.receiver.principal,
            depositor: None,
            secret: false,
            ciphertext,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deposit {
    pub link: LinkId,
    pub receiver: PrincipalId,
    /// Present only for a secret importer, authenticated by its signed authorization.
    pub depositor: Option<PrincipalId>,
    pub secret: bool,
    pub ciphertext: Vec<u8>,
}
impl Deposit {
    /// The public HTTP POST body is a binary or armored age file. The public URL identifies
    /// the link; its bearer is in Authorization. No RCE encoder is needed by an R2 poster.
    pub fn from_age(
        d: &Declaration,
        depositor: Option<PrincipalId>,
        ciphertext: Vec<u8>,
    ) -> Result<Self> {
        let receiver = d
            .receiver
            .as_ref()
            .filter(|_| d.verb == LinkVerb::Post)
            .ok_or_else(Error::denied)?;
        let deposit = Self {
            link: d.link,
            receiver: receiver.principal,
            depositor,
            secret: receiver.secret,
            ciphertext,
        };
        deposit.check(d)?;
        Ok(deposit)
    }
    pub fn seal_external(d: &Declaration, content: &[u8]) -> Result<Self> {
        let receiver = d
            .receiver
            .as_ref()
            .filter(|r| !r.secret)
            .ok_or_else(Error::denied)?;
        if content.len() > MAX_DEPOSIT - 4096 {
            return Err(Error::malformed());
        }
        let key: rtk_crypto::ClassicAgeRecipient = receiver
            .age_recipient
            .parse()
            .map_err(|_| Error::malformed())?;
        Self::from_age(
            d,
            None,
            age::encrypt(&key, content).map_err(|_| Error::malformed())?,
        )
    }
    pub fn from_custodian(
        d: &Declaration,
        depositor: PrincipalId,
        ciphertext: Vec<u8>,
    ) -> Result<Self> {
        if d.receiver.as_ref().is_none_or(|r| !r.secret) {
            return Err(Error::denied());
        }
        Self::from_age(d, Some(depositor), ciphertext)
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
            || self.secret != self.depositor.is_some()
            || self.ciphertext.len() > MAX_DEPOSIT
        {
            return Err(Error::denied());
        }
        crate::linkbox::bounded_age(&self.ciphertext)?;
        Ok(())
    }
    pub fn open_external(
        &self,
        d: &Declaration,
        key: &age::x25519::Identity,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check(d)?;
        if self.secret
            || d.receiver
                .as_ref()
                .is_none_or(|r| r.age_recipient != key.to_public().to_string())
        {
            return Err(Error::denied());
        }
        let binary = crate::linkbox::bounded_age(&self.ciphertext)?;
        Ok(Zeroizing::new(
            age::decrypt(key, &binary).map_err(|_| Error::denied())?,
        ))
    }
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest("ratatoskr.link.deposit/2", self)?)
    }
    pub fn authorize(
        &self,
        certificate: &DeviceCertificate,
        signer: &SigningKey,
    ) -> Result<Signed<DepositorAuthorization>> {
        if Some(certificate.principal) != self.depositor
            || certificate.device_key != signer.verifying_key()
        {
            return Err(Error::denied());
        }
        Ok(Signed::sign(
            DepositorAuthorization {
                link: self.link,
                depositor: certificate.principal,
                device: certificate.device,
                digest: self.digest()?,
            },
            signer,
        )?)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositorAuthorization {
    pub link: LinkId,
    pub depositor: PrincipalId,
    pub device: DeviceId,
    pub digest: [u8; 32],
}
impl Statement for DepositorAuthorization {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.dropbox.depositor/1", KeyClass::Device)
    }
}

/// The receiving endpoint's word that it screened exactly this deposit and takes it into its space
/// with the lowest trust. The broker redeems the link on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositAcceptance {
    pub link: LinkId,
    pub deposit_digest: [u8; 32],
    pub receiver: PrincipalId,
    pub device: DeviceId,
    pub poster: String,
    pub importer: Option<PrincipalId>,
    pub origin: Option<IngestOrigin>,
    pub trust_floor: String,
}
impl Statement for DepositAcceptance {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.dropbox.acceptance/1", KeyClass::Device)
    }
}
impl DepositAcceptance {
    /// The acceptance of `deposit` by the receiver's device `certificate`.
    pub fn of(deposit: &Deposit, certificate: &DeviceCertificate) -> Result<Self> {
        if certificate.principal != deposit.receiver {
            return Err(Error::denied());
        }
        Ok(Self::expected(
            deposit.link,
            deposit.digest()?,
            deposit.depositor,
            certificate,
        ))
    }
    /// The one acceptance the broker redeems on, for a deposit it holds.
    pub(crate) fn expected(
        link: LinkId,
        deposit_digest: [u8; 32],
        depositor: Option<PrincipalId>,
        certificate: &DeviceCertificate,
    ) -> Self {
        Self {
            link,
            deposit_digest,
            receiver: certificate.principal,
            device: certificate.device,
            poster: poster(link),
            importer: depositor,
            origin: depositor.map(|_| IngestOrigin::Import),
            trust_floor: "external".into(),
        }
    }
}
/// Whether a header is what a deposit may land as: a secret box's deposit as the custodian's
/// sealed secret or, while its import waits for the receiver's activation, as a notice that it is
/// held (§7.11); every other as `external`. Never an operation, an effect or a wake.
pub(crate) fn lands_as(header: &rtk_proto::PublicHeader, secret: bool) -> bool {
    (header.kind == Kind::External || (secret && header.kind == Kind::Secret))
        && header.op_class == rtk_types::OpClass::Inform
        && header.effect_class.is_none()
        && header.wake_requested == WakeLevel::None
        && header.wake_targets.is_empty()
        && header.claimed_state_change.is_none()
        && header.budget_claim.is_none()
}
/// Whether `source` names a drop box: what it carries is a deposit, and all of it is its
/// depositor's word.
pub fn deposited(source: &str) -> bool {
    source.starts_with("link:")
}
/// The poster of every deposit in the box `link`: the link, and never a principal (§13.5).
pub fn poster(link: LinkId) -> String {
    format!(
        "link:{}",
        data_encoding::BASE32_NOPAD.encode(link.as_bytes())
    )
}
