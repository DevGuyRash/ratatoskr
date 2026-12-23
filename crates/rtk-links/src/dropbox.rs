//! Link-attributed, untrusted deposits. Secret values go directly from the posting tool to
//! the receiving custodian as age ciphertext; this API only accepts envelopes and handles.
use crate::{
    Error, LinkVerb, Result,
    machine::{Declaration, DropReceiver},
};
use rtk_crypto::{FrankingKey, KeyClass, SigningKey, StatementClass};
use rtk_proto::{DeviceCertificate, IngestOrigin, Signed, Statement};
use rtk_types::{
    DeviceId, HasOutcome, Kind, LinkId, LinkLevel, PrincipalId, SecretHandle, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
pub const MAX_DEPOSIT: usize = 1024 * 1024;
// Both ticket and deposit holders prove possession of a random credential released only
// after complete local decryption. Reuse the same zeroizing, non-serializable value type.
pub use crate::ticket::TicketCredential as DepositCredential;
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
    pub fn seal_external(&self, content: &[u8]) -> Result<Deposit> {
        if content.len() > MAX_DEPOSIT - 4096 {
            return Err(Error::malformed());
        }
        if self.receiver.secret {
            return Err(Error::denied());
        }
        let key: age::x25519::Recipient = self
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
        let key: age::x25519::Recipient = receiver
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

/// An actual screened payload waiting for MLS encryption, with no operation or wake field.
pub struct PreparedDeposit {
    link: LinkId,
    digest: [u8; 32],
    receiver: PrincipalId,
    body: rtk_proto::SealedBody,
    importer: Option<PrincipalId>,
}
impl PreparedDeposit {
    pub fn external(
        d: &Declaration,
        deposit: &Deposit,
        identity: &age::x25519::Identity,
        franking_key: FrankingKey,
        now: Timestamp,
        screen: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        let content = deposit.open_external(d, identity)?;
        screen(&content)?;
        let digest = deposit.digest()?;
        let payload = rtk_proto::Payload::External(rtk_proto::ExternalPayload {
            source: poster(d.link),
            event_id: data_encoding::HEXLOWER.encode(&digest),
            content: content.to_vec(),
            received_at: now,
        });
        Ok(Self {
            link: d.link,
            digest,
            receiver: deposit.receiver,
            body: rtk_proto::SealedBody::new(payload, franking_key),
            importer: None,
        })
    }
    /// `payload` comes from the receiver's authenticated custodian ingest connection; it
    /// contains sealed envelopes and a handle, never the imported value. The depositor's
    /// current authenticated certificate verifies a signature over this exact ciphertext.
    pub fn secret(
        d: &Declaration,
        deposit: &Deposit,
        authorization: &Signed<DepositorAuthorization>,
        certificate: &DeviceCertificate,
        payload: rtk_proto::SecretPayload,
        franking_key: FrankingKey,
        screen: impl FnOnce(&SecretHandle) -> Result<()>,
    ) -> Result<Self> {
        deposit.check(d)?;
        let a = authorization.verify(&certificate.device_key)?;
        let digest = deposit.digest()?;
        if !deposit.secret
            || a.link != d.link
            || Some(a.depositor) != deposit.depositor
            || Some(certificate.principal) != deposit.depositor
            || a.device != certificate.device
            || a.digest != digest
        {
            return Err(Error::denied());
        }
        screen(&payload.handle)?;
        Ok(Self {
            link: d.link,
            digest,
            receiver: deposit.receiver,
            body: rtk_proto::SealedBody::new(rtk_proto::Payload::Secret(payload), franking_key),
            importer: deposit.depositor,
        })
    }
    /// Run in the receiving endpoint's MLS transaction on its blocking/crypto worker.
    /// This path constructs the actual body and header before encrypting; pre-sealed bytes
    /// and an `accepted` assertion cannot bypass the landing rules.
    pub fn seal<K: rtk_mls::MlsKv>(
        self,
        mut header: rtk_proto::PublicHeader,
        certificate: &DeviceCertificate,
        group: &rtk_mls::Group,
        provider: &rtk_mls::Provider<'_, K>,
        signer: &rtk_mls::DeviceSigner,
        validation: &rtk_mls::Validation<'_>,
    ) -> Result<ScreenedDeposit> {
        if certificate.principal != self.receiver
            || certificate.device != header.sender_device
            || certificate.device_key != signer.verifying_key().map_err(mls_error)?
            || header.space != group.space()
        {
            return Err(Error::denied());
        }
        header.kind = if self.importer.is_some() {
            Kind::Secret
        } else {
            Kind::External
        };
        header.op_class = rtk_types::OpClass::Inform;
        header.effect_class = None;
        header.wake_requested = WakeLevel::None;
        header.wake_targets.clear();
        header.claimed_state_change = None;
        header.budget_claim = None;
        let (size, plaintext) = self.body.to_plaintext(&[])?;
        header.size_bucket = size;
        header.content_commitment = rtk_crypto::commit(
            &self.body.franking_key,
            &header.commitment_input()?,
            &self.body.encode()?,
        );
        header.validate()?;
        let header = signer.sign_statement(header).map_err(mls_error)?;
        let ciphertext = group
            .encrypt(provider, signer, &header, &plaintext, validation)
            .map_err(mls_error)?;
        let receipt = signer
            .sign_statement(DepositScreen {
                link: self.link,
                deposit_digest: self.digest,
                receiver: self.receiver,
                device: certificate.device,
                poster: poster(self.link),
                importer: self.importer,
                origin: self.importer.map(|_| IngestOrigin::Import),
                trust_floor: "external".into(),
                message_digest: rtk_proto::tagged_digest(
                    "ratatoskr.dropbox.message/1",
                    &(&header, &ciphertext),
                )?,
            })
            .map_err(mls_error)?;
        Ok(ScreenedDeposit {
            receipt,
            header,
            ciphertext,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositScreen {
    pub link: LinkId,
    pub deposit_digest: [u8; 32],
    pub receiver: PrincipalId,
    pub device: DeviceId,
    pub poster: String,
    pub importer: Option<PrincipalId>,
    pub origin: Option<IngestOrigin>,
    pub trust_floor: String,
    pub message_digest: [u8; 32],
}
impl Statement for DepositScreen {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.dropbox.screen/1", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenedDeposit {
    pub receipt: Signed<DepositScreen>,
    pub header: rtk_proto::SignedHeader,
    pub ciphertext: Vec<u8>,
}
impl ScreenedDeposit {
    pub fn verify(
        &self,
        d: &Declaration,
        deposit: &Deposit,
        receiver: &DeviceCertificate,
    ) -> Result<()> {
        deposit.check(d)?;
        let s = self.receipt.verify(&receiver.device_key)?;
        let h = self.header.verify(&receiver.device_key)?;
        if receiver.principal != deposit.receiver
            || receiver.device != s.device
            || h.sender_device != s.device
            || h.space != d.space
            || s.receiver != deposit.receiver
            || s.link != d.link
            || s.deposit_digest != deposit.digest()?
            || s.poster != poster(d.link)
            || s.trust_floor != "external"
            || s.importer != deposit.depositor
            || s.origin != deposit.secret.then_some(IngestOrigin::Import)
            // A secret box's deposit lands as the custodian's sealed secret, or, while its import
            // waits for the receiver's activation, as a notice that it is held (§7.11).
            || !(h.kind == Kind::External || (deposit.secret && h.kind == Kind::Secret))
            || h.op_class != rtk_types::OpClass::Inform
            || h.effect_class.is_some()
            || h.wake_requested != WakeLevel::None
            || !h.wake_targets.is_empty()
            || self.ciphertext.len() > MAX_DEPOSIT + 8192
            || s.message_digest
                != rtk_proto::tagged_digest(
                    "ratatoskr.dropbox.message/1",
                    &(&self.header, &self.ciphertext),
                )?
        {
            return Err(Error::denied());
        }
        Ok(())
    }
}
/// Whether `source` names a drop box: what it carries is a deposit, and all of it is its
/// depositor's word.
pub fn deposited(source: &str) -> bool {
    source.starts_with("link:")
}
fn poster(link: LinkId) -> String {
    format!(
        "link:{}",
        data_encoding::BASE32_NOPAD.encode(link.as_bytes())
    )
}
fn mls_error(error: rtk_mls::Error) -> Error {
    Error::new(error.outcome(), "deposit MLS sealing")
}
