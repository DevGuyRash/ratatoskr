//! MIME parsing, and mail encrypted with OpenPGP or S/MIME under header protection (§17.6). SMTP/IMAP live in the custodian.
use crate::error::malformed;
use crate::ingest::SignatureRefusal;
use crate::{Error, Result};
use rtk_types::Outcome;

pub use crate::registration::{RELAY_LABEL, UNPROTECTED_FIELDS};
pub const OUTER_SUBJECT: &str = "Encrypted message";
/// The subject of a mirrored message's mail.
pub const MIRROR_SUBJECT: &str = "Ratatoskr message";
pub const UNAUTHENTICATED_SENDER: &str = "unauthenticated";
pub const EVIDENCE: rtk_types::EvidenceStatus = rtk_types::EvidenceStatus::Unreviewed;

#[cfg(feature = "openpgp")]
pub struct BoundEmailSigner {
    certificate: pgp::composed::SignedPublicKey,
    fingerprint: Vec<u8>,
    principal: rtk_types::PrincipalId,
    expires: rtk_types::Timestamp,
}
#[cfg(feature = "openpgp")]
impl BoundEmailSigner {
    /// The fingerprint and principal must come from the current §4.11 binding. Reuse the
    /// crypto crate's signing-key eligibility, revocation and subkey back-signature checks.
    pub fn parse(
        armored: &str,
        fingerprint: Vec<u8>,
        principal: rtk_types::PrincipalId,
        binding_expiry: rtk_types::Timestamp,
    ) -> Result<Self> {
        let checked =
            rtk_crypto::OpenPgpCert::from_armored(armored).map_err(crate::error::mapped)?;
        let expiry = checked
            .signing_key_expiry(&fingerprint)
            .map_err(crate::error::mapped)?;
        let expires = match expiry {
            Some(t) => {
                let millis = t
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(malformed)?
                    .as_millis();
                binding_expiry.min(rtk_types::Timestamp::from_millis(
                    u64::try_from(millis).map_err(malformed)?,
                ))
            }
            None => binding_expiry,
        };
        let certificate = checked.into_public_key();
        Ok(Self {
            certificate,
            fingerprint,
            principal,
            expires,
        })
    }
    /// Verify the exact signed MIME entity, on the caller's ComputePool. The enclosing mail's
    /// unsigned From/Subject headers cannot supply identity or upgrade this trust result.
    pub fn verify_mime(
        &self,
        mime: &[u8],
        signature: &str,
        now: rtk_types::Timestamp,
    ) -> Result<crate::ingest::Trust> {
        use pgp::types::KeyDetails;
        if now >= self.expires {
            return Err(Outcome::PolicyInputStale.into());
        }
        if mime.len() > 256 * 1024 || signature.len() > 64 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let sig = rtk_crypto::parse_openpgp_signature(signature).map_err(malformed)?;
        if !matches!(
            sig.signature.typ(),
            Some(pgp::packet::SignatureType::Binary | pgp::packet::SignatureType::Text)
        ) {
            return Err(Outcome::SignatureInvalid.into());
        }
        let result = if self.certificate.primary_key.fingerprint().as_bytes() == self.fingerprint {
            sig.verify(&self.certificate.primary_key, mime)
        } else {
            let sub = self
                .certificate
                .public_subkeys
                .iter()
                .find(|k| k.key.fingerprint().as_bytes() == self.fingerprint)
                .ok_or(Error(Outcome::SignatureInvalid))?;
            sig.verify(&sub.key, mime)
        };
        result.map_err(|_| Error(Outcome::SignatureInvalid))?;
        Ok(crate::ingest::Trust::MemberVerified {
            principal: self.principal,
        })
    }
}

/// A signature on received mail, and the exact entity it covers. It claims a key and nothing about
/// a person: the key's own live binding says whose it is (PRD §4.11).
#[cfg(any(feature = "openpgp", feature = "smime"))]
pub struct SignedMail {
    entity: std::ops::Range<usize>,
    signature: Claimed,
}
#[cfg(any(feature = "openpgp", feature = "smime"))]
enum Claimed {
    #[cfg(feature = "openpgp")]
    OpenPgp {
        armored: String,
        /// Certificates the mail itself carries. Where one came from does not matter: a binding
        /// names its keys, and its own signatures tie them together.
        certificates: Vec<String>,
    },
    #[cfg(feature = "smime")]
    Smime(Vec<u8>),
}
/// A key a received mail is validly signed with.
#[cfg(any(feature = "openpgp", feature = "smime"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailKey {
    /// The key as a role binding names it.
    pub id: Vec<u8>,
    /// When the key itself stops being valid, if it says.
    pub expires: Option<rtk_types::Timestamp>,
    /// The OpenPGP certificate it was checked against.
    pub certificate: Option<String>,
    /// When its holder says the mail was signed, under that signature.
    pub signed_at: Option<rtk_types::Timestamp>,
}
/// Whether a signature its member made still makes this mail that member's words here and now
/// (PRD §17.6 inbound flow, "inside its replay window"; the window is
/// [`rtk_types::defaults::MAIL_SIGNATURE_WINDOW`]). A signature proves who wrote a mail, not that it was
/// written for this bridge or recently, so whoever ever received one could send it again.
/// Deduplication stops only a second copy. Whether the signature names the bridge as a recipient:
/// one that names nobody proves who wrote the mail and not for whom, and is accepted as that.
#[cfg(any(feature = "openpgp", feature = "smime"))]
fn addressed(
    entity: &[u8],
    signed_at: Option<rtk_types::Timestamp>,
    bridge: &str,
    now: rtk_types::Timestamp,
) -> Result<std::result::Result<bool, SignatureRefusal>> {
    use mailparse::MailHeaderMap;
    use rtk_types::defaults::{MAIL_SIGNATURE_WINDOW, SIGNATURE_FRESHNESS};
    let Some(signed_at) = signed_at else {
        return Ok(Err(SignatureRefusal::Undated));
    };
    // A sender's clock may run a little ahead.
    if signed_at > now.saturating_add(SIGNATURE_FRESHNESS)
        || now > signed_at.saturating_add(MAIL_SIGNATURE_WINDOW)
    {
        return Ok(Err(SignatureRefusal::OutsideWindow));
    }
    // A client that protects its headers signs the recipients too (RFC 9788).
    let (headers, _) = mailparse::parse_headers(entity).map_err(malformed)?;
    let mut named = false;
    for value in ["To", "Cc", "Bcc"]
        .iter()
        .flat_map(|name| headers.get_all_values(name))
    {
        named = true;
        for recipient in mailparse::addrparse(&value).map_err(malformed)?.iter() {
            let here = |single: &mailparse::SingleInfo| single.addr.eq_ignore_ascii_case(bridge);
            if match recipient {
                mailparse::MailAddr::Single(single) => here(single),
                mailparse::MailAddr::Group(group) => group.addrs.iter().any(here),
            } {
                return Ok(Ok(true));
            }
        }
    }
    Ok(if named {
        Err(SignatureRefusal::OtherRecipients)
    } else {
        Ok(false)
    })
}
/// When an OpenPGP signature says it was made. The caller has verified it, and the time is part of
/// what is signed.
#[cfg(feature = "openpgp")]
fn openpgp_signed_at(armored: &str) -> Option<rtk_types::Timestamp> {
    let signature = rtk_crypto::parse_openpgp_signature(armored).ok()?;
    let created = signature.signature.created()?;
    Some(rtk_types::Timestamp::from_millis(
        u64::from(created.as_secs()) * 1000,
    ))
}
#[cfg(any(feature = "openpgp", feature = "smime"))]
impl SignedMail {
    /// The signature of a `multipart/signed` mail, or `None` when it carries none this build can
    /// check. A signature inside a forwarded or attached message is not the mail's own.
    pub fn find(mime: &[u8]) -> Result<Option<Self>> {
        if mime.len() > 512 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let parsed = mailparse::parse_mail(mime).map_err(malformed)?;
        let [entity, signature] = parsed.subparts.as_slice() else {
            return Ok(None);
        };
        if parsed.ctype.mimetype != "multipart/signed" {
            return Ok(None);
        }
        let claimed = match signature.ctype.mimetype.as_str() {
            #[cfg(feature = "openpgp")]
            "application/pgp-signature" => Claimed::OpenPgp {
                armored: signature.get_body().map_err(malformed)?,
                certificates: carried_certificates(&parsed),
            },
            #[cfg(feature = "smime")]
            "application/pkcs7-signature" | "application/x-pkcs7-signature" => {
                Claimed::Smime(signature.get_body_raw().map_err(malformed)?)
            }
            _ => return Ok(None),
        };
        // The entity's exact bytes, as they arrived: a signature covers nothing reconstructed.
        let start = (entity.raw_bytes.as_ptr() as usize)
            .checked_sub(mime.as_ptr() as usize)
            .filter(|start| start + entity.raw_bytes.len() <= mime.len())
            .ok_or(Error(Outcome::Malformed))?;
        Ok(Some(Self {
            entity: start..start + entity.raw_bytes.len(),
            signature: claimed,
        }))
    }

    /// The key this mail is validly signed with, checked on the caller's compute pool. `known`
    /// are certificates seen before; they are tried after the ones the mail carries.
    #[allow(unused_variables)]
    pub fn key(&self, mime: &[u8], known: &[String], now: rtk_types::Timestamp) -> Result<MailKey> {
        let entity = mime
            .get(self.entity.clone())
            .ok_or(Error(Outcome::Malformed))?;
        match &self.signature {
            #[cfg(feature = "openpgp")]
            Claimed::OpenPgp {
                armored,
                certificates,
            } => {
                let mut refused = Error(Outcome::NotFound);
                for certificate in certificates.iter().chain(known) {
                    match openpgp_key(entity, armored, certificate, now) {
                        Ok(key) => return Ok(key),
                        Err(error) => refused = error,
                    }
                }
                Err(refused)
            }
            #[cfg(feature = "smime")]
            Claimed::Smime(signature) => {
                // RFC 8551 §3.1: what is signed has canonical line endings, whatever the mailbox
                // stores.
                let signer = rtk_crypto::verify_smime_detached(&canonical(entity), signature, now)
                    .map_err(crate::error::mapped)?;
                Ok(MailKey {
                    id: rtk_proto::KeyMaterial::X509 { spki: signer.spki }
                        .id()
                        .map_err(crate::error::mapped)?
                        .0
                        .to_vec(),
                    expires: Some(signer.not_after),
                    certificate: None,
                    signed_at: signer.signed_at,
                })
            }
        }
    }
}
/// `entity` with CRLF line endings.
#[cfg(any(feature = "openpgp", feature = "smime"))]
fn canonical(entity: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entity.len() + 64);
    let mut last = 0;
    for byte in entity {
        if *byte == b'\n' && last != b'\r' {
            out.push(b'\r');
        }
        out.push(*byte);
        last = *byte;
    }
    out
}
/// The signing key of `certificate` that made `armored`, once its eligibility, bindings and
/// revocations are checked as for any external signer.
#[cfg(feature = "openpgp")]
fn openpgp_key(
    entity: &[u8],
    armored: &str,
    certificate: &str,
    now: rtk_types::Timestamp,
) -> Result<MailKey> {
    use pgp::types::KeyDetails;
    if armored.len() > 64 * 1024 || certificate.len() > MAX_CERTIFICATE {
        return Err(Outcome::Malformed.into());
    }
    let signature = rtk_crypto::parse_openpgp_signature(armored).map_err(malformed)?;
    let parsed = rtk_crypto::OpenPgpCert::from_armored(certificate)
        .map_err(malformed)?
        .into_public_key();
    let primary = parsed.primary_key.fingerprint().as_bytes().to_vec();
    // The signature says which key made it; every key of the certificate is asked when it does not.
    let claimed: Vec<Vec<u8>> = signature
        .signature
        .issuer_fingerprint()
        .into_iter()
        .map(|fingerprint| fingerprint.as_bytes().to_vec())
        .collect();
    let keys = std::iter::once(primary.clone()).chain(
        parsed
            .public_subkeys
            .iter()
            .map(|sub| sub.key.fingerprint().as_bytes().to_vec()),
    );
    for fingerprint in keys.filter(|key| claimed.is_empty() || claimed.contains(key)) {
        let id = rtk_proto::KeyMaterial::OpenPgp {
            fingerprint: fingerprint.clone(),
            primary: primary.clone(),
        }
        .id()
        .map_err(crate::error::mapped)?
        .0
        .to_vec();
        // No principal is claimed here: the binding of this key, looked up next, names one.
        let Ok(signer) = BoundEmailSigner::parse(
            certificate,
            fingerprint,
            rtk_types::PrincipalId::from_bytes([0; 16]),
            rtk_types::Timestamp::from_millis(u64::MAX),
        ) else {
            continue;
        };
        if signer.verify_mime(&canonical(entity), armored, now).is_ok()
            || signer.verify_mime(entity, armored, now).is_ok()
        {
            return Ok(MailKey {
                id,
                expires: (signer.expires != rtk_types::Timestamp::from_millis(u64::MAX))
                    .then_some(signer.expires),
                certificate: Some(certificate.to_owned()),
                signed_at: openpgp_signed_at(armored),
            });
        }
    }
    Err(Outcome::SignatureInvalid.into())
}
#[cfg(feature = "openpgp")]
const MAX_CERTIFICATE: usize = 256 * 1024;
/// The OpenPGP certificates a mail carries: attached (`application/pgp-keys`) or in its Autocrypt
/// header, which is where mail clients put the sender's own.
#[cfg(feature = "openpgp")]
fn carried_certificates(mail: &mailparse::ParsedMail<'_>) -> Vec<String> {
    use mailparse::MailHeaderMap;
    fn attached(mail: &mailparse::ParsedMail<'_>, depth: usize, out: &mut Vec<String>) {
        if depth > 8 || out.len() >= 4 {
            return;
        }
        if mail.ctype.mimetype == "application/pgp-keys"
            && let Ok(certificate) = mail.get_body()
        {
            out.push(certificate);
        }
        for part in &mail.subparts {
            attached(part, depth + 1, out);
        }
    }
    let mut out = Vec::new();
    if let Some(value) = mail.headers.get_first_value("Autocrypt")
        && let Some(data) = value
            .split(';')
            .filter_map(|field| field.trim().strip_prefix("keydata="))
            .next()
    {
        let data: String = data.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(bytes) = data_encoding::BASE64.decode(data.as_bytes())
            && let Ok(certificate) = {
                rtk_crypto::OpenPgpCert::from_binary(&bytes)
                    .map(rtk_crypto::OpenPgpCert::into_public_key)
            }
            && let Ok(armored) = certificate.to_armored_string(Default::default())
        {
            out.push(armored);
        }
    }
    attached(mail, 0, &mut out);
    out.retain(|certificate| certificate.len() <= MAX_CERTIFICATE);
    out
}

fn filename_parameter(name: &str) -> String {
    url::form_urlencoded::byte_serialize(name.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}
fn address(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 254
        || !s.contains('@')
        || !s.is_ascii()
        || s.bytes()
            .any(|b| b.is_ascii_control() || b"<> \"\\".contains(&b))
    {
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}
#[cfg(any(feature = "openpgp", feature = "smime"))]
pub struct BoundEncryptionKey {
    key: EncryptionKey,
    pub principal: rtk_types::PrincipalId,
    pub valid_until: rtk_types::Timestamp,
}
#[cfg(any(feature = "openpgp", feature = "smime"))]
enum EncryptionKey {
    #[cfg(feature = "openpgp")]
    OpenPgp(Box<pgp::packet::PublicSubkey>),
    #[cfg(feature = "smime")]
    Smime(Box<rtk_crypto::SmimeRecipient>),
}
#[cfg(feature = "openpgp")]
impl BoundEncryptionKey {
    /// The caller supplies the fingerprint from the principal's verified external-key binding.
    /// The certificate must contain a valid encryption subkey binding, never an arbitrary key.
    /// A subkey whose algorithm `rtk-crypto` does not encrypt to is `policy-denied`; this is the
    /// only way to make the key [`protect`] takes, so nothing encrypts to one.
    pub fn parse(
        armored: &str,
        fingerprint: &[u8],
        principal: rtk_types::PrincipalId,
        valid_until: rtk_types::Timestamp,
    ) -> Result<Self> {
        Self::from_certificate(
            Self::certificate(armored)?,
            fingerprint,
            principal,
            valid_until,
        )
    }

    fn certificate(armored: &str) -> Result<rtk_crypto::OpenPgpCert> {
        rtk_crypto::OpenPgpCert::from_armored(armored)
            .and_then(rtk_crypto::OpenPgpCert::verify_mail_bindings)
            .map_err(crate::error::mapped)
    }

    fn from_certificate(
        cert: rtk_crypto::OpenPgpCert,
        fingerprint: &[u8],
        principal: rtk_types::PrincipalId,
        valid_until: rtk_types::Timestamp,
    ) -> Result<Self> {
        use pgp::types::KeyDetails;
        let algorithm = cert.check_encryption_algorithm(fingerprint);
        let cert = cert.into_public_key();
        if !cert.details.revocation_signatures.is_empty() {
            return Err(Outcome::PolicyDenied.into());
        }
        let sub = cert
            .public_subkeys
            .into_iter()
            .find(|s| s.key.fingerprint().as_bytes() == fingerprint)
            .ok_or(Error(Outcome::SignatureInvalid))?;
        if sub
            .signatures
            .iter()
            .any(|s| s.typ() == Some(pgp::packet::SignatureType::SubkeyRevocation))
            || !sub
                .signatures
                .iter()
                .any(|s| s.key_flags().encrypt_comms() || s.key_flags().encrypt_storage())
        {
            return Err(Outcome::PolicyDenied.into());
        }
        algorithm.map_err(crate::error::mapped)?;
        Ok(Self {
            key: EncryptionKey::OpenPgp(Box::new(sub.key)),
            principal,
            valid_until,
        })
    }
}
#[cfg(any(feature = "openpgp", feature = "smime"))]
impl BoundEncryptionKey {
    /// The key a live mail-encryption binding names, out of the text of its certificate: an
    /// armored OpenPGP one, or the PEM of an S/MIME one (PRD §4.11, §17.6). Where the certificate
    /// came from does not matter, since the binding says which key is meant.
    pub fn from_binding(
        certificate: &str,
        binding: &rtk_sdk::MailEncryptionBinding,
        now: rtk_types::Timestamp,
    ) -> Result<Self> {
        let valid_until = binding.expires_at.ok_or(Error(Outcome::PolicyDenied))?;
        if certificate.contains("-----BEGIN CERTIFICATE-----") {
            #[cfg(feature = "smime")]
            return Self::from_smime_binding(certificate, binding, valid_until, now);
            #[cfg(not(feature = "smime"))]
            return Err(Outcome::CapabilityAbsent.into());
        }
        #[cfg(feature = "openpgp")]
        return Self::from_openpgp_binding(certificate, binding, valid_until, now);
        #[cfg(not(feature = "openpgp"))]
        Err(Outcome::CapabilityAbsent.into())
    }

    /// The key of the one certificate given, when it is the bound one, valid until the earlier of
    /// the certificate's end and the binding's.
    #[cfg(feature = "smime")]
    fn from_smime_binding(
        certificate: &str,
        binding: &rtk_sdk::MailEncryptionBinding,
        valid_until: rtk_types::Timestamp,
        now: rtk_types::Timestamp,
    ) -> Result<Self> {
        let recipient = rtk_crypto::SmimeRecipient::from_pem(certificate, now).map_err(
            |error| match error {
                rtk_crypto::CryptoError::Malformed => Outcome::Malformed,
                _ => Outcome::PolicyDenied,
            },
        )?;
        let spki = recipient.spki().map_err(crate::error::mapped)?;
        let id = rtk_proto::KeyMaterial::X509 { spki }.id();
        if !id.is_ok_and(|id| id.0.as_slice() == binding.fingerprint.as_slice()) {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok(Self {
            valid_until: valid_until.min(recipient.not_after()),
            key: EncryptionKey::Smime(Box::new(recipient)),
            principal: binding.principal,
        })
    }

    /// The encryption subkey of the certificate a live mail-encryption binding names (PRD §4.11,
    /// §17.6). The binding names the certificate's signing key with its primary, so the
    /// certificate is the bound one only when one of its keys, with its primary, is that key; the
    /// certificate's own verified binding signatures then tie the encryption subkey to it. Where
    /// the certificate came from therefore does not matter, and nothing outside it is trusted.
    /// The encryption subkey is the one the certificate currently binds for encryption at `now`
    /// (never a revoked or expired one), valid until the earlier of its own expiry and the
    /// binding's.
    #[cfg(feature = "openpgp")]
    fn from_openpgp_binding(
        armored: &str,
        binding: &rtk_sdk::MailEncryptionBinding,
        valid_until: rtk_types::Timestamp,
        now: rtk_types::Timestamp,
    ) -> Result<Self> {
        let cert = Self::certificate(armored)?;
        let primary = cert.fingerprint();
        let named = |fingerprint: &[u8]| {
            rtk_proto::KeyMaterial::OpenPgp {
                fingerprint: fingerprint.to_vec(),
                primary: primary.clone(),
            }
            .id()
            .is_ok_and(|id| id.0.as_slice() == binding.fingerprint.as_slice())
        };
        if !named(&primary) && !cert.subkey_fingerprints().iter().any(|sub| named(sub)) {
            return Err(Outcome::SignatureInvalid.into());
        }
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_millis(now.as_millis());
        let (encryption, expires) = cert
            .encryption_subkey(at)
            .map_err(|_| Error(Outcome::PolicyDenied))?;
        let valid_until = match expires {
            Some(expires) => {
                let millis = expires
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(malformed)?
                    .as_millis();
                valid_until.min(rtk_types::Timestamp::from_millis(
                    u64::try_from(millis).map_err(malformed)?,
                ))
            }
            None => valid_until,
        };
        Self::from_certificate(cert, &encryption, binding.principal, valid_until)
    }
}
#[cfg(any(feature = "openpgp", feature = "smime"))]
pub struct ProtectedMail {
    bytes: Vec<u8>,
    thread: MailThread,
}
/// The host part of every `Message-ID` a bridge gives.
const MAIL_HOST: &str = "@ratatoskr.invalid>";
/// The most mails a `References` field names.
const MAX_REFERENCES: usize = 32;

/// A mail's place in its thread, in random identifiers: they tell who answers whom, and nothing else
/// (PRD §17.6).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MailThread {
    id: String,
    ancestors: Vec<String>,
}
impl MailThread {
    pub fn id(&self) -> &str {
        &self.id
    }
    /// The first mail of its thread, which every later one names.
    pub(crate) fn root(&self) -> &str {
        self.ancestors.first().unwrap_or(&self.id)
    }
    /// The next mail after `parent`, or the first of a thread. It names the first mail and the newest
    /// ones, however long the thread is.
    pub(crate) fn following(parent: Option<&Self>, rng: &mut dyn rtk_crypto::Rng) -> Self {
        let mut nonce = [0; 16];
        rng.fill_bytes(&mut nonce);
        let mut ancestors: Vec<_> = parent
            .into_iter()
            .flat_map(|parent| parent.ancestors.iter().chain([&parent.id]).cloned())
            .collect();
        if ancestors.len() > MAX_REFERENCES {
            ancestors.drain(1..=ancestors.len() - MAX_REFERENCES);
        }
        Self {
            id: data_encoding::HEXLOWER.encode(&nonce),
            ancestors,
        }
    }
    fn fields(&self) -> Vec<(&'static str, String)> {
        let named = |id: &String| format!("<{id}{MAIL_HOST}");
        let mut fields = vec![("Message-ID", named(&self.id))];
        if let Some(parent) = self.ancestors.last() {
            let references: Vec<_> = self.ancestors.iter().map(named).collect();
            fields.push(("In-Reply-To", named(parent)));
            fields.push(("References", references.join("\r\n ")));
        }
        fields
    }
}

/// What somebody is told whose address stands on a mail that asks something of the bridge, which
/// proves nothing yet. The words are fixed: whoever wrote the mail chooses none of them.
pub const PROVE: &str = "Somebody asked this bridge for something in your name. If it was you, answer this mail and write your request as its first line, such as `talk name@org`. Otherwise do nothing.";

/// What a mirrored mail says of its place: the title of its thread, and the mails before it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MailHead {
    pub subject: String,
    pub thread: MailThread,
}
#[cfg(any(feature = "openpgp", feature = "smime"))]
impl ProtectedMail {
    pub(crate) fn into_parts(self) -> (Vec<u8>, MailThread) {
        (self.bytes, self.thread)
    }
    pub fn thread(&self) -> &MailThread {
        &self.thread
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
/// A subject as one header line can carry it.
pub(crate) fn subject(title: &str) -> String {
    let title = &title[..title.floor_char_boundary(998)];
    title.replace(char::is_control, " ")
}

fn encoded_subject(mut text: &str) -> String {
    // Fold between RFC 2047 encoded words. Each word contains whole UTF-8 characters.
    let mut header = String::new();
    while !text.is_empty() {
        let at = text.floor_char_boundary(39);
        if !header.is_empty() {
            header.push_str("\r\n ");
        }
        header.push_str("=?UTF-8?B?");
        header.push_str(&data_encoding::BASE64.encode(&text.as_bytes()[..at]));
        header.push_str("?=");
        text = &text[at..];
    }
    header
}

fn mime_parts(
    message: &mut String,
    boundary: &str,
    text: &str,
    files: &[crate::outbound::File],
    max_file: usize,
) -> Result<()> {
    if text.len() > 32 * 1024 || files.len() > 16 {
        return Err(Outcome::Malformed.into());
    }
    message.push_str(&format!("--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"));
    let encode = |out: &mut String, body: &[u8]| {
        if body.is_empty() {
            out.push_str("\r\n");
        } else {
            out.push_str(&data_encoding::BASE64_MIME.encode(body));
        }
    };
    encode(message, text.as_bytes());
    for file in files {
        if file.name.len() > 255
            || file.name.chars().any(char::is_control)
            || file.bytes.len() > max_file
        {
            return Err(Outcome::Malformed.into());
        }
        message.push_str(&format!("--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=UTF-8''{}\r\nContent-Transfer-Encoding: base64\r\n\r\n",filename_parameter(&file.name)));
        encode(message, &file.bytes);
    }
    message.push_str(&format!("--{boundary}--\r\n"));
    Ok(())
}

#[cfg(any(feature = "openpgp", feature = "smime"))]
#[allow(clippy::too_many_arguments)]
pub fn protect(
    from: &str,
    to: &str,
    date: &str,
    subject: &str,
    text: &str,
    files: &[crate::outbound::File],
    key: &BoundEncryptionKey,
    now: rtk_types::Timestamp,
    rng: &mut dyn rtk_crypto::Rng,
    parent: Option<&MailThread>,
) -> Result<ProtectedMail> {
    address(from)?;
    address(to)?;
    if now >= key.valid_until {
        return Err(Outcome::PolicyInputStale.into());
    }
    if date.is_empty()
        || !date.is_ascii()
        || date.len() > 78
        || date.chars().any(char::is_control)
        || subject.len() > 998
        || subject.chars().any(char::is_control)
    {
        return Err(Outcome::Malformed.into());
    }
    let mut nonce = [0; 16];
    rng.fill_bytes(&mut nonce);
    let boundary = data_encoding::HEXLOWER.encode(&nonce);
    let thread = MailThread::following(parent, rng);
    // RFC 9788 §5.2.1: render non-structural fields once, recording every
    // visible value in the encrypted payload, including the obscured subject.
    let mut fields = vec![
        ("From", from.to_owned()),
        ("To", to.to_owned()),
        ("Date", date.to_owned()),
        ("Subject", OUTER_SUBJECT.to_owned()),
    ];
    fields.extend(thread.fields());
    let mut public = String::new();
    let mut inner = zeroize::Zeroizing::new(String::new());
    for (name, value) in &fields {
        public.push_str(&format!("{name}: {value}\r\n"));
        let actual = if *name == "Subject" {
            encoded_subject(subject)
        } else {
            value.clone()
        };
        inner.push_str(&format!(
            "{name}: {actual}\r\nHP-Outer: {name}: {value}\r\n"
        ));
    }
    inner.push_str(&format!(
        "Content-Type: multipart/mixed; hp=\"cipher\"; boundary=\"{boundary}\"\r\n\r\n"
    ));
    mime_parts(&mut inner, &boundary, text, files, 16 * 1024 * 1024)?;
    let body = match &key.key {
        #[cfg(feature = "openpgp")]
        EncryptionKey::OpenPgp(key) => pgp_mime(key, inner.as_bytes(), rng)?,
        // One part, whose type says nothing but that it is encrypted (RFC 8551 §3.4).
        #[cfg(feature = "smime")]
        EncryptionKey::Smime(key) => format!(
            "Content-Type: application/pkcs7-mime; smime-type=authEnveloped-data; name=\"smime.p7m\"\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
            data_encoding::BASE64_MIME.encode(
                &key.encrypt(inner.as_bytes(), rng)
                    .map_err(crate::error::mapped)?
            )
        ),
    };
    let wire = format!("{public}MIME-Version: 1.0\r\n{body}");
    Ok(ProtectedMail {
        bytes: wire.into_bytes(),
        thread,
    })
}

#[cfg(feature = "openpgp")]
fn pgp_mime(
    key: &pgp::packet::PublicSubkey,
    inner: &[u8],
    mut rng: &mut dyn rtk_crypto::Rng,
) -> Result<String> {
    let mut builder = pgp::composed::MessageBuilder::from_bytes("", inner.to_vec())
        .seipd_v1(&mut rng, pgp::crypto::sym::SymmetricKeyAlgorithm::AES256);
    builder.encrypt_to_key(&mut rng, key).map_err(malformed)?;
    let encrypted = builder
        .to_armored_string(&mut rng, Default::default())
        .map_err(malformed)?;
    let mut nonce = [0; 16];
    rng.fill_bytes(&mut nonce);
    let outer = data_encoding::HEXLOWER.encode(&nonce);
    // PGP/MIME's control part carries only its version; the sole content-bearing part is encrypted.
    Ok(format!(
        "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{outer}\"\r\n\r\n--{outer}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--{outer}\r\nContent-Type: application/octet-stream\r\n\r\n{encrypted}\r\n--{outer}--\r\n"
    ))
}

/// Plain mirror MIME. The caller has already applied author consent and secret/burn filtering. A
/// mail without a `head` is the bridge's own statement, in no thread.
pub fn mirror_mail(
    from: &str,
    to: &str,
    head: Option<&MailHead>,
    text: &str,
    files: &[crate::outbound::File],
) -> Result<Vec<u8>> {
    address(from)?;
    address(to)?;
    let boundary = "ratatoskr-mirror-part";
    let subject = match head {
        Some(head) if head.subject != MIRROR_SUBJECT => encoded_subject(&head.subject),
        _ => MIRROR_SUBJECT.into(),
    };
    let thread: String = head
        .map(|head| head.thread.fields())
        .unwrap_or_default()
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    let mut message = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\n{thread}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
    );
    mime_parts(
        &mut message,
        boundary,
        text,
        files,
        rtk_custodian::adapter::platform::MAX_FILE,
    )?;
    Ok(message.into_bytes())
}

/// Parsed mail is data, not a verified platform event. Only the authenticated mailbox
/// driver supplies an ingress event; a bound OpenPGP signature can raise its provenance.
pub struct ReceivedMail {
    pub(crate) bridge_origin: bool,
    pub(crate) signed_digest: Option<[u8; 32]>,
    pub from: String,
    /// The address its header names. Anybody can write any: it is shown as a claim to whoever is
    /// asked to decide a command, and identifies nobody.
    pub(crate) claimed_from: String,
    pub text: String,
    pub files: Vec<crate::outbound::File>,
    pub operation: Option<crate::identity::Operation>,
    pub trust: crate::ingest::Trust,
    /// Why a member's valid signature did not make this mail that member's words.
    pub refused_signature: Option<SignatureRefusal>,
    /// A member's signature covers this mail and names no recipient. The words are the member's; a
    /// command in them is not the member's command to this bridge.
    pub recipients_unsigned: bool,
    /// The bridge's own mails this one answers. Anybody can write any: they only say in which of the
    /// threads the bridge mailed it is shown.
    pub(crate) answers: Vec<String>,
    /// A program sent it, such as an absence notice (RFC 3834): it asks nothing of the bridge.
    pub(crate) automatic: bool,
}
impl ReceivedMail {
    pub fn parse(mime: &[u8]) -> Result<Self> {
        use mailparse::MailHeaderMap;
        if mime.len() > 512 * 1024
            || mime
                .split(|b| *b == b'\n')
                .filter(|l| l.starts_with(b"--"))
                .take(129)
                .count()
                > 128
        {
            return Err(Outcome::Malformed.into());
        }
        let parsed = mailparse::parse_mail(mime).map_err(malformed)?;
        let from = parsed
            .headers
            .get_first_value("From")
            .ok_or(Error(Outcome::Malformed))?;
        let addresses = mailparse::addrparse(&from).map_err(malformed)?;
        let [mailparse::MailAddr::Single(from)] = &addresses[..] else {
            return Err(Outcome::Malformed.into());
        };
        address(&from.addr)?;
        let mut result = Self {
            signed_digest: None,
            bridge_origin: parsed
                .headers
                .get_first_value("Message-ID")
                .is_some_and(|id| id.trim().ends_with(MAIL_HOST)),
            // The MIME header is controlled by the sender. A trusted mailbox/MTA attestation
            // is not part of this interface, so unsigned mail never mints an identity from it.
            from: UNAUTHENTICATED_SENDER.into(),
            claimed_from: from.addr.clone(),
            text: String::new(),
            files: Vec::new(),
            operation: None,
            trust: crate::ingest::Trust::BridgeAsserted,
            refused_signature: None,
            recipients_unsigned: false,
            answers: ["References", "In-Reply-To"]
                .iter()
                .filter_map(|name| parsed.headers.get_first_value(name))
                .flat_map(|field| {
                    let named = field.split_ascii_whitespace();
                    named
                        .filter_map(|id| id.strip_prefix('<')?.strip_suffix(MAIL_HOST))
                        .filter(|id| id.len() == 32)
                        .map(str::to_owned)
                        .take(MAX_REFERENCES)
                        .collect::<Vec<_>>()
                })
                .collect(),
            automatic: parsed
                .headers
                .get_first_value("Auto-Submitted")
                .is_some_and(|value| !value.trim().eq_ignore_ascii_case("no")),
        };
        let subject = parsed
            .headers
            .get_first_value("Subject")
            .unwrap_or_default();
        result.operation = subject_command(&subject)?;
        let mut total = 0;
        collect_mail(&parsed, 0, &mut total, &mut result)?;
        Ok(result)
    }
    /// This mail as its verified signature leaves it: only the signed entity supplies words, files
    /// and a command, and `principal`, whom the key's live binding names, is who said them. A
    /// signature made too long ago, or for other recipients than `bridge`, leaves it what unsigned
    /// mail is, and says why.
    #[cfg(any(feature = "openpgp", feature = "smime"))]
    pub(crate) fn signed_by(
        mut self,
        mime: &[u8],
        signed: &SignedMail,
        signed_at: Option<rtk_types::Timestamp>,
        principal: rtk_types::PrincipalId,
        bridge: &str,
        now: rtk_types::Timestamp,
    ) -> Result<Self> {
        use mailparse::MailHeaderMap;
        let bytes = mime
            .get(signed.entity.clone())
            .ok_or(Error(Outcome::Malformed))?;
        match addressed(bytes, signed_at, bridge, now)? {
            Ok(addressed) => self.recipients_unsigned = !addressed,
            Err(refusal) => {
                self.refused_signature = Some(refusal);
                return Ok(self);
            }
        }
        let entity = mailparse::parse_mail(bytes).map_err(malformed)?;
        self.trust = crate::ingest::Trust::MemberVerified { principal };
        // One entity has one identity however its line endings were stored.
        self.signed_digest = Some(rtk_crypto::sha256(&canonical(bytes)));
        self.text.clear();
        self.files.clear();
        // A client that protects its headers repeats them inside the signed part (RFC 9788); the
        // Subject outside it is not signed and carries no command.
        self.operation = match entity.headers.get_first_value("Subject") {
            Some(subject) => subject_command(&subject)?,
            None => None,
        };
        let mut total = 0;
        collect_mail(&entity, 0, &mut total, &mut self)?;
        Ok(self)
    }
    #[cfg(feature = "openpgp")]
    pub fn verify(
        mut self,
        mime: &[u8],
        signer: &BoundEmailSigner,
        bridge: &str,
        now: rtk_types::Timestamp,
    ) -> Result<Self> {
        let parsed = mailparse::parse_mail(mime).map_err(malformed)?;
        if parsed.ctype.mimetype != "multipart/signed"
            || parsed.subparts.len() != 2
            || parsed.subparts[1].ctype.mimetype != "application/pgp-signature"
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        let signature = parsed.subparts[1].get_body().map_err(malformed)?;
        let trust = signer.verify_mime(parsed.subparts[0].raw_bytes, &signature, now)?;
        match addressed(
            parsed.subparts[0].raw_bytes,
            openpgp_signed_at(&signature),
            bridge,
            now,
        )? {
            Ok(addressed) => self.recipients_unsigned = !addressed,
            Err(refusal) => {
                self.refused_signature = Some(refusal);
                return Ok(self);
            }
        }
        self.trust = trust;
        self.signed_digest = Some(rtk_crypto::sha256(parsed.subparts[0].raw_bytes));
        // The enclosing From/Subject are not part of this signature. Only the signed
        // entity supplies content and proposed operations at member-verified provenance.
        self.text.clear();
        self.files.clear();
        self.operation = None;
        let mut total = 0;
        collect_mail(&parsed.subparts[0], 0, &mut total, &mut self)?;
        Ok(self)
    }
}
/// The command a Subject carries: `rtk <operation> <arguments>`.
fn subject_command(subject: &str) -> Result<Option<crate::identity::Operation>> {
    let Some(command) = subject.strip_prefix("rtk ") else {
        return Ok(None);
    };
    let (name, args) = command.split_once(' ').unwrap_or((command, ""));
    let op = crate::identity::Operation {
        name: name.into(),
        args: serde_json::json!({"text":args}),
    };
    op.validate()?;
    Ok(Some(op))
}
fn collect_mail(
    mail: &mailparse::ParsedMail<'_>,
    depth: usize,
    total: &mut usize,
    result: &mut ReceivedMail,
) -> Result<()> {
    if depth > 8 || mail.subparts.len() > 16 || result.files.len() > 16 {
        return Err(Outcome::Malformed.into());
    }
    if !mail.subparts.is_empty() {
        for part in &mail.subparts {
            collect_mail(part, depth + 1, total, result)?;
        }
        return Ok(());
    }
    if matches!(
        mail.ctype.mimetype.as_str(),
        "application/pgp-signature"
            | "application/pkcs7-signature"
            | "application/x-pkcs7-signature"
            | "application/pgp-keys"
    ) {
        return Ok(());
    }
    let bytes = mail.get_body_raw().map_err(malformed)?;
    *total = total
        .checked_add(bytes.len())
        .ok_or(Error(Outcome::Malformed))?;
    if *total > 512 * 1024 {
        return Err(Outcome::Malformed.into());
    }
    let disposition = mail.get_content_disposition();
    let name = disposition
        .params
        .get("filename")
        .or_else(|| mail.ctype.params.get("name"));
    if name.is_some() || disposition.disposition == mailparse::DispositionType::Attachment {
        let name = name.map(String::as_str).unwrap_or("attachment");
        if name.len() > 255 || name.chars().any(char::is_control) || result.files.len() >= 16 {
            return Err(Outcome::Malformed.into());
        }
        result.files.push(crate::outbound::File {
            name: name.into(),
            media_type: mail.ctype.mimetype.clone(),
            bytes,
        });
    } else if mail.ctype.mimetype == "text/plain" {
        let text = mail.get_body().map_err(malformed)?;
        if result.text.len() + text.len() > 32768 {
            return Err(Outcome::Malformed.into());
        }
        result.text.push_str(&text);
    }
    Ok(())
}

/// When the mailbox's own server took `mime`: the date of the topmost `Received` field, which that
/// server wrote (RFC 5321 §4.4). `None` where it says none.
pub(crate) fn arrived(mime: &[u8]) -> Option<rtk_types::Timestamp> {
    use mailparse::MailHeaderMap;
    let (headers, _) = mailparse::parse_headers(mime).ok()?;
    let received = headers.get_first_value("Received")?;
    let (_, date) = received.rsplit_once(';')?;
    let seconds = mailparse::dateparse(date.trim()).ok()?;
    Some(rtk_types::Timestamp::from_millis(
        u64::try_from(seconds).ok()?.checked_mul(1000)?,
    ))
}

/// `now` as an RFC 5322 date in UTC, as a mail's `Date` header carries it.
#[cfg(any(feature = "openpgp", feature = "smime"))]
pub(crate) fn date(now: rtk_types::Timestamp) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = now.as_millis() / 1000;
    let days = seconds / 86_400;
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{}, {day} {} {year} {hour:02}:{minute:02}:{second:02} +0000",
        DAYS[usize::try_from(days % 7).unwrap_or(0)],
        MONTHS[usize::try_from(month - 1).unwrap_or(0)],
    )
}

#[cfg(all(test, feature = "openpgp"))]
mod date_tests {
    #[test]
    fn dates_are_rfc_5322_in_utc() {
        let at = rtk_types::Timestamp::from_millis;
        assert_eq!(super::date(at(1_000)), "Thu, 1 Jan 1970 00:00:01 +0000");
        assert_eq!(
            super::date(at(1_709_164_800_000)),
            "Thu, 29 Feb 2024 00:00:00 +0000"
        );
        assert_eq!(
            super::date(at(1_798_761_599_000)),
            "Thu, 31 Dec 2026 23:59:59 +0000"
        );
    }
}
