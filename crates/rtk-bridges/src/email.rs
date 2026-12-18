//! MIME parsing and protected OpenPGP MIME (§17.6). SMTP/IMAP live in the custodian.
use crate::error::malformed;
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
        use pgp::composed::Deserializable;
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
        let (certificate, _) =
            pgp::composed::SignedPublicKey::from_string(armored).map_err(malformed)?;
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
        use pgp::{
            composed::{Deserializable, DetachedSignature},
            types::KeyDetails,
        };
        if now >= self.expires {
            return Err(Outcome::PolicyInputStale.into());
        }
        if mime.len() > 256 * 1024 || signature.len() > 64 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let (sig, _) = DetachedSignature::from_string(signature).map_err(malformed)?;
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
#[cfg(feature = "openpgp")]
pub struct BoundEncryptionKey {
    pub(crate) key: pgp::packet::PublicSubkey,
    pub principal: rtk_types::PrincipalId,
    pub valid_until: rtk_types::Timestamp,
}
#[cfg(feature = "openpgp")]
impl BoundEncryptionKey {
    /// The caller supplies the fingerprint from the principal's verified external-key binding.
    /// The certificate must contain a valid encryption subkey binding, never an arbitrary key.
    pub fn parse(
        armored: &str,
        fingerprint: &[u8],
        principal: rtk_types::PrincipalId,
        valid_until: rtk_types::Timestamp,
    ) -> Result<Self> {
        use pgp::{
            composed::{Deserializable, SignedPublicKey},
            types::KeyDetails,
        };
        if armored.len() > 1024 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let (cert, _) = SignedPublicKey::from_string(armored).map_err(malformed)?;
        cert.verify_bindings()
            .map_err(|_| Error(Outcome::SignatureInvalid))?;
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
        Ok(Self {
            key: sub.key,
            principal,
            valid_until,
        })
    }
}
#[cfg(feature = "openpgp")]
impl BoundEncryptionKey {
    /// The encryption subkey of the certificate a live mail-encryption binding names (PRD §4.11,
    /// §17.6). The binding names the certificate's signing key with its primary, so the
    /// certificate is the bound one only when one of its keys, with its primary, is that key; the
    /// certificate's own verified binding signatures then tie the encryption subkey to it. Where
    /// the certificate came from therefore does not matter, and nothing outside it is trusted.
    /// The encryption subkey is the one the certificate currently binds for encryption at `now`
    /// (never a revoked or expired one), valid until the earlier of its own expiry and the
    /// binding's.
    pub fn from_binding(
        armored: &str,
        binding: &rtk_sdk::MailEncryptionBinding,
        now: rtk_types::Timestamp,
    ) -> Result<Self> {
        use pgp::{
            composed::{Deserializable, SignedPublicKey},
            types::KeyDetails,
        };
        if armored.len() > 1024 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let valid_until = binding.expires_at.ok_or(Error(Outcome::PolicyDenied))?;
        let (cert, _) = SignedPublicKey::from_string(armored).map_err(malformed)?;
        cert.verify_bindings()
            .map_err(|_| Error(Outcome::SignatureInvalid))?;
        let primary = cert.primary_key.fingerprint().as_bytes().to_vec();
        let named = |fingerprint: &[u8]| {
            rtk_proto::KeyMaterial::OpenPgp {
                fingerprint: fingerprint.to_vec(),
                primary: primary.clone(),
            }
            .id()
            .is_ok_and(|id| id.0.as_slice() == binding.fingerprint.as_slice())
        };
        if !named(&primary)
            && !cert
                .public_subkeys
                .iter()
                .any(|sub| named(sub.key.fingerprint().as_bytes()))
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_millis(now.as_millis());
        let (encryption, expires) = rtk_crypto::OpenPgpCert::from_armored(armored)
            .map_err(crate::error::mapped)?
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
        Self::parse(armored, &encryption, binding.principal, valid_until)
    }
}
#[cfg(feature = "openpgp")]
pub struct ProtectedMail {
    bytes: Vec<u8>,
    thread: MailThread,
}
#[cfg(feature = "openpgp")]
pub struct MailThread {
    id: String,
    ancestors: Vec<String>,
}
#[cfg(feature = "openpgp")]
impl MailThread {
    pub fn id(&self) -> &str {
        &self.id
    }
}
#[cfg(feature = "openpgp")]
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
#[cfg(feature = "openpgp")]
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

#[cfg(feature = "openpgp")]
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
    rng.fill_bytes(&mut nonce);
    let id = data_encoding::HEXLOWER.encode(&nonce);
    let ancestors = parent
        .map(|p| {
            p.ancestors
                .iter()
                .cloned()
                .chain([p.id.clone()])
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if ancestors.len() > 32 {
        return Err(Outcome::Malformed.into());
    }
    // RFC 9788 §5.2.1: render non-structural fields once, recording every
    // visible value in the encrypted payload, including the obscured subject.
    let mut fields = vec![
        ("From", from.to_owned()),
        ("To", to.to_owned()),
        ("Date", date.to_owned()),
        ("Subject", OUTER_SUBJECT.to_owned()),
        ("Message-ID", format!("<{id}@ratatoskr.invalid>")),
    ];
    if let Some(parent) = parent {
        fields.push(("In-Reply-To", format!("<{}@ratatoskr.invalid>", parent.id)));
        fields.push((
            "References",
            ancestors
                .iter()
                .map(|id| format!("<{id}@ratatoskr.invalid>"))
                .collect::<Vec<_>>()
                .join("\r\n "),
        ));
    }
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
    let mut rng = rng;
    let mut builder = pgp::composed::MessageBuilder::from_bytes("", inner.as_bytes().to_vec())
        .seipd_v1(&mut rng, pgp::crypto::sym::SymmetricKeyAlgorithm::AES256);
    builder
        .encrypt_to_key(&mut rng, &key.key)
        .map_err(malformed)?;
    let encrypted = builder
        .to_armored_string(&mut rng, Default::default())
        .map_err(malformed)?;
    rng.fill_bytes(&mut nonce);
    let outer = data_encoding::HEXLOWER.encode(&nonce);
    // PGP/MIME's control part carries only its version; the sole content-bearing part is encrypted.
    let wire = format!(
        "{public}MIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{outer}\"\r\n\r\n--{outer}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--{outer}\r\nContent-Type: application/octet-stream\r\n\r\n{encrypted}\r\n--{outer}--\r\n"
    );
    Ok(ProtectedMail {
        bytes: wire.into_bytes(),
        thread: MailThread { id, ancestors },
    })
}

/// Plain mirror MIME. The caller has already applied author consent and secret/burn filtering.
pub fn mirror_mail(
    from: &str,
    to: &str,
    text: &str,
    files: &[crate::outbound::File],
) -> Result<Vec<u8>> {
    address(from)?;
    address(to)?;
    let boundary = "ratatoskr-mirror-part";
    let mut message = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {MIRROR_SUBJECT}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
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
    pub text: String,
    pub files: Vec<crate::outbound::File>,
    pub operation: Option<crate::identity::Operation>,
    pub trust: crate::ingest::Trust,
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
                .is_some_and(|id| id.trim().ends_with("@ratatoskr.invalid>")),
            // The MIME header is controlled by the sender. A trusted mailbox/MTA attestation
            // is not part of this interface, so unsigned mail never mints an identity from it.
            from: UNAUTHENTICATED_SENDER.into(),
            text: String::new(),
            files: Vec::new(),
            operation: None,
            trust: crate::ingest::Trust::BridgeAsserted,
        };
        let subject = parsed
            .headers
            .get_first_value("Subject")
            .unwrap_or_default();
        if let Some(command) = subject.strip_prefix("rtk ") {
            let (name, args) = command.split_once(' ').unwrap_or((command, ""));
            let op = crate::identity::Operation {
                name: name.into(),
                args: serde_json::json!({"text":args}),
            };
            op.validate()?;
            result.operation = Some(op);
        }
        let mut total = 0;
        collect_mail(&parsed, 0, &mut total, &mut result)?;
        Ok(result)
    }
    #[cfg(feature = "openpgp")]
    pub fn verify(
        mut self,
        mime: &[u8],
        signer: &BoundEmailSigner,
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
        self.trust = signer.verify_mime(parsed.subparts[0].raw_bytes, &signature, now)?;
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
    if mail.ctype.mimetype == "application/pgp-signature" {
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

/// `now` as an RFC 5322 date in UTC, as a mail's `Date` header carries it.
#[cfg(feature = "openpgp")]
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
