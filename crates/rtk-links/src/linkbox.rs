//! Standard age files with an inner Argon2id-derived identity and signed provenance.
//! These blocking crypto functions run on the caller's `ComputePool`, never an I/O executor.
use crate::{Error, Result, urls::Fragment};
use rtk_crypto::{Argon2Params, KeyClass, Passphrase, Rng, SigningKey, StatementClass, sha256};
use rtk_proto::{DeviceCertificate, Signed, Statement};
use rtk_types::{
    ConfidentialityLabel, DeviceId, LinkId, LinkLevel, Outcome, PrincipalId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::io::Read;
use zeroize::Zeroizing;

/// Bounded file sizes (before either adopted parser runs).
pub const MAX_BOX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_HEADER_BYTES: usize = 4096;
const PW_PREFIX: &str = "rtk-linkbox-pw/1 argon2id ";
const CONTAINER: &[u8] = b"rtk-linkbox/1\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViewKind {
    Paste,
    Snapshot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// The creator's signed interpretation of a view. Older and non-view boxes are opaque.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_kind: Option<ViewKind>,
    pub link: LinkId,
    pub creator: PrincipalId,
    pub device: DeviceId,
    pub created_at: Timestamp,
    pub source_label: ConfidentialityLabel,
    pub level: LinkLevel,
    pub content_digest: [u8; 32],
}
impl Statement for Provenance {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.linkbox.provenance/1", KeyClass::Device)
    }
}
pub struct OpenedBox {
    pub provenance: Signed<Provenance>,
    pub content: Zeroizing<Vec<u8>>,
}

/// The full provenance and content are authenticated before any plaintext is returned.
pub fn seal(
    fragment: &Fragment,
    passphrase: Option<(&Passphrase, Argon2Params)>,
    mut provenance: Provenance,
    content: &[u8],
    signer: &SigningKey,
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    if content.len() > MAX_BOX_BYTES - 8192 {
        return Err(Error::malformed());
    }
    let expected = if passphrase.is_some() {
        LinkLevel::L2
    } else {
        LinkLevel::L1
    };
    if provenance.level != expected {
        return Err(Error::denied());
    }
    provenance.content_digest = sha256(content);
    let signed = Signed::sign(provenance, signer)?;
    let record = rtk_codec::to_vec(&signed)?;
    let mut plain = Zeroizing::new(CONTAINER.to_vec());
    plain.extend_from_slice(&(record.len() as u32).to_be_bytes());
    plain.extend_from_slice(&record);
    plain.extend_from_slice(content);
    let middle = match passphrase {
        None => plain,
        Some((pass, params)) => {
            let mut salt = [0; 16];
            rng.fill_bytes(&mut salt);
            let identity = derive_identity(pass, params, &salt)?;
            let mut middle = Zeroizing::new(
                format!(
                    "{PW_PREFIX}m={} t={} p={} s={}\n",
                    params.memory_kib,
                    params.passes,
                    params.parallelism,
                    data_encoding::HEXLOWER.encode(&salt)
                )
                .into_bytes(),
            );
            middle.extend_from_slice(
                &age::encrypt(&identity.to_public(), &plain).map_err(|_| crypt_error())?,
            );
            middle
        }
    };
    let boxed = age::encrypt(&fragment.identity.to_public(), &middle).map_err(|_| crypt_error())?;
    if boxed.len() > MAX_BOX_BYTES {
        return Err(Error::malformed());
    }
    Ok(boxed)
}

/// Open using an already authenticated creator certificate. Offline use must use a pinned
/// certificate; online callers use [`verify_online_creator`] before calling this function.
pub fn open(
    ciphertext: &[u8],
    fragment: &Fragment,
    passphrase: Option<&Passphrase>,
    certificate: &DeviceCertificate,
    expected_link: LinkId,
) -> Result<OpenedBox> {
    decrypt(ciphertext, fragment, passphrase)?.verify(certificate, expected_link)
}

/// Authenticated age plaintext whose author is not yet trusted. Only lookup hints are
/// exposed; content and holder credentials stay inaccessible until provenance verifies. A
/// ticket's content is such a hint too: it carries identity facts that authenticate themselves.
pub struct UnverifiedBox {
    provenance: Signed<Provenance>,
    content: Zeroizing<Vec<u8>>,
    level: LinkLevel,
}
impl UnverifiedBox {
    pub fn creator_hint(&self) -> (PrincipalId, DeviceId) {
        (
            self.provenance.statement.creator,
            self.provenance.statement.device,
        )
    }
    /// The content of a ticket box, without its credential, for a redeemer that has yet to learn
    /// who the creator is.
    pub fn ticket_hint(&self) -> Option<&[u8]> {
        crate::ticket::content_of(&self.content)
    }
    pub fn verify(
        self,
        certificate: &DeviceCertificate,
        expected_link: LinkId,
    ) -> Result<OpenedBox> {
        let value = self.provenance.verify(&certificate.device_key)?;
        if value.creator != certificate.principal
            || value.device != certificate.device
            || value.link != expected_link
            || value.level != self.level
            || value.content_digest != sha256(&self.content)
        {
            return Err(crypt_error());
        }
        Ok(OpenedBox {
            provenance: self.provenance,
            content: self.content,
        })
    }
    /// Resolve the hinted device only from an inclusion proof at the fresh, witnessed head.
    pub fn verify_online(
        self,
        freshness: &rtk_kt::KtFreshness,
        lookup: &rtk_kt::LookupResponse,
        vrf: rtk_kt::VrfPublicKey,
        expected_link: LinkId,
        now: Timestamp,
    ) -> Result<OpenedBox> {
        let entry = rtk_kt::verify_lookup(lookup, vrf)?;
        let (principal, device) = self.creator_hint();
        let certificate = entry
            .devices
            .iter()
            .find(|c| c.principal == principal && c.device == device)
            .ok_or_else(crypt_error)?;
        verify_online_creator(certificate, freshness, lookup, vrf, now)?;
        self.verify(certificate, expected_link)
    }
}

/// Decrypt both layers completely before returning untrusted creator lookup hints.
/// Run this and provenance verification on ComputePool.
pub fn decrypt(
    ciphertext: &[u8],
    fragment: &Fragment,
    passphrase: Option<&Passphrase>,
) -> Result<UnverifiedBox> {
    let outer = bounded_age(ciphertext)?;
    let middle =
        Zeroizing::new(age::decrypt(&fragment.identity, &outer).map_err(|_| crypt_error())?);
    let (plain, level) = if middle.starts_with(PW_PREFIX.as_bytes()) {
        let end = middle
            .iter()
            .take(256)
            .position(|b| *b == b'\n')
            .ok_or_else(Error::malformed)?;
        let (params, salt) = parse_passphrase_header(&middle[..end])?;
        // Reject hostile cost claims before asking for the factor, allocating or hashing.
        params.check()?;
        let pass =
            passphrase.ok_or_else(|| Error::new(Outcome::PolicyDenied, "passphrase required"))?;
        let inner = bounded_age(&middle[end + 1..])?;
        let identity = derive_identity(pass, params, &salt)?;
        (
            Zeroizing::new(age::decrypt(&identity, &inner).map_err(|_| crypt_error())?),
            LinkLevel::L2,
        )
    } else {
        if passphrase.is_some() {
            return Err(Error::denied());
        }
        (middle, LinkLevel::L1)
    };
    let body = plain.strip_prefix(CONTAINER).ok_or_else(Error::malformed)?;
    let len = u32::from_be_bytes(
        body.get(..4)
            .ok_or_else(Error::malformed)?
            .try_into()
            .map_err(|_| Error::malformed())?,
    ) as usize;
    if len > MAX_HEADER_BYTES {
        return Err(Error::malformed());
    }
    let record_end = 4usize.checked_add(len).ok_or_else(Error::malformed)?;
    let provenance: Signed<Provenance> =
        rtk_codec::from_slice(body.get(4..record_end).ok_or_else(Error::malformed)?)?;
    let content = body.get(record_end..).ok_or_else(Error::malformed)?;
    Ok(UnverifiedBox {
        provenance,
        content: Zeroizing::new(content.to_vec()),
        level,
    })
}

pub fn verify_online_creator(
    certificate: &DeviceCertificate,
    freshness: &rtk_kt::KtFreshness,
    lookup: &rtk_kt::LookupResponse,
    vrf: rtk_kt::VrfPublicKey,
    now: Timestamp,
) -> Result<()> {
    Ok(rtk_kt::require_inclusion_at_fresh_head(
        freshness,
        lookup,
        vrf,
        certificate,
        now,
    )?)
}

/// Inspect the documented inner line without doing any expensive work.
pub fn parse_passphrase_header(line: &[u8]) -> Result<(Argon2Params, [u8; 16])> {
    if line.len() > 255 {
        return Err(Error::malformed());
    }
    let line = std::str::from_utf8(line).map_err(|_| Error::malformed())?;
    let mut fields = line
        .strip_prefix(PW_PREFIX)
        .ok_or_else(Error::malformed)?
        .split(' ');
    fn number(part: Option<&str>, prefix: &str) -> Result<u32> {
        let text = part
            .and_then(|s| s.strip_prefix(prefix))
            .ok_or_else(Error::malformed)?;
        let value = text.parse::<u32>().map_err(|_| Error::malformed())?;
        if value.to_string() != text {
            return Err(Error::malformed());
        }
        Ok(value)
    }
    let params = Argon2Params {
        memory_kib: number(fields.next(), "m=")?,
        passes: number(fields.next(), "t=")?,
        parallelism: number(fields.next(), "p=")?,
    };
    let salt = fields
        .next()
        .and_then(|s| s.strip_prefix("s="))
        .ok_or_else(Error::malformed)?;
    let salt = data_encoding::HEXLOWER
        .decode(salt.as_bytes())
        .map_err(|_| Error::malformed())?
        .try_into()
        .map_err(|_| Error::malformed())?;
    if fields.next().is_some() {
        return Err(Error::malformed());
    }
    params.check()?;
    Ok((params, salt))
}

pub(crate) fn bounded_age(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() > MAX_BOX_BYTES {
        return Err(Error::malformed());
    }
    let mut binary = Zeroizing::new(Vec::new());
    age::armor::ArmoredReader::new(bytes)
        .take(MAX_BOX_BYTES as u64 + 1)
        .read_to_end(&mut binary)
        .map_err(|_| crypt_error())?;
    if binary.len() > MAX_BOX_BYTES
        || !binary.starts_with(b"age-encryption.org/v1\n")
        || !binary[..binary.len().min(MAX_HEADER_BYTES)]
            .windows(5)
            .any(|w| w == b"\n--- ")
    {
        return Err(Error::malformed());
    }
    Ok(binary)
}

fn derive_identity(
    passphrase: &Passphrase,
    params: Argon2Params,
    salt: &[u8; 16],
) -> Result<age::x25519::Identity> {
    let key = params.derive_key(passphrase.expose_secret().as_bytes(), salt)?;
    identity_from_secret(key.expose_secret())
}

/// The standard age X25519 identity whose secret scalar is `secret`.
pub(crate) fn identity_from_secret(secret: &[u8; 32]) -> Result<age::x25519::Identity> {
    use bech32::ToBase32;
    // Write directly into the zeroizing string, without an intermediate key-bearing Vec<u5>.
    let mut encoded = Zeroizing::new(String::new());
    let mut writer =
        bech32::Bech32Writer::new("age-secret-key-", bech32::Variant::Bech32, &mut *encoded)
            .map_err(|_| Error::malformed())?;
    secret
        .write_base32(&mut writer)
        .map_err(|_| Error::malformed())?;
    writer.finalize().map_err(|_| Error::malformed())?;
    // age 0.11 compares its textual HRP with the canonical upper-case spelling.
    let canonical = Zeroizing::new(encoded.to_uppercase());
    canonical.parse().map_err(|_| crypt_error())
}
fn crypt_error() -> Error {
    Error::new(Outcome::NotVisible, "invalid box or key")
}
