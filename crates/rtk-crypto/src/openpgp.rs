//! OpenPGP keys as external signers (§4.11): a detached signature over the domain-separated
//! canonical statement, verified with the adopted `pgp` (rPGP) implementation.
//!
//! A role binding names the exact signing-capable key or subkey by fingerprint, together with
//! its primary key. Verification establishes exactly the §4.11 properties and nothing else:
//! - the signature is a binary-document signature, valid over
//!   [`signed_bytes`](crate::signed_bytes) of the statement, by the named key;
//! - the key's algorithm and size are on the allowed list (Ed25519; ECDSA on P-256, P-384 or
//!   P-521; RSA of at least 3072 bits);
//! - a primary signer's current self-signature allows signing; a subkey signer's current binding
//!   signature from the primary allows signing and carries a valid embedded primary-key binding
//!   (back-)signature, as RFC 9580 requires. The current self-signature is the most recent valid
//!   one, so a later signature that drops the signing flag takes effect;
//! - neither the signer nor its primary carries a valid revocation in the certificate.
//!
//! [`OpenPgpCert::signing_key_expiry`] reports when the signing key stops being valid according
//! to the same current self-signatures, so a role binding's expiry can be capped by the
//! external key's own (§4.11). Third-party certifications are ignored: web-of-trust signatures
//! are not trust. Binding lifetime, KT liveness and external revocation evidence are checked by
//! the caller.

use std::io::BufRead;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pgp::composed::{Deserializable, DetachedSignature, PacketBodyReader, SignedPublicKey};
use pgp::packet::{Marker, PacketParser, PublicKey, PublicSubkey, Signature, SignatureType};
use pgp::types::{
    EcdhPublicParams, EcdhPublicParamsCurve, EcdsaPublicParams, EddsaLegacyPublicParams,
    KeyDetails, KeyVersion, PublicParams, Tag, Timestamp,
};
use rsa::traits::PublicKeyParts;
use serde::Serialize;

use crate::{CryptoError, StatementClass, signed_bytes};

/// Upper bound on armored input we parse (a certificate or a signature).
const MAX_ARMOR: usize = 1024 * 1024;
/// Smallest RSA modulus accepted, in bits.
const MIN_RSA_BITS: u32 = 3072;

// Single-object entry points must not silently consume the first of multiple objects.
fn decode_armor(text: &str) -> Result<(pgp::armor::BlockType, Vec<u8>), CryptoError> {
    use std::io::Read;
    if text.len() > MAX_ARMOR {
        return Err(CryptoError::Malformed);
    }
    let (_, tail) = text
        .split_once("-----END PGP ")
        .ok_or(CryptoError::Malformed)?;
    if !tail
        .split_once("-----")
        .is_some_and(|(_, rest)| rest.trim().is_empty())
    {
        return Err(CryptoError::Malformed);
    }
    let mut armor = pgp::armor::Dearmor::new(text.as_bytes());
    let mut bytes = Vec::new();
    armor
        .read_to_end(&mut bytes)
        .map_err(|_| CryptoError::Malformed)?;
    Ok((armor.typ.ok_or(CryptoError::Malformed)?, bytes))
}

/// Decode exactly one detached signature for statement or MIME verification.
pub fn parse_openpgp_signature(text: &str) -> Result<DetachedSignature, CryptoError> {
    let (typ, bytes) = decode_armor(text)?;
    if !DetachedSignature::matches_block_type(typ) {
        return Err(CryptoError::Malformed);
    }
    one_signature(&bytes)
}

// RFC 9580 §§4.3, 5.8. Only skip complete packets. Starting a new header
// with bytes left in the input must not look like a clean end of stream.
fn next_packet(mut bytes: &[u8]) -> Result<Option<PacketBodyReader<&[u8]>>, CryptoError> {
    while !bytes.is_empty() {
        let mut body = PacketParser::new(bytes)
            .next_owned()
            .ok_or(CryptoError::Malformed)?
            .map_err(|_| CryptoError::Malformed)?;
        let header = body.packet_header();
        bytes = match header.tag() {
            Tag::Marker => {
                Marker::try_from_reader(header, &mut body).map_err(|_| CryptoError::Malformed)?;
                body.into_inner()
            }
            Tag::UnassignedNonCritical(_) | Tag::Experimental(_) => body.skip(),
            _ => return Ok(Some(body)),
        }
        .map_err(|_| CryptoError::Malformed)?;
    }
    Ok(None)
}

fn read_signature(mut body: PacketBodyReader<&[u8]>) -> Result<(Signature, &[u8]), CryptoError> {
    let sig = Signature::try_from_reader(body.packet_header(), &mut body)
        .map_err(|_| CryptoError::Malformed)?;
    // into_inner rejects leftover bytes that otherwise turn a revocation
    // into an unknown signature during composition.
    Ok((sig, body.into_inner().map_err(|_| CryptoError::Malformed)?))
}

fn one_signature(bytes: &[u8]) -> Result<DetachedSignature, CryptoError> {
    let body = next_packet(bytes)?.ok_or(CryptoError::Malformed)?;
    if body.packet_header().tag() != Tag::Signature {
        return Err(CryptoError::Malformed);
    }
    let (sig, rest) = read_signature(body)?;
    if next_packet(rest)?.is_some() {
        return Err(CryptoError::Malformed);
    }
    Ok(DetachedSignature::new(sig))
}

/// A parsed OpenPGP certificate (transferable public key).
#[derive(Debug, Clone)]
pub struct OpenPgpCert(SignedPublicKey);

impl OpenPgpCert {
    /// Parse an ASCII-armored public key block.
    pub fn from_armored(text: &str) -> Result<Self, CryptoError> {
        let (typ, bytes) = decode_armor(text)?;
        if !SignedPublicKey::matches_block_type(typ) {
            return Err(CryptoError::Malformed);
        }
        Self::from_binary(&bytes)
    }

    /// Parse a binary certificate, including Autocrypt key data.
    pub fn from_binary(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_ARMOR {
            return Err(CryptoError::Malformed);
        }
        // rPGP 0.23 skips malformed public subkeys. Check each before composition
        // so a damaged binding cannot silently disappear from the certificate.
        let mut rest = bytes;
        let mut checked = Vec::with_capacity(bytes.len());
        let mut primary = None;
        let mut revocations = Vec::new();
        let mut unknown_subkey = false;
        while let Some(mut body) = next_packet(rest)? {
            let start = rest;
            let header = body.packet_header();
            rest = match header.tag() {
                Tag::PublicKey if primary.is_none() => {
                    primary = Some(
                        PublicKey::try_from_reader(header, &mut body)
                            .map_err(|_| CryptoError::Malformed)?,
                    );
                    body.into_inner()
                }
                Tag::PublicSubkey if primary.is_some() => {
                    let version = *body
                        .fill_buf()
                        .map_err(|_| CryptoError::Malformed)?
                        .first()
                        .ok_or(CryptoError::Malformed)?;
                    unknown_subkey = matches!(
                        KeyVersion::from(version),
                        KeyVersion::V5 | KeyVersion::Other(_)
                    );
                    if unknown_subkey {
                        rest = body.skip().map_err(|_| CryptoError::Malformed)?;
                        continue;
                    }
                    PublicSubkey::try_from_reader(header, &mut body)
                        .map_err(|_| CryptoError::Malformed)?;
                    body.into_inner()
                }
                Tag::Signature => {
                    let (sig, tail) = read_signature(body)?;
                    // A primary revocation signs the primary alone. Keep it out of
                    // rPGP's positional grouping with user IDs and subkeys.
                    if sig.typ() == Some(SignatureType::KeyRevocation) {
                        revocations.push(sig);
                        rest = tail;
                        continue;
                    }
                    if unknown_subkey
                        && matches!(
                            sig.typ(),
                            Some(SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation)
                        )
                    {
                        rest = tail;
                        continue;
                    }
                    check_primary_digest(primary.as_ref().ok_or(CryptoError::Malformed)?, &sig)?;
                    Ok(tail)
                }
                Tag::UserId | Tag::UserAttribute if primary.is_some() => {
                    unknown_subkey = false;
                    body.skip()
                }
                Tag::Trust | Tag::Padding => {
                    rest = body.skip().map_err(|_| CryptoError::Malformed)?;
                    continue;
                }
                _ => return Err(CryptoError::Malformed),
            }
            .map_err(|_| CryptoError::Malformed)?;
            checked.extend_from_slice(&start[..start.len() - rest.len()]);
        }
        let mut cert =
            SignedPublicKey::from_bytes(checked.as_slice()).map_err(|_| CryptoError::Malformed)?;
        for sig in &revocations {
            check_primary_digest(&cert.primary_key, sig)?;
            sig.verify_key(&cert.primary_key)
                .map_err(|_| CryptoError::OpenPgpUnassignedRevocation)?;
        }
        cert.details.revocation_signatures = revocations;
        Ok(Self(cert))
    }

    /// Verify the owner's bindings for mail (§17.6). rPGP treats every
    /// attached certification as a self-signature. Exclude certifications
    /// naming other issuers, then require rPGP to verify each remaining
    /// binding, including a self-signature on each user ID and attribute.
    pub fn verify_mail_bindings(mut self) -> Result<Self, CryptoError> {
        let cert = &mut self.0;
        let candidate = |sig: &Signature| possible_primary_issuer(&cert.primary_key, sig);
        for user in &mut cert.details.users {
            user.signatures.retain(candidate);
        }
        for attribute in &mut cert.details.user_attributes {
            attribute.signatures.retain(candidate);
        }
        cert.verify_bindings()
            .map_err(|_| CryptoError::VerificationFailed)?;
        Ok(self)
    }

    /// Transfer the checked packet structure to mail and revocation verifiers.
    pub fn into_public_key(self) -> SignedPublicKey {
        self.0
    }

    /// Verifies a self-authenticating primary-key revocation or a revocation of exactly
    /// `signer`, using the adopted packet parser and verifier. A compromised-key reason
    /// returns its signed creation time; sequencing and role authority belong to the caller.
    pub fn verify_revocation(
        &self,
        signer: &[u8],
        armored: &str,
    ) -> Result<Option<SystemTime>, CryptoError> {
        use pgp::packet::RevocationCode;
        if armored.len() > MAX_ARMOR {
            return Err(CryptoError::Malformed);
        }
        let cert = &self.0;
        if cert.primary_key.fingerprint().as_bytes() != signer
            && !cert
                .public_subkeys
                .iter()
                .any(|subkey| subkey.key.fingerprint().as_bytes() == signer)
        {
            return Err(CryptoError::VerificationFailed);
        }
        // GnuPG also emits PUBLIC KEY BLOCK armor for standalone revocation signatures.
        let (_, bytes) = decode_armor(armored)?;
        let signature = one_signature(&bytes)?.signature;
        check_primary_digest(&cert.primary_key, &signature)?;
        let verified = match signature.typ() {
            Some(SignatureType::KeyRevocation) => signature.verify_key(&cert.primary_key).is_ok(),
            Some(SignatureType::SubkeyRevocation) => cert.public_subkeys.iter().any(|subkey| {
                subkey.key.fingerprint().as_bytes() == signer
                    && signature
                        .verify_subkey_binding(&cert.primary_key, &subkey.key)
                        .is_ok()
            }),
            _ => false,
        };
        if !verified {
            return Err(CryptoError::VerificationFailed);
        }
        if signature.revocation_reason_code() == Some(&RevocationCode::KeyCompromised) {
            let created = signature.created().ok_or(CryptoError::VerificationFailed)?;
            Ok(Some(
                UNIX_EPOCH + Duration::from_secs(u64::from(created.as_secs())),
            ))
        } else {
            Ok(None)
        }
    }

    /// Whether either the primary self-signature or this signer's subkey binding is older
    /// than the previously observed certificate's corresponding valid signature.
    pub fn has_older_signing_metadata_than(
        &self,
        previous: &Self,
        signer: &[u8],
    ) -> Result<bool, CryptoError> {
        if self.fingerprint() != previous.fingerprint() {
            return Err(CryptoError::VerificationFailed);
        }
        let revision = |cert: &SignedPublicKey| -> Result<(u32, Option<u32>), CryptoError> {
            let primary = current_primary_signature(cert)
                .and_then(|sig| sig.created())
                .ok_or(CryptoError::VerificationFailed)?
                .as_secs();
            let binding = if cert.primary_key.fingerprint().as_bytes() == signer {
                None
            } else {
                let subkey = cert
                    .public_subkeys
                    .iter()
                    .find(|key| key.key.fingerprint().as_bytes() == signer)
                    .ok_or(CryptoError::VerificationFailed)?;
                Some(
                    latest(subkey.signatures.iter().filter(|sig| {
                        sig.typ() == Some(SignatureType::SubkeyBinding)
                            && sig
                                .verify_subkey_binding(&cert.primary_key, &subkey.key)
                                .is_ok()
                    }))
                    .and_then(|sig| sig.created())
                    .ok_or(CryptoError::VerificationFailed)?
                    .as_secs(),
                )
            };
            Ok((primary, binding))
        };
        let current = revision(&self.0)?;
        let previous = revision(&previous.0)?;
        Ok(current.0 < previous.0 || current.1 < previous.1)
    }

    /// The primary key's fingerprint.
    pub fn fingerprint(&self) -> Vec<u8> {
        self.0.primary_key.fingerprint().as_bytes().to_vec()
    }

    /// §4.11. Issuer claims for display only. An issuer hint is not a signature check.
    pub fn certification_issuers(&self) -> Vec<Vec<u8>> {
        let mut issuers = std::collections::BTreeSet::new();
        let me = self.fingerprint();
        for user in &self.0.details.users {
            for sig in user.signatures.iter().filter(|sig| sig.is_certification()) {
                for fp in sig.issuer_fingerprint() {
                    if fp.as_bytes() != me {
                        issuers.insert(fp.as_bytes().to_vec());
                    }
                }
            }
        }
        issuers.into_iter().collect()
    }

    /// A current certification of a self-bound user ID by the exact named primary.
    /// No transitive trust. A verified revocation of either statement excludes that ID.
    pub fn certified_by(&self, certifier: &Self, at: SystemTime) -> bool {
        let subject = &self.0.primary_key;
        let signer = &certifier.0.primary_key;
        let live = |sig: &Signature, created: Timestamp| {
            sig.created()
                .is_some_and(|t| UNIX_EPOCH + Duration::from_secs(u64::from(t.as_secs())) <= at)
                && expiry(created, sig).is_none_or(|until| at < until)
        };
        if self.fingerprint() == certifier.fingerprint()
            || primary_revoked(&self.0)
            || primary_revoked(&certifier.0)
            || check_allowed(signer.public_params()).is_err()
            || current_primary_signature(&certifier.0)
                .is_none_or(|s| !s.key_flags().certify() || !live(s, signer.created_at()))
            || current_primary_signature(&self.0).is_none_or(|s| !live(s, subject.created_at()))
        {
            return false;
        }
        self.0.details.users.iter().any(|user| {
            let (mut bound, mut certified) = (false, false);
            for sig in &user.signatures {
                let revoked = sig.typ() == Some(SignatureType::CertRevocation);
                if !revoked && (!sig.is_certification() || !live(sig, subject.created_at())) {
                    continue;
                }
                if sig
                    .verify_certification(subject, Tag::UserId, &user.id)
                    .is_ok()
                {
                    if revoked {
                        return false;
                    }
                    bound = true;
                }
                if sig
                    .verify_third_party_certification(subject, signer, Tag::UserId, &user.id)
                    .is_ok()
                {
                    if revoked {
                        return false;
                    }
                    certified = true;
                }
            }
            bound && certified
        })
    }

    /// Fingerprints of the certificate's subkeys (bindings are checked at verification).
    pub fn subkey_fingerprints(&self) -> Vec<Vec<u8>> {
        self.0
            .public_subkeys
            .iter()
            .map(|subkey| subkey.key.fingerprint().as_bytes().to_vec())
            .collect()
    }

    /// When the signing key with fingerprint `signer` stops being valid: the earliest of its own
    /// key expiry, its primary's, and the expiry of the self-signatures that state them, all from
    /// the current self-signatures. `None` when none of them expires. A role binding's expiry
    /// is never later than this (§4.11).
    ///
    /// Refused exactly as [`verify_openpgp_detached`] refuses `signer`: not a key of this
    /// certificate, off the allowed list, not currently bound for signing, or revoked.
    pub fn signing_key_expiry(&self, signer: &[u8]) -> Result<Option<SystemTime>, CryptoError> {
        signing_key(&self.0, signer).map(|(_, expiry)| expiry)
    }
}

impl OpenPgpCert {
    /// The subkey mail to this certificate's holder is encrypted to at `now`, with when it stops
    /// being valid: of the subkeys whose current binding signature flags them for encryption,
    /// that no verified revocation names and that have not expired (nor has the primary), the
    /// most recently created one on the encryption list. A revoked or expired encryption subkey
    /// listed first never decides (§17.6 relay-sealed: ciphertext to the human's own key).
    ///
    /// `UnsupportedAlgorithm` when every such subkey is off the encryption list: X25519
    /// (RFC 9580 or the older ECDH form), and RSA of at least 3072 bits, the floor for signing
    /// keys. Other curves remain outside the mail encryption policy.
    pub fn encryption_subkey(
        &self,
        now: SystemTime,
    ) -> Result<(Vec<u8>, Option<SystemTime>), CryptoError> {
        let cert = &self.0;
        let primary = &cert.primary_key;
        if primary_revoked(cert) {
            return Err(CryptoError::VerificationFailed);
        }
        let primary_signature =
            current_primary_signature(cert).ok_or(CryptoError::VerificationFailed)?;
        let primary_expiry = expiry(primary.created_at(), primary_signature);
        let current: Vec<_> = cert
            .public_subkeys
            .iter()
            .filter_map(|subkey| {
                let revoked = subkey.signatures.iter().any(|sig| {
                    sig.typ() == Some(SignatureType::SubkeyRevocation)
                        && sig.verify_subkey_binding(primary, &subkey.key).is_ok()
                });
                let binding = latest(subkey.signatures.iter().filter(|sig| {
                    sig.typ() == Some(SignatureType::SubkeyBinding)
                        && sig.verify_subkey_binding(primary, &subkey.key).is_ok()
                }))?;
                let flags = binding.key_flags();
                let until = earliest(primary_expiry, expiry(subkey.key.created_at(), binding));
                (!revoked
                    && (flags.encrypt_comms() || flags.encrypt_storage())
                    && until.is_none_or(|until| now < until))
                .then_some((&subkey.key, until))
            })
            .collect();
        if current.is_empty() {
            return Err(CryptoError::VerificationFailed);
        }
        current
            .into_iter()
            .filter(|(key, _)| check_encryption(key.public_params()).is_ok())
            .max_by_key(|(key, _)| key.created_at().as_secs())
            .map(|(key, until)| (key.fingerprint().as_bytes().to_vec(), until))
            .ok_or(CryptoError::UnsupportedAlgorithm)
    }

    /// Whether mail may be encrypted to the subkey with this fingerprint, by its algorithm and size alone:
    /// the encryption list of [`encryption_subkey`](Self::encryption_subkey).
    pub fn check_encryption_algorithm(&self, subkey: &[u8]) -> Result<(), CryptoError> {
        self.0
            .public_subkeys
            .iter()
            .find(|key| key.key.fingerprint().as_bytes() == subkey)
            .ok_or(CryptoError::VerificationFailed)
            .and_then(|key| check_encryption(key.key.public_params()))
    }
}

/// A signing-capable key of a certificate.
enum Signer<'a> {
    Primary(&'a PublicKey),
    Subkey(&'a PublicSubkey),
}

/// The signing key with fingerprint `signer` and its expiry, if the certificate currently binds
/// it for signing and nothing revokes it.
fn signing_key<'a>(
    cert: &'a SignedPublicKey,
    signer: &[u8],
) -> Result<(Signer<'a>, Option<SystemTime>), CryptoError> {
    let primary = &cert.primary_key;
    if primary_revoked(cert) {
        return Err(CryptoError::VerificationFailed);
    }
    let primary_signature =
        current_primary_signature(cert).ok_or(CryptoError::VerificationFailed)?;
    let primary_expiry = expiry(primary.created_at(), primary_signature);

    if primary.fingerprint().as_bytes() == signer {
        check_allowed(primary.public_params())?;
        if !primary_signature.key_flags().sign() {
            return Err(CryptoError::VerificationFailed);
        }
        return Ok((Signer::Primary(primary), primary_expiry));
    }

    let subkey = cert
        .public_subkeys
        .iter()
        .find(|subkey| subkey.key.fingerprint().as_bytes() == signer)
        .ok_or(CryptoError::VerificationFailed)?;
    check_allowed(subkey.key.public_params())?;
    let revoked = subkey.signatures.iter().any(|sig| {
        sig.typ() == Some(SignatureType::SubkeyRevocation)
            && sig.verify_subkey_binding(primary, &subkey.key).is_ok()
    });
    let binding = latest(subkey.signatures.iter().filter(|sig| {
        sig.typ() == Some(SignatureType::SubkeyBinding)
            && sig.verify_subkey_binding(primary, &subkey.key).is_ok()
    }))
    .ok_or(CryptoError::VerificationFailed)?;
    let bound_for_signing = binding.key_flags().sign()
        && binding.embedded_signature().is_some_and(|back| {
            back.verify_primary_key_binding(&subkey.key, primary)
                .is_ok()
        });
    if revoked || !bound_for_signing {
        return Err(CryptoError::VerificationFailed);
    }
    let expiry = earliest(primary_expiry, expiry(subkey.key.created_at(), binding));
    Ok((Signer::Subkey(&subkey.key), expiry))
}

/// Verify an armored detached signature by the key with fingerprint `signer` in `cert`, over
/// `value` as a statement of `class`.
pub fn verify_openpgp_detached<T: Serialize + ?Sized>(
    cert: &OpenPgpCert,
    signer: &[u8],
    class: StatementClass,
    value: &T,
    armored_signature: &str,
) -> Result<(), CryptoError> {
    let detached = parse_openpgp_signature(armored_signature)?;
    if detached.signature.typ() != Some(SignatureType::Binary) {
        return Err(CryptoError::VerificationFailed);
    }
    let message = signed_bytes(class, value)?;
    let verified = match signing_key(&cert.0, signer)?.0 {
        Signer::Primary(key) => detached.verify(key, &message),
        Signer::Subkey(key) => detached.verify(key, &message),
    };
    verified.map_err(|_| CryptoError::VerificationFailed)
}

fn check_allowed(params: &PublicParams) -> Result<(), CryptoError> {
    let allowed = match params {
        PublicParams::Ed25519(_) => true,
        PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { .. }) => true,
        PublicParams::ECDSA(
            EcdsaPublicParams::P256 { .. }
            | EcdsaPublicParams::P384 { .. }
            | EcdsaPublicParams::P521 { .. },
        ) => true,
        PublicParams::RSA(rsa) => rsa.key.n().bit_width() >= MIN_RSA_BITS,
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedAlgorithm)
    }
}

fn check_encryption(params: &PublicParams) -> Result<(), CryptoError> {
    match params {
        PublicParams::X25519(_)
        | PublicParams::ECDH(EcdhPublicParams {
            curve_params: EcdhPublicParamsCurve::Curve25519Legacy { .. },
            ..
        }) => Ok(()),
        PublicParams::RSA(rsa) if rsa.key.n().bit_width() >= MIN_RSA_BITS => Ok(()),
        _ => Err(CryptoError::UnsupportedAlgorithm),
    }
}

// rPGP 0.21 could verify these signatures. Dropping one as invalid in
// 0.23 can restore a revoked key or an older, less restrictive binding.
fn check_primary_digest(primary: &PublicKey, sig: &Signature) -> Result<(), CryptoError> {
    let (PublicParams::ECDSA(curve), Some(config)) = (primary.public_params(), sig.config()) else {
        return Ok(());
    };
    // RFC 9580 §5.2.3.2 caps the P-521 requirement at 512 bits.
    if config
        .hash_alg
        .digest_size()
        .zip(curve.field_size())
        .is_none_or(|(digest, field)| digest >= field.min(64))
    {
        return Ok(());
    }
    // rPGP's verify_subkey_binding tries the primary regardless of the
    // declared algorithm and issuer. Its key and certification verifiers
    // consider issuer hints. Neither path authenticates a key by hint alone.
    let candidate = match config.typ {
        SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation => true,
        SignatureType::Key | SignatureType::KeyRevocation => possible_primary_issuer(primary, sig),
        _ => sig.is_certification() && possible_primary_issuer(primary, sig),
    };
    if candidate {
        return Err(CryptoError::OpenPgpDigestTooShort);
    }
    Ok(())
}

fn possible_primary_issuer(primary: &PublicKey, sig: &Signature) -> bool {
    if sig
        .config()
        .is_none_or(|config| config.pub_alg != primary.algorithm())
    {
        return false;
    }
    let ids = sig.issuer_key_id();
    let fingerprints = sig.issuer_fingerprint();
    (ids.is_empty() && fingerprints.is_empty())
        || ids.contains(&&primary.legacy_key_id())
        || fingerprints.contains(&&primary.fingerprint())
}

fn primary_revoked(key: &SignedPublicKey) -> bool {
    // from_binary verified every primary revocation before attaching it.
    !key.details.revocation_signatures.is_empty()
}

/// The primary key's current self-signature: the most recent valid user ID self-certification
/// or direct-key signature.
fn current_primary_signature(key: &SignedPublicKey) -> Option<&Signature> {
    let primary = &key.primary_key;
    let by_user_id = key.details.users.iter().flat_map(|user| {
        user.signatures.iter().filter(move |sig| {
            matches!(
                sig.typ(),
                Some(
                    SignatureType::CertGeneric
                        | SignatureType::CertPersona
                        | SignatureType::CertCasual
                        | SignatureType::CertPositive
                )
            ) && sig
                .verify_certification(primary, Tag::UserId, &user.id)
                .is_ok()
        })
    });
    let by_direct_key = key
        .details
        .direct_signatures
        .iter()
        .filter(|sig| sig.typ() == Some(SignatureType::Key) && sig.verify_key(primary).is_ok());
    latest(by_user_id.chain(by_direct_key))
}

/// The most recent of `signatures` by creation time; one without a creation time does not count.
fn latest<'a>(signatures: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    signatures
        .filter_map(|sig| sig.created().map(|created| (created.as_secs(), sig)))
        .max_by_key(|(created, _)| *created)
        .map(|(_, sig)| sig)
}

/// When a key created at `created` stops being valid under `signature`: its key expiry (counted
/// from the key's creation) or the signature's own expiry (counted from the signature's), if
/// either is set. A zero duration means "does not expire".
fn expiry(created: Timestamp, signature: &Signature) -> Option<SystemTime> {
    use pgp::packet::SubpacketData;
    // RFC 9580 §5.2.3 permits resolving conflicts this way so a binding never outlives any signed limit.
    signature
        .config()?
        .hashed_subpackets()
        .filter_map(|packet| {
            let (start, duration) = match packet.data {
                SubpacketData::KeyExpirationTime(d) => (created, d),
                SubpacketData::SignatureExpirationTime(d) => (signature.created()?, d),
                _ => return None,
            };
            let seconds = duration.as_secs()?;
            Some(UNIX_EPOCH + Duration::from_secs(u64::from(start.as_secs()) + u64::from(seconds)))
        })
        .min()
}

fn earliest(a: Option<SystemTime>, b: Option<SystemTime>) -> Option<SystemTime> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
