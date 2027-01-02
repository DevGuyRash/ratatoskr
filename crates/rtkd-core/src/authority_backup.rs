//! The form in which the organization's authority keeps an endpoint backup (PRD §4.11, §7.9): the
//! complete file under a key of its own, so that the server reads nothing of its plan, and that key
//! sealed twice. What the OPAQUE passphrase unlocks opens one, the person's code the other.
//!
//! Copies made before the code opened them as well are a nonce and the file sealed under the
//! passphrase alone. They still open with it.
use crate::{Error, Result, ops::domain};
use rtk_crypto::{AeadKey, AeadNonce, HpkeEnvelope, X25519Public, X25519Secret};
use rtk_types::PrincipalId;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// No earlier copy starts with it: those start with a random nonce.
const FORM: &[u8; 16] = b"rtk-at-authority";
const BY_CODE: &[u8] = b"ratatoskr.backup.authority-code/1";
/// More than the form adds to a file.
#[cfg(feature = "opaque")]
pub(crate) const OVERHEAD: usize = 1024;

#[derive(Serialize, Deserialize)]
struct Header {
    principal: PrincipalId,
    recovery: X25519Public,
    backup_code: bool,
    by_code: HpkeEnvelope,
    by_passphrase: ([u8; rtk_crypto::AEAD_NONCE_LEN], Vec<u8>),
    nonce: [u8; rtk_crypto::AEAD_NONCE_LEN],
}

pub(crate) struct AuthorityBackup<'a> {
    header: Header,
    sealed: &'a [u8],
}

fn bound(principal: PrincipalId, recovery: &X25519Public, backup_code: bool) -> Result<Vec<u8>> {
    rtk_codec::to_vec(&(principal, recovery, backup_code)).map_err(domain)
}

/// Seal `file`, a complete backup, to the key of the code that opens it and under `passphrase`.
#[cfg(feature = "opaque")]
pub(crate) fn seal(
    principal: PrincipalId,
    (recovery, backup_code): (X25519Public, bool),
    passphrase: &AeadKey,
    file: &[u8],
) -> Result<Vec<u8>> {
    let mut rng = rtk_crypto::OsRng;
    let aad = bound(principal, &recovery, backup_code)?;
    let key = AeadKey::generate(&mut rng);
    let under = AeadNonce::random(&mut rng);
    let nonce = AeadNonce::random(&mut rng);
    let header = rtk_codec::to_vec(&Header {
        principal,
        recovery,
        backup_code,
        by_code: rtk_crypto::hpke_seal(&recovery, BY_CODE, &aad, key.expose_secret())
            .map_err(domain)?,
        by_passphrase: (
            under.0,
            passphrase
                .seal(&under, &aad, key.expose_secret())
                .map_err(domain)?,
        ),
        nonce: nonce.0,
    })
    .map_err(domain)?;
    let mut sealed = FORM.to_vec();
    sealed.extend((header.len() as u16).to_be_bytes());
    sealed.extend(header);
    sealed.extend(key.seal(&nonce, &aad, file).map_err(domain)?);
    Ok(sealed)
}

impl<'a> AuthorityBackup<'a> {
    /// `None` for anything else, an earlier copy included. The start of one is enough to read which
    /// code opens it.
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Option<Self>> {
        let Some(rest) = bytes.strip_prefix(FORM) else {
            return Ok(None);
        };
        let malformed = || Error::malformed("backup from the authority");
        let (length, rest) = rest.split_first_chunk().ok_or_else(malformed)?;
        let (header, sealed) = rest
            .split_at_checked(u16::from_be_bytes(*length).into())
            .ok_or_else(malformed)?;
        Ok(Some(Self {
            header: rtk_codec::from_slice(header).map_err(|_| malformed())?,
            sealed,
        }))
    }

    /// The key of the code that opens it, and whether that is a backup code of its own.
    pub(crate) fn opened_by(&self) -> (X25519Public, bool) {
        (self.header.recovery, self.header.backup_code)
    }

    fn bound(&self) -> Result<Vec<u8>> {
        let Header {
            principal,
            recovery,
            backup_code,
            ..
        } = &self.header;
        bound(*principal, recovery, *backup_code)
    }

    #[cfg(feature = "opaque")]
    pub(crate) fn key_under(&self, passphrase: &AeadKey) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, sealed) = &self.header.by_passphrase;
        passphrase
            .open(&AeadNonce(*nonce), &self.bound()?, sealed)
            .map_err(domain)
    }

    pub(crate) fn key_by(&self, code: &X25519Secret) -> Result<Zeroizing<Vec<u8>>> {
        rtk_crypto::hpke_open(code, BY_CODE, &self.bound()?, &self.header.by_code).map_err(domain)
    }

    /// The complete backup, as `rtk backup create` writes it to a file.
    pub(crate) fn open(&self, key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let key: [u8; 32] = key
            .try_into()
            .map_err(|_| Error::malformed("key of a backup from the authority"))?;
        AeadKey::from_bytes(Zeroizing::new(key))
            .open(&AeadNonce(self.header.nonce), &self.bound()?, self.sealed)
            .map_err(domain)
    }
}

#[cfg(all(test, feature = "opaque"))]
mod tests {
    use super::*;
    use rtk_types::{HasOutcome, Outcome};

    /// §4.11, §7.9: the code and the passphrase each open the copy. What the server could alter
    /// beside it opens nothing, and an earlier copy is told apart.
    #[test]
    fn a_code_and_a_passphrase_each_open_the_copy() {
        let code = X25519Secret::generate(&mut rtk_crypto::OsRng);
        let other = X25519Secret::generate(&mut rtk_crypto::OsRng);
        let passphrase = AeadKey::generate(&mut rtk_crypto::OsRng);
        let principal = PrincipalId::from_bytes([7; 16]);
        let file = b"what rtk backup create wrote";
        let mut sealed = seal(principal, (code.public_key(), true), &passphrase, file).unwrap();
        assert!(sealed.len() < file.len() + OVERHEAD);

        let copy = AuthorityBackup::parse(&sealed).unwrap().unwrap();
        assert_eq!(copy.opened_by(), (code.public_key(), true));
        for key in [copy.key_by(&code), copy.key_under(&passphrase)] {
            assert_eq!(copy.open(&key.unwrap()).unwrap().as_slice(), file);
        }
        let refused = |key: Result<Zeroizing<Vec<u8>>>| key.unwrap_err().outcome();
        assert_eq!(refused(copy.key_by(&other)), Outcome::DecryptFailed);
        let wrong = AeadKey::generate(&mut rtk_crypto::OsRng);
        assert_eq!(refused(copy.key_under(&wrong)), Outcome::DecryptFailed);

        let mut relabelled = AuthorityBackup::parse(&sealed).unwrap().unwrap();
        relabelled.header.backup_code = false;
        assert_eq!(refused(relabelled.key_by(&code)), Outcome::DecryptFailed);
        assert!(AuthorityBackup::parse(&[9; 64]).unwrap().is_none());
        sealed.truncate(FORM.len() + 2);
        assert!(AuthorityBackup::parse(&sealed).is_err());
    }
}
