//! OPAQUE backup retrieval over the pinned organization connection (§4.11, §7.9).
//! The complete portable file is sealed, its plan included ([`crate::authority_backup`]): under the
//! OPAQUE export key, and to the person's code. The server has the session key but never receives
//! the export key or passphrase.
use crate::authority_backup::{self, AuthorityBackup};
use super::super::{OpaqueOperation as Op, domain};
use super::{
    AuthorityResponse as Response, Client, DaemonResult as Result, EndpointRuntime, Error,
};
use rtk_authority::{OpaquePurpose::BackupRetrieval, OpaqueRegistration, OpaqueRegistrationUpload};
use rtk_crypto::{
    AeadKey, AeadNonce, KeyStore, OpaqueClientLogin, OpaqueClientRegistration, OsRng, Passphrase,
    sha256,
};
use rtk_proto::Signed;
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId};
use zeroize::Zeroizing;

fn wrapping_key(export: &rtk_crypto::OpaqueSecret, principal: PrincipalId) -> Result<AeadKey> {
    let mut key = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        principal.as_bytes(),
        export.as_ref(),
        b"ratatoskr.backup.opaque/1",
        key.as_mut(),
    )
    .map_err(domain)?;
    Ok(AeadKey::from_bytes(key))
}

async fn exchange(client: &Client, op: Op, private: Option<&[u8]>) -> Result<Response> {
    match client.call(op, private).await {
        Ok((reply, None)) => Ok(reply),
        Ok(_) => Err(Error::malformed("unexpected private backup reply")),
        Err(failure) => Err(backup_failure(failure)),
    }
}

fn backup_failure(failure: super::AuthorityFailure) -> Error {
    if let Some(wait) = failure.retry_after {
        let seconds = wait.as_millis().div_ceil(1000);
        return Error::Explained {
            outcome: failure.outcome,
            reason: format!(
                "The organization's backup service is busy. Try again in {seconds} seconds."
            ),
        };
    }
    Error::refused(failure.outcome, "the organization's OPAQUE backup service")
}

fn uncertain(error: Error) -> Error {
    match error.outcome() {
        Outcome::CasConflict => Error::refused(
            Outcome::CasConflict,
            "the authority backup changed on another device. Run rtk backup list --at-authority before trying again",
        ),
        Outcome::Overloaded
        | Outcome::PolicyDenied
        | Outcome::NotAdmitted
        | Outcome::CapabilityAbsent => error,
        _ => Error::refused(
            Outcome::OutcomeUnknown { reason: None },
            "the authority may have committed the change. Run rtk backup list --at-authority and check the version before trying again",
        ),
    }
}

fn request(
    runtime: &EndpointRuntime,
    remove: Option<u64>,
    read: bool,
) -> Result<Signed<rtk_authority::BackupControl>> {
    let signer = runtime
        .identity_keys()?
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::denied("the backup needs this device's signature"))?;
    Signed::sign(
        rtk_authority::BackupControl {
            principal: runtime.principal(),
            device: runtime.device(),
            remove,
            read,
            expiry: runtime
                .endpoint()
                .now()
                .saturating_add(DurationMs::from_mins(4)),
        },
        &signer,
    )
    .map_err(domain)
}

pub(crate) async fn control(
    runtime: &EndpointRuntime,
    remove: Option<u64>,
) -> Result<rtk_authority::BackupStatus> {
    let client = Client::new(runtime.enrollment()?)?;
    let request = request(runtime, remove, false)?;
    let result = match exchange(&client, Op::Backup(request), None).await {
        Ok(Response::BackupStatus(status)) => Ok(status),
        Ok(_) => Err(Error::malformed("authority backup status")),
        Err(error) => Err(error),
    };
    if remove.is_some() {
        result.map_err(uncertain)
    } else {
        result
    }
}

pub(crate) async fn store(
    runtime: &EndpointRuntime,
    phrase: Passphrase,
    envelope: &rtk_sdk::BackupEnvelope,
    bytes: &[u8],
    previous: u64,
) -> Result<()> {
    use rand_core::RngCore;
    let code = envelope
        .plan
        .recovery
        .ok_or_else(|| Error::absent("a code that opens this backup"))?;
    if bytes.len() + authority_backup::OVERHEAD > rtk_authority::MAX_ENCRYPTED_BACKUP {
        return Err(Error::refused(
            Outcome::Overloaded,
            "the authority holds up to 15 MiB including encryption. Choose less history or keep the file locally",
        ));
    }
    let client = Client::new(runtime.enrollment()?)?;
    let principal = runtime.principal();
    let device = runtime.device();
    let expiry = runtime
        .endpoint()
        .now()
        .saturating_add(DurationMs::from_mins(4));
    let signer = runtime
        .identity_keys()?
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::denied("the backup needs this device's signature"))?;
    let (state, request) = OpaqueClientRegistration::start(&mut OsRng, &phrase).map_err(domain)?;
    let registration = Signed::sign(
        OpaqueRegistration {
            principal,
            device,
            purpose: BackupRetrieval,
            request,
            expiry,
        },
        &signer,
    )
    .map_err(domain)?;
    let Response::OpaqueMessage {
        login: None,
        response,
        ..
    } = exchange(&client, Op::Register(registration), None).await?
    else {
        return Err(Error::malformed("OPAQUE registration"));
    };
    let (record, export) = tokio::task::spawn_blocking(move || {
        state
            .finish(&mut OsRng, &phrase, &response)
            .map(|(record, key)| (Zeroizing::new(record), key))
    })
    .await
    .map_err(|_| Error::refused(Outcome::TargetUnavailable, "OPAQUE registration"))?
    .map_err(domain)?;
    let encrypted = authority_backup::seal(
        principal,
        (code, envelope.backup_code),
        &wrapping_key(&export, principal)?,
        bytes,
    )?;
    let mut nonce = [0; 16];
    OsRng.fill_bytes(&mut nonce);
    let authorization = Signed::sign(
        OpaqueRegistrationUpload {
            previous,
            principal,
            device,
            purpose: BackupRetrieval,
            expiry,
            nonce,
            record_digest: sha256(&record),
            backup_digest: Some(sha256(&encrypted)),
        },
        &signer,
    )
    .map_err(domain)?;
    let encrypted_backup = if encrypted.len() > rtk_authority::BACKUP_PART {
        let mut offset = 0;
        for part in encrypted.chunks(rtk_authority::BACKUP_PART) {
            let step = Op::StageBackup {
                authorization: authorization.clone(),
                offset,
                bytes: part.to_vec(),
            };
            if !matches!(exchange(&client, step, None).await?, Response::Done) {
                return Err(Error::malformed("backup part receipt"));
            }
            offset += part.len() as u32;
        }
        None
    } else {
        Some(encrypted)
    };
    let upload = Op::Upload {
        authorization,
        encrypted_backup,
    };
    match exchange(&client, upload, Some(&record)).await {
        Ok(Response::Done) => Ok(()),
        Ok(_) => Err(uncertain(Error::malformed("OPAQUE backup receipt"))),
        Err(error) => Err(uncertain(error)),
    }
}

pub(crate) async fn fetch(
    runtime: &EndpointRuntime,
    phrase: Passphrase,
) -> Result<(Zeroizing<Vec<u8>>, Passphrase)> {
    let principal = runtime.principal();
    let client = Client::new(runtime.enrollment()?)?;
    let (state, request) = OpaqueClientLogin::start(&mut OsRng, &phrase).map_err(domain)?;
    let login = Op::Login {
        principal,
        purpose: BackupRetrieval,
        request,
    };
    let Response::OpaqueMessage {
        login: Some(id),
        response,
        ..
    } = exchange(&client, login, None).await?
    else {
        return Err(Error::malformed("OPAQUE challenge"));
    };
    let (proof, session, export, phrase) = tokio::task::spawn_blocking(move || {
        state
            .finish(&phrase, &response)
            .map(|(proof, session, export)| (Zeroizing::new(proof), session, export, phrase))
    })
    .await
    .map_err(|_| Error::refused(Outcome::TargetUnavailable, "OPAQUE login"))?
    .map_err(|_| {
        Error::refused(
            Outcome::DecryptFailed,
            "this passphrase did not open an authority backup",
        )
    })?;
    let malformed = || Error::malformed("OPAQUE backup");
    let mut response = exchange(&client, Op::FinishBackup(id), Some(&proof)).await?;
    let mut parts = Parts::new(principal);
    let bytes = loop {
        match response {
            Response::OpaqueAccess {
                principal: owner,
                purpose: BackupRetrieval,
                encrypted_backup: Some(bytes),
                ..
            } if owner == principal
                && parts.assembled.is_empty()
                && bytes.len() <= rtk_authority::BACKUP_PART =>
            {
                break bytes;
            }
            part => {
                if let Some(whole) = parts.take(part)? {
                    break whole;
                }
                let offset = parts.assembled.len() as u32;
                let proof = id.part_proof(&session, offset);
                response =
                    exchange(&client, Op::ReadBackup { login: id, offset }, Some(&proof)).await?;
            }
        }
    };
    let key = wrapping_key(&export, principal)?;
    let file = match AuthorityBackup::parse(&bytes)? {
        Some(backup) => backup.open(&backup.key_under(&key)?)?,
        None => {
            let (nonce, ciphertext) = bytes.split_first_chunk().ok_or_else(malformed)?;
            key.open(&AeadNonce(*nonce), principal.as_bytes(), ciphertext)
                .map_err(domain)?
        }
    };
    Ok((file, phrase))
}

/// The parts of one sealed backup, in order.
struct Parts {
    principal: PrincipalId,
    expected: Option<(usize, [u8; 32])>,
    assembled: Vec<u8>,
}

impl Parts {
    fn new(principal: PrincipalId) -> Self {
        Self {
            principal,
            expected: None,
            assembled: Vec::new(),
        }
    }

    /// The whole file once its last part is here.
    fn take(&mut self, response: Response) -> Result<Option<Vec<u8>>> {
        let malformed = || Error::malformed("OPAQUE backup");
        let Response::BackupPart {
            principal,
            total,
            digest,
            bytes,
        } = response
        else {
            return Err(malformed());
        };
        let length = total as usize;
        if principal != self.principal
            || length > rtk_authority::MAX_ENCRYPTED_BACKUP
            || bytes.is_empty()
            || bytes.len()
                != length
                    .saturating_sub(self.assembled.len())
                    .min(rtk_authority::BACKUP_PART)
            || *self.expected.get_or_insert((length, digest)) != (length, digest)
        {
            return Err(malformed());
        }
        self.assembled.extend_from_slice(&bytes);
        if self.assembled.len() < length {
            return Ok(None);
        }
        if sha256(&self.assembled) != digest {
            return Err(malformed());
        }
        Ok(Some(std::mem::take(&mut self.assembled)))
    }
}

/// The start of the sealed copy, or all of it. This device's signature is enough to get it, and only
/// the passphrase or the person's code opens it.
pub(crate) async fn sealed(runtime: &EndpointRuntime, whole: bool) -> Result<Vec<u8>> {
    let client = Client::new(runtime.enrollment()?)?;
    let mut parts = Parts::new(runtime.principal());
    loop {
        let step = Op::FetchBackup {
            request: request(runtime, None, true)?,
            offset: parts.assembled.len() as u32,
        };
        if let Some(backup) = parts.take(exchange(&client, step, None).await?)? {
            return Ok(backup);
        }
        if !whole {
            return Ok(parts.assembled);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_backup_refusal_reports_the_remaining_account_wait() {
        let mut failure = super::super::AuthorityFailure::of(Outcome::Overloaded);
        failure.retry_after = Some(DurationMs::from_millis(12_001));
        let err = backup_failure(failure);
        assert!(err.to_string().contains("13 seconds"));
    }
}
