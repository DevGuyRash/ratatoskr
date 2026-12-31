//! OPAQUE backup retrieval over the pinned organization connection (§4.11, §7.9).
//! The OPAQUE export key protects the complete portable file, including its plan.
//! The server has the session key but never receives the export key or passphrase.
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

pub(crate) async fn control(
    runtime: &EndpointRuntime,
    remove: Option<u64>,
) -> Result<rtk_authority::BackupStatus> {
    let client = Client::new(runtime.enrollment()?)?;
    let signer = runtime
        .identity_keys()?
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::denied("the backup needs this device's signature"))?;
    let request = Signed::sign(
        rtk_authority::BackupControl {
            principal: runtime.principal(),
            device: runtime.device(),
            remove,
            expiry: runtime
                .endpoint()
                .now()
                .saturating_add(DurationMs::from_mins(4)),
        },
        &signer,
    )
    .map_err(domain)?;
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
    bytes: &[u8],
    previous: u64,
) -> Result<()> {
    use rand_core::RngCore;
    if bytes.len() + rtk_crypto::AEAD_NONCE_LEN + rtk_crypto::AEAD_TAG_LEN
        > rtk_authority::MAX_ENCRYPTED_BACKUP
    {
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
    let iv = AeadNonce::random(&mut OsRng);
    let mut encrypted = iv.0.to_vec();
    encrypted.extend(
        wrapping_key(&export, principal)?
            .seal(&iv, principal.as_bytes(), bytes)
            .map_err(domain)?,
    );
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
    let mut assembled = Vec::new();
    let mut expected = None;
    let bytes = loop {
        match response {
            Response::OpaqueAccess {
                principal: owner,
                purpose: BackupRetrieval,
                encrypted_backup: Some(bytes),
                ..
            } if owner == principal
                && expected.is_none()
                && bytes.len() <= rtk_authority::BACKUP_PART =>
            {
                break bytes;
            }
            Response::BackupPart {
                principal: owner,
                total,
                digest,
                bytes,
            } => {
                let length = total as usize;
                if owner != principal
                    || length > rtk_authority::MAX_ENCRYPTED_BACKUP
                    || bytes.is_empty()
                    || bytes.len()
                        != length
                            .saturating_sub(assembled.len())
                            .min(rtk_authority::BACKUP_PART)
                    || *expected.get_or_insert((length, digest)) != (length, digest)
                {
                    return Err(malformed());
                }
                assembled.extend_from_slice(&bytes);
                if assembled.len() == length {
                    if sha256(&assembled) != digest {
                        return Err(malformed());
                    }
                    break assembled;
                }
                let offset = assembled.len() as u32;
                let proof = id.part_proof(&session, offset);
                response =
                    exchange(&client, Op::ReadBackup { login: id, offset }, Some(&proof)).await?;
            }
            _ => return Err(malformed()),
        }
    };
    let (nonce, ciphertext) = bytes
        .split_first_chunk()
        .ok_or_else(|| Error::malformed("OPAQUE backup"))?;
    let file = wrapping_key(&export, principal)?
        .open(&AeadNonce(*nonce), principal.as_bytes(), ciphertext)
        .map_err(domain)?;
    Ok((file, phrase))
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
