//! System custody backups (§7.9, §7.11, §17.5). Only the administrator's OS
//! identity can pin the signer compared at admission, supply a restore key or end the
//! custodian for one with new keys (§7.7).
//! No operation here is a command on the endpoint's connection.
use super::{Calls, decode, encode, token_from_entropy};
use crate::{
    Error, Result,
    service::{Installation, Service},
};
use rtk_crypto::{VerifyingKey, X25519Public};
use rtk_custodian::{backup::HeldSecret, protocol::IngestAnswer};
use rtk_identity::{BackupKeyBinding, RecoveryKeyRotation};
use rtk_ipc::AuthenticatedStream;
use rtk_proto::{CustodyBackup, Signed};
use rtk_types::{HasOutcome, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::{io::Read, sync::Mutex};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
enum Request {
    Compare(Box<(VerifyingKey, Signed<BackupKeyBinding>)>),
    Restore(Box<CustodyBackup>),
    /// Name what is held, and with `true` stop for a custodian with keys of its own (§7.7).
    Succeed(bool),
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Compared,
    Staged(X25519Public),
    Held(Vec<HeldSecret>),
    Refused(Outcome),
}

/// The administrator's original comparison and the latest verified successor.
/// Kept beside the store so replacing an empty store never rewinds this check.
#[derive(Serialize, Deserialize)]
struct Pin {
    principal: PrincipalId,
    original: VerifyingKey,
    signer: VerifyingKey,
    key: X25519Public,
    /// Set where the key is that of a backup code, which the signer can replace by a newer one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    made_at: Option<rtk_types::Timestamp>,
}

/// The file [`Pin`] is kept in.
const SIGNER: &str = "backup-signer.rce";

pub(super) struct Administered {
    pub service: Service,
    /// The custodian's own directory.
    pub kept: super::room::Kept,
    pub updating: Mutex<()>,
}

impl Administered {
    /// What the installation says now: an administrator may have given the operator's account more
    /// power since this custodian started.
    pub fn agents_apart(&self) -> bool {
        crate::service::Installation::load().is_ok_and(|installation| installation.agents_apart())
    }

    fn read(&self) -> Result<Option<Pin>> {
        self.kept
            .read(SIGNER)?
            .map(|bytes| decode(&bytes))
            .transpose()
    }

    fn save(&self, pin: &Pin) -> Result<()> {
        self.kept.replace(SIGNER, &encode(pin)?)
    }

    fn compare(&self, signer: VerifyingKey, binding: Signed<BackupKeyBinding>) -> Result<()> {
        let statement = binding.verify(&signer).map_err(super::domain)?;
        let _guard = self
            .updating
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pin) = self.read()? {
            // Repeating an interrupted admission never undoes a later change of code.
            if pin.principal == statement.principal && pin.original == signer {
                return Ok(());
            }
            return Err(Error::denied(
                "a different recovery signer was already compared",
            ));
        }
        self.save(&Pin {
            principal: statement.principal,
            original: signer,
            signer,
            key: statement.key,
            made_at: statement.made_at,
        })
    }

    pub(super) fn seals_to(
        &self,
        key: X25519Public,
        rotations: &[Signed<RecoveryKeyRotation>],
        named: Option<&Signed<BackupKeyBinding>>,
    ) -> bool {
        let given = crate::service::backup_key(self.service).ok().flatten();
        // The administrator vouched for this code. It is the way for one that an external recovery
        // key granted, which nothing here can check.
        if given
            .as_ref()
            .is_some_and(|given| given.statement.made_at.is_some() && given.statement.key == key)
        {
            return true;
        }
        let _guard = self
            .updating
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pin = match self.read() {
            Ok(Some(pin)) => pin,
            // Explicit provisioning for installations without a compared device.
            Ok(None) => {
                return given.is_some_and(|given| given.statement.key == key);
            }
            Err(_) => return false,
        };
        let Some(start) = rotations
            .iter()
            .position(|r| r.statement.new_key == pin.signer)
        else {
            return false;
        };
        for rotation in &rotations[start + 1..] {
            let Ok(change) = rotation.verify(&pin.signer) else {
                return false;
            };
            let Some(binding) = &change.backup_key else {
                return false;
            };
            if change.principal != pin.principal
                || binding.statement.principal != pin.principal
                || binding.verify(&change.new_key).is_err()
            {
                return false;
            }
            pin.signer = change.new_key;
            pin.key = binding.statement.key;
            pin.made_at = binding.statement.made_at;
        }
        let mut moved = start + 1 < rotations.len();
        if let Some(named) = named
            && named.statement.code.is_none()
            && named.statement.principal == pin.principal
            && named.statement.made_at > pin.made_at
            && named.verify(&pin.signer).is_ok()
        {
            pin.key = named.statement.key;
            pin.made_at = named.statement.made_at;
            moved = true;
        }
        pin.key == key && (!moved || self.save(&pin).is_ok())
    }
}

pub(super) async fn serve(mut stream: AuthenticatedStream, calls: &Calls) -> Result<()> {
    let (request, seed) = tokio::time::timeout(super::service::CALL_WAIT, async {
        let request: Request = decode(&stream.recv().await?)?;
        let seed = match request {
            Request::Restore(_) => Some(stream.recv_secret(32).await?),
            Request::Compare(..) | Request::Succeed(_) => None,
        };
        Ok::<_, Error>((request, seed))
    })
    .await
    .map_err(|_| Error::refused(Outcome::TimedOut, "custody administration"))??;
    let reply = match (request, seed) {
        (Request::Compare(pair), None) => {
            let (signer, binding) = *pair;
            let installed = calls
                .installed
                .as_ref()
                .ok_or_else(|| Error::absent("installed custody"))?;
            match installed.compare(signer, binding) {
                Ok(()) => Reply::Compared,
                Err(e) => Reply::Refused(e.outcome()),
            }
        }
        (Request::Succeed(false), None) => Reply::Held(calls.custodian.held().await),
        (Request::Succeed(true), None) => match calls.restores.succeed(&calls.custodian).await {
            Ok(held) => Reply::Held(held),
            Err(error) => Reply::Refused(error.outcome()),
        },
        (Request::Restore(backup), Some(seed)) => {
            match calls.restores.adopt(&calls.custodian, *backup, seed).await {
                IngestAnswer::Restored { custodian } => Reply::Staged(custodian),
                IngestAnswer::Refused(outcome) => Reply::Refused(outcome),
                _ => Reply::Refused(Outcome::Failed),
            }
        }
        _ => Reply::Refused(Outcome::Malformed),
    };
    stream.send(&encode(&reply)?).await?;
    Ok(())
}

pub(super) fn socket(service: Service) -> std::path::PathBuf {
    service
        .custodian_socket()
        .with_file_name("administrator.sock")
}

async fn ask(service: Service, request: Request, key: Option<&[u8]>) -> Result<Reply> {
    crate::second_device::require_root()?;
    let installation = Installation::for_service(service)?;
    installation.verify()?;
    let mut seed = Zeroizing::new([0; 32]);
    std::fs::File::open(crate::service::credential_file(service, "link"))?
        .read_exact(&mut *seed)?;
    let (_, token) = token_from_entropy(seed)?;
    let mut stream = rtk_ipc::connect_with_server_uid(
        socket(service),
        &token,
        installation.custodian_uid(service)?,
    )
    .await?;
    stream.send(&encode(&request)?).await?;
    if let Some(key) = key {
        stream.send(key).await?;
    }
    let bytes = tokio::time::timeout(super::service::ANSWER_WAIT, stream.recv())
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .ok_or_else(|| {
            Error::refused(
                Outcome::OutcomeUnknown { reason: None },
                "no answer from the custodian. Check the installed service before trying again",
            )
        })?;
    decode(&bytes)
}

pub(crate) async fn pin_recovery(
    service: Service,
    signer: VerifyingKey,
    binding: Signed<BackupKeyBinding>,
) -> Result<()> {
    match ask(service, Request::Compare(Box::new((signer, binding))), None).await? {
        Reply::Compared => Ok(()),
        Reply::Refused(outcome) => Err(Error::refused(
            outcome,
            "the custodian did not accept this device's backup signer",
        )),
        _ => Err(Error::malformed("backup signer response")),
    }
}

/// What the installed custodian of `service` holds, and with `now` its end. See
/// [`super::successor`].
pub(super) async fn succeed_installed(service: Service, now: bool) -> Result<Vec<HeldSecret>> {
    match ask(service, Request::Succeed(now), None).await? {
        Reply::Held(held) => Ok(held),
        Reply::Refused(outcome) => Err(Error::refused(
            outcome,
            "the installed custodian did not make room for a new one, and goes on as it was",
        )),
        _ => Err(Error::malformed("custody successor response")),
    }
}

pub(crate) async fn restore_installed(
    service: Service,
    backup: Box<CustodyBackup>,
    key: &[u8],
) -> Result<X25519Public> {
    match ask(service, Request::Restore(backup), Some(key)).await? {
        Reply::Staged(custodian) => Ok(custodian),
        Reply::Refused(outcome) => {
            let why = match outcome {
                Outcome::PolicyDenied => {
                    "only an empty installed custodian can take a backup. No held or pending secret was replaced"
                }
                Outcome::DecryptFailed => {
                    "this key does not open this custody backup. Use the key from recovery open-backup for this exact file"
                }
                _ => "the installed custodian refused the restore",
            };
            Err(Error::refused(outcome, why))
        }
        _ => Err(Error::malformed("custody restore response")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_identity::RecoveryCode;
    use rtk_types::Timestamp;

    /// §7.9, §4.11: after the administrator compared the signer once, the custodian follows that
    /// signer to a backup code it names, and never back to an older one. It does not take the word of
    /// a code for itself.
    #[test]
    fn the_compared_signer_names_a_backup_code() {
        let directory = tempfile::tempdir().unwrap();
        let administered = Administered {
            service: Service::Endpoint,
            kept: super::super::room::Kept::open(directory.path()).unwrap(),
            updating: Mutex::new(()),
        };
        let principal = PrincipalId::from_bytes([3; 16]);
        let [signer, one, two] = [(); 3].map(|()| RecoveryCode::generate(&mut rtk_crypto::OsRng));
        let key = |code: &RecoveryCode| code.backup_key().public_key();
        let named = |code: &RecoveryCode, at| {
            let statement = BackupKeyBinding {
                principal,
                key: key(code),
                made_at: Some(Timestamp::from_millis(at)),
                code: None,
            };
            Signed {
                signature: signer.sign(&statement).unwrap(),
                statement,
            }
        };
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            principal,
            new_key: signer.verifying_key(),
            backup_key: None,
            old_key: None,
            rotated_at: Timestamp::from_millis(1),
        };
        let rotations = [Signed {
            signature: signer.sign(&rotation).unwrap(),
            statement: rotation,
        }];
        let first = named(&one, 10);
        administered
            .compare(signer.verifying_key(), first.clone())
            .unwrap();
        let seals = |code: &RecoveryCode, named: Option<&_>| {
            administered.seals_to(key(code), &rotations, named)
        };
        assert!(seals(&one, None));
        assert!(!seals(&two, None));

        let own = two
            .bind_backup_code(principal, Timestamp::from_millis(20), None)
            .unwrap();
        assert!(!seals(&two, Some(&own)));
        let newer = named(&two, 20);
        assert!(seals(&two, Some(&newer)));
        assert!(!seals(&one, Some(&first)), "an older word does not return");
        assert!(seals(&two, None), "it is kept");
    }
}
