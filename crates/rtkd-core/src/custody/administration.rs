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
use rtk_custodian::{Custodian, backup::HeldSecret, protocol::IngestAnswer};
use rtk_env::log::{Step, note};
use rtk_identity::{BackupKeyBinding, RecoveryKeyRotation};
use rtk_ipc::AuthenticatedStream;
use rtk_proto::{CustodyBackup, Signed};
use rtk_types::{HasOutcome, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::Path,
    sync::Mutex,
};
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
}

pub(super) struct Administered {
    pub service: Service,
    pub updating: Mutex<()>,
}

fn save(directory: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&encode(value)?)?;
    file.as_file().sync_all()?;
    file.persist(directory.join(name)).map_err(|e| e.error)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

/// The key that the service told first for the broker it runs itself.
const OWN_BROKER: &str = "own-broker.rce";
fn own_broker(service: Service) -> Result<Option<VerifyingKey>> {
    match std::fs::read(service.custodian_state().join(OWN_BROKER)) {
        Ok(bytes) => decode(&bytes).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
/// At the start of a custodian whose administrator named no broker.
pub(super) fn pin_own_broker(service: Service, custodian: &Custodian) -> Result<()> {
    match own_broker(service)? {
        Some(key) => custodian.pin_own_feed(key).map_err(super::domain),
        None => Ok(()),
    }
}

impl Administered {
    /// What the installation says now: an administrator may have given the operator's account more
    /// power since this custodian started.
    pub fn agents_apart(&self) -> bool {
        crate::service::Installation::load().is_ok_and(|installation| installation.agents_apart())
    }

    /// Who named the broker whose feed of revocations counts.
    pub fn feed_named_by(&self) -> Result<Option<super::FeedNamedBy>> {
        Ok(if crate::service::feed_broker(self.service)?.is_some() {
            Some(super::FeedNamedBy::Administrator)
        } else {
            own_broker(self.service)?.map(|_| super::FeedNamedBy::Service)
        })
    }

    /// The service's word on the broker it runs itself. The first key told stays, also through a
    /// restart: another counts only after that broker's own signed change, or once an administrator
    /// names one.
    pub fn take_own_broker(&self, custodian: &Custodian, key: VerifyingKey) -> Result<()> {
        let _guard = self
            .updating
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if crate::service::feed_broker(self.service)?.is_some() {
            return Err(Error::denied(
                "an administrator names this custodian's broker",
            ));
        }
        if own_broker(self.service)?.is_none() {
            save(&self.service.custodian_state(), OWN_BROKER, &key)?;
            note!(
                Info,
                Step::Custodian,
                "took the key of the service's own broker, on the service's word"
            );
        }
        pin_own_broker(self.service, custodian)?;
        custodian.pin_own_feed(key).map_err(super::domain)
    }

    fn read(&self) -> Result<Option<Pin>> {
        match std::fs::read(self.service.custodian_state().join("backup-signer.rce")) {
            Ok(bytes) => decode(&bytes).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn save(&self, pin: &Pin) -> Result<()> {
        save(&self.service.custodian_state(), "backup-signer.rce", pin)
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
        })
    }

    pub(super) fn seals_to(
        &self,
        key: X25519Public,
        rotations: &[Signed<RecoveryKeyRotation>],
    ) -> bool {
        let _guard = self
            .updating
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pin = match self.read() {
            Ok(Some(pin)) => pin,
            // Explicit provisioning for installations without a compared device.
            Ok(None) => {
                return matches!(crate::service::backup_key(self.service), Ok(Some(given)) if given.statement.key == key);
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
        }
        pin.key == key && (start + 1 == rotations.len() || self.save(&pin).is_ok())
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
