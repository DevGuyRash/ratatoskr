//! §4.11 OPAQUE is restricted to backup retrieval and bridge/gateway web sessions.
//! Authentication of registration remains device PoP; a password never enrolls a device.
use crate::{Error, Result};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpaquePurpose {
    BackupRetrieval,
    BridgeSession,
    GatewaySession,
    BrokerAuthentication,
    LinkRead,
}

pub const OPAQUE_HOST_PATH: &str = "host-operated OPAQUE server: host path to the backup";

/// Call before advertising or routing OPAQUE. Password authentication never grants broker
/// authority or an L3 read, including in builds that include OPAQUE.
pub fn require_opaque(purpose: OpaquePurpose) -> Result<()> {
    if matches!(
        purpose,
        OpaquePurpose::BrokerAuthentication | OpaquePurpose::LinkRead
    ) {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    if !cfg!(feature = "opaque") {
        return Err(Error::Refused(Outcome::CapabilityAbsent));
    }
    Ok(())
}

#[cfg(feature = "opaque")]
mod server {
    use super::*;
    use crate::{
        Authority,
        error::{denied, missing},
        persistence::{Transaction, encode, key},
    };
    use rtk_crypto::{
        HpkeEnvelope, KeyClass, KeyStore, OpaqueRecord, OpaqueServerLogin, OpaqueServerSetup,
        StatementClass,
    };
    use rtk_proto::{Signed, Statement};
    use rtk_store::{JournalApplier, JournalStore};
    use rtk_types::{DeviceId, DurationMs, PrincipalId, Timestamp};
    use zeroize::Zeroizing;

    const SESSION_LIFETIME: DurationMs = DurationMs::from_millis(300_000);

    /// Public registration message. The password and export key never leave the client.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct BackupRegistration {
        pub principal: PrincipalId,
        pub device: DeviceId,
        pub request: Vec<u8>,
        pub expiry: Timestamp,
    }
    impl Statement for BackupRegistration {
        fn statement_class(&self) -> StatementClass {
            StatementClass::new("ratatoskr.authority.backup-registration", KeyClass::Device)
        }
    }
    /// Device authorization covers both the uploaded OPAQUE record and encrypted backup.
    /// The separate record argument is secret and must not be serialized into diagnostics.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct BackupUpload {
        pub principal: PrincipalId,
        pub device: DeviceId,
        pub record_digest: [u8; 32],
        pub backup_digest: [u8; 32],
        pub nonce: [u8; 16],
        pub expiry: Timestamp,
    }
    impl Statement for BackupUpload {
        fn statement_class(&self) -> StatementClass {
            StatementClass::new("ratatoskr.authority.backup-upload", KeyClass::Device)
        }
    }
    #[derive(Serialize, Deserialize)]
    struct StoredBackup {
        record: HpkeEnvelope,
        encrypted_backup: Vec<u8>,
        version: [u8; 32],
    }

    /// Single-use, connection-owned exchange state. Drop it on disconnect/timeout. It cannot
    /// be cloned, serialized, or logged, and the finish handler consumes it even on failure.
    pub struct BackupLogin {
        state: OpaqueServerLogin,
        principal: PrincipalId,
        purpose: OpaquePurpose,
        expiry: Timestamp,
        version: Option<[u8; 32]>,
    }
    /// The session key is zeroizing and intentionally has no Debug or serialization.
    pub struct OpaqueAccess {
        pub purpose: OpaquePurpose,
        pub principal: PrincipalId,
        pub session_key: rtk_crypto::OpaqueSecret,
        pub encrypted_backup: Option<Vec<u8>>,
        pub label: &'static str,
    }

    impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
        async fn backup_device<T: Statement>(
            &self,
            signed: &Signed<T>,
            principal: PrincipalId,
            device: DeviceId,
            expiry: Timestamp,
        ) -> Result<()> {
            let now = self.clock.now();
            if expiry <= now || expiry.saturating_since(now) > SESSION_LIFETIME {
                return Err(denied());
            }
            let public = self.active_device(device).await?;
            let owner: PrincipalId = self
                .db
                .read(key("device", &device)?)
                .await?
                .ok_or_else(missing)?;
            if owner != principal {
                return Err(denied());
            }
            signed.verify(&public)?;
            Ok(())
        }
        async fn opaque_setup(&self, tx: &mut Transaction) -> Result<OpaqueServerSetup> {
            let storage = key("opaque-setup", &())?;
            let envelope = match self.db.read::<HpkeEnvelope>(storage).await? {
                Some(envelope) => envelope,
                None => {
                    let bytes = self
                        .compute
                        .submit(|| OpaqueServerSetup::generate(&mut rtk_crypto::OsRng).to_bytes())?
                        .await?;
                    let envelope = self.seal(b"opaque-setup".to_vec(), bytes).await?;
                    tx.changes.push(self.db.change(storage, &envelope).await?);
                    envelope
                }
            };
            let bytes = self.unseal(b"opaque-setup".to_vec(), envelope).await?;
            self.compute
                .submit(move || OpaqueServerSetup::from_bytes(&bytes))?
                .await?
                .map_err(Error::from)
        }
        pub async fn backup_registration(
            &self,
            request: Signed<BackupRegistration>,
        ) -> Result<Vec<u8>> {
            require_opaque(OpaquePurpose::BackupRetrieval)?;
            let mut tx = self.db.begin().await?;
            let r = &request.statement;
            self.backup_device(&request, r.principal, r.device, r.expiry)
                .await?;
            let credential = encode(&(self.config.org, r.principal))?;
            let setup = self.opaque_setup(&mut tx).await?;
            let response = self
                .compute
                .submit(move || {
                    setup.registration_response(&request.statement.request, &credential)
                })?
                .await??;
            self.db.commit(tx).await?;
            Ok(response)
        }
        pub async fn store_backup(
            &self,
            authorization: Signed<BackupUpload>,
            upload: Zeroizing<Vec<u8>>,
            encrypted_backup: Vec<u8>,
        ) -> Result<()> {
            let mut tx = self.db.begin().await?;
            let a = &authorization.statement;
            self.backup_device(&authorization, a.principal, a.device, a.expiry)
                .await?;
            if encrypted_backup.len() > 4 * 1024 * 1024
                || upload.len() > 4096
                || rtk_crypto::sha256(&upload) != a.record_digest
                || rtk_crypto::sha256(&encrypted_backup) != a.backup_digest
            {
                return Err(denied());
            }
            let nonce = key("backup-upload-nonce", &(a.principal, a.nonce))?;
            if self.db.raw(nonce).await?.is_some()
                || self.db.raw(key("opaque-setup", &())?).await?.is_none()
            {
                return Err(denied());
            }
            let bytes = self
                .compute
                .submit(move || OpaqueRecord::from_upload(&upload).map(|record| record.to_bytes()))?
                .await??;
            let record = self
                .seal(
                    encode(&("opaque-record", self.config.org, a.principal))?,
                    bytes,
                )
                .await?;
            let backup = StoredBackup {
                record,
                encrypted_backup,
                version: rtk_proto::tagged_digest(
                    "ratatoskr.authority.backup-version",
                    &authorization,
                )?,
            };
            tx.changes.push(
                self.db
                    .change(key("backup", &a.principal)?, &backup)
                    .await?,
            );
            tx.changes.push(self.db.change(nonce, &true).await?);
            self.db.commit(tx).await
        }
        /// The transport owns the exchange until completion, with its ordinary connection
        /// quota. A bounded per-principal process-local budget limits online guesses.
        pub async fn backup_login(
            &self,
            principal: PrincipalId,
            purpose: OpaquePurpose,
            request: Vec<u8>,
        ) -> Result<(BackupLogin, Vec<u8>)> {
            require_opaque(purpose)?;
            if request.len() > 4096 {
                return Err(Error::Refused(Outcome::Malformed));
            }
            self.db.sync().await?;
            let now = self.clock.now();
            let stored: Option<StoredBackup> = self.db.read(key("backup", &principal)?).await?;
            let bucket = if stored.is_some() {
                key("opaque-guesses", &principal)?
            } else {
                key("opaque-unknown-guesses", &())?
            };
            self.rate_limit(bucket, 5).await?;
            let envelope: HpkeEnvelope = self
                .db
                .read(key("opaque-setup", &())?)
                .await?
                .ok_or_else(missing)?;
            let bytes = self.unseal(b"opaque-setup".to_vec(), envelope).await?;
            let setup = self
                .compute
                .submit(move || OpaqueServerSetup::from_bytes(&bytes))?
                .await??;
            let version = stored.as_ref().map(|b| b.version);
            let bytes = match stored {
                Some(backup) => Some(
                    self.unseal(
                        encode(&("opaque-record", self.config.org, principal))?,
                        backup.record,
                    )
                    .await?,
                ),
                None => None,
            };
            let credential = encode(&(self.config.org, principal))?;
            // The bounded process-local allowance is consumed before parsing the message.
            let (state, response) = self
                .compute
                .submit(move || {
                    let record = bytes
                        .as_ref()
                        .map(|b| OpaqueRecord::from_bytes(b))
                        .transpose()?;
                    setup.login_start(
                        &mut rtk_crypto::OsRng,
                        record.as_ref(),
                        &request,
                        &credential,
                    )
                })?
                .await??;
            Ok((
                BackupLogin {
                    state,
                    principal,
                    purpose,
                    expiry: now.checked_add(SESSION_LIFETIME).ok_or_else(denied)?,
                    version,
                },
                response,
            ))
        }
        pub async fn finish_backup_login(
            &self,
            login: BackupLogin,
            finalization: Zeroizing<Vec<u8>>,
        ) -> Result<OpaqueAccess> {
            if finalization.len() > 4096 || self.clock.now() >= login.expiry {
                return Err(denied());
            }
            let session_key = self
                .compute
                .submit(move || login.state.finish(&finalization))?
                .await??;
            self.db.sync().await?;
            let record = self.principal(login.principal).await?;
            if record.revoked {
                return Err(missing());
            }
            let backup: StoredBackup = self
                .db
                .read(key("backup", &login.principal)?)
                .await?
                .ok_or_else(missing)?;
            if Some(backup.version) != login.version {
                return Err(denied());
            }
            Ok(OpaqueAccess {
                purpose: login.purpose,
                principal: login.principal,
                session_key,
                encrypted_backup: (login.purpose == OpaquePurpose::BackupRetrieval)
                    .then_some(backup.encrypted_backup),
                label: OPAQUE_HOST_PATH,
            })
        }
    }
}
#[cfg(feature = "opaque")]
pub use server::*;
