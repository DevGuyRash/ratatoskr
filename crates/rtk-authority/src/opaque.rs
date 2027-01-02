//! §4.11 OPAQUE is restricted to backup retrieval and bridge/gateway web sessions.
//! Authentication of registration remains device PoP; a password never enrolls a device.
use crate::{Error, Result};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::Statement;
use rtk_types::{DeviceId, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpaquePurpose {
    BackupRetrieval,
    BridgeSession,
    GatewaySession,
    BrokerAuthentication,
    LinkRead,
}

pub const OPAQUE_HOST_PATH: &str = "host-operated OPAQUE server: host path";

/// Leave room for the signed request in a 1 MiB IPC frame (§4.11).
pub const BACKUP_PART: usize = 960 * 1024;
/// The complete sealed backup, verifier and replacement transaction must fit
/// one 16 MiB authority journal entry (§19), including replay metadata.
pub const MAX_ENCRYPTED_BACKUP: usize = 15 * 1024 * 1024;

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

/// Public registration message. The password and export key never leave the client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueRegistration {
    pub purpose: OpaquePurpose,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub request: Vec<u8>,
    pub expiry: Timestamp,
}
impl Statement for OpaqueRegistration {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.opaque-registration", KeyClass::Device)
    }
}
/// Device authorization covers the purpose, uploaded OPAQUE record and optional encrypted backup.
/// The separate record argument is secret and must not be serialized into diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueRegistrationUpload {
    pub purpose: OpaquePurpose,
    pub principal: PrincipalId,
    pub device: DeviceId,
    /// Generation seen before starting a backup write. Zero for web records.
    pub previous: u64,
    pub record_digest: [u8; 32],
    pub backup_digest: Option<[u8; 32]>,
    pub nonce: [u8; 16],
    pub expiry: Timestamp,
}
impl Statement for OpaqueRegistrationUpload {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.opaque-upload", KeyClass::Device)
    }
}

/// Only an admitted device can inspect or retire its principal's backup (§4.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupControl {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub expiry: Timestamp,
    /// None reads the slot. A removal names the exact generation being retired.
    pub remove: Option<u64>,
    /// Asks for the sealed backup itself and not for its status. It opens with a passphrase or with
    /// its person's code, and whoever has it cannot test guesses without this server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read: bool,
}
impl Statement for BackupControl {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.backup-control", KeyClass::Device)
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStatus {
    pub generation: u64,
    pub present: bool,
}

#[cfg(feature = "opaque")]
mod server {
    use super::*;
    use crate::{
        Authority, RequesterKey,
        error::{denied, missing},
        persistence::{Transaction, encode, key},
    };
    use rtk_crypto::{HpkeEnvelope, KeyStore, OpaqueRecord, OpaqueServerLogin, OpaqueServerSetup};
    use rtk_proto::Signed;
    use rtk_store::{JournalApplier, JournalStore};
    use rtk_types::DurationMs;
    use zeroize::Zeroizing;

    const SESSION_LIFETIME: DurationMs = DurationMs::from_millis(300_000);

    #[derive(Serialize, Deserialize)]
    struct StoredOpaqueRecord {
        record: HpkeEnvelope,
        encrypted_backup: Option<Vec<u8>>,
        version: [u8; 32],
    }

    // RCE encodes the stored ciphertext as a sequence of bytes. Only the
    // two private backup records need the larger count, within the byte cap.
    fn decode_backup<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
        let limits = rtk_codec::Limits {
            max_seq_len: rtk_codec::Limits::DEFAULT.max_size,
            ..rtk_codec::Limits::DEFAULT
        };
        Ok(rtk_codec::from_slice_with_limits(bytes, limits)?)
    }

    // The journal is append-only. Neither the OPAQUE verifier nor the file may remain
    // recoverable from it with the long-lived authority storage key after removal.
    #[derive(Serialize, Deserialize)]
    struct SealedBackup {
        public: rtk_crypto::X25519Public,
        envelope: HpkeEnvelope,
    }
    fn backup_key(public: rtk_crypto::X25519Public) -> String {
        let mut name = String::from("backup.");
        for byte in public.to_bytes() {
            use std::fmt::Write;
            let _ = write!(name, "{byte:02x}");
        }
        name
    }
    const BACKUP_DOMAIN: &[u8] = b"ratatoskr.authority.backup-storage";

    /// Single-use, connection-owned exchange state. Drop it on disconnect/timeout. It cannot
    /// be cloned, serialized, or logged, and the finish handler consumes it even on failure.
    pub struct OpaqueLogin {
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
        async fn registration_device<T: Statement>(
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
        async fn opaque_setup(
            &self,
            tx: &mut Transaction,
            rng: &mut dyn rtk_crypto::Rng,
        ) -> Result<OpaqueServerSetup> {
            let storage = key("opaque-setup", &())?;
            let envelope = match self.db.read::<HpkeEnvelope>(storage).await? {
                Some(envelope) => envelope,
                None => {
                    let mut seed = Zeroizing::new([0; 32]);
                    rng.fill_bytes(seed.as_mut());
                    let mut rng = rtk_crypto::SeededRng::from_seed(*seed);
                    let bytes = self
                        .compute
                        .submit(move || OpaqueServerSetup::generate(&mut rng).to_bytes())?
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
        pub async fn opaque_registration(
            &self,
            request: Signed<OpaqueRegistration>,
            rng: &mut dyn rtk_crypto::Rng,
        ) -> Result<Vec<u8>> {
            let r = &request.statement;
            require_opaque(r.purpose)?;
            self.registration_device(&request, r.principal, r.device, r.expiry)
                .await?;
            self.rate_limit(
                crate::authority::RateTable::OpaqueWrite,
                key("opaque-registration", &r.device)?,
                5,
            )
            .await?;
            let setup = if let Some(envelope) = self
                .db
                .read::<HpkeEnvelope>(key("opaque-setup", &())?)
                .await?
            {
                let bytes = self.unseal(b"opaque-setup".to_vec(), envelope).await?;
                self.compute
                    .submit(move || OpaqueServerSetup::from_bytes(&bytes))?
                    .await??
            } else {
                let mut tx = self.begin_write().await?;
                self.registration_device(&request, r.principal, r.device, r.expiry)
                    .await?;
                let setup = self.opaque_setup(&mut tx, rng).await?;
                if !tx.changes.is_empty() {
                    self.db.commit(tx).await?;
                }
                setup
            };
            let credential = encode(&(self.config.org, r.principal, r.purpose))?;
            let request_bytes = r.request.clone();
            Ok(self
                .compute
                .submit(move || setup.registration_response(&request_bytes, &credential))?
                .await??)
        }
        // All backup writers hold the authority writer guard and finish the previous
        // retirement before replacing this single durable cleanup record.
        pub(crate) async fn finish_retirement(&self) -> Result<()> {
            if let Some(public) = self
                .db
                .read::<rtk_crypto::X25519Public>(key("backup-retired", &())?)
                .await?
            {
                let keys = self.keys.clone();
                self.compute
                    .submit(move || keys.remove(&backup_key(public)))?
                    .await??;
            }
            Ok(())
        }
        async fn backup_status(&self, principal: PrincipalId) -> Result<BackupStatus> {
            self.finish_retirement().await?;
            Ok(self
                .db
                .read(key("backup-status", &principal)?)
                .await?
                .unwrap_or_default())
        }
        /// The sealed backup, for a device of its principal that has no passphrase (§4.11).
        pub async fn sealed_backup(&self, request: Signed<BackupControl>) -> Result<Vec<u8>> {
            let r = &request.statement;
            if !r.read || r.remove.is_some() {
                return Err(Error::Refused(Outcome::Malformed));
            }
            self.registration_device(&request, r.principal, r.device, r.expiry)
                .await?;
            self.stored_record(r.principal, OpaquePurpose::BackupRetrieval)
                .await?
                .and_then(|stored| stored.encrypted_backup)
                .ok_or_else(missing)
        }
        pub async fn control_backup(&self, request: Signed<BackupControl>) -> Result<BackupStatus> {
            let r = &request.statement;
            if r.read {
                return Err(Error::Refused(Outcome::Malformed));
            }
            let tx = self.begin_write().await?;
            self.registration_device(&request, r.principal, r.device, r.expiry)
                .await?;
            let status = self.backup_status(r.principal).await?;
            let Some(previous) = r.remove else {
                return Ok(status);
            };
            if !status.present || previous != status.generation {
                return Err(Error::Refused(Outcome::CasConflict));
            }
            self.commit_backup(tx, r.principal, status, None).await
        }
        async fn commit_backup(
            &self,
            mut tx: Transaction,
            principal: PrincipalId,
            status: BackupStatus,
            backup: Option<StoredOpaqueRecord>,
        ) -> Result<BackupStatus> {
            use crate::persistence::Change;
            let storage = key(
                "opaque-record",
                &(principal, OpaquePurpose::BackupRetrieval),
            )?;
            let old: Option<SealedBackup> = self
                .db
                .raw(storage)
                .await?
                .as_deref()
                .map(decode_backup)
                .transpose()?;
            if status.present != old.is_some() {
                return Err(Error::Refused(Outcome::JournalUnavailable));
            }
            let next = BackupStatus {
                generation: status.generation.checked_add(1).ok_or_else(denied)?,
                present: backup.is_some(),
            };
            if let Some(old) = old {
                tx.changes.push(
                    self.db
                        .change(key("backup-retired", &())?, &old.public)
                        .await?,
                );
            }
            if let Some(record) = backup {
                let keys = self.keys.clone();
                let sealed = self
                    .compute
                    .submit(move || -> Result<_> {
                        let secret = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::OsRng);
                        let public = secret.public_key();
                        let envelope = rtk_crypto::hpke_seal(
                            &public,
                            BACKUP_DOMAIN,
                            principal.as_bytes(),
                            &encode(&record)?,
                        )?;
                        keys.put_agreement_key(&backup_key(public), &secret)?;
                        Ok(SealedBackup { public, envelope })
                    })?
                    .await??;
                tx.changes.push(self.db.change(storage, &sealed).await?);
            } else {
                tx.changes.push(Change {
                    key: storage,
                    after: None,
                });
            }
            tx.changes.push(
                self.db
                    .change(key("backup-status", &principal)?, &next)
                    .await?,
            );
            let _guard = tx.writer_guard.take();
            self.db.commit(tx).await?;
            self.finish_retirement()
                .await
                .map_err(|_| Error::Refused(Outcome::OutcomeUnknown { reason: None }))?;
            Ok(next)
        }
        async fn stored_record(
            &self,
            principal: PrincipalId,
            purpose: OpaquePurpose,
        ) -> Result<Option<StoredOpaqueRecord>> {
            let storage = key("opaque-record", &(principal, purpose))?;
            if purpose != OpaquePurpose::BackupRetrieval {
                return self.db.read(storage).await;
            }
            let Some(blob) = self
                .db
                .raw(storage)
                .await?
                .as_deref()
                .map(decode_backup::<SealedBackup>)
                .transpose()?
            else {
                return Ok(None);
            };
            let keys = self.keys.clone();
            self.compute
                .submit(move || {
                    let secret = keys
                        .agreement_key(&backup_key(blob.public))?
                        .ok_or_else(missing)?;
                    let bytes = rtk_crypto::hpke_open(
                        &secret,
                        BACKUP_DOMAIN,
                        principal.as_bytes(),
                        &blob.envelope,
                    )?;
                    Ok(Some(decode_backup(&bytes)?))
                })?
                .await?
        }
        /// Authenticate before allocating space for even the first part. The
        /// final store repeats these checks and verifies the complete digest.
        pub async fn check_backup_part(
            &self,
            authorization: &Signed<OpaqueRegistrationUpload>,
        ) -> Result<()> {
            let a = &authorization.statement;
            if a.purpose != OpaquePurpose::BackupRetrieval || a.backup_digest.is_none() {
                return Err(denied());
            }
            self.registration_device(authorization, a.principal, a.device, a.expiry)
                .await?;
            if self.backup_status(a.principal).await?.generation != a.previous {
                return Err(Error::Refused(Outcome::CasConflict));
            }
            Ok(())
        }

        pub async fn store_opaque_record(
            &self,
            authorization: Signed<OpaqueRegistrationUpload>,
            upload: Zeroizing<Vec<u8>>,
            encrypted_backup: Option<Vec<u8>>,
        ) -> Result<()> {
            let a = &authorization.statement;
            require_opaque(a.purpose)?;
            self.registration_device(&authorization, a.principal, a.device, a.expiry)
                .await?;
            if encrypted_backup
                .as_ref()
                .is_some_and(|backup| backup.len() > MAX_ENCRYPTED_BACKUP)
                || (a.purpose == OpaquePurpose::BackupRetrieval) != encrypted_backup.is_some()
                || upload.len() > 4096
                || rtk_crypto::sha256(&upload) != a.record_digest
                || encrypted_backup
                    .as_ref()
                    .map(|backup| rtk_crypto::sha256(backup))
                    != a.backup_digest
            {
                return Err(denied());
            }
            let nonce = key("opaque-upload-nonce", &(a.principal, a.purpose, a.nonce))?;
            if self.db.raw(nonce).await?.is_some()
                || self.db.raw(key("opaque-setup", &())?).await?.is_none()
            {
                return Err(denied());
            }
            self.charge_opaque_write(a.device).await?;
            let bytes = self
                .compute
                .submit(move || OpaqueRecord::from_upload(&upload).map(|record| record.to_bytes()))?
                .await??;
            let record = self
                .seal(
                    encode(&("opaque-record", self.config.org, a.principal, a.purpose))?,
                    bytes,
                )
                .await?;
            let backup = StoredOpaqueRecord {
                record,
                encrypted_backup,
                version: rtk_proto::tagged_digest(
                    "ratatoskr.authority.opaque-record-version",
                    &authorization,
                )?,
            };
            let mut tx = self.begin_write().await?;
            self.registration_device(&authorization, a.principal, a.device, a.expiry)
                .await?;
            if self.db.raw(nonce).await?.is_some() {
                return Err(denied());
            }
            tx.changes.push(self.db.change(nonce, &true).await?);
            if a.purpose == OpaquePurpose::BackupRetrieval {
                let status = self.backup_status(a.principal).await?;
                if a.previous != status.generation {
                    return Err(Error::Refused(Outcome::CasConflict));
                }
                self.commit_backup(tx, a.principal, status, Some(backup))
                    .await?;
                return Ok(());
            }
            tx.changes.push(
                self.db
                    .change(key("opaque-record", &(a.principal, a.purpose))?, &backup)
                    .await?,
            );
            self.db.commit(tx).await
        }
        /// Start a login using the broker's opaque connection identity for quota accounting.
        pub async fn opaque_login(
            &self,
            requester: RequesterKey,
            principal: PrincipalId,
            purpose: OpaquePurpose,
            request: Vec<u8>,
            rng: &mut dyn rtk_crypto::Rng,
        ) -> Result<(OpaqueLogin, Vec<u8>)> {
            require_opaque(purpose)?;
            if request.len() > 4096 {
                return Err(Error::Refused(Outcome::Malformed));
            }
            // Requester budgets are independent per purpose and evict the oldest requester
            // at capacity. They never share storage with account guess budgets.
            use crate::authority::RateTable;
            let (purpose_index, table) = match purpose {
                OpaquePurpose::BackupRetrieval => (0, RateTable::OpaqueBackupRequester),
                OpaquePurpose::BridgeSession => (1, RateTable::OpaqueBridgeRequester),
                OpaquePurpose::GatewaySession => (2, RateTable::OpaqueGatewayRequester),
                _ => return Err(denied()),
            };
            self.rate_limit(table, key("opaque-requester", requester.as_bytes())?, 5)
                .await?;
            let now = self.clock.now();
            {
                // Fixed hashed counters allocate nothing for unknown accounts. Collisions can
                // only tighten the budget; rotating requester keys cannot reset an account.
                let hash = key("opaque-guesses", &principal)?.0;
                let slot = usize::from(u16::from_be_bytes([hash[0], hash[1]])) % 4096;
                let mut guesses = self.opaque_guesses[purpose_index].lock().await;
                let (since, count) = &mut guesses[slot];
                let window = DurationMs::from_millis(60_000);
                if *since > now || now.saturating_since(*since) >= window {
                    (*since, *count) = (now, 0);
                }
                if *count >= 5 {
                    return Err(crate::error::overloaded(
                        since.saturating_add(window).saturating_since(now),
                    ));
                }
                if *count == 0 {
                    *since = now;
                }
                *count += 1;
            }
            self.db.sync().await?;
            let stored: Option<StoredOpaqueRecord> = self.stored_record(principal, purpose).await?;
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
                        encode(&("opaque-record", self.config.org, principal, purpose))?,
                        backup.record,
                    )
                    .await?,
                ),
                None => None,
            };
            let credential = encode(&(self.config.org, principal, purpose))?;
            // The bounded process-local allowance is consumed before parsing the message.
            let mut seed = Zeroizing::new([0; 32]);
            rng.fill_bytes(seed.as_mut());
            let mut rng = rtk_crypto::SeededRng::from_seed(*seed);
            let (state, response) = self
                .compute
                .submit(move || {
                    let record = bytes
                        .as_ref()
                        .map(|b| OpaqueRecord::from_bytes(b))
                        .transpose()?;
                    setup.login_start(&mut rng, record.as_ref(), &request, &credential)
                })?
                .await??;
            Ok((
                OpaqueLogin {
                    state,
                    principal,
                    purpose,
                    expiry: now.checked_add(SESSION_LIFETIME).ok_or_else(denied)?,
                    version,
                },
                response,
            ))
        }
        pub async fn finish_opaque_login(
            &self,
            login: OpaqueLogin,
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
            let backup: StoredOpaqueRecord = self
                .stored_record(login.principal, login.purpose)
                .await?
                .ok_or_else(missing)?;
            if Some(backup.version) != login.version {
                return Err(denied());
            }
            Ok(OpaqueAccess {
                purpose: login.purpose,
                principal: login.principal,
                session_key,
                encrypted_backup: backup.encrypted_backup,
                label: OPAQUE_HOST_PATH,
            })
        }
    }
}
#[cfg(feature = "opaque")]
pub use server::*;
