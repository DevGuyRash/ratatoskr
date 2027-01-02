//! Matrix device state (§25 E3, §7.11) in the custodian's own database, SQLite or PostgreSQL.
//! These records are outside its backup enumeration. Each device has its own
//! non-backed-up wrapping key. The SDK owns pickling and in-memory indexes.
use matrix_sdk_common::cross_process_lock::CrossProcessLockGeneration;
use matrix_sdk_crypto::{
    Account, CryptoStoreError, DeviceData, GossipRequest, SecretInfo, UserIdentityData,
    olm::{
        InboundGroupSession, OlmMessageHash, OutboundGroupSession, PrivateCrossSigningIdentity,
        SenderDataType, Session,
    },
    store::{CryptoStore, MemoryStore, Result, types::*},
    vodozemac::Curve25519PublicKey,
};
use rtk_crypto::{X25519Secret, hpke_open, hpke_seal};
use ruma::{
    DeviceId, OwnedDeviceId, RoomId, TransactionId, UserId, events::secret::request::SecretName,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

/// Where the custodian keeps its devices.
#[derive(Clone)]
pub(super) enum Db {
    Sqlite(Arc<Mutex<Connection>>),
    /// The pool, and the token under which this custodian holds the head.
    #[cfg(feature = "postgres")]
    Postgres(deadpool_postgres::Pool, u64),
}
const DOMAIN: &[u8] = b"rtk-matrix-device/1";
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS matrix_device(
    device TEXT NOT NULL, kind TEXT NOT NULL, slot TEXT NOT NULL, sealed BLOB NOT NULL,
    PRIMARY KEY(device,kind,slot)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS matrix_owners(handle TEXT PRIMARY KEY, device TEXT NOT NULL, generation BLOB NOT NULL, ended INTEGER NOT NULL) WITHOUT ROWID";

fn failure<T>(_: T) -> CryptoStoreError {
    CryptoStoreError::backend(std::io::Error::other("Matrix device store unavailable"))
}

pub(super) struct DeviceStore {
    db: Db,
    name: String,
    key: Arc<X25519Secret>,
    index: MemoryStore,
    writer: tokio::sync::Mutex<()>,
}
impl std::fmt::Debug for DeviceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Matrix device store")
    }
}

#[derive(Default)]
struct Batch(Vec<Write>);
type Write = (&'static str, String, Option<Zeroizing<Vec<u8>>>);
fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(value)
        .map(Zeroizing::new)
        .map_err(failure)
}
fn decode<T: DeserializeOwned>(value: &[u8]) -> Result<T> {
    serde_json::from_slice(value).map_err(failure)
}
/// A cross-signing identity as a homeserver listed it. Before matrix-sdk-crypto 0.21 one with
/// several keys in one role was kept too (RUSTSEC-2026-0699), and the SDK no longer reads it. Such a
/// row is left out: trust rests on the pinned device keys alone, never on an identity, and the next
/// sound listing of that user replaces the row.
fn identity(row: &[u8]) -> Result<Option<UserIdentityData>> {
    decode(row).map(Some).or_else(|unreadable| {
        let stored: serde_json::Value = decode(row)?;
        let several = stored.as_object().into_iter().flatten().any(|(_, parts)| {
            [
                "master_key",
                "self_signing_key",
                "user_signing_key",
                "pinned_master_key",
            ]
            .iter()
            .any(|role| {
                parts[*role]["keys"]
                    .as_object()
                    .is_some_and(|k| k.len() != 1)
            })
        });
        if several { Ok(None) } else { Err(unreadable) }
    })
}
fn slot(value: impl Serialize) -> Result<String> {
    serde_json::to_string(&value).map_err(failure)
}

impl Batch {
    fn put(
        &mut self,
        kind: &'static str,
        id: &str,
        value: &(impl Serialize + ?Sized),
    ) -> Result<()> {
        self.0.push((kind, id.into(), Some(encode(value)?)));
        Ok(())
    }
    fn remove(&mut self, kind: &'static str, id: &str) {
        self.0.push((kind, id.into(), None));
    }
    async fn inbound(
        &mut self,
        sessions: &[InboundGroupSession],
        version: Option<&str>,
    ) -> Result<()> {
        for s in sessions {
            let id = slot((s.room_id(), s.session_id()))?;
            self.put("in", &id, &s.pickle().await)?;
            if let Some(version) = version {
                self.put("version", &id, version)?;
            } else {
                self.remove("version", &id);
            }
        }
        Ok(())
    }
    async fn changes(&mut self, c: &Changes) -> Result<()> {
        if let Some(i) = &c.private_identity {
            self.put("private", "", &i.pickle().await)?;
        }
        if let Some(v) = &c.backup_version {
            self.put("backup", "", v)?;
        }
        if let Some(v) = &c.backup_decryption_key {
            self.put("recovery", "", v)?;
        }
        if let Some(v) = &c.dehydrated_device_pickle_key {
            self.put("dehydrated", "", v)?;
        }
        if let Some(v) = &c.next_batch_token {
            self.put("next", "", v)?;
        }
        for s in &c.sessions {
            self.put("olm", s.session_id(), &s.pickle().await)?;
        }
        for h in &c.message_hashes {
            self.put("hash", &h.hash, h)?;
        }
        self.inbound(&c.inbound_group_sessions, None).await?;
        for s in &c.outbound_group_sessions {
            self.put("out", s.room_id().as_str(), &s.pickle().await)?;
        }
        for d in c.devices.new.iter().chain(&c.devices.changed) {
            self.put("device", &slot((d.user_id(), d.device_id()))?, d)?;
        }
        for d in &c.devices.deleted {
            self.remove("device", &slot((d.user_id(), d.device_id()))?);
        }
        for u in c.identities.new.iter().chain(&c.identities.changed) {
            self.put("identity", u.user_id().as_str(), u)?;
        }
        for r in &c.key_requests {
            self.put("request", r.request_id.as_str(), r)?;
        }
        for (room, entries) in &c.withheld_session_info {
            for (session, entry) in entries {
                self.put("withheld", &slot((room, session))?, entry)?;
            }
        }
        for (room, settings) in &c.room_settings {
            self.put("settings", room.as_str(), settings)?;
        }
        for item in &c.secrets {
            self.put(
                "secret",
                &slot((
                    &item.secret_name,
                    rtk_crypto::sha256(item.secret.as_bytes()),
                ))?,
                item.secret.as_str(),
            )?;
        }
        for b in &c.received_room_key_bundles {
            self.put(
                "bundle",
                &slot((&b.bundle_data.room_id, &b.sender_user))?,
                b,
            )?;
        }
        for room in &c.room_key_backups_fully_downloaded {
            self.put("downloaded", room.as_str(), room)?;
        }
        for (room, value) in &c.rooms_pending_key_bundle {
            if let Some(v) = value {
                self.put("pending", room.as_str(), v)?;
            } else {
                self.remove("pending", room.as_str());
            }
        }
        Ok(())
    }
}

// SQLite is the one database of a build without `postgres`.
#[cfg_attr(
    not(feature = "postgres"),
    allow(clippy::infallible_destructuring_match)
)]
impl DeviceStore {
    /// One credential owns one attachment for the lifetime of the login. An
    /// ended handle cannot recreate the device from a delayed operation.
    pub(super) async fn bind(
        db: Db,
        handle: String,
        name: String,
        generation: u64,
        end: bool,
    ) -> Result<bool> {
        let db = match db {
            Db::Sqlite(db) => db,
            #[cfg(feature = "postgres")]
            Db::Postgres(pool, fencing) => {
                return super::pg::bind(&pool, &handle, &name, generation, end, fencing)
                    .await
                    .map_err(failure);
            }
        };
        tokio::task::spawn_blocking(move || {
            let mut db = db.lock().map_err(failure)?;
            db.execute_batch(SCHEMA).map_err(failure)?;
            let tx = db.transaction().map_err(failure)?;
            tx.execute(
                "INSERT OR IGNORE INTO matrix_owners VALUES(?1,?2,?3,0)",
                params![handle, name, generation.to_be_bytes()],
            )
            .map_err(failure)?;
            let owned: bool = tx
                .query_row(
                    "SELECT device=?2 AND generation<=?4 AND (ended=0 OR ?3) FROM matrix_owners WHERE handle=?1",
                    params![handle, name, end, generation.to_be_bytes()],
                    |row| row.get(0),
                )
                .map_err(failure)?;
            if owned {
                tx.execute("UPDATE matrix_owners SET ended=?2, generation=?3 WHERE handle=?1", params![handle, end, generation.to_be_bytes()])
                    .map_err(failure)?;
            }
            tx.commit().map_err(failure)?;
            Ok(owned)
        })
        .await
        .map_err(failure)?
    }

    pub(super) async fn owner(db: Db, handle: String, through: u64) -> Result<Option<String>> {
        let db = match db {
            Db::Sqlite(db) => db,
            #[cfg(feature = "postgres")]
            Db::Postgres(pool, _) => {
                return super::pg::owner(&pool, &handle, through)
                    .await
                    .map_err(failure);
            }
        };
        tokio::task::spawn_blocking(move || {
            let db = db.lock().map_err(failure)?;
            if !db.table_exists(None, "matrix_owners").map_err(failure)? {
                return Ok(None);
            }
            db.query_row(
                "SELECT device FROM matrix_owners WHERE handle=?1 AND generation<=?2",
                params![handle, through.to_be_bytes()],
                |row| row.get(0),
            )
            .optional()
            .map_err(failure)
        })
        .await
        .map_err(failure)?
    }

    pub(super) async fn erase(db: Db, name: String) -> Result<()> {
        let db = match db {
            Db::Sqlite(db) => db,
            #[cfg(feature = "postgres")]
            Db::Postgres(pool, fencing) => {
                return super::pg::erase(&pool, &name, fencing)
                    .await
                    .map_err(failure);
            }
        };
        tokio::task::spawn_blocking(move || {
            let db = db.lock().map_err(failure)?;
            db.execute_batch(SCHEMA).map_err(failure)?;
            db.execute("DELETE FROM matrix_device WHERE device=?1", [name])
                .map_err(failure)?;
            Ok(())
        })
        .await
        .map_err(failure)?
    }
    async fn commit(&self, batch: Batch) -> Result<()> {
        let (name, key) = (self.name.clone(), self.key.public_key());
        let mut writes = Vec::new();
        for (kind, id, data) in batch.0 {
            let sealed = if let Some(bytes) = data {
                let aad = slot((&name, kind, &id))?;
                let envelope = hpke_seal(&key, DOMAIN, aad.as_bytes(), &bytes).map_err(failure)?;
                Some(rtk_codec::to_vec(&envelope).map_err(failure)?)
            } else {
                None
            };
            writes.push((kind, id, sealed));
        }
        let db = match &self.db {
            Db::Sqlite(db) => db.clone(),
            #[cfg(feature = "postgres")]
            Db::Postgres(pool, fencing) => {
                return super::pg::write(pool, &name, *fencing, &writes)
                    .await
                    .map_err(failure);
            }
        };
        tokio::task::spawn_blocking(move || {
            let mut conn = db.lock().map_err(failure)?;
            let tx = conn.transaction().map_err(failure)?;
            // Cancellation can leave a blocking write running after the
            // calling operation has dropped its async lock. Never put rows
            // back after the tombstone has been committed.
            let retired: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM matrix_owners WHERE device=?1 AND ended=1)",
                    [&name],
                    |row| row.get(0),
                )
                .map_err(failure)?;
            if retired {
                return Err(failure(()));
            }
            for (kind, id, data) in writes {
                if let Some(bytes) = data {
                    tx.execute(
                        "INSERT OR REPLACE INTO matrix_device VALUES (?1,?2,?3,?4)",
                        params![name, kind, id, bytes],
                    )
                    .map_err(failure)?;
                } else {
                    tx.execute(
                        "DELETE FROM matrix_device WHERE device=?1 AND kind=?2 AND slot=?3",
                        params![name, kind, id],
                    )
                    .map_err(failure)?;
                }
            }
            tx.commit().map_err(failure)
        })
        .await
        .map_err(failure)?
    }

    /// The sealed rows of the device `name`, its account first.
    async fn rows(db: Db, name: String) -> Result<Vec<(String, String, Vec<u8>)>> {
        let db = match db {
            Db::Sqlite(db) => db,
            #[cfg(feature = "postgres")]
            Db::Postgres(pool, _) => return super::pg::read(&pool, &name).await.map_err(failure),
        };
        tokio::task::spawn_blocking(move || {
            let conn = db.lock().map_err(failure)?;
            conn.execute_batch(SCHEMA).map_err(failure)?;
            let mut query = conn
                .prepare(
                    "SELECT kind,slot,sealed FROM matrix_device WHERE device=?1 ORDER BY kind,slot",
                )
                .map_err(failure)?;
            let rows = query
                .query_map([&name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(failure)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(failure)
        })
        .await
        .map_err(failure)?
    }

    pub(super) async fn open(db: Db, name: String, key: Arc<X25519Secret>) -> Result<Self> {
        let store = Self {
            db: db.clone(),
            name: name.clone(),
            key: key.clone(),
            index: MemoryStore::new(),
            writer: Default::default(),
        };
        let rows = Self::rows(db, name.clone()).await?;
        let records = rows
            .into_iter()
            .map(|(kind, id, sealed)| {
                let aad = slot((&name, &kind, &id))?;
                let envelope = rtk_codec::from_slice(&sealed).map_err(failure)?;
                let bytes = hpke_open(&key, DOMAIN, aad.as_bytes(), &envelope).map_err(failure)?;
                Ok((kind, id, bytes))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut changes = Changes::default();
        let mut account = None;
        let mut versions = Vec::new();
        for (kind, id, v) in records {
            match kind.as_str() {
                "account" => account = Some(Account::from_pickle(decode(&v)?).map_err(failure)?),
                "private" => {
                    changes.private_identity = Some(
                        PrivateCrossSigningIdentity::from_pickle(decode(&v)?).map_err(failure)?,
                    )
                }
                "backup" => changes.backup_version = Some(decode(&v)?),
                "recovery" => changes.backup_decryption_key = Some(decode(&v)?),
                "dehydrated" => changes.dehydrated_device_pickle_key = Some(decode(&v)?),
                "next" => changes.next_batch_token = Some(decode(&v)?),
                "olm" => changes.sessions.push(
                    Session::from_pickle(
                        account.as_ref().ok_or_else(|| failure(()))?.device_keys(),
                        decode(&v)?,
                    )
                    .map_err(failure)?,
                ),
                "out" => {
                    let a = account.as_ref().ok_or_else(|| failure(()))?;
                    changes.outbound_group_sessions.push(
                        OutboundGroupSession::from_pickle(
                            a.device_id().to_owned(),
                            Arc::new(a.identity_keys()),
                            decode(&v)?,
                        )
                        .map_err(failure)?,
                    );
                }
                "in" => changes
                    .inbound_group_sessions
                    .push(InboundGroupSession::from_pickle(decode(&v)?).map_err(failure)?),
                "version" => versions.push((
                    decode::<(ruma::OwnedRoomId, String)>(id.as_bytes())?,
                    decode::<String>(&v)?,
                )),
                "device" => changes.devices.new.push(decode(&v)?),
                "identity" => changes.identities.new.extend(identity(&v)?),
                "hash" => changes.message_hashes.push(decode(&v)?),
                "request" => changes.key_requests.push(decode(&v)?),
                "withheld" => {
                    let (room, session) = decode(id.as_bytes())?;
                    changes
                        .withheld_session_info
                        .entry(room)
                        .or_default()
                        .insert(session, decode(&v)?);
                }
                "settings" => {
                    changes
                        .room_settings
                        .insert(RoomId::parse(id).map_err(failure)?, decode(&v)?);
                }
                "pending" => {
                    changes
                        .rooms_pending_key_bundle
                        .insert(RoomId::parse(id).map_err(failure)?, Some(decode(&v)?));
                }
                "downloaded" => {
                    changes
                        .room_key_backups_fully_downloaded
                        .insert(decode(&v)?);
                }
                "bundle" => changes.received_room_key_bundles.push(decode(&v)?),
                "secret" => {
                    let (secret_name, _): (_, [u8; 32]) = decode(id.as_bytes())?;
                    changes.secrets.push(SecretsInboxItem {
                        secret_name,
                        secret: Zeroizing::new(decode(&v)?),
                    });
                }
                "tracked" => {
                    store
                        .index
                        .save_tracked_users(&[(&UserId::parse(id).map_err(failure)?, decode(&v)?)])
                        .await?
                }
                "custom" => store.index.set_custom_value(&id, decode(&v)?).await?,
                _ => return Err(failure(())),
            }
        }
        if account.is_some() {
            store
                .index
                .save_pending_changes(PendingChanges { account })
                .await?;
        }
        store.index.save_changes(changes).await?;
        for ((room, session), version) in versions {
            store
                .index
                .mark_inbound_group_sessions_as_backed_up(&version, &[(&room, &session)])
                .await?;
        }
        Ok(store)
    }
}

#[async_trait::async_trait]
impl CryptoStore for DeviceStore {
    type Error = CryptoStoreError;
    async fn load_account(&self) -> Result<Option<Account>, Self::Error> {
        self.index.load_account().await.map_err(Into::into)
    }
    async fn load_identity(&self) -> Result<Option<PrivateCrossSigningIdentity>, Self::Error> {
        self.index.load_identity().await.map_err(Into::into)
    }
    async fn save_changes(&self, changes: Changes) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        for request in &changes.key_requests {
            if let Some(old) = self.index.get_secret_request_by_info(&request.info).await? {
                batch.remove("request", old.request_id.as_str());
            }
        }
        batch.changes(&changes).await?;
        self.commit(batch).await?;
        self.index.save_changes(changes).await.map_err(Into::into)
    }
    async fn save_pending_changes(&self, changes: PendingChanges) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        if let Some(account) = &changes.account {
            batch.put("account", "", &account.pickle())?;
        }
        self.commit(batch).await?;
        self.index
            .save_pending_changes(changes)
            .await
            .map_err(Into::into)
    }
    async fn save_inbound_group_sessions(
        &self,
        sessions: Vec<InboundGroupSession>,
        backed_up_to_version: Option<&str>,
    ) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        batch.inbound(&sessions, backed_up_to_version).await?;
        self.commit(batch).await?;
        self.index
            .save_inbound_group_sessions(sessions, backed_up_to_version)
            .await
            .map_err(Into::into)
    }
    async fn get_sessions(&self, sender_key: &str) -> Result<Option<Vec<Session>>, Self::Error> {
        self.index
            .get_sessions(sender_key)
            .await
            .map_err(Into::into)
    }
    async fn get_inbound_group_session(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Result<Option<InboundGroupSession>, Self::Error> {
        self.index
            .get_inbound_group_session(room_id, session_id)
            .await
            .map_err(Into::into)
    }
    async fn get_withheld_info(
        &self,
        room_id: &RoomId,
        session_id: &str,
    ) -> Result<Option<RoomKeyWithheldEntry>, Self::Error> {
        self.index
            .get_withheld_info(room_id, session_id)
            .await
            .map_err(Into::into)
    }
    async fn get_withheld_sessions_by_room_id(
        &self,
        room_id: &RoomId,
    ) -> Result<Vec<RoomKeyWithheldEntry>, Self::Error> {
        self.index
            .get_withheld_sessions_by_room_id(room_id)
            .await
            .map_err(Into::into)
    }
    async fn get_inbound_group_sessions(&self) -> Result<Vec<InboundGroupSession>, Self::Error> {
        self.index
            .get_inbound_group_sessions()
            .await
            .map_err(Into::into)
    }
    async fn inbound_group_session_counts(
        &self,
        backup_version: Option<&str>,
    ) -> Result<RoomKeyCounts, Self::Error> {
        self.index
            .inbound_group_session_counts(backup_version)
            .await
            .map_err(Into::into)
    }
    async fn get_inbound_group_sessions_by_room_id(
        &self,
        room_id: &RoomId,
    ) -> Result<Vec<InboundGroupSession>, Self::Error> {
        self.index
            .get_inbound_group_sessions_by_room_id(room_id)
            .await
            .map_err(Into::into)
    }
    async fn get_inbound_group_sessions_for_device_batch(
        &self,
        curve_key: Curve25519PublicKey,
        sender_data_type: SenderDataType,
        after_session_id: Option<String>,
        limit: usize,
    ) -> Result<Vec<InboundGroupSession>, Self::Error> {
        self.index
            .get_inbound_group_sessions_for_device_batch(
                curve_key,
                sender_data_type,
                after_session_id,
                limit,
            )
            .await
            .map_err(Into::into)
    }
    async fn inbound_group_sessions_for_backup(
        &self,
        backup_version: &str,
        limit: usize,
    ) -> Result<Vec<InboundGroupSession>, Self::Error> {
        self.index
            .inbound_group_sessions_for_backup(backup_version, limit)
            .await
            .map_err(Into::into)
    }
    async fn mark_inbound_group_sessions_as_backed_up(
        &self,
        backup_version: &str,
        room_and_session_ids: &[(&RoomId, &str)],
    ) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        for pair in room_and_session_ids {
            batch.put("version", &slot(pair)?, backup_version)?;
        }
        self.commit(batch).await?;
        self.index
            .mark_inbound_group_sessions_as_backed_up(backup_version, room_and_session_ids)
            .await
            .map_err(Into::into)
    }
    async fn reset_backup_state(&self) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        for s in self.index.get_inbound_group_sessions().await? {
            batch.remove("version", &slot((s.room_id(), s.session_id()))?);
        }
        self.commit(batch).await?;
        self.index.reset_backup_state().await.map_err(Into::into)
    }
    async fn load_backup_keys(&self) -> Result<BackupKeys, Self::Error> {
        self.index.load_backup_keys().await.map_err(Into::into)
    }
    async fn load_dehydrated_device_pickle_key(
        &self,
    ) -> Result<Option<DehydratedDeviceKey>, Self::Error> {
        self.index
            .load_dehydrated_device_pickle_key()
            .await
            .map_err(Into::into)
    }
    async fn delete_dehydrated_device_pickle_key(&self) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        batch.remove("dehydrated", "");
        self.commit(batch).await?;
        self.index
            .delete_dehydrated_device_pickle_key()
            .await
            .map_err(Into::into)
    }
    async fn get_outbound_group_session(
        &self,
        room_id: &RoomId,
    ) -> Result<Option<OutboundGroupSession>, Self::Error> {
        self.index
            .get_outbound_group_session(room_id)
            .await
            .map_err(Into::into)
    }
    async fn load_tracked_users(&self) -> Result<Vec<TrackedUser>, Self::Error> {
        self.index.load_tracked_users().await.map_err(Into::into)
    }
    async fn save_tracked_users(&self, users: &[(&UserId, bool)]) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        for (user, dirty) in users {
            batch.put("tracked", user.as_str(), dirty)?;
        }
        self.commit(batch).await?;
        self.index
            .save_tracked_users(users)
            .await
            .map_err(Into::into)
    }
    async fn get_device(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> Result<Option<DeviceData>, Self::Error> {
        self.index
            .get_device(user_id, device_id)
            .await
            .map_err(Into::into)
    }
    async fn get_user_devices(
        &self,
        user_id: &UserId,
    ) -> Result<HashMap<OwnedDeviceId, DeviceData>, Self::Error> {
        self.index
            .get_user_devices(user_id)
            .await
            .map_err(Into::into)
    }
    async fn get_own_device(&self) -> Result<DeviceData, Self::Error> {
        let account = self.load_account().await?.ok_or_else(|| failure(()))?;
        self.get_device(account.user_id(), account.device_id())
            .await?
            .ok_or_else(|| failure(()))
    }
    async fn get_user_identity(
        &self,
        user_id: &UserId,
    ) -> Result<Option<UserIdentityData>, Self::Error> {
        self.index
            .get_user_identity(user_id)
            .await
            .map_err(Into::into)
    }
    async fn is_message_known(&self, message_hash: &OlmMessageHash) -> Result<bool, Self::Error> {
        self.index
            .is_message_known(message_hash)
            .await
            .map_err(Into::into)
    }
    async fn get_outgoing_secret_requests(
        &self,
        request_id: &TransactionId,
    ) -> Result<Option<GossipRequest>, Self::Error> {
        self.index
            .get_outgoing_secret_requests(request_id)
            .await
            .map_err(Into::into)
    }
    async fn get_secret_request_by_info(
        &self,
        secret_info: &SecretInfo,
    ) -> Result<Option<GossipRequest>, Self::Error> {
        self.index
            .get_secret_request_by_info(secret_info)
            .await
            .map_err(Into::into)
    }
    async fn get_unsent_secret_requests(&self) -> Result<Vec<GossipRequest>, Self::Error> {
        self.index
            .get_unsent_secret_requests()
            .await
            .map_err(Into::into)
    }
    async fn delete_outgoing_secret_requests(
        &self,
        request_id: &TransactionId,
    ) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        batch.remove("request", request_id.as_str());
        self.commit(batch).await?;
        self.index
            .delete_outgoing_secret_requests(request_id)
            .await
            .map_err(Into::into)
    }
    async fn get_secrets_from_inbox(
        &self,
        secret_name: &SecretName,
    ) -> Result<Vec<Zeroizing<String>>, Self::Error> {
        self.index
            .get_secrets_from_inbox(secret_name)
            .await
            .map_err(Into::into)
    }
    async fn delete_secrets_from_inbox(&self, secret_name: &SecretName) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        for secret in self.index.get_secrets_from_inbox(secret_name).await? {
            batch.remove(
                "secret",
                &slot((secret_name, rtk_crypto::sha256(secret.as_bytes())))?,
            );
        }
        self.commit(batch).await?;
        self.index
            .delete_secrets_from_inbox(secret_name)
            .await
            .map_err(Into::into)
    }
    async fn get_room_settings(
        &self,
        room_id: &RoomId,
    ) -> Result<Option<RoomSettings>, Self::Error> {
        self.index
            .get_room_settings(room_id)
            .await
            .map_err(Into::into)
    }
    async fn get_received_room_key_bundle_data(
        &self,
        room_id: &RoomId,
        user_id: &UserId,
    ) -> Result<Option<StoredRoomKeyBundleData>, Self::Error> {
        self.index
            .get_received_room_key_bundle_data(room_id, user_id)
            .await
            .map_err(Into::into)
    }
    async fn get_pending_key_bundle_details_for_room(
        &self,
        room_id: &RoomId,
    ) -> Result<Option<RoomPendingKeyBundleDetails>, Self::Error> {
        self.index
            .get_pending_key_bundle_details_for_room(room_id)
            .await
            .map_err(Into::into)
    }
    async fn get_all_rooms_pending_key_bundles(
        &self,
    ) -> Result<Vec<RoomPendingKeyBundleDetails>, Self::Error> {
        self.index
            .get_all_rooms_pending_key_bundles()
            .await
            .map_err(Into::into)
    }
    async fn has_downloaded_all_room_keys(&self, room_id: &RoomId) -> Result<bool, Self::Error> {
        self.index
            .has_downloaded_all_room_keys(room_id)
            .await
            .map_err(Into::into)
    }
    async fn get_custom_value(&self, key: &str) -> Result<Option<Vec<u8>>, Self::Error> {
        self.index.get_custom_value(key).await.map_err(Into::into)
    }
    async fn set_custom_value(&self, key: &str, value: Vec<u8>) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        batch.put("custom", key, &value)?;
        self.commit(batch).await?;
        self.index
            .set_custom_value(key, value)
            .await
            .map_err(Into::into)
    }
    async fn remove_custom_value(&self, key: &str) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        batch.remove("custom", key);
        self.commit(batch).await?;
        self.index
            .remove_custom_value(key)
            .await
            .map_err(Into::into)
    }
    async fn try_take_leased_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> Result<Option<CrossProcessLockGeneration>, Self::Error> {
        self.index
            .try_take_leased_lock(lease_duration_ms, key, holder)
            .await
            .map_err(Into::into)
    }
    async fn next_batch_token(&self) -> Result<Option<String>, Self::Error> {
        self.index.next_batch_token().await.map_err(Into::into)
    }
    async fn delete_next_batch_token(&self) -> Result<(), Self::Error> {
        let _guard = self.writer.lock().await;
        let mut batch = Batch::default();
        batch.remove("next", "");
        self.commit(batch).await?;
        self.index
            .delete_next_batch_token()
            .await
            .map_err(Into::into)
    }
    async fn close(&self) -> Result<(), Self::Error> {
        self.index.close().await.map_err(Into::into)
    }
    async fn reopen(&self) -> Result<(), Self::Error> {
        self.index.reopen().await.map_err(Into::into)
    }
    async fn get_size(&self) -> Result<Option<usize>, Self::Error> {
        self.index.get_size().await.map_err(Into::into)
    }
}
#[cfg(test)]
#[allow(unexpected_cfgs)]
mod tests {
    use super::*;

    impl DeviceStore {
        // The SDK suite checks account presence synchronously. Our in-memory
        // index loads its account without waiting for an I/O operation.
        fn get_static_account(&self) -> Option<Account> {
            use futures::FutureExt;
            self.index
                .load_account()
                .now_or_never()
                .expect("the in-memory account is immediately available")
                .unwrap()
        }
    }

    async fn get_store(name: &str, _passphrase: Option<&str>, clear: bool) -> DeviceStore {
        static DB: std::sync::OnceLock<Db> = std::sync::OnceLock::new();
        static KEY: std::sync::OnceLock<Arc<X25519Secret>> = std::sync::OnceLock::new();
        let db = DB
            .get_or_init(|| Db::Sqlite(Arc::new(Mutex::new(Connection::open_in_memory().unwrap()))))
            .clone();
        let key = KEY
            .get_or_init(|| Arc::new(X25519Secret::generate(&mut rtk_crypto::OsRng)))
            .clone();
        if clear {
            DeviceStore::erase(db.clone(), name.to_owned())
                .await
                .unwrap();
        }
        DeviceStore::open(db, name.to_owned(), key).await.unwrap()
    }
    #[tokio::test]
    async fn sealed_account_survives_reopen_and_ends_with_its_attachment() {
        let temp = rtk_testkit::private_tempdir().unwrap();
        ends_with_its_attachment(|| {
            let db = Connection::open(temp.path().join("device.sqlite")).unwrap();
            Db::Sqlite(Arc::new(Mutex::new(db)))
        })
        .await;
    }

    /// The same on PostgreSQL, where a custodian that another took over from writes nothing more.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn a_fenced_custodian_moves_no_device_on_postgresql() {
        use deadpool_postgres::{Manager, Pool, Runtime};
        let cluster = match rtk_testkit::PgCluster::start().await {
            Ok(cluster) => cluster,
            Err(skip) => return skip.report(),
        };
        let name = cluster.create_database().await;
        let pool = Pool::builder(Manager::new(cluster.config(&name), tokio_postgres::NoTls))
            .max_size(4)
            .runtime(Runtime::Tokio1)
            .build()
            .unwrap();
        crate::store_pg::migrate(&pool).await.unwrap();
        let held_under = async |fencing: i64| {
            let sql = "INSERT INTO custodian_head (id, sequence, fencing, head)
                       VALUES (1, 0, $1, '') ON CONFLICT (id) DO UPDATE SET fencing = $1";
            let client = pool.get().await.unwrap();
            client.execute(sql, &[&fencing]).await.unwrap();
        };
        held_under(1).await;
        ends_with_its_attachment(|| Db::Postgres(pool.clone(), 1)).await;

        let key = Arc::new(X25519Secret::generate(&mut rtk_crypto::OsRng));
        let open = async |fencing| {
            DeviceStore::open(
                Db::Postgres(pool.clone(), fencing),
                "taken".into(),
                key.clone(),
            )
            .await
            .unwrap()
        };
        let before = open(1).await;
        before.set_custom_value("word", vec![1]).await.unwrap();
        held_under(2).await;
        assert!(before.set_custom_value("word", vec![2]).await.is_err());
        let stale = Db::Postgres(pool.clone(), 1);
        assert!(
            DeviceStore::bind(stale.clone(), "stale".into(), "taken".into(), 2, true)
                .await
                .is_err()
        );
        assert!(DeviceStore::erase(stale, "taken".into()).await.is_err());
        let after = open(2).await;
        assert_eq!(after.get_custom_value("word").await.unwrap(), Some(vec![1]));
        after.set_custom_value("word", vec![3]).await.unwrap();
    }

    #[tokio::test]
    async fn a_deleted_sync_position_stays_deleted_after_reopening() {
        let store = get_store("position", None, true).await;
        let changes = Changes {
            next_batch_token: Some("s1".into()),
            ..Default::default()
        };
        store.save_changes(changes).await.unwrap();
        let store = get_store("position", None, false).await;
        assert_eq!(
            store.next_batch_token().await.unwrap().as_deref(),
            Some("s1")
        );
        store.delete_next_batch_token().await.unwrap();
        assert_eq!(store.next_batch_token().await.unwrap(), None);
        let store = get_store("position", None, false).await;
        assert_eq!(store.next_batch_token().await.unwrap(), None);
    }

    /// RUSTSEC-2026-0699: what an older build stored of a homeserver's injected key neither keeps the
    /// device from opening nor comes back as an identity. Any other unreadable row still refuses.
    #[tokio::test]
    async fn a_stored_identity_with_an_injected_master_key_is_left_out() {
        let store = get_store("injected", None, true).await;
        let account = Account::new(ruma::user_id!("@bridge:matrix.example"));
        let keys = account.identity_keys();
        store
            .save_pending_changes(PendingChanges {
                account: Some(account),
            })
            .await
            .unwrap();
        let sound = UserIdentityData::Other(matrix_sdk_crypto::testing::get_other_identity());
        let user = sound.user_id().to_owned();
        let mut row = serde_json::to_value(&sound).unwrap();
        let write = async |row: &serde_json::Value| {
            let mut batch = Batch::default();
            batch.put("identity", user.as_str(), row).unwrap();
            store.commit(batch).await.unwrap();
        };
        write(&row).await;
        let opened = get_store("injected", None, false).await;
        assert!(opened.get_user_identity(&user).await.unwrap().is_some());

        let injected = keys.ed25519.to_base64();
        let name = format!("ed25519:{injected}");
        row["Other"]["master_key"]["keys"][name] = injected.into();
        write(&row).await;
        let opened = get_store("injected", None, false).await;
        assert!(opened.get_user_identity(&user).await.unwrap().is_none());
        assert_eq!(
            opened
                .load_account()
                .await
                .unwrap()
                .unwrap()
                .identity_keys(),
            keys
        );

        let mut unknown = serde_json::to_value(&sound).unwrap();
        unknown["Other"]["version"] = "unknown".into();
        write(&unknown).await;
        let reopened =
            DeviceStore::open(store.db.clone(), store.name.clone(), store.key.clone()).await;
        assert!(reopened.is_err());
    }

    async fn ends_with_its_attachment(db: impl Fn() -> Db) {
        let key = Arc::new(X25519Secret::generate(&mut rtk_crypto::OsRng));
        let name = || String::from("attachment");
        let handle = || String::from("handle");
        assert!(
            DeviceStore::bind(db(), handle(), name(), 2, false)
                .await
                .unwrap()
        );
        assert!(
            !DeviceStore::bind(db(), handle(), "other".into(), 2, false)
                .await
                .unwrap()
        );
        assert!(
            DeviceStore::owner(db(), handle(), 1)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            DeviceStore::owner(db(), handle(), 2).await.unwrap(),
            Some(name())
        );
        let store = DeviceStore::open(db(), name(), key.clone()).await.unwrap();
        let account = Account::new(ruma::user_id!("@bridge:matrix.example"));
        let identity = account.identity_keys();
        store
            .save_pending_changes(PendingChanges {
                account: Some(account),
            })
            .await
            .unwrap();
        drop(store);
        let wrong = Arc::new(X25519Secret::generate(&mut rtk_crypto::OsRng));
        assert!(DeviceStore::open(db(), name(), wrong).await.is_err());
        let store = DeviceStore::open(db(), name(), key.clone()).await.unwrap();
        assert_eq!(
            store.load_account().await.unwrap().unwrap().identity_keys(),
            identity
        );
        drop(store);
        assert!(
            DeviceStore::bind(db(), handle(), name(), 2, true)
                .await
                .unwrap()
        );
        DeviceStore::erase(db(), name()).await.unwrap();
        assert!(
            !DeviceStore::bind(db(), handle(), name(), 2, false)
                .await
                .unwrap()
        );
        let store = DeviceStore::open(db(), name(), key).await.unwrap();
        assert!(store.load_account().await.unwrap().is_none());
        assert!(store.set_custom_value("late", vec![1]).await.is_err());
    }
    matrix_sdk_crypto::cryptostore_integration_tests!();
    matrix_sdk_crypto::cryptostore_integration_tests_time!();
}
