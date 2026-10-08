//! KT leaves and their authority changes commit atomically in the authority journal.
use crate::{
    Authority, Error, PrincipalRecord, Result,
    error::missing,
    persistence::{Transaction, key},
};
use rtk_crypto::{HpkeEnvelope, KeyStore, X25519Public};
use rtk_kt::{
    CheckpointNote, KtEntry, KtError, LogHead, LogStore, LookupIdentifier, LookupResult,
    TransparencyLog, TransparencySigningKey, VrfKey,
};
use rtk_store::{JournalApplier, JournalStore};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// The assembler must provision this X25519 key in the service's keystore. It seals OPAQUE
/// setup/records and the dedicated KT keys; ciphertext alone is written to the journal.
pub const STORAGE_KEY: &str = "rtk-authority.storage";
#[derive(Clone, Serialize, Deserialize)]
struct KtKeys {
    vrf: HpkeEnvelope,
    log: HpkeEnvelope,
}
#[derive(Clone)]
struct BufferedLeaves {
    leaves: Vec<Vec<u8>>,
    appended: Arc<Mutex<Vec<Vec<u8>>>>,
}
impl LogStore for BufferedLeaves {
    fn visit_leaves(
        &self,
        _: &str,
        visit: &mut dyn FnMut(&[u8]) -> std::result::Result<(), KtError>,
    ) -> std::result::Result<(), KtError> {
        for l in &self.leaves {
            visit(l)?;
        }
        Ok(())
    }
    fn append_leaf(
        &mut self,
        _: &str,
        position: u64,
        leaf: &[u8],
    ) -> std::result::Result<(), KtError> {
        let mut appended = self.appended.lock().map_err(|_| KtError::Storage)?;
        if position != (self.leaves.len() + appended.len()) as u64 + 1 {
            return Err(KtError::StorageConflict);
        }
        appended.push(leaf.to_vec());
        Ok(())
    }
}
pub(crate) fn entry(record: &PrincipalRecord) -> KtEntry {
    KtEntry {
        principal: record.enrollment.credential.statement.principal_id,
        devices: if record.revoked {
            vec![]
        } else {
            record
                .devices
                .iter()
                .filter(|c| !record.revoked_devices.contains(&c.statement.device))
                .map(|c| c.statement.clone())
                .collect()
        },
        custodian_keys: vec![],
        credentials: vec![record.enrollment.credential.statement.clone()],
        controller_set: record
            .enrollment
            .credential
            .statement
            .controller_set
            .clone(),
        attributes: vec![],
    }
}
impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    pub(crate) async fn storage_public(&self) -> Result<X25519Public> {
        let keys = self.keys.clone();
        self.compute
            .submit(move || {
                keys.agreement_key(STORAGE_KEY)
                    .map(|k| k.map(|k| k.public_key()))
            })?
            .await??
            .ok_or_else(missing)
    }
    pub(crate) async fn seal(
        &self,
        context: Vec<u8>,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<HpkeEnvelope> {
        let public = self.storage_public().await?;
        self.compute
            .submit(move || {
                rtk_crypto::hpke_seal(&public, b"ratatoskr.authority.storage", &context, &secret)
            })?
            .await?
            .map_err(Error::from)
    }
    pub(crate) async fn unseal(
        &self,
        context: Vec<u8>,
        envelope: HpkeEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let keys = self.keys.clone();
        self.compute
            .submit(move || {
                let key = keys.agreement_key(STORAGE_KEY)?.ok_or_else(missing)?;
                Ok(rtk_crypto::hpke_open(
                    &key,
                    b"ratatoskr.authority.storage",
                    &context,
                    &envelope,
                )?)
            })?
            .await?
    }
    async fn kt_material(
        &self,
        tx: &mut Transaction,
    ) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> {
        let k = key("kt-keys", &())?;
        let stored: Option<KtKeys> = self.db.read(k).await?;
        let stored = match stored {
            Some(s) => s,
            None => {
                let (a, b) = self
                    .compute
                    .submit(|| {
                        use rtk_crypto::rand_core::RngCore;
                        let mut a = Zeroizing::new(vec![0; 32]);
                        let mut b = Zeroizing::new(vec![0; 32]);
                        rtk_crypto::OsRng.fill_bytes(&mut a);
                        rtk_crypto::OsRng.fill_bytes(&mut b);
                        (a, b)
                    })?
                    .await?;
                let s = KtKeys {
                    vrf: self.seal(b"kt-vrf".to_vec(), a).await?,
                    log: self.seal(b"kt-log".to_vec(), b).await?,
                };
                tx.changes.push(self.db.change(k, &s).await?);
                s
            }
        };
        let a = self.unseal(b"kt-vrf".to_vec(), stored.vrf).await?;
        let b = self.unseal(b"kt-log".to_vec(), stored.log).await?;
        let mut av = Zeroizing::new([0; 32]);
        let mut bv = Zeroizing::new([0; 32]);
        if a.len() != 32 || b.len() != 32 {
            return Err(Error::Refused(rtk_types::Outcome::Malformed));
        }
        av.copy_from_slice(&a);
        bv.copy_from_slice(&b);
        Ok((av, bv))
    }
    async fn leaves(&self) -> Result<Vec<Vec<u8>>> {
        let count: u64 = self.db.read(key("kt-count", &())?).await?.unwrap_or(0);
        let mut leaves = Vec::new();
        for i in 1..=count {
            leaves.push(
                self.db
                    .read(key("kt-leaf", &i)?)
                    .await?
                    .ok_or_else(missing)?,
            );
        }
        Ok(leaves)
    }
    pub(crate) async fn stage_kt(
        &self,
        tx: &mut Transaction,
        updates: Vec<(LookupIdentifier, KtEntry)>,
    ) -> Result<()> {
        for (id, entry) in &updates {
            if let LookupIdentifier::Principal(principal) = id {
                tx.changes.push(
                    self.db
                        .change(key("kt-principal", principal)?, entry)
                        .await?,
                );
            }
        }
        let (vrf, log) = self.kt_material(tx).await?;
        let leaves = self.leaves().await?;
        let count = leaves.len() as u64;
        let origin = format!("rtk.{}/kt/1", self.config.namespace);
        let now = self.clock.now();
        let (new_leaves, checkpoint) = self
            .compute
            .submit(move || -> Result<_> {
                let appended = Arc::new(Mutex::new(Vec::new()));
                let mut kt = TransparencyLog::open(
                    origin.clone(),
                    VrfKey::from_secret(&vrf),
                    BufferedLeaves {
                        leaves,
                        appended: appended.clone(),
                    },
                )?;
                for (id, entry) in updates {
                    kt.append(id, entry, now)?;
                }
                let signer =
                    TransparencySigningKey::from_seed(origin, rtk_kt::NoteRole::Log, &log)?;
                let checkpoint = CheckpointNote::sign(kt.head(), &signer)?;
                let output = appended.lock().map_err(|_| missing())?.clone();
                Ok((output, checkpoint))
            })?
            .await??;
        for (i, bytes) in new_leaves.iter().enumerate() {
            tx.changes.push(
                self.db
                    .change(key("kt-at", &(count + i as u64 + 1))?, &now)
                    .await?,
            );
            tx.changes.push(
                self.db
                    .change(key("kt-leaf", &(count + i as u64 + 1))?, bytes)
                    .await?,
            );
        }
        tx.changes.push(
            self.db
                .change(key("kt-count", &())?, &(count + new_leaves.len() as u64))
                .await?,
        );
        tx.changes
            .push(self.db.change(key("kt-head", &())?, &checkpoint).await?);
        tx.events.push(rtk_proto::AuthorityEvent::KtHead {
            org: self.config.org,
            tree_size: checkpoint.head().size,
            root_hash: checkpoint.head().root,
        });
        Ok(())
    }
    pub(crate) async fn kt_position_after(&self, time: rtk_types::Timestamp) -> Result<u64> {
        let count: u64 = self.db.read(key("kt-count", &())?).await?.unwrap_or(0);
        for position in 1..=count {
            let at: rtk_types::Timestamp = self
                .db
                .read(key("kt-at", &position)?)
                .await?
                .ok_or_else(missing)?;
            if at > time {
                return Ok(position);
            }
        }
        count
            .checked_add(1)
            .ok_or(Error::Refused(rtk_types::Outcome::Fenced))
    }
    /// Exact VRF lookup; no list/prefix API is provided. Broker bindings apply caller quotas.
    pub async fn kt_lookup(&self, identifier: LookupIdentifier) -> Result<LookupResult> {
        let mut tx = self.db.begin().await?;
        if self.db.raw(key("kt-keys", &())?).await?.is_none() {
            return Ok(LookupResult::NotFound);
        }
        let (vrf, _) = self.kt_material(&mut tx).await?;
        let leaves = self.leaves().await?;
        let origin = format!("rtk.{}/kt/1", self.config.namespace);
        self.compute
            .submit(move || {
                let kt = TransparencyLog::open(
                    origin,
                    VrfKey::from_secret(&vrf),
                    BufferedLeaves {
                        leaves,
                        appended: Arc::new(Mutex::new(vec![])),
                    },
                )?;
                Ok(kt.lookup(identifier)?)
            })?
            .await?
    }
    pub async fn kt_checkpoint(&self) -> Result<Option<CheckpointNote>> {
        self.db.sync().await?;
        self.db.read(key("kt-head", &())?).await
    }
    pub async fn kt_consistency(&self, old: LogHead) -> Result<Vec<u8>> {
        let mut tx = self.db.begin().await?;
        let (vrf, _) = self.kt_material(&mut tx).await?;
        let leaves = self.leaves().await?;
        let origin = format!("rtk.{}/kt/1", self.config.namespace);
        self.compute
            .submit(move || {
                let kt = TransparencyLog::open(
                    origin,
                    VrfKey::from_secret(&vrf),
                    BufferedLeaves {
                        leaves,
                        appended: Arc::new(Mutex::new(vec![])),
                    },
                )?;
                Ok(kt.consistency_proof(&old)?)
            })?
            .await?
    }
}
