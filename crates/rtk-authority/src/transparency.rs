//! KT leaves and their authority changes commit atomically in the authority journal.
use crate::{
    Authority, Error, PrincipalRecord, Result,
    error::missing,
    persistence::{Transaction, key},
};
#[cfg(feature = "opaque")]
use rtk_crypto::HpkeEnvelope;
use rtk_crypto::KeyStore;
use rtk_kt::{
    CheckpointNote, KtEntry, KtError, LogHead, LogStore, LookupIdentifier, LookupResult,
    TransparencyLog, TransparencySigningKey, VrfKey,
};
use rtk_store::{JournalApplier, JournalStore};
use std::sync::{Arc, Mutex};
#[cfg(feature = "opaque")]
use zeroize::Zeroizing;

/// The assembler must provision this X25519 key in the service's keystore. It seals OPAQUE
/// setup/records and the dedicated KT keys; ciphertext alone is written to the journal.
pub const STORAGE_KEY: &str = "rtk-authority.storage";
const LEAF_PAGE: u64 = 128;
struct BufferedLeaves {
    leaves: Arc<Mutex<Vec<Vec<u8>>>>,
}
impl LogStore for BufferedLeaves {
    fn visit_leaves(
        &self,
        _: &str,
        visit: &mut dyn FnMut(&[u8]) -> std::result::Result<(), KtError>,
    ) -> std::result::Result<(), KtError> {
        let leaves = self.leaves.lock().map_err(|_| KtError::Storage)?;
        for leaf in leaves.iter() {
            visit(leaf)?;
        }
        Ok(())
    }
    fn append_leaf(
        &mut self,
        _: &str,
        position: u64,
        leaf: &[u8],
    ) -> std::result::Result<(), KtError> {
        let mut leaves = self.leaves.lock().map_err(|_| KtError::Storage)?;
        if (leaves.len() as u64).checked_add(1) != Some(position) {
            return Err(KtError::StorageConflict);
        }
        leaves.push(leaf.to_vec());
        Ok(())
    }
}
pub(crate) struct CachedLog {
    log: TransparencyLog<BufferedLeaves>,
    leaves: Arc<Mutex<Vec<Vec<u8>>>>,
    committed: LogHead,
}
fn cached<'a>(
    slot: &'a mut Option<CachedLog>,
    head: &LogHead,
    leaves: Option<Vec<Vec<u8>>>,
    vrf: &[u8; 32],
) -> Result<&'a mut CachedLog> {
    if slot.as_ref().is_none_or(|c| c.log.head() != *head) {
        // Failed or cancelled staging can be rolled back from the committed prefix in
        // memory. Only a different authority instance requires reading durable leaves.
        let initial = match leaves {
            Some(leaves) => leaves,
            None => {
                let cached = slot
                    .as_ref()
                    .filter(|c| c.committed == *head)
                    .ok_or(Error::Refused(rtk_types::Outcome::CasConflict))?;
                cached
                    .leaves
                    .lock()
                    .map_err(|_| missing())?
                    .get(..usize::try_from(head.size).map_err(|_| missing())?)
                    .ok_or_else(missing)?
                    .to_vec()
            }
        };
        let leaves = Arc::new(Mutex::new(initial));
        let log = TransparencyLog::open(
            head.origin.clone(),
            VrfKey::from_secret(vrf),
            BufferedLeaves {
                leaves: leaves.clone(),
            },
        )?;
        if log.head() != *head {
            return Err(Error::Refused(rtk_types::Outcome::PolicyInputStale));
        }
        *slot = Some(CachedLog {
            log,
            leaves,
            committed: head.clone(),
        });
    }
    let cached = slot.as_mut().ok_or_else(missing)?;
    cached.committed = head.clone();
    Ok(cached)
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
        attributes: vec![rtk_kt::KtAttribute::EnrollmentCertificate(Box::new(
            record.enrollment.certificate.clone(),
        ))],
    }
}
impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    /// Invitations seal their bearer back to this key under the ticket claim domain.
    pub async fn storage_public(&self) -> Result<rtk_crypto::X25519Public> {
        let keys = self.keys.clone();
        self.compute
            .submit(move || {
                keys.agreement_key(STORAGE_KEY)
                    .map(|k| k.map(|k| k.public_key()))
            })?
            .await??
            .ok_or_else(missing)
    }
    #[cfg(feature = "opaque")]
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
    #[cfg(feature = "opaque")]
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
    pub(crate) async fn begin_kt(&self) -> Result<Transaction> {
        let writer_guard = self.writer_guard.clone().lock_owned().await;
        let guard = self.kt_guard.clone().lock_owned().await;
        let mut tx = self.db.begin().await?;
        tx.kt_guard = Some(guard);
        tx.writer_guard = Some(writer_guard);
        Ok(tx)
    }
    pub(crate) async fn commit_kt(&self, mut tx: Transaction) -> Result<()> {
        // Retain both guards while repairing a rejected append, not only until db.commit.
        let _kt_guard = tx.kt_guard.take().ok_or_else(missing)?;
        let _writer_guard = tx.writer_guard.take().ok_or_else(missing)?;
        let result = self.db.commit(tx).await;
        if result.is_err() {
            // Staging appends to the process-local cache before the journal CAS. If another
            // authority instance wins that CAS, restore the committed prefix best-effort while
            // the KT guard remains held. A durable failure must retain its original outcome.
            if let Ok((head, leaves)) = self.kt_snapshot().await {
                let cache = self.kt_cache.clone();
                let vrf = self.kt_seeds.0.clone();
                if let Ok(task) = self.compute.submit(move || -> Result<()> {
                    let mut slot = cache.lock().map_err(|_| missing())?;
                    cached(&mut slot, &head, leaves, &vrf)?;
                    Ok(())
                }) {
                    let _ = task.await;
                }
            }
        }
        result
    }
    // Callers hold kt_guard from before begin through commit/cache reconciliation.
    async fn kt_snapshot(&self) -> Result<(LogHead, Option<Vec<Vec<u8>>>)> {
        let head = self
            .db
            .read::<CheckpointNote>(key("kt-head", &())?)
            .await?
            .map(|note| note.head().clone())
            .unwrap_or(LogHead::empty(format!(
                "rtk.{}/kt/1",
                self.config.namespace
            ))?);
        let cache = self.kt_cache.clone();
        let expected = head.clone();
        let current = self
            .compute
            .submit(move || -> Result<bool> {
                Ok(cache
                    .lock()
                    .map_err(|_| missing())?
                    .as_ref()
                    .is_some_and(|c| c.log.head() == expected || c.committed == expected))
            })?
            .await??;
        if current {
            return Ok((head, None));
        }
        let mut leaves = Vec::new();
        for page in 0..head.size.div_ceil(LEAF_PAGE) {
            // Read-only compatibility with journals written before per-leaf storage. New
            // commits never rewrite these pages, including a partially filled legacy tail.
            let legacy: Option<Vec<Vec<u8>>> = self.db.read(key("kt-leaves-page", &page)?).await?;
            for index in page * LEAF_PAGE..head.size.min((page + 1) * LEAF_PAGE) {
                let leaf = match self.db.read(key("kt-leaf", &(index + 1))?).await? {
                    Some(leaf) => leaf,
                    None => legacy
                        .as_ref()
                        .and_then(|leaves| leaves.get((index % LEAF_PAGE) as usize))
                        .cloned()
                        .ok_or_else(missing)?,
                };
                leaves.push(leaf);
            }
        }
        Ok((head, Some(leaves)))
    }
    pub(crate) async fn stage_kt(
        &self,
        tx: &mut Transaction,
        updates: Vec<(LookupIdentifier, KtEntry)>,
    ) -> Result<()> {
        if tx.kt_guard.is_none() {
            return Err(missing());
        }
        for (id, entry) in &updates {
            if let LookupIdentifier::Principal(principal) = id {
                tx.changes.push(
                    self.db
                        .change(key("kt-principal", principal)?, entry)
                        .await?,
                );
            }
        }
        let (head, leaves) = self.kt_snapshot().await?;
        let count = head.size;
        let now = self.clock.now();
        // KT positions need a sorted time index, not a refusal during clock correction.
        // Domain events retain their actual timestamp; the log's ordering time never falls.
        let now = if count > 0 {
            now.max(
                self.db
                    .read::<rtk_types::Timestamp>(key("kt-at", &count)?)
                    .await?
                    .ok_or_else(missing)?,
            )
        } else {
            now
        };
        let cache = self.kt_cache.clone();
        let (vrf, log_seed) = self.kt_seeds.clone();
        let (new_leaves, checkpoint) = self
            .compute
            .submit(move || -> Result<_> {
                let mut slot = cache.lock().map_err(|_| missing())?;
                let cached = cached(&mut slot, &head, leaves, &vrf)?;
                for (id, entry) in updates {
                    cached.log.append(id, entry, now)?;
                }
                let signer = TransparencySigningKey::from_seed(
                    head.origin,
                    rtk_kt::NoteRole::Log,
                    &log_seed,
                )?;
                let checkpoint = CheckpointNote::sign(cached.log.head(), &signer)?;
                let output = cached
                    .leaves
                    .lock()
                    .map_err(|_| missing())?
                    .get(usize::try_from(count).map_err(|_| missing())?..)
                    .ok_or_else(missing)?
                    .to_vec();
                Ok((output, checkpoint))
            })?
            .await??;
        for (i, bytes) in new_leaves.into_iter().enumerate() {
            let position = count + i as u64 + 1;
            tx.changes
                .push(self.db.change(key("kt-leaf", &position)?, &bytes).await?);
            tx.changes
                .push(self.db.change(key("kt-at", &position)?, &now).await?);
        }
        tx.changes.push(
            self.db
                .change(key("kt-count", &())?, &checkpoint.head().size)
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
        let mut low = 1;
        let mut high = count
            .checked_add(1)
            .ok_or(Error::Refused(rtk_types::Outcome::Fenced))?;
        while low < high {
            let middle = low + (high - low) / 2;
            let at: rtk_types::Timestamp = self
                .db
                .read(key("kt-at", &middle)?)
                .await?
                .ok_or_else(missing)?;
            if at > time {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        Ok(low)
    }
    /// Root-certified public pins are also available in the signed org configuration.
    pub fn kt_verification_keys(&self) -> (rtk_kt::VrfPublicKey, rtk_kt::TransparencyPublicKey) {
        (self.config.kt_vrf, self.config.kt_log.clone())
    }
    /// Exact VRF lookup; no list/prefix API is provided. Broker bindings apply caller quotas.
    pub async fn kt_lookup(&self, identifier: LookupIdentifier) -> Result<LookupResult> {
        let _guard = self.kt_guard.lock().await;
        self.db.sync().await?;
        let (head, leaves) = self.kt_snapshot().await?;
        let cache = self.kt_cache.clone();
        let vrf = self.kt_seeds.0.clone();
        self.compute
            .submit(move || {
                let mut slot = cache.lock().map_err(|_| missing())?;
                Ok(cached(&mut slot, &head, leaves, &vrf)?
                    .log
                    .lookup(identifier)?)
            })?
            .await?
    }
    pub async fn kt_checkpoint(&self) -> Result<Option<CheckpointNote>> {
        let _guard = self.kt_guard.lock().await;
        self.db.sync().await?;
        self.db.read(key("kt-head", &())?).await
    }
    pub async fn kt_consistency(&self, old: LogHead) -> Result<Vec<u8>> {
        let _guard = self.kt_guard.lock().await;
        self.db.sync().await?;
        let (head, leaves) = self.kt_snapshot().await?;
        let cache = self.kt_cache.clone();
        let vrf = self.kt_seeds.0.clone();
        self.compute
            .submit(move || {
                let mut slot = cache.lock().map_err(|_| missing())?;
                Ok(cached(&mut slot, &head, leaves, &vrf)?
                    .log
                    .consistency_proof(&old)?)
            })?
            .await?
    }
}
