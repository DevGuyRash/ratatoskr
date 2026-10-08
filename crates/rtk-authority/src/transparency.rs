//! KT leaves and their authority changes commit atomically in the authority journal.
use crate::{
    Authority, Error, PrincipalRecord, Result,
    error::missing,
    persistence::{Transaction, key},
};
use rtk_crypto::KeyStore;
#[cfg(feature = "opaque")]
use rtk_crypto::{HpkeEnvelope, X25519Public};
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
    initial: Mutex<Vec<Vec<u8>>>,
    length: u64,
    appended: Arc<Mutex<Vec<Vec<u8>>>>,
}
impl LogStore for BufferedLeaves {
    fn visit_leaves(
        &self,
        _: &str,
        visit: &mut dyn FnMut(&[u8]) -> std::result::Result<(), KtError>,
    ) -> std::result::Result<(), KtError> {
        let leaves = std::mem::take(&mut *self.initial.lock().map_err(|_| KtError::Storage)?);
        for leaf in leaves {
            visit(&leaf)?;
        }
        Ok(())
    }
    fn append_leaf(
        &mut self,
        _: &str,
        position: u64,
        leaf: &[u8],
    ) -> std::result::Result<(), KtError> {
        if self.length.checked_add(1) != Some(position) {
            return Err(KtError::StorageConflict);
        }
        self.appended
            .lock()
            .map_err(|_| KtError::Storage)?
            .push(leaf.to_vec());
        self.length = position;
        Ok(())
    }
}
pub(crate) struct CachedLog {
    log: TransparencyLog<BufferedLeaves>,
    appended: Arc<Mutex<Vec<Vec<u8>>>>,
}
fn cached<'a>(
    slot: &'a mut Option<CachedLog>,
    head: &LogHead,
    leaves: Option<Vec<Vec<u8>>>,
    vrf: &[u8; 32],
) -> Result<&'a mut CachedLog> {
    if slot.as_ref().is_none_or(|c| c.log.head() != *head) {
        let initial = leaves.ok_or(Error::Refused(rtk_types::Outcome::CasConflict))?;
        let appended = Arc::new(Mutex::new(Vec::new()));
        let log = TransparencyLog::open(
            head.origin.clone(),
            VrfKey::from_secret(vrf),
            BufferedLeaves {
                length: initial.len() as u64,
                initial: Mutex::new(initial),
                appended: appended.clone(),
            },
        )?;
        if log.head() != *head {
            return Err(Error::Refused(rtk_types::Outcome::PolicyInputStale));
        }
        *slot = Some(CachedLog { log, appended });
    }
    slot.as_mut().ok_or_else(missing)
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
    #[cfg(feature = "opaque")]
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
    // Callers hold kt_guard through the lookup or staged transaction's commit. Only failed
    // appends, cancellation or another authority instance can leave a different cached head.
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
                    .is_some_and(|c| c.log.head() == expected))
            })?
            .await??;
        if current {
            return Ok((head, None));
        }
        let mut leaves = Vec::new();
        for page in 0..head.size.div_ceil(LEAF_PAGE) {
            let stored: Vec<Vec<u8>> = self
                .db
                .read(key("kt-leaves-page", &page)?)
                .await?
                .ok_or_else(missing)?;
            let remaining = usize::try_from(head.size)
                .map_err(|_| missing())?
                .saturating_sub(leaves.len());
            leaves.extend(stored.into_iter().take(remaining));
        }
        Ok((head, Some(leaves)))
    }
    pub(crate) async fn stage_kt(
        &self,
        tx: &mut Transaction,
        updates: Vec<(LookupIdentifier, KtEntry)>,
    ) -> Result<()> {
        if tx.kt_guard.is_none() {
            tx.kt_guard = Some(self.kt_guard.clone().lock_owned().await);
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
        if count > 0
            && self
                .db
                .read::<rtk_types::Timestamp>(key("kt-at", &count)?)
                .await?
                .is_none_or(|last| now < last)
        {
            return Err(Error::Refused(rtk_types::Outcome::PolicyInputStale));
        }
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
                let output = std::mem::take(&mut *cached.appended.lock().map_err(|_| missing())?);
                Ok((output, checkpoint))
            })?
            .await??;
        let mut pages = std::collections::BTreeMap::<u64, Vec<Vec<u8>>>::new();
        for (i, bytes) in new_leaves.iter().enumerate() {
            let index = count + i as u64;
            let page = index / LEAF_PAGE;
            if let std::collections::btree_map::Entry::Vacant(entry) = pages.entry(page) {
                entry.insert(
                    self.db
                        .read(key("kt-leaves-page", &page)?)
                        .await?
                        .unwrap_or_default(),
                );
            }
            let buffer = pages.get_mut(&page).ok_or_else(missing)?;
            if buffer.len() as u64 != index % LEAF_PAGE {
                return Err(Error::Refused(rtk_types::Outcome::CasConflict));
            }
            buffer.push(bytes.clone());
            tx.changes
                .push(self.db.change(key("kt-at", &(index + 1))?, &now).await?);
        }
        for (page, leaves) in pages {
            tx.changes.push(
                self.db
                    .change(key("kt-leaves-page", &page)?, &leaves)
                    .await?,
            );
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
