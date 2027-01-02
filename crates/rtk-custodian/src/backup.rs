//! Opt-in custody backup and restore (PRD §7.9 "Endpoint backups", §7.11 "Backups"; spec 07).
//!
//! Custodian keys are backed up only when the user opts in with the exact declaration, and then
//! only sealed to the user's recovery key: each backup has a key of its own, which that key wraps,
//! so what a restoring machine is given opens that one backup. With them go the secrets this
//! custodian holds, each as its `secret` message payload (the envelope sealed to this custodian's key and the
//! creator-signed policy), also sealed to the recovery key: a backup is only ciphertext. A
//! secret with a partitioned budget slice is never backed up, so a restore cannot re-spend uses:
//! the restored custodian retires it, and those left out as revoked, burned or expired, and never
//! accepts their envelopes again.
//!
//! A restore adopts the backed-up custodian identity in a custodian that holds nothing yet: the
//! seeds are opened with the recovery key and wrapped under this host's key store, and the
//! restored custodian holds the backed-up secrets again. The custodian being replaced stops,
//! atomically with its check that it holds nothing, so nothing it accepts is lost with its
//! store. It never re-mints leakage budget: each restored lineage is held with an empty slice here, so no charged release can spend bits the
//! old custodian may already have spent; uncharged uses work as before.
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::keys::{CustodianKeys, KeyBackup, WrappedSeeds};
use crate::protocol::AcceptFacts;
use rtk_crypto::{AeadNonce, KeyStore, Rng, X25519Public, X25519Secret};
use rtk_env::log::{Step, note};
use rtk_proto::{CustodyBackup, SecretPayload};
use rtk_types::{Generation, Outcome, PrincipalId, SecretHandleId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const HELD_INFO: &[u8] = b"ratatoskr.custodian.custody-backup";
/// What every operation of a custodian stopped for a restore answers until it restarts.
const REPLACED: Outcome = Outcome::TargetUnavailable;
const KEY_INFO: &[u8] = b"ratatoskr.custodian.backup-key";
const RESTORE_AAD: &[u8] = b"ratatoskr.custodian.restored-secrets";

/// One held secret in a backup: its `secret` message payload, and what accepting it needs.
#[derive(Serialize, Deserialize)]
struct Held {
    payload: SecretPayload,
    facts: AcceptFacts,
}

/// What a backup holds: the secrets backed up, and the handles this custodian held that it left
/// out (a partitioned slice, or a revoked, burned or expired secret). A restored custodian
/// retires those: their envelopes are never accepted there again, so no restore re-spends a
/// count or revives a revoked secret.
#[derive(Serialize, Deserialize)]
struct Contents {
    #[serde(default)]
    certifier: Option<(rtk_types::DeviceId, rtk_crypto::VerifyingKey)>,
    held: Vec<Held>,
    retired: Vec<SecretHandleId>,
}

/// A secret that ends with the custodian that holds it, for whoever sets up another one (§7.7).
/// Its creator rotates it at its source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldSecret {
    pub handle: SecretHandleId,
    pub creator: PrincipalId,
    /// `None` for a delivery that waits for an earlier step and was never opened.
    pub name: Option<String>,
    pub space: Option<SpaceId>,
}

/// Everything `state` holds, revoked and used-up secrets too: a copy may still use those.
fn everything(state: &crate::state::State) -> Vec<HeldSecret> {
    let mut held = std::collections::BTreeMap::new();
    for (handle, deferred) in &state.deferred {
        held.insert(*handle, (deferred.policy.creator, None, None));
    }
    for (handle, pending) in &state.pending {
        let (name, space) = (pending.display_name.clone(), pending.space);
        held.insert(
            *handle,
            (pending.bundle.policy.creator, Some(name), Some(space)),
        );
    }
    for (handle, record) in &state.handles {
        let (name, space) = (record.display_name.clone(), record.space);
        held.insert(
            *handle,
            (record.bundle.policy.creator, Some(name), Some(space)),
        );
    }
    held.into_iter()
        .map(|(handle, (creator, name, space))| HeldSecret {
            handle,
            creator,
            name,
            space,
        })
        .collect()
}

/// What the stopped custodian with this store and these keys holds. Changes nothing.
pub async fn held_in(
    store: crate::StoreConfig,
    keys: &dyn KeyStore,
    rng: &mut dyn Rng,
) -> Result<Vec<HeldSecret>> {
    let loaded = crate::store::Store::open(store).await?.load().await?;
    let (Some(wrapped), Some(head), Some(verifier)) = (loaded.seeds, loaded.head, loaded.verifier)
    else {
        return Ok(Vec::new());
    };
    let wrapped = rtk_codec::from_slice(&wrapped).map_err(Error::unreadable)?;
    let keys = CustodianKeys::unwrap(&wrapped, keys, rng)?;
    let durable = crate::commit::Durable::load(&keys, head, loaded.records, verifier)?;
    Ok(everything(&durable.state))
}

/// The key of one backup, from its 32-byte seed: the X25519 key a ChaCha20 stream keyed by the
/// seed yields.
fn backup_key(seed: &[u8; 32]) -> X25519Secret {
    X25519Secret::generate(&mut rtk_crypto::SeededRng::from_seed(*seed))
}

/// The seed of `backup`'s own key, unwrapped with the key of the recovery code it was sealed to
/// (§7.9). Refused (`decrypt-failed`) with the key of any other code.
pub fn unwrap_key(
    backup: &CustodyBackup,
    recovery: &X25519Secret,
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let refused = || Error::new(Outcome::DecryptFailed, "custody backup does not open");
    let seed = rtk_crypto::hpke_open(
        recovery,
        KEY_INFO,
        &aad(backup.custodian, &backup.declaration),
        &backup.backup_key,
    )
    .map_err(|_| refused())?;
    Ok(zeroize::Zeroizing::new(
        seed.as_slice().try_into().map_err(|_| refused())?,
    ))
}

/// A backup opened with its own key, ready for a fresh custodian to adopt: the seeds
/// wrapped under this host's key store, and the held secrets sealed under the restored state key.
#[derive(Serialize, Deserialize)]
pub struct RestoredCustody {
    custodian: X25519Public,
    wrapped: WrappedSeeds,
    nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    held: Vec<u8>,
}

impl RestoredCustody {
    /// The custodian whose identity this restores.
    pub fn custodian(&self) -> X25519Public {
        self.custodian
    }

    /// Open `backup` with its own key, as [`unwrap_key`] gives its seed. Refused
    /// (`decrypt-failed`) under any other key; nothing of the backup is trusted before it opens.
    pub fn open(
        backup: &CustodyBackup,
        seed: &[u8; 32],
        store: &dyn KeyStore,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        let own = backup_key(seed);
        let (keys, wrapped) = CustodianKeys::restore_backup(
            &KeyBackup {
                custodian: backup.custodian,
                declaration: backup.declaration.clone(),
                envelope: backup.keys.clone(),
            },
            &own,
            store,
            rng,
        )?;
        let held = rtk_crypto::hpke_open(
            &own,
            HELD_INFO,
            &aad(backup.custodian, &backup.declaration),
            &backup.secrets,
        )
        .map_err(|_| Error::new(Outcome::DecryptFailed, "custody backup does not open"))?;
        let _: Contents = rtk_codec::from_slice(&held)?;
        let nonce = AeadNonce::random(rng);
        let sealed = keys.state_key().seal(&nonce, RESTORE_AAD, &held)?;
        Ok(Self {
            custodian: backup.custodian,
            wrapped,
            nonce: nonce.0,
            held: sealed,
        })
    }

    pub(crate) fn wrapped(&self) -> &WrappedSeeds {
        &self.wrapped
    }
}

fn aad(custodian: X25519Public, declaration: &str) -> Vec<u8> {
    let mut aad = custodian.to_bytes().to_vec();
    aad.extend_from_slice(declaration.as_bytes());
    aad
}

/// What the installation found still standing, assessed by the recipient of each generation.
pub type Standing = BTreeSet<(PrincipalId, SecretHandleId, Generation)>;

/// The coverage of the snapshot actually sealed, for disclosure before releasing it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCoverage {
    pub included: Vec<(PrincipalId, SecretHandleId, SpaceId)>,
    /// Principals with at least one omitted secret, including pending imports.
    pub omitted: BTreeSet<PrincipalId>,
    /// Handles left out, including records whose recipient cannot be read.
    pub omitted_secrets: BTreeSet<SecretHandleId>,
}

impl Custodian {
    /// Back up this custodian's keys and the secrets it holds, for the holder of `recovery`, on the
    /// user's opt-in with the exact declaration (`ceremony-required` otherwise). A revoked,
    /// burned or expired secret, any with a partitioned budget slice, and any not named in
    /// `standing` with its generation is left out: only the endpoint knows whether an end, or a
    /// newer value, is on its way here. Returns
    /// the backup and the secrets in it, with their spaces.
    pub async fn backup_custody(
        &self,
        recovery: X25519Public,
        declaration: &str,
        standing: &Standing,
    ) -> Result<(CustodyBackup, BackupCoverage)> {
        let seed = zeroize::Zeroizing::new(self.random::<32>());
        let own = backup_key(&seed).public_key();
        let keys = self.inner.keys.backup(own, declaration)?;
        let now = self.now();
        let (records, retired, mut omitted, mut omitted_secrets, pending, certifier) = self
            .read(|state, _| {
                let (mut kept, mut retired) = (Vec::new(), Vec::new());
                let mut omitted: BTreeSet<_> = state
                    .pending
                    .values()
                    .map(|pending| pending.principal)
                    .collect();
                // Key rotation can carry an unopened envelope. It is not
                // an accepted record and cannot enter a backup either.
                for deferred in state.deferred.values() {
                    if let Ok(who) = self.inner.keys.local_recipient(&deferred.policy) {
                        omitted.insert(who.principal);
                    }
                }
                let mut omitted_secrets = BTreeSet::new();
                for (&handle, record) in &state.handles {
                    let policy = &record.bundle.policy;
                    let recipient = self.inner.keys.local_recipient(policy);
                    let mut standing_handle = handle;
                    if let Some(pair) = &record.bundle.pair {
                        let proof = &pair.proof.statement;
                        standing_handle = proof.primary;
                        // The public gift names the primary. Back up its two
                        // envelopes together, never a surviving half or a
                        // quarantined gate without its rollback-protected history.
                        let intact = [proof.primary, proof.second].iter().all(|id| {
                            state.handles.get(id).is_some_and(|member| {
                                member.bundle.pair == record.bundle.pair
                                    && member.envelope.is_some()
                                    && !member.revoked
                                    && member.bundle.policy.budget.mode.backed_up()
                                    && member.state.live(&member.bundle.policy, now, now).is_ok()
                            })
                        });
                        if !intact
                            || now >= proof.expires
                            || !state
                                .twins
                                .get(&proof.primary)
                                .is_some_and(|gate| !gate.fallback() && !gate.pending())
                        {
                            retired.push(policy.handle);
                            omitted_secrets.insert(standing_handle);
                            if let Ok(who) = recipient {
                                omitted.insert(who.principal);
                            }
                            continue;
                        }
                    }
                    if record.state.live(policy, now, now).is_err()
                        || record.envelope.is_some() && !policy.budget.mode.backed_up()
                    {
                        retired.push(policy.handle);
                    } else if record.envelope.is_some()
                        && let Ok(who) = &recipient
                        && handle == policy.handle
                        && standing.contains(&(who.principal, standing_handle, policy.generation))
                    {
                        kept.push((who.principal, standing_handle, record.clone()));
                        continue;
                    }
                    omitted_secrets.insert(standing_handle);
                    if let Ok(who) = recipient {
                        omitted.insert(who.principal);
                    }
                }
                // Restore internal companions before arming their primaries.
                kept.sort_by_key(|(_, _, r)| r.twin.is_some());
                Ok((
                    kept,
                    retired,
                    omitted,
                    omitted_secrets,
                    state
                        .pending
                        .keys()
                        .chain(state.deferred.keys())
                        .copied()
                        .collect::<Vec<_>>(),
                    state.meta.certifier,
                ))
            })
            .await?;
        let mut held = Vec::with_capacity(records.len());
        let mut included = Vec::with_capacity(records.len());
        for (who, public, record) in records {
            let envelope = record
                .envelope
                .clone()
                .ok_or_else(|| Error::failed("missing backup envelope"))?;
            let id = record.bundle.policy.handle;
            let (Ok(handle), Ok(policy)) = (self.render(&record).await, record.bundle.encode())
            else {
                // A halted store still refuses the entire operation.
                self.read(|_, _| Ok(())).await?;
                omitted.insert(who);
                omitted_secrets.insert(public);
                continue;
            };
            if public == id {
                included.push((who, public, record.space));
            }
            held.push((
                public,
                Held {
                    payload: SecretPayload {
                        handle,
                        envelopes: vec![envelope],
                        policy,
                        authority: record.authority.clone(),
                    },
                    facts: AcceptFacts {
                        repair: None,
                        standing: None,
                        creator_root: record.creator_root,
                        space: record.space,
                        sequencer: record.sequencer,
                        origin: record.origin,
                        relay_signers: record.relay_signers.clone(),
                        activation: None,
                        recipient_root: record.recipient_root,
                        held_before: false,
                    },
                },
            ));
        }
        // Either member can be unreadable, even after the other rendered.
        // Pending imports may share a handle with a valid active generation.
        included.retain(|(_, id, _)| !omitted_secrets.contains(id));
        let held = held
            .into_iter()
            .filter_map(|(id, entry)| (!omitted_secrets.contains(&id)).then_some(entry))
            .collect();
        omitted_secrets.extend(pending);
        let held = Contents {
            held,
            retired,
            certifier,
        };
        let plain = zeroize::Zeroizing::new(rtk_codec::to_vec(&held)?);
        let backup_key = rtk_crypto::hpke_seal(
            &recovery,
            KEY_INFO,
            &aad(keys.custodian, declaration),
            seed.as_ref(),
        )?;
        let secrets =
            rtk_crypto::hpke_seal(&own, HELD_INFO, &aad(keys.custodian, declaration), &plain)?;
        Ok((
            CustodyBackup {
                custodian: keys.custodian,
                recovery_key: recovery,
                backup_key,
                declaration: keys.declaration,
                keys: keys.envelope,
                secrets,
            },
            BackupCoverage {
                included,
                omitted,
                omitted_secrets,
            },
        ))
    }

    /// Stop this custodian for a restore that replaces its whole store (§7.11 "Backups"), if it
    /// holds no secret, accepted or pending its activation (`policy-denied` otherwise). The check
    /// and the stop happen together under the commit lock, so no secret is accepted between
    /// them: every later operation, ingest and acceptance included, is refused
    /// (`target-unavailable`) until the custodian restarts and adopts the restore, or until
    /// [`Custodian::resume_without_restore`] when the restore could not be kept.
    pub async fn stop_for_restore(&self) -> Result<()> {
        let mut durable = self.inner.durable.lock().await;
        self.refresh_deployment(&mut durable).await?;
        if let Some(outcome) = &durable.halted {
            return Err(Error::new(outcome.clone(), "custodian halted"));
        }
        if !durable.state.handles.is_empty()
            || !durable.state.pending.is_empty()
            || !durable.state.deferred.is_empty()
        {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "a restore goes only into a custodian that holds no secret",
            ));
        }
        durable.halted = Some(REPLACED);
        Ok(())
    }

    /// Serve again after [`Custodian::stop_for_restore`], when the restore was not kept.
    pub async fn resume_without_restore(&self) {
        let mut durable = self.inner.durable.lock().await;
        if durable.halted == Some(REPLACED) {
            durable.halted = None;
        }
    }

    /// What this custodian holds, also when it halted.
    pub async fn held(&self) -> Vec<HeldSecret> {
        everything(&self.inner.durable.lock().await.state)
    }

    /// Stop for good, for a custodian with keys of its own in this one's place (§7.7), and name
    /// everything held until then. Unlike a restore this also ends a custodian that holds
    /// secrets or halted. The stop and the list are one step: nothing is accepted after it.
    pub async fn stop_for_successor(&self) -> Vec<HeldSecret> {
        let mut durable = self.inner.durable.lock().await;
        durable.halted = Some(REPLACED);
        everything(&durable.state)
    }

    /// Hold the secrets of a restored backup again (§7.11 "Backups"). Each is accepted as this
    /// custodian held it, with an empty leakage slice: a restore never re-mints charged-channel
    /// budget. One secret's fault is logged and leaves the others to restore.
    pub(crate) async fn restore_held(&self, restored: &RestoredCustody) -> Result<usize> {
        let plain = self
            .inner
            .keys
            .state_key()
            .open(&AeadNonce(restored.nonce), RESTORE_AAD, &restored.held)
            .map_err(|_| Error::new(Outcome::DecryptFailed, "restored secrets do not open"))?;
        let Contents {
            held,
            retired,
            certifier,
        } = rtk_codec::from_slice(&plain)?;
        self.transact(|txn, _| {
            txn.meta_mut().certifier = certifier;
            for slot in &retired {
                txn.registry_mut().retire_slot(*slot);
            }
            Ok(())
        })
        .await?;
        let mut count = 0;
        for Held { payload, facts } in held {
            let companion = crate::PolicyBundle::decode(&payload.policy)?
                .pair
                .is_some_and(|p| p.proof.statement.second == payload.handle.id());
            let handle = payload.handle.id();
            match self.accept_restored(payload, facts).await {
                Ok(_) if companion => {}
                Ok(_) => count += 1,
                Err(error) => {
                    note!(
                        Error,
                        Step::Custodian,
                        "a backed-up secret was not restored; the others go on",
                        handle,
                        outcome = error.outcome
                    )
                }
            }
        }
        Ok(count)
    }
}
