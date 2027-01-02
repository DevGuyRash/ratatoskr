//! The anchored commit (§7.11 CI-4′, E-INV, custodian fencing; rtk-secrets "driver transaction
//! contract"). Decisions run against staged copies of the projections they touch ([`Txn`]); a
//! commit then seals each changed record, recomputes the state root over every record digest,
//! obtains a one-shot V authorization for exactly that root under the current anchored head,
//! redeems it through `AnchorGuard::commit`, and writes records, head and V state in one store
//! transaction that compare-and-sets the head's sequence and fencing token. Only after that
//! write succeeds does the staged state become the custodian's state. For installed V,
//! the predecessor reserves exactly one sealed write before the first binding vote. At start the custodian recomputes the root from the stored records and halts when it is
//! not the anchored digest (rollback or fork below the anchored head).
use crate::error::{Error, Result};
use crate::keys::CustodianKeys;
use crate::state::*;
use crate::store::{HeadRecord, Write};
use rtk_crypto::{AeadNonce, Rng};
use rtk_env::log::{Step, note};
use rtk_proto::Signed;
use rtk_secrets::epoch::{AnchorGuard, Authorization, QuorumEvidence, VerifierSet, VerifierState};
use rtk_secrets::passport::PassportBook;
use rtk_secrets::registry::LineageRegistry;
use rtk_secrets::release::ReleaseBook;
use rtk_secrets::twin::{ReflectionBook, TwinGate};
use rtk_secrets::{AuthorizationId, CellId, ConfigId, ReleaseId};
use rtk_types::{Outcome, SecretHandleId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet};

/// Staged changes to the custodian state. Reads fall through to the committed state; the
/// first mutable access to a projection stages a copy.
pub(crate) struct Txn<'s> {
    base: &'s State,
    meta: Option<Meta>,
    registry: Option<LineageRegistry>,
    passports: Option<PassportBook>,
    releases: Option<ReleaseBook>,
    reflection: Option<ReflectionBook>,
    issuance: Option<IssuanceState>,
    deferred: BTreeMap<SecretHandleId, Option<Deferred>>,
    handles: BTreeMap<SecretHandleId, Option<HandleRecord>>,
    cells: BTreeMap<CellId, Option<CellRecord>>,
    attempts: BTreeMap<[u8; 32], Option<AttemptBinding>>,
    twins: BTreeMap<SecretHandleId, Option<TwinGate>>,
    issuer_scopes: BTreeMap<rtk_secrets::VersionId, Option<IssuerScope>>,
    unposted: BTreeMap<u64, Option<rtk_types::PrincipalId>>,
    open_uses: BTreeMap<[u8; 32], Option<UseLedgerEntry>>,
    preflights: BTreeMap<[u8; 32], Option<Preflight>>,
    pending: BTreeMap<SecretHandleId, Option<PendingImport>>,
    open_releases: BTreeMap<ReleaseId, Option<OpenRelease>>,
    authority: BTreeMap<SecretHandleId, Option<AuthorityWatch>>,
    ledger: Vec<Signed<UseLedgerEntry>>,
    /// V authorizations the staged transitions need besides the anchored commit itself
    /// (registrations, activations, release commits), redeemed against the staged V state.
    pub(crate) verifier: Option<VerifierState>,
    pub(crate) step: Option<Signed<crate::verifier::AuthorizeRequest>>,
}

macro_rules! single {
    ($get:ident, $get_mut:ident, $field:ident, $ty:ty) => {
        pub(crate) fn $get(&self) -> &$ty {
            self.$field.as_ref().unwrap_or(&self.base.$field)
        }
        pub(crate) fn $get_mut(&mut self) -> &mut $ty {
            let base = &self.base.$field;
            self.$field.get_or_insert_with(|| base.clone())
        }
    };
}

macro_rules! keyed {
    ($get:ident, $get_mut:ident, $put:ident, $remove:ident, $field:ident, $key:ty, $ty:ty) => {
        #[allow(dead_code)]
        pub(crate) fn $get(&self, key: &$key) -> Option<&$ty> {
            match self.$field.get(key) {
                Some(staged) => staged.as_ref(),
                None => self.base.$field.get(key),
            }
        }
        #[allow(dead_code)]
        pub(crate) fn $get_mut(&mut self, key: &$key) -> Option<&mut $ty> {
            if !self.$field.contains_key(key) {
                let base = self.base.$field.get(key)?.clone();
                self.$field.insert(*key, Some(base));
            }
            self.$field.get_mut(key).and_then(Option::as_mut)
        }
        #[allow(dead_code)]
        pub(crate) fn $put(&mut self, key: $key, value: $ty) {
            self.$field.insert(key, Some(value));
        }
        #[allow(dead_code)]
        pub(crate) fn $remove(&mut self, key: $key) {
            self.$field.insert(key, None);
        }
    };
}

impl<'s> Txn<'s> {
    /// Whether a call was bound before to the change a person said yes to for `request`.
    pub(crate) fn changed(&self, request: (rtk_types::SpaceId, rtk_types::RequestId)) -> bool {
        self.base
            .attempts
            .values()
            .any(|binding| binding.change == Some(request))
    }

    pub(crate) fn new(base: &'s State) -> Self {
        Self {
            base,
            meta: None,
            registry: None,
            passports: None,
            releases: None,
            reflection: None,
            issuance: None,
            deferred: BTreeMap::new(),
            handles: BTreeMap::new(),
            cells: BTreeMap::new(),
            attempts: BTreeMap::new(),
            twins: BTreeMap::new(),
            issuer_scopes: BTreeMap::new(),
            unposted: BTreeMap::new(),
            open_uses: BTreeMap::new(),
            preflights: BTreeMap::new(),
            pending: BTreeMap::new(),
            open_releases: BTreeMap::new(),
            authority: BTreeMap::new(),
            ledger: Vec::new(),
            verifier: None,
            step: None,
        }
    }
    single!(meta, meta_mut, meta, Meta);
    single!(registry, registry_mut, registry, LineageRegistry);
    /// A missing registration is a refusal with no register change.
    pub(crate) fn terminate_slot(&mut self, handle: SecretHandleId) -> Result<()> {
        let mut registry = self.registry().clone();
        registry.terminate_slot(handle)?;
        self.registry = Some(registry);
        Ok(())
    }
    single!(passports, passports_mut, passports, PassportBook);
    single!(releases, releases_mut, releases, ReleaseBook);
    single!(reflection, reflection_mut, reflection, ReflectionBook);
    single!(issuance, issuance_mut, issuance, IssuanceState);
    keyed!(
        deferred,
        deferred_mut,
        put_deferred,
        remove_deferred,
        deferred,
        SecretHandleId,
        Deferred
    );
    keyed!(
        handle,
        handle_mut,
        put_handle,
        remove_handle,
        handles,
        SecretHandleId,
        HandleRecord
    );
    keyed!(
        cell,
        cell_mut,
        put_cell,
        remove_cell,
        cells,
        CellId,
        CellRecord
    );
    keyed!(
        authority_watch,
        authority_watch_mut,
        put_authority_watch,
        remove_authority_watch,
        authority,
        SecretHandleId,
        AuthorityWatch
    );
    keyed!(
        attempt,
        attempt_mut,
        put_attempt,
        remove_attempt,
        attempts,
        [u8; 32],
        AttemptBinding
    );
    keyed!(
        twin,
        twin_mut,
        put_twin,
        remove_twin,
        twins,
        SecretHandleId,
        TwinGate
    );
    keyed!(
        unposted,
        unposted_mut,
        put_unposted,
        remove_unposted,
        unposted,
        u64,
        rtk_types::PrincipalId
    );
    keyed!(
        open_use,
        open_use_mut,
        put_open_use,
        remove_open_use,
        open_uses,
        [u8; 32],
        UseLedgerEntry
    );
    keyed!(
        preflight,
        preflight_mut,
        put_preflight,
        remove_preflight,
        preflights,
        [u8; 32],
        Preflight
    );
    keyed!(
        pending,
        pending_mut,
        put_pending,
        remove_pending,
        pending,
        SecretHandleId,
        PendingImport
    );
    keyed!(
        open_release,
        open_release_mut,
        put_open_release,
        remove_open_release,
        open_releases,
        ReleaseId,
        OpenRelease
    );

    keyed!(
        issuer_scope,
        issuer_scope_mut,
        put_issuer_scope,
        remove_issuer_scope,
        issuer_scopes,
        rtk_secrets::VersionId,
        IssuerScope
    );

    /// The release book and the lineage ledgers together, for release transitions.
    pub(crate) fn releases_and_ledgers(
        &mut self,
    ) -> (
        &mut ReleaseBook,
        &mut BTreeMap<rtk_types::LineageId, rtk_secrets::ledger::LeakageLedger>,
    ) {
        let releases = self
            .releases
            .get_or_insert_with(|| self.base.releases.clone());
        let registry = self
            .registry
            .get_or_insert_with(|| self.base.registry.clone());
        (releases, registry.ledgers_mut())
    }

    /// How many AF5 targets the monitor lists at `now`, as staged, for handles other than
    /// `except`: only a live credential's count, so a revoked, burned or expired one frees its
    /// targets in the same transaction that ends it.
    pub(crate) fn watched_targets(
        &self,
        except: &SecretHandleId,
        now: rtk_types::Timestamp,
    ) -> usize {
        let mut watched: BTreeSet<&SecretHandleId> = self.base.authority.keys().collect();
        watched.extend(self.authority.keys());
        watched
            .into_iter()
            .filter(|id| *id != except)
            .filter(|id| {
                self.handle(id)
                    .is_some_and(|record| crate::authority::monitored(record, now))
            })
            .filter_map(|id| self.authority_watch(id))
            .map(|watch| watch.targets.len())
            .sum()
    }

    /// Every handle as staged.
    pub(crate) fn handle_ids(&self) -> BTreeSet<SecretHandleId> {
        let mut ids: BTreeSet<_> = self.base.handles.keys().copied().collect();
        for (id, staged) in &self.handles {
            if staged.is_some() {
                ids.insert(*id);
            } else {
                ids.remove(id);
            }
        }
        ids
    }

    /// Append a signed use-ledger entry.
    pub(crate) fn record(
        &mut self,
        keys: &CustodianKeys,
        mut entry: UseLedgerEntry,
    ) -> Result<Signed<UseLedgerEntry>> {
        let seq = self.meta().ledger_seq;
        entry.seq = seq;
        self.meta_mut().ledger_seq = seq + 1;
        entry.receipt = entry
            .observation(&keys.statement_key())?
            .map(|claim| Signed::sign(claim, keys.device()).map(Box::new))
            .transpose()?;
        let signed = Signed::sign(entry, keys.device())?;
        self.ledger.push(signed.clone());
        Ok(signed)
    }

    /// Detach the staged changes from the borrowed state.
    pub(crate) fn finish(self) -> Changes {
        Changes {
            meta: self.meta,
            registry: self.registry,
            passports: self.passports,
            releases: self.releases,
            reflection: self.reflection,
            issuance: self.issuance,
            deferred: self.deferred,
            handles: self.handles,
            cells: self.cells,
            attempts: self.attempts,
            twins: self.twins,
            issuer_scopes: self.issuer_scopes,
            unposted: self.unposted,
            open_uses: self.open_uses,
            preflights: self.preflights,
            pending: self.pending,
            open_releases: self.open_releases,
            authority: self.authority,
            ledger: self.ledger,
            verifier: self.verifier,
            step: self.step,
        }
    }
}

/// Staged changes, detached from the state they were staged against.
pub(crate) struct Changes {
    meta: Option<Meta>,
    registry: Option<LineageRegistry>,
    passports: Option<PassportBook>,
    releases: Option<ReleaseBook>,
    reflection: Option<ReflectionBook>,
    issuance: Option<IssuanceState>,
    deferred: BTreeMap<SecretHandleId, Option<Deferred>>,
    handles: BTreeMap<SecretHandleId, Option<HandleRecord>>,
    cells: BTreeMap<CellId, Option<CellRecord>>,
    attempts: BTreeMap<[u8; 32], Option<AttemptBinding>>,
    twins: BTreeMap<SecretHandleId, Option<TwinGate>>,
    issuer_scopes: BTreeMap<rtk_secrets::VersionId, Option<IssuerScope>>,
    unposted: BTreeMap<u64, Option<rtk_types::PrincipalId>>,
    open_uses: BTreeMap<[u8; 32], Option<UseLedgerEntry>>,
    preflights: BTreeMap<[u8; 32], Option<Preflight>>,
    pending: BTreeMap<SecretHandleId, Option<PendingImport>>,
    open_releases: BTreeMap<ReleaseId, Option<OpenRelease>>,
    authority: BTreeMap<SecretHandleId, Option<AuthorityWatch>>,
    ledger: Vec<Signed<UseLedgerEntry>>,
    verifier: Option<VerifierState>,
    step: Option<Signed<crate::verifier::AuthorizeRequest>>,
}

impl Changes {
    pub(crate) fn is_empty(&self) -> bool {
        self.meta.is_none()
            && self.registry.is_none()
            && self.passports.is_none()
            && self.releases.is_none()
            && self.reflection.is_none()
            && self.issuance.is_none()
            && self.deferred.is_empty()
            && self.handles.is_empty()
            && self.cells.is_empty()
            && self.attempts.is_empty()
            && self.twins.is_empty()
            && self.issuer_scopes.is_empty()
            && self.unposted.is_empty()
            && self.open_uses.is_empty()
            && self.preflights.is_empty()
            && self.pending.is_empty()
            && self.open_releases.is_empty()
            && self.authority.is_empty()
            && self.ledger.is_empty()
            && self.verifier.is_none()
    }
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// The record key of every persisted projection.
mod key {
    pub(super) const META: &str = "meta";
    pub(super) const REGISTRY: &str = "registry";
    pub(super) const PASSPORTS: &str = "passports";
    pub(super) const RELEASES: &str = "releases";
    pub(super) const ISSUANCE: &str = "issuance";
    pub(super) const REFLECTION: &str = "reflection";
    pub(super) const DEFERRED: &str = "deferred/";
    pub(super) const HANDLE: &str = "handle/";
    pub(super) const CELL: &str = "cell/";
    pub(super) const ATTEMPT: &str = "attempt/";
    pub(super) const ISSUER_SCOPE: &str = "issuer-scope/";
    pub(super) const TWIN: &str = "twin/";
    pub(super) const UNPOSTED: &str = "unposted/";
    pub(super) const OPEN_USE: &str = "open-use/";
    pub(super) const PREFLIGHT: &str = "preflight/";
    pub(super) const PENDING: &str = "pending/";
    pub(super) const LEDGER: &str = "ledger/";
    pub(super) const OPEN_RELEASE: &str = "open-release/";
    pub(super) const AUTHORITY: &str = "authority/";
}

/// A sealed, anchored commit ready to write.
pub(crate) struct Prepared {
    write: Write,
    changes: Changes,
    digests: BTreeMap<String, [u8; 32]>,
    anchor: AnchorGuard,
    verifier: VerifierState,
    /// The key-store counter value this commit's head records.
    pub(crate) counter: u64,
}

/// Sealed transition awaiting an online authorization; it cannot be written yet.
pub(crate) struct PendingCommit {
    prepared: Prepared,
    presented: u64,
    digest: [u8; 32],
}
impl PendingCommit {
    pub(crate) async fn authorize(mut self, custodian: &crate::Custodian) -> Result<Prepared> {
        let command = self
            .prepared
            .anchor
            .commit_command(self.digest, self.prepared.verifier.epoch())?;
        let proposal = crate::verifier::CommitProposal {
            previous: self.prepared.anchor.head().clone(),
            next_digest: self.digest,
        };
        let (authorization, proof) = if custodian.installed() {
            let request = crate::verifier::AuthorizeRequest {
                custodian: custodian.identity().custodian_key,
                id: AuthorizationId(custodian.random()),
                epoch: self.prepared.verifier.epoch(),
                command,
                release: None,
                anchor: Some(proposal),
                advance_to: None,
            };
            let keys = custodian.inner.keys.clone();
            let request = custodian
                .compute(move || Signed::sign(request, keys.device()))
                .await??;
            let write = &mut self.prepared.write;
            let mut head = write
                .expected
                .clone()
                .ok_or_else(|| Error::failed("missing predecessor"))?;
            let sealed = seal(
                custodian.keys(),
                INTENT,
                &(&*write, &request),
                custodian.rng().as_mut(),
            )?;
            head.pending = Some(sealed.into());
            // Refuse an intent that the store's bounded decoder could not read back.
            if rtk_codec::to_vec(&head)?.len() > rtk_codec::Limits::DEFAULT.max_size {
                return Err(Error::new(Outcome::Overloaded, "prepared write too large"));
            }
            custodian
                .inner
                .store
                .commit(Write {
                    expected: write.expected.take(),
                    head: head.clone(),
                    puts: Vec::new(),
                    deletes: Vec::new(),
                    verifier: Vec::new(),
                    seeds: None,
                })
                .await?;
            write.expected = Some(head);
            custodian
                .vote(request, &mut self.prepared.verifier, write)
                .await
                .map_err(|e| Error::unknown(e.reason))?
        } else {
            custodian
                .authorize_v(
                    &mut self.prepared.verifier,
                    command,
                    None,
                    Some(proposal),
                    None,
                )
                .await?
        };
        let finish = || -> Result<Prepared> {
            rtk_env::failpoint!("custodian.commit.after_v_authorization")?;
            self.prepared.anchor.commit(
                self.presented,
                self.digest,
                &mut self.prepared.verifier,
                &authorization,
                Some(&proof),
            )?;
            self.prepared.write.head.anchored = self.prepared.anchor.head().clone();
            self.prepared.write.verifier = rtk_codec::to_vec(&self.prepared.verifier)?;
            Ok(self.prepared)
        };
        finish().map_err(|e| {
            if custodian.installed() {
                Error::unknown(e.reason)
            } else {
                e
            }
        })
    }
}

const INTENT: &str = "ratatoskr.custodian.prepared/1";

impl crate::Custodian {
    pub(crate) fn installed(&self) -> bool {
        self.inner.verifier.as_ref().is_some_and(|v| v.installed)
    }

    async fn vote(
        &self,
        request: Signed<crate::verifier::AuthorizeRequest>,
        verifier: &mut VerifierState,
        write: &mut Write,
    ) -> Result<(Authorization, QuorumEvidence)> {
        self.inner
            .verifier
            .as_ref()
            .filter(|v| v.installed)
            .ok_or(Outcome::EpochStale)?
            .client
            .collect(
                request,
                verifier,
                Some(&mut write.head.certificate),
                write.head.step.as_ref(),
                false,
            )
            .await
    }

    /// Any deployment member can relay the original signed request. This
    /// never re-runs the caller's decision or delivers the caller's result.
    pub(crate) async fn finish_pending(
        &self,
        durable: &Durable,
        mut head: HeadRecord,
    ) -> Result<()> {
        let sealed = head
            .pending
            .take()
            .ok_or_else(|| Error::failed("missing intent"))?;
        let (mut write, request): (Write, Signed<crate::verifier::AuthorizeRequest>) =
            unseal(self.keys(), INTENT, &sealed)?;
        if write.expected.as_ref() != Some(&head) || head != durable.head_record() {
            return Err(Error::policy(
                "prepared write does not match the anchored head",
            ));
        }
        let mut digests = durable.digests.clone();
        for (key, bytes) in &write.puts {
            digests.insert(key.clone(), rtk_crypto::sha256(bytes));
        }
        for key in &write.deletes {
            digests.remove(key);
        }
        let digest = root(&digests)?;
        let mut anchor = AnchorGuard::new(write.head.anchored.clone());
        let presented = anchor.head().fencing;
        let mut verifier: VerifierState =
            rtk_codec::from_slice(&write.verifier).map_err(Error::unreadable)?;
        if verifier.epoch().config != durable.verifier.epoch().config
            || request.statement.command != anchor.commit_command(digest, verifier.epoch())?
        {
            return Err(Outcome::EpochStale.into());
        }
        head.pending = Some(sealed);
        write.expected = Some(head);
        let (authorization, proof) = self.vote(request, &mut verifier, &mut write).await?;
        anchor.commit(
            presented,
            digest,
            &mut verifier,
            &authorization,
            Some(&proof),
        )?;
        write.head.anchored = anchor.head().clone();
        write.verifier = rtk_codec::to_vec(&verifier)?;
        self.inner.store.commit(write).await
    }
}

/// Why nothing can be decided while a prepared write waits for its verifiers.
pub(crate) const AWAITING_VERIFIERS: &str = "prepared commit awaiting verifier quorum";

/// The durable custodian: committed state, record digests, anchor and bootstrap V.
pub(crate) struct Durable {
    pub state: State,
    digests: BTreeMap<String, [u8; 32]>,
    pub anchor: AnchorGuard,
    pub verifier: VerifierState,
    pub certificate: crate::verifier::Certificate,
    pub step: Option<Signed<crate::verifier::AuthorizeRequest>>,
    /// The key-store counter value the anchored head records. Every commit records the next
    /// value and then advances the key store's monotonic counter to it, so a database restored
    /// behind the key store is detected at its next start (§4.6).
    pub counter: u64,
    /// Why this custodian stopped committing, if it did: fenced off by a takeover, or a
    /// rollback or fork below its anchored head. A halted custodian refuses every operation.
    pub halted: Option<Outcome>,
    /// COMMIT may still be in flight. Serialize with it before trusting a snapshot.
    pub uncertain: bool,
    pub handover: Option<[u8; 32]>,
}

pub(crate) fn verifier_set(keys: &CustodianKeys) -> Result<VerifierSet> {
    let members = BTreeSet::from([keys.verifier_principal()]);
    let id = ConfigId(rtk_proto::tagged_digest(
        "ratatoskr.secret.v-config",
        &members,
    )?);
    Ok(VerifierSet {
        id,
        members,
        independent: BTreeSet::new(),
        threshold: 1,
        bootstrap: true,
    })
}

/// The single operator-run V of the bootstrap exception (§3.9 "V quorum"): this custodian
/// authorizes its own commits with its V key, so commit ordering, anchor integrity and Q_L
/// against the operator are unavailable and the handle says so (`operator_guarantee`). An
/// independent V quorum (rtk-authority's V role) replaces this evidence without changing the
/// commit protocol.
pub(crate) fn bootstrap_evidence(
    keys: &CustodianKeys,
    verifier: &VerifierState,
    command: [u8; 32],
) -> QuorumEvidence {
    QuorumEvidence {
        epoch: verifier.epoch(),
        command,
        signers: BTreeSet::from([keys.verifier_principal()]),
    }
}

fn authorization_id(rng: &mut dyn Rng) -> AuthorizationId {
    let mut id = [0u8; 16];
    rng.fill_bytes(&mut id);
    AuthorizationId(id)
}

/// Authorize a one-shot V command in the staged V state (registration, activation, release).
pub(crate) fn authorize(
    keys: &CustodianKeys,
    verifier: &mut VerifierState,
    command: [u8; 32],
    release: Option<ReleaseId>,
    rng: &mut dyn Rng,
) -> Result<(Authorization, QuorumEvidence)> {
    let proof = bootstrap_evidence(keys, verifier, command);
    let authorization =
        verifier.authorize(authorization_id(rng), command, release, Some(&proof))?;
    Ok((authorization, proof))
}

fn seal<T: Serialize>(
    keys: &CustodianKeys,
    key: &str,
    value: &T,
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    let plain = zeroize::Zeroizing::new(rtk_codec::to_vec(value)?);
    let nonce = AeadNonce::random(rng);
    let mut sealed = nonce.0.to_vec();
    sealed.extend(keys.state_key().seal(&nonce, key.as_bytes(), &plain)?);
    Ok(sealed)
}

fn unseal<T: DeserializeOwned + Serialize>(
    keys: &CustodianKeys,
    key: &str,
    sealed: &[u8],
) -> Result<T> {
    let (nonce, ciphertext) = sealed
        .split_first_chunk::<12>()
        .ok_or_else(|| Error::malformed("sealed record"))?;
    let plain = keys
        .state_key()
        .open(&AeadNonce(*nonce), key.as_bytes(), ciphertext)
        .map_err(|_| Error::new(Outcome::DecryptFailed, "sealed record does not open"))?;
    rtk_codec::from_slice(&plain).map_err(Error::unreadable)
}

fn root(digests: &BTreeMap<String, [u8; 32]>) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.custodian.state-root",
        digests,
    )?)
}

fn parse_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    data_encoding::HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::malformed("record key"))
}

impl Durable {
    pub(crate) fn head_record(&self) -> HeadRecord {
        HeadRecord {
            anchored: self.anchor.head().clone(),
            certificate: self.certificate.clone(),
            counter: self.counter,
            step: self.step.clone(),
            handover: self.handover,
            pending: None,
        }
    }

    /// Whether neither the committed state nor the write that still waits in `head` for the
    /// verifiers holds anything of this use. Then no call was made for it, and none will be.
    pub(crate) fn never_began(
        &self,
        keys: &CustodianKeys,
        mut head: HeadRecord,
        request: &rtk_proto::UseRequest,
        attempt: Option<[u8; 32]>,
    ) -> Result<bool> {
        let pending = head.pending.take();
        if head != self.head_record() {
            return Ok(false);
        }
        let known = |state: &State| {
            state.passports.holds(request)
                || attempt.is_some_and(|key| state.attempts.contains_key(&key))
        };
        if known(&self.state) {
            return Ok(false);
        }
        let Some(sealed) = pending else {
            return Ok(true);
        };
        let (write, _): (Write, Signed<crate::verifier::AuthorizeRequest>) =
            unseal(keys, INTENT, &sealed)?;
        let mut next = self.state.clone();
        for (name, sealed) in &write.puts {
            Self::decode_into(keys, &mut next, name, sealed)?;
        }
        Ok(!known(&next))
    }

    /// A fresh custodian's first state: genesis head at sequence 0, fencing token 1.
    pub(crate) fn genesis(
        keys: &CustodianKeys,
        counter: u64,
        set: Option<VerifierSet>,
    ) -> Result<(Self, HeadRecord)> {
        let verifier = VerifierState::new(match set {
            Some(set) => set,
            None => verifier_set(keys)?,
        })?;
        let digests = BTreeMap::new();
        let head = HeadRecord {
            handover: None,
            pending: None,
            certificate: Vec::new(),
            step: None,
            anchored: rtk_secrets::epoch::AnchoredHead {
                epoch: verifier.epoch(),
                sequence: rtk_types::Seq(0),
                digest: root(&digests)?,
                fencing: 1,
            },
            counter,
        };
        Ok((
            Self {
                state: State::new(keys.custodian_key()),
                certificate: Vec::new(),
                step: None,
                digests,
                anchor: AnchorGuard::new(head.anchored.clone()),
                verifier,
                counter,
                halted: None,
                handover: None,
                uncertain: false,
            },
            head,
        ))
    }

    /// Rebuild from the store, verifying every record against the anchored head.
    pub(crate) fn load(
        keys: &CustodianKeys,
        head: HeadRecord,
        records: Vec<(String, Vec<u8>)>,
        verifier: Vec<u8>,
    ) -> Result<Self> {
        let verifier: VerifierState =
            rtk_codec::from_slice(&verifier).map_err(Error::unreadable)?;
        let mut state = State::new(keys.custodian_key());
        let mut digests = BTreeMap::new();
        for (name, sealed) in records {
            digests.insert(name.clone(), rtk_crypto::sha256(&sealed));
            Self::decode_into(keys, &mut state, &name, &sealed)?;
        }
        let mut anchor = AnchorGuard::new(head.anchored.clone());
        let stored = rtk_secrets::epoch::AnchoredHead {
            digest: root(&digests)?,
            ..head.anchored.clone()
        };
        let halted = anchor.verify_restore(&stored).err().map(|e| {
            note!(
                Error,
                Step::Custodian,
                "custodian records do not match the anchored head; halting",
                records = digests.len(),
                outcome = e.outcome
            );
            e.outcome
        });
        Ok(Self {
            state,
            digests,
            anchor,
            verifier,
            counter: head.counter,
            certificate: head.certificate,
            step: head.step,
            handover: head.handover,
            halted,
            uncertain: false,
        })
    }

    fn decode_into(
        keys: &CustodianKeys,
        state: &mut State,
        name: &str,
        sealed: &[u8],
    ) -> Result<()> {
        let Some(local) = keys.local_record(name) else {
            return Ok(());
        };
        match local {
            key::META => state.meta = unseal(keys, name, sealed)?,
            key::REGISTRY => state.registry = unseal(keys, name, sealed)?,
            key::PASSPORTS => state.passports = unseal(keys, name, sealed)?,
            key::RELEASES => state.releases = unseal(keys, name, sealed)?,
            key::REFLECTION => state.reflection = unseal(keys, name, sealed)?,
            key::ISSUANCE => state.issuance = unseal(keys, name, sealed)?,
            _ => {
                if let Some(id) = local.strip_prefix(key::DEFERRED) {
                    let id = SecretHandleId::from_bytes(parse_hex(id)?);
                    state.deferred.insert(id, unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::HANDLE) {
                    let id = SecretHandleId::from_bytes(parse_hex(id)?);
                    state.handles.insert(id, unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::CELL) {
                    state
                        .cells
                        .insert(CellId(parse_hex(id)?), unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::ATTEMPT) {
                    let attempt = unseal::<AttemptBinding>(keys, name, sealed)?;
                    state.attempts.insert(parse_hex(id)?, attempt);
                } else if let Some(id) = local.strip_prefix(key::TWIN) {
                    let id = SecretHandleId::from_bytes(parse_hex(id)?);
                    state.twins.insert(id, unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::ISSUER_SCOPE) {
                    state.issuer_scopes.insert(
                        rtk_secrets::VersionId(parse_hex(id)?),
                        unseal(keys, name, sealed)?,
                    );
                } else if let Some(id) = local.strip_prefix(key::UNPOSTED) {
                    let seq = u64::from_str_radix(id, 16)
                        .map_err(|_| Error::malformed("ledger post key"))?;
                    state.unposted.insert(seq, unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::OPEN_USE) {
                    state
                        .open_uses
                        .insert(parse_hex(id)?, unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::PREFLIGHT) {
                    state
                        .preflights
                        .insert(parse_hex(id)?, unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::PENDING) {
                    let id = SecretHandleId::from_bytes(parse_hex(id)?);
                    state.pending.insert(id, unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::OPEN_RELEASE) {
                    state
                        .open_releases
                        .insert(ReleaseId(parse_hex(id)?), unseal(keys, name, sealed)?);
                } else if let Some(id) = local.strip_prefix(key::AUTHORITY) {
                    let id = SecretHandleId::from_bytes(parse_hex(id)?);
                    state.authority.insert(id, unseal(keys, name, sealed)?);
                } else if let Some(seq) = local.strip_prefix(key::LEDGER) {
                    let seq =
                        u64::from_str_radix(seq, 16).map_err(|_| Error::malformed("record key"))?;
                    state.ledger.insert(seq, unseal(keys, name, sealed)?);
                } else {
                    return Err(Error::malformed("unknown custodian record"));
                }
            }
        }
        Ok(())
    }

    /// Seal and anchor staged changes. Every random draw happens here, before the store write,
    /// so no generator is held across an await. `None` when nothing changed.
    pub(crate) fn prepare_commit(
        &self,
        keys: &CustodianKeys,
        changes: Changes,
        seeds: Option<Vec<u8>>,
        counter: u64,
        rng: &mut dyn Rng,
    ) -> Result<Option<PendingCommit>> {
        if changes.is_empty() {
            return Ok(None);
        }
        let mut pending = self.prepare(keys, changes, None, counter, rng)?;
        pending.prepared.write.seeds = seeds;
        Ok(Some(pending))
    }

    /// Fence off the previous holder: compare-and-set the head's fencing token from the value
    /// this custodian loaded to the next one (§7.11 custodian takeover, t → t′ > t). The bootstrap
    /// V is local, so V is online; with a remote V a partitioned V refuses the takeover.
    pub(crate) fn prepare_takeover(
        &self,
        keys: &CustodianKeys,
        counter: u64,
        rng: &mut dyn Rng,
    ) -> Result<PendingCommit> {
        let current = self.anchor.head().fencing;
        let next = current
            .checked_add(1)
            .ok_or_else(|| Error::failed("fencing token exhausted"))?;
        let mut changes = Txn::new(&self.state);
        let _ = changes.meta_mut();
        self.prepare(keys, changes.finish(), Some(next), counter, rng)
    }

    fn prepare(
        &self,
        keys: &CustodianKeys,
        changes: Changes,
        takeover: Option<u64>,
        counter: u64,
        rng: &mut dyn Rng,
    ) -> Result<PendingCommit> {
        if let Some(outcome) = &self.halted {
            return Err(Error::new(outcome.clone(), "custodian halted"));
        }
        let mut puts = Vec::new();
        let mut deletes = Vec::new();
        let mut digests = self.digests.clone();
        let mut put = |name: String, sealed: Vec<u8>, digests: &mut BTreeMap<String, [u8; 32]>| {
            digests.insert(name.clone(), rtk_crypto::sha256(&sealed));
            puts.push((name, sealed.into()));
        };
        macro_rules! single {
            ($field:ident, $key:expr) => {
                if let Some(value) = &changes.$field {
                    let name = keys.record_key($key);
                    let sealed = seal(keys, &name, value, rng)?;
                    put(name, sealed, &mut digests);
                }
            };
        }
        single!(meta, key::META);
        single!(registry, key::REGISTRY);
        single!(passports, key::PASSPORTS);
        single!(releases, key::RELEASES);
        single!(reflection, key::REFLECTION);
        single!(issuance, key::ISSUANCE);
        macro_rules! keyed {
            ($field:ident, $prefix:expr, $name:expr) => {
                for (id, value) in &changes.$field {
                    #[allow(clippy::redundant_closure_call)]
                    let name = keys.record_key(&format!("{}{}", $prefix, ($name)(id)));
                    match value {
                        Some(value) => {
                            let sealed = seal(keys, &name, value, rng)?;
                            put(name, sealed, &mut digests);
                        }
                        None => {
                            digests.remove(&name);
                            deletes.push(name);
                        }
                    }
                }
            };
        }
        keyed!(deferred, key::DEFERRED, |id: &SecretHandleId| hex(
            id.as_bytes()
        ));
        keyed!(handles, key::HANDLE, |id: &SecretHandleId| hex(
            id.as_bytes()
        ));
        keyed!(cells, key::CELL, |id: &CellId| hex(&id.0));
        keyed!(attempts, key::ATTEMPT, |id: &[u8; 32]| hex(id));
        keyed!(twins, key::TWIN, |id: &SecretHandleId| hex(id.as_bytes()));
        keyed!(
            issuer_scopes,
            key::ISSUER_SCOPE,
            |id: &rtk_secrets::VersionId| hex(&id.0)
        );
        keyed!(unposted, key::UNPOSTED, |seq: &u64| format!("{seq:016x}"));
        keyed!(open_uses, key::OPEN_USE, |id: &[u8; 32]| hex(id));
        keyed!(preflights, key::PREFLIGHT, |id: &[u8; 32]| hex(id));
        keyed!(pending, key::PENDING, |id: &SecretHandleId| hex(
            id.as_bytes()
        ));
        keyed!(
            open_releases,
            key::OPEN_RELEASE,
            |id: &ReleaseId| hex(&id.0)
        );
        keyed!(authority, key::AUTHORITY, |id: &SecretHandleId| hex(
            id.as_bytes()
        ));
        for entry in &changes.ledger {
            let name = keys.record_key(&format!("{}{:016x}", key::LEDGER, entry.statement.seq));
            let sealed = seal(keys, &name, entry, rng)?;
            put(name, sealed, &mut digests);
        }
        let digest = root(&digests)?;
        let verifier = changes
            .verifier
            .clone()
            .unwrap_or_else(|| self.verifier.clone());
        let mut anchor = self.anchor.clone();
        let previous = anchor.head().clone();
        let presented = match takeover {
            Some(next) => {
                anchor.takeover(previous.fencing, next, true)?;
                next
            }
            None => previous.fencing,
        };
        let write = Write {
            expected: Some(self.head_record()),
            head: HeadRecord {
                handover: None,
                pending: None,
                step: changes.step.clone().or_else(|| self.step.clone()),
                certificate: self.certificate.clone(),
                anchored: anchor.head().clone(),
                counter,
            },
            puts,
            deletes,
            verifier: rtk_codec::to_vec(&verifier)?,
            seeds: None,
        };
        Ok(PendingCommit {
            prepared: Prepared {
                write,
                changes,
                digests,
                anchor,
                verifier,
                counter,
            },
            presented,
            digest,
        })
    }

    /// Write a prepared commit; publish it only once the store has it.
    pub(crate) async fn write(
        &mut self,
        store: &crate::store::Store,
        prepared: Prepared,
    ) -> Result<()> {
        let Prepared {
            write,
            changes,
            digests,
            anchor,
            verifier,
            counter,
        } = prepared;
        let certificate = write.head.certificate.clone();
        let step = write.head.step.clone();
        let reserved = write.expected.as_ref().is_some_and(|h| h.pending.is_some());
        if let Err(e) = store.commit(write).await {
            if reserved {
                self.uncertain = true;
                return Err(Error::unknown(e.reason));
            }
            // Never serve a possibly stale view if a lost COMMIT reply
            // could not be resolved under the head lock. The next call rechecks.
            if matches!(e.outcome, Outcome::OutcomeUnknown { .. }) {
                self.uncertain = true;
            }
            if e.outcome == Outcome::Fenced {
                note!(
                    Error,
                    Step::Custodian,
                    "custodian fenced off: another custodian holds the anchored head; halting",
                    outcome = Outcome::Fenced
                );
                self.halted = Some(Outcome::Fenced);
            }
            return Err(e);
        }
        self.certificate = certificate;
        self.step = step;
        self.publish(changes, digests, anchor, verifier);
        self.counter = counter;
        Ok(())
    }

    fn publish(
        &mut self,
        changes: Changes,
        digests: BTreeMap<String, [u8; 32]>,
        anchor: AnchorGuard,
        verifier: VerifierState,
    ) {
        let state = &mut self.state;
        if let Some(v) = changes.meta {
            state.meta = v;
        }
        if let Some(v) = changes.registry {
            state.registry = v;
        }
        // Warn on growth, never evict evidence. Neither attestation expiry nor
        // a restart prevents the same key and nonce from naming the same release.
        const INTERVAL: usize = 16_384;
        if let Some(v) = changes.passports {
            if v.retained_nonces() / INTERVAL > state.passports.retained_nonces() / INTERVAL {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Custodian,
                    "passport replay history grew by another 16384 entries, retaining it to prevent nonce reuse"
                );
            }
            state.passports = v;
        }
        for (id, gate) in &changes.twins {
            if let Some(gate) = gate
                && gate.completed_releases() / INTERVAL
                    > state.twins.get(id).map_or(0, TwinGate::completed_releases) / INTERVAL
            {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Custodian,
                    "twin replay history grew by another 16384 entries, retaining it to prevent release reuse"
                );
            }
        }
        if let Some(v) = changes.releases {
            state.releases = v;
        }
        if let Some(v) = changes.issuance {
            state.issuance = v;
        }
        if let Some(v) = changes.reflection {
            state.reflection = v;
        }
        fn apply<K: Ord, V>(target: &mut BTreeMap<K, V>, staged: BTreeMap<K, Option<V>>) {
            for (k, v) in staged {
                match v {
                    Some(v) => {
                        target.insert(k, v);
                    }
                    None => {
                        target.remove(&k);
                    }
                }
            }
        }
        apply(&mut state.deferred, changes.deferred);
        apply(&mut state.handles, changes.handles);
        apply(&mut state.cells, changes.cells);
        apply(&mut state.attempts, changes.attempts);
        apply(&mut state.twins, changes.twins);
        apply(&mut state.issuer_scopes, changes.issuer_scopes);
        apply(&mut state.unposted, changes.unposted);
        apply(&mut state.open_uses, changes.open_uses);
        apply(&mut state.preflights, changes.preflights);
        apply(&mut state.pending, changes.pending);
        apply(&mut state.open_releases, changes.open_releases);
        apply(&mut state.authority, changes.authority);
        for entry in changes.ledger {
            state.ledger.insert(entry.statement.seq, entry);
        }
        self.digests = digests;
        self.anchor = anchor;
        self.verifier = verifier;
    }

    /// The first write of a fresh custodian: genesis head, wrapped seeds and V state.
    pub(crate) async fn init(
        &self,
        store: &crate::store::Store,
        head: HeadRecord,
        seeds: Vec<u8>,
    ) -> Result<()> {
        store
            .commit(Write {
                expected: None,
                head,
                puts: Vec::new(),
                deletes: Vec::new(),
                verifier: rtk_codec::to_vec(&self.verifier)?,
                seeds: Some(seeds),
            })
            .await
    }
}
