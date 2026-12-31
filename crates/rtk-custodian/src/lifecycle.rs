//! Revoke, burn, the handle panel and `rtk explain secret` (§7.11 "revoke / burn", §20,
//! Appendix G handle strings). Neither revocation nor burning un-discloses: when the secret ever
//! allowed a contained use to an agent, reached an echoing destination, recorded a scrubbing
//! match or was ever readable (S3), the creator is told to rotate the credential at its source,
//! in those words.
use crate::adapter::registry::review_label;
use crate::cells::TCellStatus;
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::state::{HandleRecord, LedgerEvent, UseLedgerEntry};
use rtk_proto::Signed;
use rtk_secrets::custody::CarryMode;
use rtk_secrets::epoch::{OperatorGuarantee, operator_guarantee};
use rtk_secrets::labels::{HandleEvidence, handle_panel};
use rtk_secrets::policy::UseForm;
use rtk_types::{
    CustodianClass, EnforcementClass, EvidenceStatus, Generation, Outcome, SecretHandle,
    SecretHandleId,
};
use serde::{Deserialize, Serialize};

/// The rotate-at-source advice, in the PRD's words.
pub const ROTATE_AT_SOURCE: &str = "rotate the credential at its source";

/// What `rtk explain secret` shows. It never contains the value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Explanation {
    /// Per-clause rate checks from the held state, without disclosing window timestamps.
    pub rate_refusals: Vec<(String, Outcome)>,
    /// The recipient whose custody and usage this panel describes.
    pub held_for: rtk_types::PrincipalId,
    /// Owner-signed metadata; the capability token and secret envelope are absent.
    pub policy: rtk_secrets::policy::UsePolicy,
    pub mode: CarryMode,
    pub creation: rtk_proto::IngestOrigin,
    pub importer: rtk_types::PrincipalId,
    /// The handle with its labels.
    pub handle: SecretHandle,
    /// Whether the rollback anchor meets §3.9 against the operator.
    pub v_quorum: bool,
    /// This custodian's class.
    pub custody: CustodianClass,
    /// Whether that class is attested or declared.
    pub attested: bool,
    /// S2's evidence status in this build.
    pub evidence: EvidenceStatus,
    /// Bits of the lineage's charged-channel budget spent here.
    pub spent_bits: f64,
    /// Bits remaining here.
    pub remaining_bits: f64,
    /// The lineage cap Q_L.
    pub cap: u32,
    /// The lineage's leak ledger as this custodian signed it now (§7.11). Of two statements the
    /// later one shows no less spent.
    pub leak_ledger: Signed<rtk_secrets::labels::LedgerStatement>,
    /// Revoked here.
    pub revoked: bool,
    /// Burned here (the envelope is deleted).
    pub burned: bool,
    /// Advice for the creator.
    pub advice: Vec<String>,
    /// The named residual trust assumptions that apply.
    pub residuals: Vec<String>,
    /// Veiled-use availability on this host.
    pub t_cell: TCellStatus,
    /// Totals for the whole local history, independent of pagination.
    pub performed: u64,
    pub echoed: bool,
    /// Count charged to the current budget, including unknown outcomes.
    pub spent: u64,
    /// First sequence not included in this page, if any.
    pub ledger_next: Option<u64>,
    /// One page of the use ledger, signed by this custodian.
    pub ledger: Vec<Signed<UseLedgerEntry>>,
}

/// Leave room for the gate envelope and transport framing. Sequences are
/// inclusive, so callers continue with the last returned sequence plus one.
pub(crate) fn ledger_page<'a>(
    entries: impl Iterator<Item = &'a Signed<UseLedgerEntry>>,
) -> Result<Vec<Signed<UseLedgerEntry>>> {
    // Explain also renders the page in JSON and in its composed trace.
    let mut remaining = rtk_ipc::MAX_FRAME_SIZE / 32;
    let mut page = Vec::new();
    for entry in entries.take(64) {
        let size = rtk_codec::to_vec(entry)?.len();
        if size > remaining {
            if page.is_empty() && size < rtk_ipc::MAX_FRAME_SIZE / 4 {
                page.push(entry.clone());
            } else if page.is_empty() {
                return Err(Error::failed("ledger entry exceeds page"));
            }
            break;
        }
        remaining -= size;
        page.push(entry.clone());
    }
    Ok(page)
}

fn rollback_protection(durable: &crate::commit::Durable) -> OperatorGuarantee {
    operator_guarantee(&durable.verifier, None, None)
}

impl Custodian {
    pub(crate) async fn v_quorum(&self) -> Result<bool> {
        self.read(|_, durable| Ok(rollback_protection(durable) == OperatorGuarantee::Available))
            .await
    }

    /// Inventory only handles this principal is named to receive; pending imports remain
    /// explicitly pending and cannot be used before the independent activation ceremony.
    pub async fn inventory(
        &self,
        principal: rtk_types::PrincipalId,
        space: Option<rtk_types::SpaceId>,
    ) -> Result<Vec<(SecretHandle, Generation)>> {
        let records = self
            .read(|state, _| {
                Ok(state
                    .handles
                    .values()
                    .filter(|record| {
                        !record.bundle.pair.as_ref().is_some_and(|pair| {
                            pair.proof.statement.second == record.bundle.policy.handle
                        }) && space.is_none_or(|space| record.space == space)
                            && self
                                .inner
                                .keys
                                .local_recipient(&record.bundle.policy)
                                .is_ok_and(|r| r.principal == principal)
                    })
                    .cloned()
                    .collect::<Vec<_>>())
            })
            .await?;
        let mut handles = Vec::with_capacity(records.len());
        for record in records {
            handles.push((self.render(&record).await?, record.bundle.policy.generation));
        }
        handles.sort_by_key(|(handle, _)| handle.id());
        Ok(handles)
    }
    /// Revoke: this custodian performs no further use (within the revocation feed's bound
    /// elsewhere). Refusing every later use is the effect; nothing is un-disclosed. An import
    /// still waiting for its activation is discarded, so no ceremony can make it usable.
    pub async fn revoke(&self, handle: SecretHandleId) -> Result<()> {
        self.lifecycle(handle, LedgerEvent::Revocation).await
    }

    /// Burn: delete this custodian's envelope; the value can never be opened here again.
    pub async fn burn(&self, handle: SecretHandleId) -> Result<()> {
        self.lifecycle(handle, LedgerEvent::Burn).await
    }

    /// The creator installed or abandoned this import. Its registration and spending stay.
    pub async fn finish_import(
        &self,
        handle: SecretHandleId,
        generation: Generation,
    ) -> Result<()> {
        #[cfg(feature = "remote-custodian")]
        self.cancel_entries(handle, |g| g == generation).await;
        self.transact(|txn, _| {
            if txn
                .pending(&handle)
                .is_some_and(|pending| pending.bundle.policy.generation == generation)
            {
                txn.remove_pending(handle);
            }
            Ok(())
        })
        .await
    }

    /// Retire every envelope through `generation`, including an import still awaiting
    /// installation. Expiry, replacement and departure leave later generations open.
    pub async fn retire(&self, handle: SecretHandleId, generation: Generation) -> Result<()> {
        #[cfg(feature = "remote-custodian")]
        self.cancel_entries(handle, |g| g <= generation).await;
        let now = self.now();
        self.transact(|txn, durable| {
            if txn
                .deferred(&handle)
                .is_some_and(|d| d.policy.generation <= generation)
            {
                txn.remove_deferred(handle);
            }
            clear_staging(txn, handle, generation);
            if txn
                .pending(&handle)
                .is_some_and(|pending| pending.bundle.policy.generation <= generation)
            {
                txn.remove_pending(handle);
            }
            if txn
                .handle(&handle)
                .is_some_and(|r| r.bundle.policy.generation <= generation)
            {
                self.end_held(txn, &durable.state, handle, LedgerEvent::Rotation, now)?;
            }
            Ok(())
        })
        .await?;
        #[cfg(feature = "adapter-platform")]
        self.inner
            .platform_sessions
            .retire(handle, generation)
            .await?;
        #[cfg(feature = "adapter-platform-matrix")]
        self.retire_matrix(handle, generation).await?;
        Ok(())
    }

    async fn lifecycle(&self, handle: SecretHandleId, event: LedgerEvent) -> Result<()> {
        let now = self.now();
        let keys = &self.inner.keys;
        #[cfg(feature = "remote-custodian")]
        let reserved = self.cancel_entries(handle, |_| true).await;
        #[cfg(not(feature = "remote-custodian"))]
        let reserved = false;
        self.transact(|txn, durable| {
            if txn.deferred(&handle).is_some() {
                txn.remove_deferred(handle);
            }
            // Staging is independent of custody: a replacement can be waiting alongside a
            // held generation, even on a retry of an end already recorded for that generation.
            let staged =
                clear_staging(txn, handle, Generation(u64::MAX)) || txn.pending(&handle).is_some();
            if staged {
                txn.remove_pending(handle);
            }
            if txn.handle(&handle).is_none() {
                if txn.registry().slot_terminated(handle) {
                    return Ok(());
                }
                if staged || reserved {
                    // A device-to-device import need not have a local registration.
                    txn.registry_mut().retire_slot(handle);
                } else {
                    txn.terminate_slot(handle)?;
                }
                txn.record(
                    keys,
                    UseLedgerEntry {
                        receipt: None,
                        readers: Default::default(),
                        scope: None,
                        seq: 0,
                        use_class: None,
                        handle,
                        event: event.clone(),
                        use_name: String::new(),
                        destination: String::new(),
                        stamp: None,
                        at: now,
                        outcome: None,
                        reveal_equivalent: false,
                        echo_detected: false,
                        attempt: None,
                        on_behalf_of: None,
                    },
                )?;
                return Ok(());
            }
            self.end_held(txn, &durable.state, handle, event.clone(), now)
        })
        .await?;
        #[cfg(feature = "adapter-platform")]
        self.inner
            .platform_sessions
            .retire(handle, Generation(u64::MAX))
            .await?;
        #[cfg(feature = "adapter-platform-matrix")]
        self.retire_matrix(handle, Generation(u64::MAX)).await?;
        Ok(())
    }

    /// End a held secret and record it under the same anchored head as its feed cursor.
    pub(crate) fn end_held(
        &self,
        txn: &mut crate::commit::Txn<'_>,
        state: &crate::state::State,
        handle: SecretHandleId,
        event: LedgerEvent,
        now: rtk_types::Timestamp,
    ) -> Result<()> {
        if let Some(primary) = txn.handle(&handle)
            && let Some(other) = primary.twin
            && primary.bundle.pair.is_some()
            && txn
                .handle(&other)
                .is_some_and(|t| t.bundle.pair == primary.bundle.pair && t.twin.is_none())
        {
            self.end_held(txn, state, other, event.clone(), now)?;
        }
        if !matches!(event, LedgerEvent::Rotation) && txn.pending(&handle).is_some() {
            txn.remove_pending(handle);
        }
        let Some(held) = txn.handle(&handle) else {
            return Ok(());
        };
        let ended = match event {
            LedgerEvent::Rotation => held.envelope.is_none(),
            LedgerEvent::Burn => held.state.burned() && held.envelope.is_none(),
            _ => held.revoked,
        };
        if ended {
            return Ok(());
        }
        let Some(record) = txn.handle_mut(&handle) else {
            return Ok(());
        };
        match event {
            LedgerEvent::Rotation => record.envelope = None,
            LedgerEvent::Burn => {
                record.state.burn();
                if record.envelope.take().is_none() {
                    return Ok(());
                }
            }
            _ => {
                record.state.revoke();
                record.revoked = true;
            }
        }
        txn.close_ended_debits(self, state)?;
        txn.record(
            &self.inner.keys,
            UseLedgerEntry {
                receipt: None,
                readers: Default::default(),
                scope: None,
                seq: 0,
                use_class: None,
                handle,
                event,
                use_name: String::new(),
                destination: String::new(),
                stamp: None,
                at: now,
                outcome: None,
                reveal_equivalent: false,
                echo_detected: false,
                attempt: None,
                on_behalf_of: None,
            },
        )?;
        Ok(())
    }

    /// The handle as this custodian shows it now.
    pub(crate) async fn render(&self, record: &HandleRecord) -> Result<SecretHandle> {
        Ok(self.panel(record).await?.0.handle)
    }

    async fn panel(
        &self,
        record: &HandleRecord,
    ) -> Result<(rtk_secrets::labels::HandlePanel, bool)> {
        let custody = self.custody();
        let restored = self
            .read(|state, _| Ok(state.meta.restored_at.is_some()))
            .await?;
        self.read(|state, durable| {
            let ledger = state
                .registry
                .ledgers()
                .get(&record.lineage)
                .ok_or_else(|| Error::failed("lineage ledger"))?;
            let operator = rollback_protection(durable);
            let adapters = record.bundle.policy.uses.iter().filter_map(|clause| {
                let UseForm::Bound { adapter, .. } = &clause.form else { return None; };
                let adapter = self.inner.adapters.get(adapter)?;
                Some((clause.name.clone(), crate::adapter::admission_metadata(
                    adapter.manifest(), clause, if clause.twin.is_some() { self.twin_reviewed(clause,record.bundle.pair.as_ref().map(|p|p.proof.statement.issuer.as_str())) } else { self.inner.adapters.reviewed(adapter.manifest()) },
                    &state.reflection, state.twins.get(&record.bundle.policy.handle),
                )))
            }).collect();
            let recovery = state.registry.recovery(record.bundle.policy.handle, self.now());
            let mut observed_policy = record.bundle.policy.clone();
            observed_policy.evidence = self.held_capabilities(state, record);
            // Only the custodian's own observation corroborates a creator's declaration.
            observed_policy.evidence.recognized_kind = record.recognized.then_some(observed_policy.evidence.kind);
            let mut panel = handle_panel(
                record.display_name.clone(),
                &observed_policy,
                &record.state,
                ledger,
                if record.bundle.policy.uses.iter().any(|u| matches!(u.form, UseForm::Contained { .. })) {
                    CarryMode::S2Contained
                } else {
                    CarryMode::S2Bound
                },
                custody,
                EnforcementClass::X1,
                &operator,
                false,
                &HandleEvidence {
                    adapters: Some(&adapters),
                    recovery: Some(&recovery),
                    custodian: Some(self.inner.keys.named_in(&record.bundle.policy)),
                    version: state.registry.version(record.version),
                    // An open issuance closure, AF5's detections included (§7.11 closure
                    // semantics 4, AF5).
                    authority_possibly_live: state
                        .issuance
                        .book
                        .authority_possibly_live(record.lineage, self.now()),
                },
            );
            let mut labels = panel.handle.labels().to_vec();
            if observed_policy.evidence.issuer_scope_mints {
                labels.push("issuer scope requires SC-1 and bound use".to_owned());
            }
            for u in &record.bundle.policy.uses {
                if let UseForm::Bound { adapter, .. } = &u.form
                    && let Some(a) = self.inner.adapters.get(adapter)
                {
                    labels.push(format!(
                        "{}: adapter {}",
                        u.name,
                        review_label(if u.twin.is_some() && self.twin_reviewed(u,record.bundle.pair.as_ref().map(|p|p.proof.statement.issuer.as_str())) {
                            crate::adapter::ReviewState::Reviewed
                        } else {self.inner.adapters.review_state(a.manifest())})
                    ));
                }
            }
            labels.extend(authority_ceiling(record, state.issuer_scopes.get(&record.version)));
            if let Some(until) = state.issuance.book.orphan(record.lineage, self.now()) {
                labels.push(match until {
                    Some(until) => format!("orphan possible: an exchange ended without a known answer; what it may have issued is dead by {}", until.rfc3339()),
                    None => "orphan possible: an exchange ended without a known answer".to_owned(),
                });
            }
            labels.extend(crate::adapter::slack_sockets::labels(&record.bundle.policy.uses));
            labels.push(crate::ingest::creation_label(record.origin, record.importer));
            if let OperatorGuarantee::Unavailable(_) = operator {
                labels.push("T-ROOT: one operator-run V; rollback resistance and Q_L against the operator are not enforced".to_owned());
            }
            if restored {
                labels.push("Unavailable: this custodian was restored from an earlier state; its slices were discarded and its leakage ledger cannot be shown complete".to_owned());
            }
            if ledger.tier() == rtk_secrets::ledger::Tier::L {
                labels.push(crate::scrub::comparison_bound_label());
            }
            labels.push(crate::scrub::SCRUBBING_IS_ADVISORY.to_owned());
            // A fresh use machine starts at the policy maximum, including after a
            // custody restore. Only a verified prefix can substantiate that balance.
            let sequenced = observed_policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced;
            let mut remaining = panel.handle.budget_remaining();
            if sequenced && let Some(log) = &record.spend {
                remaining = remaining.map(|count| count.min(log.remaining()));
            }
            panel.handle = SecretHandle::new(
                panel.handle.id(),
                panel.handle.display_name().to_owned(),
                panel.handle.kind(),
                panel.handle.uses().to_vec(),
                remaining,
                panel.handle.expiry(),
                labels,
            );
            if sequenced && (record.spend.is_none() || restored && remaining != Some(0)) {
                panel.handle = panel.handle.without_budget_evidence();
            }
            panel.handle = record.bundle.with_grant_labels(panel.handle);
            Ok((panel, operator == OperatorGuarantee::Available))
        })
        .await
    }

    /// `rtk explain secret`.
    pub async fn explain(&self, handle: SecretHandleId) -> Result<Explanation> {
        self.explain_page(handle, Some(0)).await
    }

    pub(crate) async fn explain_page(
        &self,
        handle: SecretHandleId,
        after: Option<u64>,
    ) -> Result<Explanation> {
        let record = self
            .read(|state, _| {
                state
                    .handles
                    .get(&handle)
                    .cloned()
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))
            })
            .await?;
        let (panel, v_quorum) = self.panel(&record).await?;
        let custody = self.custody();
        let (ledger, ledger_next, performed, echoed, spent) = self
            .read(|state, _| {
                let history = state
                    .ledger
                    .values()
                    .filter(|e| e.statement.handle == handle);
                let mut performed = 0;
                let mut echoed = false;
                let mut spent = 0u64;
                let policy = &record.bundle.policy;
                for entry in history.clone().map(|e| &e.statement) {
                    echoed |= entry.echo_detected;
                    if entry.event == LedgerEvent::Use && entry.outcome.is_none() {
                        performed += 1;
                    }
                    use rtk_secrets::budget::SpendStamp;
                    let charge = match entry.stamp {
                        Some(SpendStamp::Partitioned { slice, .. })
                            if policy.budget.slices.iter().any(|s| s.id == slice) =>
                        {
                            1
                        }
                        Some(SpendStamp::Sequenced { uses, .. })
                            if entry
                                .scope
                                .is_none_or(|s| s.generation == policy.generation) =>
                        {
                            uses
                        }
                        _ => 0,
                    };
                    spent = spent.saturating_add(charge);
                }
                let mut remaining = history.filter(|e| e.statement.seq >= after.unwrap_or(0));
                let ledger = if after.is_some() {
                    ledger_page(remaining.clone())?
                } else {
                    Vec::new()
                };
                let next = remaining.nth(ledger.len()).map(|e| e.statement.seq);
                Ok((ledger, next, performed, echoed, spent))
            })
            .await?;
        for entry in &ledger {
            UseLedgerEntry::verify_receipt(entry, &self.inner.keys.statement_key())?;
        }
        let mut advice = Vec::new();
        if record.state.rotate_at_source() || record.echoes > 0 {
            advice.push(format!(
                "{ROTATE_AT_SOURCE}: revoking or burning does not un-disclose a value that was ever usable in a contained use by an agent, reached an echoing destination, matched in scrubbing, or was readable"
            ));
        }
        let mut residuals = vec![
            "T-ROOT: the attestation root, the hardware vendor and V".to_owned(),
            "T-CODE: correctness of the measured custodian code".to_owned(),
            "T-SIDE: side channels are not ledgered".to_owned(),
        ];
        if record
            .bundle
            .policy
            .uses
            .iter()
            .any(|u| u.class == rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra3))
        {
            residuals
                .push("T-DNR: mediated writes/twinless reads: reviewed, not tested".to_owned());
        }
        Ok(Explanation {
            rate_refusals: record.state.rate_refusals(
                &record.bundle.policy,
                self.inner.keys.named_in(&record.bundle.policy),
                self.now(),
            ),
            held_for: self
                .inner
                .keys
                .local_recipient(&record.bundle.policy)?
                .principal,
            policy: record.bundle.policy.clone(),
            mode: if record
                .bundle
                .policy
                .uses
                .iter()
                .any(|use_clause| matches!(use_clause.form, UseForm::Contained { .. }))
            {
                CarryMode::S2Contained
            } else {
                CarryMode::S2Bound
            },
            creation: record.origin,
            importer: record.importer,
            handle: panel.handle,
            v_quorum,
            custody: custody.class,
            attested: custody.basis == rtk_secrets::custody::ClassBasis::Attested,
            evidence: EvidenceStatus::Unreviewed,
            spent_bits: panel.spent_bits,
            remaining_bits: panel.remaining_bits,
            cap: panel.cap,
            leak_ledger: self.leak_ledger(record.lineage).await?,
            revoked: record.revoked,
            burned: record.envelope.is_none(),
            advice,
            residuals,
            t_cell: self.inner.cells.status(),
            ledger_next,
            performed,
            echoed,
            spent,
            ledger,
        })
    }

    /// The lineage's leak ledger at this custodian's anchored head, signed.
    async fn leak_ledger(
        &self,
        lineage: rtk_types::LineageId,
    ) -> Result<Signed<rtk_secrets::labels::LedgerStatement>> {
        let statement = self
            .read(|state, durable| {
                let ledger = state
                    .registry
                    .ledgers()
                    .get(&lineage)
                    .ok_or_else(|| Error::failed("lineage ledger"))?;
                Ok(rtk_secrets::labels::LedgerStatement::capture(
                    ledger,
                    durable.anchor.head().sequence,
                    self.now(),
                ))
            })
            .await?;
        Ok(Signed::sign(statement, self.inner.keys.device())?)
    }

    /// One page starting at `after` inclusive. Continue after the last sequence until empty.
    pub async fn ledger(
        &self,
        handle: SecretHandleId,
        after: u64,
    ) -> Result<Vec<Signed<UseLedgerEntry>>> {
        self.read(|state, _| {
            ledger_page(
                state
                    .ledger
                    .range(after..)
                    .map(|(_, e)| e)
                    .filter(|e| e.statement.handle == handle),
            )
        })
        .await
    }
}

/// Return whether a delivery was removed. Taking a mutable view of issuance
/// stages the entire register, even when no entries end.
fn clear_staging(
    txn: &mut crate::commit::Txn<'_>,
    handle: SecretHandleId,
    through: Generation,
) -> bool {
    let issuance = txn.issuance();
    let staged = issuance
        .deliveries
        .values()
        .any(|row| row.policy.handle == handle && row.policy.generation <= through);
    if staged
        || issuance
            .relays
            .values()
            .any(|r| r.handle.id() == handle && r.generation <= through && r.payload.is_some())
    {
        let issuance = txn.issuance_mut();
        for copy in issuance
            .relays
            .values_mut()
            .filter(|r| r.handle.id() == handle && r.generation <= through)
        {
            copy.payload = None;
        }
        issuance
            .deliveries
            .retain(|_, row| row.policy.handle != handle || row.policy.generation > through);
    }
    staged
}

/// What a misclassified operation could at most do with this credential (PRD §7.11 "Authority
/// ceiling"): the scope its issuer enforces, or the whole account where the issuer confirmed none
/// narrower. Keys that open no account have none.
fn authority_ceiling(
    record: &HandleRecord,
    issued: Option<&crate::state::IssuerScope>,
) -> Option<String> {
    use rtk_types::SecretKind;
    let exchanges = record.bundle.policy.uses.iter().any(|clause| {
        matches!(&clause.form, UseForm::Bound { adapter, .. } if adapter == "assertion-exchange")
    });
    if !exchanges
        && !matches!(
            record.bundle.policy.evidence.kind,
            SecretKind::Token | SecretKind::Password | SecretKind::Login | SecretKind::SshKey
        )
    {
        return None;
    }
    let mut label = match issued.filter(|scope| !scope.scopes.is_empty()) {
        Some(scope) => format!(
            "authority ceiling: {} at {}",
            scope
                .scopes
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            scope.issuer
        ),
        None => "authority ceiling: account-wide".to_owned(),
    };
    if exchanges {
        label.push_str(
            "; its exchanges cannot be listed or looked up at the issuer: orphan possible",
        );
    }
    Some(label)
}
