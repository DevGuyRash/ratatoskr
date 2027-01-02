//! What this custodian can say of the conditions its guarantees depend on (§3.6, §3.9, §7.11):
//! facts read from its own records, never a value, a policy text or a destination.
use crate::Result;
use crate::custodian::Custodian;
use crate::state::LedgerEvent;
use rtk_secrets::custody::ClassBasis;
use rtk_secrets::policy::UseForm;
use rtk_types::{DurationMs, MraClass, Param, PrincipalId, SpaceId, Timestamp, UseClass};
use serde::{Deserialize, Serialize};

/// A condition of the assurance catalog that only a custodian can look at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CustodyCondition {
    CustodianClass,
    ClosedSet,
    AdapterReviewed,
    ReflectionCurrent,
    TwinIndependent,
    ComparedCovered,
    RevealAcknowledged,
    PassportCurrent,
    DestinationMatches,
    /// How far a value can be seen to stay inside its uses: recognizable echoes only.
    ValueInside,
    /// A bound of §3.9 that this custodian keeps.
    Bound(Param),
}

/// One condition as this custodian finds it now. Without a value, `seen` says why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyFact {
    pub condition: CustodyCondition,
    pub holds: Option<bool>,
    pub seen: String,
    pub at: Option<Timestamp>,
    /// The age up to which the fact counts.
    pub within: Option<DurationMs>,
}

fn fact(condition: CustodyCondition, holds: Option<bool>, seen: impl Into<String>) -> CustodyFact {
    CustodyFact {
        condition,
        holds,
        seen: seen.into(),
        at: None,
        within: None,
    }
}

/// How many `uses` meet the condition. Without a use of the kind there is nothing to observe.
fn counted(condition: CustodyCondition, uses: &[bool], none: &str, what: &str) -> CustodyFact {
    let met = uses.iter().filter(|met| **met).count();
    if uses.is_empty() {
        return fact(condition, None, format!("no use held here is {none}"));
    }
    fact(
        condition,
        Some(met == uses.len()),
        format!("{met} of {} uses {what}", uses.len()),
    )
}

impl Custodian {
    /// The conditions as they stand for the secrets `principal` holds here, in `space` when one is
    /// named.
    pub async fn assurance(
        &self,
        principal: PrincipalId,
        space: Option<SpaceId>,
    ) -> Result<Vec<CustodyFact>> {
        use CustodyCondition::*;
        let custody = self.custody();
        let bounds = self.inner.bounds;
        let now = self.now();
        self.read(|state, _| {
            let records: Vec<_> = state
                .handles
                .values()
                .filter(|record| {
                    !record.revoked
                        && record.envelope.is_some()
                        && space.is_none_or(|space| record.space == space)
                        && self
                            .inner
                            .keys
                            .local_recipient(&record.bundle.policy)
                            .is_ok_and(|recipient| recipient.principal == principal)
                })
                .collect();
            let mut facts = vec![fact(
                CustodianClass,
                (custody.basis == ClassBasis::Attested).then_some(true),
                match custody.basis {
                    ClassBasis::Attested => format!("attested as {:?}", custody.class),
                    ClassBasis::Declared => format!(
                        "declared as {:?}; nothing attested it on this machine",
                        custody.class
                    ),
                },
            )];
            let (mut bound, mut key_bound, mut writes) = (vec![], vec![], vec![]);
            let (mut twins, mut covered) = (vec![], vec![]);
            let mut acknowledged = vec![];
            for record in &records {
                let policy = &record.bundle.policy;
                let pair = record.bundle.pair.as_deref();
                for clause in &policy.uses {
                    let UseForm::Bound { adapter, .. } = &clause.form else {
                        acknowledged.push(policy.acknowledgments.reveal_equivalent);
                        continue;
                    };
                    // A judged field that broke the declaration takes its review away (§7.11).
                    let reviewed = self.inner.adapters.get(adapter).is_some_and(|built| {
                        self.review_of(clause, built.manifest(), pair) == crate::adapter::ReviewState::Reviewed
                    }) && !state.reflection.is_quarantined(adapter);
                    bound.push(reviewed);
                    match clause.class {
                        UseClass::Mediated(MraClass::Mra1) => key_bound.push(reviewed),
                        UseClass::Mediated(MraClass::Mra3) => writes.push(reviewed),
                        UseClass::Mediated(MraClass::Mra4) => {
                            acknowledged.push(policy.acknowledgments.reveal_equivalent);
                        }
                        UseClass::Mediated(MraClass::Mra2) => {
                            twins.push(clause.twin.is_some() && reviewed);
                            // The gate compares every call; a quarantine ends the class. It is the
                            // first one's, and the second has no use of its own.
                            if pair.is_none_or(|p| p.proof.statement.second != policy.handle) {
                                covered.push(state.twins.get(&policy.handle).is_some_and(|gate| {
                                    !gate.fallback() && gate.worst_bound().is_some()
                                }));
                            }
                        }
                        _ => {}
                    }
                }
            }
            facts.extend([
                counted(ClosedSet, &bound, "bound to an adapter", "bound to an adapter have a reviewed one"),
                counted(AdapterReviewed, &key_bound, "bound to a key", "bound to a key have a reviewed adapter"),
                counted(
                    ReflectionCurrent,
                    &writes,
                    "a write or a read without a twin",
                    "writes or reads without a twin have a current non-reflection review",
                ),
                counted(TwinIndependent, &twins, "compared with a twin", "compared with a twin have a proven pair"),
                counted(ComparedCovered, &covered, "compared with a twin", "compared with a twin compare every call"),
                counted(
                    RevealAcknowledged,
                    &acknowledged,
                    "reveal-equivalent",
                    "reveal-equivalent carry the creator's acknowledgment",
                ),
            ]);

            let held: std::collections::BTreeSet<_> = records
                .iter()
                .map(|record| record.bundle.policy.handle)
                .collect();
            let mut uses = state
                .ledger
                .values()
                .map(|entry| &entry.statement)
                .filter(|entry| entry.event == LedgerEvent::Use && held.contains(&entry.handle));
            let performed = uses.clone().filter(|entry| entry.outcome.is_none());
            // A use is recorded as performed only after its passport and destination were checked.
            let last = performed.clone().map(|entry| entry.at).max();
            for (condition, checked) in [
                (PassportCurrent, "its passport named the caller, the clause and a fresh nonce"),
                (DestinationMatches, "its destination was one the policy names"),
            ] {
                facts.push(CustodyFact {
                    at: last,
                    ..match last {
                        Some(_) => fact(condition, Some(true), format!("before the last of {} performed uses {checked}", performed.clone().count())),
                        None => fact(condition, None, "it is checked before every use, and no use was performed here yet"),
                    }
                });
            }
            let total = uses.clone().count();
            let echoes = uses.by_ref().filter(|entry| entry.echo_detected).count();
            facts.push(fact(
                ValueInside,
                None,
                format!("{echoes} of {total} recorded uses returned the value recognizably and were scrubbed; a value that leaves a use in changed form cannot be recognized"),
            ));

            // A restart or clock adjustment can make even a later-dated read stale.
            // Report a missing read first, then a stale one, then the oldest fresh one.
            let freshness = bounds.revocation_feed_freshness();
            let up = self.uptime();
            let feed = records.iter().map(|record| {
                let read = record.feed.as_ref()?.complete_read()?;
                Some((read.is_fresh(now, up, freshness), read.at()))
            }).min().flatten();
            let condition = Bound(Param::RevocationFeedFreshness);
            facts.push(CustodyFact {
                at: feed.map(|(_, at)| at),
                within: Some(freshness),
                ..if records.is_empty() {
                    fact(condition, None, "no secret is held here whose revocations would be read")
                } else if let Some((fresh, _)) = feed {
                    fact(condition, Some(fresh), "if any feed is stale, its read time is shown, otherwise the oldest read time")
                } else {
                    fact(condition, Some(false), "the revocations of a secret held here were never read")
                }
            });
            let monitors: Vec<_> = records
                .iter()
                .filter_map(|record| state.authority.get(&record.bundle.policy.handle))
                .flat_map(|watch| watch.targets.values())
                .collect();
            let cadence = bounds.orp_monitor_cadence();
            let oldest = monitors.iter().map(|monitor| monitor.last()).min();
            let condition = Bound(Param::OrpMonitorCadence);
            facts.push(CustodyFact {
                at: oldest,
                within: Some(cadence),
                ..match oldest {
                    Some(at) => fact(condition, Some(at.is_fresh(now, cadence)), "the issuer's list of authority compared longest ago"),
                    None => fact(condition, None, "no secret held here can create authority that its issuer lists"),
                }
            });
            let ledgers: Vec<_> = records
                .iter()
                .filter_map(|record| state.registry.ledgers().get(&record.lineage))
                .collect();
            let condition = Bound(Param::QL);
            facts.push(if ledgers.is_empty() {
                fact(condition, None, "no secret is held here whose leakage would be counted")
            } else {
                let spent = ledgers.iter().map(|ledger| ledger.spent_bits()).fold(0.0, f64::max);
                let restored = state.meta.restored_at.is_some();
                fact(
                    condition,
                    Some(!restored && ledgers.iter().all(|ledger| ledger.spent_bits() <= f64::from(ledger.cap()))),
                    if restored {
                        "this custodian was restored from an earlier state, so its count of leaked bits can be short".to_owned()
                    } else {
                        format!("the most any of {} lineages leaked is {spent:.1} bits, none past its own cap", ledgers.len())
                    },
                )
            });
            for (parameter, what) in [
                (Param::TwinGateReissue, "a mismatched pair is issued again once, then the operation is quarantined"),
                (Param::TwinComparisonCoverage, "every call of a twin-gated use is compared"),
            ] {
                facts.push(fact(
                    Bound(parameter),
                    (!covered.is_empty()).then(|| covered.iter().all(|met| *met)),
                    if covered.is_empty() { "no use here is compared with a twin" } else { what },
                ));
            }
            Ok(facts)
        })
        .await
    }
}
