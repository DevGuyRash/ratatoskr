//! §23.3 finite pairwise coverage, using rtk-labels' capability and parameter registries.
//! Planned rows never count as execution. Only successful scenario observations mark pairs.
use crate::{Error, FaultSchedule, run_case};
use rtk_labels::evidence::{
    EvidenceKind, EvidenceManifest, EvidenceRun, ResultRecord, ResultTarget, RunOutcome,
};
use rtk_types::{CapabilityId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type Configuration = BTreeMap<CapabilityId, String>;
/// Greedy pairwise covering array; indices are private planning coordinates, not protocol IDs.
/// Work is bounded before constructing the uncovered-pair set (128 axes, 32 classes per axis,
/// 100,000 pairs). Empty and singleton parameter sets also have one complete row.
pub fn covering_array(
    partitions: &BTreeMap<CapabilityId, Vec<String>>,
) -> Result<Vec<Configuration>, Error> {
    if partitions.len() > 128 {
        return Err(Error::Refused(Outcome::Overloaded));
    }
    let axes: Vec<_> = partitions.iter().collect();
    let mut count = 0usize;
    for (i, (id, classes)) in axes.iter().enumerate() {
        if rtk_types::capabilities::lookup(id.as_str()).is_none()
            || classes.is_empty()
            || classes.len() > 32
            || classes.iter().any(|c| c.is_empty() || c.len() > 128)
            || classes.iter().collect::<BTreeSet<_>>().len() != classes.len()
        {
            return Err(Error::Malformed);
        }
        for (_, other) in axes.iter().skip(i + 1) {
            count = count
                .checked_add(classes.len().saturating_mul(other.len()))
                .ok_or(Error::Refused(Outcome::Overloaded))?;
        }
    }
    if count > 100_000 {
        return Err(Error::Refused(Outcome::Overloaded));
    }
    let mut uncovered = BTreeSet::new();
    for (i, (_, classes)) in axes.iter().enumerate() {
        for (j, (_, other)) in axes.iter().enumerate().skip(i + 1) {
            for a in 0..classes.len() {
                for b in 0..other.len() {
                    uncovered.insert((i, a, j, b));
                }
            }
        }
    }
    let mut rows = Vec::new();
    while let Some(&(left, a, right, b)) = uncovered.first() {
        let mut row = vec![None; axes.len()];
        row[left] = Some(a);
        row[right] = Some(b);
        for (i, (_, classes)) in axes.iter().enumerate() {
            if row[i].is_some() {
                continue;
            }
            let best = (0..classes.len())
                .max_by_key(|value| {
                    row.iter()
                        .enumerate()
                        .filter(|(j, selected)| {
                            selected.is_some_and(|v| {
                                uncovered.contains(&if i < *j {
                                    (i, *value, *j, v)
                                } else {
                                    (*j, v, i, *value)
                                })
                            })
                        })
                        .count()
                })
                .ok_or(Error::Malformed)?;
            row[i] = Some(best);
        }
        uncovered.retain(|(i, a, j, b)| row[*i] != Some(*a) || row[*j] != Some(*b));
        rows.push(
            axes.iter()
                .enumerate()
                .map(|(i, (id, classes))| {
                    let value = row
                        .get(i)
                        .and_then(|v| *v)
                        .and_then(|v| classes.get(v))
                        .ok_or(Error::Malformed)?;
                    Ok(((*id).clone(), value.clone()))
                })
                .collect::<Result<_, Error>>()?,
        );
    }
    if rows.is_empty() {
        rows.push(
            axes.iter()
                .map(|(id, classes)| {
                    Ok((
                        (*id).clone(),
                        classes.first().ok_or(Error::Malformed)?.clone(),
                    ))
                })
                .collect::<Result<_, Error>>()?,
        );
    }
    Ok(rows)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CombinationRun {
    pub manifest: EvidenceManifest,
    pub planned_rows: Vec<Configuration>,
    pub observed_capabilities: BTreeSet<CapabilityId>,
}
pub(crate) const R0_LOCATOR: &str =
    "R0 locator and instructions give an upgrade path, truncated and cached pages grant nothing";
pub(crate) const R1_GATEWAY: &str =
    "R1 detects truncation, retries repeatable reads and preserves once consumption";
pub(crate) const R2_PASSPHRASE: &str =
    "R2 L2 requires both factors and rejects hostile work factors";
pub(crate) const R2_REPEATABLE: &str =
    "R2 Repeatable L1 verifies creator and content digest before release";
pub(crate) const REMOTE_TRUST: &str =
    "federated lookup needs fresh KT and independent witnesses for host confidentiality";
pub(crate) const SWAP_EFFECT: &str = "E3 swap leaves a single sink effect for reconciliation";
pub(crate) const WEBHOOK_RETRY: &str =
    "burn prevents restored webhook retry without erasing the possible disclosure";
pub(crate) const OFFLINE_REPLY: &str =
    "restored offline reply waits for burn catch-up and persists its redaction";
pub(crate) const RELAY_FORK: &str =
    "sequenced relay survives custodian restore and detects contradictory winners";
pub(crate) const DIRECT_NOTIFY: &str =
    "locked pair declares notify and cancels the notice after a signed burn";
pub(crate) const STALE_BUNDLE: &str =
    "stale bundle authority cannot dispatch signed E2 or E3 items";
pub(crate) const REFLECT_REDIRECT: &str =
    "reflecting adapter response at a redirect is never projected";
pub(crate) const DISCLOSURE_RESTORE: &str =
    "restored authority and attempt journals account for disclosure ledger";

/// Record only joint observations from a single execution. The manifest is unsigned
/// input to the evidence publisher, never a release attestation.
pub fn combination_report(build_hash: [u8; 32], seed: u64) -> Result<CombinationRun, Error> {
    let configuration = "rtk-harness: SQLite rehearsal with simulated journals, custody and destinations; PostgreSQL unproven";
    let manifest = EvidenceManifest::new(build_hash, configuration);
    let planned_rows = covering_array(&manifest.parameter_partitions)?;
    let schedule = FaultSchedule {
        boundary: crate::PersistenceBoundary::Pb3,
        broker: crate::store::CommitFault::AfterAppend,
        restore: crate::RestoreVariant::EvidenceJournalLost,
        external: crate::ExternalFake::Conforming,
        stance: rtk_types::E3Stance::AtMostOnce,
        network: crate::network::NetworkFaults::ALL,
    };
    let case = run_case(seed, schedule)?;
    let suite = crate::suite::run(seed)?;
    let intact = run_case(
        seed,
        FaultSchedule {
            restore: crate::RestoreVariant::JournalsIntact,
            ..schedule
        },
    )?;
    let observed = |scenario: &str, criterion: &str| {
        suite.get(scenario).is_some_and(|checks| {
            checks.iter().any(|(name, _)| name == criterion)
                && checks.iter().all(|(_, passed)| *passed)
        })
    };
    let canonical = case.passed()
        && [
            "external calls have an applied journal record",
            "authority journal PB-B",
            "partitioned relay conserves both custodians' allowance",
        ]
        .iter()
        .all(|criterion| case.criteria.get(*criterion) == Some(&true));
    // Each row is one joint observation. Even two observations in the same
    // scenario cannot establish the cross-product of their capabilities.
    let observations: &[(&str, &[&str], bool)] = &[
        (
            "canonical",
            &[
                "journal.evidence",
                "journal.authority.first",
                "secret.budget.partitioned",
            ],
            canonical,
        ),
        (
            "NG-13",
            &["secret.budget.sequenced", "secret.budget.partitioned"],
            observed("H-SEC-8", RELAY_FORK),
        ),
        (
            "NG-16",
            &["space.direct", "bridge.notify.fixed"],
            observed("H-LNK-9", DIRECT_NOTIFY),
        ),
        (
            "H-RCH-1",
            &["reach.r0", "link.l0"],
            observed("H-RCH-1", R0_LOCATOR),
        ),
        (
            "H-RCH-1",
            &["reach.r1", "link.l3"],
            observed("H-RCH-1", R1_GATEWAY),
        ),
        (
            "H-RCH-1",
            &["reach.r2", "link.l1"],
            observed("H-RCH-1", R2_REPEATABLE),
        ),
        (
            "H-RCH-1",
            &["reach.r2", "link.l2"],
            observed("H-RCH-1", R2_PASSPHRASE),
        ),
    ];
    let observed_capabilities: BTreeSet<_> = observations
        .iter()
        .filter(|(_, _, passed)| *passed)
        .flat_map(|(_, names, _)| names.iter())
        .map(|name| {
            rtk_types::capabilities::lookup(name)
                .map(|d| d.capability_id())
                .ok_or(Error::Malformed)
        })
        .collect::<Result<_, _>>()?;
    let mut results = Vec::new();
    for id in &observed_capabilities {
        let run = EvidenceRun {
            build_hash,
            configuration: configuration.into(),
            case: format!("combination/{id}/seed/{seed}"),
            completed_at: Timestamp::UNIX_EPOCH,
            target: ResultTarget::Capability(id.clone()),
            kind: EvidenceKind::Rehearsal,
            outcome: RunOutcome::Passed,
        };
        let bytes = rtk_codec::to_vec(&run)?;
        results.push(ResultRecord::from_artifact(
            format!("harness/combination/{id}"),
            &bytes,
        )?);
    }
    for pair in &manifest.pairs {
        let Some((source, _, _)) = observations.iter().find(|(_, names, passed)| {
            *passed && names.contains(&pair.first.as_str()) && names.contains(&pair.second.as_str())
        }) else {
            continue;
        };
        if manifest
            .parameter_partitions
            .get(&pair.first)
            .is_some_and(|c| c.len() == 1 && c[0] == pair.first_class)
            && manifest
                .parameter_partitions
                .get(&pair.second)
                .is_some_and(|c| c.len() == 1 && c[0] == pair.second_class)
        {
            let target = ResultTarget::Pair {
                first: pair.first.clone(),
                first_class: pair.first_class.clone(),
                second: pair.second.clone(),
                second_class: pair.second_class.clone(),
            };
            let run = EvidenceRun {
                build_hash,
                configuration: configuration.into(),
                case: format!(
                    "combination/{source}/seed/{seed}/pair/{}/{}",
                    pair.first, pair.second
                ),
                completed_at: Timestamp::UNIX_EPOCH,
                target,
                kind: EvidenceKind::Rehearsal,
                outcome: RunOutcome::Passed,
            };
            let bytes = rtk_codec::to_vec(&run)?;
            results.push(ResultRecord::from_artifact(
                format!("harness/pair/{}/{}", pair.first, pair.second),
                &bytes,
            )?);
        }
    }
    for (group, passed) in [
        ("NG-04", observed("H-FED-2", SWAP_EFFECT)),
        ("NG-05", observed("H-ADM-9", REMOTE_TRUST)),
        ("NG-07", observed("H-EFF-7", WEBHOOK_RETRY)),
        ("NG-09", observed("H-RPL-5", OFFLINE_REPLY)),
        ("NG-10", observed("H-OFF-2", STALE_BUNDLE)),
        (
            "NG-11",
            [&case, &intact]
                .iter()
                .all(|c| c.passed() && c.criteria.get(DISCLOSURE_RESTORE) == Some(&true)),
        ),
        ("NG-13", observed("H-SEC-8", RELAY_FORK)),
        ("NG-14", observed("H-SEC-4", REFLECT_REDIRECT)),
        ("NG-16", observed("H-LNK-9", DIRECT_NOTIFY)),
    ] {
        let run = EvidenceRun {
            build_hash,
            configuration: configuration.into(),
            case: format!("combination/{group}/seed/{seed}"),
            completed_at: Timestamp::UNIX_EPOCH,
            target: ResultTarget::Group(group.into()),
            kind: EvidenceKind::Rehearsal,
            outcome: if passed {
                RunOutcome::Passed
            } else {
                RunOutcome::Failed
            },
        };
        results.push(ResultRecord::from_artifact(
            format!("harness/group/{group}"),
            &rtk_codec::to_vec(&run)?,
        )?);
    }
    let manifest = EvidenceManifest::from_results(build_hash, configuration, results)?;
    Ok(CombinationRun {
        manifest,
        planned_rows,
        observed_capabilities,
    })
}
