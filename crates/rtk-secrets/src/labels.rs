//! Normative handle wording (§20, Appendix G) and honest assurance inputs. These are
//! claims about the design; S2's protocol evidence remains `unreviewed` in this build.
use crate::budget::BudgetMode;
use crate::custody::{CarryMode, CryptoOutput, Custody, KindBasis};
use crate::epoch::OperatorGuarantee;
use crate::ledger::LeakageLedger;
use crate::machine::UseState;
use crate::policy::UsePolicy;
use rtk_crypto::{KeyClass, StatementClass};
use rtk_types::{
    EnforcementClass, EvidenceStatus, HandleUse, LineageId, MraClass, SecretHandle, Seq, Timestamp,
    UseClass,
};
use serde::{Deserialize, Serialize};
pub const KEY_BOUND: &str = "never given to your agent; the destination never holds the key";
pub const TWIN_GATED: &str = "never given to your agent; if the destination reflects it per request without singling out one of the two keys, your agent's chance of learning m bits before detection is at most 2^−m for a near-uniform projected field, and in general at most p_f = Pr[f(primary)=f(twin)] for that field, shown on the handle. A destination holds the bearer value and can return a function of it, or disclose it, undetected.";
pub const OTHER_BEARER: &str = "never given to your agent; secret from it only if the destination does not reflect it (reviewed, not tested)";
pub const PASS_THROUGH: &str = "never given to your agent, but not secret from it if it tries";
pub const DESTINATION_HOLDS_VALUE: &str = "the destination holds the value.";
pub const BEARER_AUTHORITY: &str = "the destination holds independently exercisable authority until the issuer expires or revokes it.";
/// Why a read is no longer compared with its twin's.
pub const TWINS_DIFFERED: &str = "this secret and its twin were answered differently twice, so the destination's answers may tell something about the value.";
/// What brings the comparison back.
pub const NEW_PAIR: &str =
    "To have reads compared again, replace the secret with a newly issued pair.";
/// What the comparison cannot tell from an ordinary failure.
pub const UNANSWERED_IS_NO_MISMATCH: &str = "a connection that ends before the destination answers counts as a failure, not as a difference. A destination could end one on purpose, and that isn't noticed.";
pub const MRA3_CONDITION: &str = "mediated writes/twinless reads: reviewed, not tested (T-DNR)";
pub const WRITE_RESIDUAL: &str = "write side effects: reviewed, not tested (T-ORP-CHANNEL)";
pub const CHARGED_SCOPE: &str = "Q_L covers charged channels only: veiled output, C1, C3, C4, declared predicates, and charged mode; it does not cover uncharged MRA-1/2/3 mediated responses.";
pub fn opacity(class: UseClass, cap: u32, colluding: bool) -> String {
    match class {
        UseClass::Veiled => format!(
            "never given to your agent; it can learn at most {cap} bits about the live value through charged channels"
        ),
        UseClass::Mediated(MraClass::Mra1) => KEY_BOUND.into(),
        _ if colluding => DESTINATION_HOLDS_VALUE.into(),
        UseClass::Mediated(MraClass::Mra2) => TWIN_GATED.into(),
        UseClass::Mediated(MraClass::Mra3) => OTHER_BEARER.into(),
        UseClass::Mediated(MraClass::Mra4) => PASS_THROUGH.into(),
        _ => DESTINATION_HOLDS_VALUE.into(),
    }
}
/// `reviewed` is whether an independent review of the custodian is recorded for this build:
/// until then nothing here is called enforced (§22.3).
pub fn carry_assurance(mode: CarryMode, reviewed: bool) -> &'static str {
    match mode {
        CarryMode::S2Bound if reviewed => {
            "Containment enforced; opacity by MRA class. Both conditional on the custodian and enforcement class on the path of use."
        }
        CarryMode::S2Contained if reviewed => {
            "Containment; opacity none: reveal-equivalent against an agent that tries."
        }
        CarryMode::S1 => "Enforced, cryptographically. The carrier could never read it.",
        CarryMode::S2Bound => "Containment and opacity by MRA class; unreviewed.",
        CarryMode::S2Contained => {
            "Containment; opacity none: reveal-equivalent against an agent that tries; unreviewed."
        }
        CarryMode::S3 => {
            "Advisory, no bound. \"Directed not to read it\" is an instruction, not a control."
        }
    }
}
/// Who may have the value shown, where the policy lets anybody (§7.11, S3).
pub fn readable(reveal: crate::policy::Reveal) -> Option<String> {
    use crate::policy::Reveal;
    let who = match reveal {
        Reveal::Never => return None,
        Reveal::Controller => "a recipient whose controller approves it",
        Reveal::HumanRecipient => "a person it is given to",
    };
    Some(format!(
        "The value can be shown to {who}. Then it is readable (S3): {}",
        carry_assurance(CarryMode::S3, false)
    ))
}
/// The count's claim. Without a recorded independent review of the custodian it names what the
/// count is built on and claims no enforcement (§22.3).
pub fn count_claim(mode: BudgetMode, reviewed: bool) -> &'static str {
    match mode {
        BudgetMode::Partitioned if !reviewed => {
            "Counted, but unproven in this build: the custodian is unreviewed. The count relies on no undetected custodian rollback; duplicate slice ordinals contradict the space. Offline only within revocation-feed freshness."
        }
        BudgetMode::Sequenced if !reviewed => {
            "Counted, but unproven in this build: the custodian is unreviewed. The count relies on the sequencer not equivocating; two winning reservations for a slot contradict the space. Requires the sequencer for every use."
        }
        BudgetMode::None => "No count; expiry and per-custodian rate apply.",
        BudgetMode::Partitioned => {
            "Enforced-conditional on no undetected custodian rollback; duplicate slice ordinals contradict the space. Offline only within revocation-feed freshness."
        }
        BudgetMode::Sequenced => {
            "Enforced-conditional on the sequencer not equivocating; two winning reservations for a slot contradict the space. Requires the sequencer for every use."
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerStatement {
    pub lineage: LineageId,
    pub entropy: u32,
    pub cap: u32,
    pub spent_factor: u64,
    pub reserved_factor: u64,
    pub sequence: Seq,
    pub at: Timestamp,
}
impl LedgerStatement {
    /// Compare authenticated statements in sequence order. Reservations may resolve,
    /// but spent leakage, the entropy minimum and the creator cap cannot roll back. Two of one
    /// sequence differ in nothing but their time.
    pub fn verify_successor(&self, previous: &Self) -> crate::Result<()> {
        if self.lineage != previous.lineage
            || self.sequence < previous.sequence
            || self.sequence == previous.sequence
                && (
                    self.entropy,
                    self.cap,
                    self.spent_factor,
                    self.reserved_factor,
                ) != (
                    previous.entropy,
                    previous.cap,
                    previous.spent_factor,
                    previous.reserved_factor,
                )
            || self.at < previous.at
            || self.entropy > previous.entropy
            || self.cap > previous.cap
            || previous.spent_factor == 0
            || self.spent_factor < previous.spent_factor
            || !self.spent_factor.is_multiple_of(previous.spent_factor)
            || self.reserved_factor == 0
        {
            return Err(crate::Error::policy(
                "contradicted: non-monotone leakage statement",
            ));
        }
        Ok(())
    }
    pub fn capture(l: &LeakageLedger, sequence: Seq, at: Timestamp) -> Self {
        Self {
            lineage: l.id(),
            entropy: l.entropy(),
            cap: l.cap(),
            spent_factor: l.spent_factor(),
            reserved_factor: l.reserved_factor(),
            sequence,
            at,
        }
    }
}
impl rtk_proto::Statement for LedgerStatement {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.secret.leak-ledger", KeyClass::Device)
    }
}
#[derive(Clone, Debug)]
pub struct HandlePanel {
    pub handle: SecretHandle,
    pub mode: CarryMode,
    pub custody: Custody,
    pub evidence: EvidenceStatus,
    pub kind_basis: KindBasis,
    pub lineage: LineageId,
    pub spent_bits: f64,
    pub remaining_bits: f64,
    pub cap: u32,
    pub recovery_probability: f64,
}
#[derive(Default)]
pub struct HandleEvidence<'a> {
    /// Current adapter evidence keyed by policy use name. Supply this for bound uses so
    /// reflection quarantine and twin fallback replace the original admission claim.
    pub adapters:
        Option<&'a std::collections::BTreeMap<String, crate::machine::AdapterAdmission<'a>>>,
    /// Select the custodian's slice balance; None shows the complete snapshot. Sequenced
    /// policies always show the shared count as this custodian last knew it.
    pub custodian: Option<crate::CustodianId>,
    pub recovery: Option<&'a crate::registry::Recovery>,
    pub version: Option<&'a crate::registry::VersionRecord>,
    pub authority_possibly_live: bool,
    /// Whether an independent review of the custodian is recorded for this build (§22.3).
    pub custody_reviewed: bool,
}
pub const AUTHORITY_POSSIBLY_LIVE: &str = "authority possibly live.";
pub const PROBE_EVIDENCED: &str = "probe-evidenced, not issuer-confirmed";
pub const CLAIMED_REVOKED: &str = "claimed revoked";
pub const ISSUER_CONFIRMED: &str = "replaced value: revoked, confirmed by its issuer";
type Adapters<'a, 'b> =
    Option<&'a std::collections::BTreeMap<String, crate::machine::AdapterAdmission<'b>>>;

fn current_class(
    u: &crate::policy::UseClause,
    p: &UsePolicy,
    l: &LeakageLedger,
    adapters: Adapters<'_, '_>,
) -> UseClass {
    adapters
        .and_then(|a| a.get(&u.name))
        .map_or(u.class, |a| a.effective_class(u, l.id(), p.creator))
}

/// What the policy and its adapters make of each use, the same for the handle a secret is published
/// with and for the one a custodian shows that holds it (§7.11).
pub fn use_labels(
    p: &UsePolicy,
    l: &LeakageLedger,
    adapters: Adapters<'_, '_>,
    colluding: bool,
    enforcement: Option<EnforcementClass>,
) -> Vec<String> {
    let mut labels: Vec<_> = readable(p.reveal).into_iter().collect();
    if l.tier() == crate::ledger::Tier::L {
        labels.push(format!(
            "whole-value comparison recovery bound N_try · 2^−H = {}, counting the comparisons made here",
            l.candidate_recovery_probability()
        ));
    }
    if p.acknowledgments.same_host_custody {
        labels.push("acknowledged: same-host-custody".into());
    }
    for u in &p.uses {
        let class = current_class(u, p, l, adapters);
        labels.push(match enforcement {
            Some(level) => format!("Use {:?} ({class}), enforcement {level}.", u.name),
            None => format!("Use {:?} ({class}).", u.name),
        });
        let adapter = adapters.and_then(|a| a.get(&u.name));
        if let Some(a) = adapter {
            if class == UseClass::Mediated(MraClass::Mra2)
                && a.reviewed
                && !a.quarantined(u)
                && !colluding
                && let Some(bound) = a.twin.and_then(crate::twin::TwinGate::worst_bound)
            {
                labels.push(format!(
                    "worst admissible compared field p_f = {}",
                    bound.probability()
                ));
            }

            if class == UseClass::Mediated(MraClass::Mra2) {
                labels.push(format!("{}: {UNANSWERED_IS_NO_MISMATCH}", u.name));
            }
            if let Some(gate) = a
                .twin
                .filter(|gate| gate.fallback() && gate.matches(u, l.id(), p.creator))
            {
                let now = if gate.nothing_left() {
                    "No more reads are made with it, and each one asked for answers `sealed`."
                } else {
                    "Its reads are no longer compared (MRA-3) and leave out what differed."
                };
                labels.push(format!("{}: {TWINS_DIFFERED} {now} {NEW_PAIR}", u.name));
            }

            match (a.crypto_output, &a.signing_authority) {
                (Some(CryptoOutput::PublicDecryption), _) if l.tier() != crate::ledger::Tier::L => {
                    labels.push("read right over everything encrypted to that key".into());
                }
                // A MAC comparison takes a candidate tag and releases only a verdict.
                (Some(CryptoOutput::Mac), _) if a.whole_value_candidate => {
                    labels.push("your agent can check a presented webhook signature, receiving only the verdict".into());
                }
                (
                    Some(
                        CryptoOutput::PublicSignature
                        | CryptoOutput::AttachedSignature
                        | CryptoOutput::Mac,
                    ),
                    Some((objects, principal)),
                ) if a.key_bound => {
                    labels.push(format!(
                        "your agent can cause the gate to sign {objects} as {principal} within budget"
                    ));
                }
                _ => {}
            }
            if l.tier() == crate::ledger::Tier::L && a.reads_own_verifier {
                labels.push(rtk_types::REVEAL_EQUIVALENT_LABEL.into());
            }
        }

        let charged = u.charged
            || p.require_charged
            || p.high_value && class == UseClass::Mediated(MraClass::Mra3);
        if matches!(u.form, crate::policy::UseForm::Bound { .. }) && adapter.is_none() {
            labels.push(format!(
                "{}: Unavailable: current adapter evidence missing",
                u.name
            ));
        } else if adapter.is_some_and(|a| !a.crypto_metadata_complete()) {
            labels.push(format!(
                "{}: Unavailable: crypto authority or output metadata missing",
                u.name
            ));
        } else if adapter.is_some_and(|a| a.quarantined(u)) {
            labels.push(format!(
                "{}: Unavailable: adapter quarantined (orp-reflection-detected)",
                u.name
            ));
        } else if adapter.is_some_and(|a| !a.reviewed)
            && class != UseClass::Mediated(MraClass::Mra4)
        {
            labels.push(format!("{}: Unavailable: adapter unreviewed", u.name));
        } else if class == UseClass::Veiled && !l.guarantee_available() {
            labels.push("never given to your agent; charged-channel guarantee unavailable".into());
        } else if charged && class == UseClass::Mediated(MraClass::Mra3) && !colluding {
            labels.push(if l.guarantee_available() {
                opacity(UseClass::Veiled, l.cap(), false)
            } else {
                "never given to your agent; charged-channel guarantee unavailable".into()
            });
        } else {
            labels.push(opacity(class, l.cap(), colluding));
        }
        if class == UseClass::Mediated(MraClass::Mra3)
            && !charged
            && adapter.is_some_and(|a| !a.quarantined(u) && a.reviewed)
        {
            labels.push(MRA3_CONDITION.into());
        }
        if !matches!(
            u.class,
            UseClass::Mediated(MraClass::Mra1) | UseClass::Veiled
        ) {
            labels.push(DESTINATION_HOLDS_VALUE.into());
            labels.push(BEARER_AUTHORITY.into());
        }
        if let Some(rate) = u.rate
            && let Ok(total) = rate.aggregate(
                p.recipients
                    .iter()
                    .map(|r| r.custodian)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
            )
        {
            labels.push(format!(
                "{}: per-custodian rate {}/{} ms; aggregate {}/{} ms",
                u.name,
                rate.count,
                rate.per.as_millis(),
                total.count,
                total.per.as_millis()
            ));
        }
    }
    labels
}

/// Custodian-state labels, never an agent's claim. `colluding` is the observed destination
/// condition (MRA-5), not an admission class. It cannot remove MRA-1's key-bound guarantee.
#[allow(clippy::too_many_arguments)] // Projections from separate trusted decision machines.
pub fn handle_panel(
    name: String,
    p: &UsePolicy,
    state: &UseState,
    l: &LeakageLedger,
    mode: CarryMode,
    custody: Custody,
    enforcement: EnforcementClass,
    operator: &OperatorGuarantee,
    colluding: bool,
    evidence: &HandleEvidence<'_>,
) -> HandlePanel {
    // The count claim follows the counts this custodian enforces, not whichever policy the
    // caller renders: a refused rotation never shows the newer policy's claim.
    let mut labels = vec![
        carry_assurance(mode, evidence.custody_reviewed).into(),
        CHARGED_SCOPE.into(),
        count_claim(state.counts().mode(), evidence.custody_reviewed).into(),
        rtk_types::SECRET_END_NOTICE.into(),
    ];
    if state.held_generation() != state.generation() {
        labels.push(format!(
            "Unavailable: generation {} could not be applied; uses are refused until the creator signs a newer generation",
            state.held_generation().0
        ));
    }
    if let OperatorGuarantee::Unavailable(reason) = operator {
        labels.push((*reason).into());
    }
    if evidence.authority_possibly_live {
        labels.push(AUTHORITY_POSSIBLY_LIVE.into());
    }
    if state.write_residual() {
        labels.push(WRITE_RESIDUAL.into());
    }
    if let Some(recovery) = evidence.recovery {
        labels.extend(recovery_labels(
            &name,
            p.generation.0,
            evidence.version,
            l,
            recovery,
        ));
    }
    if let Some(version) = evidence.version {
        labels.push(format!(
            "creation path {:?}; importer {}; opacity not claimed toward the importer",
            version.origin, version.importer
        ));
    }
    labels.extend(use_labels(
        p,
        l,
        evidence.adapters,
        colluding,
        Some(enforcement),
    ));
    for agent in state.revealed_agents() {
        labels.push(format!("revealed by equivalence to {agent}"));
    }
    if state.rotate_at_source() {
        labels.push("rotate the credential at its source".into());
    }
    if !l.guarantee_available() {
        labels.push(format!(
            "Unavailable: actual recovery bound 2^({} − {})",
            l.spent_bits(),
            l.entropy()
        ));
    }
    let kind_basis = KindBasis::observed(p.evidence.recognized_kind.is_some());
    labels.push(kind_basis.label().to_owned());
    let handle = SecretHandle::new(
        p.handle,
        name,
        p.evidence.kind,
        p.uses
            .iter()
            .map(|u| HandleUse {
                name: u.name.clone(),
                class: current_class(u, p, l, evidence.adapters),
                enforcement,
            })
            .collect(),
        state.remaining_count(evidence.custodian),
        p.expires,
        labels,
    );
    HandlePanel {
        handle,
        mode,
        custody,
        evidence: if evidence.custody_reviewed {
            EvidenceStatus::Reviewed
        } else {
            EvidenceStatus::Unreviewed
        },
        kind_basis,
        lineage: l.id(),
        spent_bits: l.spent_bits(),
        remaining_bits: l.available_bits(),
        cap: l.cap(),
        recovery_probability: l.recovery_probability(),
    }
}
/// The same Appendix G account for held and newly published credentials.
pub fn recovery_labels(
    name: &str,
    generation: u64,
    version: Option<&crate::registry::VersionRecord>,
    l: &LeakageLedger,
    recovery: &crate::registry::Recovery,
) -> Vec<String> {
    let mut labels = Vec::new();
    if let Some(version) = version
        && generation > 1
    {
        labels.push(if version.independent_replacement {
            independent_replacement(name, generation, recovery)
        } else {
            non_independent_rotation(name, generation, &l.id().to_string(), l)
        });
    }
    labels.push(if recovery.guarantee_available {
            format!("slot recovery bound {}; unevidenced live values {}", recovery.probability, recovery.unevidenced_live_values)
        } else {
            format!("Unavailable: slot recovery bound withdrawn; actual recovery estimate {}; unevidenced live values {}", recovery.probability, recovery.unevidenced_live_values)
        });
    for (_, _, death) in &recovery.terms {
        match death {
            crate::registry::Death::ProbeEvidenced => labels.push(PROBE_EVIDENCED.into()),
            crate::registry::Death::ClaimedRevoked => labels.push(CLAIMED_REVOKED.into()),
            _ => {}
        }
    }
    labels
}

pub fn non_independent_rotation(
    name: &str,
    version: u64,
    lineage_name: &str,
    l: &LeakageLedger,
) -> String {
    format!(
        "{name} (v{version}), lineage {lineage_name}: {}/{} spent, non-independent rotation.",
        l.spent_bits(),
        l.cap()
    )
}
pub fn independent_replacement(
    name: &str,
    version: u64,
    recovery: &crate::registry::Recovery,
) -> String {
    if !recovery.guarantee_available {
        return format!("{name} (v{version}), independent; recovery bound unavailable.");
    }
    let terms: Vec<_> = recovery
        .terms
        .iter()
        .map(|(_, p, _)| {
            if *p == 0.0 {
                return "< 2^−1074".to_owned();
            }
            let exponent = p.log2();
            if exponent < 0.0 {
                format!("2^−{}", -exponent)
            } else {
                format!("2^{exponent}")
            }
        })
        .collect();
    let previous = if terms.len() > 1 {
        "previous key unevidenced: "
    } else {
        ""
    };
    format!(
        "{name} (v{version}), independent; {previous}recovery bound {}.",
        terms.join(" + ")
    )
}
