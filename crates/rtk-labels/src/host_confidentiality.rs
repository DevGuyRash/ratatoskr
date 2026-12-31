//! Host confidentiality as an answer (§3.4, §3.5, §3.9). The label of a space and the answer about
//! the guarantee are one computation: [`crate::labels::evaluate`] and the reductions decide, and
//! this module only says what each condition of that same decision rests on.
use crate::LabelDecision;
use crate::basis::{self, Basis};
use crate::guarantees::Observations;
use crate::inventory::{DeclarationFreshness, PlaintextInventory};
use crate::labels::{DisclosurePath, LabelInputs};
use rtk_types::{Param, Timestamp};

/// What the label of one space was computed from, and the result.
pub struct Assessed<'a> {
    pub input: &'a LabelInputs,
    /// After the reductions of §23.3 and the qualification by the history, as every surface shows it.
    pub decision: &'a LabelDecision,
    /// For a bridged pair, who reads everything in it. Its label is never better than sealed.
    pub bridged: Option<&'a str>,
    pub inventory: &'a PlaintextInventory,
    /// Whether the admission record of every present device is held here.
    pub admission_known: bool,
}

/// How many members a line names before it only counts the others.
const NAMED: usize = 8;

fn named(items: Vec<String>) -> String {
    let more = items.len().saturating_sub(NAMED);
    let mut text = items.into_iter().take(NAMED).collect::<Vec<_>>().join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

/// Path 4 of §3.4. It holds as far as declared: a service nobody declared cannot be seen.
pub fn host_path(seen: &Assessed<'_>, now: Timestamp) -> (Option<bool>, Basis) {
    let open: Vec<_> = seen.decision.host_paths().map(str::to_owned).collect();
    if seen.input.broker_readable {
        return (
            Some(false),
            Basis::now("the host runs the space's server in clear"),
        );
    }
    if let Some(reads) = seen.bridged {
        return (Some(false), Basis::now(reads));
    }
    if !open.is_empty() {
        return (
            Some(false),
            Basis::now(format!("the host can read by: {}", named(open))),
        );
    }
    let missing: Vec<_> = seen
        .inventory
        .members
        .iter()
        .filter(|member| member.freshness != DeclarationFreshness::Current)
        .map(|member| {
            let state = match member.freshness {
                DeclarationFreshness::Missing => "missing",
                _ => "out of date",
            };
            format!("{} on device {} ({state})", member.member, member.device)
        })
        .collect();
    if !missing.is_empty() {
        return (
            None,
            Basis::now(format!(
                "no current declaration of where content goes from {}",
                named(missing)
            )),
        );
    }
    let unnamed: Vec<_> = seen
        .inventory
        .members
        .iter()
        .filter(|member| !member.unknown_paths.is_empty())
        .map(|member| format!("{} on device {}", member.member, member.device))
        .collect();
    if !unnamed.is_empty() {
        return (
            None,
            Basis::now(format!(
                "declared paths whose operator is not known, by {}",
                named(unnamed)
            )),
        );
    }
    if !seen.input.operator.held {
        return (
            None,
            Basis::now("the server's signed statement of what it runs is not held here"),
        );
    }
    if seen.inventory.members.is_empty() {
        return (
            None,
            Basis::now("the members' declarations are not held here"),
        );
    }
    let oldest = seen
        .inventory
        .members
        .iter()
        .filter_map(|member| member.age)
        .max()
        .unwrap_or_default();
    let declared = seen
        .inventory
        .members
        .iter()
        .map(|member| format!("{} on device {}", member.member, member.device))
        .collect();
    let mut basis = Basis::now(format!(
        "as far as declared: neither the server's signed statement nor the declarations of {} name one; an undeclared one cannot be seen",
        named(declared)
    ));
    // The oldest one bounds how current the whole answer is.
    basis.at = now.checked_sub(oldest);
    basis.age = Some(oldest);
    basis.bound = Some("each within the interval its member declared".into());
    (Some(true), basis)
}

impl Observations {
    /// The five conditions of `host-confidentiality`, each from the decision the label shows.
    pub fn host_confidentiality(&mut self, seen: &Assessed<'_>, now: Timestamp) {
        self.key_transparency(seen, now);
        let open = |path| {
            seen.decision
                .open_paths
                .iter()
                .any(|open| open.path == Some(path))
        };
        let held = seen.input.operator.held;
        let host_admits = open(DisclosurePath::HostSatisfiableAdmission)
            || open(DisclosurePath::FraudulentDevice);
        // An incomplete roster or a missing declaration cannot certify a closed path.
        if open(DisclosurePath::FraudulentDevice) || seen.admission_known && (host_admits || held) {
            self.observe(
                basis::HOST_INDEPENDENT,
                !host_admits,
                Basis::now(if host_admits {
                    "the host alone could have admitted a device of this space"
                } else {
                    "every admission held here needed somebody beside the host, by its own signed statement of what it runs"
                }),
            );
        } else {
            self.unknown(
                basis::HOST_INDEPENDENT,
                Basis::now(if seen.admission_known {
                    "the server's signed statement of what it runs is not held here"
                } else {
                    "how some device was admitted is not held here"
                }),
            );
        }
        match host_path(seen, now) {
            (Some(holds), basis) => self.observe(basis::NO_HOST_PATH, holds, basis),
            (None, basis) => self.unknown(basis::NO_HOST_PATH, basis),
        }
        let release = &seen.input.operator;
        if release.declares_release_signer || seen.input.release_trust_independent {
            self.observe(
                basis::RELEASE_INDEPENDENT,
                !open(DisclosurePath::HostServedClient),
                Basis::now(if release.declares_release_signer {
                    "the host's signed statement names it as a signer of releases"
                } else {
                    "the release signers trusted here are none of the host's"
                }),
            );
        } else {
            self.unknown(
                basis::RELEASE_INDEPENDENT,
                Basis::now("who signs this program's releases was not checked here"),
            );
        }
    }

    fn key_transparency(&mut self, seen: &Assessed<'_>, now: Timestamp) {
        let kt = &seen.input.kt;
        let unavailable = &seen.decision.unavailable_bounds;
        let conditions = [
            (Param::KtMaxStaleness, basis::KT_FRESH),
            (Param::KtWitnessK, basis::KT_WITNESSED),
        ];
        if let Some(at) = kt.head_at {
            let held = Basis::since("the key log head held here", at, now).within(kt.max_staleness);
            let signed = Basis::since(
                format!(
                    "{} independent witnesses signed that head and {} are required",
                    kt.independent_witnesses, kt.required_witnesses
                ),
                at,
                now,
            );
            let holds = [
                (kt.fresh(now), held),
                (kt.independent_witnesses >= kt.required_witnesses, signed),
            ];
            for ((parameter, name), (holds, basis)) in conditions.into_iter().zip(holds) {
                let holds = holds && !unavailable.contains(&parameter);
                self.observe(name, holds, basis.clone());
                self.observe_bound(parameter, holds, basis);
            }
        } else {
            for (parameter, name) in conditions {
                let basis = Basis::now("no witnessed head of the key log is held here");
                self.unknown(name, basis.clone());
                self.unknown_bound(parameter, basis);
            }
        }
        for &parameter in unavailable {
            if self.parameters.get(&parameter) == Some(&false) {
                continue;
            }
            let basis = Basis::now("this space's settings or evidence break the bound");
            self.observe_bound(parameter, false, basis.clone());
            if let Some((_, name)) = conditions.iter().find(|(bound, _)| *bound == parameter) {
                self.observe(name, false, basis);
            }
        }
    }
}
