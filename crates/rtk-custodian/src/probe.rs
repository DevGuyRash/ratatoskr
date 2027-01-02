//! Evidence that a replaced credential is dead, where its issuer can neither be asked nor says
//! when it ends (PRD §7.11 R-IND′ "Freezing the old lineage").
//!
//! The creator gives the propagation bound that the issuer documents. From then on the custodian
//! sends the old value, at times nobody can predict, to every destination its policy pinned: the
//! last ordinary read made there, or the one read the policy or the adapter leaves no choice in.
//! Only an unbroken run of `401` from all of them that lasts the bound is evidence. Any other
//! answer starts the run again, and a destination that cannot be reached says nothing either way.
//! The evidence is provisional: a destination may tell a probe from a use, so the old term stays
//! in the recovery sum, labeled "probe-evidenced, not issuer-confirmed". A probe is cleanup. It
//! releases nothing, is never charged, and is no use of the frozen lineage.
use crate::adapter::{AdapterManifest, HttpPlan, ParamMap, Plan, PlanInput};
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use rtk_env::log::{Step, note};
use rtk_proto::SecretEnvelope;
use rtk_secrets::VersionId;
use rtk_secrets::policy::{Destination, ParameterRule, UseClause, UseForm, UsePolicy};
use rtk_secrets::registry::DeathEvidence;
use rtk_types::{DurationMs, EffectClass, Outcome, PrincipalId, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

/// The replaced values kept for probes, the newest of one handle.
const KEPT: usize = 4;
/// The longest parameters of an ordinary read that are remembered.
const MAX_PARAMETERS: usize = 4096;
/// The longest propagation bound a creator may state.
const LONGEST_BOUND: DurationMs = DurationMs::from_days(30);
/// The shortest and longest wait between two probes.
const SHORTEST_WAIT: DurationMs = DurationMs::from_secs(30);
const LONGEST_WAIT: DurationMs = DurationMs::from_days(1);
/// How long one probe may take.
const DEADLINE: Duration = Duration::from_secs(10);

/// The parameters of the last ordinary read under each use, as its passport carried them.
pub(crate) type Reads = BTreeMap<String, serde_bytes::ByteBuf>;

/// A value that an independent one replaced, kept sealed only to learn when it is dead.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Replaced {
    pub policy: UsePolicy,
    pub envelope: SecretEnvelope,
    reads: Reads,
    probes: Option<Probes>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Probes {
    bound: DurationMs,
    next: Timestamp,
    /// When the unbroken run of refusals by every destination began.
    refused_since: Option<Timestamp>,
}

/// What one round of probes heard.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Heard {
    AllRefused,
    Unreached,
    NotRefused,
}

struct Request {
    manifest: &'static AdapterManifest,
    destination: Destination,
    plan: HttpPlan,
}

/// Keep `policy`'s value, which a new lineage just replaced.
pub(crate) fn keep(
    replaced: &mut BTreeMap<VersionId, Replaced>,
    version: VersionId,
    policy: UsePolicy,
    envelope: Option<SecretEnvelope>,
    reads: Reads,
) {
    let Some(envelope) = envelope else {
        return;
    };
    replaced.insert(
        version,
        Replaced {
            policy,
            envelope,
            reads,
            probes: None,
        },
    );
    while replaced.len() > KEPT {
        let oldest = replaced
            .iter()
            .min_by_key(|(_, old)| old.policy.generation)
            .map(|(version, _)| *version);
        if let Some(oldest) = oldest {
            replaced.remove(&oldest);
        }
    }
}

/// Remember a read that succeeded as the ordinary traffic of its use.
pub(crate) fn remember(reads: &mut Reads, request: &rtk_proto::UseRequest) -> bool {
    let known = reads
        .get(&request.use_name)
        .is_some_and(|read| **read == request.parameters);
    if known || request.parameters.len() > MAX_PARAMETERS {
        return false;
    }
    reads.insert(
        request.use_name.clone(),
        serde_bytes::ByteBuf::from(request.parameters.clone()),
    );
    true
}

/// The one set of parameters `clause` admits, if it leaves no choice.
fn only(clause: &UseClause) -> Option<ParamMap> {
    clause
        .parameters
        .iter()
        .map(|(name, rule)| match rule {
            ParameterRule::Enumeration(values) if values.len() == 1 => {
                let value = values.first()?.clone();
                Some((name.clone(), rtk_secrets::policy::Parameter::Text(value)))
            }
            _ => None,
        })
        .collect()
}

/// A wait nobody can predict, so that a destination cannot expect the next probe.
fn wait(bound: DurationMs) -> DurationMs {
    let mut random = [0; 8];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::rand_core::OsRng, &mut random);
    let shortest = (bound.as_millis() / 8).max(SHORTEST_WAIT.as_millis());
    let longest = (bound.as_millis() / 2).max(2 * SHORTEST_WAIT.as_millis());
    let wait = shortest + u64::from_be_bytes(random) % (longest - shortest + 1);
    DurationMs::from_millis(wait.min(LONGEST_WAIT.as_millis()))
}

impl Custodian {
    /// A read for every destination `old` pinned, or the refusal of a policy with a destination
    /// that no read of this custodian's own reaches: nothing would ever evidence that one.
    async fn probe_requests(&self, old: &Replaced) -> Result<Vec<Request>> {
        let mut requests: Vec<Request> = Vec::new();
        for clause in &old.policy.uses {
            let reached = requests
                .iter()
                .any(|request| request.destination == clause.destination);
            if !reached && let Some(request) = self.probe_request(old, clause).await? {
                requests.push(request);
            }
        }
        let all = old.policy.uses.iter().all(|clause| {
            requests
                .iter()
                .any(|request| request.destination == clause.destination)
        });
        if !all || requests.is_empty() {
            return Err(Error::new(
                Outcome::CapabilityAbsent,
                "a destination of the old value has no read to try it with",
            ));
        }
        Ok(requests)
    }

    async fn probe_request(&self, old: &Replaced, clause: &UseClause) -> Result<Option<Request>> {
        let UseForm::Bound {
            adapter,
            operation,
            domain,
        } = &clause.form
        else {
            return Ok(None);
        };
        let Some(bound) = self.inner.adapters.get(adapter) else {
            return Ok(None);
        };
        let manifest = bound.manifest();
        let operation = manifest.operation(operation)?;
        let request = |plan| Request {
            manifest,
            destination: clause.destination.clone(),
            plan,
        };
        let params = match old.reads.get(&clause.name) {
            Some(read) => rtk_codec::from_slice::<ParamMap>(read).ok(),
            None => only(clause),
        };
        if clause.effect == EffectClass::E1
            && operation.content_max.is_none()
            && let Some(params) = params
        {
            let planner = bound.clone();
            let (clause, domain) = (clause.clone(), domain.clone());
            let (now, expires) = (self.now(), old.policy.expires);
            let planned = self
                .compute(move || {
                    planner.plan(&PlanInput {
                        fence: None,
                        model_reservation: None,
                        operation,
                        params: &params,
                        content: None,
                        clause: &clause,
                        domain: &domain,
                        caller: PrincipalId::from_bytes([0; 16]),
                        now,
                        expires,
                        ext_key: None,
                    })
                })
                .await?;
            if let Ok(Plan::Http(plan)) = planned
                && plan.credential
            {
                return Ok(Some(request(plan)));
            }
        }
        Ok(manifest.authority.map(|listing| request(listing.request())))
    }

    /// Start probing for a replaced value of `principal`'s, over the issuer's documented `bound`.
    pub(crate) async fn probe_replaced(
        &self,
        principal: PrincipalId,
        handle: SecretHandleId,
        version: VersionId,
        bound: DurationMs,
    ) -> Result<()> {
        if bound == DurationMs::ZERO || bound > LONGEST_BOUND {
            return Err(Error::malformed("a propagation bound of at most 30 days"));
        }
        let old = self
            .read(|state, _| {
                if !state.registry.replaced(version, handle, principal) {
                    return Err(Error::policy("not a replaced credential"));
                }
                state
                    .handles
                    .get(&handle)
                    .and_then(|record| record.replaced.get(&version))
                    .cloned()
                    .ok_or_else(|| {
                        Error::new(Outcome::NotFound, "the old value is no longer held here")
                    })
            })
            .await?;
        self.probe_requests(&old).await?;
        let next = self.now().saturating_add(wait(bound));
        self.transact(|txn, _| {
            let old = txn
                .handle_mut(&handle)
                .and_then(|record| record.replaced.get_mut(&version))
                .ok_or_else(|| Error::from(Outcome::NotFound))?;
            old.probes = Some(Probes {
                bound,
                next,
                refused_since: None,
            });
            Ok(())
        })
        .await
    }

    /// One pass over the replaced values: drop what is known to be dead, and probe what is due.
    pub async fn probe_replaced_values(&self) -> Result<()> {
        let now = self.now();
        let (dead, due) = self
            .read(|state, _| {
                let (mut dead, mut due) = (Vec::new(), Vec::new());
                for (handle, record) in &state.handles {
                    for (version, old) in &record.replaced {
                        let known = state.registry.version(*version).is_none_or(|known| {
                            known.death.retired()
                                || known.issuer_expires.is_some_and(|end| now >= end)
                        });
                        if known {
                            dead.push((*handle, *version));
                        } else if old.probes.is_some_and(|probes| now >= probes.next) {
                            due.push((*handle, *version, old.clone()));
                        }
                    }
                }
                Ok((dead, due))
            })
            .await?;
        if !dead.is_empty() {
            self.transact(|txn, _| {
                for (handle, version) in &dead {
                    if let Some(record) = txn.handle_mut(handle) {
                        record.replaced.remove(version);
                    }
                }
                Ok(())
            })
            .await?;
        }
        for (handle, version, old) in due {
            let heard = self.probe(&old).await?;
            self.record_probe(handle, version, heard).await?;
        }
        Ok(())
    }

    async fn probe(&self, old: &Replaced) -> Result<Heard> {
        // An adapter that a newer build no longer has leaves its destination unheard.
        let Ok(requests) = self.probe_requests(old).await else {
            return Ok(Heard::Unreached);
        };
        let value = self
            .open_envelope(old.envelope.clone(), old.policy.clone())
            .await?;
        let mut heard = Heard::AllRefused;
        for request in requests {
            // Nothing of the answer reaches a cell; only its status is looked at.
            let received = crate::usepath::Received::new(crate::usepath::Check::Unchecked);
            let sent = self.send_http(
                request.manifest,
                &request.destination,
                &request.plan,
                &value,
                &received,
            );
            match tokio::time::timeout(DEADLINE, sent).await {
                Ok(Ok((401, _))) => {}
                Ok(Ok(_)) => return Ok(Heard::NotRefused),
                Ok(Err(_)) | Err(_) => heard = Heard::Unreached,
            }
        }
        Ok(heard)
    }

    async fn record_probe(
        &self,
        handle: SecretHandleId,
        version: VersionId,
        heard: Heard,
    ) -> Result<()> {
        let now = self.now();
        let evidenced = self
            .transact(|txn, _| {
                let Some(record) = txn.handle_mut(&handle) else {
                    return Ok(false);
                };
                let Some(probes) = record
                    .replaced
                    .get_mut(&version)
                    .and_then(|old| old.probes.as_mut())
                else {
                    return Ok(false);
                };
                probes.next = now.saturating_add(wait(probes.bound));
                match heard {
                    Heard::NotRefused => probes.refused_since = None,
                    Heard::Unreached => return Ok(false),
                    Heard::AllRefused => {
                        let since = *probes.refused_since.get_or_insert(now);
                        if now < since.saturating_add(probes.bound) {
                            return Ok(false);
                        }
                        record.replaced.remove(&version);
                        txn.registry_mut().record_death(
                            version,
                            DeathEvidence::Probes {
                                authenticated: true,
                                all_pins: true,
                                propagation_elapsed: true,
                            },
                            now,
                        )?;
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .await?;
        if evidenced {
            note!(
                Info,
                Step::Custodian,
                "every destination refused a replaced credential for its propagation bound"
            );
        }
        Ok(())
    }
}
