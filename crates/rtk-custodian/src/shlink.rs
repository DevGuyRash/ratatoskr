//! PRD §13.7, Appendix E5. Only this holder can advance its live proof. A report is
//! an audit result, never input to a use. A restart therefore requires a new run.
use crate::adapter::{
    BoundAdapter, Finish, HttpPlan, PlanInput, Projection, StepResult,
    schema::{outside, shlink},
    shlink::{self as grammar, Action, Probe, Shared},
};
use crate::{Custodian, Result, usepath::Received, value::SecretValue};
use http::Method;
use rtk_net::Origin;
use rtk_secrets::policy::{Destination, UsePolicy};
use rtk_types::{DurationMs, Generation, PrincipalId, SecretHandleId, Timestamp};
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const TESTS: [Probe; 5] = [
    Probe::Lookup,
    Probe::Visits,
    Probe::List,
    Probe::Edit,
    Probe::Delete,
];

type Instance = (String, [u8; 32]);
type Slot = Arc<Mutex<Option<Run>>>;

// Serialize changes and sends at one pinned instance, never across unrelated origins.
#[derive(Default)]
pub(crate) struct Listings(Mutex<BTreeMap<Instance, Slot>>);

impl Listings {
    async fn slot(&self, instance: Instance, now: Timestamp) -> Slot {
        let mut slots = self.0.lock().await;
        slots.retain(|_, slot| {
            Arc::strong_count(slot) > 1
                || slot
                    .try_lock()
                    .is_ok_and(|s| s.as_ref().is_some_and(|r| now < r.until))
        });
        slots.entry(instance).or_default().clone()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Author {
    creator: PrincipalId,
    handle: SecretHandleId,
    generation: Generation,
}

impl From<&UsePolicy> for Author {
    fn from(policy: &UsePolicy) -> Self {
        Self {
            creator: policy.creator,
            handle: policy.handle,
            generation: policy.generation,
        }
    }
}

struct Run {
    id: String,
    owner: Author,
    challenger: Option<Author>,
    version: String,
    until: Timestamp,
    next: usize,
    failed: Option<&'static str>,
    reported: bool,
    // Only successful runs of this very version, per owner key. Retesting suspends
    // shared use. A failure, lost run or change of version drops all previous passes.
    passes: BTreeMap<Author, Timestamp>,
}

impl Run {
    fn pass(&self, author: Author, now: Timestamp) -> Option<Timestamp> {
        if !self.reported || self.failed.is_some() {
            return None;
        }
        self.passes
            .get(&author)
            .copied()
            .filter(|at| fresh(*at, now))
    }
}

struct Session<'a> {
    holder: &'a Custodian,
    destination: &'a Destination,
    value: &'a SecretValue,
    received: &'a Received,
}

impl Session<'_> {
    async fn send(&self, plan: HttpPlan) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        self.holder
            .send_http(
                &shlink::MANIFEST,
                self.destination,
                &plan,
                self.value,
                self.received,
            )
            .await
    }

    async fn version(&self) -> Result<String> {
        let mut health = grammar::request(Method::GET, "/rest/health".into(), vec![]);
        health.credential = false;
        // The public GET cannot have performed a pending write.
        let earlier = self.received.taken();
        let reply = self.send(health).await;
        self.received.untaken(earlier);
        let (status, body) = reply?;
        grammar::version(status, &body)
    }

    async fn intact(&self, origin: &Origin, slug: &str, until: Timestamp) -> Result<bool> {
        let plan = grammar::request(Method::GET, format!("/rest/v3/short-urls/{slug}"), vec![]);
        let (status, body) = self.send(plan).await?;
        Ok(status == 200 && grammar::intact(&body, origin, slug, until))
    }
}

const LIFETIME: DurationMs = DurationMs::from_mins(60);

fn fresh(checked: Timestamp, now: Timestamp) -> bool {
    checked <= now && now < checked.saturating_add(LIFETIME)
}

impl Custodian {
    // A missing or expired listing is already a refusal at admission, before a
    // spend. Execution checks again under the instance lock, with a live version.
    pub(crate) async fn shlink_listed(
        &self,
        plan: &Shared,
        destination: &Destination,
        policy: &UsePolicy,
    ) -> bool {
        let Destination::Origin {
            origin,
            identity_pin,
        } = destination
        else {
            return false;
        };
        if *identity_pin == [0; 32] {
            return false;
        }
        if !matches!(&plan.0, Action::Use(_)) {
            return true;
        }
        let slot = self
            .inner
            .shlink
            .slot((origin.clone(), *identity_pin), self.now())
            .await;
        slot.try_lock().is_ok_and(|state| {
            state
                .as_ref()
                .and_then(|run| run.pass(policy.into(), self.now()))
                .is_some()
        })
    }

    pub(crate) async fn execute_shlink(
        &self,
        shared: &Shared,
        input: &PlanInput<'_>,
        policy: &UsePolicy,
        value: &SecretValue,
        received: &Received,
    ) -> Result<Projection> {
        let destination = &input.clause.destination;
        let Destination::Origin {
            origin,
            identity_pin,
        } = destination
        else {
            return Err(outside());
        };
        if *identity_pin == [0; 32] {
            return Err(outside());
        }
        let instance = (origin.clone(), *identity_pin);
        let origin = Origin::parse(origin).map_err(|_| outside())?;
        let slot = self.inner.shlink.slot(instance, self.now()).await;
        let mut state = slot
            .try_lock()
            .map_err(|_| crate::Error::from(rtk_types::Outcome::Overloaded))?;
        let now = self.now();
        if now >= policy.expires {
            return Err(outside());
        }
        let author = Author::from(policy);
        let session = Session {
            holder: self,
            destination,
            value,
            received,
        };
        let operation = input.operation.name;
        match &shared.0 {
            Action::Use(http) => {
                let run = state.as_ref().ok_or_else(outside)?;
                let checked = run.pass(author, now).ok_or_else(outside)?;
                // No credential accompanies this check. Never resurrect a pass when a
                // version changes back or the health endpoint recovers.
                if !session.version().await.is_ok_and(|v| v == run.version) {
                    *state = None;
                    return Err(outside());
                }
                let send_at = self.now();
                if !fresh(checked, send_at) || send_at >= policy.expires {
                    return Err(outside());
                }
                if operation == "health" {
                    return shlink::project(operation, &json!({"version":run.version}));
                }
                let (status, body) = session.send(http.clone()).await?;
                let Finish::Output(result) = grammar::Adapter.finish(
                    input,
                    StepResult::Http {
                        status,
                        body: &body,
                    },
                )?
                else {
                    return Err(outside());
                };
                Ok(result)
            }
            Action::Begin(id) => {
                // Suspend previous passes until a full same-version retest succeeds.
                let previous = state.take();
                let until = now
                    .checked_add(DurationMs::from_mins(10))
                    .ok_or_else(outside)?
                    .min(policy.expires);
                let version = session.version().await?;
                let slug = format!("probe-{id}");
                let (status, body) = session.send(grammar::disposable(&slug, until)?).await?;
                if !(200..300).contains(&status)
                    || !grammar::intact(&body, &origin, &slug, until)
                    || !session.intact(&origin, &slug, until).await?
                {
                    return Err(outside());
                }
                let passes = previous
                    .filter(|run| run.reported && run.failed.is_none() && run.version == version)
                    .map(|run| run.passes)
                    .unwrap_or_default();
                *state = Some(Run {
                    id: id.clone(),
                    owner: author,
                    challenger: None,
                    version,
                    until,
                    next: 0,
                    failed: None,
                    reported: false,
                    passes,
                });
                shlink::project(operation, &json!({"run":id}))
            }
            Action::Test(probe, id) => {
                let run = state
                    .as_mut()
                    .filter(|r| {
                        !r.reported
                            && r.failed.is_none()
                            && r.id == *id
                            && now < r.until
                            && TESTS.get(r.next) == Some(probe)
                            && r.owner.creator != author.creator
                            && r.owner.handle != author.handle
                            && r.challenger.is_none_or(|a| a == author)
                    })
                    .ok_or_else(outside)?;
                run.failed = Some("version");
                if session.version().await? != run.version || self.now() >= run.until {
                    return Err(outside());
                }
                run.challenger = Some(author);
                // Fail closed across a cut or an ambiguous response to a mutation.
                run.failed = Some(probe.name());
                let slug = format!("probe-{id}");
                let request = probe.request(&format!("/rest/v3/short-urls/{slug}"), &slug);
                let (status, body) = session.send(request).await?;
                if status >= 500 && matches!(probe, Probe::Edit | Probe::Delete) {
                    return Err(crate::Error::unknown("shortener probe outcome unknown"));
                }
                let isolated = probe.isolated(status, &body);
                if isolated {
                    run.failed = None;
                    run.next += 1;
                }
                shlink::project(operation, &json!({"isolated":isolated}))
            }
            Action::Report(id) => {
                let run = state
                    .as_mut()
                    .filter(|r| {
                        !r.reported
                            && r.id == *id
                            && r.owner == author
                            && now < r.until
                            && (r.failed.is_some() || r.next == TESTS.len())
                    })
                    .ok_or_else(outside)?;
                if run.failed.is_none() {
                    run.failed = Some("verify");
                    if session
                        .intact(&origin, &format!("probe-{id}"), run.until)
                        .await?
                    {
                        run.failed = Some("version");
                        if session.version().await? == run.version && self.now() < run.until {
                            run.failed = None;
                        }
                    }
                }
                let checked = self.now();
                let passed = run.failed.is_none();
                let report = shlink::project(
                    operation,
                    &json!({
                        "origin":origin.as_str(), "version":run.version, "checked_at_ms":checked.as_millis(),
                        "hosting":if passed {"shared-operator"} else {"personal-only"},
                        "passed":passed, "failed_probe":run.failed.unwrap_or("none")
                    }),
                )?;
                if passed {
                    run.passes.retain(|_, at| fresh(*at, checked));
                    run.passes.insert(author, checked);
                    run.until = checked.saturating_add(LIFETIME);
                } else {
                    run.passes.clear();
                }
                run.reported = true;
                Ok(report)
            }
        }
    }
}
