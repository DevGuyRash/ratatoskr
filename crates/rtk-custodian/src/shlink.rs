//! PRD §13.7, Appendix E5. Only this holder can advance its live proof. A report is
//! an audit result, never input to a use. A restart therefore requires a new run.
use crate::adapter::{
    HttpPlan, PlanInput, Projection,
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

#[derive(Clone, Copy, PartialEq, Eq)]
struct Author {
    creator: PrincipalId,
    handle: SecretHandleId,
    generation: Generation,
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

impl Custodian {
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
        let mut state = slot.lock().await;
        let now = self.now();
        if now >= policy.expires {
            return Err(outside());
        }
        let author = Author {
            creator: policy.creator,
            handle: policy.handle,
            generation: policy.generation,
        };
        let session = Session {
            holder: self,
            destination,
            value,
            received,
        };
        let operation = input.operation.name;
        match &shared.0 {
            Action::Begin(id) => {
                // No previous pass survives a retest, even if this call is interrupted.
                *state = None;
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
                *state = Some(Run {
                    id: id.clone(),
                    owner: author,
                    challenger: None,
                    version,
                    until,
                    next: 0,
                    failed: None,
                    reported: false,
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
                let passed = run.failed.is_none();
                let report = shlink::project(
                    operation,
                    &json!({
                        "origin":origin.as_str(), "version":run.version, "checked_at_ms":self.now().as_millis(),
                        "hosting":if passed {"shared-operator"} else {"personal-only"},
                        "passed":passed, "failed_probe":run.failed.unwrap_or("none")
                    }),
                )?;
                run.reported = true;
                Ok(report)
            }
        }
    }
}
