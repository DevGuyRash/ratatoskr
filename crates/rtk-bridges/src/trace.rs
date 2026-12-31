//! §§15.4, 17.6. The external reader supplies comparison and verification
//! facts. No post, account name, link code, proposal text or key goes into replay.
use crate::{Error, Result, store::BridgeStore};
use rtk_delivery::{BridgeAuthorization, BridgeRoute, NotifyAuthorization, OutboundKind};
use rtk_env::log::{Step, note};
use rtk_types::{HasOutcome, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

pub const GATE: &str = "runtime.bridge.gate";
pub const CROSSING: &str = "runtime.bridge.crossing";
pub const CHOICE: &str = "runtime.bridge.choice";
pub const START: &str = "runtime.bridge.start";

type Verdict = std::result::Result<(), Outcome>;

pub(crate) fn record(
    store: &BridgeStore,
    name: &str,
    input: &impl Serialize,
    decision: &impl Serialize,
    at: Timestamp,
) {
    if let Some(sink) = &store.trace {
        sink.record(rtk_env::TraceRecord::new(
            name,
            rtk_codec::to_vec(input).unwrap_or_default(),
            rtk_codec::to_vec(decision).unwrap_or_default(),
            at,
        ));
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Gate {
    Declare {
        authority: Verdict,
        policy: Verdict,
        target: Verdict,
        expires: Timestamp,
        same_caller: bool,
        notify: bool,
        approval: Verdict,
        wording: bool,
        locked: bool,
        public_repository: bool,
        qualified: bool,
        available: bool,
    },
    Adopt {
        platform: bool,
        expires: Timestamp,
        target: Verdict,
        wording: bool,
        destination: std::result::Result<bool, Outcome>,
        qualified: bool,
        available: bool,
    },
    Consent(rtk_policy::BridgeConsent),
    Notify {
        authorization: NotifyAuthorization,
        opted_in: bool,
        same_space: bool,
    },
    Boundary {
        kind: OutboundKind,
        notice: bool,
    },
    Delete {
        same_space: bool,
        burned: bool,
    },
    Standing {
        stands: bool,
    },
    Notice {
        removed: bool,
    },
    Flight {
        matches: bool,
    },
    Address {
        own: bool,
        platform: bool,
        namespace: bool,
        addressed: bool,
        pair: bool,
        selected: bool,
    },
    Proof {
        verified: Verdict,
    },
    Code {
        used: bool,
        matches: bool,
    },
    Confirm {
        principal: bool,
        device: bool,
        valid_until: Timestamp,
        expiry: Timestamp,
        created: Timestamp,
        confirmed: Timestamp,
        proposal: bool,
        class: bool,
        approved: bool,
        rendered: std::result::Result<bool, Outcome>,
        shared: bool,
    },
    Consume {
        used: bool,
        unchanged: bool,
    },
}

impl Gate {
    fn decide(&self, now: Timestamp) -> Verdict {
        let require = |condition: bool| condition.then_some(()).ok_or(Outcome::PolicyDenied);
        match self {
            Self::Declare {
                authority,
                policy,
                target,
                expires,
                same_caller,
                notify,
                approval,
                wording,
                locked,
                public_repository,
                qualified,
                available,
            } => {
                authority.clone()?;
                policy.clone()?;
                target.clone()?;
                if *expires <= now {
                    return Err(Outcome::PolicyInputStale);
                }
                require(*same_caller)?;
                if !notify {
                    approval.clone()?;
                    if !wording {
                        return Err(Outcome::CeremonyRequired);
                    }
                    require(!locked && !public_repository)?;
                }
                (*qualified && *available)
                    .then_some(())
                    .ok_or(Outcome::CapabilityAbsent)
            }
            Self::Adopt {
                platform,
                expires,
                target,
                wording,
                destination,
                qualified,
                available,
            } => {
                require(*platform && *expires > now)?;
                target.clone()?;
                require(*wording && destination.clone()?)?;
                (*qualified && *available)
                    .then_some(())
                    .ok_or(Outcome::CapabilityAbsent)
            }
            Self::Consent(input) => require(
                input.decide(now).map_err(|e| e.outcome())?
                    == rtk_policy::DerivativeExportDecision::Allowed,
            ),
            Self::Notify {
                authorization,
                opted_in,
                same_space,
            } => {
                rtk_delivery::authorize_notify(authorization).map_err(|e| e.outcome())?;
                require(*opted_in && *same_space)
            }
            Self::Boundary { kind, notice } => {
                require((*kind == OutboundKind::NotifyNotice) == *notice)
            }
            Self::Delete { same_space, burned } => require(*same_space && *burned),
            Self::Standing { stands } => require(*stands),
            Self::Notice { removed } => require(!removed),
            Self::Flight { matches } => matches.then_some(()).ok_or(Outcome::TargetMismatch),
            Self::Address {
                own,
                platform,
                namespace,
                addressed,
                pair,
                selected,
            } => {
                require(!own)?;
                (*platform && *namespace && *addressed && (!pair || *selected))
                    .then_some(())
                    .ok_or(Outcome::TargetMismatch)
            }
            Self::Proof { verified } => verified.clone(),
            Self::Code { used, matches } => require(!used && *matches),
            Self::Confirm {
                principal,
                device,
                valid_until,
                expiry,
                created,
                confirmed,
                proposal,
                class,
                approved,
                rendered,
                shared,
            } => {
                require(
                    *principal
                        && *device
                        && now < *valid_until
                        && now < *expiry
                        && confirmed >= created
                        && *confirmed <= now
                        && *proposal
                        && *class
                        && *approved
                        && rendered.clone()?,
                )?;
                if *shared {
                    return Err(Outcome::SeparationRequired);
                }
                Ok(())
            }
            Self::Consume { used, unchanged } => require(!used && *unchanged),
        }
    }

    pub(crate) fn check(self, store: &BridgeStore, now: Timestamp) -> Result<()> {
        let verdict = self.decide(now);
        record(store, GATE, &self, &verdict, now);
        if let Err(outcome) = &verdict {
            note!(
                Refused,
                Step::Bridge,
                "bridge policy check failed",
                outcome = outcome
            );
        }
        verdict.map_err(Error)
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Crossing {
    pub checks: BridgeAuthorization,
    pub relay: bool,
    pub another_bridge: bool,
}

impl Crossing {
    fn decide(mut self) -> BridgeRoute {
        if self.another_bridge {
            self.checks.consent = Err(Outcome::PolicyDenied);
        }
        rtk_delivery::bridge_route(&self.checks, self.relay)
    }

    pub(crate) fn route(self, store: &BridgeStore, now: Timestamp) -> BridgeRoute {
        let input = store
            .trace
            .as_ref()
            .map(|_| rtk_codec::to_vec(&self).unwrap_or_default());
        let route = self.decide();
        if let (Some(sink), Some(input)) = (&store.trace, input) {
            sink.record(rtk_env::TraceRecord::new(
                CROSSING,
                input,
                rtk_codec::to_vec(&route).unwrap_or_default(),
                now,
            ));
        }
        if let BridgeRoute::Placeholder(reason) | BridgeRoute::NotBridged(reason) = &route {
            note!(
                Refused,
                Step::Bridge,
                "mirror cannot export content",
                outcome = reason
            );
        }
        route
    }
}

pub fn replay(record: &rtk_env::TraceRecord, limits: rtk_codec::Limits) -> Result<Vec<u8>> {
    macro_rules! read {
        ($t:ty) => {
            rtk_codec::from_slice_with_limits::<$t>(&record.input, limits)
                .map_err(crate::error::mapped)?
        };
    }
    match record.machine.as_str() {
        GATE => rtk_codec::to_vec(&read!(Gate).decide(record.at)),
        CROSSING => rtk_codec::to_vec(&read!(Crossing).decide()),
        CHOICE => rtk_codec::to_vec(&read!(crate::routing::Choice).decide()),
        START => rtk_codec::to_vec(&read!(crate::start::Requests).decide(record.at)),
        _ => return Err(Outcome::Malformed.into()),
    }
    .map_err(crate::error::mapped)
}
