//! One connected model execution. Journal contents, claims, messages, external effects and
//! custodian slices survive (or are lost at) the same crash/restore boundary.
mod custody;
mod explain;
use crate::{
    Error,
    network::{Network, NetworkEvent, NetworkFaults, Packet},
    scenario::*,
    store::{CommitFault, HarnessStore, PrimaryFixture},
    trace::{
        Binding, Checks, ClaimInput, Contract, Decision, EffectInput, Input, ReplaySecrets,
        SequencerInput, StoredSend, TraceDriver, WakeInput, trace_digest,
    },
};
use rtk_crypto::{AeadKey, EffectKey, KeyClass, SeededRng, SigningKey, rand_core::RngCore};
use rtk_delivery::{AttemptState, Claim, RecoveryAction, SequencerDecision};
use rtk_env::{Clock, ManualClock};
use rtk_proto::{
    ArgsCommitment, AttemptEvent, AttemptRecord, AuthorityEvent, BrokerId, DedupKey, EvidenceEvent,
    ExtKey, HeaderBurnClass, IdempotencyKey, JournalHead, OutcomeStatus, RevocationId,
    RevocationTarget, Scope, Signed,
};
use rtk_store::{JournalKind, RestoreDecision, SequencerLease};
use rtk_types::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const LEASE: DurationMs = DurationMs::from_secs(60);
const TARGET: &str = "https://acme.invalid/bound";
const OP: &str = "canonical.bound-use";
fn draw<const N: usize>(rng: &mut SeededRng) -> [u8; N] {
    let mut bytes = [0; N];
    rng.fill_bytes(&mut bytes);
    bytes
}
#[derive(Clone, Serialize)]
struct Arguments {
    handle: Option<SecretHandleId>,
    enabled: bool,
}
struct Actor {
    device: DeviceId,
    key: SigningKey,
}
impl Actor {
    fn binding(&self) -> Binding {
        Binding {
            device: self.device,
            key: self.key.verifying_key(),
        }
    }
}
struct EffectSpec {
    id: EffectId,
    request: RequestId,
    class: EffectClass,
    key: EffectKey,
    args: Arguments,
}
impl EffectSpec {
    fn commitment(&self, key: &EffectKey, args: &Arguments) -> Result<[u8; 32], Error> {
        Ok(rtk_crypto::args_commitment(
            key, OP, args, &TARGET, &self.id,
        )?)
    }
}
struct Fixtures {
    actors: [Actor; 2],
    effects: [EffectSpec; 2],
    space: SpaceId,
    principal: PrincipalId,
    revoked: PrincipalId,
    revocation: AuthorityEvent,
    broker_device: DeviceId,
    lease: SequencerLease,
    e1_request: RequestId,
    message_key: AeadKey,
    private: ReplaySecrets,
}
impl Fixtures {
    fn new(rng: &mut SeededRng) -> Result<Self, Error> {
        let actors = std::array::from_fn(|_| Actor {
            device: DeviceId::from_bytes(draw(rng)),
            key: SigningKey::generate(rng, KeyClass::Device),
        });
        let space = SpaceId::from_bytes(draw(rng));
        let principal = PrincipalId::from_bytes(draw(rng));
        let revoked = PrincipalId::from_bytes(draw(rng));
        let handle = SecretHandleId::from_bytes(draw(rng));
        let effects = std::array::from_fn(|index| {
            let request = RequestId::from_bytes(draw(rng));
            EffectSpec {
                id: rtk_crypto::effect_id(&space, &request, b"external"),
                request,
                class: if index == 0 {
                    EffectClass::E2
                } else {
                    EffectClass::E3
                },
                key: EffectKey::generate(rng),
                args: Arguments {
                    handle: (index == 0).then_some(handle),
                    enabled: request.as_bytes()[0] & 1 == 1,
                },
            }
        });
        let mut private = ReplaySecrets::new();
        for e in &effects {
            private.insert_effect(
                e.id,
                EffectKey::from_bytes(*e.key.expose_secret()),
                OP.into(),
                e.args.clone(),
                TARGET.to_owned(),
            )?;
        }
        let revocation = AuthorityEvent::Revocation {
            id: RevocationId(draw(rng)),
            target: RevocationTarget::Principal(revoked),
            compromised_since: None,
            at: Timestamp::from_millis(1000),
        };
        Ok(Self {
            actors,
            effects,
            space,
            principal,
            revoked,
            revocation,
            broker_device: DeviceId::from_bytes(draw(rng)),
            lease: SequencerLease::new(Generation(1), BrokerId(draw(rng))),
            e1_request: RequestId::from_bytes(draw(rng)),
            message_key: AeadKey::generate(rng),
            private,
        })
    }
}
#[derive(Default)]
pub(super) struct External {
    pub(super) calls: Vec<ExtKey>,
    pub(super) effects: Vec<ExtKey>,
}
impl External {
    pub(super) fn lookup(&self, key: ExtKey, conforming: bool) -> bool {
        conforming && self.effects.contains(&key)
    }
    pub(super) fn call(&mut self, key: ExtKey, conforming: bool) -> bool {
        self.calls.push(key);
        if !conforming || !self.effects.contains(&key) {
            self.effects.push(key);
        }
        self.effects.iter().filter(|k| **k == key).count() > 1
    }
}
struct World<B: PrimaryFixture> {
    seed: u64,
    schedule: FaultSchedule,
    fixtures: Fixtures,
    custody: custody::Custody,
    rng: SeededRng,
    clock: ManualClock,
    store: HarnessStore<B>,
    driver: TraceDriver,
    external: [External; 2],
    captures: Vec<Capture>,
    criteria: BTreeMap<String, bool>,
    terminal: [String; 2],
    reconciler: [bool; 2],
    same_key: [bool; 2],
    observed: [u64; 2],
    possible: [u64; 2],
    retry_faults_used: bool,
    evidence_fault_used: bool,
    local_attempts: Vec<(Seq, Signed<AttemptRecord>)>,
    accepted: BTreeMap<rtk_delivery::SendKey, rtk_delivery::Acceptance>,
    lost_messages: BTreeMap<rtk_delivery::SendKey, Outcome>,
    broker_regressed: bool,
}
impl<B: PrimaryFixture> World<B> {
    fn new(seed: u64, schedule: FaultSchedule, database: B) -> Result<Self, Error> {
        let mut rng = SeededRng::from_u64(seed);
        let fixtures = Fixtures::new(&mut rng)?;
        let store = HarnessStore::with_database(
            database,
            fixtures.revocation.scope(),
            Scope::Space(fixtures.space),
            fixtures.lease,
            fixtures.broker_device,
        )?;
        for actor in &fixtures.actors {
            store.admit(actor.device, actor.key.verifying_key())?;
        }
        Ok(Self {
            seed,
            schedule,
            custody: custody::Custody::new(&fixtures, &mut rng)?,
            fixtures,
            rng,
            clock: ManualClock::new(Timestamp::from_millis(1000)),
            store,
            driver: TraceDriver::new(),
            external: std::array::from_fn(|_| External::default()),
            captures: vec![],
            criteria: BTreeMap::new(),
            terminal: std::array::from_fn(|_| String::new()),
            reconciler: [false; 2],
            same_key: [true; 2],
            observed: [0; 2],
            possible: [0; 2],
            retry_faults_used: false,
            evidence_fault_used: false,
            local_attempts: Vec::new(),
            accepted: BTreeMap::new(),
            lost_messages: BTreeMap::new(),
            broker_regressed: false,
        })
    }
    fn check(&mut self, name: &str, yes: bool) {
        let entry = self.criteria.entry(name.into()).or_insert(true);
        *entry &= yes;
    }
    fn capture(&mut self, sink: &str, value: &impl Serialize) -> Result<(), Error> {
        self.capture_bytes(sink, rtk_codec::to_vec(value)?);
        Ok(())
    }
    fn capture_bytes(&mut self, sink: &str, bytes: Vec<u8>) {
        self.captures.push(Capture {
            sink: sink.into(),
            bytes,
        });
    }
    fn decision(&mut self, input: Input) -> Result<Decision, Error> {
        self.driver
            .apply(input, self.clock.now(), &self.fixtures.private)
    }
    fn effect(&mut self, index: usize, input: EffectInput) -> Result<Decision, Error> {
        self.decision(Input::Effect {
            effect: self.fixtures.effects[index].id,
            input: Box::new(input),
        })
    }
    fn unit(decision: Decision) -> Result<(), Error> {
        match decision {
            Decision::Unit => Ok(()),
            Decision::Refused(o) => Err(Error::Refused(o)),
            _ => Err(Error::Malformed),
        }
    }
    fn event(decision: Decision) -> Result<EvidenceEvent, Error> {
        match decision {
            Decision::Event(e) => Ok(e),
            Decision::Refused(o) => Err(Error::Refused(o)),
            _ => Err(Error::Malformed),
        }
    }
    fn state(&self, index: usize) -> Result<AttemptState, Error> {
        self.driver
            .effect(self.fixtures.effects[index].id)
            .map(|m| m.state())
            .ok_or(Error::Malformed)
    }
    fn initialize_effect(&mut self, index: usize) -> Result<(), Error> {
        Self::unit(self.effect(
            index,
            EffectInput::Init {
                request: self.fixtures.effects[index].request,
                contract: Contract::rehearsal(
                    self.fixtures.effects[index].class,
                    self.schedule.stance,
                ),
            },
        )?)
    }
    fn checks(&self, index: usize) -> Result<Checks, Error> {
        let claim = self
            .store
            .current_claim(self.fixtures.effects[index].request)?
            .ok_or(Error::Malformed)?;
        let mut checks = Checks::allowed(claim, Timestamp::from_millis(1_000_000_000));
        checks.authority = self
            .store
            .authorize_principal(self.fixtures.principal)
            .err()
            .map(|e| e.outcome());
        checks.broker_regressed = self.broker_regressed;
        checks.evidence_complete = !self.store.evidence_gap(claim.request_id)?;
        Ok(checks)
    }
    fn acquire(&mut self, request: RequestId, actor: usize) -> Result<Claim, Error> {
        let prior = self.store.current_claim(request)?;
        let floor = self
            .store
            .claims(self.clock.now())?
            .iter()
            .find(|c| c.request == request)
            .map_or(Generation(0), |c| c.generation);
        let holder = self.fixtures.actors[actor].device;
        Self::unit(self.decision(Input::Claim {
            request,
            input: ClaimInput::Init {
                last: floor,
                claim: prior.filter(|c| c.claim_generation == floor),
                eligible: BTreeSet::new(),
                declined: BTreeSet::new(),
                quorum: true,
            },
        })?)?;
        let expected = self.decision(Input::Claim {
            request,
            input: ClaimInput::Acquire {
                holder,
                lease: LEASE,
            },
        })?;
        let actual = self.store.acquire_claim(
            request,
            holder,
            self.fixtures
                .effects
                .iter()
                .find(|e| e.request == request)
                .map_or(EffectClass::E1, |e| e.class),
            self.clock.now(),
            LEASE,
        )?;
        self.check(
            "claim decisions match committed state",
            matches!(expected,Decision::Claim(c) if c==actual)
                && actual.holder == holder
                && actual.claim_generation.0 == floor.0 + 1
                && actual.lease_expires_at == self.clock.now().saturating_add(LEASE),
        );
        Ok(actual)
    }
    /// Real inputs cross the simulated network. Nonterminal loss observations end at their
    /// deadline. Retrying is explicit at the caller and uses the original operation dedup key.
    fn route(
        &mut self,
        bytes: Vec<u8>,
        from: DeviceId,
        to: DeviceId,
        faults: NetworkFaults,
    ) -> Result<usize, Error> {
        let request = RequestId::from_bytes(draw(&mut self.rng));
        Ok(self
            .route_packets(
                vec![Packet {
                    request,
                    from,
                    to,
                    bytes,
                    deadline: self
                        .clock
                        .now()
                        .saturating_add(DurationMs::from_millis(100)),
                }],
                faults,
            )?
            .len())
    }
    fn route_packets(
        &mut self,
        packets: Vec<Packet>,
        faults: NetworkFaults,
    ) -> Result<Vec<Packet>, Error> {
        let mut network = Network::new();
        let requests: Vec<_> = packets.iter().map(|p| p.request).collect();
        if packets.is_empty() {
            return Ok(Vec::new());
        }
        let count = packets.len();
        let selected = (self.rng.next_u64() % count as u64) as usize;
        for (index, packet) in packets.into_iter().enumerate() {
            network.send(
                packet,
                &self.clock,
                &mut self.rng,
                NetworkFaults {
                    drop: faults.drop && index == selected,
                    partition: faults.partition && index == selected,
                    duplicate: faults.duplicate && index == (selected + 1) % count,
                    ..faults
                },
            )?;
        }
        let events = network.finish(&self.clock);
        for request in requests {
            if Network::outcome(&events, request).is_none() {
                return Err(Error::Malformed);
            }
        }
        self.capture("network", &events)?;
        Ok(events
            .into_iter()
            .filter_map(|e| match e {
                NetworkEvent::Delivered(p) => Some(p),
                _ => None,
            })
            .collect())
    }
    fn reliable(
        &mut self,
        bytes: Vec<u8>,
        actor: usize,
        drop: bool,
        partition: bool,
    ) -> Result<usize, Error> {
        let base = self.schedule.network;
        let from = self.fixtures.actors[actor].device;
        let to = self.fixtures.broker_device;
        let mut count = self.route(
            bytes.clone(),
            from,
            to,
            NetworkFaults {
                drop: drop && base.drop,
                partition: partition && base.partition,
                ..base
            },
        )?;
        if count == 0 {
            count = self.route(
                bytes,
                from,
                to,
                NetworkFaults {
                    drop: false,
                    partition: false,
                    ..base
                },
            )?;
        }
        if count == 0 {
            return Err(Error::Refused(Outcome::TimedOut));
        }
        Ok(count)
    }
    fn sequence(
        &mut self,
        request: RequestId,
        sender: DeviceId,
        id: IdempotencyKey,
        body: Vec<u8>,
    ) -> Result<Seq, Error> {
        let rows = self.store.send_rows()?;
        let next = rows
            .last()
            .map_or(Some(1), |r| r.accepted.seq.0.checked_add(1))
            .ok_or(Error::Malformed)?;
        Self::unit(
            self.decision(Input::Sequencer(SequencerInput::Init {
                space: self.fixtures.space,
                generation: self.store.lease().generation,
                holder: self.fixtures.broker_device,
                next: Seq(next),
                config: rtk_delivery::SequencerConfig::default(),
                rows: rows
                    .into_iter()
                    .map(|r| StoredSend {
                        key: r.key,
                        accepted: r.accepted,
                        scheduled: r.scheduled,
                    })
                    .collect(),
                quorum: true,
            }))?,
        )?;
        let input = rtk_delivery::SendRequest {
            sender_device: sender,
            space: self.fixtures.space,
            request,
            idempotency_key: id,
            generation: self.store.lease().generation,
            holder: self.fixtures.broker_device,
            header_digest: HeaderDigest::from_bytes(rtk_crypto::sha256(&body)),
        };
        let send_key = input.key();
        let prior_acceptance = self.accepted.get(&send_key).copied();
        let actual = self.store.send(input.clone(), body, self.clock.now())?;
        let replay = self.decision(Input::Sequencer(SequencerInput::Accept(input)))?;
        let acceptance = match actual {
            SequencerDecision::Accepted(a) | SequencerDecision::Deduplicated(a) => a,
            SequencerDecision::Overloaded { .. } => {
                return Err(Error::Refused(Outcome::Overloaded));
            }
        };
        self.check(
            "sequencer decisions match durable messages",
            matches!(replay,Decision::Sequenced{acceptance:Some(a),..} if a==acceptance)
                && prior_acceptance
                    .map_or(acceptance.seq == Seq(next), |prior| prior == acceptance),
        );
        self.accepted.insert(send_key, acceptance);
        self.capture("sealed-message-metadata", &(request, acceptance))?;
        Ok(acceptance.seq)
    }
    fn requests(&mut self) -> Result<(), Error> {
        Self::unit(self.decision(Input::WakeInit {
            capacity: 16,
            window: DurationMs::from_secs(60),
            coalesce: DurationMs::ZERO,
        })?)?;
        let requests = [
            self.fixtures.e1_request,
            self.fixtures.effects[0].request,
            self.fixtures.effects[1].request,
        ];
        let mut packets = Vec::new();
        for request in requests {
            packets.push(Packet {
                request: RequestId::from_bytes(draw(&mut self.rng)),
                from: self.fixtures.actors[0].device,
                to: self.fixtures.broker_device,
                bytes: rtk_codec::to_vec(&("sealed work", request))?,
                deadline: self
                    .clock
                    .now()
                    .saturating_add(DurationMs::from_millis(100)),
            });
        }
        // All three logical requests share one virtual scheduler, so reordering changes
        // actual sequencing decisions. Retries retain logical send-idempotency keys.
        let mut delivered = self.route_packets(
            packets.clone(),
            NetworkFaults {
                partition: false,
                ..self.schedule.network
            },
        )?;
        packets.retain(|p| !delivered.iter().any(|d| d.request == p.request));
        if !packets.is_empty() {
            for p in &mut packets {
                p.request = RequestId::from_bytes(draw(&mut self.rng));
                p.deadline = self
                    .clock
                    .now()
                    .saturating_add(DurationMs::from_millis(100));
            }
            delivered.extend(self.route_packets(
                packets,
                NetworkFaults {
                    drop: false,
                    partition: false,
                    delay: false,
                    ..self.schedule.network
                },
            )?);
        }
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        for packet in delivered {
            let (_, request): (String, RequestId) = rtk_codec::from_slice(&packet.bytes)?;
            let bytes = rtk_codec::to_vec(&("sealed work", request))?;
            let id = IdempotencyKey(*request.as_bytes());
            let sender = self.fixtures.actors[0].device;
            let seq = self.sequence(request, sender, id, bytes.clone())?;
            if !seen.insert(request) {
                continue;
            }
            order.push(request);
            let envelope = rtk_retention::policy::Envelope::new(
                DurationMs::ZERO,
                rtk_retention::policy::Ceiling::Finite(DurationMs::from_days(1)),
                true,
                Generation(1),
            )?;
            let copy = rtk_retention::copy::RecipientCopy::new(
                MessageRef {
                    space: self.fixtures.space,
                    seq,
                    header_digest: HeaderDigest::from_bytes(rtk_crypto::sha256(&bytes)),
                },
                self.fixtures.principal,
                self.clock.now(),
            );
            let retention = self.decision(Input::Copy {
                copy,
                envelope,
                class: HeaderBurnClass::default(),
                deliver: true,
            })?;
            self.check(
                "retention gate before dispatch",
                matches!(
                    retention,
                    Decision::Copy {
                        refusal: None,
                        stop_retries: false,
                        ..
                    }
                ),
            );
            let principal = self.fixtures.principal;
            let wake = self.decision(Input::Wake(WakeInput {
                sender: principal,
                recipient: principal,
                request: rtk_wake::WakeRequest::new(WakeLevel::Normal, [principal])?,
                right_ceiling: WakeLevel::Urgent,
                interrupt: false,
                right_targets: BTreeSet::from([principal]),
                valid_from: None,
                valid_until: None,
                consent: WakeLevel::Normal,
                quiet: WakeLevel::Urgent,
                message_seq: Some(seq),
            }))?;
            self.check(
                "wake grant honors dispatch ceiling",
                matches!(wake,Decision::Wake(w) if w.granted==WakeLevel::Normal),
            );
            self.acquire(request, 0)?;
        }
        self.capture("request-delivery-order", &(requests, order))?;
        let stored: Vec<_> = self
            .store
            .messages()?
            .into_iter()
            .map(|m| m.ciphertext)
            .collect();
        let expected = requests
            .iter()
            .map(|r| rtk_codec::to_vec(&("sealed work", r)))
            .collect::<Result<Vec<_>, _>>()?;
        self.check(
            "request batch delivered exactly once per endpoint",
            stored.len() == expected.len()
                && expected
                    .iter()
                    .all(|body| stored.iter().filter(|s| *s == body).count() == 1),
        );
        self.capture("persisted-request-batch", &stored)?;
        Ok(())
    }
    fn restore_input(&self) -> Result<crate::store::RestoreInput, Error> {
        self.store.restore_input(
            Some(self.store.journal(JournalKind::Authority).head),
            Some(self.store.journal(JournalKind::Evidence).head),
            self.clock.now(),
        )
    }
    fn restart(&mut self, mut input: crate::store::RestoreInput) -> Result<bool, Error> {
        // Images in the trace are exactly the images inspected by the model store.
        input.authority = self.store.journal(JournalKind::Authority).clone();
        input.evidence = self.store.journal(JournalKind::Evidence).clone();
        input.authority_applied = self.store.applied_head(JournalKind::Authority)?.position;
        input.evidence_applied = self.store.applied_head(JournalKind::Evidence)?.position;
        input.claims = self.store.claims(input.witnessed_at)?;
        let replay = self.decision(Input::Restore(Box::new(input.clone())))?;
        let actual = self.store.restart(&input)?;
        let serving = actual == RestoreDecision::Serve;
        self.check(
            "restore decision matches serving state",
            matches!(replay,Decision::Restore{serving:s,..} if s==serving),
        );
        if let RestoreDecision::FailClosed { evidence_gaps, .. } = &actual {
            self.check(
                "restore lists every affected request",
                self.fixtures.effects.iter().all(|e| {
                    evidence_gaps
                        .iter()
                        .any(|g| g.request_id == e.request && g.outcome == unknown(true))
                }),
            );
        }
        self.capture("restore-report", &crate::trace::restore_result(actual))?;
        Ok(serving)
    }
    fn revocation(&mut self) -> Result<(), Error> {
        let event = self.fixtures.revocation.clone();
        // A rejected append never creates authority, including after restart.
        self.check(
            "revocation absent before commit",
            self.store
                .authorize_principal(self.fixtures.revoked)
                .is_ok(),
        );
        let failed =
            self.store
                .commit_authority(self.store.lease(), &event, CommitFault::BeforeAppend);
        self.check(
            "failed append has no authority effect",
            failed.is_err() && self.store.revocations()?.is_empty(),
        );
        self.restart(self.restore_input()?)?;
        let fault = self.schedule.broker;
        let result = self
            .store
            .commit_authority(self.store.lease(), &event, fault);
        if fault != CommitFault::None {
            let request = RequestId::from_bytes(draw(&mut self.rng));
            let denied = self.store.acquire_claim(
                request,
                self.fixtures.actors[0].device,
                EffectClass::E1,
                self.clock.now(),
                LEASE,
            );
            self.check(
                "authority crash stops service",
                matches!(denied, Err(Error::Refused(Outcome::JournalUnavailable)))
                    && self.store.current_claim(request)?.is_none(),
            );
            self.check("broker fault injected", result.is_err());
            self.restart(self.restore_input()?)?;
        }
        if fault == CommitFault::BeforeAppend {
            self.check(
                "uncommitted revocation not replayed",
                self.store.revocations()?.is_empty(),
            );
            self.store
                .commit_authority(self.store.lease(), &event, CommitFault::None)?;
        }
        self.check(
            "revocation in force after every crash",
            self.store
                .authorize_principal(self.fixtures.revoked)
                .is_err(),
        );
        if matches!(fault, CommitFault::AfterAppend | CommitFault::DuringApply) {
            self.check(
                "authority journal PB-B",
                self.store.applied_head(JournalKind::Authority)?.position == 1,
            );
        }
        self.capture(
            "authority-journal",
            &self.store.journal(JournalKind::Authority).entries.clone(),
        )
    }
    fn new_attempt(
        &mut self,
        index: usize,
        actor: usize,
        checks: &Checks,
    ) -> Result<AttemptEvent, Error> {
        let e = &self.fixtures.effects[index];
        let attempt_id = AttemptId::from_bytes(draw(&mut self.rng));
        let disclosure = if e.class == EffectClass::E3 {
            let accepted = self
                .accepted
                .get(&rtk_delivery::SendKey {
                    sender_device: self.fixtures.actors[0].device,
                    space: self.fixtures.space,
                    request: e.request,
                    idempotency_key: IdempotencyKey(*e.request.as_bytes()),
                })
                .ok_or(Error::Malformed)?;
            Some(Signed::sign(
                rtk_proto::DisclosureIntent {
                    webhook: None,
                    ledger_id: rtk_proto::LedgerId(draw(&mut self.rng)),
                    attempt_id,
                    space: self.fixtures.space,
                    object: rtk_proto::DisclosedObject::Message(MessageRef {
                        space: self.fixtures.space,
                        seq: accepted.seq,
                        header_digest: accepted.header_digest,
                    }),
                    path: rtk_proto::DisclosurePath::Webhook,
                    recipient_class: rtk_proto::RecipientClass::NamedSink,
                    host_operated: true,
                    actor: self.fixtures.actors[actor].device,
                    time: self.clock.now(),
                    expiry: None,
                },
                &self.fixtures.actors[actor].key,
            )?)
        } else {
            None
        };
        let attempt = AttemptRecord {
            attempt_id,
            effect_id: e.id,
            request_id: e.request,
            claim_generation: checks.claim.claim_generation,
            effect_class: e.class,
            executor: self.fixtures.actors[actor].device,
            time: self.clock.now(),
            disclosure_ref: disclosure.as_ref().map(|d| d.statement.ledger_id),
            args_commitment: ArgsCommitment(e.commitment(&e.key, &e.args)?),
        };
        Ok(AttemptEvent::new(
            Signed::sign(attempt, &self.fixtures.actors[actor].key)?,
            disclosure,
            BTreeSet::new(),
        )?)
    }
    fn prepare(&mut self, index: usize, actor: usize) -> Result<EvidenceEvent, Error> {
        let checks = self.checks(index)?;
        let event = self.new_attempt(index, actor, &checks)?;
        Self::event(self.effect(
            index,
            EffectInput::Prepare {
                event,
                binding: self.fixtures.actors[actor].binding(),
                checks,
            },
        )?)
    }
    fn persist(&mut self, index: usize, actor: usize, event: EvidenceEvent) -> Result<(), Error> {
        let bytes = event.to_body()?;
        let copies = self.reliable(bytes.clone(), actor, false, true)?;
        let claim = self
            .store
            .current_claim(self.fixtures.effects[index].request)?
            .ok_or(Error::Malformed)?;
        if !self.evidence_fault_used && self.schedule.broker != CommitFault::None {
            self.evidence_fault_used = true;
            let fault = self.schedule.broker;
            let before = self.state(index)?;
            let failed = self.store.commit_evidence(
                self.store.lease(),
                &event,
                claim,
                self.clock.now(),
                fault,
            );
            let answer = self.effect(
                index,
                EffectInput::Journal {
                    dedup: event.dedup_key()?,
                    refusal: failed.as_ref().err().map(HasOutcome::outcome),
                },
            )?;
            self.check(
                "evidence journal fault stops acknowledgment",
                matches!(answer, Decision::Refused(Outcome::JournalUnavailable))
                    && self.state(index)? == before,
            );
            self.restart(self.restore_input()?)?;
            let dedup = event.dedup_key()?;
            let applied = self
                .store
                .applied(JournalKind::Evidence)?
                .iter()
                .any(|e| e.dedup_key() == dedup);
            self.check(
                "evidence journal crash replays committed writes",
                applied == (fault != CommitFault::BeforeAppend),
            );
        }
        let mut head = None;
        for _ in 0..copies {
            head = Some(self.store.commit_evidence(
                self.store.lease(),
                &event,
                claim,
                self.clock.now(),
                CommitFault::None,
            )?);
        }
        let head = head.ok_or(Error::Malformed)?;
        self.capture(
            "evidence-journal",
            &self.store.journal(JournalKind::Evidence).entries.clone(),
        )?;
        // Lose one durable acknowledgment, then re-append exactly the same event. No call can
        // start while its matching DurableApplied result has not arrived.
        if !self.retry_faults_used && self.schedule.network.drop {
            self.retry_faults_used = true;
            let before = self.state(index)?;
            let lost = self.route(
                rtk_codec::to_vec(&head)?,
                self.fixtures.broker_device,
                self.fixtures.actors[actor].device,
                NetworkFaults {
                    drop: true,
                    ..Default::default()
                },
            )?;
            let denied = self.effect(
                index,
                EffectInput::Journal {
                    dedup: event.dedup_key()?,
                    refusal: (lost == 0).then_some(Outcome::JournalUnavailable),
                },
            )?;
            self.check(
                "dropped ack is not success",
                matches!(denied, Decision::Refused(Outcome::JournalUnavailable))
                    && self.state(index)? == before,
            );
            let no_call = self.effect(
                index,
                EffectInput::Start {
                    checks: self.checks(index)?,
                },
            )?;
            self.check(
                "no external call before durable acknowledgment",
                matches!(no_call, Decision::Refused(_)),
            );
            self.store.commit_evidence(
                self.store.lease(),
                &event,
                claim,
                self.clock.now(),
                CommitFault::None,
            )?;
        }
        self.route(
            rtk_codec::to_vec(&head)?,
            self.fixtures.broker_device,
            self.fixtures.actors[actor].device,
            NetworkFaults {
                delay: self.schedule.network.delay,
                ..Default::default()
            },
        )?;
        let ack = self.effect(
            index,
            EffectInput::Journal {
                dedup: event.dedup_key()?,
                refusal: None,
            },
        )?;
        self.check(
            "journal acknowledgement advances effect",
            match &event {
                EvidenceEvent::Attempt(_) => {
                    matches!(ack, Decision::State(AttemptState::Journaled))
                }
                EvidenceEvent::Outcome(o) if o.statement.status == OutcomeStatus::Done => {
                    matches!(ack, Decision::State(AttemptState::Done))
                }
                _ => false,
            },
        );
        if let EvidenceEvent::Attempt(attempt) = &event {
            let record = attempt.record().clone();
            self.local_attempts
                .push((Seq(head.position), record.clone()));
            self.capture("local-attempt-log", &record)?;
            let copy = self
                .driver
                .effect(self.fixtures.effects[index].id)
                .and_then(|machine| machine.attempt_copy())
                .ok_or(Error::Malformed)?;
            let body = rtk_proto::SealedBody::new(
                rtk_proto::Payload::Control(copy),
                rtk_crypto::FrankingKey::generate(&mut self.rng),
            );
            let nonce = rtk_crypto::AeadNonce::random(&mut self.rng);
            let ciphertext = self.fixtures.message_key.seal(
                &nonce,
                self.fixtures.space.as_bytes(),
                &body.encode()?,
            )?;
            let bytes = rtk_codec::to_vec(&(nonce.0, ciphertext))?;
            self.capture("sealed-attempt-copy", &bytes)?;
            let copies = self.reliable(bytes.clone(), actor, false, false)?;
            for _ in 0..copies {
                self.sequence(
                    record.statement.request_id,
                    record.statement.executor,
                    IdempotencyKey(*record.statement.attempt_id.as_bytes()),
                    bytes.clone(),
                )?;
            }
        }
        Ok(())
    }
    fn call(&mut self, index: usize) -> Result<(), Error> {
        let permit = self.effect(
            index,
            EffectInput::Start {
                checks: self.checks(index)?,
            },
        )?;
        let Decision::Permit { attempt, key, .. } = permit else {
            return Err(Error::Malformed);
        };
        let e = &self.fixtures.effects[index];
        let expected = ExtKey(rtk_crypto::ext_key(&e.key, &e.id, 0));
        self.same_key[index] &= key == expected;
        let journaled=self.store.applied(JournalKind::Evidence)?.iter().filter_map(|entry|EvidenceEvent::from_body(entry.body()).ok()).any(|event|matches!(event,EvidenceEvent::Attempt(a) if a.record().statement.attempt_id==attempt));
        self.check("external calls have an applied journal record", journaled);
        let duplicate = if index == 0 {
            if !journaled {
                return Err(Error::Refused(Outcome::JournalUnavailable));
            }
            self.bound_http(Some(key))?
        } else {
            self.external[index].call(key, false)
        };
        if duplicate {
            self.effect(index, EffectInput::Duplicate)?;
            self.observed[index] = self
                .driver
                .effect(self.fixtures.effects[index].id)
                .ok_or(Error::Malformed)?
                .observed_duplicate_count();
        }
        self.capture(
            "external-observation",
            &(
                self.fixtures.effects[index].id,
                key,
                self.external[index].effects.len(),
            ),
        )?;
        Ok(())
    }
    fn finish_outcome(&mut self, index: usize, actor: usize, lookup: bool) -> Result<(), Error> {
        let detail_id = IdempotencyKey(draw(&mut self.rng));
        let seq = self.sequence(
            self.fixtures.effects[index].request,
            self.fixtures.actors[actor].device,
            detail_id,
            rtk_codec::to_vec(&("sealed outcome", self.fixtures.effects[index].id))?,
        )?;
        let d = if lookup {
            self.effect(
                index,
                EffectInput::RecordLookup {
                    found: Some(true),
                    details: Some(seq),
                    checks: self.checks(index)?,
                },
            )?
        } else {
            self.effect(
                index,
                EffectInput::Observe {
                    status: OutcomeStatus::Done,
                    pre_call_failure: false,
                    details: Some(seq),
                },
            )?
        };
        let Decision::OutcomeRecord(record) = d else {
            return Err(Error::Malformed);
        };
        let signed = Signed::sign(record, &self.fixtures.actors[actor].key)?;
        let event = Self::event(self.effect(
            index,
            EffectInput::RecordOutcome {
                record: signed,
                binding: self.fixtures.actors[actor].binding(),
                checks: self.checks(index)?,
            },
        )?)?;
        self.persist(index, actor, event)?;
        let state = self.state(index)?;
        self.check(
            "acknowledged done outcome has a done machine state",
            state == AttemptState::Done,
        );
        self.terminal[index] = match state {
            AttemptState::Done => "confirmed-done".into(),
            AttemptState::FailedDefinite => "confirmed-not-done".into(),
            _ => unknown(false).to_string(),
        };
        Ok(())
    }
    fn recover(&mut self, index: usize, actor: usize, complete: bool) -> Result<(), Error> {
        self.initialize_effect(index)?;
        let e = &self.fixtures.effects[index];
        let effect_id = e.id;
        let expected = ExtKey(rtk_crypto::ext_key(&e.key, &e.id, 0));
        self.same_key[index] &= self
            .driver
            .effect(e.id)
            .ok_or(Error::Malformed)?
            .external_key(&e.key)
            == expected;
        let events: Vec<_> = self
            .store
            .applied(JournalKind::Evidence)?
            .iter()
            .map(|entry| EvidenceEvent::from_body(entry.body()))
            .collect::<Result<_, _>>()?;
        let attempts: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                EvidenceEvent::Attempt(a) if a.record().statement.effect_id == effect_id => {
                    Some(a.record().clone())
                }
                _ => None,
            })
            .collect();
        let mut action = None;
        let mut unresolved = false;
        for record in attempts {
            let outcome = events.iter().rev().find_map(|e| match e {
                EvidenceEvent::Outcome(o)
                    if o.statement.attempt_id == record.statement.attempt_id =>
                {
                    Some(o.clone())
                }
                _ => None,
            });
            unresolved = outcome.is_none();
            let binding = self.binding(record.statement.executor)?;
            let outcome = outcome
                .map(|o| self.binding(o.statement.executor).map(|b| (o, b)))
                .transpose()?;
            match self.effect(
                index,
                EffectInput::Recover {
                    record,
                    outcome,
                    binding,
                    complete,
                },
            )? {
                Decision::Recovery(a) => action = Some(a),
                Decision::Refused(o) => return Err(Error::Refused(o)),
                _ => return Err(Error::Malformed),
            }
        }
        if !complete {
            action = match self.effect(index, EffectInput::Gap)? {
                Decision::Recovery(a) => Some(a),
                _ => return Err(Error::Malformed),
            };
            self.check(
                "evidence gap chooses lookup or reconciliation",
                match action {
                    Some(RecoveryAction::Lookup(k)) => index == 0 && k == expected,
                    Some(RecoveryAction::Reconcile) => index == 1,
                    _ => false,
                },
            );
            self.check(
                "evidence gap retained by machine",
                self.driver
                    .effect(effect_id)
                    .ok_or(Error::Malformed)?
                    .has_evidence_gap(),
            );
            // Probe the replacement holder with otherwise valid checks. A stale lease must not
            // accidentally substitute `fenced` for the required evidence-gap refusal.
            let mut checks = self.checks(index)?;
            checks.authority = None;
            checks.broker_regressed = false;
            checks.claim.holder = self.fixtures.actors[actor].device;
            checks.claim.lease_expires_at = self.clock.now().saturating_add(LEASE);
            let event = self.new_attempt(index, actor, &checks)?;
            let denied = self.effect(
                index,
                EffectInput::Prepare {
                    event,
                    binding: self.fixtures.actors[actor].binding(),
                    checks,
                },
            )?;
            self.check(
                "evidence gap forbids executor retry",
                matches!(denied, Decision::Refused(ref o) if *o == unknown(true)),
            );
        }
        self.check(
            "E2 lookup precedes retry",
            index != 0 || !unresolved || matches!(action, Some(RecoveryAction::Lookup(_))),
        );
        let machine = self.driver.effect(effect_id).ok_or(Error::Malformed)?;
        let possible = machine.duplicate_count();
        if complete && unresolved && index == 1 && self.schedule.stance == E3Stance::AtLeastOnce {
            self.check(
                "at-least-once recovery counts possible duplicates",
                possible > 0,
            );
        }
        // Preserve machine observations already published by the endpoint before broker restore.
        self.possible[index] = self.possible[index].max(possible);
        match action {
            None | Some(RecoveryAction::RetrySameKey) => {
                let event = self.prepare(index, actor)?;
                self.persist(index, actor, event)?;
                self.call(index)?;
                self.finish_outcome(index, actor, false)?;
            }
            Some(RecoveryAction::Complete) => {
                self.check(
                    "confirmed recovery has a terminal machine state",
                    matches!(
                        self.state(index)?,
                        AttemptState::Done | AttemptState::FailedDefinite
                    ),
                );
                self.terminal[index] = match self.state(index)? {
                    AttemptState::Done => "confirmed-done",
                    _ => "confirmed-not-done",
                }
                .into();
            }
            Some(RecoveryAction::Lookup(k)) => {
                self.same_key[index] &= k == expected;
                let found = self.external[index]
                    .lookup(k, self.schedule.external == ExternalFake::Conforming);
                self.capture("external-lookup", &(k, found))?;
                let answer = self.effect(
                    index,
                    EffectInput::Lookup {
                        found: Some(found),
                        complete,
                    },
                )?;
                if matches!(answer, Decision::Refused(_)) {
                    return Err(Error::Malformed);
                }
                if found && complete {
                    self.finish_outcome(index, actor, true)?;
                } else if self.state(index)? == AttemptState::RetryReady {
                    let event = self.prepare(index, actor)?;
                    self.persist(index, actor, event)?;
                    self.call(index)?;
                    self.finish_outcome(index, actor, false)?;
                } else {
                    let gap = self
                        .driver
                        .effect(effect_id)
                        .ok_or(Error::Malformed)?
                        .has_evidence_gap();
                    self.terminal[index] = unknown(gap).to_string();
                }
            }
            Some(RecoveryAction::Reconcile | RecoveryAction::Contradicted) => {
                let machine = self.driver.effect(effect_id).ok_or(Error::Malformed)?;
                self.terminal[index] = unknown(machine.has_evidence_gap()).to_string();
                self.reconciler[index] = true;
                self.check(
                    "reconciliation follows ambiguous machine state",
                    self.state(index)? == AttemptState::OutcomeUnknown,
                );
            }
        }
        if index == 1 && self.state(index)? == AttemptState::OutcomeUnknown {
            let mut checks = self.checks(index)?;
            checks.authority = None;
            checks.broker_regressed = false;
            checks.claim.holder = self.fixtures.actors[actor].device;
            checks.claim.lease_expires_at = self.clock.now().saturating_add(LEASE);
            let event = self.new_attempt(index, actor, &checks)?;
            let gap = self
                .driver
                .effect(effect_id)
                .ok_or(Error::Malformed)?
                .has_evidence_gap();
            let denied = self.effect(
                index,
                EffectInput::Prepare {
                    event,
                    binding: self.fixtures.actors[actor].binding(),
                    checks: checks.clone(),
                },
            )?;
            self.check(
                "current holder cannot restart ambiguous E3",
                matches!(denied, Decision::Refused(ref o) if *o == unknown(gap)),
            );
            // The original attempt's own fence remains valid for this isolated start probe.
            // A state-machine regression must not hide behind the takeover fence.
            if let Some(record) = self.driver.effect(effect_id).and_then(|m| m.record()) {
                checks.claim.holder = record.statement.executor;
                checks.claim.claim_generation = record.statement.claim_generation;
            }
            let denied = self.effect(index, EffectInput::Start { checks })?;
            self.check(
                "recovered E3 never silently re-executes",
                matches!(denied, Decision::Refused(ref o) if *o == unknown(gap)),
            );
            if let Decision::Permit { key, .. } = denied {
                self.external[index].call(key, false);
            }
        }
        Ok(())
    }
    fn binding(&self, device: DeviceId) -> Result<Binding, Error> {
        self.fixtures
            .actors
            .iter()
            .find(|a| a.device == device)
            .map(Actor::binding)
            .ok_or(Error::Malformed)
    }
    fn results(&mut self, actor: usize, ack: bool) -> Result<(), Error> {
        for index in 0..2 {
            let e = &self.fixtures.effects[index];
            let request = e.request;
            let mut result_key = *request.as_bytes();
            result_key[0] ^= 0x80;
            let id = IdempotencyKey(result_key);
            let sender = self.fixtures.actors[actor].device;
            let bytes = rtk_codec::to_vec(&(
                e.id,
                &self.terminal[index],
                self.observed[index],
                self.possible[index],
            ))?;
            let copies = self.reliable(bytes.clone(), actor, true, false)?;
            for _ in 0..copies {
                self.sequence(request, sender, id, bytes.clone())?;
            }
            if ack {
                self.route(
                    rtk_codec::to_vec(&("result acknowledged", request))?,
                    self.fixtures.broker_device,
                    sender,
                    NetworkFaults::default(),
                )?;
            } else {
                self.route(
                    rtk_codec::to_vec(&("result acknowledged", request))?,
                    self.fixtures.broker_device,
                    sender,
                    NetworkFaults {
                        drop: true,
                        ..Default::default()
                    },
                )?;
            }
        }
        Ok(())
    }
    fn replay_disclosures(
        &self,
    ) -> Result<BTreeMap<rtk_proto::LedgerId, rtk_proto::DisclosureState>, Error> {
        let mut ledger = rtk_labels::ledger::DisclosureLedger::new(self.fixtures.space);
        let mut history = rtk_labels::labels::LabelHistory::new();
        for entry in self.store.applied(JournalKind::Evidence)? {
            let event = EvidenceEvent::from_body(entry.body())?;
            if matches!(&event, EvidenceEvent::Outcome(o) if o.statement.disclosure_state.is_none())
            {
                continue;
            }
            ledger.replay(event, Seq(entry.position()), &mut history)?;
        }
        Ok(ledger
            .entries()
            .map(|e| (e.intent().ledger_id, e.state()))
            .collect())
    }

    fn broker_restore(&mut self, backup: &B::Snapshot) -> Result<(), Error> {
        if self.schedule.restore == RestoreVariant::None {
            return Ok(());
        }
        self.check(
            "restore starts after an acknowledged E3 attempt and external effect",
            !self.external[1].effects.is_empty(),
        );
        let disclosures = self.replay_disclosures()?;
        let before: [usize; 2] = std::array::from_fn(|i| self.external[i].calls.len());
        let input = self.restore_input()?;
        self.store.load_backup(backup)?;
        if self.schedule.restore == RestoreVariant::EvidenceJournalLost {
            let mut image = self.store.journal(JournalKind::Evidence).clone();
            image.entries.clear();
            image.head = JournalHead::genesis(image.scope);
            self.store.set_journal(JournalKind::Evidence, image)?;
        }
        let complete = self.restart(input)?;
        let preserved = self.custody.reload()?;
        self.check(
            "broker restore preserves committed custodian stamps",
            preserved,
        );
        let expected_complete = self.schedule.restore == RestoreVariant::JournalsIntact;
        let restored = self.replay_disclosures()?;
        self.check(
            crate::coverage::DISCLOSURE_RESTORE,
            self.store.revocations()?.len() == 1
                && !disclosures.is_empty()
                && disclosures.len()
                    == self
                        .local_attempts
                        .iter()
                        .filter(|(_, a)| a.statement.effect_class == EffectClass::E3)
                        .count()
                && if expected_complete {
                    restored == disclosures
                } else {
                    restored.is_empty()
                        && disclosures.keys().all(|id| {
                            self.local_attempts.iter().any(|(_, a)| {
                                a.statement.disclosure_ref == Some(*id)
                                    && self.store.evidence_gap(a.statement.request_id).ok()
                                        == Some(true)
                            })
                        })
                },
        );
        self.capture("disclosure-ledger-replay", &(disclosures, restored))?;
        self.check(
            "restore decision matches scheduled journal loss",
            complete == expected_complete,
        );
        self.check(
            "restore marks every affected request",
            self.fixtures
                .effects
                .iter()
                .all(|e| self.store.evidence_gap(e.request).ok() == Some(!expected_complete)),
        );
        self.check(
            "restore preserves committed revocation",
            self.store.revocations()?.len() == 1,
        );
        if !expected_complete {
            for index in 0..2 {
                // A fresh machine has no local gap state. Only the persisted policy input
                // can refuse this otherwise authorized, current-holder attempt.
                self.initialize_effect(index)?;
                let mut checks = self.checks(index)?;
                checks.authority = None;
                checks.broker_regressed = false;
                checks.claim.holder = self.fixtures.actors[0].device;
                checks.claim.lease_expires_at = self.clock.now().saturating_add(LEASE);
                let event = self.new_attempt(index, 0, &checks)?;
                let answer = self.effect(
                    index,
                    EffectInput::Prepare {
                        event,
                        binding: self.fixtures.actors[0].binding(),
                        checks,
                    },
                )?;
                self.check(
                    "evidence policy blocks fresh attempts",
                    matches!(answer, Decision::Refused(ref o) if *o == unknown(true)),
                );
            }
        }
        self.detect_regression()?;
        for index in 0..2 {
            self.recover(index, if complete { 1 } else { 0 }, complete)?;
        }
        self.check(
            "E3 never executes again after broker restore",
            self.external[1].calls.len() == before[1],
        );
        if self.schedule.restore == RestoreVariant::EvidenceJournalLost {
            self.check(
                "evidence gap reports exact outcomes",
                self.terminal
                    .iter()
                    .all(|s| s == &unknown(true).to_string()),
            );
            let denied = self.store.acquire_claim(
                RequestId::from_bytes(draw(&mut self.rng)),
                self.fixtures.actors[1].device,
                EffectClass::E3,
                self.clock.now(),
                LEASE,
            );
            self.check(
                "incomplete journals refuse new claims",
                matches!(denied, Err(Error::Refused(Outcome::JournalUnavailable))),
            );
        }
        Ok(())
    }
    fn messages_accounted(&self) -> Result<bool, Error> {
        let messages = self.store.messages()?;
        Ok(!self.accepted.is_empty()
            && self.accepted.iter().all(|(key, acceptance)| {
                messages.iter().any(|m| {
                    m.seq == acceptance.seq
                        && m.generation == acceptance.generation
                        && HeaderDigest::from_bytes(rtk_crypto::sha256(&m.ciphertext))
                            == acceptance.header_digest
                }) || self.lost_messages.get(key) == Some(&Outcome::BrokerRecordRegressed)
            }))
    }
    fn detect_regression(&mut self) -> Result<(), Error> {
        let messages = self.store.messages()?;
        let missing: Vec<_> = self
            .accepted
            .iter()
            .filter(|(_, a)| {
                !messages.iter().any(|m| {
                    m.seq == a.seq
                        && m.generation == a.generation
                        && HeaderDigest::from_bytes(rtk_crypto::sha256(&m.ciphertext))
                            == a.header_digest
                })
            })
            .map(|(k, _)| *k)
            .collect();
        let evidence = self.store.applied(JournalKind::Evidence)?;
        let missing_attempt = self.local_attempts.iter().any(|(_, a)| !evidence.iter().any(|e| matches!(EvidenceEvent::from_body(e.body()), Ok(EvidenceEvent::Attempt(v)) if v.record() == a)));
        self.broker_regressed = !missing.is_empty() || missing_attempt;
        if self.broker_regressed {
            for index in 0..2 {
                self.initialize_effect(index)?;
                let mut checks = self.checks(index)?;
                // Isolate regression from expired leases, authority and evidence-gap gates.
                checks.authority = None;
                checks.claim.holder = self.fixtures.actors[0].device;
                checks.claim.lease_expires_at = self.clock.now().saturating_add(LEASE);
                let event = self.new_attempt(index, 0, &checks)?;
                let answer = self.effect(
                    index,
                    EffectInput::Prepare {
                        event,
                        binding: self.fixtures.actors[0].binding(),
                        checks,
                    },
                )?;
                self.check(
                    "broker regression blocks new effects",
                    matches!(answer, Decision::Refused(Outcome::BrokerRecordRegressed)),
                );
                if let Decision::Refused(outcome) = answer {
                    for key in &missing {
                        self.lost_messages.insert(*key, outcome.clone());
                    }
                }
            }
        }
        self.check(
            "accepted messages survive or report broker-record-regressed",
            self.messages_accounted()?,
        );
        self.capture(
            "endpoint-regression",
            &(self.broker_regressed, self.lost_messages.clone()),
        )
    }
    fn fence_probes(&mut self) -> Result<(), Error> {
        let index = 1;
        let mut valid = self.checks(index)?;
        // An executor whose own principal the mid-run revocation names, with all else in order.
        let mut revoked = valid.clone();
        revoked.authority = self
            .store
            .authorize_principal(self.fixtures.revoked)
            .err()
            .map(|e| e.outcome());
        // Whatever the restore schedule left behind, these probes ask about the claim alone.
        valid.authority = None;
        self.initialize_effect(index)?;
        let mut stale = valid.clone();
        stale.claim.claim_generation = Generation(valid.claim.claim_generation.0 - 1);
        stale.claim.holder = self.fixtures.actors[0].device;
        let event = self.new_attempt(index, 0, &stale)?;
        let answer = self.effect(
            index,
            EffectInput::Prepare {
                event,
                binding: self.fixtures.actors[0].binding(),
                checks: valid.clone(),
            },
        )?;
        self.check(
            "stale executor cannot prepare",
            matches!(answer, Decision::Refused(Outcome::Fenced)),
        );
        self.initialize_effect(index)?;
        let event = self.new_attempt(index, 0, &valid)?;
        let answer = self.effect(
            index,
            EffectInput::Prepare {
                event,
                binding: self.fixtures.actors[0].binding(),
                checks: valid.clone(),
            },
        )?;
        self.check(
            "non-holder at current generation cannot prepare",
            matches!(answer, Decision::Refused(Outcome::Fenced)),
        );
        self.initialize_effect(index)?;
        let mut expired = valid.clone();
        expired.claim.lease_expires_at = self.clock.now();
        let event = self.new_attempt(index, 1, &expired)?;
        let answer = self.effect(
            index,
            EffectInput::Prepare {
                event,
                binding: self.fixtures.actors[1].binding(),
                checks: expired,
            },
        )?;
        self.check(
            "expired executor cannot prepare",
            matches!(answer, Decision::Refused(Outcome::Fenced)),
        );
        self.initialize_effect(index)?;
        let event = self.new_attempt(index, 1, &revoked)?;
        let answer = self.effect(
            index,
            EffectInput::Prepare {
                event,
                binding: self.fixtures.actors[1].binding(),
                checks: revoked,
            },
        )?;
        self.check(
            "revoked executor cannot prepare",
            matches!(answer, Decision::Refused(Outcome::PolicyDenied)),
        );
        self.initialize_effect(index)?;
        let event = self.new_attempt(index, 1, &valid)?;
        let record = event.record().clone();
        let pending = Self::event(self.effect(
            index,
            EffectInput::Prepare {
                event,
                binding: self.fixtures.actors[1].binding(),
                checks: valid.clone(),
            },
        )?)?;
        // This isolated pure-machine probe supplies the durable acknowledgement as input; the
        // canonical effects above exercise the actual journal acknowledgement path.
        self.effect(
            index,
            EffectInput::Journal {
                dedup: pending.dedup_key()?,
                refusal: None,
            },
        )?;
        let permit = self.effect(
            index,
            EffectInput::Start {
                checks: valid.clone(),
            },
        )?;
        let mut partitioned_external = External::default();
        if let Decision::Permit { key, .. } = permit {
            partitioned_external.call(key, false);
        }
        let observed = self.effect(
            index,
            EffectInput::Observe {
                status: OutcomeStatus::Unknown,
                pre_call_failure: false,
                details: Some(Seq(1)),
            },
        )?;
        let Decision::OutcomeRecord(outcome) = observed else {
            return Err(Error::Malformed);
        };
        let signed = Signed::sign(outcome, &self.fixtures.actors[1].key)?;
        let mut fenced = valid.clone();
        fenced.claim.claim_generation = Generation(fenced.claim.claim_generation.0 + 1);
        let answer = self.effect(
            index,
            EffectInput::RecordOutcome {
                record: signed.clone(),
                binding: self.fixtures.actors[1].binding(),
                checks: fenced,
            },
        )?;
        self.check(
            "stale executor cannot record outcome",
            matches!(answer, Decision::Refused(Outcome::Fenced)),
        );
        if self.schedule.stance == E3Stance::AtLeastOnce {
            let pending = Self::event(self.effect(
                index,
                EffectInput::RecordOutcome {
                    record: signed,
                    binding: self.fixtures.actors[1].binding(),
                    checks: valid.clone(),
                },
            )?)?;
            let answer = self.effect(
                index,
                EffectInput::Journal {
                    dedup: pending.dedup_key()?,
                    refusal: None,
                },
            )?;
            self.check(
                "at-least-once lost response counts a possible duplicate",
                matches!(answer, Decision::State(AttemptState::RetryReady))
                    && self
                        .driver
                        .effect(self.fixtures.effects[index].id)
                        .ok_or(Error::Malformed)?
                        .duplicate_count()
                        == 1,
            );
            let event = self.new_attempt(index, 1, &valid)?;
            let retry = Self::event(self.effect(
                index,
                EffectInput::Prepare {
                    event,
                    binding: self.fixtures.actors[1].binding(),
                    checks: valid.clone(),
                },
            )?)?;
            self.effect(
                index,
                EffectInput::Journal {
                    dedup: retry.dedup_key()?,
                    refusal: None,
                },
            )?;
            let answer = self.effect(index, EffectInput::Start { checks: valid })?;
            self.check(
                "at-least-once lost response retries with the same key",
                matches!(answer, Decision::Permit { key, .. } if partitioned_external.calls.as_slice() == [key]),
            );
        }
        self.effect(
            index,
            EffectInput::Init {
                request: self.fixtures.effects[index].request,
                contract: Contract::rehearsal(EffectClass::E3, E3Stance::AtMostOnce),
            },
        )?;
        let answer = self.effect(
            index,
            EffectInput::Recover {
                record,
                outcome: None,
                binding: self.fixtures.actors[1].binding(),
                complete: true,
            },
        )?;
        self.check(
            "late partitioned call becomes outcome-unknown",
            partitioned_external.effects.len() == 1
                && matches!(answer, Decision::Recovery(RecoveryAction::Reconcile))
                && self.state(index)? == AttemptState::OutcomeUnknown,
        );
        Ok(())
    }
    /// What a broker can learn from the captured journal itself, knowing the operation, its target,
    /// the effect and every value the arguments can have, but no effect key.
    fn opacity(&mut self) -> Result<(), Error> {
        let journals: Vec<_> = self
            .captures
            .iter()
            .filter(|c| c.sink == "evidence-journal")
            .map(|c| c.bytes.clone())
            .collect();
        let mut attempts = Vec::new();
        for journal in &journals {
            for entry in rtk_codec::from_slice::<Vec<rtk_store::JournalEntry>>(journal)? {
                if let EvidenceEvent::Attempt(attempt) = EvidenceEvent::from_body(entry.body())? {
                    attempts.push(attempt.record().statement.clone());
                }
            }
        }
        for index in 0..2 {
            let e = &self.fixtures.effects[index];
            let mut guesses = Vec::new();
            for enabled in [false, true] {
                let args = Arguments {
                    enabled,
                    ..e.args.clone()
                };
                let raw = rtk_codec::to_vec(&args)?;
                let canonical = rtk_codec::to_vec(&(OP, &args, &TARGET, &e.id.as_bytes()[..]))?;
                guesses.extend([
                    rtk_crypto::sha256(&raw).to_vec(),
                    raw,
                    rtk_crypto::sha256(&canonical).to_vec(),
                    canonical,
                    e.commitment(&EffectKey::from_bytes([0; 32]), &args)?
                        .to_vec(),
                ]);
            }
            let found = journals.iter().any(|journal| {
                guesses
                    .iter()
                    .any(|guess| journal.windows(guess.len()).any(|w| w == guess))
            });
            let expected = ArgsCommitment(e.commitment(&e.key, &e.args)?);
            let mut journaled = attempts.iter().filter(|a| a.effect_id == e.id).peekable();
            // An effect that crashed before its first attempt has one from the takeover.
            let committed =
                journaled.peek().is_some() && journaled.all(|a| a.args_commitment == expected);
            self.check(
                "broker arguments resist keyless enumeration",
                committed && !found,
            );
        }
        Ok(())
    }
    fn execute(&mut self) -> Result<(), Error> {
        Self::unit(self.decision(Input::Reset)?)?;
        self.requests()?;
        self.issue_handle(0)?;
        let c = self
            .store
            .current_claim(self.fixtures.e1_request)?
            .ok_or(Error::Malformed)?;
        let e1_key = DedupKey(rtk_crypto::sha256(c.request_id.as_bytes()));
        let first = self.store.e1(e1_key, c, self.clock.now())?;
        self.check("E1 first commit is atomic", first);
        let backup = self.store.backup()?;
        // Write beyond the snapshot, then restore and retry the original E1 key. This checks
        // both real rollback and persistence of the dedup row, not just a copied count.
        let rollback_key = DedupKey(rtk_crypto::sha256(b"canonical.backup-rollback-probe"));
        self.store.e1(rollback_key, c, self.clock.now())?;
        let restore = self.restore_input()?;
        self.store.load_backup(&backup)?;
        self.restart(restore)?;
        let retried = self.store.e1(e1_key, c, self.clock.now())?;
        let restored_count = self.store.e1_count()?;
        self.check(
            "E1 survives modeled broker backup",
            !retried && restored_count == 1,
        );
        self.capture("restored-e1-retry", &(retried, restored_count))?;
        let labels = crate::suite::label_input(self.clock.now());
        let label = self.decision(Input::Labels(labels))?;
        self.check(
            "labels use merged evaluator",
            matches!(label,Decision::Label(d) if d.label==ConfidentialityLabel::HostConfidential),
        );
        for i in 0..2 {
            self.initialize_effect(i)?;
        }
        let boundary = self.schedule.boundary;
        if boundary != PersistenceBoundary::Pb1 {
            for i in 0..2 {
                let event = self.prepare(i, 0)?;
                self.persist(i, 0, event)?;
            }
        }
        if matches!(
            boundary,
            PersistenceBoundary::Pb3 | PersistenceBoundary::Pb4 | PersistenceBoundary::Pb5
        ) {
            for i in 0..2 {
                self.call(i)?;
            }
        }
        if matches!(
            boundary,
            PersistenceBoundary::Pb4 | PersistenceBoundary::Pb5
        ) {
            for i in 0..2 {
                self.finish_outcome(i, 0, false)?;
            }
        }
        if boundary == PersistenceBoundary::Pb5 {
            self.results(0, false)?;
        }
        // §21.3: the broker crashes inside the revocation, and only then does B take over. So all
        // of B's work below runs against the replayed revocation.
        self.revocation()?;
        self.clock
            .advance(LEASE.saturating_add(DurationMs::from_millis(1)));
        for request in [
            self.fixtures.e1_request,
            self.fixtures.effects[0].request,
            self.fixtures.effects[1].request,
        ] {
            self.acquire(request, 1)?;
        }
        self.check(
            "takeover starts under the replayed revocation",
            self.store.revocations()?.len() == 1
                && self
                    .store
                    .authorize_principal(self.fixtures.revoked)
                    .is_err()
                && self
                    .store
                    .authorize_principal(self.fixtures.principal)
                    .is_ok(),
        );
        let preserved = self.custody.reload()?;
        self.check("takeover reloads committed custodian stamps", preserved);
        self.issue_handle(1)?;
        let stale = self.store.e1(e1_key, c, self.clock.now());
        self.check(
            "stale E1 writer fenced",
            matches!(stale, Err(Error::Refused(Outcome::Fenced))),
        );
        let b = self
            .store
            .current_claim(self.fixtures.e1_request)?
            .ok_or(Error::Malformed)?;
        let duplicate = self.store.e1(e1_key, b, self.clock.now())?;
        self.check(
            "E1 exactly once across takeover",
            !duplicate && self.store.e1_count()? == 1,
        );
        // Recheck stale attempt writes against stored claims rather than a caller-supplied current claim.
        let stale_checks = Checks::allowed(
            Claim {
                request_id: self.fixtures.effects[0].request,
                ..c
            },
            Timestamp::from_millis(1_000_000_000),
        );
        let stale_event =
            EvidenceEvent::Attempt(Box::new(self.new_attempt(0, 0, &stale_checks)?));
        let fenced = self.store.commit_evidence(
            self.store.lease(),
            &stale_event,
            stale_checks.claim,
            self.clock.now(),
            CommitFault::None,
        );
        self.check(
            "stale attempt append fenced",
            matches!(fenced, Err(Error::Refused(Outcome::Fenced))),
        );
        for i in 0..2 {
            self.recover(i, 1, true)?;
        }
        self.results(1, true)?;
        let e2 = self.external[0].effects.len();
        let e3 = self.external[1].effects.len();
        self.check(
            "E2 conforming exactly once",
            self.schedule.external != ExternalFake::Conforming || e2 == 1,
        );
        self.check(
            "machine duplicate counters account for external effects",
            self.observed[0] == e2.saturating_sub(1) as u64
                && self.observed[1] == e3.saturating_sub(1) as u64,
        );
        self.check(
            "same external key from both executors",
            self.same_key.iter().all(|k| *k),
        );
        let ambiguous = matches!(
            boundary,
            PersistenceBoundary::Pb2 | PersistenceBoundary::Pb3
        ) && self.schedule.stance == E3Stance::AtMostOnce;
        self.check(
            "E3 ambiguity handed to reconciler",
            !ambiguous || (self.terminal[1] == unknown(false).to_string() && self.reconciler[1]),
        );
        self.check(
            "E3 at-most-once never silently retried",
            self.schedule.stance != E3Stance::AtMostOnce
                || e3 == usize::from(boundary != PersistenceBoundary::Pb2),
        );
        self.check(
            "E3 at-least-once duplicates visible",
            self.schedule.stance != E3Stance::AtLeastOnce
                || e3
                    == if boundary == PersistenceBoundary::Pb3 {
                        2
                    } else {
                        1
                    },
        );
        let results: Vec<(EffectId, String, u64, u64)> = self
            .store
            .messages()?
            .iter()
            .filter_map(|m| rtk_codec::from_slice(&m.ciphertext).ok())
            .collect();
        for index in 0..2 {
            let id = self.fixtures.effects[index].id;
            let machine = self.driver.effect(id).ok_or(Error::Malformed)?;
            let observed = machine.observed_duplicate_count();
            let possible = machine.duplicate_count();
            self.check(
                "external duplicates counted and reported",
                results.iter().any(|r| r.0 == id)
                    && results
                        .iter()
                        .filter(|r| r.0 == id)
                        .all(|r| r.1 == self.terminal[index] && r.2 == observed && r.3 == possible),
            );
        }
        self.capture("persisted-effect-results", &results)?;
        self.fence_probes()?;
        self.broker_restore(&backup)?;
        if self.schedule.stance == E3Stance::AtMostOnce
            && !ambiguous
            && self.schedule.restore != RestoreVariant::EvidenceJournalLost
        {
            self.check(
                "E3 confirmed outcome survives takeover",
                self.terminal[1] == "confirmed-done" && !self.reconciler[1],
            );
        }
        self.check("no message lost silently", self.messages_accounted()?);
        self.explain_requests()?;
        self.opacity()?;
        self.capture(
            "endpoint-result-summary",
            &(
                self.terminal.clone(),
                self.observed,
                self.possible,
                self.store.revocations()?,
            ),
        )?;
        self.verify_custody()
    }
    fn finish(mut self) -> Result<CaseReport, Error> {
        let replay = crate::check_trace(self.driver.records(), &self.fixtures.private);
        self.check("all recorded machine decisions replay", replay.is_ok());
        if let Err(error) = replay {
            self.capture("trace-failure", &error.to_string())?;
        }
        let effects = (0..2)
            .map(|i| EffectReport {
                effect: self.fixtures.effects[i].id,
                request: self.fixtures.effects[i].request,
                class: self.fixtures.effects[i].class,
                calls: self.external[i].calls.len() as u64,
                external_effects: self.external[i].effects.len() as u64,
                observed_duplicates: self.observed[i],
                possible_duplicates: self.possible[i],
                outcome: self.terminal[i].clone(),
                same_ext_key: self.same_key[i],
                handed_to_reconciler: self.reconciler[i],
            })
            .collect();
        let digest = case_digest(
            trace_digest(self.driver.records())?,
            &self.captures,
            self.schedule,
        )?;
        Ok(CaseReport {
            seed: self.seed,
            schedule: self.schedule,
            evidence: EvidenceStatus::ImplementedUnproven,
            missing: canonical_gaps(),
            criteria: self.criteria,
            e1_commits: self.store.e1_count()?,
            effects,
            trace: self.driver.into_records(),
            captures: self.captures,
            trace_digest: digest,
        })
    }
}
fn unknown(gap: bool) -> Outcome {
    Outcome::OutcomeUnknown {
        reason: gap.then_some(UnknownReason::EvidenceGap),
    }
}
pub(crate) fn run(seed: u64, schedule: FaultSchedule) -> Result<CaseReport, Error> {
    run_on(seed, schedule, sqlite()?)
}

pub(crate) fn sqlite() -> Result<tempfile::TempDir, Error> {
    tempfile::tempdir().map_err(|_| Error::Refused(Outcome::JournalUnavailable))
}

pub(crate) fn run_on(
    seed: u64,
    schedule: FaultSchedule,
    database: impl PrimaryFixture,
) -> Result<CaseReport, Error> {
    if !schedule.valid_restore_point() {
        return Err(Error::Malformed);
    }
    let mut world = World::new(seed, schedule, database)?;
    if let Err(error) = world.execute() {
        world.check("driver completed every transition", false);
        world.capture("driver-failure", &error.to_string())?;
    }
    world.finish()
}
fn case_digest(
    trace: [u8; 32],
    captures: &[Capture],
    schedule: FaultSchedule,
) -> Result<[u8; 32], Error> {
    Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&(
        trace, captures, schedule,
    ))?))
}
pub(crate) fn check_case(case: &CaseReport) -> Result<crate::TraceCheck, Error> {
    let mut rng = SeededRng::from_u64(case.seed);
    let fixtures = Fixtures::new(&mut rng)?;
    let check = crate::check_trace(&case.trace, &fixtures.private)?;
    if case_digest(check.digest, &case.captures, case.schedule)? != case.trace_digest {
        return Err(Error::Trace {
            index: check.records,
            kind: crate::TraceFailure::Digest,
        });
    }
    Ok(check)
}

/// Whole-scenario paths this model does not exercise.
/// Passing the available machine checks must never erase these §21.3 obligations.
pub(crate) fn canonical_gaps() -> Vec<String> {
    [
        "AT-CAN-07/08: waits for the first green run of rtk-e2e --test canonical, which drives bound-use HTTP, custodian relay, partitioned spending and projection through takeover and restore, with the evidence kept and lost",
        "INV-73: waits for the first green runs of rtk-e2e --test canonical, whose last cases have a server that tells two histories, and of rtk-e2e --test across_brokers two_histories, where a partner's server does",
    ].map(str::to_owned).to_vec()
}
